package postgres

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rcooler/aegrail/hub/internal/domain"
	"github.com/rcooler/aegrail/hub/internal/ports"
)

func authResetOwner() domain.HubUser {
	return domain.HubUser{Email: "owner@example.test", DisplayName: "Owner", AccessLevel: "owner", Status: "active",
		PasswordHash: "$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$a2V5", TwoFactorRequired: true}
}

func tokenHash(value string) []byte {
	sum := sha256.Sum256([]byte(value))
	return sum[:]
}

func TestHubUserRepositoryIntegration(t *testing.T) {
	ctx := context.Background()
	pool, cleanup := newHubUserIntegrationPool(t, ctx)
	defer cleanup()
	repo := NewHubUserRepository(pool)
	now := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)

	user, err := repo.CreateHubUser(ctx, authResetOwner())
	if err != nil {
		t.Fatalf("CreateHubUser: %v", err)
	}
	if user.TOTPEnabled() || user.IdentityLinked || !user.HasPassword() {
		t.Fatalf("new user = %+v", user)
	}
	duplicate := authResetOwner()
	duplicate.Email = "OWNER@example.test"
	if _, err := repo.CreateHubUser(ctx, duplicate); !errors.Is(err, ports.ErrHubUserExists) {
		t.Fatalf("duplicate email error = %v", err)
	}
	if found, ok, err := repo.FindHubUserByEmail(ctx, "Owner@Example.TEST"); err != nil || !ok || found.ID != user.ID {
		t.Fatalf("FindHubUserByEmail = %v, %v, %v", found.ID, ok, err)
	}

	// Sessions: digest lookup, expiry, touch, delete; creating one drops the user's expired ones.
	if err := repo.CreateHubUserSession(ctx, domain.HubUserSession{UserID: user.ID, TokenHash: tokenHash("old"), Method: domain.HubSessionMethodPassword,
		ExpiresAt: now.Add(-time.Minute), CreatedAt: now.Add(-time.Hour), LastSeenAt: now.Add(-time.Hour)}); err != nil {
		t.Fatalf("create old session: %v", err)
	}
	if err := repo.CreateHubUserSession(ctx, domain.HubUserSession{UserID: user.ID, TokenHash: tokenHash("one"), Method: domain.HubSessionMethodFederation,
		ExpiresAt: now.Add(time.Hour), CreatedAt: now, LastSeenAt: now}); err != nil {
		t.Fatalf("create session: %v", err)
	}
	var sessions int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM hub_user_sessions`).Scan(&sessions); err != nil || sessions != 1 {
		t.Fatalf("sessions = %d, %v; the expired one should be gone", sessions, err)
	}
	found, session, ok, err := repo.FindHubUserBySessionTokenHash(ctx, tokenHash("one"), now)
	if err != nil || !ok || found.ID != user.ID || session.Method != domain.HubSessionMethodFederation {
		t.Fatalf("session lookup = %v %+v %v", ok, session, err)
	}
	if _, _, ok, _ := repo.FindHubUserBySessionTokenHash(ctx, tokenHash("one"), now.Add(2*time.Hour)); ok {
		t.Fatal("an expired session was found")
	}
	if err := repo.TouchHubUserSession(ctx, tokenHash("one"), now.Add(time.Minute)); err != nil {
		t.Fatalf("touch: %v", err)
	}

	// Authenticator: a pending seed, a wrong token, enabling (which ends the sessions), forward-only steps.
	if err := repo.SetPendingHubUserTOTP(ctx, user.ID, "v3:pending", tokenHash("setup"), now.Add(10*time.Minute)); err != nil {
		t.Fatalf("SetPendingHubUserTOTP: %v", err)
	}
	if err := repo.EnableHubUserTOTP(ctx, user.ID, tokenHash("other"), 100, now); !errors.Is(err, ports.ErrHubTOTPSetupExpired) {
		t.Fatalf("enable with another token error = %v", err)
	}
	if err := repo.EnableHubUserTOTP(ctx, user.ID, tokenHash("setup"), 100, now.Add(11*time.Minute)); !errors.Is(err, ports.ErrHubTOTPSetupExpired) {
		t.Fatalf("enable after expiry error = %v", err)
	}
	if err := repo.EnableHubUserTOTP(ctx, user.ID, tokenHash("setup"), 100, now); err != nil {
		t.Fatalf("EnableHubUserTOTP: %v", err)
	}
	if _, _, ok, _ := repo.FindHubUserBySessionTokenHash(ctx, tokenHash("one"), now); ok {
		t.Fatal("turning the authenticator on kept a session")
	}
	totp, err := repo.FindHubUserTOTP(ctx, user.ID)
	if err != nil || totp.SecretCiphertext != "v3:pending" || totp.EnabledAt == nil || totp.PendingTokenHash != nil || *totp.LastCounter != 100 {
		t.Fatalf("authenticator = %+v, %v", totp, err)
	}
	for _, step := range []struct {
		value int64
		want  bool
	}{{100, false}, {99, false}, {101, true}, {101, false}} {
		accepted, err := repo.AcceptHubUserTOTPStep(ctx, user.ID, step.value)
		if err != nil || accepted != step.want {
			t.Fatalf("accept step %d = %v, %v; want %v", step.value, accepted, err, step.want)
		}
	}
	if reloaded, _, _ := repo.FindHubUserByID(ctx, user.ID); !reloaded.TOTPEnabled() {
		t.Fatal("the user does not show the authenticator as on")
	}
	if err := repo.DisableHubUserTOTP(ctx, user.ID, true); err != nil {
		t.Fatalf("DisableHubUserTOTP: %v", err)
	}
	if accepted, _ := repo.AcceptHubUserTOTPStep(ctx, user.ID, 200); accepted {
		t.Fatal("a step was accepted without an authenticator")
	}

	// Identities: one per account, one account per identity, exact pair.
	second := authResetOwner()
	second.Email = "second@example.test"
	other, err := repo.CreateHubUser(ctx, second)
	if err != nil {
		t.Fatalf("create second: %v", err)
	}
	link := domain.HubUserIdentity{UserID: user.ID, Issuer: "https://accounts.google.com", Subject: "1234", LinkedBy: "owner", LinkedAt: now}
	if err := repo.LinkHubUserIdentity(ctx, link); err != nil {
		t.Fatalf("link: %v", err)
	}
	for name, conflict := range map[string]domain.HubUserIdentity{
		"same account":  {UserID: user.ID, Issuer: link.Issuer, Subject: "5678", LinkedBy: "owner", LinkedAt: now},
		"same identity": {UserID: other.ID, Issuer: link.Issuer, Subject: "1234", LinkedBy: "owner", LinkedAt: now},
	} {
		if err := repo.LinkHubUserIdentity(ctx, conflict); !errors.Is(err, ports.ErrHubIdentityConflict) {
			t.Fatalf("%s: error = %v, want conflict", name, err)
		}
	}
	if byIdentity, ok, err := repo.FindHubUserByIdentity(ctx, link.Issuer, "1234"); err != nil || !ok || byIdentity.ID != user.ID || !byIdentity.IdentityLinked {
		t.Fatalf("FindHubUserByIdentity = %+v, %v, %v", byIdentity, ok, err)
	}
	if _, ok, _ := repo.FindHubUserByIdentity(ctx, "accounts.google.com", "1234"); ok {
		t.Fatal("an issuer spelled differently matched")
	}
	if removed, err := repo.UnlinkHubUserIdentity(ctx, user.ID); err != nil || !removed {
		t.Fatalf("unlink = %v, %v", removed, err)
	}
	if removed, _ := repo.UnlinkHubUserIdentity(ctx, user.ID); removed {
		t.Fatal("a second unlink removed something")
	}

	// Lockout and the login record.
	var locked bool
	for range 3 {
		if _, locked, err = repo.RegisterHubLoginFailure(ctx, user.ID, now, 3, 15*time.Minute); err != nil {
			t.Fatalf("RegisterHubLoginFailure: %v", err)
		}
	}
	if !locked {
		t.Fatal("three failures with threshold three did not lock")
	}
	if err := repo.RecordHubLogin(ctx, user.ID, now.Add(time.Hour)); err != nil {
		t.Fatalf("RecordHubLogin: %v", err)
	}
	reloaded, _, _ := repo.FindHubUserByID(ctx, user.ID)
	if reloaded.FailedLoginAttempts != 0 || reloaded.LockedUntil != nil || reloaded.LastLoginAt == nil || !reloaded.LastLoginAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("after login = %+v", reloaded)
	}

	if err := repo.SaveHubAuthEvent(ctx, domain.HubAuthEvent{UserID: user.ID, EmailNormalized: user.Email, Event: "federation_sign_in", RemoteIP: "192.0.2.1", CreatedAt: now}); err != nil {
		t.Fatalf("SaveHubAuthEvent with a new event name: %v", err)
	}
}

func TestCreateFirstHubUserIsOneOwnerIntegration(t *testing.T) {
	ctx := context.Background()
	pool, cleanup := newHubUserIntegrationPool(t, ctx)
	defer cleanup()
	repo := NewHubUserRepository(pool)

	var created atomic.Int32
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			user := authResetOwner()
			user.Email = "owner" + string(rune('a'+i)) + "@example.test"
			if _, ok, err := repo.CreateFirstHubUser(ctx, user); err != nil {
				t.Errorf("CreateFirstHubUser: %v", err)
			} else if ok {
				created.Add(1)
			}
		})
	}
	wg.Wait()
	if count, _ := repo.CountHubUsers(ctx); created.Load() != 1 || count != 1 {
		t.Fatalf("created = %d, users = %d; want one", created.Load(), count)
	}
}

func TestHubUserRepositoryProtectsLastOwnerIntegration(t *testing.T) {
	ctx := context.Background()
	pool, cleanup := newHubUserIntegrationPool(t, ctx)
	defer cleanup()
	repo := NewHubUserRepository(pool)

	first, err := repo.CreateHubUser(ctx, authResetOwner())
	if err != nil {
		t.Fatalf("create first: %v", err)
	}
	if _, err := repo.DeleteHubUser(ctx, first.ID, false); !errors.Is(err, ports.ErrHubOwnerRequired) {
		t.Fatalf("admin delete owner: %v", err)
	}
	if err := repo.DisableHubUserTOTP(ctx, first.ID, false); !errors.Is(err, ports.ErrHubOwnerRequired) {
		t.Fatalf("admin reset owner: %v", err)
	}
	if _, err := repo.UpdateHubUser(ctx, first.ID, domain.HubUserUpdate{AccessLevel: "viewer", Status: "active"}, false); !errors.Is(err, ports.ErrHubOwnerRequired) {
		t.Fatalf("admin demote owner: %v", err)
	}
	if _, err := repo.UpdateHubUser(ctx, first.ID, domain.HubUserUpdate{AccessLevel: "admin", Status: "active"}, true); !errors.Is(err, ports.ErrHubLastOwner) {
		t.Fatalf("downgrade last owner error = %v", err)
	}
	if _, err := repo.DeleteHubUser(ctx, first.ID, true); !errors.Is(err, ports.ErrHubLastOwner) {
		t.Fatalf("delete last owner error = %v", err)
	}
	second := authResetOwner()
	second.Email = "second@example.test"
	other, err := repo.CreateHubUser(ctx, second)
	if err != nil {
		t.Fatalf("create second: %v", err)
	}
	if err := repo.CreateHubUserSession(ctx, domain.HubUserSession{UserID: first.ID, TokenHash: tokenHash("first"), Method: domain.HubSessionMethodPassword,
		ExpiresAt: time.Now().Add(time.Hour), CreatedAt: time.Now(), LastSeenAt: time.Now()}); err != nil {
		t.Fatalf("create session: %v", err)
	}
	if _, err := repo.UpdateHubUser(ctx, first.ID, domain.HubUserUpdate{AccessLevel: "owner", Status: "disabled"}, true); err != nil {
		t.Fatalf("disable first owner: %v", err)
	}
	if _, _, ok, _ := repo.FindHubUserBySessionTokenHash(ctx, tokenHash("first"), time.Now()); ok {
		t.Fatal("a disabled account kept its session")
	}
	if remaining, err := repo.DeleteHubUser(ctx, first.ID, true); err != nil || remaining != 1 {
		t.Fatalf("delete disabled owner = %d, %v", remaining, err)
	}
	if _, err := repo.DeleteHubUser(ctx, other.ID, true); !errors.Is(err, ports.ErrHubLastOwner) {
		t.Fatalf("delete remaining owner error = %v", err)
	}
}

// newHubUserIntegrationPool migrates a fresh schema with the project migrations and connects to it.
func newHubUserIntegrationPool(t *testing.T, ctx context.Context) (*pgxpool.Pool, func()) {
	t.Helper()
	databaseURL := strings.TrimSpace(os.Getenv("AEGRAIL_TEST_POSTGRES_URL"))
	if databaseURL == "" {
		t.Skip("set AEGRAIL_TEST_POSTGRES_URL to run PostgreSQL adapter integration tests")
	}
	adminPool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatalf("connect admin pool: %v", err)
	}
	schema := "aegrail_user_test_" + randomHexForTest(t, 8)
	schemaIdent := pgx.Identifier{schema}.Sanitize()
	if _, err := adminPool.Exec(ctx, "CREATE SCHEMA "+schemaIdent); err != nil {
		adminPool.Close()
		t.Fatalf("create test schema: %v", err)
	}
	drop := func() {
		_, _ = adminPool.Exec(context.Background(), "DROP SCHEMA "+schemaIdent+" CASCADE")
		adminPool.Close()
	}
	migrator := NewMigrator(withMigrationSearchPath(t, databaseURL, schema), filepath.Join("..", "..", "..", "migrations"))
	if err := migrator.Up(ctx); err != nil {
		drop()
		t.Fatalf("migrate test schema: %v", err)
	}
	pool, err := newSchemaPool(ctx, databaseURL, schema)
	if err != nil {
		drop()
		t.Fatalf("connect test pool: %v", err)
	}
	return pool, func() {
		pool.Close()
		drop()
	}
}

func newSchemaPool(ctx context.Context, databaseURL string, schema string) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, err
	}
	if cfg.ConnConfig.RuntimeParams == nil {
		cfg.ConnConfig.RuntimeParams = map[string]string{}
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema + ",public"
	return pgxpool.NewWithConfig(ctx, cfg)
}

func randomHexForTest(t *testing.T, bytesLen int) string {
	t.Helper()
	buf := make([]byte, bytesLen)
	if _, err := rand.Read(buf); err != nil {
		t.Fatalf("read random bytes: %v", err)
	}
	return hex.EncodeToString(buf)
}
