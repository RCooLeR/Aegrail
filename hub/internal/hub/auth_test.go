package hub_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rcooler/aegrail/hub/internal/adapters/usertest"
	"github.com/rcooler/aegrail/hub/internal/domain"
	hubapp "github.com/rcooler/aegrail/hub/internal/hub"
)

const (
	testPassword   = "correct horse battery staple"
	testUserSecret = "local-test-user-secret"
)

var testStart = time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)

func newAuthHub(t *testing.T) (*hubapp.Hub, *usertest.Users) {
	t.Helper()
	users := usertest.New()
	return hubapp.New(hubapp.Dependencies{Users: users, UserSecretKey: testUserSecret}), users
}

func at(offset time.Duration) hubapp.AuthRequest {
	return hubapp.AuthRequest{Now: testStart.Add(offset), RemoteIP: "192.0.2.10", UserAgent: "test"}
}

// totpCode is RFC 6238 with SHA-1, six digits and 30-second steps, as authenticator apps compute it.
func totpCode(t *testing.T, secret string, when time.Time) string {
	t.Helper()
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		t.Fatalf("decode secret: %v", err)
	}
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(when.Unix()/30))
	mac := hmac.New(sha1.New, key)
	mac.Write(counter[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", value%1_000_000)
}

func setUpOwner(t *testing.T, hub *hubapp.Hub) hubapp.SignInResult {
	t.Helper()
	result, err := hub.SetUpFirstOwner(context.Background(), hubapp.SetUpFirstOwnerInput{
		AuthRequest: at(0), Email: "Owner@Example.test", DisplayName: "Owner", Password: testPassword,
	})
	if err != nil {
		t.Fatalf("SetUpFirstOwner: %v", err)
	}
	return result
}

// enableAuthenticator turns the owner's authenticator on at testStart+offset and returns the seed.
func enableAuthenticator(t *testing.T, hub *hubapp.Hub, user domain.HubUser, offset time.Duration) string {
	t.Helper()
	ctx := context.Background()
	setup, err := hub.BeginAuthenticator(ctx, user, testStart.Add(offset))
	if err != nil {
		t.Fatalf("BeginAuthenticator: %v", err)
	}
	if err := hub.EnableAuthenticator(ctx, user, hubapp.EnableAuthenticatorInput{
		AuthRequest: at(offset), Password: testPassword, SetupToken: setup.SetupToken,
		Code: totpCode(t, setup.Secret, testStart.Add(offset)),
	}); err != nil {
		t.Fatalf("EnableAuthenticator: %v", err)
	}
	return setup.Secret
}

func TestFirstOwnerSetupOpensOnlyOnce(t *testing.T) {
	hub, users := newAuthHub(t)
	ctx := context.Background()

	result := setUpOwner(t, hub)
	if result.User.Email != "owner@example.test" || result.User.AccessLevel != "owner" || result.User.Status != "active" ||
		!result.User.TwoFactorRequired || result.Token == "" {
		t.Fatalf("setup result = %+v, want a signed-in active owner who must turn an authenticator on", result.User)
	}
	if !strings.HasPrefix(users.Sessions()[0].Method, domain.HubSessionMethodPassword) {
		t.Fatalf("setup session method = %q", users.Sessions()[0].Method)
	}
	if hubapp.HubSessionReady(result.User, result.Session) {
		t.Fatal("a password session of an owner without authenticator must not be dashboard-ready")
	}
	_, err := hub.SetUpFirstOwner(ctx, hubapp.SetUpFirstOwnerInput{AuthRequest: at(time.Minute), Email: "second@example.test", Password: testPassword})
	if !errors.Is(err, hubapp.ErrHubSetupDone) {
		t.Fatalf("second setup error = %v, want ErrHubSetupDone", err)
	}
}

func TestConcurrentFirstVisitsCreateOneOwner(t *testing.T) {
	hub, users := newAuthHub(t)
	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := range errs {
		wg.Go(func() {
			_, errs[i] = hub.SetUpFirstOwner(context.Background(), hubapp.SetUpFirstOwnerInput{
				AuthRequest: at(0), Email: fmt.Sprintf("owner%d@example.test", i), Password: testPassword,
			})
		})
	}
	wg.Wait()
	created := 0
	for _, err := range errs {
		switch {
		case err == nil:
			created++
		case !errors.Is(err, hubapp.ErrHubSetupDone):
			t.Fatalf("setup error = %v", err)
		}
	}
	if count, _ := users.CountHubUsers(context.Background()); created != 1 || count != 1 {
		t.Fatalf("created = %d, users = %d; want exactly one owner", created, count)
	}
}

func TestSetupRefusesAShortPassword(t *testing.T) {
	hub, users := newAuthHub(t)
	_, err := hub.SetUpFirstOwner(context.Background(), hubapp.SetUpFirstOwnerInput{AuthRequest: at(0), Email: "owner@example.test", Password: "short"})
	if err == nil || !strings.HasPrefix(err.Error(), "password ") {
		t.Fatalf("error = %v, want the password length refusal", err)
	}
	if count, _ := users.CountHubUsers(context.Background()); count != 0 {
		t.Fatal("a refused setup created an account")
	}
}

func TestPasswordSignInFailuresLookAlikeAndLockTheAccount(t *testing.T) {
	hub, users := newAuthHub(t)
	ctx := context.Background()
	setUpOwner(t, hub)

	for _, input := range []hubapp.PasswordSignInInput{
		{AuthRequest: at(time.Minute), Email: "nobody@example.test", Password: testPassword},
		{AuthRequest: at(time.Minute), Email: "not an email", Password: testPassword},
		{AuthRequest: at(time.Minute), Email: "owner@example.test", Password: "wrong password!"},
	} {
		if _, err := hub.SignInWithPassword(ctx, input); !errors.Is(err, hubapp.ErrHubInvalidCredentials) {
			t.Fatalf("sign-in %q error = %v, want ErrHubInvalidCredentials", input.Email, err)
		}
	}
	for i := 1; i < hubapp.HubLoginLockoutThreshold; i++ {
		_, _ = hub.SignInWithPassword(ctx, hubapp.PasswordSignInInput{AuthRequest: at(time.Minute), Email: "owner@example.test", Password: "wrong password!"})
	}
	if _, err := hub.SignInWithPassword(ctx, hubapp.PasswordSignInInput{AuthRequest: at(2 * time.Minute), Email: "owner@example.test", Password: testPassword}); !errors.Is(err, hubapp.ErrHubInvalidCredentials) {
		t.Fatalf("locked account sign-in error = %v, want ErrHubInvalidCredentials", err)
	}
	after := hubapp.HubLoginLockoutDuration + 2*time.Minute
	if _, err := hub.SignInWithPassword(ctx, hubapp.PasswordSignInInput{AuthRequest: at(after), Email: "owner@example.test", Password: testPassword}); err != nil {
		t.Fatalf("sign-in after the lockout: %v", err)
	}
	if !hasEvent(users.Events(), "lockout") || !hasEvent(users.Events(), "login_success") {
		t.Fatalf("audit = %v, want lockout and login_success", eventNames(users.Events()))
	}
}

func TestAuthenticatorCodesAreRequiredAndUsedOnce(t *testing.T) {
	hub, users := newAuthHub(t)
	ctx := context.Background()
	owner := setUpOwner(t, hub).User
	secret := enableAuthenticator(t, hub, owner, 0)
	if len(users.Sessions()) != 0 {
		t.Fatal("turning the authenticator on must end every session of the account")
	}

	signIn := func(offset time.Duration, code string) (hubapp.SignInResult, error) {
		return hub.SignInWithPassword(ctx, hubapp.PasswordSignInInput{AuthRequest: at(offset), Email: "owner@example.test", Password: testPassword, Code: code})
	}
	if _, err := signIn(time.Minute, ""); !errors.Is(err, hubapp.ErrHubAuthenticatorNeeded) {
		t.Fatalf("sign-in without code error = %v, want ErrHubAuthenticatorNeeded", err)
	}
	if _, err := signIn(time.Minute, "000000"); !errors.Is(err, hubapp.ErrHubInvalidCode) {
		t.Fatalf("wrong code error = %v, want ErrHubInvalidCode", err)
	}
	code := totpCode(t, secret, testStart.Add(time.Minute))
	result, err := signIn(time.Minute, code)
	if err != nil {
		t.Fatalf("sign-in with code: %v", err)
	}
	if !hubapp.HubSessionReady(result.User, result.Session) {
		t.Fatal("an owner with authenticator must be dashboard-ready")
	}
	if _, err := signIn(time.Minute+10*time.Second, code); !errors.Is(err, hubapp.ErrHubInvalidCode) {
		t.Fatalf("replayed code error = %v, want ErrHubInvalidCode", err)
	}
	older := totpCode(t, secret, testStart.Add(30*time.Second))
	if _, err := signIn(time.Minute+10*time.Second, older); !errors.Is(err, hubapp.ErrHubInvalidCode) {
		t.Fatalf("code of an earlier step error = %v, want ErrHubInvalidCode", err)
	}
}

func TestAuthenticatorSetupChecksPasswordTokenAndExpiry(t *testing.T) {
	hub, _ := newAuthHub(t)
	ctx := context.Background()
	owner := setUpOwner(t, hub).User
	setup, err := hub.BeginAuthenticator(ctx, owner, testStart)
	if err != nil {
		t.Fatalf("BeginAuthenticator: %v", err)
	}
	if !strings.HasPrefix(setup.URI, "otpauth://totp/Aegrail:owner@example.test?") {
		t.Fatalf("provisioning URI = %q", setup.URI)
	}
	code := totpCode(t, setup.Secret, testStart)
	for name, input := range map[string]hubapp.EnableAuthenticatorInput{
		"wrong password": {AuthRequest: at(0), Password: "wrong password!", SetupToken: setup.SetupToken, Code: code},
		"other token":    {AuthRequest: at(0), Password: testPassword, SetupToken: "other", Code: code},
		"wrong code":     {AuthRequest: at(0), Password: testPassword, SetupToken: setup.SetupToken, Code: "000000"},
		"expired":        {AuthRequest: at(11 * time.Minute), Password: testPassword, SetupToken: setup.SetupToken, Code: totpCode(t, setup.Secret, testStart.Add(11*time.Minute))},
	} {
		want := map[string]error{
			"wrong password": hubapp.ErrHubInvalidCredentials, "other token": hubapp.ErrHubTOTPSetupExpired,
			"wrong code": hubapp.ErrHubInvalidCode, "expired": hubapp.ErrHubTOTPSetupExpired,
		}[name]
		if err := hub.EnableAuthenticator(ctx, owner, input); !errors.Is(err, want) {
			t.Fatalf("%s: error = %v, want %v", name, err, want)
		}
	}
}

func TestDisablingAndResettingTheAuthenticator(t *testing.T) {
	hub, users := newAuthHub(t)
	ctx := context.Background()
	owner := setUpOwner(t, hub).User
	secret := enableAuthenticator(t, hub, owner, 0)
	owner, _, _ = users.FindHubUserByID(ctx, owner.ID)

	if err := hub.DisableAuthenticator(ctx, owner, hubapp.DisableAuthenticatorInput{AuthRequest: at(time.Minute), Password: testPassword, Code: "000000"}); !errors.Is(err, hubapp.ErrHubInvalidCode) {
		t.Fatalf("disable with wrong code error = %v", err)
	}
	if err := hub.DisableAuthenticator(ctx, owner, hubapp.DisableAuthenticatorInput{AuthRequest: at(time.Minute), Password: testPassword, Code: totpCode(t, secret, testStart.Add(time.Minute))}); err != nil {
		t.Fatalf("disable: %v", err)
	}
	if users.TOTP(owner.ID).EnabledAt != nil {
		t.Fatal("the authenticator is still on")
	}

	owner, _, _ = users.FindHubUserByID(ctx, owner.ID)
	enableAuthenticator(t, hub, owner, 2*time.Minute)
	if _, err := hub.SignInWithPassword(ctx, hubapp.PasswordSignInInput{AuthRequest: at(3 * time.Minute), Email: owner.Email, Password: testPassword}); !errors.Is(err, hubapp.ErrHubAuthenticatorNeeded) {
		t.Fatalf("sign-in error = %v", err)
	}
	if _, err := hub.ResetHubUserAuthenticatorByEmail(ctx, "OWNER@example.test"); err != nil {
		t.Fatalf("reset: %v", err)
	}
	if _, err := hub.SignInWithPassword(ctx, hubapp.PasswordSignInInput{AuthRequest: at(4 * time.Minute), Email: owner.Email, Password: testPassword}); err != nil {
		t.Fatalf("sign-in after reset: %v", err)
	}
	if !hasEvent(users.Events(), "totp_reset") || !hasEvent(users.Events(), "totp_disabled") {
		t.Fatalf("audit = %v", eventNames(users.Events()))
	}
}

func TestLinkedIdentitySignsInOnlyItsAccount(t *testing.T) {
	hub, users := newAuthHub(t)
	ctx := context.Background()
	owner := setUpOwner(t, hub).User
	const issuer = "https://accounts.google.com"

	if _, err := hub.SignInWithIdentity(ctx, hubapp.IdentitySignInInput{AuthRequest: at(0), Issuer: issuer, Subject: "1234"}); !errors.Is(err, hubapp.ErrHubIdentityNotLinked) {
		t.Fatalf("unlinked identity error = %v", err)
	}
	if err := hub.LinkIdentity(ctx, hubapp.LinkIdentityInput{AuthRequest: at(0), UserID: owner.ID, Issuer: issuer, Subject: "1234"}); err != nil {
		t.Fatalf("link: %v", err)
	}
	if err := hub.LinkIdentity(ctx, hubapp.LinkIdentityInput{AuthRequest: at(0), UserID: owner.ID, Issuer: issuer, Subject: "5678"}); !errors.Is(err, hubapp.ErrHubIdentityConflict) {
		t.Fatalf("second link error = %v, want conflict", err)
	}
	if _, err := hub.SignInWithIdentity(ctx, hubapp.IdentitySignInInput{AuthRequest: at(0), Issuer: issuer, Subject: "12345"}); !errors.Is(err, hubapp.ErrHubIdentityNotLinked) {
		t.Fatalf("another subject error = %v", err)
	}
	result, err := hub.SignInWithIdentity(ctx, hubapp.IdentitySignInInput{AuthRequest: at(time.Minute), Issuer: issuer, Subject: "1234"})
	if err != nil {
		t.Fatalf("identity sign-in: %v", err)
	}
	if result.User.ID != owner.ID || result.Session.Method != domain.HubSessionMethodFederation {
		t.Fatalf("identity sign-in = %+v / %q", result.User, result.Session.Method)
	}
	if !hubapp.HubSessionReady(result.User, result.Session) {
		t.Fatal("a Google session counts as strong enough without the Aegrail authenticator")
	}

	removed, err := hub.UnlinkIdentity(ctx, result.User, at(time.Minute))
	if err != nil || !removed {
		t.Fatalf("unlink = %v, %v", removed, err)
	}
	if _, err := hub.SignInWithIdentity(ctx, hubapp.IdentitySignInInput{AuthRequest: at(2 * time.Minute), Issuer: issuer, Subject: "1234"}); !errors.Is(err, hubapp.ErrHubIdentityNotLinked) {
		t.Fatalf("unlinked identity sign-in error = %v", err)
	}
	if !hasEvent(users.Events(), "identity_linked") || !hasEvent(users.Events(), "federation_sign_in") || !hasEvent(users.Events(), "identity_unlinked") {
		t.Fatalf("audit = %v", eventNames(users.Events()))
	}
}

func TestDisabledAccountLosesItsSessionAndIdentitySignIn(t *testing.T) {
	hub, _ := newAuthHub(t)
	ctx := context.Background()
	owner := setUpOwner(t, hub)
	second, err := hub.CreateHubUser(ctx, hubapp.CreateHubUserInput{CanManageOwners: true, Email: "second@example.test", AccessLevel: "owner", Password: testPassword})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	const issuer = "https://accounts.google.com"
	if err := hub.LinkIdentity(ctx, hubapp.LinkIdentityInput{AuthRequest: at(0), UserID: owner.User.ID, Issuer: issuer, Subject: "42"}); err != nil {
		t.Fatalf("link: %v", err)
	}
	if _, err := hub.UpdateHubUser(ctx, hubapp.UpdateHubUserInput{CanManageOwners: true, UserID: string(owner.User.ID), AccessLevel: "owner", Status: "disabled"}); err != nil {
		t.Fatalf("disable owner: %v", err)
	}
	if _, _, ok, _ := hub.HubSessionUser(ctx, owner.Token, testStart); ok {
		t.Fatal("a disabled account's session still works")
	}
	if _, err := hub.SignInWithIdentity(ctx, hubapp.IdentitySignInInput{AuthRequest: at(0), Issuer: issuer, Subject: "42"}); !errors.Is(err, hubapp.ErrHubIdentityNotLinked) {
		t.Fatalf("disabled account identity sign-in error = %v", err)
	}
	if _, err := hub.UpdateHubUser(ctx, hubapp.UpdateHubUserInput{CanManageOwners: true, UserID: string(second.ID), AccessLevel: "owner", Status: "disabled"}); !errors.Is(err, hubapp.ErrHubLastOwner) {
		t.Fatalf("disabling the last owner error = %v", err)
	}
	if err := hub.DeleteHubUser(ctx, hubapp.DeleteHubUserInput{CanManageOwners: true, UserID: string(second.ID)}); !errors.Is(err, hubapp.ErrHubLastOwner) {
		t.Fatalf("deleting the last owner error = %v", err)
	}
}

func TestSignOutEndsTheSession(t *testing.T) {
	hub, users := newAuthHub(t)
	ctx := context.Background()
	result := setUpOwner(t, hub)
	if _, _, ok, err := hub.HubSessionUser(ctx, result.Token, testStart.Add(time.Minute)); err != nil || !ok {
		t.Fatalf("session = %v, %v", ok, err)
	}
	if _, _, ok, _ := hub.HubSessionUser(ctx, result.Token, testStart.Add(hubapp.HubSessionTTL+time.Second)); ok {
		t.Fatal("an expired session still works")
	}
	if err := hub.SignOut(ctx, result.Token, at(time.Minute)); err != nil {
		t.Fatalf("SignOut: %v", err)
	}
	if _, _, ok, _ := hub.HubSessionUser(ctx, result.Token, testStart.Add(time.Minute)); ok || len(users.Sessions()) != 0 {
		t.Fatal("the session survived sign-out")
	}
}

func TestAuthenticatorSeedsAreBoundToTheirAccount(t *testing.T) {
	hub, users := newAuthHub(t)
	ctx := context.Background()
	owner := setUpOwner(t, hub).User
	other, err := hub.CreateHubUser(ctx, hubapp.CreateHubUserInput{Email: "other@example.test", Password: testPassword})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	secret := enableAuthenticator(t, hub, owner, 0)
	sealed := users.TOTP(owner.ID).SecretCiphertext
	if strings.Contains(sealed, secret) || !strings.HasPrefix(sealed, "v3:") {
		t.Fatalf("stored seed %q is not sealed", sealed)
	}
	// The owner's sealed seed copied into another account's row must not open there.
	enabledAt := testStart
	users.SetTOTP(other.ID, domain.HubUserTOTP{SecretCiphertext: sealed, EnabledAt: &enabledAt})
	_, err = hub.SignInWithPassword(ctx, hubapp.PasswordSignInInput{
		AuthRequest: at(time.Minute), Email: "other@example.test", Password: testPassword, Code: totpCode(t, secret, testStart.Add(time.Minute)),
	})
	if err == nil {
		t.Fatal("a seed moved to another account opened")
	}
	for _, session := range users.Sessions() {
		if session.UserID == other.ID {
			t.Fatal("the moved seed started a session")
		}
	}
}

func TestProvisioningURINamesTheAccount(t *testing.T) {
	hub, _ := newAuthHub(t)
	owner := setUpOwner(t, hub).User
	setup, err := hub.BeginAuthenticator(context.Background(), owner, testStart)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(setup.URI)
	if err != nil || parsed.Query().Get("secret") != setup.Secret || parsed.Query().Get("issuer") != "Aegrail" {
		t.Fatalf("provisioning URI = %q", setup.URI)
	}
}

func hasEvent(events []domain.HubAuthEvent, name string) bool {
	for _, event := range events {
		if event.Event == name {
			return true
		}
	}
	return false
}

func eventNames(events []domain.HubAuthEvent) []string {
	names := make([]string, 0, len(events))
	for _, event := range events {
		names = append(names, event.Event)
	}
	return names
}
