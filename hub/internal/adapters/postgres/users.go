package postgres

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rcooler/aegrail/hub/internal/domain"
	"github.com/rcooler/aegrail/hub/internal/ports"
)

type HubUserRepository struct {
	pool *pgxpool.Pool
}

const (
	hubUsersOwnershipLockID = int64(6515147730019150002)
	hubUsersFirstUserLockID = int64(6515147730019150001)
)

func NewHubUserRepository(pool *pgxpool.Pool) *HubUserRepository {
	return &HubUserRepository{pool: pool}
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// hubUserColumns selects a user row named table, with the authenticator and identity state the
// sign-in screens need.
func hubUserColumns(table string) string {
	return table + `.id::text, ` + table + `.email, ` + table + `.display_name, ` + table + `.access_level, ` +
		table + `.status, ` + table + `.password_hash, ` + table + `.password_set_at, ` + table + `.two_factor_required, ` +
		`(SELECT t.enabled_at FROM hub_user_totp t WHERE t.user_id = ` + table + `.id), ` +
		`EXISTS (SELECT 1 FROM hub_user_identities i WHERE i.user_id = ` + table + `.id), ` +
		table + `.last_login_at, ` + table + `.failed_login_attempts, ` + table + `.locked_until, ` +
		table + `.created_at, ` + table + `.updated_at`
}

var hubUserSelect = `SELECT ` + hubUserColumns("u") + ` FROM hub_users u`

const hubUserInsert = `
	INSERT INTO hub_users (email, display_name, access_level, status, password_hash, password_set_at, two_factor_required)
	VALUES ($1, $2, $3, $4, $5, $6, $7)
`

func (r *HubUserRepository) CreateHubUser(ctx context.Context, user domain.HubUser) (domain.HubUser, error) {
	saved, err := scanHubUser(r.pool.QueryRow(ctx, hubUserInsert+` RETURNING `+hubUserColumns("hub_users"),
		user.Email, user.DisplayName, user.AccessLevel, user.Status, user.PasswordHash, user.PasswordSetAt, user.TwoFactorRequired))
	if isUniqueViolation(err) {
		return domain.HubUser{}, ports.ErrHubUserExists
	}
	return saved, err
}

func (r *HubUserRepository) CreateFirstHubUser(ctx context.Context, user domain.HubUser) (domain.HubUser, bool, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return domain.HubUser{}, false, err
	}
	defer tx.Rollback(ctx)

	// The lock orders concurrent first visits: the second one sees the first user and stops.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, hubUsersFirstUserLockID); err != nil {
		return domain.HubUser{}, false, err
	}
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM hub_users)`).Scan(&exists); err != nil {
		return domain.HubUser{}, false, err
	}
	if exists {
		return domain.HubUser{}, false, tx.Commit(ctx)
	}
	saved, err := scanHubUser(tx.QueryRow(ctx, hubUserInsert+` RETURNING `+hubUserColumns("hub_users"),
		user.Email, user.DisplayName, user.AccessLevel, user.Status, user.PasswordHash, user.PasswordSetAt, user.TwoFactorRequired))
	if err != nil {
		return domain.HubUser{}, false, err
	}
	// Browsers that subscribed to push before the auth reset belong to the first owner again, so
	// they can be turned off from the dashboard.
	if _, err := tx.Exec(ctx, `UPDATE hub_push_subscriptions SET user_id = $1 WHERE user_id IS NULL`, saved.ID); err != nil {
		return domain.HubUser{}, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return domain.HubUser{}, false, err
	}
	return saved, true, nil
}

func (r *HubUserRepository) ListHubUsers(ctx context.Context) ([]domain.HubUser, error) {
	rows, err := r.pool.Query(ctx, hubUserSelect+`
		ORDER BY
			CASE u.access_level
				WHEN 'owner' THEN 1
				WHEN 'admin' THEN 2
				WHEN 'operator' THEN 3
				ELSE 4
			END,
			u.email
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var users []domain.HubUser
	for rows.Next() {
		user, err := scanHubUser(rows)
		if err != nil {
			return nil, err
		}
		users = append(users, user)
	}
	return users, rows.Err()
}

func (r *HubUserRepository) CountHubUsers(ctx context.Context) (int, error) {
	var count int
	err := r.pool.QueryRow(ctx, `SELECT count(*) FROM hub_users`).Scan(&count)
	return count, err
}

func (r *HubUserRepository) FindHubUserByEmail(ctx context.Context, email string) (domain.HubUser, bool, error) {
	return findHubUser(r.pool.QueryRow(ctx, hubUserSelect+` WHERE lower(u.email) = lower($1)`, email))
}

func (r *HubUserRepository) FindHubUserByID(ctx context.Context, userID domain.ID) (domain.HubUser, bool, error) {
	return findHubUser(r.pool.QueryRow(ctx, hubUserSelect+` WHERE u.id = $1`, userID))
}

func findHubUser(row pgx.Row) (domain.HubUser, bool, error) {
	user, err := scanHubUser(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.HubUser{}, false, nil
	}
	if err != nil {
		return domain.HubUser{}, false, err
	}
	return user, true, nil
}

func (r *HubUserRepository) UpdateHubUser(ctx context.Context, userID domain.ID, update domain.HubUserUpdate, canManageOwners bool) (domain.HubUser, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return domain.HubUser{}, err
	}
	defer tx.Rollback(ctx)

	if err := lockHubUsersOwnership(ctx, tx); err != nil {
		return domain.HubUser{}, err
	}
	current, err := scanHubUser(tx.QueryRow(ctx, hubUserSelect+` WHERE u.id = $1 FOR UPDATE OF u`, userID))
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.HubUser{}, ports.ErrHubNotFound
	}
	if err != nil {
		return domain.HubUser{}, err
	}
	if !canManageOwners && (current.AccessLevel == "owner" || update.AccessLevel == "owner") {
		return domain.HubUser{}, ports.ErrHubOwnerRequired
	}
	if hubUserIsActiveOwner(current.AccessLevel, current.Status) && !hubUserIsActiveOwner(update.AccessLevel, update.Status) {
		ok, err := txHasAnotherActiveOwner(ctx, tx, userID)
		if err != nil {
			return domain.HubUser{}, err
		}
		if !ok {
			return domain.HubUser{}, ports.ErrHubLastOwner
		}
	}
	updated, err := scanHubUser(tx.QueryRow(ctx, `
		UPDATE hub_users
		SET display_name = $2,
			access_level = $3,
			status = $4,
			two_factor_required = $5,
			updated_at = now()
		WHERE id = $1
		RETURNING `+hubUserColumns("hub_users"),
		userID, update.DisplayName, update.AccessLevel, update.Status, update.TwoFactorRequired))
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.HubUser{}, ports.ErrHubNotFound
	}
	if err != nil {
		return domain.HubUser{}, err
	}
	if update.Status != "active" {
		// A disabled account keeps no session.
		if _, err := tx.Exec(ctx, `DELETE FROM hub_user_sessions WHERE user_id = $1`, userID); err != nil {
			return domain.HubUser{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return domain.HubUser{}, err
	}
	return updated, nil
}

func (r *HubUserRepository) DeleteHubUser(ctx context.Context, userID domain.ID, canManageOwners bool) (int, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)

	if err := lockHubUsersOwnership(ctx, tx); err != nil {
		return 0, err
	}
	var accessLevel, status string
	err = tx.QueryRow(ctx, `SELECT access_level, status FROM hub_users WHERE id = $1 FOR UPDATE`, userID).Scan(&accessLevel, &status)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ports.ErrHubNotFound
	}
	if err != nil {
		return 0, err
	}
	if !canManageOwners && accessLevel == "owner" {
		return 0, ports.ErrHubOwnerRequired
	}
	if hubUserIsActiveOwner(accessLevel, status) {
		ok, err := txHasAnotherActiveOwner(ctx, tx, userID)
		if err != nil {
			return 0, err
		}
		if !ok {
			return 0, ports.ErrHubLastOwner
		}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM hub_users WHERE id = $1`, userID); err != nil {
		return 0, err
	}
	var remaining int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM hub_users`).Scan(&remaining); err != nil {
		return 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return remaining, nil
}

type hubUsersTx interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func lockHubUsersOwnership(ctx context.Context, tx hubUsersTx) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, hubUsersOwnershipLockID)
	return err
}

func txHasAnotherActiveOwner(ctx context.Context, tx hubUsersTx, excludedUserID domain.ID) (bool, error) {
	var exists bool
	err := tx.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM hub_users WHERE id <> $1 AND access_level = 'owner' AND status = 'active'
		)
	`, excludedUserID).Scan(&exists)
	return exists, err
}

func hubUserIsActiveOwner(accessLevel string, status string) bool {
	return strings.EqualFold(strings.TrimSpace(accessLevel), "owner") &&
		strings.EqualFold(strings.TrimSpace(status), "active")
}

func (r *HubUserRepository) RegisterHubLoginFailure(ctx context.Context, userID domain.ID, now time.Time, threshold int, lockDuration time.Duration) (domain.HubUser, bool, error) {
	if threshold <= 0 {
		threshold = 10
	}
	if lockDuration <= 0 {
		lockDuration = 15 * time.Minute
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var user domain.HubUser
	var locked bool
	err := r.pool.QueryRow(ctx, `
		UPDATE hub_users
		SET failed_login_attempts = failed_login_attempts + 1,
			locked_until = CASE
				WHEN failed_login_attempts + 1 >= $3 THEN greatest(coalesce(locked_until, '-infinity'::timestamptz), $2::timestamptz + $4::interval)
				ELSE locked_until
			END,
			updated_at = now()
		WHERE id = $1
		RETURNING `+hubUserColumns("hub_users")+`,
			(failed_login_attempts >= $3 AND locked_until IS NOT NULL AND locked_until > $2::timestamptz)
	`, userID, now.UTC(), threshold, lockDuration).Scan(hubUserScanDest(&user, &locked)...)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.HubUser{}, false, ports.ErrHubNotFound
	}
	return user, locked, err
}

func (r *HubUserRepository) RecordHubLogin(ctx context.Context, userID domain.ID, at time.Time) error {
	_, err := r.pool.Exec(ctx, `
		UPDATE hub_users
		SET failed_login_attempts = 0,
			locked_until = NULL,
			last_login_at = $2,
			updated_at = now()
		WHERE id = $1
	`, userID, at.UTC())
	return err
}

func (r *HubUserRepository) SaveHubAuthEvent(ctx context.Context, event domain.HubAuthEvent) error {
	if event.CreatedAt.IsZero() {
		event.CreatedAt = time.Now().UTC()
	}
	const query = `
		INSERT INTO hub_auth_events (user_id, email_normalized, event, remote_ip, user_agent, created_at)
		VALUES (nullif($1::text, '')::uuid, $2, $3, nullif($4, '')::inet, $5, $6)
	`
	_, err := r.pool.Exec(ctx, query, string(event.UserID), event.EmailNormalized, event.Event, event.RemoteIP, event.UserAgent, event.CreatedAt.UTC())
	return err
}

func (r *HubUserRepository) ListHubAuthEvents(ctx context.Context, email string, since time.Time, limit int) ([]domain.HubAuthEvent, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	if since.IsZero() {
		since = time.Now().UTC().Add(-24 * time.Hour)
	}
	email = strings.TrimSpace(strings.ToLower(email))
	const baseQuery = `
		SELECT id::text, coalesce(user_id::text, ''), email_normalized, event, coalesce(remote_ip::text, ''), user_agent, created_at
		FROM hub_auth_events
		WHERE created_at >= $1
	`
	query := baseQuery + `
		ORDER BY created_at DESC
		LIMIT $2
	`
	args := []any{since.UTC(), limit}
	if email != "" {
		query = baseQuery + `
			AND lower(email_normalized) = lower($2)
			ORDER BY created_at DESC
			LIMIT $3
		`
		args = []any{since.UTC(), email, limit}
	}
	rows, err := r.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var events []domain.HubAuthEvent
	for rows.Next() {
		var event domain.HubAuthEvent
		if err := rows.Scan(&event.ID, &event.UserID, &event.EmailNormalized, &event.Event, &event.RemoteIP, &event.UserAgent, &event.CreatedAt); err != nil {
			return nil, err
		}
		events = append(events, event)
	}
	return events, rows.Err()
}

func (r *HubUserRepository) CreateHubUserSession(ctx context.Context, session domain.HubUserSession) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, `DELETE FROM hub_user_sessions WHERE user_id = $1 AND expires_at <= $2`, session.UserID, session.CreatedAt); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO hub_user_sessions (user_id, token_hash, method, expires_at, created_at, last_seen_at)
		VALUES ($1, $2, $3, $4, $5, $6)
	`, session.UserID, session.TokenHash, session.Method, session.ExpiresAt, session.CreatedAt, session.LastSeenAt); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (r *HubUserRepository) FindHubUserBySessionTokenHash(ctx context.Context, tokenHash []byte, now time.Time) (domain.HubUser, domain.HubUserSession, bool, error) {
	var user domain.HubUser
	var session domain.HubUserSession
	err := r.pool.QueryRow(ctx, `
		SELECT `+hubUserColumns("u")+`,
			s.id::text, s.user_id::text, s.token_hash, s.method, s.expires_at, s.created_at, s.last_seen_at
		FROM hub_user_sessions s
		JOIN hub_users u ON u.id = s.user_id
		WHERE s.token_hash = $1 AND s.expires_at > $2
	`, tokenHash, now).Scan(hubUserScanDest(&user,
		&session.ID, &session.UserID, &session.TokenHash, &session.Method, &session.ExpiresAt, &session.CreatedAt, &session.LastSeenAt)...)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.HubUser{}, domain.HubUserSession{}, false, nil
	}
	if err != nil {
		return domain.HubUser{}, domain.HubUserSession{}, false, err
	}
	return user, session, true, nil
}

func (r *HubUserRepository) TouchHubUserSession(ctx context.Context, tokenHash []byte, seenAt time.Time) error {
	_, err := r.pool.Exec(ctx, `UPDATE hub_user_sessions SET last_seen_at = $2 WHERE token_hash = $1`, tokenHash, seenAt)
	return err
}

func (r *HubUserRepository) DeleteHubUserSession(ctx context.Context, tokenHash []byte) error {
	_, err := r.pool.Exec(ctx, `DELETE FROM hub_user_sessions WHERE token_hash = $1`, tokenHash)
	return err
}

func (r *HubUserRepository) DeleteHubUserSessions(ctx context.Context, userID domain.ID) error {
	_, err := r.pool.Exec(ctx, `DELETE FROM hub_user_sessions WHERE user_id = $1`, userID)
	return err
}

func (r *HubUserRepository) FindHubUserTOTP(ctx context.Context, userID domain.ID) (domain.HubUserTOTP, error) {
	var totp domain.HubUserTOTP
	err := r.pool.QueryRow(ctx, `
		SELECT secret_ciphertext, enabled_at, last_counter, pending_secret_ciphertext, pending_token_hash, pending_until
		FROM hub_user_totp
		WHERE user_id = $1
	`, userID).Scan(&totp.SecretCiphertext, &totp.EnabledAt, &totp.LastCounter, &totp.PendingSecretCiphertext, &totp.PendingTokenHash, &totp.PendingUntil)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.HubUserTOTP{}, nil
	}
	return totp, err
}

func (r *HubUserRepository) SetPendingHubUserTOTP(ctx context.Context, userID domain.ID, sealed string, tokenHash []byte, until time.Time) error {
	_, err := r.pool.Exec(ctx, `
		INSERT INTO hub_user_totp (user_id, pending_secret_ciphertext, pending_token_hash, pending_until)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (user_id) DO UPDATE
		SET pending_secret_ciphertext = EXCLUDED.pending_secret_ciphertext,
			pending_token_hash = EXCLUDED.pending_token_hash,
			pending_until = EXCLUDED.pending_until,
			updated_at = now()
	`, userID, sealed, tokenHash, until.UTC())
	return err
}

func (r *HubUserRepository) EnableHubUserTOTP(ctx context.Context, userID domain.ID, tokenHash []byte, step int64, now time.Time) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	tag, err := tx.Exec(ctx, `
		UPDATE hub_user_totp
		SET secret_ciphertext = pending_secret_ciphertext,
			enabled_at = $4,
			last_counter = $3,
			pending_secret_ciphertext = '',
			pending_token_hash = NULL,
			pending_until = NULL,
			updated_at = now()
		WHERE user_id = $1
			AND secret_ciphertext = ''
			AND pending_token_hash = $2
			AND pending_until > $4
	`, userID, tokenHash, step, now.UTC())
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ports.ErrHubTOTPSetupExpired
	}
	if _, err := tx.Exec(ctx, `DELETE FROM hub_user_sessions WHERE user_id = $1`, userID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (r *HubUserRepository) AcceptHubUserTOTPStep(ctx context.Context, userID domain.ID, step int64) (bool, error) {
	tag, err := r.pool.Exec(ctx, `
		UPDATE hub_user_totp
		SET last_counter = $2, updated_at = now()
		WHERE user_id = $1
			AND secret_ciphertext <> ''
			AND (last_counter IS NULL OR last_counter < $2)
	`, userID, step)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (r *HubUserRepository) DisableHubUserTOTP(ctx context.Context, userID domain.ID, canManageOwners bool) error {
	// Lock the account through the delete so a concurrent promotion cannot
	// turn an administrator's reset into an owner reset.
	var allowed bool
	err := r.pool.QueryRow(ctx, `
		WITH target AS (
			SELECT id FROM hub_users WHERE id=$1 AND ($2 OR access_level <> 'owner') FOR UPDATE
		), removed AS (
			DELETE FROM hub_user_totp WHERE user_id IN (SELECT id FROM target)
		)
		SELECT EXISTS (SELECT 1 FROM target)`, userID, canManageOwners).Scan(&allowed)
	if err == nil && !allowed {
		return ports.ErrHubOwnerRequired
	}
	return err
}

func (r *HubUserRepository) FindHubUserIdentity(ctx context.Context, userID domain.ID) (domain.HubUserIdentity, bool, error) {
	var identity domain.HubUserIdentity
	err := r.pool.QueryRow(ctx, `
		SELECT user_id::text, issuer, subject, linked_by, linked_at FROM hub_user_identities WHERE user_id = $1
	`, userID).Scan(&identity.UserID, &identity.Issuer, &identity.Subject, &identity.LinkedBy, &identity.LinkedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.HubUserIdentity{}, false, nil
	}
	if err != nil {
		return domain.HubUserIdentity{}, false, err
	}
	return identity, true, nil
}

func (r *HubUserRepository) FindHubUserByIdentity(ctx context.Context, issuer string, subject string) (domain.HubUser, bool, error) {
	return findHubUser(r.pool.QueryRow(ctx, hubUserSelect+`
		JOIN hub_user_identities link ON link.user_id = u.id
		WHERE link.issuer = $1 AND link.subject = $2
	`, issuer, subject))
}

func (r *HubUserRepository) LinkHubUserIdentity(ctx context.Context, identity domain.HubUserIdentity) error {
	_, err := r.pool.Exec(ctx, `
		INSERT INTO hub_user_identities (user_id, issuer, subject, linked_by, linked_at)
		VALUES ($1, $2, $3, $4, $5)
	`, identity.UserID, identity.Issuer, identity.Subject, identity.LinkedBy, identity.LinkedAt.UTC())
	if isUniqueViolation(err) {
		return ports.ErrHubIdentityConflict
	}
	return err
}

func (r *HubUserRepository) UnlinkHubUserIdentity(ctx context.Context, userID domain.ID) (bool, error) {
	tag, err := r.pool.Exec(ctx, `DELETE FROM hub_user_identities WHERE user_id = $1`, userID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func scanHubUser(row pgx.Row) (domain.HubUser, error) {
	var user domain.HubUser
	err := row.Scan(hubUserScanDest(&user)...)
	return user, err
}

func hubUserScanDest(user *domain.HubUser, extra ...any) []any {
	dest := []any{
		&user.ID,
		&user.Email,
		&user.DisplayName,
		&user.AccessLevel,
		&user.Status,
		&user.PasswordHash,
		&user.PasswordSetAt,
		&user.TwoFactorRequired,
		&user.TOTPEnabledAt,
		&user.IdentityLinked,
		&user.LastLoginAt,
		&user.FailedLoginAttempts,
		&user.LockedUntil,
		&user.CreatedAt,
		&user.UpdatedAt,
	}
	return append(dest, extra...)
}
