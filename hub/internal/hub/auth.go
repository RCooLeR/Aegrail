package hub

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/RCooLeR/kit/webauth"
	"github.com/rcooler/aegrail/hub/internal/domain"
	"github.com/rcooler/aegrail/hub/internal/ports"
)

// Dashboard sign-in. kit webauth does the cryptography (argon2id, session tokens, TOTP); the Hub
// keeps the accounts, sessions, lockout, audit and the rules of who may sign in how.

const (
	HubSessionTTL            = 12 * time.Hour
	HubSessionTouchInterval  = time.Minute
	HubLoginLockoutThreshold = 10
	HubLoginLockoutDuration  = 15 * time.Minute
	HubPasswordMinLength     = 12

	// maxPasswordChecks bounds the argon2id verifications running at once: each holds 64 MiB.
	maxPasswordChecks = 2
	// passwordCheckWait is how long a sign-in waits for a free verification slot.
	passwordCheckWait = 10 * time.Second
)

var (
	ErrHubAuthRequired         = errors.New("authentication required")
	ErrHubAuthForbidden        = errors.New("insufficient access")
	ErrHubAuthBootstrapNeeded  = errors.New("hub user bootstrap required")
	ErrHubInvalidCredentials   = errors.New("invalid email or password")
	ErrHubAuthenticatorNeeded  = errors.New("authenticator code required")
	ErrHubInvalidCode          = errors.New("invalid authenticator code")
	ErrHubTooManyAttempts      = errors.New("too many sign-in attempts")
	ErrHubSetupDone            = errors.New("hub setup was already completed")
	ErrHubIdentityNotLinked    = errors.New("identity is not linked to an active account")
	ErrHubIdentityConflict     = ports.ErrHubIdentityConflict
	ErrHubOnlySignIn           = errors.New("single sign-on is the account's only sign-in")
	ErrHubAuthenticatorOn      = errors.New("authenticator already on")
	ErrHubNoAuthenticator      = errors.New("no authenticator")
	ErrHubAuthenticatorBlocked = errors.New("authenticator unavailable")
	ErrHubTOTPSetupExpired     = ports.ErrHubTOTPSetupExpired
)

// SignInResult is a fresh session: the cookie token is returned once, only its digest is stored.
type SignInResult struct {
	User      domain.HubUser
	Session   domain.HubUserSession
	Token     string
	ExpiresAt time.Time
}

// AuthRequest is where a sign-in request came from, for the audit.
type AuthRequest struct {
	Now       time.Time
	RemoteIP  string
	UserAgent string
}

func (r AuthRequest) now() time.Time {
	if r.Now.IsZero() {
		return time.Now().UTC()
	}
	return r.Now.UTC()
}

type PasswordSignInInput struct {
	AuthRequest
	Email    string
	Password string
	Code     string
}

type IdentitySignInInput struct {
	AuthRequest
	Issuer  string
	Subject string
}

type SetUpFirstOwnerInput struct {
	AuthRequest
	Email       string
	DisplayName string
	Password    string
}

func (h *Hub) HubUsersConfigured() bool {
	return h != nil && h.users != nil
}

func (h *Hub) CountHubUsers(ctx context.Context) (int, error) {
	if h.users == nil {
		return 0, nil
	}
	return h.users.CountHubUsers(ctx)
}

// HubUsersExist reports whether any account exists. Once true it is cached: the last owner cannot
// be removed, so accounts never disappear while the Hub runs.
func (h *Hub) HubUsersExist(ctx context.Context) (bool, error) {
	if h == nil || h.users == nil {
		return false, nil
	}
	h.usersExistMu.RLock()
	if h.usersExist {
		h.usersExistMu.RUnlock()
		return true, nil
	}
	h.usersExistMu.RUnlock()
	count, err := h.users.CountHubUsers(ctx)
	if err != nil {
		return false, err
	}
	if count > 0 {
		h.markHubUsersExist()
		return true, nil
	}
	return false, nil
}

func (h *Hub) markHubUsersExist() {
	h.usersExistMu.Lock()
	h.usersExist = true
	h.usersExistMu.Unlock()
}

func (h *Hub) markHubUsersUnknown() {
	h.usersExistMu.Lock()
	h.usersExist = false
	h.usersExistMu.Unlock()
}

// SetUpFirstOwner creates the first account, an active owner who must turn an authenticator on,
// and signs it in. It works only while no account exists; afterwards ErrHubSetupDone.
func (h *Hub) SetUpFirstOwner(ctx context.Context, input SetUpFirstOwnerInput) (SignInResult, error) {
	if h.users == nil {
		return SignInResult{}, errors.New("hub user repository is not configured")
	}
	if exists, err := h.HubUsersExist(ctx); err != nil {
		return SignInResult{}, err
	} else if exists {
		return SignInResult{}, ErrHubSetupDone
	}
	email, err := normalizeHubUserEmail(input.Email)
	if err != nil {
		return SignInResult{}, err
	}
	now := input.now()
	passwordHash, err := h.hashHubPassword(ctx, input.Password)
	if err != nil {
		return SignInResult{}, err
	}
	user, created, err := h.users.CreateFirstHubUser(ctx, domain.HubUser{
		Email:             email,
		DisplayName:       strings.TrimSpace(input.DisplayName),
		AccessLevel:       "owner",
		Status:            "active",
		PasswordHash:      passwordHash,
		PasswordSetAt:     &now,
		TwoFactorRequired: true,
	})
	if err != nil {
		return SignInResult{}, err
	}
	if !created {
		h.markHubUsersExist()
		return SignInResult{}, ErrHubSetupDone
	}
	h.markHubUsersExist()
	if err := h.recordHubAuthEvent(ctx, user.ID, email, "setup_completed", input.AuthRequest); err != nil {
		return SignInResult{}, err
	}
	return h.startHubSession(ctx, user, domain.HubSessionMethodPassword, input.AuthRequest)
}

// SignInWithPassword checks the password and, when the account has an authenticator, the code.
// Every failure the caller shows is ErrHubInvalidCredentials, ErrHubAuthenticatorNeeded,
// ErrHubInvalidCode or ErrHubTooManyAttempts; an unknown email costs the same argon2id work.
func (h *Hub) SignInWithPassword(ctx context.Context, input PasswordSignInInput) (SignInResult, error) {
	if h.users == nil {
		return SignInResult{}, errors.New("hub user repository is not configured")
	}
	now := input.now()
	email, err := normalizeHubUserEmail(input.Email)
	if err != nil {
		_ = h.burnPasswordCheck(ctx, input.Password)
		return SignInResult{}, ErrHubInvalidCredentials
	}
	user, err := h.checkHubPassword(ctx, email, input.Password, input.AuthRequest)
	if err != nil {
		return SignInResult{}, err
	}
	if user.TOTPEnabled() {
		code := normalizeTOTPCode(input.Code)
		if code == "" {
			return SignInResult{}, ErrHubAuthenticatorNeeded
		}
		ok, err := h.acceptHubTOTPCode(ctx, user.ID, code, now)
		if err != nil {
			return SignInResult{}, err
		}
		if !ok {
			if err := h.registerHubLoginFailure(ctx, user, "totp_failure", input.AuthRequest); err != nil {
				return SignInResult{}, err
			}
			return SignInResult{}, ErrHubInvalidCode
		}
	}
	if err := h.users.RecordHubLogin(ctx, user.ID, now); err != nil {
		return SignInResult{}, err
	}
	if err := h.recordHubAuthEvent(ctx, user.ID, user.Email, "login_success", input.AuthRequest); err != nil {
		return SignInResult{}, err
	}
	return h.startHubSession(ctx, user, domain.HubSessionMethodPassword, input.AuthRequest)
}

// SignInWithIdentity starts a session for the active account linked to the exact issuer and
// subject. An unlinked identity gets ErrHubIdentityNotLinked; an email address links nothing.
func (h *Hub) SignInWithIdentity(ctx context.Context, input IdentitySignInInput) (SignInResult, error) {
	if h.users == nil {
		return SignInResult{}, errors.New("hub user repository is not configured")
	}
	user, ok, err := h.users.FindHubUserByIdentity(ctx, input.Issuer, input.Subject)
	if err != nil {
		return SignInResult{}, err
	}
	if !ok || user.Status != "active" {
		if err := h.recordHubAuthEvent(ctx, user.ID, user.Email, "federation_failure", input.AuthRequest); err != nil {
			return SignInResult{}, err
		}
		return SignInResult{}, ErrHubIdentityNotLinked
	}
	if err := h.users.RecordHubLogin(ctx, user.ID, input.now()); err != nil {
		return SignInResult{}, err
	}
	if err := h.recordHubAuthEvent(ctx, user.ID, user.Email, "federation_sign_in", input.AuthRequest); err != nil {
		return SignInResult{}, err
	}
	return h.startHubSession(ctx, user, domain.HubSessionMethodFederation, input.AuthRequest)
}

// checkHubPassword verifies the account's password within the lockout and the verification
// limit. It is the only path that runs argon2id against a stored hash.
func (h *Hub) checkHubPassword(ctx context.Context, email string, password string, request AuthRequest) (domain.HubUser, error) {
	now := request.now()
	user, ok, err := h.users.FindHubUserByEmail(ctx, email)
	if err != nil {
		return domain.HubUser{}, err
	}
	if !ok {
		if err := h.burnPasswordCheck(ctx, password); err != nil {
			return domain.HubUser{}, err
		}
		if err := h.recordHubAuthEvent(ctx, "", email, "login_failure", request); err != nil {
			return domain.HubUser{}, err
		}
		return domain.HubUser{}, ErrHubInvalidCredentials
	}
	if user.LockedUntil != nil && user.LockedUntil.After(now) {
		if err := h.recordHubAuthEvent(ctx, user.ID, email, "login_failure", request); err != nil {
			return domain.HubUser{}, err
		}
		return domain.HubUser{}, ErrHubInvalidCredentials
	}
	matched := false
	if user.Status == "active" && user.HasPassword() {
		matched, err = h.verifyHubPassword(ctx, password, user.PasswordHash)
		if err != nil {
			return domain.HubUser{}, err
		}
	} else if err := h.burnPasswordCheck(ctx, password); err != nil {
		return domain.HubUser{}, err
	}
	if !matched {
		if err := h.registerHubLoginFailure(ctx, user, "login_failure", request); err != nil {
			return domain.HubUser{}, err
		}
		return domain.HubUser{}, ErrHubInvalidCredentials
	}
	return user, nil
}

func (h *Hub) registerHubLoginFailure(ctx context.Context, user domain.HubUser, event string, request AuthRequest) error {
	_, locked, err := h.users.RegisterHubLoginFailure(ctx, user.ID, request.now(), HubLoginLockoutThreshold, HubLoginLockoutDuration)
	if err != nil {
		return err
	}
	if err := h.recordHubAuthEvent(ctx, user.ID, user.Email, event, request); err != nil {
		return err
	}
	if locked {
		return h.recordHubAuthEvent(ctx, user.ID, user.Email, "lockout", request)
	}
	return nil
}

func (h *Hub) recordHubAuthEvent(ctx context.Context, userID domain.ID, email string, event string, request AuthRequest) error {
	if h == nil || h.users == nil {
		return nil
	}
	return h.users.SaveHubAuthEvent(ctx, domain.HubAuthEvent{
		UserID:          userID,
		EmailNormalized: strings.ToLower(strings.TrimSpace(email)),
		Event:           event,
		RemoteIP:        strings.TrimSpace(request.RemoteIP),
		UserAgent:       strings.TrimSpace(request.UserAgent),
		CreatedAt:       request.now(),
	})
}

func (h *Hub) startHubSession(ctx context.Context, user domain.HubUser, method string, request AuthRequest) (SignInResult, error) {
	token, tokenHash, err := webauth.NewToken()
	if err != nil {
		return SignInResult{}, err
	}
	now := request.now()
	session := domain.HubUserSession{
		UserID:     user.ID,
		TokenHash:  tokenHash,
		Method:     method,
		ExpiresAt:  now.Add(HubSessionTTL),
		CreatedAt:  now,
		LastSeenAt: now,
	}
	if err := h.users.CreateHubUserSession(ctx, session); err != nil {
		return SignInResult{}, err
	}
	user.LastLoginAt = &now
	return SignInResult{User: user, Session: session, Token: token, ExpiresAt: session.ExpiresAt}, nil
}

// HubSessionUser returns the active account and session of a cookie token.
func (h *Hub) HubSessionUser(ctx context.Context, token string, now time.Time) (domain.HubUser, domain.HubUserSession, bool, error) {
	if h.users == nil {
		return domain.HubUser{}, domain.HubUserSession{}, false, nil
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return domain.HubUser{}, domain.HubUserSession{}, false, nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()
	tokenHash := webauth.HashToken(token)
	user, session, ok, err := h.users.FindHubUserBySessionTokenHash(ctx, tokenHash, now)
	if err != nil || !ok {
		return domain.HubUser{}, domain.HubUserSession{}, false, err
	}
	if user.Status != "active" {
		return domain.HubUser{}, domain.HubUserSession{}, false, nil
	}
	if session.LastSeenAt.IsZero() || now.Sub(session.LastSeenAt.UTC()) >= HubSessionTouchInterval {
		if err := h.users.TouchHubUserSession(ctx, tokenHash, now); err != nil {
			return domain.HubUser{}, domain.HubUserSession{}, false, err
		}
	}
	return user, session, true, nil
}

// HubSessionReady reports whether a session may use the dashboard. An account that requires a
// second factor and has no authenticator yet may only turn one on, unless the session came through
// a linked identity: the Google account's own sign-in counts as strong enough.
func HubSessionReady(user domain.HubUser, session domain.HubUserSession) bool {
	return !user.TwoFactorRequired || user.TOTPEnabled() || session.Method == domain.HubSessionMethodFederation
}

// SignOut ends the session of a cookie token.
func (h *Hub) SignOut(ctx context.Context, token string, request AuthRequest) error {
	if h.users == nil {
		return nil
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return nil
	}
	tokenHash := webauth.HashToken(token)
	user, _, ok, err := h.users.FindHubUserBySessionTokenHash(ctx, tokenHash, request.now())
	if err != nil {
		return err
	}
	if err := h.users.DeleteHubUserSession(ctx, tokenHash); err != nil {
		return err
	}
	if !ok {
		return nil
	}
	return h.recordHubAuthEvent(ctx, user.ID, user.Email, "logout", request)
}

// EndHubSession ends the session with this digest, if any: the session a browser had before it
// signed in again through its identity.
func (h *Hub) EndHubSession(ctx context.Context, tokenHash []byte) error {
	if h.users == nil || len(tokenHash) == 0 {
		return nil
	}
	return h.users.DeleteHubUserSession(ctx, tokenHash)
}

// SessionUserByHash returns the active account of a session digest, for a callback that carried
// the digest of the session that started it.
func (h *Hub) SessionUserByHash(ctx context.Context, tokenHash []byte, now time.Time) (domain.HubUser, bool, error) {
	if h.users == nil || len(tokenHash) == 0 {
		return domain.HubUser{}, false, nil
	}
	user, _, ok, err := h.users.FindHubUserBySessionTokenHash(ctx, tokenHash, now.UTC())
	if err != nil || !ok || user.Status != "active" {
		return domain.HubUser{}, false, err
	}
	return user, true, nil
}

func HubUserHasAccess(user domain.HubUser, minimum string) bool {
	return hubAccessRank(user.AccessLevel) >= hubAccessRank(minimum)
}

func hubAccessRank(level string) int {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "owner":
		return 4
	case "admin":
		return 3
	case "operator":
		return 2
	case "viewer", "":
		return 1
	default:
		return 0
	}
}

// hashHubPassword returns the argon2id hash of a new password of at least HubPasswordMinLength.
func (h *Hub) hashHubPassword(ctx context.Context, password string) (string, error) {
	if len([]rune(strings.TrimSpace(password))) < HubPasswordMinLength {
		return "", errors.New("password must be at least 12 characters")
	}
	if err := h.acquirePasswordCheck(ctx); err != nil {
		return "", err
	}
	defer h.releasePasswordCheck()
	return webauth.HashPassword(password)
}

func (h *Hub) verifyHubPassword(ctx context.Context, password string, encodedHash string) (bool, error) {
	if err := h.acquirePasswordCheck(ctx); err != nil {
		return false, err
	}
	defer h.releasePasswordCheck()
	ok, err := webauth.VerifyPassword(password, encodedHash)
	if errors.Is(err, webauth.ErrInvalidHash) {
		// A stored hash this code cannot read signs nobody in; it is not a server failure.
		return false, nil
	}
	return ok, err
}

// burnPasswordCheck does the work of a verification for a request that has no hash to check, so
// the answer time does not tell which emails exist.
func (h *Hub) burnPasswordCheck(ctx context.Context, password string) error {
	h.dummyHashOnce.Do(func() {
		h.dummyHash, h.dummyHashErr = webauth.HashPassword("aegrail-unknown-account")
	})
	if h.dummyHashErr != nil {
		return h.dummyHashErr
	}
	_, err := h.verifyHubPassword(ctx, password, h.dummyHash)
	return err
}

func (h *Hub) acquirePasswordCheck(ctx context.Context) error {
	timer := time.NewTimer(passwordCheckWait)
	defer timer.Stop()
	select {
	case h.passwordChecks <- struct{}{}:
		return nil
	case <-timer.C:
		return ErrHubTooManyAttempts
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (h *Hub) releasePasswordCheck() {
	<-h.passwordChecks
}
