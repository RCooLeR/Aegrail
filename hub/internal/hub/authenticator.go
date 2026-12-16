package hub

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/RCooLeR/kit/webauth"
	"github.com/rcooler/aegrail/hub/internal/domain"
)

// The authenticator app (TOTP) of an account, on the shared sign-in API: turned on with the
// password, a setup token and a first code, turned off with the password and a current code, or by
// an administrator for a lost phone. There are no recovery codes.

const (
	// HubTOTPIssuer names the Hub in authenticator apps.
	HubTOTPIssuer = "Aegrail"
	// hubTOTPSetupLifetime is how long a shown seed waits for its first code.
	hubTOTPSetupLifetime = 10 * time.Minute
	hubTOTPSealVersion   = "v3"
	hubTOTPSealInfo      = "aegrail.hub.totp.v3"
)

// AuthenticatorStatus is the authenticator state the security panel shows.
type AuthenticatorStatus struct {
	Enabled bool
	// Available says it can be turned on: the Hub has its user secret and the account a password.
	Available bool
}

// AuthenticatorSetup is a new seed, shown once, and the token that confirms it.
type AuthenticatorSetup struct {
	Secret     string
	URI        string
	SetupToken string
}

type EnableAuthenticatorInput struct {
	AuthRequest
	Password   string
	SetupToken string
	Code       string
}

type DisableAuthenticatorInput struct {
	AuthRequest
	Password string
	Code     string
}

func (h *Hub) AuthenticatorStatus(ctx context.Context, user domain.HubUser) (AuthenticatorStatus, error) {
	if h.users == nil {
		return AuthenticatorStatus{}, errors.New("hub user repository is not configured")
	}
	return AuthenticatorStatus{
		Enabled:   user.TOTPEnabled(),
		Available: h.userSecretKey != "" && user.HasPassword(),
	}, nil
}

// BeginAuthenticator stores a new sealed seed as pending and returns it once with its setup token.
func (h *Hub) BeginAuthenticator(ctx context.Context, user domain.HubUser, now time.Time) (AuthenticatorSetup, error) {
	if h.users == nil {
		return AuthenticatorSetup{}, errors.New("hub user repository is not configured")
	}
	if h.userSecretKey == "" {
		return AuthenticatorSetup{}, ErrHubAuthenticatorBlocked
	}
	if user.TOTPEnabled() {
		return AuthenticatorSetup{}, ErrHubAuthenticatorOn
	}
	secret, err := webauth.NewTOTPSecret()
	if err != nil {
		return AuthenticatorSetup{}, err
	}
	uri, err := webauth.TOTPProvisioningURI(HubTOTPIssuer, user.Email, secret)
	if err != nil {
		return AuthenticatorSetup{}, err
	}
	sealed, err := sealHubTOTPSecret(h.userSecretKey, user.ID, secret)
	if err != nil {
		return AuthenticatorSetup{}, err
	}
	token, tokenHash, err := webauth.NewToken()
	if err != nil {
		return AuthenticatorSetup{}, err
	}
	if now.IsZero() {
		now = time.Now()
	}
	if err := h.users.SetPendingHubUserTOTP(ctx, user.ID, sealed, tokenHash, now.UTC().Add(hubTOTPSetupLifetime)); err != nil {
		return AuthenticatorSetup{}, err
	}
	return AuthenticatorSetup{Secret: secret, URI: uri, SetupToken: token}, nil
}

// EnableAuthenticator turns the pending seed on after the password, the setup token and a first
// code check out. Every session of the account ends, the current one too.
func (h *Hub) EnableAuthenticator(ctx context.Context, user domain.HubUser, input EnableAuthenticatorInput) error {
	if h.users == nil {
		return errors.New("hub user repository is not configured")
	}
	if h.userSecretKey == "" {
		return ErrHubAuthenticatorBlocked
	}
	if _, err := h.checkHubPassword(ctx, user.Email, input.Password, input.AuthRequest); err != nil {
		return err
	}
	totp, err := h.users.FindHubUserTOTP(ctx, user.ID)
	if err != nil {
		return err
	}
	if totp.EnabledAt != nil {
		return ErrHubAuthenticatorOn
	}
	now := input.now()
	tokenHash := webauth.HashToken(input.SetupToken)
	if totp.PendingSecretCiphertext == "" || totp.PendingUntil == nil || !totp.PendingUntil.After(now) ||
		!webauth.EqualHash(tokenHash, totp.PendingTokenHash) {
		return ErrHubTOTPSetupExpired
	}
	secret, err := openHubTOTPSecret(h.userSecretKey, user.ID, totp.PendingSecretCiphertext)
	if err != nil {
		return ErrHubAuthenticatorBlocked
	}
	step, matched := webauth.MatchTOTP(secret, normalizeTOTPCode(input.Code), now)
	if !matched {
		return ErrHubInvalidCode
	}
	if err := h.users.EnableHubUserTOTP(ctx, user.ID, tokenHash, step, now); err != nil {
		return err
	}
	return h.recordHubAuthEvent(ctx, user.ID, user.Email, "totp_enabled", input.AuthRequest)
}

// DisableAuthenticator turns the authenticator off with the password and a current code.
func (h *Hub) DisableAuthenticator(ctx context.Context, user domain.HubUser, input DisableAuthenticatorInput) error {
	if h.users == nil {
		return errors.New("hub user repository is not configured")
	}
	if _, err := h.checkHubPassword(ctx, user.Email, input.Password, input.AuthRequest); err != nil {
		return err
	}
	if !user.TOTPEnabled() {
		return ErrHubNoAuthenticator
	}
	ok, err := h.acceptHubTOTPCode(ctx, user.ID, normalizeTOTPCode(input.Code), input.now())
	if err != nil {
		return err
	}
	if !ok {
		return ErrHubInvalidCode
	}
	if err := h.users.DisableHubUserTOTP(ctx, user.ID, true); err != nil {
		return err
	}
	return h.recordHubAuthEvent(ctx, user.ID, user.Email, "totp_disabled", input.AuthRequest)
}

// ResetHubUserAuthenticator turns an account's authenticator off and signs it out everywhere, for a
// lost phone: an administrator's action or the server command.
func (h *Hub) ResetHubUserAuthenticator(ctx context.Context, userID domain.ID, request AuthRequest, canManageOwners bool) (domain.HubUser, error) {
	if h.users == nil {
		return domain.HubUser{}, errors.New("hub user repository is not configured")
	}
	user, ok, err := h.users.FindHubUserByID(ctx, userID)
	if err != nil {
		return domain.HubUser{}, err
	}
	if !ok {
		return domain.HubUser{}, ErrHubNotFound
	}
	if user.AccessLevel == "owner" && !canManageOwners {
		return domain.HubUser{}, ErrHubOwnerRequired
	}
	if err := h.users.DisableHubUserTOTP(ctx, user.ID, canManageOwners); err != nil {
		return domain.HubUser{}, err
	}
	if err := h.users.DeleteHubUserSessions(ctx, user.ID); err != nil {
		return domain.HubUser{}, err
	}
	if err := h.recordHubAuthEvent(ctx, user.ID, user.Email, "totp_reset", request); err != nil {
		return domain.HubUser{}, err
	}
	user.TOTPEnabledAt = nil
	return user, nil
}

// ResetHubUserAuthenticatorByEmail is ResetHubUserAuthenticator for the server command.
func (h *Hub) ResetHubUserAuthenticatorByEmail(ctx context.Context, email string) (domain.HubUser, error) {
	if h.users == nil {
		return domain.HubUser{}, errors.New("hub user repository is not configured")
	}
	normalized, err := normalizeHubUserEmail(email)
	if err != nil {
		return domain.HubUser{}, err
	}
	user, ok, err := h.users.FindHubUserByEmail(ctx, normalized)
	if err != nil {
		return domain.HubUser{}, err
	}
	if !ok {
		return domain.HubUser{}, ErrHubNotFound
	}
	return h.ResetHubUserAuthenticator(ctx, user.ID, AuthRequest{UserAgent: "hub users reset-authenticator"}, true)
}

// acceptHubTOTPCode accepts a current code of the account's active seed, once: a step is accepted
// only when it is later than the last accepted one, in one statement.
func (h *Hub) acceptHubTOTPCode(ctx context.Context, userID domain.ID, code string, now time.Time) (bool, error) {
	if code == "" {
		return false, nil
	}
	totp, err := h.users.FindHubUserTOTP(ctx, userID)
	if err != nil {
		return false, err
	}
	if totp.EnabledAt == nil || totp.SecretCiphertext == "" {
		return false, nil
	}
	secret, err := openHubTOTPSecret(h.userSecretKey, userID, totp.SecretCiphertext)
	if err != nil {
		return false, err
	}
	step, matched := webauth.MatchTOTP(secret, code, now)
	if !matched {
		return false, nil
	}
	return h.users.AcceptHubUserTOTPStep(ctx, userID, step)
}

func normalizeTOTPCode(code string) string {
	return strings.ReplaceAll(strings.TrimSpace(code), " ", "")
}

// sealHubTOTPSecret encrypts a seed with AES-256-GCM under a key derived from the Hub user secret,
// bound to the account so a sealed seed cannot be moved to another row.
func sealHubTOTPSecret(userSecret string, userID domain.ID, secret string) (string, error) {
	aead, err := hubTOTPCipher(userSecret)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nil, nonce, []byte(secret), []byte(userID))
	return hubTOTPSealVersion + ":" + base64.RawURLEncoding.EncodeToString(nonce) + ":" + base64.RawURLEncoding.EncodeToString(sealed), nil
}

func openHubTOTPSecret(userSecret string, userID domain.ID, value string) (string, error) {
	aead, err := hubTOTPCipher(userSecret)
	if err != nil {
		return "", err
	}
	parts := strings.Split(value, ":")
	if len(parts) != 3 || parts[0] != hubTOTPSealVersion {
		return "", errors.New("stored authenticator seed is invalid")
	}
	nonce, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(nonce) != aead.NonceSize() {
		return "", errors.New("stored authenticator seed is invalid")
	}
	sealed, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", errors.New("stored authenticator seed is invalid")
	}
	plain, err := aead.Open(nil, nonce, sealed, []byte(userID))
	if err != nil {
		return "", errors.New("stored authenticator seed cannot be opened; check AEGRAIL_HUB_USER_SECRET")
	}
	return string(plain), nil
}

func hubTOTPCipher(userSecret string) (cipher.AEAD, error) {
	userSecret = strings.TrimSpace(userSecret)
	if userSecret == "" {
		return nil, errors.New("AEGRAIL_HUB_USER_SECRET is required for authenticator apps")
	}
	key, err := hkdf.Key(sha256.New, []byte(userSecret), nil, hubTOTPSealInfo, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
