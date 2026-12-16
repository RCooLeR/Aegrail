package ports

import (
	"context"
	"errors"
	"time"

	"github.com/rcooler/aegrail/hub/internal/domain"
)

// ErrHubIdentityConflict means the account already has an identity, or the identity belongs to
// another account.
var ErrHubIdentityConflict = errors.New("identity already linked")

// ErrHubTOTPSetupExpired means there is no pending authenticator setup for that token, or it expired.
var ErrHubTOTPSetupExpired = errors.New("authenticator setup expired")

var ErrHubNotFound = errors.New("resource not found")

var ErrHubOwnerRequired = errors.New("only an owner can manage owner accounts")

var ErrHubLastOwner = errors.New("at least one active owner must remain")

var ErrHubUserExists = errors.New("hub user already exists")

var ErrAgentAlreadyProvisioned = errors.New("agent already has a wire public key; rotate the key explicitly")

type HubUserRepository interface {
	ListHubUsers(ctx context.Context) ([]domain.HubUser, error)
	CountHubUsers(ctx context.Context) (int, error)
	FindHubUserByEmail(ctx context.Context, email string) (domain.HubUser, bool, error)
	FindHubUserByID(ctx context.Context, userID domain.ID) (domain.HubUser, bool, error)
	// CreateHubUser fails with ErrHubUserExists for a taken email.
	CreateHubUser(ctx context.Context, user domain.HubUser) (domain.HubUser, error)
	// CreateFirstHubUser inserts the user only while no user exists, in one statement, and gives
	// it the push subscriptions that have no user. created is false when a user already existed.
	CreateFirstHubUser(ctx context.Context, user domain.HubUser) (created domain.HubUser, ok bool, err error)
	UpdateHubUser(ctx context.Context, userID domain.ID, update domain.HubUserUpdate, canManageOwners bool) (domain.HubUser, error)
	DeleteHubUser(ctx context.Context, userID domain.ID, canManageOwners bool) (remaining int, err error)
	RegisterHubLoginFailure(ctx context.Context, userID domain.ID, now time.Time, threshold int, lockDuration time.Duration) (domain.HubUser, bool, error)
	// RecordHubLogin clears the failure count and sets last_login_at.
	RecordHubLogin(ctx context.Context, userID domain.ID, at time.Time) error
	SaveHubAuthEvent(ctx context.Context, event domain.HubAuthEvent) error
	ListHubAuthEvents(ctx context.Context, email string, since time.Time, limit int) ([]domain.HubAuthEvent, error)

	// CreateHubUserSession stores a session and drops the user's expired ones.
	CreateHubUserSession(ctx context.Context, session domain.HubUserSession) error
	FindHubUserBySessionTokenHash(ctx context.Context, tokenHash []byte, now time.Time) (domain.HubUser, domain.HubUserSession, bool, error)
	TouchHubUserSession(ctx context.Context, tokenHash []byte, seenAt time.Time) error
	DeleteHubUserSession(ctx context.Context, tokenHash []byte) error
	DeleteHubUserSessions(ctx context.Context, userID domain.ID) error

	FindHubUserTOTP(ctx context.Context, userID domain.ID) (domain.HubUserTOTP, error)
	SetPendingHubUserTOTP(ctx context.Context, userID domain.ID, sealed string, tokenHash []byte, until time.Time) error
	// EnableHubUserTOTP turns the pending seed on when tokenHash matches an unexpired setup,
	// records step as the last accepted one and ends every session of the user, in one
	// transaction. ErrHubTOTPSetupExpired otherwise.
	EnableHubUserTOTP(ctx context.Context, userID domain.ID, tokenHash []byte, step int64, now time.Time) error
	// AcceptHubUserTOTPStep records step when it is later than the last accepted one.
	AcceptHubUserTOTPStep(ctx context.Context, userID domain.ID, step int64) (bool, error)
	DisableHubUserTOTP(ctx context.Context, userID domain.ID, canManageOwners bool) error

	FindHubUserIdentity(ctx context.Context, userID domain.ID) (domain.HubUserIdentity, bool, error)
	FindHubUserByIdentity(ctx context.Context, issuer string, subject string) (domain.HubUser, bool, error)
	// LinkHubUserIdentity fails with ErrHubIdentityConflict when either side is linked already.
	LinkHubUserIdentity(ctx context.Context, identity domain.HubUserIdentity) error
	UnlinkHubUserIdentity(ctx context.Context, userID domain.ID) (bool, error)
}
