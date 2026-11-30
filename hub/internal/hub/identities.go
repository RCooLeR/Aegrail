package hub

import (
	"context"
	"errors"

	"github.com/rcooler/aegrail/hub/internal/domain"
)

// Linked OpenID Connect identities (Sign in with Google). An identity signs in only the account it
// was linked to, by that account while signed in; the exact (issuer, subject) pair is the key and an
// email address links nothing.

// Who made a link.
const (
	HubIdentityLinkedByOwner    = "owner"
	HubIdentityLinkedByOperator = "operator"
)

type LinkIdentityInput struct {
	AuthRequest
	UserID  domain.ID
	Issuer  string
	Subject string
}

func (h *Hub) HubUserIdentity(ctx context.Context, userID domain.ID) (domain.HubUserIdentity, bool, error) {
	if h.users == nil {
		return domain.HubUserIdentity{}, false, errors.New("hub user repository is not configured")
	}
	return h.users.FindHubUserIdentity(ctx, userID)
}

// LinkIdentity links the identity to the account; ErrHubIdentityConflict when the account has an
// identity already or the identity belongs to another account.
func (h *Hub) LinkIdentity(ctx context.Context, input LinkIdentityInput) error {
	if h.users == nil {
		return errors.New("hub user repository is not configured")
	}
	user, ok, err := h.users.FindHubUserByID(ctx, input.UserID)
	if err != nil {
		return err
	}
	if !ok {
		return ErrHubNotFound
	}
	if err := h.users.LinkHubUserIdentity(ctx, domain.HubUserIdentity{
		UserID:   user.ID,
		Issuer:   input.Issuer,
		Subject:  input.Subject,
		LinkedBy: HubIdentityLinkedByOwner,
		LinkedAt: input.now(),
	}); err != nil {
		return err
	}
	return h.recordHubAuthEvent(ctx, user.ID, user.Email, "identity_linked", input.AuthRequest)
}

// UnlinkIdentity removes the account's identity and reports whether there was one. An account
// without a password keeps it (ErrHubOnlySignIn): it would have no way in.
func (h *Hub) UnlinkIdentity(ctx context.Context, user domain.HubUser, request AuthRequest) (bool, error) {
	if h.users == nil {
		return false, errors.New("hub user repository is not configured")
	}
	if !user.HasPassword() {
		return false, ErrHubOnlySignIn
	}
	removed, err := h.users.UnlinkHubUserIdentity(ctx, user.ID)
	if err != nil || !removed {
		return removed, err
	}
	return true, h.recordHubAuthEvent(ctx, user.ID, user.Email, "identity_unlinked", request)
}
