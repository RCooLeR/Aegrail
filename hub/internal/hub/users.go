package hub

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/rcooler/aegrail/hub/internal/domain"
)

// Account management by administrators. Each person turns their own authenticator on and links
// their own identity; an administrator can only turn a lost authenticator off.

type CreateHubUserInput struct {
	CanManageOwners   bool
	Email             string
	DisplayName       string
	AccessLevel       string
	Password          string
	Status            string
	TwoFactorRequired bool
}

type UpdateHubUserInput struct {
	CanManageOwners   bool
	UserID            string
	DisplayName       string
	AccessLevel       string
	Status            string
	TwoFactorRequired bool
}

type DeleteHubUserInput struct {
	CanManageOwners bool
	UserID          string
}

type ListHubAuthEventsInput struct {
	Email string
	Since time.Time
	Limit int
}

func (h *Hub) CreateHubUser(ctx context.Context, input CreateHubUserInput) (domain.HubUser, error) {
	if h.users == nil {
		return domain.HubUser{}, errors.New("hub user repository is not configured")
	}
	email, err := normalizeHubUserEmail(input.Email)
	if err != nil {
		return domain.HubUser{}, err
	}
	accessLevel, err := normalizeHubUserAccessLevel(input.AccessLevel)
	if err != nil {
		return domain.HubUser{}, err
	}
	if accessLevel == "owner" && !input.CanManageOwners {
		return domain.HubUser{}, ErrHubOwnerRequired
	}
	status, err := normalizeHubUserStatus(input.Status)
	if err != nil {
		return domain.HubUser{}, err
	}
	var passwordHash string
	var passwordSetAt *time.Time
	if strings.TrimSpace(input.Password) != "" {
		if passwordHash, err = h.hashHubPassword(ctx, input.Password); err != nil {
			return domain.HubUser{}, err
		}
		now := time.Now().UTC()
		passwordSetAt = &now
	}
	if status == "active" && passwordHash == "" {
		return domain.HubUser{}, errors.New("password is required for active users")
	}
	user, err := h.users.CreateHubUser(ctx, domain.HubUser{
		Email:             email,
		DisplayName:       strings.TrimSpace(input.DisplayName),
		AccessLevel:       accessLevel,
		Status:            status,
		PasswordHash:      passwordHash,
		PasswordSetAt:     passwordSetAt,
		TwoFactorRequired: input.TwoFactorRequired,
	})
	if err != nil {
		return domain.HubUser{}, err
	}
	h.markHubUsersExist()
	return user, nil
}

func (h *Hub) ListHubUsers(ctx context.Context) ([]domain.HubUser, error) {
	if h.users == nil {
		return nil, errors.New("hub user repository is not configured")
	}
	return h.users.ListHubUsers(ctx)
}

func (h *Hub) ListHubAuthEvents(ctx context.Context, input ListHubAuthEventsInput) ([]domain.HubAuthEvent, error) {
	if h.users == nil {
		return nil, errors.New("hub user repository is not configured")
	}
	email := strings.TrimSpace(input.Email)
	if email != "" {
		normalized, err := normalizeHubUserEmail(email)
		if err != nil {
			return nil, err
		}
		email = normalized
	}
	since := input.Since
	if since.IsZero() {
		since = time.Now().UTC().Add(-24 * time.Hour)
	}
	return h.users.ListHubAuthEvents(ctx, email, since, input.Limit)
}

// UpdateHubUser changes an account; the repository refuses to leave no active owner.
func (h *Hub) UpdateHubUser(ctx context.Context, input UpdateHubUserInput) (domain.HubUser, error) {
	if h.users == nil {
		return domain.HubUser{}, errors.New("hub user repository is not configured")
	}
	userID := domain.ID(strings.TrimSpace(input.UserID))
	if userID == "" {
		return domain.HubUser{}, errors.New("user id is required")
	}
	accessLevel, err := normalizeHubUserAccessLevel(input.AccessLevel)
	if err != nil {
		return domain.HubUser{}, err
	}
	if accessLevel == "owner" && !input.CanManageOwners {
		return domain.HubUser{}, ErrHubOwnerRequired
	}
	status, err := normalizeHubUserStatus(input.Status)
	if err != nil {
		return domain.HubUser{}, err
	}
	if err := h.ensureAnotherActiveOwnerUnless(ctx, userID, input.CanManageOwners, accessLevel == "owner" && status == "active"); err != nil {
		return domain.HubUser{}, err
	}
	return h.users.UpdateHubUser(ctx, userID, domain.HubUserUpdate{
		DisplayName:       strings.TrimSpace(input.DisplayName),
		AccessLevel:       accessLevel,
		Status:            status,
		TwoFactorRequired: input.TwoFactorRequired,
	}, input.CanManageOwners)
}

// DeleteHubUser removes an account; the repository refuses to remove the last active owner.
func (h *Hub) DeleteHubUser(ctx context.Context, input DeleteHubUserInput) error {
	if h.users == nil {
		return errors.New("hub user repository is not configured")
	}
	userID := domain.ID(strings.TrimSpace(input.UserID))
	if userID == "" {
		return errors.New("user id is required")
	}
	if err := h.ensureAnotherActiveOwnerUnless(ctx, userID, input.CanManageOwners, false); err != nil {
		return err
	}
	remaining, err := h.users.DeleteHubUser(ctx, userID, input.CanManageOwners)
	if err != nil {
		return err
	}
	if remaining == 0 {
		h.markHubUsersUnknown()
	}
	return nil
}

// ensureAnotherActiveOwnerUnless refuses to change or remove the last active owner. The repository
// checks again inside its transaction; this answers early and keeps the rule testable.
func (h *Hub) ensureAnotherActiveOwnerUnless(ctx context.Context, userID domain.ID, canManageOwners, staysActiveOwner bool) error {
	user, ok, err := h.users.FindHubUserByID(ctx, userID)
	if err != nil {
		return err
	}
	if !ok {
		return ErrHubNotFound
	}
	if user.AccessLevel == "owner" && !canManageOwners {
		return ErrHubOwnerRequired
	}
	if staysActiveOwner || !hubUserIsActiveOwner(user) {
		return nil
	}
	users, err := h.users.ListHubUsers(ctx)
	if err != nil {
		return err
	}
	for _, other := range users {
		if other.ID != userID && hubUserIsActiveOwner(other) {
			return nil
		}
	}
	return ErrHubLastOwner
}

func hubUserIsActiveOwner(user domain.HubUser) bool {
	return user.AccessLevel == "owner" && user.Status == "active"
}

func normalizeHubUserEmail(value string) (string, error) {
	email := strings.ToLower(strings.TrimSpace(value))
	if email == "" {
		return "", errors.New("email is required")
	}
	if len(email) > 254 || !strings.Contains(email, "@") || strings.ContainsAny(email, " \t\r\n") {
		return "", fmt.Errorf("email %q is invalid", value)
	}
	return email, nil
}

func normalizeHubUserAccessLevel(value string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "viewer", "read_only", "readonly", "read-only":
		return "viewer", nil
	case "operator", "triage", "analyst":
		return "operator", nil
	case "admin", "administrator":
		return "admin", nil
	case "owner":
		return "owner", nil
	default:
		return "", fmt.Errorf("access level %q is not supported", value)
	}
}

func normalizeHubUserStatus(value string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "active", "enabled":
		return "active", nil
	case "invited", "pending":
		return "invited", nil
	case "disabled", "inactive":
		return "disabled", nil
	default:
		return "", fmt.Errorf("user status %q is not supported", value)
	}
}
