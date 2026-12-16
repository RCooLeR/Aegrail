// Package usertest is an in-memory ports.HubUserRepository for tests that exercise sign-in without
// PostgreSQL. It keeps the rules the PostgreSQL repository enforces in SQL: unique emails and
// identities, the first-user insert, the last active owner, and TOTP steps that only move forward.
package usertest

import (
	"bytes"
	"context"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rcooler/aegrail/hub/internal/domain"
	"github.com/rcooler/aegrail/hub/internal/ports"
)

type Users struct {
	mu         sync.Mutex
	nextID     int
	users      map[domain.ID]domain.HubUser
	sessions   []domain.HubUserSession
	totp       map[domain.ID]domain.HubUserTOTP
	identities map[domain.ID]domain.HubUserIdentity
	events     []domain.HubAuthEvent
}

func New() *Users {
	return &Users{
		users:      map[domain.ID]domain.HubUser{},
		totp:       map[domain.ID]domain.HubUserTOTP{},
		identities: map[domain.ID]domain.HubUserIdentity{},
	}
}

var _ ports.HubUserRepository = (*Users)(nil)

// Events returns the recorded audit events, oldest first.
func (u *Users) Events() []domain.HubAuthEvent {
	u.mu.Lock()
	defer u.mu.Unlock()
	return slices.Clone(u.events)
}

// Sessions returns the stored sessions.
func (u *Users) Sessions() []domain.HubUserSession {
	u.mu.Lock()
	defer u.mu.Unlock()
	return slices.Clone(u.sessions)
}

// TOTP returns the stored authenticator state of a user.
func (u *Users) TOTP(userID domain.ID) domain.HubUserTOTP {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.totp[userID]
}

// SetTOTP replaces the stored authenticator state of a user, as a damaged or planted row would.
func (u *Users) SetTOTP(userID domain.ID, totp domain.HubUserTOTP) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.totp[userID] = totp
}

// withDerived fills the fields the PostgreSQL repository joins in.
func (u *Users) withDerived(user domain.HubUser) domain.HubUser {
	user.TOTPEnabledAt = u.totp[user.ID].EnabledAt
	_, user.IdentityLinked = u.identities[user.ID]
	return user
}

func (u *Users) ListHubUsers(context.Context) ([]domain.HubUser, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	users := make([]domain.HubUser, 0, len(u.users))
	for _, user := range u.users {
		users = append(users, u.withDerived(user))
	}
	slices.SortFunc(users, func(a, b domain.HubUser) int { return strings.Compare(a.Email, b.Email) })
	return users, nil
}

func (u *Users) CountHubUsers(context.Context) (int, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.users), nil
}

func (u *Users) FindHubUserByEmail(_ context.Context, email string) (domain.HubUser, bool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, user := range u.users {
		if strings.EqualFold(user.Email, email) {
			return u.withDerived(user), true, nil
		}
	}
	return domain.HubUser{}, false, nil
}

func (u *Users) FindHubUserByID(_ context.Context, userID domain.ID) (domain.HubUser, bool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	user, ok := u.users[userID]
	if !ok {
		return domain.HubUser{}, false, nil
	}
	return u.withDerived(user), true, nil
}

func (u *Users) insertLocked(user domain.HubUser) (domain.HubUser, error) {
	for _, existing := range u.users {
		if strings.EqualFold(existing.Email, user.Email) {
			return domain.HubUser{}, ports.ErrHubUserExists
		}
	}
	u.nextID++
	user.ID = domain.ID("00000000-0000-7000-8000-" + leftPad(strconv.Itoa(u.nextID), 12))
	now := time.Now().UTC()
	user.CreatedAt, user.UpdatedAt = now, now
	u.users[user.ID] = user
	return u.withDerived(user), nil
}

func leftPad(value string, width int) string {
	return strings.Repeat("0", max(0, width-len(value))) + value
}

func (u *Users) CreateHubUser(_ context.Context, user domain.HubUser) (domain.HubUser, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.insertLocked(user)
}

func (u *Users) CreateFirstHubUser(_ context.Context, user domain.HubUser) (domain.HubUser, bool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.users) > 0 {
		return domain.HubUser{}, false, nil
	}
	created, err := u.insertLocked(user)
	return created, err == nil, err
}

func (u *Users) UpdateHubUser(_ context.Context, userID domain.ID, update domain.HubUserUpdate, canManageOwners bool) (domain.HubUser, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	user, ok := u.users[userID]
	if !ok {
		return domain.HubUser{}, ports.ErrHubNotFound
	}
	if !canManageOwners && (user.AccessLevel == "owner" || update.AccessLevel == "owner") {
		return domain.HubUser{}, ports.ErrHubOwnerRequired
	}
	if activeOwner(user.AccessLevel, user.Status) && !activeOwner(update.AccessLevel, update.Status) && !u.anotherActiveOwnerLocked(userID) {
		return domain.HubUser{}, ports.ErrHubLastOwner
	}
	user.DisplayName, user.AccessLevel, user.Status, user.TwoFactorRequired = update.DisplayName, update.AccessLevel, update.Status, update.TwoFactorRequired
	user.UpdatedAt = time.Now().UTC()
	u.users[userID] = user
	if user.Status != "active" {
		u.deleteSessionsLocked(userID)
	}
	return u.withDerived(user), nil
}

func activeOwner(accessLevel, status string) bool {
	return accessLevel == "owner" && status == "active"
}

func (u *Users) anotherActiveOwnerLocked(userID domain.ID) bool {
	for id, user := range u.users {
		if id != userID && activeOwner(user.AccessLevel, user.Status) {
			return true
		}
	}
	return false
}

func (u *Users) DeleteHubUser(_ context.Context, userID domain.ID, canManageOwners bool) (int, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	user, ok := u.users[userID]
	if !ok {
		return 0, ports.ErrHubNotFound
	}
	if !canManageOwners && user.AccessLevel == "owner" {
		return 0, ports.ErrHubOwnerRequired
	}
	if activeOwner(user.AccessLevel, user.Status) && !u.anotherActiveOwnerLocked(userID) {
		return 0, ports.ErrHubLastOwner
	}
	delete(u.users, userID)
	delete(u.totp, userID)
	delete(u.identities, userID)
	u.deleteSessionsLocked(userID)
	return len(u.users), nil
}

func (u *Users) RegisterHubLoginFailure(_ context.Context, userID domain.ID, now time.Time, threshold int, lockDuration time.Duration) (domain.HubUser, bool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	user, ok := u.users[userID]
	if !ok {
		return domain.HubUser{}, false, ports.ErrHubNotFound
	}
	user.FailedLoginAttempts++
	if user.FailedLoginAttempts >= threshold {
		until := now.Add(lockDuration)
		if user.LockedUntil == nil || user.LockedUntil.Before(until) {
			user.LockedUntil = &until
		}
	}
	u.users[userID] = user
	locked := user.LockedUntil != nil && user.LockedUntil.After(now) && user.FailedLoginAttempts >= threshold
	return u.withDerived(user), locked, nil
}

func (u *Users) RecordHubLogin(_ context.Context, userID domain.ID, at time.Time) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	user, ok := u.users[userID]
	if !ok {
		return nil
	}
	user.FailedLoginAttempts, user.LockedUntil, user.LastLoginAt = 0, nil, &at
	u.users[userID] = user
	return nil
}

func (u *Users) SaveHubAuthEvent(_ context.Context, event domain.HubAuthEvent) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.events = append(u.events, event)
	return nil
}

func (u *Users) ListHubAuthEvents(_ context.Context, email string, since time.Time, limit int) ([]domain.HubAuthEvent, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	var events []domain.HubAuthEvent
	for i := len(u.events) - 1; i >= 0 && (limit <= 0 || len(events) < limit); i-- {
		event := u.events[i]
		if event.CreatedAt.Before(since) || (email != "" && !strings.EqualFold(event.EmailNormalized, email)) {
			continue
		}
		events = append(events, event)
	}
	return events, nil
}

func (u *Users) CreateHubUserSession(_ context.Context, session domain.HubUserSession) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.sessions = slices.DeleteFunc(u.sessions, func(s domain.HubUserSession) bool {
		return s.UserID == session.UserID && !s.ExpiresAt.After(session.CreatedAt)
	})
	session.ID = domain.ID("session-" + strconv.Itoa(len(u.sessions)+1))
	u.sessions = append(u.sessions, session)
	return nil
}

func (u *Users) FindHubUserBySessionTokenHash(_ context.Context, tokenHash []byte, now time.Time) (domain.HubUser, domain.HubUserSession, bool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, session := range u.sessions {
		if bytes.Equal(session.TokenHash, tokenHash) && session.ExpiresAt.After(now) {
			user, ok := u.users[session.UserID]
			if !ok {
				return domain.HubUser{}, domain.HubUserSession{}, false, nil
			}
			return u.withDerived(user), session, true, nil
		}
	}
	return domain.HubUser{}, domain.HubUserSession{}, false, nil
}

func (u *Users) TouchHubUserSession(_ context.Context, tokenHash []byte, seenAt time.Time) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	for i := range u.sessions {
		if bytes.Equal(u.sessions[i].TokenHash, tokenHash) {
			u.sessions[i].LastSeenAt = seenAt
		}
	}
	return nil
}

func (u *Users) DeleteHubUserSession(_ context.Context, tokenHash []byte) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.sessions = slices.DeleteFunc(u.sessions, func(s domain.HubUserSession) bool { return bytes.Equal(s.TokenHash, tokenHash) })
	return nil
}

func (u *Users) DeleteHubUserSessions(_ context.Context, userID domain.ID) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.deleteSessionsLocked(userID)
	return nil
}

func (u *Users) deleteSessionsLocked(userID domain.ID) {
	u.sessions = slices.DeleteFunc(u.sessions, func(s domain.HubUserSession) bool { return s.UserID == userID })
}

func (u *Users) FindHubUserTOTP(_ context.Context, userID domain.ID) (domain.HubUserTOTP, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.totp[userID], nil
}

func (u *Users) SetPendingHubUserTOTP(_ context.Context, userID domain.ID, sealed string, tokenHash []byte, until time.Time) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	totp := u.totp[userID]
	totp.PendingSecretCiphertext, totp.PendingTokenHash, totp.PendingUntil = sealed, slices.Clone(tokenHash), &until
	u.totp[userID] = totp
	return nil
}

func (u *Users) EnableHubUserTOTP(_ context.Context, userID domain.ID, tokenHash []byte, step int64, now time.Time) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	totp, ok := u.totp[userID]
	if !ok || totp.SecretCiphertext != "" || !bytes.Equal(totp.PendingTokenHash, tokenHash) ||
		totp.PendingUntil == nil || !totp.PendingUntil.After(now) {
		return ports.ErrHubTOTPSetupExpired
	}
	u.totp[userID] = domain.HubUserTOTP{SecretCiphertext: totp.PendingSecretCiphertext, EnabledAt: &now, LastCounter: &step}
	u.deleteSessionsLocked(userID)
	return nil
}

func (u *Users) AcceptHubUserTOTPStep(_ context.Context, userID domain.ID, step int64) (bool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	totp, ok := u.totp[userID]
	if !ok || totp.SecretCiphertext == "" || (totp.LastCounter != nil && *totp.LastCounter >= step) {
		return false, nil
	}
	totp.LastCounter = &step
	u.totp[userID] = totp
	return true, nil
}

func (u *Users) DisableHubUserTOTP(_ context.Context, userID domain.ID, canManageOwners bool) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if !canManageOwners && u.users[userID].AccessLevel == "owner" {
		return ports.ErrHubOwnerRequired
	}
	delete(u.totp, userID)
	return nil
}

func (u *Users) FindHubUserIdentity(_ context.Context, userID domain.ID) (domain.HubUserIdentity, bool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	identity, ok := u.identities[userID]
	return identity, ok, nil
}

func (u *Users) FindHubUserByIdentity(_ context.Context, issuer string, subject string) (domain.HubUser, bool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for userID, identity := range u.identities {
		if identity.Issuer == issuer && identity.Subject == subject {
			return u.withDerived(u.users[userID]), true, nil
		}
	}
	return domain.HubUser{}, false, nil
}

func (u *Users) LinkHubUserIdentity(_ context.Context, identity domain.HubUserIdentity) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if _, ok := u.identities[identity.UserID]; ok {
		return ports.ErrHubIdentityConflict
	}
	for _, other := range u.identities {
		if other.Issuer == identity.Issuer && other.Subject == identity.Subject {
			return ports.ErrHubIdentityConflict
		}
	}
	u.identities[identity.UserID] = identity
	return nil
}

func (u *Users) UnlinkHubUserIdentity(_ context.Context, userID domain.ID) (bool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	_, ok := u.identities[userID]
	delete(u.identities, userID)
	return ok, nil
}
