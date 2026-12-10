package domain

import "time"

// HubAPIToken is a scoped machine bearer token for CI/CD deployment markers,
// read-only reporting, or opt-in AegrailGate policy feeds. Tokens never expire
// automatically unless ExpiresAt is explicitly set by an administrator.
type HubAPIToken struct {
	ID               ID
	Name             string
	TokenPrefix      string
	TokenHash        []byte
	Scopes           []string
	OrganizationSlug string
	ProjectSlug      string
	AppSlug          string
	CreatedBy        string
	ExpiresAt        *time.Time
	LastUsedAt       *time.Time
	RevokedAt        *time.Time
	CreatedAt        time.Time
}
