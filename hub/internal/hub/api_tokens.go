package hub

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/rcooler/aegrail/hub/internal/domain"
)

const (
	APITokenScopeDeploymentsWrite = "deployments:write"
	APITokenScopeReportsRead      = "reports:read"
	APITokenScopeGateFeed         = "gate:feed"
)

type CreateAPITokenInput struct {
	Name             string
	Scopes           []string
	OrganizationSlug string
	ProjectSlug      string
	AppSlug          string
	CreatedBy        string
	ExpiresAt        *time.Time
}

type CreatedAPIToken struct {
	Token     domain.HubAPIToken
	Plaintext string
}

func (h *Hub) CreateAPIToken(ctx context.Context, input CreateAPITokenInput) (CreatedAPIToken, error) {
	if h == nil || h.apiTokens == nil {
		return CreatedAPIToken{}, fmt.Errorf("%w: API token repository is not configured", ErrHubUnavailable)
	}
	name := strings.TrimSpace(input.Name)
	if name == "" || len(name) > 120 {
		return CreatedAPIToken{}, errors.New("token name must be between 1 and 120 characters")
	}
	scopes, err := normalizeAPITokenScopes(input.Scopes)
	if err != nil {
		return CreatedAPIToken{}, err
	}
	org, project, app := strings.TrimSpace(input.OrganizationSlug), strings.TrimSpace(input.ProjectSlug), strings.TrimSpace(input.AppSlug)
	for _, scope := range scopes {
		if err := validateTokenTenant(scope, org, project, app); err != nil {
			return CreatedAPIToken{}, err
		}
	}
	var expiresAt *time.Time
	if input.ExpiresAt != nil && !input.ExpiresAt.IsZero() {
		utc := input.ExpiresAt.UTC()
		expiresAt = &utc
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return CreatedAPIToken{}, err
	}
	plaintext := "agr_" + base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(plaintext))
	saved, err := h.apiTokens.CreateHubAPIToken(ctx, domain.HubAPIToken{
		Name:             name,
		TokenPrefix:      plaintext[:12],
		TokenHash:        sum[:],
		Scopes:           scopes,
		OrganizationSlug: org,
		ProjectSlug:      project,
		AppSlug:          app,
		CreatedBy:        strings.TrimSpace(input.CreatedBy),
		ExpiresAt:        expiresAt,
	})
	if err != nil {
		return CreatedAPIToken{}, wrapStorageError(err)
	}
	return CreatedAPIToken{Token: saved, Plaintext: plaintext}, nil
}

func (h *Hub) ListAPITokens(ctx context.Context) ([]domain.HubAPIToken, error) {
	if h == nil || h.apiTokens == nil {
		return nil, fmt.Errorf("%w: API token repository is not configured", ErrHubUnavailable)
	}
	tokens, err := h.apiTokens.ListHubAPITokens(ctx)
	if err != nil {
		return nil, wrapStorageError(err)
	}
	return tokens, nil
}

func (h *Hub) RevokeAPIToken(ctx context.Context, tokenID domain.ID, now time.Time) (bool, error) {
	if h == nil || h.apiTokens == nil {
		return false, fmt.Errorf("%w: API token repository is not configured", ErrHubUnavailable)
	}
	if strings.TrimSpace(string(tokenID)) == "" {
		return false, errors.New("token id is required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	revoked, err := h.apiTokens.RevokeHubAPIToken(ctx, tokenID, now.UTC())
	if err != nil {
		return false, wrapStorageError(err)
	}
	return revoked, nil
}

func (h *Hub) AuthenticateAPIToken(ctx context.Context, plaintext string, requiredScope string, org string, project string, app string, now time.Time) (domain.HubAPIToken, bool, error) {
	if h == nil || h.apiTokens == nil {
		return domain.HubAPIToken{}, false, nil
	}
	plaintext = strings.TrimSpace(plaintext)
	if !strings.HasPrefix(plaintext, "agr_") || len(plaintext) < 20 {
		return domain.HubAPIToken{}, false, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	sum := sha256.Sum256([]byte(plaintext))
	token, found, err := h.apiTokens.FindHubAPITokenByHash(ctx, sum[:])
	if err != nil {
		return domain.HubAPIToken{}, false, wrapStorageError(err)
	}
	if !found || token.RevokedAt != nil {
		return domain.HubAPIToken{}, false, nil
	}
	if token.ExpiresAt != nil && !token.ExpiresAt.After(now) {
		return domain.HubAPIToken{}, false, nil
	}
	if requiredScope != "" && !slices.Contains(token.Scopes, requiredScope) {
		return domain.HubAPIToken{}, false, nil
	}
	// Check stored scopes too, including tokens issued before validation.
	if validateTokenTenant(requiredScope, token.OrganizationSlug, token.ProjectSlug, token.AppSlug) != nil {
		return domain.HubAPIToken{}, false, nil
	}
	if token.OrganizationSlug != "" && !strings.EqualFold(token.OrganizationSlug, strings.TrimSpace(org)) {
		return domain.HubAPIToken{}, false, nil
	}
	if token.ProjectSlug != "" && !strings.EqualFold(token.ProjectSlug, strings.TrimSpace(project)) {
		return domain.HubAPIToken{}, false, nil
	}
	if token.AppSlug != "" && !strings.EqualFold(token.AppSlug, strings.TrimSpace(app)) {
		return domain.HubAPIToken{}, false, nil
	}
	_ = h.apiTokens.TouchHubAPIToken(ctx, token.ID, now)
	return token, true, nil
}

func validateTokenTenant(scope, org, project, app string) error {
	if scope == APITokenScopeGateFeed && (project != "" || app != "") {
		return errors.New("Gate feeds are organization-wide and cannot be scoped to a project or app")
	}
	if project != "" && strings.TrimSpace(org) == "" || app != "" && strings.TrimSpace(project) == "" {
		return errors.New("project scopes require an organization and app scopes require a project")
	}
	return nil
}

func normalizeAPITokenScopes(scopes []string) ([]string, error) {
	valid := map[string]bool{
		APITokenScopeDeploymentsWrite: true,
		APITokenScopeReportsRead:      true,
		APITokenScopeGateFeed:         true,
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(scopes))
	for _, raw := range scopes {
		scope := strings.ToLower(strings.TrimSpace(raw))
		if !valid[scope] {
			return nil, fmt.Errorf("unsupported API token scope %q", raw)
		}
		if !seen[scope] {
			seen[scope] = true
			out = append(out, scope)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("at least one API token scope is required")
	}
	slices.Sort(out)
	return out, nil
}
