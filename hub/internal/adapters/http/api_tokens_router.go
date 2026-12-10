package httpadapter

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/rcooler/aegrail/hub/internal/domain"
	hubapp "github.com/rcooler/aegrail/hub/internal/hub"
)

type apiTokenResponse struct {
	ID               string     `json:"id"`
	Name             string     `json:"name"`
	TokenPrefix      string     `json:"token_prefix"`
	Scopes           []string   `json:"scopes"`
	OrganizationSlug string     `json:"org,omitempty"`
	ProjectSlug      string     `json:"project,omitempty"`
	AppSlug          string     `json:"app,omitempty"`
	CreatedBy        string     `json:"created_by,omitempty"`
	ExpiresAt        *time.Time `json:"expires_at,omitempty"`
	LastUsedAt       *time.Time `json:"last_used_at,omitempty"`
	RevokedAt        *time.Time `json:"revoked_at,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
}

func apiTokenRecord(token domain.HubAPIToken) apiTokenResponse {
	return apiTokenResponse{
		ID:               string(token.ID),
		Name:             token.Name,
		TokenPrefix:      token.TokenPrefix,
		Scopes:           append([]string(nil), token.Scopes...),
		OrganizationSlug: token.OrganizationSlug,
		ProjectSlug:      token.ProjectSlug,
		AppSlug:          token.AppSlug,
		CreatedBy:        token.CreatedBy,
		ExpiresAt:        token.ExpiresAt,
		LastUsedAt:       token.LastUsedAt,
		RevokedAt:        token.RevokedAt,
		CreatedAt:        token.CreatedAt,
	}
}

func listAPITokensHandler(hub *hubapp.Hub) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tokens, err := hub.ListAPITokens(r.Context())
		if err != nil {
			writeHubError(w, err)
			return
		}
		records := make([]apiTokenResponse, 0, len(tokens))
		for _, t := range tokens {
			records = append(records, apiTokenRecord(t))
		}
		writeJSON(w, http.StatusOK, map[string]any{"count": len(records), "tokens": records})
	}
}

func createAPITokenHandler(hub *hubapp.Hub) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Name             string     `json:"name"`
			Scopes           []string   `json:"scopes"`
			OrganizationSlug string     `json:"org"`
			ProjectSlug      string     `json:"project"`
			AppSlug          string     `json:"app"`
			ExpiresAt        *time.Time `json:"expires_at,omitempty"`
		}
		if err := decodeJSONBody(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		createdBy := "local-owner"
		if user, ok := currentHubUser(r); ok && strings.TrimSpace(user.Email) != "" {
			createdBy = user.Email
		}
		created, err := hub.CreateAPIToken(r.Context(), hubapp.CreateAPITokenInput{
			Name:             req.Name,
			Scopes:           req.Scopes,
			OrganizationSlug: req.OrganizationSlug,
			ProjectSlug:      req.ProjectSlug,
			AppSlug:          req.AppSlug,
			CreatedBy:        createdBy,
			ExpiresAt:        req.ExpiresAt,
		})
		if err != nil {
			writeHubError(w, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusCreated, map[string]any{
			"token":     apiTokenRecord(created.Token),
			"plaintext": created.Plaintext,
		})
	}
}

func revokeAPITokenHandler(hub *hubapp.Hub, options HubOptions) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		revoked, err := hub.RevokeAPIToken(r.Context(), domain.ID(chi.URLParam(r, "id")), options.Now())
		if err != nil {
			writeHubError(w, err)
			return
		}
		if !revoked {
			writeError(w, http.StatusNotFound, "API token not found or already revoked")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"revoked": true})
	}
}

// withHubAuthOrToken authorizes either a valid scoped Bearer API token (for
// CI/CD and machine integrations without cookie/CSRF) or normal dashboard session auth.
func withHubAuthOrToken(hub *hubapp.Hub, options HubOptions, minimumAccess string, requiredScope string, next http.HandlerFunc) http.HandlerFunc {
	sessionWrapped := withHubAuth(hub, options, minimumAccess, next)
	return func(w http.ResponseWriter, r *http.Request) {
		authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
		if strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
			rawToken := strings.TrimSpace(authHeader[len("bearer "):])
			token, ok, err := hub.AuthenticateAPIToken(
				r.Context(),
				rawToken,
				requiredScope,
				r.URL.Query().Get("org"),
				r.URL.Query().Get("project"),
				r.URL.Query().Get("app"),
				options.Now(),
			)
			if err != nil {
				writeHubError(w, err)
				return
			}
			if !ok {
				writeError(w, http.StatusUnauthorized, "invalid or unauthorized API token")
				return
			}
			actor := "token:" + token.Name
			ctx := context.WithValue(r.Context(), hubUserContextKey{}, domain.HubUser{
				Email:       actor,
				DisplayName: token.Name,
				AccessLevel: minimumAccess,
				Status:      "active",
			})
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}
		sessionWrapped(w, r)
	}
}
