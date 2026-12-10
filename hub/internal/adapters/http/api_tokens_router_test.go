package httpadapter

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/rcooler/aegrail/hub/internal/domain"
	hubapp "github.com/rcooler/aegrail/hub/internal/hub"
)

type httpMemoryAPITokenRepo struct {
	tokens []domain.HubAPIToken
	nextID int
}

func (r *httpMemoryAPITokenRepo) CreateHubAPIToken(_ context.Context, token domain.HubAPIToken) (domain.HubAPIToken, error) {
	r.nextID++
	token.ID = domain.ID(fmt.Sprintf("tok-%d", r.nextID))
	token.CreatedAt = time.Now().UTC()
	r.tokens = append(r.tokens, token)
	return token, nil
}

func (r *httpMemoryAPITokenRepo) FindHubAPITokenByHash(_ context.Context, hash []byte) (domain.HubAPIToken, bool, error) {
	for _, t := range r.tokens {
		if bytes.Equal(t.TokenHash, hash) {
			return t, true, nil
		}
	}
	return domain.HubAPIToken{}, false, nil
}

func (r *httpMemoryAPITokenRepo) ListHubAPITokens(_ context.Context) ([]domain.HubAPIToken, error) {
	return append([]domain.HubAPIToken(nil), r.tokens...), nil
}

func (r *httpMemoryAPITokenRepo) TouchHubAPIToken(_ context.Context, id domain.ID, usedAt time.Time) error {
	for i := range r.tokens {
		if r.tokens[i].ID == id {
			u := usedAt.UTC()
			r.tokens[i].LastUsedAt = &u
		}
	}
	return nil
}

func (r *httpMemoryAPITokenRepo) RevokeHubAPIToken(_ context.Context, id domain.ID, revokedAt time.Time) (bool, error) {
	for i := range r.tokens {
		if r.tokens[i].ID == id && r.tokens[i].RevokedAt == nil {
			rev := revokedAt.UTC()
			r.tokens[i].RevokedAt = &rev
			return true, nil
		}
	}
	return false, nil
}

func TestAPITokensCRUDAndBearerAuth(t *testing.T) {
	tokenRepo := &httpMemoryAPITokenRepo{}
	invRepo := newHTTPTestInventoryRepository()
	h := hubapp.New(hubapp.Dependencies{Inventory: invRepo, APITokens: tokenRepo})
	router := NewHubRouter(domain.AppMeta{Name: "Aegrail"}, h, HubOptions{})

	// Create token via admin route (local owner mode in unit test).
	createBody := `{"name":"ci-deploy","scopes":["deployments:write"],"org":"acme"}`
	createReq := httptest.NewRequest(http.MethodPost, "/api/v1/access/tokens", bytes.NewBufferString(createBody))
	createRec := httptest.NewRecorder()
	router.ServeHTTP(createRec, createReq)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create status = %d body = %s", createRec.Code, createRec.Body.String())
	}
	var created struct {
		Token     apiTokenResponse `json:"token"`
		Plaintext string           `json:"plaintext"`
	}
	if err := json.NewDecoder(createRec.Body).Decode(&created); err != nil {
		t.Fatalf("decode create: %v", err)
	}
	if created.Plaintext == "" || created.Token.ID == "" {
		t.Fatalf("created = %+v", created)
	}

	// List tokens returns metadata without plaintext.
	listRec := httptest.NewRecorder()
	router.ServeHTTP(listRec, httptest.NewRequest(http.MethodGet, "/api/v1/access/tokens", nil))
	if listRec.Code != http.StatusOK || bytes.Contains(listRec.Body.Bytes(), []byte(created.Plaintext)) {
		t.Fatalf("list status = %d leaked plaintext or failed: %s", listRec.Code, listRec.Body.String())
	}

	// Invalid bearer token is rejected even in local mode.
	badReq := httptest.NewRequest(http.MethodGet, "/api/v1/reports/finding-review?org=acme", nil)
	badReq.Header.Set("Authorization", "Bearer invalid-token")
	badRec := httptest.NewRecorder()
	router.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusUnauthorized {
		t.Fatalf("bad bearer status = %d, want 401", badRec.Code)
	}

	// Wrong scope is rejected.
	wrongScopeReq := httptest.NewRequest(http.MethodGet, "/api/v1/reports/finding-review?org=acme", nil)
	wrongScopeReq.Header.Set("Authorization", "Bearer "+created.Plaintext)
	wrongScopeRec := httptest.NewRecorder()
	router.ServeHTTP(wrongScopeRec, wrongScopeReq)
	if wrongScopeRec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong scope status = %d, want 401", wrongScopeRec.Code)
	}

	// Revoke token.
	revRec := httptest.NewRecorder()
	router.ServeHTTP(revRec, httptest.NewRequest(http.MethodDelete, "/api/v1/access/tokens/"+created.Token.ID, nil))
	if revRec.Code != http.StatusOK {
		t.Fatalf("revoke status = %d body = %s", revRec.Code, revRec.Body.String())
	}
}
