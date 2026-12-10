package httpadapter

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/rcooler/aegrail/hub/internal/domain"
	hubapp "github.com/rcooler/aegrail/hub/internal/hub"
)

func TestGateIPPolicyFeedSignsResponseWithHMACAndBearerToken(t *testing.T) {
	tokenRepo := &httpMemoryAPITokenRepo{}
	invRepo := newHTTPTestInventoryRepository()
	h := hubapp.New(hubapp.Dependencies{Inventory: invRepo, APITokens: tokenRepo})
	secret := "test-gate-hmac-secret"
	router := NewHubRouter(domain.AppMeta{Name: "Aegrail"}, h, HubOptions{GateFeedHMACSecret: secret})

	created, err := h.CreateAPIToken(t.Context(), hubapp.CreateAPITokenInput{
		Name:             "edge-gate",
		Scopes:           []string{hubapp.APITokenScopeGateFeed},
		OrganizationSlug: "acme",
	})
	if err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/gate/ip-policies?org=acme", nil)
	req.Header.Set("Authorization", "Bearer "+created.Plaintext)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}

	var feed hubapp.GateIPPolicyFeed
	if err := json.Unmarshal(rec.Body.Bytes(), &feed); err != nil {
		t.Fatalf("unmarshal feed: %v", err)
	}
	if feed.Schema != hubapp.GateIPFeedSchema {
		t.Fatalf("schema = %q", feed.Schema)
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(rec.Body.Bytes())
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if gotSig := rec.Header().Get("X-Aegrail-Signature"); gotSig != wantSig {
		t.Fatalf("X-Aegrail-Signature = %q, want %q", gotSig, wantSig)
	}
}
