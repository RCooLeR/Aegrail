package httpadapter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rcooler/aegrail/hub/internal/domain"
	hubapp "github.com/rcooler/aegrail/hub/internal/hub"
	"github.com/rcooler/aegrail/hub/internal/ports"
	"github.com/rcooler/aegrail/hub/internal/wire"
)

func TestDecodeIngestBodyDecryptsWireEnvelope(t *testing.T) {
	now := time.Date(2026, 5, 17, 1, 2, 3, 0, time.UTC)
	hubPrivate, hubPublic, err := wire.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair hub returned error: %v", err)
	}
	nodePrivate, nodePublic, err := wire.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair node returned error: %v", err)
	}
	repo := newHTTPTestInventoryRepository()
	agent := repo.agents[repo.hosts[0].ID][0]
	agent.NodePublicKey = nodePublic
	agent.WireProtocol = wire.EnvelopeSchema
	repo.agents[repo.hosts[0].ID][0] = agent

	plaintext := []byte(`{"schema":"aegrail.agent.queue.v1","queued_at":"2026-05-17T01:02:03Z","org":"acme","project":"customer-site","environment":"production","host":"web-01","agent_id":"agt_web_01","batch_id":"b1","events":[{"time":"2026-05-17T01:02:03Z","type":"test.event"}]}`)
	envelope, err := wire.Encrypt(plaintext, agent.AgentID, nodePrivate, hubPublic, now)
	if err != nil {
		t.Fatalf("Encrypt returned error: %v", err)
	}
	body, err := json.Marshal(envelope)
	if err != nil {
		t.Fatalf("Marshal returned error: %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/ingest/events", nil)
	decoded, signature, err := decodeIngestBody(request, body, hubapp.New(hubapp.Dependencies{Inventory: repo}), HubOptions{
		WirePrivateKey:    hubPrivate,
		WireTimestampSkew: time.Minute,
		Now:               func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("decodeIngestBody returned error: %v", err)
	}
	if string(decoded) != string(plaintext) {
		t.Fatalf("decoded = %s, want %s", decoded, plaintext)
	}
	if signature == "" || signature[:8] != "wire:v1:" {
		t.Fatalf("signature = %q, want wire signature", signature)
	}
}

func TestDecodeIngestBodyRejectsRawJSON(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/api/v1/ingest/events", nil)
	_, _, err := decodeIngestBody(request, []byte(`{"batch_id":"raw"}`), hubapp.New(hubapp.Dependencies{}), HubOptions{
		WirePrivateKey: "local-test-key",
		Now:            time.Now,
	})
	if err == nil {
		t.Fatal("decodeIngestBody returned nil error for raw JSON")
	}
}

func TestIsLoopbackRequestDoesNotTrustHostFallback(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/api/v1/inventory/nodes", nil)
	request.RemoteAddr = "not-a-valid-remote-address"
	request.Host = "127.0.0.1"

	if isLoopbackRequest(request) {
		t.Fatal("isLoopbackRequest trusted Host when RemoteAddr could not be parsed")
	}
}

func TestIsLoopbackRequestTrustsSocketRemoteAddress(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/api/v1/inventory/nodes", nil)
	request.RemoteAddr = "127.0.0.1:12345"
	request.Host = "example.com"

	if !isLoopbackRequest(request) {
		t.Fatal("isLoopbackRequest did not trust loopback RemoteAddr")
	}
}

func TestHubRouterListsRuleDefinitions(t *testing.T) {
	router := NewHubRouter(domain.AppMeta{Name: "Aegrail", Binary: "aegrail", Version: "test"}, hubapp.New(hubapp.Dependencies{}), HubOptions{})

	request := httptest.NewRequest(http.MethodGet, "/api/v1/rules?platform=wordpress", nil)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", response.Code, response.Body.String())
	}
	var body struct {
		Count int `json:"count"`
		Rules []struct {
			ID          string   `json:"id"`
			Version     string   `json:"version"`
			Category    string   `json:"category"`
			Platforms   []string `json:"platforms"`
			ActionHints []string `json:"action_hints"`
		} `json:"rules"`
	}
	if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
		t.Fatalf("Decode returned error: %v", err)
	}
	if body.Count == 0 {
		t.Fatalf("body = %#v, want WordPress rules", body)
	}
	if body.Rules[0].Version == "" || body.Rules[0].Category != "database_snapshot" {
		t.Fatalf("first rule = %#v, want versioned database rule", body.Rules[0])
	}
}

func TestHubRouterSetsSecurityHeadersOnAPIAndNotFound(t *testing.T) {
	router := NewHubRouter(domain.AppMeta{Name: "Aegrail", Binary: "aegrail", Version: "test"}, hubapp.New(hubapp.Dependencies{}), HubOptions{})

	apiResponse := httptest.NewRecorder()
	router.ServeHTTP(apiResponse, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if apiResponse.Code != http.StatusOK {
		t.Fatalf("api status = %d body = %s", apiResponse.Code, apiResponse.Body.String())
	}
	assertHubSecurityHeaders(t, apiResponse.Result(), false)

	missingResponse := httptest.NewRecorder()
	router.ServeHTTP(missingResponse, httptest.NewRequest(http.MethodGet, "/missing", nil))
	if missingResponse.Code != http.StatusNotFound {
		t.Fatalf("missing status = %d body = %s", missingResponse.Code, missingResponse.Body.String())
	}
	assertHubSecurityHeaders(t, missingResponse.Result(), false)
}

func TestHubRouterSetsHSTSForTrustedHTTPSForwardedRequest(t *testing.T) {
	router := NewHubRouter(domain.AppMeta{Name: "Aegrail", Binary: "aegrail", Version: "test"}, hubapp.New(hubapp.Dependencies{}), HubOptions{})

	request := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	request.RemoteAddr = "127.0.0.1:12345"
	request.Header.Set("X-Forwarded-Proto", "https")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", response.Code, response.Body.String())
	}
	assertHubSecurityHeaders(t, response.Result(), true)
}

func assertHubSecurityHeaders(t *testing.T, response *http.Response, wantHSTS bool) {
	t.Helper()
	headers := map[string]string{
		"X-Content-Type-Options": "nosniff",
		"Referrer-Policy":        "no-referrer",
		"X-Frame-Options":        "DENY",
		"Permissions-Policy":     "camera=(), microphone=(), geolocation=()",
	}
	for name, want := range headers {
		if got := response.Header.Get(name); got != want {
			t.Fatalf("%s = %q, want %q", name, got, want)
		}
	}
	csp := response.Header.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'self'", "script-src 'self'", "object-src 'none'", "frame-ancestors 'none'"} {
		if !strings.Contains(csp, want) {
			t.Fatalf("Content-Security-Policy = %q, missing %q", csp, want)
		}
	}
	hsts := response.Header.Get("Strict-Transport-Security")
	if wantHSTS && hsts == "" {
		t.Fatalf("Strict-Transport-Security is empty, want HTTPS response header")
	}
	if !wantHSTS && hsts != "" {
		t.Fatalf("Strict-Transport-Security = %q, want empty for plain HTTP", hsts)
	}
}

type failingAgentLookupInventory struct {
	*httpTestInventoryRepository
	err error
}

func (r failingAgentLookupInventory) FindAgentByAgentID(_ context.Context, _ string) (domain.Agent, bool, error) {
	return domain.Agent{}, false, r.err
}

type failingSaveIngestRepository struct {
	ports.IngestRepository
	err error
}

func (r failingSaveIngestRepository) SaveIngestBatch(_ context.Context, _ domain.IngestBatch, _ []domain.IngestEvent) (domain.IngestBatch, []domain.IngestEvent, bool, error) {
	return domain.IngestBatch{}, nil, false, r.err
}

func TestIngestEventsReturns503OnTransientAgentLookupAndSaveErrors(t *testing.T) {
	now := time.Date(2026, 5, 17, 1, 2, 3, 0, time.UTC)
	hubPrivate, hubPublic, err := wire.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair hub: %v", err)
	}
	nodePrivate, nodePublic, err := wire.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair node: %v", err)
	}
	baseInventory := newHTTPTestInventoryRepository()
	agent := baseInventory.agents[baseInventory.hosts[0].ID][0]
	agent.NodePublicKey = nodePublic
	agent.WireProtocol = wire.EnvelopeSchema
	baseInventory.agents[baseInventory.hosts[0].ID][0] = agent

	plaintext := []byte(`{"schema":"aegrail.agent.queue.v1","queued_at":"2026-05-17T01:02:03Z","org":"acme","project":"customer-site","environment":"production","host":"web-01","agent_id":"agt_web_01","batch_id":"b1","events":[{"time":"2026-05-17T01:02:03Z","type":"test.event"}]}`)
	envelope, err := wire.Encrypt(plaintext, agent.AgentID, nodePrivate, hubPublic, now)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	wireBody, err := json.Marshal(envelope)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}

	t.Run("oversized encrypted batch is rejected before storage", func(t *testing.T) {
		router := NewHubRouter(domain.AppMeta{Name: "Aegrail"}, hubapp.New(hubapp.Dependencies{
			Inventory: baseInventory,
			Ingest:    failingSaveIngestRepository{err: errors.New("unexpected storage call")},
		}), HubOptions{WirePrivateKey: hubPrivate, Now: func() time.Time { return now }})
		events := strings.Repeat(`{"type":"test.event"},`, hubapp.MaxIngestEvents) + `{"type":"test.event"}`
		batch := strings.Replace(string(plaintext), `{"time":"2026-05-17T01:02:03Z","type":"test.event"}`, events, 1)
		env, err := wire.EncryptV2([]byte(batch), agent.AgentID, nodePrivate, hubPublic, now)
		if err != nil {
			t.Fatal(err)
		}
		body, err := json.Marshal(env)
		if err != nil {
			t.Fatal(err)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/api/v1/ingest/events", bytes.NewReader(body)))
		if response.Code != http.StatusBadRequest {
			t.Fatalf("status = %d", response.Code)
		}
	})

	t.Run("agent lookup db error returns 503 not 401", func(t *testing.T) {
		router := NewHubRouter(
			domain.AppMeta{Name: "Aegrail"},
			hubapp.New(hubapp.Dependencies{
				Inventory: failingAgentLookupInventory{
					httpTestInventoryRepository: baseInventory,
					err:                         errors.New("postgres connection refused"),
				},
			}),
			HubOptions{WirePrivateKey: hubPrivate, Now: func() time.Time { return now }},
		)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/api/v1/ingest/events", bytes.NewReader(wireBody)))
		if response.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503; body = %s", response.Code, response.Body.String())
		}
		if strings.Contains(response.Body.String(), "postgres") {
			t.Fatalf("response leaked internal error details: %s", response.Body.String())
		}
	})

	t.Run("save batch db error returns 503 not 400", func(t *testing.T) {
		router := NewHubRouter(
			domain.AppMeta{Name: "Aegrail"},
			hubapp.New(hubapp.Dependencies{
				Inventory: baseInventory,
				Ingest:    failingSaveIngestRepository{err: errors.New("pq: deadlock detected")},
			}),
			HubOptions{WirePrivateKey: hubPrivate, Now: func() time.Time { return now }},
		)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/api/v1/ingest/events", bytes.NewReader(wireBody)))
		if response.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503; body = %s", response.Code, response.Body.String())
		}
		if strings.Contains(response.Body.String(), "deadlock") {
			t.Fatalf("response leaked internal error details: %s", response.Body.String())
		}
	})
}

func TestRequestAuditRemoteIPUsesRightmostUntrustedProxyHop(t *testing.T) {
	_, caddyNet, _ := net.ParseCIDR("172.18.0.0/16")
	_, edgeNet, _ := net.ParseCIDR("10.0.0.0/8")
	options := HubOptions{TrustedProxyCIDRs: []*net.IPNet{caddyNet, edgeNet}}

	t.Run("ignores spoofed leftmost X-Forwarded-For", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/session", nil)
		req.RemoteAddr = "172.18.0.2:44321"
		req.Header.Set("X-Forwarded-For", "198.51.100.1, 203.0.113.9, 10.0.0.5")
		if got := requestAuditRemoteIP(req, options); got != "203.0.113.9" {
			t.Fatalf("requestAuditRemoteIP = %q, want 203.0.113.9", got)
		}
	})

	t.Run("ignores X-Forwarded-For from untrusted peer", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/session", nil)
		req.RemoteAddr = "203.0.113.55:44321"
		req.Header.Set("X-Forwarded-For", "198.51.100.1")
		if got := requestAuditRemoteIP(req, options); got != "203.0.113.55" {
			t.Fatalf("requestAuditRemoteIP = %q, want 203.0.113.55", got)
		}
	})
}

func TestSignInRateLimiterIsolatesForwardedClientsBehindTrustedProxy(t *testing.T) {
	_, caddyNet, _ := net.ParseCIDR("172.18.0.0/16")
	router, _ := newSignInRouter(t, HubOptions{TrustedProxyCIDRs: []*net.IPNet{caddyNet}})
	owner := &signInClient{t: t, router: router}
	expect(t, owner.do(http.MethodPost, "/api/v1/setup", map[string]string{"setup_token": routerSetupToken, "email": "owner@example.test", "password": routerTestPassword}), http.StatusCreated, "")

	sendFrom := func(clientIP string, login string, password string) *httptest.ResponseRecorder {
		payload, _ := json.Marshal(map[string]string{"login": login, "password": password})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/session", bytes.NewReader(payload))
		req.RemoteAddr = "172.18.0.2:55555"
		req.Header.Set("X-Forwarded-For", clientIP)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(headerDashboardProto, dashboardProtocol)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}

	for attempt := range defaultAuthRateLimit {
		rec := sendFrom("203.0.113.10", "attacker@example.test", "wrong password!")
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attacker attempt %d status = %d, want 401", attempt+1, rec.Code)
		}
	}
	if rec := sendFrom("203.0.113.10", "attacker@example.test", "wrong password!"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("attacker over-limit status = %d, want 429", rec.Code)
	}
	if rec := sendFrom("203.0.113.20", "owner@example.test", routerTestPassword); rec.Code != http.StatusOK {
		t.Fatalf("other client behind same proxy status = %d, want 200; body = %s", rec.Code, rec.Body.String())
	}
}
