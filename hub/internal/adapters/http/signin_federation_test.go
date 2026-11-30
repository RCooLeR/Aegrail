package httpadapter

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/RCooLeR/kit/webauth/federation"
	"github.com/RCooLeR/kit/webauth/oidcsso"
)

// mockIssuer serves OpenID Connect discovery, keys and a token endpoint on loopback, and signs ID
// tokens for the codes the test hands out, as Google would after the person signed in. The pattern
// of kit's own federation tests.
type mockIssuer struct {
	server *httptest.Server
	key    *rsa.PrivateKey
	mu     sync.Mutex
	codes  map[string]map[string]any
}

const (
	mockClientID     = "aegrail-test"
	mockClientSecret = "client-secret"
)

var federationPublicURL = &url.URL{Scheme: "http", Host: "127.0.0.1:8787"}

func newMockIssuer(t *testing.T) *mockIssuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	issuer := &mockIssuer{key: key, codes: map[string]map[string]any{}}
	issuer.server = httptest.NewServer(http.HandlerFunc(issuer.serve))
	t.Cleanup(issuer.server.Close)
	return issuer
}

func (m *mockIssuer) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	base := m.server.URL
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": base, "authorization_endpoint": base + "/authorize", "token_endpoint": base + "/token",
			"jwks_uri": base + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"},
			"code_challenge_methods_supported": []string{"plain", "S256"}, "token_endpoint_auth_methods_supported": []string{"client_secret_post", "client_secret_basic"},
		})
	case "/keys":
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": "k1", "alg": "RS256", "use": "sig",
			"n": base64.RawURLEncoding.EncodeToString(m.key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(m.key.E)).Bytes()),
		}}})
	case "/token":
		m.mu.Lock()
		claims, ok := m.codes[r.PostFormValue("code")]
		delete(m.codes, r.PostFormValue("code"))
		m.mu.Unlock()
		client, secret, basic := r.BasicAuth()
		verifier := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
		if !ok || !basic || client != mockClientID || secret != mockClientSecret ||
			base64.RawURLEncoding.EncodeToString(verifier[:]) != claims["challenge"] {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
			return
		}
		delete(claims, "challenge")
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "at", "token_type": "Bearer", "id_token": m.sign(claims)})
	default:
		http.NotFound(w, r)
	}
}

func (m *mockIssuer) sign(claims map[string]any) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"k1","typ":"JWT"}`))
	body, _ := json.Marshal(claims)
	signing := header + "." + base64.RawURLEncoding.EncodeToString(body)
	digest := sha256.Sum256([]byte(signing))
	signature, _ := rsa.SignPKCS1v15(rand.Reader, m.key, crypto.SHA256, digest[:])
	return signing + "." + base64.RawURLEncoding.EncodeToString(signature)
}

// authorize plays the person signing in at the issuer and returns the callback query.
func (m *mockIssuer) authorize(t *testing.T, location, subject string) string {
	t.Helper()
	parsed, err := url.Parse(location)
	if err != nil {
		t.Fatal(err)
	}
	query := parsed.Query()
	if query.Get("code_challenge_method") != "S256" || query.Get("client_id") != mockClientID || query.Get("scope") != "openid" ||
		query.Get("redirect_uri") != "http://127.0.0.1:8787/api/v1/federation/callback" {
		t.Fatalf("authorization request = %q", location)
	}
	code := "code-" + query.Get("state")[:12]
	m.mu.Lock()
	m.codes[code] = map[string]any{
		"iss": m.server.URL, "aud": mockClientID, "azp": mockClientID, "sub": subject, "nonce": query.Get("nonce"),
		"iat": time.Now().Add(-time.Minute).Unix(), "exp": time.Now().Add(5 * time.Minute).Unix(),
		"email": "owner@example.test", "email_verified": true, "challenge": query.Get("code_challenge"),
	}
	m.mu.Unlock()
	return "code=" + code + "&state=" + query.Get("state")
}

func newTestFederation(t *testing.T, issuer *mockIssuer) *federation.Flow {
	t.Helper()
	file := federation.File{Issuer: issuer.server.URL, ClientID: mockClientID, ClientSecret: mockClientSecret}
	provider, err := oidcsso.NewLazyProvider(file.Config(federationPublicURL))
	if err != nil {
		t.Fatal(err)
	}
	flow, err := federation.New(federation.Options{
		Provider: provider, Attempts: federation.NewMemoryAttempts(0), PublicURL: federationPublicURL, CookieName: FederationCookie,
	})
	if err != nil {
		t.Fatal(err)
	}
	return flow
}

// startFederation posts the start and returns the issuer address and the attempt cookie.
func (c *signInClient) startFederation(body map[string]any) (string, *http.Cookie) {
	c.t.Helper()
	response := c.do(http.MethodPost, "/api/v1/federation/start", body)
	expect(c.t, response, http.StatusOK, "")
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == FederationCookie {
			if !cookie.HttpOnly || cookie.Path != "/api/v1/federation" {
				c.t.Fatalf("attempt cookie = %+v", cookie)
			}
			return decodeField[string](response, "authorization_url"), cookie
		}
	}
	c.t.Fatalf("no attempt cookie in %v", response.Result().Cookies())
	return "", nil
}

// callback is the browser's top-level return from the issuer: the attempt cookie travels, the
// Strict session cookie does not.
func (c *signInClient) callback(query string, attempt *http.Cookie) (string, *http.Cookie) {
	c.t.Helper()
	request := httptest.NewRequest(http.MethodGet, federation.CallbackPath+"?"+query, nil)
	request.AddCookie(attempt)
	response := httptest.NewRecorder()
	c.router.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther {
		c.t.Fatalf("callback status = %d body = %s", response.Code, response.Body.String())
	}
	var session *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == hubSessionCookieName && cookie.Value != "" {
			session = cookie
		}
	}
	return response.Header().Get("Location"), session
}

func TestGoogleLinkThenSignIn(t *testing.T) {
	clock := time.Now().UTC()
	now := func() time.Time { return clock }
	issuer := newMockIssuer(t)
	router, _ := newSignInRouter(t, HubOptions{Now: now, Federation: newTestFederation(t, issuer), PublicURL: federationPublicURL})
	owner := &signInClient{t: t, router: router}

	status := owner.do(http.MethodGet, "/api/v1/federation", nil)
	expect(t, status, http.StatusOK, "")
	if !decodeField[bool](status, "enabled") || decodeField[bool](status, "passive") {
		t.Fatalf("federation status = %s", status.Body.String())
	}
	expect(t, owner.do(http.MethodPost, "/api/v1/federation/start", map[string]any{"passive": true}), http.StatusBadRequest, "bad_request")

	// A sign-in with an identity nobody linked gets nothing, even before any account exists.
	location, attempt := owner.startFederation(map[string]any{})
	if landing, session := owner.callback(issuer.authorize(t, location, "google-subject-1"), attempt); session != nil || landing != "http://127.0.0.1:8787/dashboard/?signin=failed" {
		t.Fatalf("unlinked sign-in landed on %q with session %v", landing, session)
	}

	// The owner links Google while signed in (a password session that is not ready yet is enough).
	secret := setUpOwnerOverHTTP(t, owner, now)
	clock = clock.Add(time.Minute)
	expect(t, owner.do(http.MethodPost, "/api/v1/session", map[string]string{"login": "owner@example.test", "password": routerTestPassword, "code": routerTOTP(t, secret, clock)}), http.StatusOK, "")
	csrf := owner.csrf
	owner.csrf = ""
	expect(t, owner.do(http.MethodPost, "/api/v1/federation/start", map[string]any{"link": true}), http.StatusForbidden, "csrf_failed")
	owner.csrf = csrf
	location, attempt = owner.startFederation(map[string]any{"link": true})
	linkQuery := issuer.authorize(t, location, "google-subject-1")
	if landing, _ := owner.callback(linkQuery, attempt); landing != "http://127.0.0.1:8787/dashboard/?link=done" {
		t.Fatalf("link landed on %q", landing)
	}
	// A used attempt is gone, so kit cannot tell what it was for: the replay lands as a failed sign-in.
	if landing, _ := owner.callback(linkQuery, attempt); landing != "http://127.0.0.1:8787/dashboard/?signin=failed" {
		t.Fatalf("a replayed link callback landed on %q", landing)
	}
	link := owner.do(http.MethodGet, "/api/v1/session/federation", nil)
	expect(t, link, http.StatusOK, "")
	if !decodeField[bool](link, "linked") || decodeField[string](link, "issuer") != issuer.server.URL || decodeField[string](link, "by") != "owner" {
		t.Fatalf("link status = %s", link.Body.String())
	}

	// A fresh browser signs in through Google alone and is ready without the authenticator.
	browser := &signInClient{t: t, router: router}
	location, attempt = browser.startFederation(map[string]any{})
	query := issuer.authorize(t, location, "google-subject-1")
	landing, session := browser.callback(query, attempt)
	if landing != "http://127.0.0.1:8787/dashboard/" || session == nil || !session.HttpOnly || session.SameSite != http.SameSiteStrictMode {
		t.Fatalf("sign-in landed on %q with session %+v", landing, session)
	}
	browser.cookie = session
	state := browser.do(http.MethodGet, "/api/v1/session", nil)
	if !decodeField[bool](state, "authenticated") || !decodeField[bool](state, "dashboard_ready") || decodeField[string](state, "session_method") != "federation" {
		t.Fatalf("session after Google sign-in = %s", state.Body.String())
	}
	expect(t, browser.do(http.MethodGet, "/api/v1/access/users", nil), http.StatusOK, "")
	if again, again2 := (&signInClient{t: t, router: router}).callback(query, attempt); again != "http://127.0.0.1:8787/dashboard/?signin=failed" || again2 != nil {
		t.Fatalf("a replayed sign-in callback landed on %q", again)
	}

	// The same subject cannot be linked to a second account; another subject does not sign in.
	expect(t, browser.do(http.MethodPost, "/api/v1/access/users", map[string]any{"email": "second@example.test", "access_level": "admin", "password": routerTestPassword, "two_factor_required": false}), http.StatusCreated, "")
	second := &signInClient{t: t, router: router}
	expect(t, second.do(http.MethodPost, "/api/v1/session", map[string]string{"login": "second@example.test", "password": routerTestPassword}), http.StatusOK, "")
	location, attempt = second.startFederation(map[string]any{"link": true})
	if landing, _ := second.callback(issuer.authorize(t, location, "google-subject-1"), attempt); landing != "http://127.0.0.1:8787/dashboard/?link=conflict" {
		t.Fatalf("conflicting link landed on %q", landing)
	}
	location, attempt = (&signInClient{t: t, router: router}).startFederation(map[string]any{})
	if landing, session := second.callback(issuer.authorize(t, location, "google-subject-2"), attempt); session != nil || !strings.HasSuffix(landing, "?signin=failed") {
		t.Fatalf("another subject landed on %q with session %v", landing, session)
	}

	// Unlinking keeps the password; afterwards Google signs nobody in.
	unlinked := owner.do(http.MethodDelete, "/api/v1/session/federation", map[string]any{})
	expect(t, unlinked, http.StatusOK, "")
	if !decodeField[bool](unlinked, "unlinked") {
		t.Fatalf("unlink = %s", unlinked.Body.String())
	}
	location, attempt = (&signInClient{t: t, router: router}).startFederation(map[string]any{})
	if landing, session := owner.callback(issuer.authorize(t, location, "google-subject-1"), attempt); session != nil || !strings.HasSuffix(landing, "?signin=failed") {
		t.Fatalf("unlinked identity landed on %q with session %v", landing, session)
	}
}

func TestGoogleLinkNeedsTheStartingSession(t *testing.T) {
	clock := time.Now().UTC()
	now := func() time.Time { return clock }
	issuer := newMockIssuer(t)
	router, _ := newSignInRouter(t, HubOptions{Now: now, Federation: newTestFederation(t, issuer), PublicURL: federationPublicURL})
	owner := &signInClient{t: t, router: router}
	expect(t, owner.do(http.MethodPost, "/api/v1/setup", map[string]string{"email": "owner@example.test", "password": routerTestPassword}), http.StatusCreated, "")
	location, attempt := owner.startFederation(map[string]any{"link": true})
	expect(t, owner.do(http.MethodDelete, "/api/v1/session", nil), http.StatusNoContent, "")
	if landing, _ := owner.callback(issuer.authorize(t, location, "google-subject-1"), attempt); landing != "http://127.0.0.1:8787/dashboard/?link=failed" {
		t.Fatalf("a link whose session ended landed on %q", landing)
	}
}
