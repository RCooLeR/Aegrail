package httpadapter

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/rcooler/aegrail/hub/internal/adapters/usertest"
	"github.com/rcooler/aegrail/hub/internal/domain"
	hubapp "github.com/rcooler/aegrail/hub/internal/hub"
)

const (
	routerTestPassword = "correct horse battery staple"
	routerSetupToken   = "synthetic-operator-proof-for-testing"
	routerTestSecret   = "local-test-secret"
)

// signInClient drives the router like the dashboard: the protocol header on every call, the
// session cookie and the CSRF token once it has them.
type signInClient struct {
	t      *testing.T
	router http.Handler
	cookie *http.Cookie
	csrf   string
}

func newSignInRouter(t *testing.T, options HubOptions) (http.Handler, *usertest.Users) {
	t.Helper()
	users := usertest.New()
	options.DashboardCSRFSecret = routerTestSecret
	options.SetupToken = routerSetupToken
	router := NewHubRouter(
		domain.AppMeta{Name: "Aegrail", Binary: "aegrail", Version: "test"},
		hubapp.New(hubapp.Dependencies{Users: users, UserSecretKey: routerTestSecret}),
		options,
	)
	return router, users
}

func (c *signInClient) do(method, path string, body any) *httptest.ResponseRecorder {
	c.t.Helper()
	var reader *bytes.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			c.t.Fatal(err)
		}
		reader = bytes.NewReader(raw)
	} else {
		reader = bytes.NewReader(nil)
	}
	request := httptest.NewRequest(method, path, reader)
	request.Header.Set(headerDashboardProto, dashboardProtocol)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if c.cookie != nil {
		request.AddCookie(c.cookie)
	}
	if c.csrf != "" {
		request.Header.Set(headerDashboardCSRF, c.csrf)
	}
	response := httptest.NewRecorder()
	c.router.ServeHTTP(response, request)
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name != hubSessionCookieName {
			continue
		}
		if cookie.MaxAge < 0 || cookie.Value == "" {
			c.cookie, c.csrf = nil, ""
		} else {
			c.cookie = cookie
		}
	}
	if csrf := decodeField[string](response, "csrf_token"); csrf != "" {
		c.csrf = csrf
	}
	return response
}

func decodeField[T any](response *httptest.ResponseRecorder, name string) T {
	var zero T
	var body map[string]json.RawMessage
	if json.Unmarshal(response.Body.Bytes(), &body) != nil {
		return zero
	}
	var value T
	if json.Unmarshal(body[name], &value) != nil {
		return zero
	}
	return value
}

func errorCode(response *httptest.ResponseRecorder) string {
	var body struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(response.Body.Bytes(), &body)
	return body.Error.Code
}

func expect(t *testing.T, response *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if response.Code != status || (code != "" && errorCode(response) != code) {
		t.Fatalf("status = %d code = %q body = %s; want %d %q", response.Code, errorCode(response), response.Body.String(), status, code)
	}
}

func routerTOTP(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		t.Fatalf("decode secret: %v", err)
	}
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(at.Unix()/30))
	mac := hmac.New(sha1.New, key)
	mac.Write(counter[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[offset:offset+4])&0x7fffffff)%1_000_000)
}

// setUpOwnerOverHTTP runs the first visit: setup, then the authenticator, then a sign-in with code.
func setUpOwnerOverHTTP(t *testing.T, client *signInClient, now func() time.Time) string {
	t.Helper()
	expect(t, client.do(http.MethodPost, "/api/v1/setup", map[string]string{"setup_token": routerSetupToken,
		"email": "Owner@Example.test", "display_name": "Owner", "password": routerTestPassword,
	}), http.StatusCreated, "")
	setup := client.do(http.MethodPost, "/api/v1/session/authenticator/setup", map[string]any{})
	expect(t, setup, http.StatusOK, "")
	secret := decodeField[string](setup, "secret")
	expect(t, client.do(http.MethodPost, "/api/v1/session/authenticator", map[string]string{
		"password": routerTestPassword, "setup_token": decodeField[string](setup, "setup_token"), "code": routerTOTP(t, secret, now()),
	}), http.StatusNoContent, "")
	return secret
}

func TestFirstVisitSetupAuthenticatorAndSignIn(t *testing.T) {
	clock := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	now := func() time.Time { return clock }
	router, _ := newSignInRouter(t, HubOptions{Now: now})
	client := &signInClient{t: t, router: router}

	state := client.do(http.MethodGet, "/api/v1/session", nil)
	expect(t, state, http.StatusOK, "")
	if !decodeField[bool](state, "setup_required") || decodeField[bool](state, "authenticated") || !decodeField[bool](state, "login_configured") || decodeField[bool](state, "sso") {
		t.Fatalf("first visit session = %s", state.Body.String())
	}

	bare := httptest.NewRequest(http.MethodPost, "/api/v1/setup", strings.NewReader(`{"email":"a@example.test","password":"correct horse battery"}`))
	bareResponse := httptest.NewRecorder()
	router.ServeHTTP(bareResponse, bare)
	expect(t, bareResponse, http.StatusBadRequest, "bad_request")

	expect(t, client.do(http.MethodPost, "/api/v1/setup", map[string]string{"setup_token": routerSetupToken, "email": "owner@example.test", "password": "short"}), http.StatusBadRequest, "invalid_input")
	created := client.do(http.MethodPost, "/api/v1/setup", map[string]string{"setup_token": routerSetupToken, "email": "Owner@Example.test", "display_name": "Owner", "password": routerTestPassword})
	expect(t, created, http.StatusCreated, "")
	if client.cookie == nil || client.csrf == "" || decodeField[bool](created, "dashboard_ready") {
		t.Fatalf("setup answer = %s; want a session that must turn the authenticator on", created.Body.String())
	}
	stranger := &signInClient{t: t, router: router}
	expect(t, stranger.do(http.MethodPost, "/api/v1/setup", map[string]string{"setup_token": routerSetupToken, "email": "stranger@example.test", "password": routerTestPassword}), http.StatusConflict, "setup_done")

	// Not ready: the dashboard API refuses, the sign-in routes answer.
	blocked := client.do(http.MethodGet, "/api/v1/access/users", nil)
	if blocked.Code != http.StatusForbidden {
		t.Fatalf("unready list status = %d body = %s", blocked.Code, blocked.Body.String())
	}
	status := client.do(http.MethodGet, "/api/v1/session/authenticator", nil)
	expect(t, status, http.StatusOK, "")
	if decodeField[bool](status, "enabled") || !decodeField[bool](status, "available") {
		t.Fatalf("authenticator status = %s", status.Body.String())
	}

	csrf := client.csrf
	client.csrf = ""
	expect(t, client.do(http.MethodPost, "/api/v1/session/authenticator/setup", map[string]any{}), http.StatusForbidden, "csrf_failed")
	client.csrf = "00" + csrf[2:]
	expect(t, client.do(http.MethodPost, "/api/v1/session/authenticator/setup", map[string]any{}), http.StatusForbidden, "csrf_failed")
	client.csrf = csrf

	setup := client.do(http.MethodPost, "/api/v1/session/authenticator/setup", map[string]any{})
	expect(t, setup, http.StatusOK, "")
	secret := decodeField[string](setup, "secret")
	if !strings.HasPrefix(decodeField[string](setup, "uri"), "otpauth://totp/Aegrail:owner@example.test?") || decodeField[string](setup, "setup_token") == "" {
		t.Fatalf("setup = %s", setup.Body.String())
	}
	oldCookie := client.cookie
	expect(t, client.do(http.MethodPost, "/api/v1/session/authenticator", map[string]string{
		"password": routerTestPassword, "setup_token": decodeField[string](setup, "setup_token"), "code": routerTOTP(t, secret, clock),
	}), http.StatusNoContent, "")
	if client.cookie != nil {
		t.Fatal("turning the authenticator on must clear the session cookie")
	}
	client.cookie = oldCookie
	if after := client.do(http.MethodGet, "/api/v1/session", nil); decodeField[bool](after, "authenticated") {
		t.Fatalf("the old session survived turning the authenticator on: %s", after.Body.String())
	}
	client.cookie = nil

	clock = clock.Add(time.Minute)
	expect(t, client.do(http.MethodPost, "/api/v1/session", map[string]string{"login": "owner@example.test", "password": "wrong password!"}), http.StatusUnauthorized, "invalid_login")
	expect(t, client.do(http.MethodPost, "/api/v1/session", map[string]string{"login": "owner@example.test", "password": routerTestPassword}), http.StatusUnauthorized, "authenticator_required")
	expect(t, client.do(http.MethodPost, "/api/v1/session", map[string]string{"login": "owner@example.test", "password": routerTestPassword, "code": "000000"}), http.StatusUnauthorized, "invalid_code")
	code := routerTOTP(t, secret, clock)
	signedIn := client.do(http.MethodPost, "/api/v1/session", map[string]string{"login": "OWNER@example.test", "password": routerTestPassword, "code": code})
	expect(t, signedIn, http.StatusOK, "")
	if !decodeField[bool](signedIn, "dashboard_ready") {
		t.Fatalf("sign-in = %s, want a ready session", signedIn.Body.String())
	}
	expect(t, client.do(http.MethodGet, "/api/v1/access/users", nil), http.StatusOK, "")

	other := &signInClient{t: t, router: router}
	expect(t, other.do(http.MethodPost, "/api/v1/session", map[string]string{"login": "owner@example.test", "password": routerTestPassword, "code": code}), http.StatusUnauthorized, "invalid_code")

	expect(t, client.do(http.MethodDelete, "/api/v1/session", nil), http.StatusNoContent, "")
	if client.cookie != nil {
		t.Fatal("sign-out kept the session cookie")
	}
}

func TestSignInRoutesRefuseWithoutSession(t *testing.T) {
	router, _ := newSignInRouter(t, HubOptions{})
	client := &signInClient{t: t, router: router}
	expect(t, client.do(http.MethodPost, "/api/v1/setup", map[string]string{"setup_token": routerSetupToken, "email": "owner@example.test", "password": routerTestPassword}), http.StatusCreated, "")
	client.cookie, client.csrf = nil, ""
	for _, route := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/session/authenticator"},
		{http.MethodPost, "/api/v1/session/authenticator/setup"},
		{http.MethodGet, "/api/v1/session/federation"},
		{http.MethodDelete, "/api/v1/session/federation"},
	} {
		expect(t, client.do(route.method, route.path, map[string]any{}), http.StatusUnauthorized, "unauthorized")
	}
	expect(t, client.do(http.MethodGet, "/api/v1/federation", nil), http.StatusNotFound, "federation_disabled")
	expect(t, client.do(http.MethodPost, "/api/v1/federation/start", map[string]any{}), http.StatusNotFound, "federation_disabled")
}

func TestSignOutNeedsTheCSRFToken(t *testing.T) {
	router, _ := newSignInRouter(t, HubOptions{})
	client := &signInClient{t: t, router: router}
	expect(t, client.do(http.MethodPost, "/api/v1/setup", map[string]string{"setup_token": routerSetupToken, "email": "owner@example.test", "password": routerTestPassword}), http.StatusCreated, "")
	csrf := client.csrf
	client.csrf = ""
	expect(t, client.do(http.MethodDelete, "/api/v1/session", nil), http.StatusForbidden, "csrf_failed")
	client.csrf = csrf
	expect(t, client.do(http.MethodDelete, "/api/v1/session", nil), http.StatusNoContent, "")
}

func TestSignInLimiterIsScopedPerRouter(t *testing.T) {
	routerOne, _ := newSignInRouter(t, HubOptions{})
	one := &signInClient{t: t, router: routerOne}
	expect(t, one.do(http.MethodPost, "/api/v1/setup", map[string]string{"setup_token": routerSetupToken, "email": "owner@example.test", "password": routerTestPassword}), http.StatusCreated, "")
	one.cookie, one.csrf = nil, ""
	for attempt := range defaultAuthRateLimit {
		response := one.do(http.MethodPost, "/api/v1/session", map[string]string{"login": "owner@example.test", "password": "wrong password!"})
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d status = %d body = %s", attempt+1, response.Code, response.Body.String())
		}
	}
	expect(t, one.do(http.MethodPost, "/api/v1/session", map[string]string{"login": "owner@example.test", "password": routerTestPassword}), http.StatusTooManyRequests, "too_many_attempts")

	routerTwo, _ := newSignInRouter(t, HubOptions{})
	two := &signInClient{t: t, router: routerTwo}
	expect(t, two.do(http.MethodPost, "/api/v1/session", map[string]string{"login": "owner@example.test", "password": "wrong password!"}), http.StatusUnauthorized, "invalid_login")
}

func TestAdminsManageUsersAndResetAuthenticators(t *testing.T) {
	clock := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	now := func() time.Time { return clock }
	router, users := newSignInRouter(t, HubOptions{Now: now})
	owner := &signInClient{t: t, router: router}
	secret := setUpOwnerOverHTTP(t, owner, now)
	clock = clock.Add(time.Minute)
	expect(t, owner.do(http.MethodPost, "/api/v1/session", map[string]string{"login": "owner@example.test", "password": routerTestPassword, "code": routerTOTP(t, secret, clock)}), http.StatusOK, "")

	created := owner.do(http.MethodPost, "/api/v1/access/users", map[string]any{
		"email": "Operator@Example.test", "display_name": "Operator", "access_level": "operator", "password": routerTestPassword, "two_factor_required": false,
	})
	expect(t, created, http.StatusCreated, "")
	var createdBody struct {
		User hubUserResponse `json:"user"`
	}
	_ = json.Unmarshal(created.Body.Bytes(), &createdBody)
	if createdBody.User.Email != "operator@example.test" || createdBody.User.AccessLevel != "operator" || !createdBody.User.HasPassword {
		t.Fatalf("created = %+v", createdBody.User)
	}
	expect(t, owner.do(http.MethodPost, "/api/v1/access/users", map[string]any{"email": "operator@example.test", "password": routerTestPassword}), http.StatusConflict, "")

	operator := &signInClient{t: t, router: router}
	ready := operator.do(http.MethodPost, "/api/v1/session", map[string]string{"login": "operator@example.test", "password": routerTestPassword})
	expect(t, ready, http.StatusOK, "")
	if !decodeField[bool](ready, "dashboard_ready") {
		t.Fatal("an account without required 2FA is ready without an authenticator")
	}
	if response := operator.do(http.MethodPost, "/api/v1/access/users", map[string]any{"email": "x@example.test", "password": routerTestPassword}); response.Code != http.StatusForbidden {
		t.Fatalf("operator creating a user status = %d", response.Code)
	}

	list := owner.do(http.MethodGet, "/api/v1/access/users", nil)
	expect(t, list, http.StatusOK, "")
	if strings.Contains(list.Body.String(), "argon2") || strings.Contains(list.Body.String(), "v3:") {
		t.Fatalf("user list leaks secret material: %s", list.Body.String())
	}
	ownerID := ""
	for _, user := range must(users.ListHubUsers(t.Context())) {
		if user.Email == "owner@example.test" {
			ownerID = string(user.ID)
		}
	}
	reset := owner.do(http.MethodDelete, "/api/v1/access/users/"+ownerID+"/totp", nil)
	expect(t, reset, http.StatusOK, "")
	if after := owner.do(http.MethodGet, "/api/v1/session", nil); decodeField[bool](after, "authenticated") {
		t.Fatal("resetting the authenticator must end the account's sessions")
	}
	expect(t, owner.do(http.MethodDelete, "/api/v1/access/users/"+ownerID, nil), http.StatusUnauthorized, "")
}

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

func TestUnconfiguredUsersKeepTheOpenDashboard(t *testing.T) {
	router := NewHubRouter(domain.AppMeta{Name: "Aegrail"}, hubapp.New(hubapp.Dependencies{}), HubOptions{})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/session", nil))
	if !decodeField[bool](response, "authenticated") || decodeField[bool](response, "auth_configured") || !decodeField[bool](response, "dashboard_ready") {
		t.Fatalf("session without user repository = %s", response.Body.String())
	}
}

func TestPublicURLLandingIgnoresRequestHost(t *testing.T) {
	publicURL, _ := url.Parse("https://dash.example.test")
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "http://evil.example.test/api/v1/federation/callback", nil)
	landOnDashboard(response, request, HubOptions{PublicURL: publicURL}, "signin=failed")
	if location := response.Header().Get("Location"); location != "https://dash.example.test/dashboard/?signin=failed" {
		t.Fatalf("landing = %q", location)
	}
}

func TestHubSessionCookieUsesConfiguredClock(t *testing.T) {
	now := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	request := httptest.NewRequest(http.MethodGet, "https://example.test/", nil)
	for _, test := range []struct {
		name      string
		remaining time.Duration
		maxAge    int
	}{
		{name: "valid", remaining: time.Hour, maxAge: 3600},
		{name: "expired", remaining: -time.Second, maxAge: -1},
	} {
		t.Run(test.name, func(t *testing.T) {
			expiresAt := now.Add(test.remaining)
			cookie := hubSessionCookie("synthetic-session", expiresAt, request, HubOptions{Now: func() time.Time { return now }})
			if cookie.MaxAge != test.maxAge || !cookie.Expires.Equal(expiresAt) {
				t.Fatalf("cookie lifetime = (%d, %s), want (%d, %s)", cookie.MaxAge, cookie.Expires, test.maxAge, expiresAt)
			}
			if !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteStrictMode {
				t.Fatalf("cookie security = (HttpOnly %t, Secure %t, SameSite %v)", cookie.HttpOnly, cookie.Secure, cookie.SameSite)
			}
		})
	}
}

func TestSetupRequiresOperatorProof(t *testing.T) {
	for _, configured := range []string{"", "short"} {
		h := hubapp.New(hubapp.Dependencies{Users: usertest.New(), UserSecretKey: routerTestSecret})
		r := NewHubRouter(domain.AppMeta{}, h, HubOptions{DashboardCSRFSecret: routerTestSecret, SetupToken: configured})
		c := &signInClient{t: t, router: r}
		expect(t, c.do(http.MethodPost, "/api/v1/setup", map[string]string{"email": "first@example.test", "password": routerTestPassword, "setup_token": configured}), http.StatusForbidden, "setup_disabled")
	}
	router, users := newSignInRouter(t, HubOptions{})
	client := &signInClient{t: t, router: router}
	for _, token := range []string{"", "wrong"} {
		body := map[string]string{"email": "first@example.test", "password": routerTestPassword}
		if token != "" {
			body["setup_token"] = token
		}
		if got := client.do(http.MethodPost, "/api/v1/setup", body); got.Code != http.StatusForbidden || client.cookie != nil {
			t.Errorf("setup without proof returned %d", got.Code)
		}
	}
	if count, err := users.CountHubUsers(t.Context()); err != nil || count != 0 {
		t.Fatal("unverified setup created an account")
	}
}

func TestAdminCannotManageOwners(t *testing.T) {
	now := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	router, users := newSignInRouter(t, HubOptions{Now: func() time.Time { return now }})
	owner := &signInClient{t: t, router: router}
	secret := setUpOwnerOverHTTP(t, owner, func() time.Time { return now })
	now = now.Add(time.Minute)
	expect(t, owner.do(http.MethodPost, "/api/v1/session", map[string]string{"login": "owner@example.test", "password": routerTestPassword, "code": routerTOTP(t, secret, now)}), http.StatusOK, "")
	path := "/api/v1/access/users"
	first := must(users.ListHubUsers(t.Context()))[0]
	create := func(client *signInClient, name, role string) *httptest.ResponseRecorder {
		return client.do(http.MethodPost, path, map[string]any{"email": name + "@example.test", "access_level": role, "password": routerTestPassword})
	}
	expect(t, create(owner, "second", "owner"), http.StatusCreated, "")
	expect(t, create(owner, "admin", "admin"), http.StatusCreated, "")
	admin := &signInClient{t: t, router: router}
	expect(t, admin.do(http.MethodPost, "/api/v1/session", map[string]string{"login": "admin@example.test", "password": routerTestPassword}), http.StatusOK, "")
	viewer := create(admin, "viewer", "viewer")
	expect(t, viewer, http.StatusCreated, "")
	target := path + "/" + string(first.ID)
	for _, resp := range []*httptest.ResponseRecorder{
		create(admin, "third", " OWNER "),
		admin.do(http.MethodPatch, path+"/"+string(decodeField[hubUserResponse](viewer, "user").ID), map[string]string{"access_level": "owner"}),
		admin.do(http.MethodPatch, target, map[string]string{"access_level": "admin", "status": "disabled"}),
		admin.do(http.MethodDelete, target+"/totp", nil),
		admin.do(http.MethodDelete, target, nil),
	} {
		if resp.Code != http.StatusForbidden {
			t.Errorf("admin owner operation returned %d", resp.Code)
		}
	}
}
