package httpadapter

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/RCooLeR/kit/jsonhttp"
	"github.com/RCooLeR/kit/webauth"
	"github.com/RCooLeR/kit/webauth/federation"
	"github.com/go-chi/chi/v5"
	"github.com/rcooler/aegrail/hub/internal/bootstrap"
	"github.com/rcooler/aegrail/hub/internal/domain"
	hubapp "github.com/rcooler/aegrail/hub/internal/hub"
	"github.com/rs/zerolog"
)

// Dashboard sign-in on the API every RCooLeR app answers (web-kit README "Sign-in"), so
// @rcooler/react-signin's SignInCard and SecurityPanel fit the Hub unchanged: password and
// authenticator code on /session, Sign in with Google through kit's federation flow, and the
// account's own /session/authenticator and /session/federation. Errors on these routes are kit
// jsonhttp envelopes; the components read only their code.
//
// Every non-GET route needs the dashboard protocol header (a custom header forces a CORS preflight,
// so no cross-site form can post), and every route that acts on a session also needs the CSRF
// token. The federation callback is a top-level GET from the issuer, protected by kit's state and
// host-only attempt cookie.

const (
	// FederationCookie carries a started Google sign-in or link.
	FederationCookie = "aegrail_oidc"
	// signInAddressLimit is the sign-in attempts per minute from one peer address, all logins.
	signInAddressLimit = 30
	// callbackLimit is the federation callbacks per minute from one peer address.
	callbackLimit = 30
)

// The codes of the shared sign-in API.
const (
	codeBadRequest               = "bad_request"
	codeUnauthorized             = "unauthorized"
	codeInvalidLogin             = "invalid_login"
	codeAuthenticatorRequired    = "authenticator_required"
	codeInvalidCode              = "invalid_code"
	codeTooManyAttempts          = "too_many_attempts"
	codeSetupDone                = "setup_done"
	codeInvalidInput             = "invalid_input"
	codeAuthenticatorOn          = "authenticator_on"
	codeNoAuthenticator          = "no_authenticator"
	codeAuthenticatorUnavailable = "authenticator_unavailable"
	codeSetupExpired             = "setup_expired"
	codeOnlySignIn               = "only_sign_in"
	codeFederationDisabled       = "federation_disabled"
	codeFederationUnavailable    = "federation_unavailable"
	codeCSRF                     = "csrf_failed"
	codeInternal                 = "internal"
)

func registerSignInRoutes(router chi.Router, hub *hubapp.Hub, options HubOptions) {
	router.Get("/api/v1/session", sessionStateHandler(hub, options))
	router.Post("/api/v1/session", signInHandler(hub, options))
	router.Delete("/api/v1/session", signOutHandler(hub, options))
	router.Post("/api/v1/setup", setupHandler(hub, options))
	router.Get("/api/v1/federation", federationStatusHandler(options))
	router.Post(federation.StartPath, federationStartHandler(hub, options))
	router.Get(bootstrap.GoogleCallbackPath, googleCallbackHandler)
	router.Get(federation.CallbackPath, federationCallbackHandler(hub, options))
	router.Get("/api/v1/session/authenticator", authenticatorStatusHandler(hub, options))
	router.Post("/api/v1/session/authenticator/setup", authenticatorSetupHandler(hub, options))
	router.Post("/api/v1/session/authenticator", authenticatorEnableHandler(hub, options))
	router.Delete("/api/v1/session/authenticator", authenticatorDisableHandler(hub, options))
	router.Get("/api/v1/session/federation", linkStatusHandler(hub, options))
	router.Delete("/api/v1/session/federation", unlinkHandler(hub, options))
}

// logger is the router's logger, or one that writes nothing.
func (o HubOptions) logger() *zerolog.Logger {
	if o.Logger == nil {
		nop := zerolog.Nop()
		return &nop
	}
	return o.Logger
}

func writeSignInError(w http.ResponseWriter, status int, code string, message string) {
	_ = jsonhttp.WriteError(w, status, code, message)
}

// writeSignInFailure answers a Hub error with its code of the shared API.
func writeSignInFailure(w http.ResponseWriter, options HubOptions, err error) {
	switch {
	case errors.Is(err, hubapp.ErrHubInvalidCredentials):
		writeSignInError(w, http.StatusUnauthorized, codeInvalidLogin, "invalid email or password")
	case errors.Is(err, hubapp.ErrHubAuthenticatorNeeded):
		writeSignInError(w, http.StatusUnauthorized, codeAuthenticatorRequired, "authenticator code required")
	case errors.Is(err, hubapp.ErrHubInvalidCode):
		writeSignInError(w, http.StatusUnauthorized, codeInvalidCode, "invalid authenticator code")
	case errors.Is(err, hubapp.ErrHubTooManyAttempts):
		writeSignInError(w, http.StatusTooManyRequests, codeTooManyAttempts, "too many attempts")
	case errors.Is(err, hubapp.ErrHubSetupDone):
		writeSignInError(w, http.StatusConflict, codeSetupDone, "the Hub is already set up")
	case errors.Is(err, hubapp.ErrHubAuthenticatorOn):
		writeSignInError(w, http.StatusConflict, codeAuthenticatorOn, "the authenticator is already on")
	case errors.Is(err, hubapp.ErrHubNoAuthenticator):
		writeSignInError(w, http.StatusConflict, codeNoAuthenticator, "no authenticator is on")
	case errors.Is(err, hubapp.ErrHubAuthenticatorBlocked):
		writeSignInError(w, http.StatusServiceUnavailable, codeAuthenticatorUnavailable, "authenticator apps are unavailable")
	case errors.Is(err, hubapp.ErrHubTOTPSetupExpired):
		writeSignInError(w, http.StatusConflict, codeSetupExpired, "the authenticator setup expired; start again")
	case errors.Is(err, hubapp.ErrHubOnlySignIn):
		writeSignInError(w, http.StatusConflict, codeOnlySignIn, "single sign-on is this account's only sign-in")
	case errors.Is(err, hubapp.ErrHubAuthRequired):
		writeSignInError(w, http.StatusUnauthorized, codeUnauthorized, "sign in first")
	case errors.Is(err, context.Canceled):
		writeSignInError(w, http.StatusServiceUnavailable, codeInternal, "request cancelled")
	default:
		options.logger().Error().Err(err).Msg("dashboard sign-in failed")
		writeSignInError(w, http.StatusInternalServerError, codeInternal, "internal server error")
	}
}

func authRequest(r *http.Request, options HubOptions) hubapp.AuthRequest {
	return hubapp.AuthRequest{Now: options.Now().UTC(), RemoteIP: requestAuditRemoteIP(r, options), UserAgent: r.UserAgent()}
}

// requireDashboardProtocol answers false (and the error) for a request without the protocol header.
func requireDashboardProtocol(w http.ResponseWriter, r *http.Request) bool {
	if strings.TrimSpace(r.Header.Get(headerDashboardProto)) != dashboardProtocol {
		writeSignInError(w, http.StatusBadRequest, codeBadRequest, "dashboard protocol header is required")
		return false
	}
	return true
}

// signInSession is the signed-in account of a sign-in route. A session that is not dashboard-ready
// is enough: it may turn its authenticator on. With csrf, a mutating request also needs the token.
type signInSession struct {
	user    domain.HubUser
	session domain.HubUserSession
	token   string
}

func requireSignInSession(w http.ResponseWriter, r *http.Request, hub *hubapp.Hub, options HubOptions) (signInSession, bool) {
	if hub == nil || !hub.HubUsersConfigured() {
		writeSignInError(w, http.StatusUnauthorized, codeUnauthorized, "sign in first")
		return signInSession{}, false
	}
	token := hubSessionToken(r)
	user, session, ok, err := hub.HubSessionUser(r.Context(), token, options.Now())
	if err != nil {
		writeSignInFailure(w, options, err)
		return signInSession{}, false
	}
	if !ok {
		writeSignInError(w, http.StatusUnauthorized, codeUnauthorized, "sign in first")
		return signInSession{}, false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		if err := verifyDashboardCSRF(r, options); err != nil {
			writeSignInError(w, http.StatusForbidden, codeCSRF, err.Error())
			return signInSession{}, false
		}
	}
	return signInSession{user: user, session: session, token: token}, true
}

// allowSignInAttempt applies one limit to key: in Redis when configured, and always in process.
func allowSignInAttempt(r *http.Request, hub *hubapp.Hub, options HubOptions, limiter *webauth.Limiter, limit int, key string) (bool, error) {
	remote := strings.TrimSpace(requestAuditRemoteIP(r, options))
	if remote == "" {
		remote = "unknown"
	}
	key = remote + "|" + key
	if hub != nil {
		allowed, err := hub.AllowRateLimit(r.Context(), "auth:"+key, limit, defaultAuthRateWindow)
		if err != nil || !allowed {
			return allowed, err
		}
	}
	return limiter.Allow(key), nil
}

// limitSignIn answers 429 when key is over its limit and reports whether the request may go on.
func limitSignIn(w http.ResponseWriter, r *http.Request, hub *hubapp.Hub, options HubOptions, limiter *webauth.Limiter, limit int, key string) bool {
	allowed, err := allowSignInAttempt(r, hub, options, limiter, limit, key)
	if err != nil {
		writeSignInFailure(w, options, err)
		return false
	}
	if !allowed {
		writeSignInError(w, http.StatusTooManyRequests, codeTooManyAttempts, "too many attempts")
		return false
	}
	return true
}

type sessionStateResponse struct {
	Authenticated   bool             `json:"authenticated"`
	LoginConfigured bool             `json:"login_configured"`
	SSO             bool             `json:"sso"`
	AuthConfigured  bool             `json:"auth_configured"`
	SetupRequired   bool             `json:"setup_required"`
	Protocol        string           `json:"protocol"`
	CSRFToken       string           `json:"csrf_token,omitempty"`
	DashboardReady  bool             `json:"dashboard_ready"`
	SessionMethod   string           `json:"session_method,omitempty"`
	User            *hubUserResponse `json:"user,omitempty"`
}

// sessionStateHandler: GET /api/v1/session.
func sessionStateHandler(hub *hubapp.Hub, options HubOptions) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		state := sessionStateResponse{LoginConfigured: true, SSO: options.Federation != nil, Protocol: dashboardProtocol}
		if hub == nil || !hub.HubUsersConfigured() {
			state.Authenticated, state.DashboardReady = true, true
			_ = jsonhttp.WriteJSON(w, http.StatusOK, state)
			return
		}
		state.AuthConfigured = true
		usersExist, err := hub.HubUsersExist(r.Context())
		if err != nil {
			writeSignInFailure(w, options, err)
			return
		}
		if !usersExist {
			state.SetupRequired = true
			_ = jsonhttp.WriteJSON(w, http.StatusOK, state)
			return
		}
		token := hubSessionToken(r)
		user, session, ok, err := hub.HubSessionUser(r.Context(), token, options.Now())
		if err != nil {
			writeSignInFailure(w, options, err)
			return
		}
		if ok {
			record := hubUserRecord(user)
			state.Authenticated = true
			state.CSRFToken = dashboardCSRFToken(options, token)
			state.DashboardReady = hubapp.HubSessionReady(user, session)
			state.SessionMethod = session.Method
			state.User = &record
		}
		_ = jsonhttp.WriteJSON(w, http.StatusOK, state)
	}
}

// signInHandler: POST /api/v1/session with {login, password, code?}.
func signInHandler(hub *hubapp.Hub, options HubOptions) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if hub == nil || !hub.HubUsersConfigured() {
			writeSignInError(w, http.StatusNotFound, codeBadRequest, "dashboard sign-in is not configured")
			return
		}
		if !requireDashboardProtocol(w, r) {
			return
		}
		var request struct {
			Login    string `json:"login"`
			Password string `json:"password"`
			Code     string `json:"code"`
		}
		if err := decodeJSONBody(w, r, &request); err != nil {
			writeSignInError(w, http.StatusBadRequest, codeBadRequest, "invalid JSON body")
			return
		}
		login := strings.ToLower(strings.TrimSpace(request.Login))
		if !limitSignIn(w, r, hub, options, options.addressLimiter, signInAddressLimit, "sign-in") ||
			!limitSignIn(w, r, hub, options, options.authLimiter, defaultAuthRateLimit, "login:"+login) {
			return
		}
		result, err := hub.SignInWithPassword(r.Context(), hubapp.PasswordSignInInput{
			AuthRequest: authRequest(r, options),
			Email:       login,
			Password:    request.Password,
			Code:        request.Code,
		})
		if err != nil {
			writeSignInFailure(w, options, err)
			return
		}
		writeNewSession(w, r, options, result, http.StatusOK)
	}
}

// writeNewSession sets the session cookie and answers what the dashboard needs next.
func writeNewSession(w http.ResponseWriter, r *http.Request, options HubOptions, result hubapp.SignInResult, status int) {
	http.SetCookie(w, hubSessionCookie(result.Token, result.ExpiresAt, r, options))
	record := hubUserRecord(result.User)
	w.Header().Set("Cache-Control", "no-store")
	_ = jsonhttp.WriteJSON(w, status, map[string]any{
		"protocol":        dashboardProtocol,
		"csrf_token":      dashboardCSRFToken(options, result.Token),
		"dashboard_ready": hubapp.HubSessionReady(result.User, result.Session),
		"user":            record,
		"expires_at":      result.ExpiresAt,
	})
}

// signOutHandler: DELETE /api/v1/session.
func signOutHandler(hub *hubapp.Hub, options HubOptions) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDashboardProtocol(w, r) {
			return
		}
		token := hubSessionToken(r)
		if token != "" && hub != nil {
			if err := verifyDashboardCSRF(r, options); err != nil {
				writeSignInError(w, http.StatusForbidden, codeCSRF, err.Error())
				return
			}
			if err := hub.SignOut(r.Context(), token, authRequest(r, options)); err != nil {
				writeSignInFailure(w, options, err)
				return
			}
		}
		http.SetCookie(w, clearHubSessionCookie(r, options))
		w.WriteHeader(http.StatusNoContent)
	}
}

// setupHandler: POST /api/v1/setup, the first visit of a Hub without accounts. The first account
// becomes the owner and is signed in; afterwards the route answers 409 setup_done.
func setupHandler(hub *hubapp.Hub, options HubOptions) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if hub == nil || !hub.HubUsersConfigured() {
			writeSignInError(w, http.StatusNotFound, codeBadRequest, "dashboard sign-in is not configured")
			return
		}
		if !requireDashboardProtocol(w, r) {
			return
		}
		var request struct {
			SetupToken  string `json:"setup_token"`
			Email       string `json:"email"`
			DisplayName string `json:"display_name"`
			Password    string `json:"password"`
		}
		if err := decodeJSONBody(w, r, &request); err != nil {
			writeSignInError(w, http.StatusBadRequest, codeBadRequest, "invalid JSON body")
			return
		}
		if !limitSignIn(w, r, hub, options, options.authLimiter, defaultAuthRateLimit, "setup") {
			return
		}
		if exists, err := hub.HubUsersExist(r.Context()); err != nil {
			writeSignInFailure(w, options, err)
			return
		} else if exists {
			writeSignInFailure(w, options, hubapp.ErrHubSetupDone)
			return
		}
		expected := strings.TrimSpace(options.SetupToken)
		if len(expected) < 32 {
			writeSignInError(w, http.StatusForbidden, "setup_disabled", "the operator must configure a setup token")
			return
		}
		if subtle.ConstantTimeCompare([]byte(expected), []byte(request.SetupToken)) != 1 {
			writeSignInError(w, http.StatusForbidden, "invalid_setup_token", "a valid setup token is required")
			return
		}
		result, err := hub.SetUpFirstOwner(r.Context(), hubapp.SetUpFirstOwnerInput{
			AuthRequest: authRequest(r, options),
			Email:       request.Email,
			DisplayName: request.DisplayName,
			Password:    request.Password,
		})
		switch {
		case err == nil:
			writeNewSession(w, r, options, result, http.StatusCreated)
		case errors.Is(err, hubapp.ErrHubSetupDone), errors.Is(err, hubapp.ErrHubTooManyAttempts):
			writeSignInFailure(w, options, err)
		case isInputError(err):
			writeSignInError(w, http.StatusBadRequest, codeInvalidInput, err.Error())
		default:
			writeSignInFailure(w, options, err)
		}
	}
}

// isInputError reports a validation error of the setup form (email, password length).
func isInputError(err error) bool {
	message := err.Error()
	return strings.HasPrefix(message, "email ") || strings.HasPrefix(message, "password ")
}

// federationStatusHandler: GET /api/v1/federation. 404 when Google sign-in is not configured.
func federationStatusHandler(options HubOptions) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if options.Federation == nil {
			writeSignInError(w, http.StatusNotFound, codeFederationDisabled, "single sign-on is not configured")
			return
		}
		// No passive check: with Google it would send every new tab through Google and back.
		_ = jsonhttp.WriteJSON(w, http.StatusOK, map[string]any{"enabled": true, "passive": false, "social_providers": []string{}})
	}
}

// federationStartHandler: POST /api/v1/federation/start with {} (sign in) or {link: true}.
func federationStartHandler(hub *hubapp.Hub, options HubOptions) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if options.Federation == nil || hub == nil || !hub.HubUsersConfigured() {
			writeSignInError(w, http.StatusNotFound, codeFederationDisabled, "single sign-on is not configured")
			return
		}
		if !requireDashboardProtocol(w, r) {
			return
		}
		var request struct {
			Passive  bool   `json:"passive"`
			Provider string `json:"provider"`
			Link     bool   `json:"link"`
		}
		if err := decodeJSONBody(w, r, &request); err != nil || request.Passive || request.Provider != "" {
			writeSignInError(w, http.StatusBadRequest, codeBadRequest, "send {} to sign in or {\"link\": true} to link")
			return
		}
		if !limitSignIn(w, r, hub, options, options.authLimiter, defaultAuthRateLimit, "federation-start") {
			return
		}
		start := federation.Request{Purpose: federation.PurposeSignIn}
		if request.Link {
			current, ok := requireSignInSession(w, r, hub, options)
			if !ok {
				return
			}
			start.Purpose, start.Account = federation.PurposeLink, string(current.user.ID)
		}
		if token := hubSessionToken(r); token != "" {
			// The Strict session cookie stays home on the way back from the issuer: the digest says
			// which session started the attempt (a sign-in ends it, a link needs it still valid).
			start.Carry = hex.EncodeToString(webauth.HashToken(token))
		}
		location, err := options.Federation.Start(r.Context(), w, start)
		switch {
		case errors.Is(err, federation.ErrBadRequest):
			writeSignInError(w, http.StatusBadRequest, codeBadRequest, "that sign-in cannot start")
			return
		case err != nil:
			options.logger().Warn().Err(err).Msg("single sign-on could not start")
			writeSignInError(w, http.StatusServiceUnavailable, codeFederationUnavailable, "single sign-on is unavailable")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		_ = jsonhttp.WriteJSON(w, http.StatusOK, map[string]string{"authorization_url": location})
	}
}

// googleCallbackHandler returns to the kit's completion path so the browser sends its
// host-only attempt cookie, which remains scoped to /api/v1/federation.
func googleCallbackHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	location := federation.CallbackPath
	if r.URL.RawQuery != "" {
		location += "?" + r.URL.RawQuery
	}
	http.Redirect(w, r, location, http.StatusSeeOther)
}

// federationCallbackHandler: GET /api/v1/federation/callback, where the public callback sends the browser
// back. Every answer redirects to the dashboard at the public URL with one of the shared query
// values; none carries the issuer's code, tokens or errors.
func federationCallbackHandler(hub *hubapp.Hub, options HubOptions) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if options.Federation == nil || hub == nil || !hub.HubUsersConfigured() {
			landOnDashboard(w, r, options, "signin=failed")
			return
		}
		if allowed, err := allowSignInAttempt(r, hub, options, options.addressLimiter, callbackLimit, "federation-callback"); err != nil || !allowed {
			landOnDashboard(w, r, options, "signin=failed")
			return
		}
		result, err := options.Federation.Finish(w, r)
		switch {
		case err != nil:
			options.logger().Info().Err(err).Msg("single sign-on callback rejected")
			if result.Purpose == federation.PurposeLink {
				landOnDashboard(w, r, options, "link=failed")
			} else {
				landOnDashboard(w, r, options, "signin=failed")
			}
		case result.Interaction:
			landOnDashboard(w, r, options, "signin=local")
		case result.Purpose == federation.PurposeLink:
			landOnDashboard(w, r, options, linkFederatedIdentity(r, hub, options, result))
		default:
			landOnDashboard(w, r, options, federatedSignIn(w, r, hub, options, result))
		}
	}
}

// carriedSession is the session digest a start carried, or nil.
func carriedSession(result federation.Result) []byte {
	digest, err := hex.DecodeString(result.Carry)
	if err != nil || len(digest) != 32 {
		return nil
	}
	return digest
}

// linkFederatedIdentity links the identity to the account, for the session that started it.
func linkFederatedIdentity(r *http.Request, hub *hubapp.Hub, options HubOptions, result federation.Result) string {
	user, ok, err := hub.SessionUserByHash(r.Context(), carriedSession(result), options.Now())
	if err != nil || !ok || string(user.ID) != result.Account {
		return "link=failed"
	}
	err = hub.LinkIdentity(r.Context(), hubapp.LinkIdentityInput{
		AuthRequest: authRequest(r, options),
		UserID:      user.ID,
		Issuer:      result.Identity.Issuer,
		Subject:     result.Identity.Subject,
	})
	switch {
	case err == nil:
		return "link=done"
	case errors.Is(err, hubapp.ErrHubIdentityConflict):
		return "link=conflict"
	default:
		options.logger().Error().Err(err).Msg("single sign-on link failed")
		return "link=failed"
	}
}

// federatedSignIn starts a session for the linked identity and ends the browser's previous one.
func federatedSignIn(w http.ResponseWriter, r *http.Request, hub *hubapp.Hub, options HubOptions, result federation.Result) string {
	signedIn, err := hub.SignInWithIdentity(r.Context(), hubapp.IdentitySignInInput{
		AuthRequest: authRequest(r, options),
		Issuer:      result.Identity.Issuer,
		Subject:     result.Identity.Subject,
	})
	if err != nil {
		if !errors.Is(err, hubapp.ErrHubIdentityNotLinked) {
			options.logger().Error().Err(err).Msg("single sign-on sign-in failed")
		}
		return "signin=failed"
	}
	http.SetCookie(w, hubSessionCookie(signedIn.Token, signedIn.ExpiresAt, r, options))
	if previous := carriedSession(result); previous != nil {
		_ = hub.EndHubSession(r.Context(), previous) // the session this browser had before; gone is fine
	}
	return ""
}

// landOnDashboard redirects to the dashboard at the public URL, never to an address from the request.
func landOnDashboard(w http.ResponseWriter, r *http.Request, options HubOptions, query string) {
	target := "/dashboard/"
	if options.PublicURL != nil {
		target = strings.TrimRight(options.PublicURL.String(), "/") + "/dashboard/"
	}
	if query != "" {
		target += "?" + query
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// authenticatorStatusHandler: GET /api/v1/session/authenticator.
func authenticatorStatusHandler(hub *hubapp.Hub, options HubOptions) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		current, ok := requireSignInSession(w, r, hub, options)
		if !ok {
			return
		}
		status, err := hub.AuthenticatorStatus(r.Context(), current.user)
		if err != nil {
			writeSignInFailure(w, options, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		_ = jsonhttp.WriteJSON(w, http.StatusOK, map[string]bool{"enabled": status.Enabled, "available": status.Available})
	}
}

// authenticatorSetupHandler: POST /api/v1/session/authenticator/setup answers a new seed once.
func authenticatorSetupHandler(hub *hubapp.Hub, options HubOptions) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		current, ok := requireSignInSession(w, r, hub, options)
		if !ok {
			return
		}
		setup, err := hub.BeginAuthenticator(r.Context(), current.user, options.Now())
		if err != nil {
			writeSignInFailure(w, options, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		_ = jsonhttp.WriteJSON(w, http.StatusOK, map[string]string{"secret": setup.Secret, "uri": setup.URI, "setup_token": setup.SetupToken})
	}
}

// authenticatorEnableHandler: POST /api/v1/session/authenticator with {password, setup_token, code}.
// Every session of the account ends, this one too.
func authenticatorEnableHandler(hub *hubapp.Hub, options HubOptions) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		current, ok := requireSignInSession(w, r, hub, options)
		if !ok {
			return
		}
		var request struct {
			Password   string `json:"password"`
			SetupToken string `json:"setup_token"`
			Code       string `json:"code"`
		}
		if err := decodeJSONBody(w, r, &request); err != nil {
			writeSignInError(w, http.StatusBadRequest, codeBadRequest, "invalid JSON body")
			return
		}
		if !limitSignIn(w, r, hub, options, options.authLimiter, defaultAuthRateLimit, "authenticator:"+string(current.user.ID)) {
			return
		}
		if err := hub.EnableAuthenticator(r.Context(), current.user, hubapp.EnableAuthenticatorInput{
			AuthRequest: authRequest(r, options),
			Password:    request.Password,
			SetupToken:  request.SetupToken,
			Code:        request.Code,
		}); err != nil {
			writeSignInFailure(w, options, err)
			return
		}
		http.SetCookie(w, clearHubSessionCookie(r, options))
		w.WriteHeader(http.StatusNoContent)
	}
}

// authenticatorDisableHandler: DELETE /api/v1/session/authenticator with {password, code}.
func authenticatorDisableHandler(hub *hubapp.Hub, options HubOptions) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		current, ok := requireSignInSession(w, r, hub, options)
		if !ok {
			return
		}
		var request struct {
			Password string `json:"password"`
			Code     string `json:"code"`
		}
		if err := decodeJSONBody(w, r, &request); err != nil {
			writeSignInError(w, http.StatusBadRequest, codeBadRequest, "invalid JSON body")
			return
		}
		if !limitSignIn(w, r, hub, options, options.authLimiter, defaultAuthRateLimit, "authenticator:"+string(current.user.ID)) {
			return
		}
		if err := hub.DisableAuthenticator(r.Context(), current.user, hubapp.DisableAuthenticatorInput{
			AuthRequest: authRequest(r, options),
			Password:    request.Password,
			Code:        request.Code,
		}); err != nil {
			writeSignInFailure(w, options, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// linkStatusHandler: GET /api/v1/session/federation.
func linkStatusHandler(hub *hubapp.Hub, options HubOptions) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		current, ok := requireSignInSession(w, r, hub, options)
		if !ok {
			return
		}
		identity, linked, err := hub.HubUserIdentity(r.Context(), current.user.ID)
		if err != nil {
			writeSignInFailure(w, options, err)
			return
		}
		status := struct {
			Enabled  bool       `json:"enabled"`
			Linked   bool       `json:"linked"`
			Issuer   string     `json:"issuer,omitempty"`
			LinkedAt *time.Time `json:"linked_at,omitempty"`
			By       string     `json:"by,omitempty"`
		}{Enabled: options.Federation != nil}
		if linked {
			status.Linked, status.Issuer, status.LinkedAt, status.By = true, identity.Issuer, &identity.LinkedAt, identity.LinkedBy
		}
		w.Header().Set("Cache-Control", "no-store")
		_ = jsonhttp.WriteJSON(w, http.StatusOK, status)
	}
}

// unlinkHandler: DELETE /api/v1/session/federation removes the account's identity.
func unlinkHandler(hub *hubapp.Hub, options HubOptions) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		current, ok := requireSignInSession(w, r, hub, options)
		if !ok {
			return
		}
		removed, err := hub.UnlinkIdentity(r.Context(), current.user, authRequest(r, options))
		if err != nil {
			writeSignInFailure(w, options, err)
			return
		}
		_ = jsonhttp.WriteJSON(w, http.StatusOK, map[string]bool{"unlinked": removed})
	}
}

// resetHubUserAuthenticatorHandler: DELETE /api/v1/access/users/{id}/totp, an administrator turning
// a lost authenticator off. The account is signed out everywhere.
func resetHubUserAuthenticatorHandler(hub *hubapp.Hub, options HubOptions) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, err := hub.ResetHubUserAuthenticator(r.Context(), domain.ID(chi.URLParam(r, "id")), authRequest(r, options), canManageOwners(r))
		if err != nil {
			writeHubError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"user": hubUserRecord(user)})
	}
}
