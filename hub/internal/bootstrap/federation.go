package bootstrap

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/RCooLeR/kit/webauth/federation"
	"github.com/RCooLeR/kit/webauth/oidcsso"
)

const (
	envOIDCConfigFile = "AEGRAIL_HUB_OIDC_CONFIG_FILE"
	// GoogleCallbackPath is the fixed public redirect registered with Google.
	GoogleCallbackPath = "/auth/oauth/google/callback"
	// federationCookie names the cookie of a started Google sign-in or link.
	federationCookie = "aegrail_oidc"
)

// Federation is Sign in with Google: kit's browser flow over a provider that discovers the issuer
// on first use, so an issuer outage leaves password sign-in working.
type Federation struct {
	Flow      *federation.Flow
	PublicURL *url.URL
	Issuer    string
}

// NewFederation reads the client file named by AEGRAIL_HUB_OIDC_CONFIG_FILE, the shared kit
// contract ({"issuer", "client_id", "client_secret_file"}), and builds the flow with the callback
// under AEGRAIL_HUB_PUBLIC_URL. Without the setting it returns nil: Google sign-in is off.
func NewFederation(cfg Config) (*Federation, error) {
	path := strings.TrimSpace(cfg.Hub.OIDCConfigFile)
	if path == "" {
		return nil, nil
	}
	publicURL, err := ParsePublicURL(cfg.Notifications.PublicURL)
	if err != nil {
		return nil, fmt.Errorf("%s needs %w", envOIDCConfigFile, err)
	}
	file, err := federation.LoadFile(envOIDCConfigFile, path)
	if err != nil {
		return nil, err
	}
	if file.ClientSecret == "" {
		return nil, errors.New(envOIDCConfigFile + ": the client secret file is empty")
	}
	if len(file.SocialProviders) > 0 {
		return nil, errors.New(envOIDCConfigFile + ": social_providers is not supported; point issuer at the provider itself")
	}
	providerConfig := file.Config(publicURL)
	providerConfig.RedirectURI = publicURL.ResolveReference(&url.URL{Path: GoogleCallbackPath}).String()
	provider, err := oidcsso.NewLazyProvider(providerConfig)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", envOIDCConfigFile, err)
	}
	flow, err := federation.New(federation.Options{
		Provider:   provider,
		Attempts:   federation.NewMemoryAttempts(0),
		PublicURL:  publicURL,
		CookieName: federationCookie,
	})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", envOIDCConfigFile, err)
	}
	return &Federation{Flow: flow, PublicURL: publicURL, Issuer: file.Issuer}, nil
}

// ParsePublicURL checks AEGRAIL_HUB_PUBLIC_URL for the federation callback: an origin with https,
// or http on a loopback name or address for a local test.
func ParsePublicURL(raw string) (*url.URL, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" ||
		(parsed.Path != "" && parsed.Path != "/") {
		return nil, errors.New("AEGRAIL_HUB_PUBLIC_URL as an origin such as https://dash.example.com")
	}
	host := strings.ToLower(parsed.Hostname())
	loopback := host == "localhost" || strings.HasSuffix(host, ".localhost") || host == "127.0.0.1" || host == "::1"
	if parsed.Scheme != "https" && !(parsed.Scheme == "http" && loopback) {
		return nil, errors.New("AEGRAIL_HUB_PUBLIC_URL with https (http only on a loopback address)")
	}
	parsed.Path = ""
	return parsed, nil
}
