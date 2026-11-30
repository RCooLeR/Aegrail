package bootstrap

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeClientFile(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "google-client-secret"), []byte("test-client-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "oidc.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestNewFederationIsOffWithoutTheSetting(t *testing.T) {
	signIn, err := NewFederation(Config{})
	if err != nil || signIn != nil {
		t.Fatalf("NewFederation without setting = %v, %v; want nil, nil", signIn, err)
	}
}

func TestNewFederationReadsTheSharedClientFile(t *testing.T) {
	path := writeClientFile(t, `{"issuer": "https://accounts.google.com", "client_id": "123.apps.googleusercontent.com", "client_secret_file": "google-client-secret"}`)
	cfg := Config{Hub: HubConfig{OIDCConfigFile: path}, Notifications: NotificationsConfig{PublicURL: "https://dash.example.test/"}}
	signIn, err := NewFederation(cfg)
	if err != nil {
		t.Fatalf("NewFederation: %v", err)
	}
	if signIn.Flow == nil || signIn.Issuer != "https://accounts.google.com" || signIn.PublicURL.String() != "https://dash.example.test" {
		t.Fatalf("federation = %+v", signIn)
	}
	if err := cfg.validateFederation(); err != nil {
		t.Fatalf("validate: %v", err)
	}
}

func TestNewFederationRefusesBadSettings(t *testing.T) {
	good := writeClientFile(t, `{"issuer": "https://accounts.google.com", "client_id": "id", "client_secret_file": "google-client-secret"}`)
	social := writeClientFile(t, `{"issuer": "https://login.example.test/realms/team", "client_id": "id", "client_secret_file": "google-client-secret", "social_providers": ["google"]}`)
	for name, cfg := range map[string]Config{
		"no public URL":    {Hub: HubConfig{OIDCConfigFile: good}},
		"plain http":       {Hub: HubConfig{OIDCConfigFile: good}, Notifications: NotificationsConfig{PublicURL: "http://dash.example.test"}},
		"public URL path":  {Hub: HubConfig{OIDCConfigFile: good}, Notifications: NotificationsConfig{PublicURL: "https://dash.example.test/dashboard"}},
		"missing file":     {Hub: HubConfig{OIDCConfigFile: filepath.Join(t.TempDir(), "absent.json")}, Notifications: NotificationsConfig{PublicURL: "https://dash.example.test"}},
		"social providers": {Hub: HubConfig{OIDCConfigFile: social}, Notifications: NotificationsConfig{PublicURL: "https://dash.example.test"}},
	} {
		if _, err := NewFederation(cfg); err == nil {
			t.Errorf("%s: NewFederation accepted it", name)
		} else if strings.Contains(err.Error(), "test-client-secret") {
			t.Errorf("%s: error %q shows the client secret", name, err)
		}
	}
}

func TestParsePublicURLAllowsLoopbackHTTP(t *testing.T) {
	for _, raw := range []string{"http://localhost:8787", "http://127.0.0.1:8787/", "https://dash.example.test"} {
		if _, err := ParsePublicURL(raw); err != nil {
			t.Errorf("ParsePublicURL(%q): %v", raw, err)
		}
	}
	for _, raw := range []string{"", "dash.example.test", "https://dash.example.test/?x=1", "https://user@dash.example.test"} {
		if _, err := ParsePublicURL(raw); err == nil {
			t.Errorf("ParsePublicURL(%q) accepted it", raw)
		}
	}
}
