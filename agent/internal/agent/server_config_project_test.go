package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestServerConfigSiteProjectAndEnvironmentOverride(t *testing.T) {
	dir := t.TempDir()
	queueDir := filepath.Join(dir, "queue")
	stateDir := filepath.Join(dir, "state")
	logPath := filepath.Join(dir, "access.log")
	if err := os.WriteFile(logPath, []byte(`198.51.100.10 - - [12/May/2026:09:10:11 +0000] "GET /login HTTP/1.1" 404 12 "-" "Mozilla/5.0"`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	filesOff := false
	cfg := ServerConfig{
		Schema: ServerConfigSchema,
		Hub: ServerHubConfig{
			URL:          "https://hub.example.test",
			Protocol:     "aegrail-wire-v2",
			HubPublicKey: "pub_test",
			NodeSecret:   "sec_test",
		},
		Identity: ServerIdentityConfig{
			Org:         "acme",
			Project:     "default-proj",
			Environment: "production",
			Host:        "edge-01",
			AgentID:     "agt_edge_01",
		},
		Runtime: ServerRuntimeConfig{
			QueueDir: queueDir,
			StateDir: stateDir,
		},
		Sites: []ServerSiteConfig{
			{
				Slug:        "shop",
				Kind:        "pressprout",
				Project:     "shop-site",
				Environment: "staging",
				App:         "shop-example-test",
				Files:       ServerFileWatchConfig{Enabled: &filesOff},
				Logs:        []ServerLogConfig{{Path: logPath, Kind: "nginx_access"}},
			},
			{
				Slug:  "fallback",
				Kind:  "go",
				App:   "api-example-test",
				Files: ServerFileWatchConfig{Enabled: &filesOff},
			},
		},
	}
	reports := BuildServerConfigCoverageReports(cfg, cfg.AgentIdentity().InstalledAt)
	bySlug := map[string]ServerConfigCoverageReport{}
	for _, r := range reports {
		bySlug[r.Site.Slug] = r
	}
	if bySlug["shop"].Project != "shop-site" || bySlug["shop"].Environment != "staging" {
		t.Fatalf("shop coverage scope = %s/%s, want shop-site/staging", bySlug["shop"].Project, bySlug["shop"].Environment)
	}
	if bySlug["fallback"].Project != "default-proj" || bySlug["fallback"].Environment != "production" {
		t.Fatalf("fallback coverage scope = %s/%s, want default-proj/production", bySlug["fallback"].Project, bySlug["fallback"].Environment)
	}

	rt := NewRuntime(Config{QueueDir: queueDir})
	res, err := rt.RunServerConfigScan(context.Background(), cfg, false)
	if err != nil {
		t.Fatalf("RunServerConfigScan: %v", err)
	}
	if res.Queued == 0 {
		t.Fatalf("expected queued batches from access log, got 0")
	}
	entries, err := os.ReadDir(filepath.Join(queueDir, "pending"))
	if err != nil || len(entries) == 0 {
		t.Fatalf("pending dir entries = %d, err=%v", len(entries), err)
	}
	raw, err := os.ReadFile(filepath.Join(queueDir, "pending", entries[0].Name()))
	if err != nil {
		t.Fatal(err)
	}
	var batch QueuedBatch
	if err := json.Unmarshal(raw, &batch); err != nil {
		t.Fatal(err)
	}
	if batch.Project != "shop-site" || batch.Environment != "staging" || batch.App != "shop-example-test" {
		t.Fatalf("queued batch scope = %s/%s/%s, want shop-site/staging/shop-example-test", batch.Project, batch.Environment, batch.App)
	}
}
