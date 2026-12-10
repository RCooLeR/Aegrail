package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestCollectSoftwareComponentsAndVersionChangeDetection(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "wp-includes"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "wp-content", "plugins", "akismet"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "wp-includes", "version.php"), []byte("<?php\n$wp_version = '6.7.1';\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "wp-content", "plugins", "akismet", "akismet.php"), []byte("<?php\n/*\nPlugin Name: Akismet\nVersion: 5.3.2\n*/\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "package.json"), []byte(`{"name":"demo-ui","version":"1.2.0","dependencies":{"react":"^19.0.0"}}`), 0o644); err != nil {
		t.Fatal(err)
	}

	components := CollectSoftwareComponents(root)
	if len(components) != 4 {
		t.Fatalf("components = %+v, want 4", components)
	}

	queueDir := filepath.Join(t.TempDir(), "queue")
	statePath := filepath.Join(t.TempDir(), "software-inventory.json")
	rt := NewRuntime(Config{
		QueueDir: queueDir,
		Identity: &Identity{
			HubURL:      "https://hub.example.test",
			Org:         "acme",
			Project:     "site",
			Environment: "prod",
			Host:        "web-01",
			AgentID:     "agt-1",
			QueueDir:    queueDir,
		},
	})

	first, err := rt.ScanSoftwareInventory(context.Background(), SoftwareInventoryOptions{
		Root:      root,
		SiteSlug:  "main",
		StatePath: statePath,
		App:       "main-web",
		Service:   "web",
	})
	if err != nil {
		t.Fatalf("first ScanSoftwareInventory: %v", err)
	}
	if !first.Baselined || first.Queued != 0 {
		t.Fatalf("first = %+v", first)
	}

	// Simulate WordPress core update.
	if err := os.WriteFile(filepath.Join(root, "wp-includes", "version.php"), []byte("<?php\n$wp_version = '6.7.2';\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	second, err := rt.ScanSoftwareInventory(context.Background(), SoftwareInventoryOptions{
		Root:      root,
		SiteSlug:  "main",
		StatePath: statePath,
		App:       "main-web",
		Service:   "web",
	})
	if err != nil {
		t.Fatalf("second ScanSoftwareInventory: %v", err)
	}
	if second.Baselined || second.Changed != 1 || second.Queued != 1 {
		t.Fatalf("second = %+v, want changed=1 queued=1", second)
	}
}
