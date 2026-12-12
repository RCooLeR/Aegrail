package agent

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestScanGateEventsTailsAndHandlesRotation(t *testing.T) {
	dir := t.TempDir()
	sinkPath := filepath.Join(dir, "gate-events.jsonl")
	statePath := filepath.Join(dir, "gate-state.json")
	queueDir := filepath.Join(dir, "queue")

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

	line1 := `{"schema":"aegrail.gate.event.v1","time":"2026-12-10T12:00:00Z","site_id":"main","event_type":"waf.blocked","action":"blocked","ip":"203.0.113.10","method":"POST","route":"/wp-login.php","status":403,"rule_id":941100,"request_id":"r1"}` + "\n"
	if err := os.WriteFile(sinkPath, []byte(line1), 0o600); err != nil {
		t.Fatal(err)
	}

	first, err := rt.ScanGateEvents(context.Background(), GateEventsWatchOptions{
		Path:      sinkPath,
		SiteSlug:  "main",
		StatePath: statePath,
		App:       "main-web",
		Service:   "web",
	})
	if err != nil {
		t.Fatalf("first ScanGateEvents: %v", err)
	}
	if first.Queued != 1 {
		t.Fatalf("first = %+v, want queued=1", first)
	}

	// Re-scanning with no new bytes queues 0.
	second, err := rt.ScanGateEvents(context.Background(), GateEventsWatchOptions{
		Path:      sinkPath,
		SiteSlug:  "main",
		StatePath: statePath,
		App:       "main-web",
		Service:   "web",
	})
	if err != nil {
		t.Fatalf("second ScanGateEvents: %v", err)
	}
	if second.Queued != 0 {
		t.Fatalf("second = %+v, want queued=0", second)
	}

	// Simulate file rotation (truncated to smaller new file).
	line2 := `{"schema":"aegrail.gate.event.v1","time":"2026-12-10T12:05:00Z","site_id":"main","event_type":"waf.detected","action":"detected","ip":"203.0.113.11","method":"GET","route":"/","status":200,"rule_id":942100,"request_id":"r2"}` + "\n"
	if err := os.WriteFile(sinkPath, []byte(line2), 0o600); err != nil {
		t.Fatal(err)
	}
	third, err := rt.ScanGateEvents(context.Background(), GateEventsWatchOptions{
		Path:      sinkPath,
		SiteSlug:  "main",
		StatePath: statePath,
		App:       "main-web",
		Service:   "web",
	})
	if err != nil {
		t.Fatalf("third ScanGateEvents: %v", err)
	}
	if third.Queued != 1 {
		t.Fatalf("third after rotation = %+v, want queued=1", third)
	}
}

func TestScanGateEventsFiltersBySiteID(t *testing.T) {
	dir := t.TempDir()
	sinkPath := filepath.Join(dir, "gate-events.jsonl")
	statePath := filepath.Join(dir, "gate-state.json")
	queueDir := filepath.Join(dir, "queue")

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

	lines := `{"schema":"aegrail.gate.event.v1","time":"2026-12-10T12:00:00Z","site_id":"other.example","event_type":"waf.blocked","action":"blocked","ip":"203.0.113.10","method":"GET","route":"/","status":403,"rule_id":941100,"request_id":"r1"}` + "\n" +
		`{"schema":"aegrail.gate.event.v1","time":"2026-12-10T12:01:00Z","site_id":"app.example.test","event_type":"waf.blocked","action":"blocked","ip":"203.0.113.11","method":"POST","route":"/wp-login.php","status":403,"rule_id":942100,"request_id":"r2"}` + "\n"
	if err := os.WriteFile(sinkPath, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := rt.ScanGateEvents(context.Background(), GateEventsWatchOptions{
		Path:      sinkPath,
		SiteID:    "app.example.test",
		SiteSlug:  "example-site",
		StatePath: statePath,
		App:       "main-web",
		Service:   "web",
	})
	if err != nil {
		t.Fatalf("ScanGateEvents filtered: %v", err)
	}
	if res.Queued != 1 || res.Read != 1 {
		t.Fatalf("filtered result = %+v, want read=1 queued=1", res)
	}
}

func TestScanGateEventsDrainsRotatedFileAndReadsEqualSizeReplacement(t *testing.T) {
	dir := t.TempDir()
	sinkPath := filepath.Join(dir, "gate-events.jsonl")
	statePath := filepath.Join(dir, "gate-state.json")
	queueDir := filepath.Join(dir, "queue")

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

	line1 := `{"schema":"aegrail.gate.event.v1","time":"2026-12-10T12:00:00Z","site_id":"main","event_type":"waf.blocked","action":"blocked","ip":"203.0.113.10","method":"POST","route":"/a","status":403,"rule_id":941100,"request_id":"r1"}` + "\n"
	line2 := `{"schema":"aegrail.gate.event.v1","time":"2026-12-10T12:01:00Z","site_id":"main","event_type":"waf.blocked","action":"blocked","ip":"203.0.113.11","method":"POST","route":"/b","status":403,"rule_id":941100,"request_id":"r2"}` + "\n"
	line3 := `{"schema":"aegrail.gate.event.v1","time":"2026-12-10T12:02:00Z","site_id":"main","event_type":"waf.blocked","action":"blocked","ip":"203.0.113.12","method":"POST","route":"/c","status":403,"rule_id":941100,"request_id":"r3"}` + "\n"

	if err := os.WriteFile(sinkPath, []byte(line1), 0o600); err != nil {
		t.Fatal(err)
	}
	res1, err := rt.ScanGateEvents(context.Background(), GateEventsWatchOptions{
		Path: sinkPath, SiteSlug: "main", StatePath: statePath, App: "main-web", Service: "web",
	})
	if err != nil || res1.Queued != 1 {
		t.Fatalf("scan 1 = %+v err=%v, want queued=1", res1, err)
	}

	// Append line2, rotate to .1, and create an EQUAL-LENGTH replacement with line3.
	f, err := os.OpenFile(sinkPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(line2); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()
	if err := os.Rename(sinkPath, sinkPath+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sinkPath, []byte(line3), 0o600); err != nil {
		t.Fatal(err)
	}

	res2, err := rt.ScanGateEvents(context.Background(), GateEventsWatchOptions{
		Path: sinkPath, SiteSlug: "main", StatePath: statePath, App: "main-web", Service: "web",
	})
	if err != nil {
		t.Fatalf("scan 2 after rotation: %v", err)
	}
	if !res2.Rotated || res2.Queued != 2 {
		t.Fatalf("scan 2 after rotation = %+v, want rotated=true queued=2 (drained .1 + replacement)", res2)
	}
}

func TestEnqueueWatchBatchesIsolatesProjectsAndEvictsOldestByAge(t *testing.T) {
	queueDir := t.TempDir()
	baseTime := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	rt := NewRuntime(Config{
		QueueDir:        queueDir,
		MaxPendingFiles: 2,
		Identity: &Identity{
			HubURL:      "https://hub.example.test",
			Org:         "acme",
			Project:     "site-a",
			Environment: "prod",
			Host:        "web-01",
			AgentID:     "agt-1",
			QueueDir:    queueDir,
		},
	})

	// A5: Two different projects with identical relative path, event type, and timestamp must NOT collapse.
	ev := EnqueueEventInput{
		EventTime: baseTime,
		Type:      "file.modified",
		Target:    "index.php",
		Severity:  "high",
		Payload:   map[string]any{"sha256": "abc", "size_bytes": int64(42)},
	}
	if _, err := rt.enqueueWatchEventBatches(context.Background(), []EnqueueEventInput{ev}, WatchOptions{
		Project: "site-a", Environment: "prod", App: "main-web", Service: "web",
	}); err != nil {
		t.Fatalf("enqueue site-a: %v", err)
	}
	if _, err := rt.enqueueWatchEventBatches(context.Background(), []EnqueueEventInput{ev}, WatchOptions{
		Project: "site-b", Environment: "prod", App: "main-web", Service: "web",
	}); err != nil {
		t.Fatalf("enqueue site-b: %v", err)
	}
	pending, err := queueFiles(filepath.Join(queueDir, "pending"))
	if err != nil || len(pending) != 2 {
		t.Fatalf("expected 2 distinct pending batches for site-a and site-b, got %d (%v)", len(pending), err)
	}

	// A9: Set explicit ages so a "log-..." file is older than a "file-..." file;
	// adding a third batch must evict the genuinely oldest "log-..." file, NOT "file-...".
	olderLogPath := filepath.Join(queueDir, "pending", "log-older.json")
	newerFilePath := pending[1]
	_ = os.Remove(pending[0])
	if err := os.WriteFile(olderLogPath, []byte(`{"schema":"aegrail.agent.queue.v1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	oldMod := baseTime.Add(-10 * time.Minute)
	newMod := baseTime.Add(-1 * time.Minute)
	_ = os.Chtimes(olderLogPath, oldMod, oldMod)
	_ = os.Chtimes(newerFilePath, newMod, newMod)

	if _, _, err := rt.EnqueueEvents(context.Background(), EnqueueEventsInput{
		BatchID: "log-newest", Project: "site-c", Environment: "prod", App: "main-web",
		Events: []EnqueueEventInput{ev},
	}); err != nil {
		t.Fatalf("enqueue third batch: %v", err)
	}
	if _, err := os.Stat(olderLogPath); !os.IsNotExist(err) {
		t.Fatalf("expected oldest log-older.json to be evicted, but it still exists")
	}
	if _, err := os.Stat(newerFilePath); err != nil {
		t.Fatalf("expected newer file batch %s to survive eviction: %v", newerFilePath, err)
	}
}

func TestServerConfigCoverageIncludesGateAndSurfaceCollectors(t *testing.T) {
	site := ServerSiteConfig{
		Slug: "edge-only",
		GateEvents: ServerGateEventsConfig{
			Enabled: true,
			Path:    "/var/log/aegrail-gate/events.jsonl",
			SiteID:  "shop.example.test",
		},
	}
	detail := serverConfigCoverageDetail(site)
	if detail.Level != "partial" {
		t.Fatalf("gate-only coverage level = %q, want partial", detail.Level)
	}
	if !slices.Contains(detail.Collectors, "gate_events") || !detail.GateEvents.Enabled {
		t.Fatalf("expected gate_events in coverage detail: %+v", detail)
	}
}
