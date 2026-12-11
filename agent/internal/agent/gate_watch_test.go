package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"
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
