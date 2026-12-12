package hub

import (
	"context"
	"testing"
	"time"

	"github.com/rcooler/aegrail/hub/internal/domain"
)

func TestEvaluateWAFCorrelationEventsDetectsBypassToFileChange(t *testing.T) {
	findings := newMemoryHubFindingRepository()
	h := New(Dependencies{Findings: findings})
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	events := []domain.IngestEvent{
		{
			EventType: "waf.detected",
			EventTime: now,
			Target:    "/wp-admin/upload.php",
			Payload: map[string]any{
				"ip":      "203.0.113.88",
				"route":   "/wp-admin/upload.php",
				"rule_id": 941100,
			},
		},
		{
			EventType: "file.created",
			EventTime: now.Add(20 * time.Second),
			Target:    "/var/www/html/wp-content/uploads/shell.php",
		},
	}

	if err := h.EvaluateWAFCorrelationEvents(context.Background(), "org-1", "proj-1", "env-1", "app-1", "acme", "site", "prod", "web", events); err != nil {
		t.Fatalf("EvaluateWAFCorrelationEvents: %v", err)
	}
	list, _ := findings.ListHubFindings(context.Background(), "env-1", "", 10)
	if len(list) != 1 || list[0].RuleID != "waf-bypass-to-file-change" || list[0].Severity != domain.SeverityCritical {
		t.Fatalf("findings = %+v, want 1 critical waf-bypass-to-file-change", list)
	}
}

func TestEvaluateWAFCorrelationEventsIsOrderIndependent(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)

	runOrder := func(t *testing.T, wafFirst bool) []domain.HubFinding {
		t.Helper()
		ctx := context.Background()
		inv := newMemoryInventoryRepository()
		ingest := &memoryIngestRepository{}
		findings := newMemoryHubFindingRepository()
		h := New(Dependencies{Inventory: inv, Ingest: ingest, Findings: findings})
		bootstrapDatabaseDiffInventory(t, ctx, h, "wordpress")

		wafBatch := IngestEventsInput{
			ExternalBatchID:  "batch-waf",
			OrganizationSlug: "acme",
			ProjectSlug:      "customer-site",
			EnvironmentSlug:  "production",
			AppSlug:          "main-web",
			HostSlug:         "web-01",
			AgentID:          "agt_web_01",
			Source:           "agent.gate_events",
			Events: []IngestEventInput{{
				EventTime: now,
				Type:      "waf.detected",
				Target:    "/wp-admin/upload.php",
				Severity:  string(domain.SeverityMedium),
				Payload: map[string]any{
					"ip":      "203.0.113.88",
					"route":   "/wp-admin/upload.php",
					"rule_id": 941100,
				},
			}},
		}
		fileBatch := IngestEventsInput{
			ExternalBatchID:  "batch-file",
			OrganizationSlug: "acme",
			ProjectSlug:      "customer-site",
			EnvironmentSlug:  "production",
			AppSlug:          "main-web",
			HostSlug:         "web-01",
			AgentID:          "agt_web_01",
			Source:           "agent.file_watch",
			Events: []IngestEventInput{{
				EventTime: now.Add(time.Minute),
				Type:      "file.modified",
				Target:    "wp-content/themes/app.js",
				Severity:  string(domain.SeverityHigh),
				Payload:   map[string]any{"path": "wp-content/themes/app.js"},
			}},
		}

		first, second := wafBatch, fileBatch
		if !wafFirst {
			first, second = fileBatch, wafBatch
		}
		if _, err := h.IngestEvents(ctx, first); err != nil {
			t.Fatalf("ingest first batch: %v", err)
		}
		if _, err := h.IngestEvents(ctx, second); err != nil {
			t.Fatalf("ingest second batch: %v", err)
		}
		var envID domain.ID
		for _, env := range inv.environments {
			envID = env.ID
			break
		}
		all, err := findings.ListHubFindings(ctx, envID, "", 20)
		if err != nil {
			t.Fatalf("ListHubFindings: %v", err)
		}
		var wafFindings []domain.HubFinding
		for _, item := range all {
			if item.RuleID == "waf-bypass-to-file-change" {
				wafFindings = append(wafFindings, item)
			}
		}
		return wafFindings
	}

	wafFirstFindings := runOrder(t, true)
	fileFirstFindings := runOrder(t, false)
	if len(wafFirstFindings) != 1 {
		t.Fatalf("waf-first produced %d findings, want 1", len(wafFirstFindings))
	}
	if len(fileFirstFindings) != 1 {
		t.Fatalf("file-first produced %d findings, want 1", len(fileFirstFindings))
	}
	if wafFirstFindings[0].DedupeKey != fileFirstFindings[0].DedupeKey {
		t.Fatalf("dedupe key mismatch: waf-first=%q file-first=%q", wafFirstFindings[0].DedupeKey, fileFirstFindings[0].DedupeKey)
	}
	if len(fileFirstFindings[0].EventIDs) != 2 {
		t.Fatalf("expected 2 linked event IDs, got %+v", fileFirstFindings[0].EventIDs)
	}
}
