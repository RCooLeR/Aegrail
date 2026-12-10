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
