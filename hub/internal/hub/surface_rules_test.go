package hub

import (
	"context"
	"testing"
	"time"

	"github.com/rcooler/aegrail/hub/internal/domain"
)

func TestEvaluateSurfaceAndInventoryEventsOpensAndResolvesFindings(t *testing.T) {
	findings := newMemoryHubFindingRepository()
	h := New(Dependencies{Findings: findings})
	ctx := context.Background()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	events := []domain.IngestEvent{
		{
			EventType: "surface.tls.changed",
			EventTime: now,
			Target:    "example.test",
			Payload: map[string]any{
				"domain":             "example.test",
				"changed":            true,
				"expiring":           true,
				"days_remaining":     5,
				"issuer":             "New CA",
				"previous_issuer":    "Old CA",
				"sha256_fingerprint": "abc123",
				"not_after":          now.Add(5 * 24 * time.Hour).Format(time.RFC3339),
			},
		},
		{
			EventType: "surface.headers.changed",
			EventTime: now,
			Target:    "example.test",
			Payload: map[string]any{
				"domain":          "example.test",
				"removed_headers": []any{"content-security-policy"},
			},
		},
		{
			EventType: "surface.dns.changed",
			EventTime: now,
			Target:    "example.test",
			Payload: map[string]any{
				"domain":          "example.test",
				"changed_records": []any{"A"},
			},
		},
		{
			EventType: "inventory.software.observed",
			EventTime: now,
			Target:    "main-web",
			Payload: map[string]any{
				"site_slug": "main-web",
				"changes":   []any{map[string]any{"name": "wordpress-core", "previous_version": "6.7.1", "current_version": "6.7.2"}},
			},
		},
	}

	if err := h.EvaluateSurfaceAndInventoryEvents(ctx, "org-1", "proj-1", "env-1", "app-1", events); err != nil {
		t.Fatalf("EvaluateSurfaceAndInventoryEvents: %v", err)
	}
	list, _ := findings.ListHubFindings(ctx, "env-1", "", 20)
	rules := map[string]domain.HubFinding{}
	for _, f := range list {
		rules[f.RuleID] = f
	}
	for _, want := range []string{"surface-tls-expiring", "surface-tls-changed", "surface-security-header-drift", "surface-dns-record-changed", "software-version-changed"} {
		if _, ok := rules[want]; !ok {
			t.Fatalf("missing finding %s; got %+v", want, rules)
		}
	}
	if rules["surface-tls-expiring"].Severity != domain.SeverityHigh {
		t.Fatalf("expiring severity = %s, want high", rules["surface-tls-expiring"].Severity)
	}
	if rules["surface-security-header-drift"].Severity != domain.SeverityHigh {
		t.Fatalf("header drift severity = %s, want high", rules["surface-security-header-drift"].Severity)
	}

	// Renewing TLS certificate auto-resolves surface-tls-expiring.
	renewed := []domain.IngestEvent{{
		EventType: "surface.tls.changed",
		EventTime: now.Add(time.Hour),
		Target:    "example.test",
		Payload: map[string]any{
			"domain":         "example.test",
			"changed":        false,
			"expiring":       false,
			"days_remaining": 89,
		},
	}}
	if err := h.EvaluateSurfaceAndInventoryEvents(ctx, "org-1", "proj-1", "env-1", "app-2", renewed); err != nil {
		t.Fatal(err)
	}
	other, _ := findings.ListHubFindings(ctx, "env-1", "", 20)
	for _, f := range other {
		if f.RuleID == "surface-tls-expiring" && f.Status != "open" {
			t.Error("different app resolved TLS finding")
		}
	}
	if err := h.EvaluateSurfaceAndInventoryEvents(ctx, "org-1", "proj-1", "env-1", "app-1", renewed); err != nil {
		t.Fatalf("renewed: %v", err)
	}
	list, _ = findings.ListHubFindings(ctx, "env-1", "", 20)
	for _, f := range list {
		if f.RuleID == "surface-tls-expiring" && f.Status != "resolved" {
			t.Fatalf("expected surface-tls-expiring to auto-resolve, got %s", f.Status)
		}
	}
}
