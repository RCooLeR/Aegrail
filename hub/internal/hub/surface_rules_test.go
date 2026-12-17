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

func TestSurfaceDNSCloudflareRotation(t *testing.T) {
	a := func(ips ...string) map[string]any { return map[string]any{"a": ips} }
	aaaa := func(ips ...string) map[string]any { return map[string]any{"aaaa": ips} }
	before := a("104.16.1.2", "172.67.1.3")
	after := a("104.27.2.3", "172.64.2.4")
	dualBefore := map[string]any{"a": []any{"104.16.1.2"}, "aaaa": []any{"2606:4700::1"}}
	dualAfter := map[string]any{"a": []any{"188.114.96.2"}, "aaaa": []any{"2a06:98c0::2"}}
	mixedBefore := map[string]any{"a": []any{"104.16.1.2"}, "aaaa": []any{"2001:db8::1"}}
	mixedAfter := map[string]any{"a": []any{"188.114.96.2"}, "aaaa": []any{"2001:db8::1"}}

	for _, tc := range []struct {
		name     string
		records  []any
		previous map[string]any
		current  map[string]any
		want     domain.Severity
	}{
		{"dual stack rotation", []any{"A", "AAAA"}, dualBefore, dualAfter, ""},
		{"IPv4 rotation", []any{"A"}, before, after, ""},
		{"IPv6 rotation", []any{"AAAA"}, aaaa("2606:4700::1"), aaaa("2606:4700::2"), ""},
		{"moves to Cloudflare", []any{"A"}, a("192.0.2.1"), after, domain.SeverityHigh},
		{"leaves Cloudflare", []any{"A"}, before, a("104.28.0.1"), domain.SeverityHigh},
		{"mixed answer", []any{"A"}, before, a("104.16.1.2", "192.0.2.1"), domain.SeverityHigh},
		{"mixed families", []any{"A", "AAAA"}, dualBefore, mixedAfter, domain.SeverityHigh},
		{"unchanged external IPv6", []any{"A"}, mixedBefore, mixedAfter, domain.SeverityHigh},
		{"lost IPv6", []any{"AAAA"}, dualBefore, a("104.16.1.2"), domain.SeverityHigh},
		{"added IPv6", []any{"AAAA"}, a("104.16.1.2"), dualBefore, domain.SeverityHigh},
		{"missing baseline", []any{"A"}, nil, after, domain.SeverityHigh},
		{"missing current", []any{"A"}, before, nil, domain.SeverityHigh},
		{"incomplete snapshot", []any{"A", "AAAA"}, before, after, domain.SeverityHigh},
		{"empty answer", []any{"A"}, before, a(), domain.SeverityHigh},
		{"malformed entry", []any{"A"}, before, map[string]any{"a": []any{"104.16.1.2", nil}}, domain.SeverityHigh},
		{"invalid IP", []any{"A"}, before, a("104.16.1.2", "invalid"), domain.SeverityHigh},
		{"wrong family", []any{"A"}, before, a("2606:4700::1"), domain.SeverityHigh},
		{"CNAME also changed", []any{"A", "CNAME"}, before, after, domain.SeverityHigh},
		{"MX also changed", []any{"A", "MX"}, before, after, domain.SeverityHigh},
		{"TXT also changed", []any{"A", "TXT"}, before, after, domain.SeverityHigh},
		{"TXT only", []any{"TXT"}, before, before, domain.SeverityMedium},
	} {
		t.Run(tc.name, func(t *testing.T) {
			findings := newMemoryHubFindingRepository()
			h := New(Dependencies{Findings: findings})
			event := domain.IngestEvent{
				EventType: "surface.dns.changed",
				EventTime: time.Date(2026, 12, 15, 7, 0, 0, 0, time.UTC),
				Target:    "example.test",
				Payload: map[string]any{
					"changed_records": tc.records,
					"previous":        tc.previous,
					"current":         tc.current,
				},
			}
			if err := h.EvaluateSurfaceAndInventoryEvents(t.Context(), "org-1", "proj-1", "env-1", "app-1", []domain.IngestEvent{event}); err != nil {
				t.Fatal(err)
			}
			got, err := findings.ListHubFindings(t.Context(), "env-1", "app-1", 10)
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("Cloudflare rotation raised %d finding(s)", len(got))
				}
				return
			}
			if len(got) != 1 || got[0].RuleID != "surface-dns-record-changed" || got[0].Severity != tc.want {
				t.Fatalf("got %+v, want one %s DNS finding", got, tc.want)
			}
		})
	}
}

func TestIngestKeepsCloudflareRotationAndAlertsOnLaterDNSChange(t *testing.T) {
	ctx := t.Context()
	ingest := &memoryIngestRepository{}
	findings := newMemoryHubFindingRepository()
	notifications := &memoryNotificationSink{}
	h := New(Dependencies{
		Inventory:     newMemoryInventoryRepository(),
		Ingest:        ingest,
		Findings:      findings,
		Notifications: notifications,
	})
	env, app, _, _ := bootstrapDatabaseDiffInventory(t, ctx, h, "static")
	now := time.Date(2026, 12, 15, 7, 0, 0, 0, time.UTC)
	change := func(at time.Time, from, to string) IngestEventInput {
		return IngestEventInput{
			EventTime: at,
			Type:      "surface.dns.changed",
			Target:    "example.test",
			Severity:  "medium",
			Payload: map[string]any{
				"changed_records": []any{"A"},
				"previous":        map[string]any{"a": []any{from}, "aaaa": []any{"2606:4700::1"}},
				"current":         map[string]any{"a": []any{to}, "aaaa": []any{"2606:4700::1"}},
			},
		}
	}
	_, err := h.IngestEvents(ctx, IngestEventsInput{
		OrganizationSlug: "acme",
		ProjectSlug:      "customer-site",
		EnvironmentSlug:  env.Slug,
		AppSlug:          app.Slug,
		HostSlug:         "web-01",
		AgentID:          "agt_web_01",
		ExternalBatchID:  "batch-dns-changes",
		Source:           "agent.surface",
		Events: []IngestEventInput{
			change(now, "104.16.1.2", "172.67.1.3"),
			change(now.Add(time.Hour), "172.67.1.3", "192.0.2.1"),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	events, err := ingest.ListTimelineEvents(ctx, env.ID, app.ID, now, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || !events[0].EventTime.Equal(now) {
		t.Fatalf("timeline = %+v, want both DNS changes", events)
	}
	got, err := findings.ListHubFindings(ctx, env.ID, app.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !got[0].FirstEventAt.Equal(now.Add(time.Hour)) || got[0].Severity != domain.SeverityHigh {
		t.Fatalf("findings = %+v, want only the move away from Cloudflare", got)
	}
	if len(notifications.items) != 1 || !notifications.items[0].Finding.FirstEventAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("notifications = %+v, want one alert for the later change", notifications.items)
	}
}
