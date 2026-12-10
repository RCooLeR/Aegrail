package hub

import (
	"context"
	"testing"
	"time"

	"github.com/rcooler/aegrail/hub/internal/domain"
)

func TestGetEstateSummaryAggregatesFindingsAndAgentStaleness(t *testing.T) {
	inventory := newMemoryInventoryRepository()
	findings := newMemoryHubFindingRepository()
	h := New(Dependencies{Inventory: inventory, Findings: findings})
	ctx := context.Background()

	bootstrapDatabaseDiffInventory(t, ctx, h, "wordpress")
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	staleTime := now.Add(-30 * time.Minute)
	for agentID, ag := range inventory.agents {
		ag.LastSeenAt = &staleTime
		inventory.agents[agentID] = ag
	}
	env, err := h.resolveEnvironmentPath(ctx, "acme", "customer-site", "production")
	if err != nil {
		t.Fatalf("resolveEnvironmentPath: %v", err)
	}
	app, err := h.resolveAppPath(ctx, "acme", "customer-site", "production", "main-web")
	if err != nil {
		t.Fatalf("resolveAppPath: %v", err)
	}
	saved, err := findings.SaveHubFindings(ctx, []domain.HubFinding{
		{
			OrganizationID: env.ProjectID, EnvironmentID: env.ID, AppID: app.ID,
			RuleID: "wordpress-admin-user-added", RuleVersion: "v1", DedupeKey: "k1",
			Severity: domain.SeverityHigh, Confidence: domain.ConfidenceHigh, Status: "open", Title: "Admin added",
		},
		{
			OrganizationID: env.ProjectID, EnvironmentID: env.ID, AppID: app.ID,
			RuleID: "web-error-rate-spike", RuleVersion: "v1", DedupeKey: "k2",
			Severity: domain.SeverityMedium, Confidence: domain.ConfidenceMedium, Status: "open", Title: "Resolved",
		},
	})
	if err != nil {
		t.Fatalf("SaveHubFindings: %v", err)
	}
	if _, err := findings.UpdateHubFindingStatus(ctx, saved[1].ID, env.ID, domain.HubFindingStatusUpdate{Status: "resolved", Actor: "test"}); err != nil {
		t.Fatalf("UpdateHubFindingStatus: %v", err)
	}

	summary, err := h.GetEstateSummary(ctx, now, 15*time.Minute)
	if err != nil {
		t.Fatalf("GetEstateSummary: %v", err)
	}
	if summary.TotalOrganizations != 1 || summary.TotalApps != 1 || summary.TotalAgents != 1 || summary.StaleAgents != 1 {
		t.Fatalf("unexpected totals: %+v", summary)
	}
	if summary.OpenFindings != 1 || summary.OpenSeverityCounts["high"] != 1 || summary.OpenSeverityCounts["medium"] != 0 {
		t.Fatalf("unexpected open finding counts: %+v", summary)
	}
	if len(summary.Apps) != 1 || summary.Apps[0].StaleAgentCount != 1 || summary.Apps[0].OpenFindings != 1 {
		t.Fatalf("unexpected app summary: %+v", summary.Apps)
	}
}

func TestStreamBrokerPublishesNonBlocking(t *testing.T) {
	h := New(Dependencies{})
	ch, unsub := h.SubscribeStream()
	defer unsub()

	h.publishStreamEvent(StreamEvent{Type: "finding.updated", Org: "acme", App: "main-web"})
	select {
	case ev := <-ch:
		if ev.Type != "finding.updated" || ev.Org != "acme" || ev.Time.IsZero() {
			t.Fatalf("unexpected event: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("did not receive published stream event")
	}
}
