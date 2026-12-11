package hub

import (
	"context"
	"testing"
	"time"

	"github.com/rcooler/aegrail/hub/internal/domain"
)

func TestIngestOrgScopedEdgeAgentIsolation(t *testing.T) {
	inventory := newMemoryInventoryRepository()
	ingest := &memoryIngestRepository{}
	h := New(Dependencies{Inventory: inventory, Ingest: ingest})
	ctx := context.Background()

	// Org 1 with two projects: site-a (where shared edge agent lives) and site-b.
	if _, err := h.SaveOrganization(ctx, SaveOrganizationInput{Slug: "acme", Name: "Acme"}); err != nil {
		t.Fatal(err)
	}
	for _, proj := range []string{"site-a", "site-b"} {
		if _, err := h.SaveProject(ctx, SaveProjectInput{OrganizationSlug: "acme", Slug: proj, Name: proj}); err != nil {
			t.Fatal(err)
		}
		if _, err := h.SaveEnvironment(ctx, SaveEnvironmentInput{OrganizationSlug: "acme", ProjectSlug: proj, Slug: "production", Name: "Production"}); err != nil {
			t.Fatal(err)
		}
		if _, err := h.SaveMonitoredApp(ctx, SaveMonitoredAppInput{OrganizationSlug: "acme", ProjectSlug: proj, EnvironmentSlug: "production", Slug: proj + "-app", Name: proj + ".example.test", Kind: "pressprout"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := h.SaveHost(ctx, SaveHostInput{OrganizationSlug: "acme", ProjectSlug: "site-a", EnvironmentSlug: "production", Slug: "edge-01", Hostname: "edge-01"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.SaveAgent(ctx, SaveAgentInput{
		OrganizationSlug: "acme", ProjectSlug: "site-a", EnvironmentSlug: "production", HostSlug: "edge-01",
		AgentID: "agt_shared_edge", Fingerprint: "SHA256:shared", OrgScope: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.SaveAgent(ctx, SaveAgentInput{
		OrganizationSlug: "acme", ProjectSlug: "site-a", EnvironmentSlug: "production", HostSlug: "edge-01",
		AgentID: "agt_single_site", Fingerprint: "SHA256:single", OrgScope: false,
	}); err != nil {
		t.Fatal(err)
	}

	// Org 2 with its own project.
	if _, err := h.SaveOrganization(ctx, SaveOrganizationInput{Slug: "other", Name: "Other"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.SaveProject(ctx, SaveProjectInput{OrganizationSlug: "other", Slug: "site-c", Name: "site-c"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.SaveEnvironment(ctx, SaveEnvironmentInput{OrganizationSlug: "other", ProjectSlug: "site-c", Slug: "production", Name: "Production"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.SaveMonitoredApp(ctx, SaveMonitoredAppInput{OrganizationSlug: "other", ProjectSlug: "site-c", EnvironmentSlug: "production", Slug: "site-c-app", Name: "site-c.example.test", Kind: "go"}); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 11, 20, 0, 0, 0, time.UTC)
	ev := []IngestEventInput{{EventTime: now, Type: "log.access", Target: "/", Severity: string(domain.SeverityInfo), Message: "ok"}}

	// 1. Org-scoped edge agent succeeds across projects in the same org.
	res, err := h.IngestEvents(ctx, IngestEventsInput{
		OrganizationSlug: "acme", ProjectSlug: "site-b", EnvironmentSlug: "production", AppSlug: "site-b-app",
		HostSlug: "edge-01", AgentID: "agt_shared_edge", ExternalBatchID: "b-cross-proj-ok", Source: "agent", Events: ev,
	})
	if err != nil {
		t.Fatalf("org-scoped agent cross-project ingest failed: %v", err)
	}
	if len(res.Events) != 1 || res.Batch.ProjectID == "" {
		t.Fatalf("unexpected ingest result: %#v", res)
	}

	// 2. Non-org-scoped agent is rejected when targeting another project in the same org.
	if _, err := h.IngestEvents(ctx, IngestEventsInput{
		OrganizationSlug: "acme", ProjectSlug: "site-b", EnvironmentSlug: "production", AppSlug: "site-b-app",
		HostSlug: "edge-01", AgentID: "agt_single_site", ExternalBatchID: "b-single-denied", Source: "agent", Events: ev,
	}); err == nil {
		t.Fatal("expected single-site agent cross-project ingest to fail, got nil")
	}

	// 3. Org-scoped agent is rejected when targeting a different organization.
	if _, err := h.IngestEvents(ctx, IngestEventsInput{
		OrganizationSlug: "other", ProjectSlug: "site-c", EnvironmentSlug: "production", AppSlug: "site-c-app",
		HostSlug: "edge-01", AgentID: "agt_shared_edge", ExternalBatchID: "b-cross-org-denied", Source: "agent", Events: ev,
	}); err == nil {
		t.Fatal("expected org-scoped agent cross-organization ingest to fail, got nil")
	}
}
