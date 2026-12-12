package hub

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/rcooler/aegrail/hub/internal/domain"
)

type memoryOperationsRepository struct {
	overrides            []domain.HubRuleOverride
	windows              []domain.HubMaintenanceWindow
	routes               []domain.HubNotificationRoute
	listWindowCallCount  int
	nextID               int
}

func (r *memoryOperationsRepository) ListHubRuleOverrides(_ context.Context) ([]domain.HubRuleOverride, error) {
	return append([]domain.HubRuleOverride(nil), r.overrides...), nil
}
func (r *memoryOperationsRepository) CreateHubRuleOverride(_ context.Context, o domain.HubRuleOverride) (domain.HubRuleOverride, error) {
	r.nextID++
	o.ID = domain.ID(fmt.Sprintf("ovr-%d", r.nextID))
	o.CreatedAt = time.Now().UTC()
	r.overrides = append(r.overrides, o)
	return o, nil
}
func (r *memoryOperationsRepository) DeleteHubRuleOverride(_ context.Context, id domain.ID) (bool, error) {
	for i, o := range r.overrides {
		if o.ID == id {
			r.overrides = append(r.overrides[:i], r.overrides[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}
func (r *memoryOperationsRepository) ListHubMaintenanceWindows(_ context.Context) ([]domain.HubMaintenanceWindow, error) {
	r.listWindowCallCount++
	return append([]domain.HubMaintenanceWindow(nil), r.windows...), nil
}
func (r *memoryOperationsRepository) CreateHubMaintenanceWindow(_ context.Context, w domain.HubMaintenanceWindow) (domain.HubMaintenanceWindow, error) {
	r.nextID++
	w.ID = domain.ID(fmt.Sprintf("mw-%d", r.nextID))
	w.CreatedAt = time.Now().UTC()
	r.windows = append(r.windows, w)
	return w, nil
}
func (r *memoryOperationsRepository) DeleteHubMaintenanceWindow(_ context.Context, id domain.ID) (bool, error) {
	for i, w := range r.windows {
		if w.ID == id {
			r.windows = append(r.windows[:i], r.windows[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}
func (r *memoryOperationsRepository) ListHubNotificationRoutes(_ context.Context) ([]domain.HubNotificationRoute, error) {
	return append([]domain.HubNotificationRoute(nil), r.routes...), nil
}
func (r *memoryOperationsRepository) CreateHubNotificationRoute(_ context.Context, rt domain.HubNotificationRoute) (domain.HubNotificationRoute, error) {
	r.nextID++
	rt.ID = domain.ID(fmt.Sprintf("rt-%d", r.nextID))
	rt.CreatedAt = time.Now().UTC()
	r.routes = append(r.routes, rt)
	return rt, nil
}
func (r *memoryOperationsRepository) DeleteHubNotificationRoute(_ context.Context, id domain.ID) (bool, error) {
	for i, rt := range r.routes {
		if rt.ID == id {
			r.routes = append(r.routes[:i], r.routes[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func TestRuleOverridesMuteAndOverrideSeverityAndBulkUpdate(t *testing.T) {
	inv := newMemoryInventoryRepository()
	findings := newMemoryHubFindingRepository()
	ops := &memoryOperationsRepository{}
	h := New(Dependencies{Inventory: inv, Findings: findings, Operations: ops})
	ctx := context.Background()
	bootstrapDatabaseDiffInventory(t, ctx, h, "wordpress")

	if _, err := h.CreateRuleOverride(ctx, domain.HubRuleOverride{
		RuleID: "noisy-rule",
		Action: "mute",
	}); err != nil {
		t.Fatalf("create mute override: %v", err)
	}
	if _, err := h.CreateRuleOverride(ctx, domain.HubRuleOverride{
		RuleID:           "escalated-rule",
		Action:           "override_severity",
		OverrideSeverity: domain.SeverityCritical,
	}); err != nil {
		t.Fatalf("create severity override: %v", err)
	}

	var envID domain.ID
	for _, env := range inv.environments {
		envID = env.ID
		break
	}
	saved, err := h.saveHubFindingsObserved(ctx, []domain.HubFinding{
		{EnvironmentID: envID, RuleID: "noisy-rule", DedupeKey: "k1", Severity: domain.SeverityHigh, Title: "muted"},
		{EnvironmentID: envID, RuleID: "escalated-rule", DedupeKey: "k2", Severity: domain.SeverityLow, Title: "escalated"},
	}, "test")
	if err != nil {
		t.Fatalf("saveHubFindingsObserved: %v", err)
	}
	if len(saved) != 1 || saved[0].RuleID != "escalated-rule" || saved[0].Severity != domain.SeverityCritical {
		t.Fatalf("saved = %+v, want 1 critical finding", saved)
	}

	bulk, err := h.BulkUpdateHubFindingStatus(ctx, BulkUpdateHubFindingStatusInput{
		OrganizationSlug: "acme",
		ProjectSlug:      "customer-site",
		EnvironmentSlug:  "production",
		FindingIDs:       []domain.ID{saved[0].ID},
		Status:           "resolved",
		Actor:            "tester",
	})
	if err != nil {
		t.Fatalf("BulkUpdateHubFindingStatus: %v", err)
	}
	if bulk.Updated != 1 || len(bulk.FailedIDs) != 0 {
		t.Fatalf("bulk = %+v", bulk)
	}
}

func TestRuleOverridesEnforceCanonicalScopeIsolation(t *testing.T) {
	inv := newMemoryInventoryRepository()
	findings := newMemoryHubFindingRepository()
	ops := &memoryOperationsRepository{}
	h := New(Dependencies{Inventory: inv, Findings: findings, Operations: ops})
	ctx := context.Background()

	// Create two distinct companies that share identical project/env/app slugs.
	orgA, _ := h.SaveOrganization(ctx, SaveOrganizationInput{Slug: "alpha", Name: "Alpha"})
	projA, _ := h.SaveProject(ctx, SaveProjectInput{OrganizationSlug: "alpha", Slug: "shop", Name: "Shop"})
	envA, _ := h.SaveEnvironment(ctx, SaveEnvironmentInput{OrganizationSlug: "alpha", ProjectSlug: "shop", Slug: "production", Name: "Prod"})
	appA, _ := h.SaveMonitoredApp(ctx, SaveMonitoredAppInput{OrganizationSlug: "alpha", ProjectSlug: "shop", EnvironmentSlug: "production", Slug: "main-web", Name: "Web", Kind: "wordpress"})

	orgB, _ := h.SaveOrganization(ctx, SaveOrganizationInput{Slug: "beta", Name: "Beta"})
	projB, _ := h.SaveProject(ctx, SaveProjectInput{OrganizationSlug: "beta", Slug: "shop", Name: "Shop"})
	envB, _ := h.SaveEnvironment(ctx, SaveEnvironmentInput{OrganizationSlug: "beta", ProjectSlug: "shop", Slug: "production", Name: "Prod"})
	appB, _ := h.SaveMonitoredApp(ctx, SaveMonitoredAppInput{OrganizationSlug: "beta", ProjectSlug: "shop", EnvironmentSlug: "production", Slug: "main-web", Name: "Web", Kind: "wordpress"})

	// Scoped mute for alpha/shop/main-web must NEVER suppress beta/shop/main-web,
	// even when findings have no org/project/app slug keys in Metadata.
	if _, err := h.CreateRuleOverride(ctx, domain.HubRuleOverride{
		OrganizationSlug: "alpha",
		ProjectSlug:      "shop",
		AppSlug:          "main-web",
		RuleID:           "waf-bypass-to-file-change",
		Action:           "mute",
	}); err != nil {
		t.Fatalf("create alpha mute: %v", err)
	}

	// Competing overrides: global mute vs beta-specific severity override -> beta override wins.
	if _, err := h.CreateRuleOverride(ctx, domain.HubRuleOverride{
		RuleID: "shared-rule",
		Action: "mute",
	}); err != nil {
		t.Fatalf("create global mute: %v", err)
	}
	if _, err := h.CreateRuleOverride(ctx, domain.HubRuleOverride{
		OrganizationSlug: "beta",
		RuleID:           "shared-rule",
		Action:           "override_severity",
		OverrideSeverity: domain.SeverityCritical,
	}); err != nil {
		t.Fatalf("create beta override: %v", err)
	}

	saved, err := h.saveHubFindingsObserved(ctx, []domain.HubFinding{
		{
			OrganizationID: orgA.ID, ProjectID: projA.ID, EnvironmentID: envA.ID, AppID: appA.ID,
			RuleID: "waf-bypass-to-file-change", DedupeKey: "alpha-1", Severity: domain.SeverityCritical, Title: "alpha muted",
		},
		{
			OrganizationID: orgB.ID, ProjectID: projB.ID, EnvironmentID: envB.ID, AppID: appB.ID,
			RuleID: "waf-bypass-to-file-change", DedupeKey: "beta-1", Severity: domain.SeverityCritical, Title: "beta kept",
		},
		{
			// Unknown IDs and missing metadata must NOT match a company-scoped mute.
			OrganizationID: "org-unknown", ProjectID: "proj-unknown", EnvironmentID: "env-unknown",
			RuleID: "waf-bypass-to-file-change", DedupeKey: "unknown-1", Severity: domain.SeverityCritical, Title: "unknown kept",
		},
		{
			OrganizationID: orgA.ID, ProjectID: projA.ID, EnvironmentID: envA.ID, AppID: appA.ID,
			RuleID: "shared-rule", DedupeKey: "alpha-shared", Severity: domain.SeverityLow, Title: "alpha global muted",
		},
		{
			OrganizationID: orgB.ID, ProjectID: projB.ID, EnvironmentID: envB.ID, AppID: appB.ID,
			RuleID: "shared-rule", DedupeKey: "beta-shared", Severity: domain.SeverityLow, Title: "beta escalated",
		},
	}, "test")
	if err != nil {
		t.Fatalf("saveHubFindingsObserved: %v", err)
	}
	if len(saved) != 3 {
		t.Fatalf("saved %d findings, want 3: %+v", len(saved), saved)
	}
	byKey := map[string]domain.HubFinding{}
	for _, item := range saved {
		byKey[item.DedupeKey] = item
	}
	if _, ok := byKey["alpha-1"]; ok {
		t.Fatal("alpha finding should have been muted by alpha override")
	}
	if _, ok := byKey["beta-1"]; !ok {
		t.Fatal("beta finding was wrongly suppressed by alpha override")
	}
	if _, ok := byKey["unknown-1"]; !ok {
		t.Fatal("finding with missing metadata was wrongly suppressed by scoped override")
	}
	if _, ok := byKey["alpha-shared"]; ok {
		t.Fatal("alpha shared-rule finding should have been muted by global override")
	}
	if item, ok := byKey["beta-shared"]; !ok || item.Severity != domain.SeverityCritical {
		t.Fatalf("beta shared-rule finding = %+v, want critical from specific override", item)
	}
}

func TestMaintenanceWindowsEnforceScopeAndBatchLookup(t *testing.T) {
	inv := newMemoryInventoryRepository()
	ops := &memoryOperationsRepository{}
	h := New(Dependencies{Inventory: inv, Operations: ops})
	ctx := context.Background()

	orgA, _ := h.SaveOrganization(ctx, SaveOrganizationInput{Slug: "alpha", Name: "Alpha"})
	projA, _ := h.SaveProject(ctx, SaveProjectInput{OrganizationSlug: "alpha", Slug: "shop", Name: "Shop"})
	envA, _ := h.SaveEnvironment(ctx, SaveEnvironmentInput{OrganizationSlug: "alpha", ProjectSlug: "shop", Slug: "production", Name: "Prod"})
	appA, _ := h.SaveMonitoredApp(ctx, SaveMonitoredAppInput{OrganizationSlug: "alpha", ProjectSlug: "shop", EnvironmentSlug: "production", Slug: "main-web", Name: "Web", Kind: "wordpress"})

	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	// Window scoped to another company ("beta") overlapping the event time.
	if _, err := h.CreateMaintenanceWindow(ctx, domain.HubMaintenanceWindow{
		OrganizationSlug: "beta",
		Label:            "Beta upgrade",
		StartsAt:         now.Add(-time.Hour),
		EndsAt:           now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("create beta window: %v", err)
	}

	batch := make([]domain.HubFinding, 100)
	for i := range batch {
		batch[i] = domain.HubFinding{
			OrganizationID: orgA.ID,
			ProjectID:      projA.ID,
			EnvironmentID:  envA.ID,
			AppID:          appA.ID,
			RuleID:         "test-rule",
			DedupeKey:      fmt.Sprintf("k-%d", i),
			FirstEventAt:   now,
			LastEventAt:    now,
		}
	}

	enriched, err := h.applyDeploymentContextToFindings(ctx, envA.ID, appA.ID, batch)
	if err != nil {
		t.Fatalf("applyDeploymentContextToFindings: %v", err)
	}
	if ops.listWindowCallCount != 1 {
		t.Fatalf("ListHubMaintenanceWindows called %d times for 100 findings, want 1", ops.listWindowCallCount)
	}
	for i, item := range enriched {
		if item.Metadata["maintenance_window"] == true {
			t.Fatalf("finding %d for alpha was wrongly marked under beta maintenance window", i)
		}
	}

	// Now add a window for alpha and confirm all 100 findings are annotated in 1 call.
	if _, err := h.CreateMaintenanceWindow(ctx, domain.HubMaintenanceWindow{
		OrganizationSlug: "alpha",
		ProjectSlug:      "shop",
		Label:            "Alpha deploy",
		StartsAt:         now.Add(-time.Hour),
		EndsAt:           now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("create alpha window: %v", err)
	}
	ops.listWindowCallCount = 0
	enriched2, err := h.applyDeploymentContextToFindings(ctx, envA.ID, appA.ID, batch)
	if err != nil {
		t.Fatalf("applyDeploymentContextToFindings (alpha): %v", err)
	}
	if ops.listWindowCallCount != 1 {
		t.Fatalf("ListHubMaintenanceWindows called %d times, want 1", ops.listWindowCallCount)
	}
	for i, item := range enriched2 {
		if item.Metadata["maintenance_window"] != true || item.Metadata["maintenance_window_label"] != "Alpha deploy" {
			t.Fatalf("finding %d missing alpha maintenance window metadata: %+v", i, item.Metadata)
		}
	}
}

func TestNotificationOutboxLeaseCoversAllWaves(t *testing.T) {
	opts := normalizeNotificationOutboxDeliveryOptions(NotificationOutboxDeliveryOptions{
		BatchSize:      32,
		AttemptTimeout: 30 * time.Second,
		LeaseDuration:  time.Minute,
	})
	// 32 items / 4 concurrency = 8 waves * 30s + 5s finalize = 245s.
	wantMin := 8*30*time.Second + notificationOutboxFinalizeTimeout
	if opts.LeaseDuration < wantMin {
		t.Fatalf("LeaseDuration = %s, want >= %s", opts.LeaseDuration, wantMin)
	}
}

func TestNotificationRoutesFilterByScopeSeverityAndPrefix(t *testing.T) {
	routes := []domain.HubNotificationRoute{
		{
			Name:             "alpha-critical-waf",
			Enabled:          true,
			OrganizationSlug: "alpha",
			MinSeverity:      domain.SeverityHigh,
			RulePrefixes:     []string{"waf-"},
			ChannelType:      "webhook",
			ChannelTarget:    "https://hooks.example.test/alpha",
		},
		{
			Name:             "disabled-route",
			Enabled:          false,
			OrganizationSlug: "alpha",
			MinSeverity:      domain.SeverityLow,
			ChannelType:      "email",
			ChannelTarget:    "ops@example.test",
		},
	}
	alphaScope := canonicalFindingScope{org: "alpha", project: "shop", environment: "production", app: "main-web"}
	betaScope := canonicalFindingScope{org: "beta", project: "shop", environment: "production", app: "main-web"}

	finding := domain.HubFinding{RuleID: "waf-bypass-to-file-change", Severity: domain.SeverityCritical}
	if matched := matchingNotificationRoutesForTransport(routes, "webhook", finding, alphaScope); len(matched) != 1 {
		t.Fatalf("expected 1 matched webhook route for alpha, got %d", len(matched))
	}
	if matched := matchingNotificationRoutesForTransport(routes, "webhook", finding, betaScope); len(matched) != 0 {
		t.Fatalf("expected 0 matched routes for beta, got %d", len(matched))
	}
	if matched := matchingNotificationRoutesForTransport(routes, "email", finding, alphaScope); len(matched) != 0 {
		t.Fatalf("disabled email route must not match, got %d", len(matched))
	}
	lowFinding := domain.HubFinding{RuleID: "waf-bypass-to-file-change", Severity: domain.SeverityLow}
	if matched := matchingNotificationRoutesForTransport(routes, "webhook", lowFinding, alphaScope); len(matched) != 0 {
		t.Fatalf("below min_severity must not match, got %d", len(matched))
	}
}

func TestSaveAgentPreservesExistingOrgScopeWhenNotExplicit(t *testing.T) {
	inv := newMemoryInventoryRepository()
	h := New(Dependencies{Inventory: inv})
	ctx := context.Background()
	bootstrapDatabaseDiffInventory(t, ctx, h, "wordpress")

	saved, err := h.SaveAgent(ctx, SaveAgentInput{
		OrganizationSlug: "acme",
		ProjectSlug:      "customer-site",
		EnvironmentSlug:  "production",
		HostSlug:         "web-01",
		AgentID:          "agt-edge-1",
		Fingerprint:      "fp-1",
		OrgScope:         true,
		OrgScopeExplicit: true,
	})
	if err != nil || !saved.OrgScope {
		t.Fatalf("initial save org_scope=true failed: saved=%+v err=%v", saved, err)
	}
	// Re-register without explicit --org-scope must preserve true.
	resaved, err := h.SaveAgent(ctx, SaveAgentInput{
		OrganizationSlug: "acme",
		ProjectSlug:      "customer-site",
		EnvironmentSlug:  "production",
		HostSlug:         "web-01",
		AgentID:          "agt-edge-1",
		Fingerprint:      "fp-1",
		Version:          "2.0.0",
	})
	if err != nil || !resaved.OrgScope {
		t.Fatalf("re-register without explicit flag reset org_scope: %+v err=%v", resaved, err)
	}
	// Explicit OrgScope=false turns it off.
	disabled, err := h.SaveAgent(ctx, SaveAgentInput{
		OrganizationSlug: "acme",
		ProjectSlug:      "customer-site",
		EnvironmentSlug:  "production",
		HostSlug:         "web-01",
		AgentID:          "agt-edge-1",
		Fingerprint:      "fp-1",
		OrgScope:         false,
		OrgScopeExplicit: true,
	})
	if err != nil || disabled.OrgScope {
		t.Fatalf("explicit org_scope=false failed: %+v err=%v", disabled, err)
	}
}
