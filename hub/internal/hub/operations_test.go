package hub

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/rcooler/aegrail/hub/internal/domain"
)

type memoryOperationsRepository struct {
	overrides []domain.HubRuleOverride
	windows   []domain.HubMaintenanceWindow
	routes    []domain.HubNotificationRoute
	nextID    int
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
