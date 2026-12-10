package hub

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/rcooler/aegrail/hub/internal/domain"
	"github.com/rcooler/aegrail/hub/internal/ports"
)

type BulkUpdateHubFindingStatusInput struct {
	OrganizationSlug string
	ProjectSlug      string
	EnvironmentSlug  string
	FindingIDs       []domain.ID
	Status           string
	Reason           string
	Note             string
	Actor            string
}

type BulkUpdateHubFindingStatusResult struct {
	Updated   int      `json:"updated"`
	FailedIDs []string `json:"failed_ids,omitempty"`
	Status    string   `json:"status"`
}

func (h *Hub) BulkUpdateHubFindingStatus(ctx context.Context, input BulkUpdateHubFindingStatusInput) (BulkUpdateHubFindingStatusResult, error) {
	if h.findings == nil {
		return BulkUpdateHubFindingStatusResult{}, errors.New("finding repository is not configured")
	}
	if err := h.requireInventory(); err != nil {
		return BulkUpdateHubFindingStatusResult{}, err
	}
	if len(input.FindingIDs) == 0 {
		return BulkUpdateHubFindingStatusResult{}, errors.New("at least one finding_id is required")
	}
	if len(input.FindingIDs) > 500 {
		return BulkUpdateHubFindingStatusResult{}, errors.New("bulk status update is limited to 500 findings per request")
	}
	status, err := normalizeHubFindingStatus(input.Status)
	if err != nil {
		return BulkUpdateHubFindingStatusResult{}, err
	}
	env, err := h.resolveEnvironmentPath(ctx, input.OrganizationSlug, input.ProjectSlug, input.EnvironmentSlug)
	if err != nil {
		return BulkUpdateHubFindingStatusResult{}, err
	}
	actor := strings.TrimSpace(input.Actor)
	if actor == "" {
		actor = "dashboard"
	}
	update := domain.HubFindingStatusUpdate{
		Status: status,
		Reason: strings.TrimSpace(input.Reason),
		Note:   strings.TrimSpace(input.Note),
		Actor:  actor,
	}
	result := BulkUpdateHubFindingStatusResult{Status: status}
	seen := map[domain.ID]struct{}{}
	for _, id := range input.FindingIDs {
		id = domain.ID(strings.TrimSpace(string(id)))
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		if _, err := h.findings.UpdateHubFindingStatus(ctx, id, env.ID, update); err != nil {
			result.FailedIDs = append(result.FailedIDs, string(id))
			continue
		}
		result.Updated++
	}
	if result.Updated > 0 {
		h.publishStreamEvent(StreamEvent{
			Type:        "finding.updated",
			Org:         input.OrganizationSlug,
			Project:     input.ProjectSlug,
			Environment: input.EnvironmentSlug,
		})
	}
	return result, nil
}

// --- Rule Overrides ---

func (h *Hub) ListRuleOverrides(ctx context.Context) ([]domain.HubRuleOverride, error) {
	if h.operations == nil {
		return nil, errors.New("operations repository is not configured")
	}
	list, err := h.operations.ListHubRuleOverrides(ctx)
	if err != nil {
		return nil, wrapStorageError(err)
	}
	return list, nil
}

func (h *Hub) CreateRuleOverride(ctx context.Context, input domain.HubRuleOverride) (domain.HubRuleOverride, error) {
	if h.operations == nil {
		return domain.HubRuleOverride{}, errors.New("operations repository is not configured")
	}
	input.RuleID = strings.TrimSpace(input.RuleID)
	if input.RuleID == "" {
		return domain.HubRuleOverride{}, errors.New("rule_id is required")
	}
	input.Action = strings.ToLower(strings.TrimSpace(input.Action))
	switch input.Action {
	case "mute":
		input.OverrideSeverity = ""
	case "override_severity":
		sev := domain.Severity(strings.ToLower(strings.TrimSpace(string(input.OverrideSeverity))))
		switch sev {
		case domain.SeverityInfo, domain.SeverityLow, domain.SeverityMedium, domain.SeverityHigh, domain.SeverityCritical:
			input.OverrideSeverity = sev
		default:
			return domain.HubRuleOverride{}, fmt.Errorf("invalid override_severity %q", input.OverrideSeverity)
		}
	default:
		return domain.HubRuleOverride{}, fmt.Errorf("action must be mute or override_severity, got %q", input.Action)
	}
	input.OrganizationSlug = strings.TrimSpace(input.OrganizationSlug)
	input.ProjectSlug = strings.TrimSpace(input.ProjectSlug)
	input.EnvironmentSlug = strings.TrimSpace(input.EnvironmentSlug)
	input.AppSlug = strings.TrimSpace(input.AppSlug)
	input.Reason = strings.TrimSpace(input.Reason)
	created, err := h.operations.CreateHubRuleOverride(ctx, input)
	if err != nil {
		return domain.HubRuleOverride{}, wrapStorageError(err)
	}
	return created, nil
}

func (h *Hub) DeleteRuleOverride(ctx context.Context, id domain.ID) (bool, error) {
	if h.operations == nil {
		return false, errors.New("operations repository is not configured")
	}
	ok, err := h.operations.DeleteHubRuleOverride(ctx, id)
	if err != nil {
		return false, wrapStorageError(err)
	}
	return ok, nil
}

func (h *Hub) applyRuleOverridesToFindings(ctx context.Context, findings []domain.HubFinding, now time.Time) []domain.HubFinding {
	if h == nil || h.operations == nil || len(findings) == 0 {
		return findings
	}
	overrides, err := h.operations.ListHubRuleOverrides(ctx)
	if err != nil || len(overrides) == 0 {
		return findings
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	// Resolve optional scope slugs from metadata if present; global/wildcard overrides always apply.
	active := make([]domain.HubRuleOverride, 0, len(overrides))
	for _, o := range overrides {
		if o.ExpiresAt != nil && !o.ExpiresAt.IsZero() && now.After(*o.ExpiresAt) {
			continue
		}
		active = append(active, o)
	}
	if len(active) == 0 {
		return findings
	}
	out := make([]domain.HubFinding, 0, len(findings))
	for _, f := range findings {
		matched, ok := matchRuleOverride(active, f)
		if !ok {
			out = append(out, f)
			continue
		}
		if matched.Action == "mute" {
			continue
		}
		if matched.Action == "override_severity" && matched.OverrideSeverity != "" {
			f.Severity = matched.OverrideSeverity
			meta := cloneAnyMap(f.Metadata)
			meta["rule_override_id"] = string(matched.ID)
			meta["rule_override_action"] = matched.Action
			f.Metadata = meta
		}
		out = append(out, f)
	}
	return out
}

func matchRuleOverride(overrides []domain.HubRuleOverride, f domain.HubFinding) (domain.HubRuleOverride, bool) {
	orgSlug := payloadStringAny(f.Metadata, "org", "")
	projSlug := payloadStringAny(f.Metadata, "project", "")
	envSlug := payloadStringAny(f.Metadata, "environment", "")
	appSlug := payloadStringAny(f.Metadata, "app", "")
	for _, o := range overrides {
		if o.RuleID != f.RuleID && o.RuleID != "*" {
			continue
		}
		if o.OrganizationSlug != "" && orgSlug != "" && o.OrganizationSlug != orgSlug {
			continue
		}
		if o.ProjectSlug != "" && projSlug != "" && o.ProjectSlug != projSlug {
			continue
		}
		if o.EnvironmentSlug != "" && envSlug != "" && o.EnvironmentSlug != envSlug {
			continue
		}
		if o.AppSlug != "" && appSlug != "" && o.AppSlug != appSlug {
			continue
		}
		return o, true
	}
	return domain.HubRuleOverride{}, false
}

// --- Maintenance Windows ---

func (h *Hub) ListMaintenanceWindows(ctx context.Context) ([]domain.HubMaintenanceWindow, error) {
	if h.operations == nil {
		return nil, errors.New("operations repository is not configured")
	}
	list, err := h.operations.ListHubMaintenanceWindows(ctx)
	if err != nil {
		return nil, wrapStorageError(err)
	}
	return list, nil
}

func (h *Hub) CreateMaintenanceWindow(ctx context.Context, input domain.HubMaintenanceWindow) (domain.HubMaintenanceWindow, error) {
	if h.operations == nil {
		return domain.HubMaintenanceWindow{}, errors.New("operations repository is not configured")
	}
	input.Label = strings.TrimSpace(input.Label)
	if input.Label == "" {
		return domain.HubMaintenanceWindow{}, errors.New("label is required")
	}
	if input.StartsAt.IsZero() || input.EndsAt.IsZero() || input.EndsAt.Before(input.StartsAt) {
		return domain.HubMaintenanceWindow{}, errors.New("starts_at and ends_at must be a valid time range")
	}
	created, err := h.operations.CreateHubMaintenanceWindow(ctx, input)
	if err != nil {
		return domain.HubMaintenanceWindow{}, wrapStorageError(err)
	}
	return created, nil
}

func (h *Hub) DeleteMaintenanceWindow(ctx context.Context, id domain.ID) (bool, error) {
	if h.operations == nil {
		return false, errors.New("operations repository is not configured")
	}
	ok, err := h.operations.DeleteHubMaintenanceWindow(ctx, id)
	if err != nil {
		return false, wrapStorageError(err)
	}
	return ok, nil
}

func (h *Hub) activeMaintenanceWindowsForFinding(ctx context.Context, f domain.HubFinding) []domain.HubMaintenanceWindow {
	if h == nil || h.operations == nil {
		return nil
	}
	windows, err := h.operations.ListHubMaintenanceWindows(ctx)
	if err != nil || len(windows) == 0 {
		return nil
	}
	start, end, ok := findingEventWindow(f.FirstEventAt, f.LastEventAt)
	if !ok {
		return nil
	}
	var matched []domain.HubMaintenanceWindow
	for _, w := range windows {
		if end.Before(w.StartsAt.UTC()) || start.After(w.EndsAt.UTC()) {
			continue
		}
		matched = append(matched, w)
	}
	return matched
}

// --- Notification Routes ---

func (h *Hub) ListNotificationRoutes(ctx context.Context) ([]domain.HubNotificationRoute, error) {
	if h.operations == nil {
		return nil, errors.New("operations repository is not configured")
	}
	list, err := h.operations.ListHubNotificationRoutes(ctx)
	if err != nil {
		return nil, wrapStorageError(err)
	}
	return list, nil
}

func (h *Hub) CreateNotificationRoute(ctx context.Context, input domain.HubNotificationRoute) (domain.HubNotificationRoute, error) {
	if h.operations == nil {
		return domain.HubNotificationRoute{}, errors.New("operations repository is not configured")
	}
	input.Name = strings.TrimSpace(input.Name)
	if input.Name == "" {
		return domain.HubNotificationRoute{}, errors.New("name is required")
	}
	input.ChannelType = strings.ToLower(strings.TrimSpace(input.ChannelType))
	switch input.ChannelType {
	case "webhook", "email", "push", "slack":
	default:
		return domain.HubNotificationRoute{}, fmt.Errorf("unsupported channel_type %q", input.ChannelType)
	}
	input.ChannelTarget = strings.TrimSpace(input.ChannelTarget)
	if input.ChannelTarget == "" {
		return domain.HubNotificationRoute{}, errors.New("channel_target is required")
	}
	if input.MinSeverity == "" {
		input.MinSeverity = domain.SeverityMedium
	}
	created, err := h.operations.CreateHubNotificationRoute(ctx, input)
	if err != nil {
		return domain.HubNotificationRoute{}, wrapStorageError(err)
	}
	return created, nil
}

func (h *Hub) DeleteNotificationRoute(ctx context.Context, id domain.ID) (bool, error) {
	if h.operations == nil {
		return false, errors.New("operations repository is not configured")
	}
	ok, err := h.operations.DeleteHubNotificationRoute(ctx, id)
	if err != nil {
		return false, wrapStorageError(err)
	}
	return ok, nil
}

// --- Dead-Letter Outbox Inspection & Retry ---

func (h *Hub) ListDeadLetterNotifications(ctx context.Context, limit int) ([]ports.HubDeadLetterNotificationItem, error) {
	if h == nil || h.notificationOutbox == nil {
		return []ports.HubDeadLetterNotificationItem{}, nil
	}
	inspector, ok := h.notificationOutbox.(ports.HubFindingNotificationOutboxInspector)
	if !ok {
		return []ports.HubDeadLetterNotificationItem{}, nil
	}
	items, err := inspector.ListDeadLetterHubFindingNotifications(ctx, limit)
	if err != nil {
		return nil, wrapStorageError(err)
	}
	return items, nil
}

func (h *Hub) RetryDeadLetterNotification(ctx context.Context, itemID domain.ID, now time.Time) (bool, error) {
	if h == nil || h.notificationOutbox == nil {
		return false, errors.New("notification outbox is not configured")
	}
	inspector, ok := h.notificationOutbox.(ports.HubFindingNotificationOutboxInspector)
	if !ok {
		return false, errors.New("notification outbox does not support dead-letter retry")
	}
	retried, err := inspector.RetryDeadLetterHubFindingNotification(ctx, itemID, now)
	if err != nil {
		return false, wrapStorageError(err)
	}
	return retried, nil
}
