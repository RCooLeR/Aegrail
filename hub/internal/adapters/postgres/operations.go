package postgres

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rcooler/aegrail/hub/internal/domain"
)

type HubOperationsRepository struct {
	pool *pgxpool.Pool
}

func NewHubOperationsRepository(pool *pgxpool.Pool) *HubOperationsRepository {
	return &HubOperationsRepository{pool: pool}
}

func (r *HubOperationsRepository) ListHubRuleOverrides(ctx context.Context) ([]domain.HubRuleOverride, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT id::text, organization_slug, project_slug, environment_slug, app_slug,
		       rule_id, action, override_severity, reason, created_by, expires_at, created_at
		FROM hub_rule_overrides
		ORDER BY created_at DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]domain.HubRuleOverride, 0)
	for rows.Next() {
		var o domain.HubRuleOverride
		var sev string
		if err := rows.Scan(
			&o.ID, &o.OrganizationSlug, &o.ProjectSlug, &o.EnvironmentSlug, &o.AppSlug,
			&o.RuleID, &o.Action, &sev, &o.Reason, &o.CreatedBy, &o.ExpiresAt, &o.CreatedAt,
		); err != nil {
			return nil, err
		}
		o.OverrideSeverity = domain.Severity(sev)
		out = append(out, o)
	}
	return out, rows.Err()
}

func (r *HubOperationsRepository) CreateHubRuleOverride(ctx context.Context, o domain.HubRuleOverride) (domain.HubRuleOverride, error) {
	var sev string
	err := r.pool.QueryRow(ctx, `
		INSERT INTO hub_rule_overrides (
			organization_slug, project_slug, environment_slug, app_slug,
			rule_id, action, override_severity, reason, created_by, expires_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		RETURNING id::text, organization_slug, project_slug, environment_slug, app_slug,
		          rule_id, action, override_severity, reason, created_by, expires_at, created_at
	`, o.OrganizationSlug, o.ProjectSlug, o.EnvironmentSlug, o.AppSlug,
		o.RuleID, o.Action, string(o.OverrideSeverity), o.Reason, o.CreatedBy, o.ExpiresAt,
	).Scan(
		&o.ID, &o.OrganizationSlug, &o.ProjectSlug, &o.EnvironmentSlug, &o.AppSlug,
		&o.RuleID, &o.Action, &sev, &o.Reason, &o.CreatedBy, &o.ExpiresAt, &o.CreatedAt,
	)
	o.OverrideSeverity = domain.Severity(sev)
	return o, err
}

func (r *HubOperationsRepository) DeleteHubRuleOverride(ctx context.Context, id domain.ID) (bool, error) {
	tag, err := r.pool.Exec(ctx, `DELETE FROM hub_rule_overrides WHERE id = $1::uuid`, string(id))
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

func (r *HubOperationsRepository) ListHubMaintenanceWindows(ctx context.Context) ([]domain.HubMaintenanceWindow, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT id::text, organization_slug, project_slug, environment_slug, app_slug,
		       label, starts_at, ends_at, created_by, created_at
		FROM hub_maintenance_windows
		ORDER BY starts_at DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]domain.HubMaintenanceWindow, 0)
	for rows.Next() {
		var w domain.HubMaintenanceWindow
		if err := rows.Scan(
			&w.ID, &w.OrganizationSlug, &w.ProjectSlug, &w.EnvironmentSlug, &w.AppSlug,
			&w.Label, &w.StartsAt, &w.EndsAt, &w.CreatedBy, &w.CreatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

func (r *HubOperationsRepository) CreateHubMaintenanceWindow(ctx context.Context, w domain.HubMaintenanceWindow) (domain.HubMaintenanceWindow, error) {
	err := r.pool.QueryRow(ctx, `
		INSERT INTO hub_maintenance_windows (
			organization_slug, project_slug, environment_slug, app_slug,
			label, starts_at, ends_at, created_by
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		RETURNING id::text, organization_slug, project_slug, environment_slug, app_slug,
		          label, starts_at, ends_at, created_by, created_at
	`, w.OrganizationSlug, w.ProjectSlug, w.EnvironmentSlug, w.AppSlug,
		w.Label, w.StartsAt.UTC(), w.EndsAt.UTC(), w.CreatedBy,
	).Scan(
		&w.ID, &w.OrganizationSlug, &w.ProjectSlug, &w.EnvironmentSlug, &w.AppSlug,
		&w.Label, &w.StartsAt, &w.EndsAt, &w.CreatedBy, &w.CreatedAt,
	)
	return w, err
}

func (r *HubOperationsRepository) DeleteHubMaintenanceWindow(ctx context.Context, id domain.ID) (bool, error) {
	tag, err := r.pool.Exec(ctx, `DELETE FROM hub_maintenance_windows WHERE id = $1::uuid`, string(id))
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

func (r *HubOperationsRepository) ListHubNotificationRoutes(ctx context.Context) ([]domain.HubNotificationRoute, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT id::text, name, organization_slug, project_slug, environment_slug, app_slug,
		       min_severity, rule_prefixes, channel_type, channel_target, enabled, created_by, created_at
		FROM hub_notification_routes
		ORDER BY created_at DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]domain.HubNotificationRoute, 0)
	for rows.Next() {
		var rt domain.HubNotificationRoute
		var sev string
		if err := rows.Scan(
			&rt.ID, &rt.Name, &rt.OrganizationSlug, &rt.ProjectSlug, &rt.EnvironmentSlug, &rt.AppSlug,
			&sev, &rt.RulePrefixes, &rt.ChannelType, &rt.ChannelTarget, &rt.Enabled, &rt.CreatedBy, &rt.CreatedAt,
		); err != nil {
			return nil, err
		}
		rt.MinSeverity = domain.Severity(sev)
		out = append(out, rt)
	}
	return out, rows.Err()
}

func (r *HubOperationsRepository) CreateHubNotificationRoute(ctx context.Context, rt domain.HubNotificationRoute) (domain.HubNotificationRoute, error) {
	var sev string
	prefixes := rt.RulePrefixes
	if prefixes == nil {
		prefixes = []string{}
	}
	err := r.pool.QueryRow(ctx, `
		INSERT INTO hub_notification_routes (
			name, organization_slug, project_slug, environment_slug, app_slug,
			min_severity, rule_prefixes, channel_type, channel_target, enabled, created_by
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
		RETURNING id::text, name, organization_slug, project_slug, environment_slug, app_slug,
		          min_severity, rule_prefixes, channel_type, channel_target, enabled, created_by, created_at
	`, rt.Name, rt.OrganizationSlug, rt.ProjectSlug, rt.EnvironmentSlug, rt.AppSlug,
		string(rt.MinSeverity), prefixes, rt.ChannelType, rt.ChannelTarget, rt.Enabled, rt.CreatedBy,
	).Scan(
		&rt.ID, &rt.Name, &rt.OrganizationSlug, &rt.ProjectSlug, &rt.EnvironmentSlug, &rt.AppSlug,
		&sev, &rt.RulePrefixes, &rt.ChannelType, &rt.ChannelTarget, &rt.Enabled, &rt.CreatedBy, &rt.CreatedAt,
	)
	rt.MinSeverity = domain.Severity(sev)
	return rt, err
}

func (r *HubOperationsRepository) DeleteHubNotificationRoute(ctx context.Context, id domain.ID) (bool, error) {
	tag, err := r.pool.Exec(ctx, `DELETE FROM hub_notification_routes WHERE id = $1::uuid`, string(id))
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// Keep time import referenced for future extensions.
var _ = time.UTC
