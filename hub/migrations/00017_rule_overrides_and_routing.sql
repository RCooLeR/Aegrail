-- +goose Up
-- Phase 3D: Rule overrides, scheduled maintenance windows, and notification routing rules.

CREATE TABLE IF NOT EXISTS hub_rule_overrides (
    id                UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_slug TEXT        NOT NULL DEFAULT '',
    project_slug      TEXT        NOT NULL DEFAULT '',
    environment_slug  TEXT        NOT NULL DEFAULT '',
    app_slug          TEXT        NOT NULL DEFAULT '',
    rule_id           TEXT        NOT NULL,
    action            TEXT        NOT NULL CHECK (action IN ('mute', 'override_severity')),
    override_severity TEXT        NOT NULL DEFAULT '',
    reason            TEXT        NOT NULL DEFAULT '',
    created_by        TEXT        NOT NULL DEFAULT '',
    expires_at        TIMESTAMPTZ,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- +goose Down
DROP TABLE IF EXISTS hub_notification_routes;
DROP TABLE IF EXISTS hub_maintenance_windows;
DROP TABLE IF EXISTS hub_rule_overrides;

CREATE INDEX IF NOT EXISTS idx_hub_rule_overrides_rule_id
    ON hub_rule_overrides (rule_id, expires_at);

CREATE TABLE IF NOT EXISTS hub_maintenance_windows (
    id                UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_slug TEXT        NOT NULL DEFAULT '',
    project_slug      TEXT        NOT NULL DEFAULT '',
    environment_slug  TEXT        NOT NULL DEFAULT '',
    app_slug          TEXT        NOT NULL DEFAULT '',
    label             TEXT        NOT NULL,
    starts_at         TIMESTAMPTZ NOT NULL,
    ends_at           TIMESTAMPTZ NOT NULL,
    created_by        TEXT        NOT NULL DEFAULT '',
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (ends_at >= starts_at)
);

CREATE INDEX IF NOT EXISTS idx_hub_maintenance_windows_range
    ON hub_maintenance_windows (starts_at, ends_at);

CREATE TABLE IF NOT EXISTS hub_notification_routes (
    id                UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    name              TEXT        NOT NULL,
    organization_slug TEXT        NOT NULL DEFAULT '',
    project_slug      TEXT        NOT NULL DEFAULT '',
    environment_slug  TEXT        NOT NULL DEFAULT '',
    app_slug          TEXT        NOT NULL DEFAULT '',
    min_severity      TEXT        NOT NULL DEFAULT 'medium',
    rule_prefixes     TEXT[]      NOT NULL DEFAULT '{}',
    channel_type      TEXT        NOT NULL,
    channel_target    TEXT        NOT NULL,
    enabled           BOOLEAN     NOT NULL DEFAULT TRUE,
    created_by        TEXT        NOT NULL DEFAULT '',
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- +goose Down
DROP TABLE IF EXISTS hub_notification_routes;
DROP TABLE IF EXISTS hub_maintenance_windows;
DROP TABLE IF EXISTS hub_rule_overrides;
