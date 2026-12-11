-- +goose Up
-- Allow explicitly authorized shared edge/reverse-proxy agents to ingest events
-- for multiple projects (sites) within their own organization while keeping
-- single-site agents pinned to their registered project/environment/host.

ALTER TABLE agents
    ADD COLUMN IF NOT EXISTS org_scope BOOLEAN NOT NULL DEFAULT false;

-- +goose Down
ALTER TABLE agents
    DROP COLUMN IF EXISTS org_scope;
