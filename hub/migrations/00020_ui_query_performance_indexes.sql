-- +goose Up
-- +goose NO TRANSACTION
-- Timeline and correlation reads exclude routine traffic.request rows. Partial
-- indexes keep non-traffic timeline scans bounded even when traffic.request
-- makes up >99% of hub_ingest_events.
DROP INDEX CONCURRENTLY IF EXISTS hub_ingest_events_non_traffic_env_time_idx;
CREATE INDEX CONCURRENTLY hub_ingest_events_non_traffic_env_time_idx
	ON hub_ingest_events (environment_id, event_time DESC, created_at DESC)
	WHERE event_type <> 'traffic.request';

DROP INDEX CONCURRENTLY IF EXISTS hub_ingest_events_non_traffic_env_app_time_idx;
CREATE INDEX CONCURRENTLY hub_ingest_events_non_traffic_env_app_time_idx
	ON hub_ingest_events (environment_id, app_id, event_time DESC, created_at DESC)
	WHERE event_type <> 'traffic.request';

-- Allow queryHubFindingSummary (GROUP BY status, severity) to use an index-only
-- scan per environment/app instead of fetching every historical finding tuple.
DROP INDEX CONCURRENTLY IF EXISTS hub_findings_environment_app_status_severity_idx;
CREATE INDEX CONCURRENTLY hub_findings_environment_app_status_severity_idx
	ON hub_findings (environment_id, app_id, status, severity);

-- +goose Down
DROP INDEX CONCURRENTLY IF EXISTS hub_findings_environment_app_status_severity_idx;
DROP INDEX CONCURRENTLY IF EXISTS hub_ingest_events_non_traffic_env_app_time_idx;
DROP INDEX CONCURRENTLY IF EXISTS hub_ingest_events_non_traffic_env_time_idx;
