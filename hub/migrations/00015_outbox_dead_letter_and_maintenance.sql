-- +goose Up
ALTER TABLE hub_finding_notification_outbox
	ADD COLUMN IF NOT EXISTS dead_lettered_at timestamptz;

DROP INDEX IF EXISTS hub_finding_notification_outbox_due_idx;
CREATE INDEX IF NOT EXISTS hub_finding_notification_outbox_due_idx
	ON hub_finding_notification_outbox (next_attempt_at, created_at, id)
	WHERE delivered_at IS NULL AND dead_lettered_at IS NULL;

DROP INDEX IF EXISTS hub_finding_notification_outbox_lease_idx;
CREATE INDEX IF NOT EXISTS hub_finding_notification_outbox_lease_idx
	ON hub_finding_notification_outbox (leased_until)
	WHERE delivered_at IS NULL AND dead_lettered_at IS NULL AND leased_until IS NOT NULL;

-- +goose Down
DROP INDEX IF EXISTS hub_finding_notification_outbox_lease_idx;
CREATE INDEX IF NOT EXISTS hub_finding_notification_outbox_lease_idx
	ON hub_finding_notification_outbox (leased_until)
	WHERE delivered_at IS NULL AND leased_until IS NOT NULL;

DROP INDEX IF EXISTS hub_finding_notification_outbox_due_idx;
CREATE INDEX IF NOT EXISTS hub_finding_notification_outbox_due_idx
	ON hub_finding_notification_outbox (next_attempt_at, created_at, id)
	WHERE delivered_at IS NULL;

ALTER TABLE hub_finding_notification_outbox
	DROP COLUMN IF EXISTS dead_lettered_at;
