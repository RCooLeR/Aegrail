-- +goose Up
-- Phase 6: Strictly optional, operator-initiated Agent key rotation with zero auto-expiry.
-- Existing keys remain valid indefinitely; previous_node_public_key enables zero-downtime
-- cutover when an operator explicitly triggers a rotation and is cleared automatically on
-- the Agent's first valid batch using the new key.

ALTER TABLE agents
    ADD COLUMN IF NOT EXISTS previous_node_public_key TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS key_rotated_at           TIMESTAMPTZ;

-- +goose Down
ALTER TABLE agents
    DROP COLUMN IF EXISTS key_rotated_at,
    DROP COLUMN IF EXISTS previous_node_public_key;
