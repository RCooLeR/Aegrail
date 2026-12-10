-- +goose Up
CREATE TABLE IF NOT EXISTS hub_api_tokens (
	id uuid PRIMARY KEY DEFAULT uuidv7(),
	name text NOT NULL,
	token_prefix text NOT NULL,
	token_hash bytea NOT NULL UNIQUE,
	scopes text[] NOT NULL,
	organization_slug text NOT NULL DEFAULT '',
	project_slug text NOT NULL DEFAULT '',
	app_slug text NOT NULL DEFAULT '',
	created_by text NOT NULL DEFAULT '',
	expires_at timestamptz,
	last_used_at timestamptz,
	revoked_at timestamptz,
	created_at timestamptz NOT NULL DEFAULT now(),
	CONSTRAINT hub_api_tokens_name_present CHECK (length(trim(name)) > 0),
	CONSTRAINT hub_api_tokens_scopes_nonempty CHECK (cardinality(scopes) > 0)
);

CREATE INDEX IF NOT EXISTS hub_api_tokens_active_idx
	ON hub_api_tokens (created_at DESC)
	WHERE revoked_at IS NULL;

-- +goose Down
DROP TABLE IF EXISTS hub_api_tokens;
