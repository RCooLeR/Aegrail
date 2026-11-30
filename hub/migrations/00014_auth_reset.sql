-- +goose Up
-- Dashboard sign-in moves to kit webauth (argon2id passwords, digest-only session
-- tokens, TOTP with a stored last step) and gains linked OpenID Connect
-- identities. Old password hashes, sessions and TOTP seeds are not carried over:
-- the auth tables are dropped and recreated empty, and the owner sets the Hub up
-- again on the first visit.
--
-- Only these tables change: hub_user_sessions and hub_users (dropped and
-- recreated), hub_user_totp and hub_user_identities (new), hub_push_subscriptions
-- and hub_auth_events (rows kept, user_id set to NULL, foreign key recreated).
-- Monitoring data (inventory, Agent keys, events, findings, triage state,
-- notifications, traffic) is not touched.

-- Push subscriptions keep delivering: delivery reads every active row regardless
-- of user. The first owner adopts the rows whose user_id is NULL.
ALTER TABLE hub_push_subscriptions DROP CONSTRAINT hub_push_subscriptions_user_id_fkey;
ALTER TABLE hub_push_subscriptions ALTER COLUMN user_id DROP NOT NULL;
UPDATE hub_push_subscriptions SET user_id = NULL WHERE user_id IS NOT NULL;

-- The sign-in audit is history: rows stay, without the user they pointed to.
ALTER TABLE hub_auth_events DROP CONSTRAINT hub_auth_events_user_id_fkey;
UPDATE hub_auth_events SET user_id = NULL WHERE user_id IS NOT NULL;
ALTER TABLE hub_auth_events DROP CONSTRAINT hub_auth_events_event_shape;

DROP TABLE hub_user_sessions;
DROP TABLE hub_users;

CREATE TABLE hub_users (
	id uuid PRIMARY KEY DEFAULT uuidv7(),
	email text NOT NULL,
	display_name text NOT NULL DEFAULT '',
	access_level text NOT NULL DEFAULT 'viewer',
	status text NOT NULL DEFAULT 'active',
	-- argon2id in the PHC string format; empty when the account has no password.
	password_hash text NOT NULL DEFAULT '',
	password_set_at timestamptz,
	two_factor_required boolean NOT NULL DEFAULT true,
	failed_login_attempts integer NOT NULL DEFAULT 0,
	locked_until timestamptz,
	last_login_at timestamptz,
	created_at timestamptz NOT NULL DEFAULT now(),
	updated_at timestamptz NOT NULL DEFAULT now(),
	CONSTRAINT hub_users_email_present CHECK (length(trim(email)) > 0),
	CONSTRAINT hub_users_access_level_shape CHECK (access_level IN ('owner', 'admin', 'operator', 'viewer')),
	CONSTRAINT hub_users_status_shape CHECK (status IN ('active', 'invited', 'disabled')),
	CONSTRAINT hub_users_failed_login_attempts_shape CHECK (failed_login_attempts >= 0)
);

CREATE UNIQUE INDEX hub_users_email_lower_idx ON hub_users (lower(email));
CREATE INDEX hub_users_access_level_idx ON hub_users (access_level);

CREATE TABLE hub_user_sessions (
	id uuid PRIMARY KEY DEFAULT uuidv7(),
	user_id uuid NOT NULL REFERENCES hub_users(id) ON DELETE CASCADE,
	-- SHA-256 of the cookie token (kit webauth.HashToken).
	token_hash bytea NOT NULL,
	-- How the session started: a password (and code) or a linked identity.
	method text NOT NULL,
	expires_at timestamptz NOT NULL,
	created_at timestamptz NOT NULL DEFAULT now(),
	last_seen_at timestamptz NOT NULL DEFAULT now(),
	CONSTRAINT hub_user_sessions_token_hash_shape CHECK (octet_length(token_hash) = 32),
	CONSTRAINT hub_user_sessions_method_shape CHECK (method IN ('password', 'federation'))
);

CREATE UNIQUE INDEX hub_user_sessions_token_hash_idx ON hub_user_sessions (token_hash);
CREATE INDEX hub_user_sessions_user_id_idx ON hub_user_sessions (user_id);
CREATE INDEX hub_user_sessions_expires_at_idx ON hub_user_sessions (expires_at);

CREATE TABLE hub_user_totp (
	user_id uuid PRIMARY KEY REFERENCES hub_users(id) ON DELETE CASCADE,
	-- Seeds are sealed with AES-256-GCM under a key derived from AEGRAIL_HUB_USER_SECRET.
	secret_ciphertext text NOT NULL DEFAULT '',
	enabled_at timestamptz,
	-- The newest TOTP step accepted; a code is accepted only for a later step.
	last_counter bigint,
	pending_secret_ciphertext text NOT NULL DEFAULT '',
	pending_token_hash bytea,
	pending_until timestamptz,
	updated_at timestamptz NOT NULL DEFAULT now(),
	CONSTRAINT hub_user_totp_enabled_shape CHECK ((secret_ciphertext = '') = (enabled_at IS NULL)),
	CONSTRAINT hub_user_totp_pending_shape CHECK (
		(pending_secret_ciphertext = '') = (pending_token_hash IS NULL)
		AND (pending_token_hash IS NULL) = (pending_until IS NULL)
	)
);

CREATE TABLE hub_user_identities (
	user_id uuid PRIMARY KEY REFERENCES hub_users(id) ON DELETE CASCADE,
	issuer text NOT NULL,
	subject text NOT NULL,
	-- owner: the account linked itself while signed in; operator: a server command did.
	linked_by text NOT NULL,
	linked_at timestamptz NOT NULL DEFAULT now(),
	CONSTRAINT hub_user_identities_issuer_present CHECK (length(issuer) > 0),
	CONSTRAINT hub_user_identities_subject_present CHECK (length(subject) > 0),
	CONSTRAINT hub_user_identities_linked_by_shape CHECK (linked_by IN ('owner', 'operator'))
);

CREATE UNIQUE INDEX hub_user_identities_issuer_subject_idx ON hub_user_identities (issuer, subject);

ALTER TABLE hub_push_subscriptions
	ADD CONSTRAINT hub_push_subscriptions_user_id_fkey
	FOREIGN KEY (user_id) REFERENCES hub_users(id) ON DELETE SET NULL;

ALTER TABLE hub_auth_events
	ADD CONSTRAINT hub_auth_events_user_id_fkey
	FOREIGN KEY (user_id) REFERENCES hub_users(id) ON DELETE SET NULL;

ALTER TABLE hub_auth_events
	ADD CONSTRAINT hub_auth_events_event_shape CHECK (
		event IN (
			'login_success',
			'login_failure',
			'logout',
			'totp_failure',
			'lockout',
			'password_change',
			'session_revoked',
			'federation_sign_in',
			'federation_failure',
			'identity_linked',
			'identity_unlinked',
			'totp_enabled',
			'totp_disabled',
			'totp_reset',
			'setup_completed'
		)
	);

-- +goose Down
-- The reset is one-way: the old password hashes, sessions and TOTP seeds are gone,
-- and push subscriptions without a user cannot return to a NOT NULL user_id
-- without deleting them.
