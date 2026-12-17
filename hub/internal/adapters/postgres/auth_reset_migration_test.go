package postgres

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/pressly/goose/v3"
)

// The auth reset (00014) drops and recreates only the sign-in tables. Every other table must come
// through byte for byte, and the two tables that point at users keep their rows with user_id NULL.
func TestAuthResetMigrationKeepsMonitoringDataIntegration(t *testing.T) {
	databaseURL := strings.TrimSpace(os.Getenv("AEGRAIL_TEST_POSTGRES_URL"))
	if databaseURL == "" {
		t.Skip("set AEGRAIL_TEST_POSTGRES_URL to run PostgreSQL migration integration tests")
	}
	ctx := context.Background()
	admin, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatalf("open admin database: %v", err)
	}
	defer admin.Close()
	schema := "aegrail_auth_reset_test_" + randomMigrationHex(t, 8)
	schemaIdentifier := pgx.Identifier{schema}.Sanitize()
	if _, err := admin.ExecContext(ctx, "CREATE SCHEMA "+schemaIdentifier); err != nil {
		t.Fatalf("create test schema: %v", err)
	}
	defer func() { _, _ = admin.ExecContext(context.Background(), "DROP SCHEMA "+schemaIdentifier+" CASCADE") }()

	db, err := sql.Open("pgx", withMigrationSearchPath(t, databaseURL, schema))
	if err != nil {
		t.Fatalf("open schema database: %v", err)
	}
	defer db.Close()
	provider, err := goose.NewProvider(goose.DialectPostgres, db, os.DirFS(filepath.Join("..", "..", "..", "migrations")))
	if err != nil {
		t.Fatalf("goose provider: %v", err)
	}
	if _, err := provider.UpTo(ctx, 13); err != nil {
		t.Fatalf("migrate to 00013: %v", err)
	}
	if _, err := db.ExecContext(ctx, authResetSeedSQL); err != nil {
		t.Fatalf("seed 00013 schema: %v", err)
	}

	authTables := []string{"hub_users", "hub_user_sessions", "hub_user_totp", "hub_user_identities", "goose_db_version"}
	userColumnTables := map[string]bool{"hub_push_subscriptions": true, "hub_auth_events": true}
	tables := schemaTables(t, ctx, admin, schema)
	before := map[string]string{}
	for _, table := range tables {
		if slices.Contains(authTables, table) {
			continue
		}
		before[table] = tableFingerprint(t, ctx, db, table, userColumnTables[table])
		if strings.HasSuffix(before[table], ":0") && table != "goose_lock" {
			t.Errorf("table %s has no seed row; add one to authResetSeedSQL so the test covers it", table)
		}
	}

	if _, err := provider.UpTo(ctx, 14); err != nil {
		t.Fatalf("apply 00014: %v", err)
	}

	for table, fingerprint := range before {
		if after := tableFingerprint(t, ctx, db, table, userColumnTables[table]); after != fingerprint {
			t.Errorf("table %s changed in the auth reset: %s -> %s", table, fingerprint, after)
		}
	}
	for table := range userColumnTables {
		var linked int
		if err := db.QueryRowContext(ctx, "SELECT count(*) FROM "+table+" WHERE user_id IS NOT NULL").Scan(&linked); err != nil {
			t.Fatalf("count %s user ids: %v", table, err)
		}
		if linked != 0 {
			t.Errorf("%s keeps %d rows pointing at removed users", table, linked)
		}
	}
	for _, table := range []string{"hub_users", "hub_user_sessions", "hub_user_totp", "hub_user_identities"} {
		var count int
		if err := db.QueryRowContext(ctx, "SELECT count(*) FROM "+table).Scan(&count); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		if count != 0 {
			t.Errorf("%s has %d rows after the reset, want none", table, count)
		}
	}
	if added := slices.DeleteFunc(schemaTables(t, ctx, admin, schema), func(table string) bool {
		return slices.Contains(tables, table)
	}); !slices.Equal(added, []string{"hub_user_identities", "hub_user_totp"}) {
		t.Errorf("tables added by the reset = %v, want the identity and authenticator tables", added)
	}

	// The new schema takes the first owner and gives it the orphaned push subscriptions.
	pool, err := newSchemaPool(ctx, databaseURL, schema)
	if err != nil {
		t.Fatalf("connect pool: %v", err)
	}
	defer pool.Close()
	repo := NewHubUserRepository(pool)
	owner, created, err := repo.CreateFirstHubUser(ctx, authResetOwner())
	if err != nil || !created {
		t.Fatalf("CreateFirstHubUser = %v, %v", created, err)
	}
	var adopted int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM hub_push_subscriptions WHERE user_id = $1`, owner.ID).Scan(&adopted); err != nil || adopted != 2 {
		t.Fatalf("adopted push subscriptions = %d, %v; want 2", adopted, err)
	}
}

func schemaTables(t *testing.T, ctx context.Context, db *sql.DB, schema string) []string {
	t.Helper()
	rows, err := db.QueryContext(ctx, `
		SELECT table_name FROM information_schema.tables
		WHERE table_schema = $1 AND table_type = 'BASE TABLE'
		ORDER BY table_name
	`, schema)
	if err != nil {
		t.Fatalf("list tables: %v", err)
	}
	defer rows.Close()
	var tables []string
	for rows.Next() {
		var table string
		if err := rows.Scan(&table); err != nil {
			t.Fatalf("scan table: %v", err)
		}
		tables = append(tables, table)
	}
	return tables
}

// tableFingerprint is the md5 of every row in a stable order, with the row count; withoutUser
// leaves the user_id column out.
func tableFingerprint(t *testing.T, ctx context.Context, db *sql.DB, table string, withoutUser bool) string {
	t.Helper()
	identifier := pgx.Identifier{table}.Sanitize()
	row := "to_jsonb(r)"
	if withoutUser {
		row = "to_jsonb(r) - 'user_id'"
	}
	var count int
	var digest string
	err := db.QueryRowContext(ctx, `
		SELECT count(*), coalesce(md5(string_agg(row_text, E'\n' ORDER BY row_text)), '')
		FROM (SELECT (`+row+`)::text AS row_text FROM `+identifier+` r) rows
	`).Scan(&count, &digest)
	if err != nil {
		t.Fatalf("fingerprint %s: %v", table, err)
	}
	return digest + ":" + strconv.Itoa(count)
}

// authResetSeedSQL fills every table of the 00013 schema with at least one row, users and their
// sessions, audit and push subscriptions included.
const authResetSeedSQL = `
INSERT INTO organizations (id, slug, name) VALUES ('00000000-0000-7000-8000-000000000001', 'acme', 'Acme');
INSERT INTO projects (id, organization_id, slug, name) VALUES ('00000000-0000-7000-8000-000000000002', '00000000-0000-7000-8000-000000000001', 'shop', 'Shop');
INSERT INTO environments (id, project_id, slug, name) VALUES ('00000000-0000-7000-8000-000000000003', '00000000-0000-7000-8000-000000000002', 'prod', 'Production');
INSERT INTO monitored_apps (id, environment_id, slug, name) VALUES ('00000000-0000-7000-8000-000000000004', '00000000-0000-7000-8000-000000000003', 'store', 'Store');
INSERT INTO services (id, app_id, slug, name) VALUES ('00000000-0000-7000-8000-000000000005', '00000000-0000-7000-8000-000000000004', 'web', 'Web');
INSERT INTO hosts (id, environment_id, slug, hostname) VALUES ('00000000-0000-7000-8000-000000000006', '00000000-0000-7000-8000-000000000003', 'web-1', 'web-1.example.test');
INSERT INTO agents (id, host_id, agent_id, fingerprint, node_public_key)
	VALUES ('00000000-0000-7000-8000-000000000007', '00000000-0000-7000-8000-000000000006', 'agent-web-1', 'fingerprint-1', 'wire-public-key-1');
INSERT INTO deployment_markers (id, environment_id, version, started_at)
	VALUES ('00000000-0000-7000-8000-000000000008', '00000000-0000-7000-8000-000000000003', 'v1.2.3', '2026-11-01T10:00:00Z');
INSERT INTO hub_ingest_batches (id, external_id, organization_id, project_id, environment_id, host_id, agent_id)
	VALUES ('00000000-0000-7000-8000-000000000009', 'batch-1', '00000000-0000-7000-8000-000000000001', '00000000-0000-7000-8000-000000000002',
		'00000000-0000-7000-8000-000000000003', '00000000-0000-7000-8000-000000000006', '00000000-0000-7000-8000-000000000007');
INSERT INTO hub_ingest_events (id, batch_id, organization_id, project_id, environment_id, host_id, agent_id, event_time, event_type)
	VALUES ('00000000-0000-7000-8000-000000000010', '00000000-0000-7000-8000-000000000009', '00000000-0000-7000-8000-000000000001',
		'00000000-0000-7000-8000-000000000002', '00000000-0000-7000-8000-000000000003', '00000000-0000-7000-8000-000000000006',
		'00000000-0000-7000-8000-000000000007', '2026-11-01T10:05:00Z', 'log.access');
INSERT INTO hub_access_requests (event_id, organization_id, project_id, environment_id, host_id, agent_id, event_time, event_type)
	VALUES ('00000000-0000-7000-8000-000000000010', '00000000-0000-7000-8000-000000000001', '00000000-0000-7000-8000-000000000002',
		'00000000-0000-7000-8000-000000000003', '00000000-0000-7000-8000-000000000006', '00000000-0000-7000-8000-000000000007',
		'2026-11-01T10:05:00Z', 'log.access');
INSERT INTO hub_findings (id, organization_id, project_id, environment_id, rule_id, rule_version, dedupe_key, severity, confidence, title,
		first_event_at, last_event_at, status, status_actor)
	VALUES ('00000000-0000-7000-8000-000000000011', '00000000-0000-7000-8000-000000000001', '00000000-0000-7000-8000-000000000002',
		'00000000-0000-7000-8000-000000000003', 'file-changed', '1', 'dedupe-1', 'high', 'medium', 'A file changed',
		'2026-11-01T10:05:00Z', '2026-11-01T10:06:00Z', 'acknowledged', 'owner@example.test');
INSERT INTO hub_finding_notification_outbox (id, finding_id, event_type, transport, payload)
	VALUES ('00000000-0000-7000-8000-000000000012', '00000000-0000-7000-8000-000000000011', 'finding.created', 'webhook', '{"k":"v"}');
INSERT INTO hub_browser_script_allowlist (id, organization_id, project_id, environment_id, app_id, kind, value, approved_by)
	VALUES ('00000000-0000-7000-8000-000000000013', '00000000-0000-7000-8000-000000000001', '00000000-0000-7000-8000-000000000002',
		'00000000-0000-7000-8000-000000000003', '00000000-0000-7000-8000-000000000004', 'domain', 'cdn.example.test', 'owner@example.test');
INSERT INTO hub_model_analysis_reports (id, organization_id, project_id, environment_id, report_schema, status, prompt_template_id,
		prompt_template_version, prompt_template_sha256, prompt_sha256, evidence_bundle_schema, evidence_bundle_sha256,
		evidence_bundle_redaction_version, evidence_bundle_generated_at, generated_at)
	VALUES ('00000000-0000-7000-8000-000000000014', '00000000-0000-7000-8000-000000000001', '00000000-0000-7000-8000-000000000002',
		'00000000-0000-7000-8000-000000000003', 'report.v1', 'completed', 'template', '1', 'sha-a', 'sha-b', 'bundle.v1', 'sha-c', '1',
		'2026-11-01T11:00:00Z', '2026-11-01T11:00:00Z');
INSERT INTO hub_file_ignore_rules (id, organization_id, project_id, environment_id, match_kind, match_value, normalized_value, created_by)
	VALUES ('00000000-0000-7000-8000-000000000015', '00000000-0000-7000-8000-000000000001', '00000000-0000-7000-8000-000000000002',
		'00000000-0000-7000-8000-000000000003', 'file_path_prefix', '/var/cache', '/var/cache', 'owner@example.test');
INSERT INTO hub_ip_intel (organization_id, ip, last_lookup_at, expires_at)
	VALUES ('00000000-0000-7000-8000-000000000001', '198.51.100.7', '2026-11-01T10:00:00Z', '2026-11-02T10:00:00Z');
INSERT INTO hub_ip_manual_policies (organization_id, ip, policy, updated_by)
	VALUES ('00000000-0000-7000-8000-000000000001', '198.51.100.8', 'blocked', 'owner@example.test');
INSERT INTO hub_maintenance_runs (id, kind, started_at, finished_at)
	VALUES ('00000000-0000-7000-8000-000000000016', 'prune', '2026-11-01T12:00:00Z', '2026-11-01T12:01:00Z');

INSERT INTO hub_users (id, email, access_level, password_hash, two_factor_enabled, totp_secret_ciphertext)
	VALUES ('00000000-0000-7000-8000-000000000020', 'owner@example.test', 'owner', 'pbkdf2-sha256$v1$210000$salt$key', true, 'v2:nonce:ciphertext'),
		('00000000-0000-7000-8000-000000000021', 'viewer@example.test', 'viewer', 'pbkdf2-sha256$v1$210000$salt$key', false, '');
INSERT INTO hub_user_sessions (user_id, token_hash, expires_at)
	VALUES ('00000000-0000-7000-8000-000000000020', 'session-hash-1', '2026-12-01T00:00:00Z');
INSERT INTO hub_push_subscriptions (id, user_id, endpoint, p256dh, auth)
	VALUES ('00000000-0000-7000-8000-000000000022', '00000000-0000-7000-8000-000000000020', 'https://push.example.test/1', 'p256dh-1', 'auth-1'),
		('00000000-0000-7000-8000-000000000023', '00000000-0000-7000-8000-000000000021', 'https://push.example.test/2', 'p256dh-2', 'auth-2');
INSERT INTO hub_auth_events (id, user_id, email_normalized, event, remote_ip)
	VALUES ('00000000-0000-7000-8000-000000000024', '00000000-0000-7000-8000-000000000020', 'owner@example.test', 'login_success', '192.0.2.10'),
		('00000000-0000-7000-8000-000000000025', NULL, 'nobody@example.test', 'login_failure', '192.0.2.11');
`
