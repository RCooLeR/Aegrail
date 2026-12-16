package postgres

import (
	"testing"
	"time"

	"github.com/rcooler/aegrail/hub/internal/domain"
)

func TestCorrelationExcludesLegacyFutureRowsBeforeLimitIntegration(t *testing.T) {
	ctx := t.Context()
	pool, cleanup := newHubUserIntegrationPool(t, ctx)
	defer cleanup()
	var environment, app domain.ID
	err := pool.QueryRow(ctx, `
		WITH org AS (
			INSERT INTO organizations(slug,name) VALUES ('org','Org') RETURNING id
		), project AS (
			INSERT INTO projects(organization_id,slug,name) SELECT id,'site','Site' FROM org RETURNING id
		), env AS (
			INSERT INTO environments(project_id,slug,name) SELECT id,'prod','Prod' FROM project RETURNING id
		), app AS (
			INSERT INTO monitored_apps(environment_id,slug,name) SELECT id,'web','Web' FROM env RETURNING id
		), host AS (
			INSERT INTO hosts(environment_id,slug,hostname) SELECT id,'host','host.test' FROM env RETURNING id
		), agent AS (
			INSERT INTO agents(host_id,agent_id,fingerprint) SELECT id,'node','fixture' FROM host RETURNING id
		)
		INSERT INTO hub_ingest_batches(external_id,organization_id,project_id,environment_id,app_id,host_id,agent_id)
		SELECT 'fixture',org.id,project.id,env.id,app.id,host.id,agent.id FROM org,project,env,app,host,agent
		RETURNING environment_id::text, app_id::text`).Scan(&environment, &app)
	if err != nil {
		t.Fatal(err)
	}
	_, err = pool.Exec(ctx, `
		INSERT INTO hub_ingest_events(batch_id,organization_id,project_id,environment_id,app_id,host_id,agent_id,event_type,target,event_time)
		SELECT id,organization_id,project_id,environment_id,app_id,host_id,agent_id,'file.created',v.target,v.ts
		FROM hub_ingest_batches CROSS JOIN (VALUES ('normal',now()),('future',now()+interval '1 day')) AS v(target,ts)`)
	if err != nil {
		t.Fatal(err)
	}
	repo := NewIngestRepository(pool)
	for _, id := range []domain.ID{"", app} {
		events, err := repo.ListCorrelationTimelineEvents(ctx, environment, id, time.Time{}, 1)
		if err != nil || len(events) != 1 || events[0].Target != "normal" {
			t.Fatalf("app %q: events=%v, err=%v", id, events, err)
		}
	}
}
