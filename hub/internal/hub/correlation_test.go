package hub

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rcooler/aegrail/hub/internal/domain"
)

func TestCorrelateEventsBuildsProbableIncidentChain(t *testing.T) {
	inventory := newMemoryInventoryRepository()
	ingest := &memoryIngestRepository{}
	hub := New(Dependencies{Inventory: inventory, Ingest: ingest})
	ctx := context.Background()

	if _, err := hub.SaveOrganization(ctx, SaveOrganizationInput{Slug: "acme"}); err != nil {
		t.Fatalf("SaveOrganization returned error: %v", err)
	}
	if _, err := hub.SaveProject(ctx, SaveProjectInput{OrganizationSlug: "acme", Slug: "customer-site"}); err != nil {
		t.Fatalf("SaveProject returned error: %v", err)
	}
	environment, err := hub.SaveEnvironment(ctx, SaveEnvironmentInput{OrganizationSlug: "acme", ProjectSlug: "customer-site", Slug: "production"})
	if err != nil {
		t.Fatalf("SaveEnvironment returned error: %v", err)
	}
	app, err := hub.SaveMonitoredApp(ctx, SaveMonitoredAppInput{OrganizationSlug: "acme", ProjectSlug: "customer-site", EnvironmentSlug: "production", Slug: "main-web", Kind: "wordpress"})
	if err != nil {
		t.Fatalf("SaveMonitoredApp returned error: %v", err)
	}
	host, err := hub.SaveHost(ctx, SaveHostInput{OrganizationSlug: "acme", ProjectSlug: "customer-site", EnvironmentSlug: "production", Slug: "web-02"})
	if err != nil {
		t.Fatalf("SaveHost returned error: %v", err)
	}
	agent, err := hub.SaveAgent(ctx, SaveAgentInput{OrganizationSlug: "acme", ProjectSlug: "customer-site", EnvironmentSlug: "production", HostSlug: "web-02", AgentID: "agt_web_02", Fingerprint: "SHA256:test"})
	if err != nil {
		t.Fatalf("SaveAgent returned error: %v", err)
	}

	now := time.Date(2026, 5, 12, 12, 0, 0, 0, time.UTC)
	ingest.timelineEvents = []domain.TimelineEvent{
		{
			ID:              "evt-login",
			EnvironmentID:   environment.ID,
			AppID:           app.ID,
			HostID:          host.ID,
			HostSlug:        "web-02",
			AgentID:         agent.ID,
			AgentExternalID: "agt_web_02",
			EventTime:       now,
			EventType:       "log.access",
			Target:          "/wp-login.php",
			Severity:        domain.SeverityInfo,
			Payload: map[string]any{
				"method":      "POST",
				"path":        "/wp-login.php",
				"status_code": 200,
			},
		},
		{
			ID:              "evt-file",
			EnvironmentID:   environment.ID,
			AppID:           app.ID,
			HostID:          host.ID,
			HostSlug:        "web-02",
			AgentID:         agent.ID,
			AgentExternalID: "agt_web_02",
			EventTime:       now.Add(4 * time.Minute),
			EventType:       "file.created",
			Target:          "/var/www/wp-content/uploads/avatar.php",
			Severity:        domain.SeverityHigh,
			Payload: map[string]any{
				"relative_path": "wp-content/uploads/avatar.php",
				"sha256":        "shell",
			},
		},
		{
			ID:              "evt-db",
			EnvironmentID:   environment.ID,
			AppID:           app.ID,
			HostID:          host.ID,
			HostSlug:        "db-01",
			AgentID:         agent.ID,
			AgentExternalID: "agt_db_01",
			EventTime:       now.Add(8 * time.Minute),
			EventType:       "db.role_changed",
			Target:          "users:42",
			Severity:        domain.SeverityHigh,
			Message:         "role changed from editor to admin",
			Payload:         map[string]any{},
		},
	}

	result, err := hub.CorrelateEvents(ctx, CorrelateEventsInput{
		OrganizationSlug: "acme",
		ProjectSlug:      "customer-site",
		EnvironmentSlug:  "production",
		AppSlug:          "main-web",
		Since:            now.Add(-time.Hour),
		Window:           30 * time.Minute,
	})
	if err != nil {
		t.Fatalf("CorrelateEvents returned error: %v", err)
	}
	if result.Events != 3 {
		t.Fatalf("events = %d, want 3", result.Events)
	}
	if len(result.Chains) == 0 {
		t.Fatal("expected at least one correlation chain")
	}
	if len(result.Chains) != 1 {
		t.Fatalf("chains = %#v, want only the highest-signal chain", result.Chains)
	}
	chain := result.Chains[0]
	if chain.RuleID != "probable-incident-chain" || chain.Severity != domain.SeverityHigh || chain.Confidence != domain.ConfidenceHigh {
		t.Fatalf("chain = %#v", chain)
	}
	if len(chain.Events) != 3 {
		t.Fatalf("chain events = %#v, want 3", chain.Events)
	}
}

func TestProbableIncidentIdentityIsAnchoredToDurableEvidence(t *testing.T) {
	start := time.Date(2026, 7, 29, 0, 0, 0, 0, time.UTC)
	fileEvent := domain.TimelineEvent{
		ID:        "event-file-change",
		EventTime: start.Add(time.Minute),
		EventType: "file.created",
		Target:    "uploads/shell.php",
		Severity:  domain.SeverityHigh,
	}
	tailEvent := domain.TimelineEvent{
		ID:        "event-persistence",
		EventTime: start.Add(2 * time.Minute),
		EventType: "cron.created",
		Target:    "suspicious-job",
		Severity:  domain.SeverityHigh,
	}
	webEvent := func(id domain.ID, at time.Time) domain.TimelineEvent {
		return domain.TimelineEvent{
			ID:        id,
			EventTime: at,
			EventType: "log.access",
			Target:    "/wp-admin",
			Severity:  domain.SeverityMedium,
			Payload: map[string]any{
				"method":      "POST",
				"path":        "/wp-admin",
				"status_code": 200,
			},
		}
	}

	first := buildCorrelationChain(
		"probable-incident-chain",
		"Probable incident chain",
		[]domain.TimelineEvent{webEvent("event-web-1", start), fileEvent, tailEvent},
	)
	second := buildCorrelationChain(
		"probable-incident-chain",
		"Probable incident chain",
		[]domain.TimelineEvent{webEvent("event-web-2", start.Add(30*time.Second)), fileEvent, tailEvent},
	)
	if first.ID != second.ID {
		t.Fatalf("same durable incident IDs differ: %q != %q", first.ID, second.ID)
	}

	changedFile := fileEvent
	changedFile.ID = "event-file-change-2"
	third := buildCorrelationChain(
		"probable-incident-chain",
		"Probable incident chain",
		[]domain.TimelineEvent{webEvent("event-web-3", start.Add(time.Minute)), changedFile, tailEvent},
	)
	if first.ID == third.ID {
		t.Fatalf("different durable evidence reused incident ID %q", first.ID)
	}
}

func TestRequestFindingIdentityIsStableWhileWindowEvidenceGrows(t *testing.T) {
	windowStart := time.Date(2026, 7, 29, 12, 10, 0, 0, time.UTC)
	webRule := webRequestRule{
		RuleID:      "web-error-rate-spike",
		Title:       "Web error rate spike",
		Severity:    domain.SeverityMedium,
		Confidence:  domain.ConfidenceHigh,
		DedupeGroup: "/checkout",
		WindowStart: windowStart,
		Events: []webRequestObservation{{
			Event:  domain.TimelineEvent{ID: "web-1", EventTime: windowStart.Add(time.Second)},
			Path:   "/checkout",
			Status: 500,
		}},
	}
	firstWeb := buildWebRequestChain(webRule)
	webRule.Events = append(webRule.Events, webRequestObservation{
		Event:  domain.TimelineEvent{ID: "web-2", EventTime: windowStart.Add(2 * time.Second)},
		Path:   "/checkout",
		Status: 500,
	})
	secondWeb := buildWebRequestChain(webRule)
	if firstWeb.ID != secondWeb.ID {
		t.Fatalf("web finding ID changed as evidence grew: %q != %q", firstWeb.ID, secondWeb.ID)
	}

	adminRule := adminRequestRule{
		RuleID:      "web-admin-failed-request-burst",
		Title:       "Admin failed request burst",
		Severity:    domain.SeverityMedium,
		Confidence:  domain.ConfidenceHigh,
		DedupeGroup: "remote-fingerprint",
		WindowStart: windowStart,
		Events: []adminRequestObservation{{
			Event:  domain.TimelineEvent{ID: "admin-1", EventTime: windowStart.Add(time.Second)},
			Path:   "/wp-admin",
			Status: 403,
		}},
	}
	firstAdmin := buildAdminRequestChain(adminRule)
	adminRule.Events = append(adminRule.Events, adminRequestObservation{
		Event:  domain.TimelineEvent{ID: "admin-2", EventTime: windowStart.Add(2 * time.Second)},
		Path:   "/wp-login.php",
		Status: 403,
	})
	secondAdmin := buildAdminRequestChain(adminRule)
	if firstAdmin.ID != secondAdmin.ID {
		t.Fatalf("admin finding ID changed as evidence grew: %q != %q", firstAdmin.ID, secondAdmin.ID)
	}
}

func TestCorrelateEventsDoesNotPromoteRoutineExtensionChangesToIncidentChain(t *testing.T) {
	now := time.Date(2026, 5, 12, 12, 30, 0, 0, time.UTC)
	chains := correlateTimelineEvents([]domain.TimelineEvent{
		{
			ID:        "evt-login-page",
			EventTime: now,
			EventType: "log.access",
			Target:    "access.log",
			Severity:  domain.SeverityInfo,
			HostSlug:  "web-01",
			Payload: map[string]any{
				"method":      "GET",
				"path":        "/wp-login.php",
				"status_code": 200,
			},
		},
		{
			ID:        "evt-plugin-file",
			EventTime: now.Add(2 * time.Minute),
			EventType: "file.modified",
			Target:    "wp-content/plugins/shop/shop.php",
			Severity:  domain.SeverityMedium,
			HostSlug:  "web-01",
			Payload: map[string]any{
				"relative_path": "wp-content/plugins/shop/shop.php",
			},
		},
		{
			ID:        "evt-plugin-db",
			EventTime: now.Add(3 * time.Minute),
			EventType: "db.entity.changed",
			Target:    "wordpress:wordpress_plugin:shop",
			Severity:  domain.SeverityMedium,
			HostSlug:  "web-01",
			Message:   "WordPress plugin shop changed",
			Payload:   map[string]any{},
		},
	}, 30*time.Minute)

	for _, chain := range chains {
		if chain.RuleID == "probable-incident-chain" {
			t.Fatalf("chains = %#v, routine plugin activity should not become probable incident chain", chains)
		}
	}
}

func TestCorrelateEventsSavesAndDeduplicatesFindings(t *testing.T) {
	inventory := newMemoryInventoryRepository()
	ingest := &memoryIngestRepository{}
	findings := newMemoryHubFindingRepository()
	notifications := &memoryNotificationSink{err: errors.New("web push failed")}
	hub := New(Dependencies{Inventory: inventory, Ingest: ingest, Findings: findings, Notifications: notifications})
	ctx := context.Background()

	if _, err := hub.SaveOrganization(ctx, SaveOrganizationInput{Slug: "acme"}); err != nil {
		t.Fatalf("SaveOrganization returned error: %v", err)
	}
	if _, err := hub.SaveProject(ctx, SaveProjectInput{OrganizationSlug: "acme", Slug: "customer-site"}); err != nil {
		t.Fatalf("SaveProject returned error: %v", err)
	}
	environment, err := hub.SaveEnvironment(ctx, SaveEnvironmentInput{OrganizationSlug: "acme", ProjectSlug: "customer-site", Slug: "production"})
	if err != nil {
		t.Fatalf("SaveEnvironment returned error: %v", err)
	}
	app, err := hub.SaveMonitoredApp(ctx, SaveMonitoredAppInput{OrganizationSlug: "acme", ProjectSlug: "customer-site", EnvironmentSlug: "production", Slug: "main-web", Kind: "wordpress"})
	if err != nil {
		t.Fatalf("SaveMonitoredApp returned error: %v", err)
	}
	host, err := hub.SaveHost(ctx, SaveHostInput{OrganizationSlug: "acme", ProjectSlug: "customer-site", EnvironmentSlug: "production", Slug: "web-02"})
	if err != nil {
		t.Fatalf("SaveHost returned error: %v", err)
	}
	agent, err := hub.SaveAgent(ctx, SaveAgentInput{OrganizationSlug: "acme", ProjectSlug: "customer-site", EnvironmentSlug: "production", HostSlug: "web-02", AgentID: "agt_web_02", Fingerprint: "SHA256:test"})
	if err != nil {
		t.Fatalf("SaveAgent returned error: %v", err)
	}

	now := time.Date(2026, 5, 12, 12, 0, 0, 0, time.UTC)
	ingest.timelineEvents = []domain.TimelineEvent{
		{
			ID:              "evt-login",
			EnvironmentID:   environment.ID,
			AppID:           app.ID,
			HostID:          host.ID,
			HostSlug:        "web-02",
			AgentID:         agent.ID,
			AgentExternalID: "agt_web_02",
			EventTime:       now,
			EventType:       "log.access",
			Target:          "/wp-login.php",
			Severity:        domain.SeverityInfo,
			Payload: map[string]any{
				"method":      "POST",
				"path":        "/wp-login.php",
				"status_code": 200,
			},
		},
		{
			ID:              "evt-file",
			EnvironmentID:   environment.ID,
			AppID:           app.ID,
			HostID:          host.ID,
			HostSlug:        "web-02",
			AgentID:         agent.ID,
			AgentExternalID: "agt_web_02",
			EventTime:       now.Add(4 * time.Minute),
			EventType:       "file.created",
			Target:          "/var/www/wp-content/uploads/avatar.php",
			Severity:        domain.SeverityHigh,
			Payload: map[string]any{
				"relative_path": "wp-content/uploads/avatar.php",
			},
		},
		{
			ID:              "evt-db",
			EnvironmentID:   environment.ID,
			AppID:           app.ID,
			HostID:          host.ID,
			HostSlug:        "db-01",
			AgentID:         agent.ID,
			AgentExternalID: "agt_db_01",
			EventTime:       now.Add(8 * time.Minute),
			EventType:       "db.role_changed",
			Target:          "users:42",
			Severity:        domain.SeverityHigh,
			Message:         "role changed from editor to admin",
			Payload:         map[string]any{},
		},
	}

	input := CorrelateEventsInput{
		OrganizationSlug: "acme",
		ProjectSlug:      "customer-site",
		EnvironmentSlug:  "production",
		AppSlug:          "main-web",
		Since:            now.Add(-time.Hour),
		Window:           30 * time.Minute,
		SaveFindings:     true,
	}
	result, err := hub.CorrelateEvents(ctx, input)
	if err != nil {
		t.Fatalf("CorrelateEvents returned error: %v", err)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("saved findings = %#v, want 1", result.Findings)
	}
	if result.Findings[0].RuleID != "probable-incident-chain" || result.Findings[0].DedupeKey == "" {
		t.Fatalf("saved finding = %#v", result.Findings[0])
	}
	if len(notifications.items) == 0 {
		t.Fatalf("notifications = %#v, want attempted best-effort notification", notifications.items)
	}

	if _, err := hub.CorrelateEvents(ctx, input); err != nil {
		t.Fatalf("second CorrelateEvents returned error: %v", err)
	}
	stored, err := hub.ListHubFindings(ctx, ListHubFindingsInput{
		OrganizationSlug: "acme",
		ProjectSlug:      "customer-site",
		EnvironmentSlug:  "production",
		AppSlug:          "main-web",
	})
	if err != nil {
		t.Fatalf("ListHubFindings returned error: %v", err)
	}
	if len(stored) != 1 {
		t.Fatalf("stored findings = %#v, want one deduplicated row", stored)
	}
	if got, want := len(stored[0].EventIDs), 3; got != want {
		t.Fatalf("stored event ids = %d, want %d", got, want)
	}
}

func TestAutomaticCorrelationSavesOnlyFindingsIntersectingTriggerEvents(t *testing.T) {
	setup := func(t *testing.T) (*Hub, *memoryHubFindingRepository, *memoryNotificationSink, time.Time) {
		t.Helper()
		inventory := newMemoryInventoryRepository()
		ingest := &memoryIngestRepository{}
		findings := newMemoryHubFindingRepository()
		notifications := &memoryNotificationSink{}
		hub := New(Dependencies{Inventory: inventory, Ingest: ingest, Findings: findings, Notifications: notifications})
		ctx := context.Background()
		environment, app, host, agent := bootstrapDatabaseDiffInventory(t, ctx, hub, "wordpress")
		now := time.Date(2026, 7, 29, 13, 0, 0, 0, time.UTC)
		historical := accessEvent(
			"event-historical",
			now.Add(-10*time.Minute),
			"GET",
			"/historical-probe",
			200,
			"198.51.100.10",
			map[string]any{"remote_network": "tor_exit"},
		)
		fresh := accessEvent(
			"event-fresh",
			now,
			"GET",
			"/fresh-probe",
			200,
			"198.51.100.20",
			map[string]any{"remote_network": "tor_exit"},
		)
		for _, event := range []*domain.TimelineEvent{&historical, &fresh} {
			event.EnvironmentID = environment.ID
			event.AppID = app.ID
			event.HostID = host.ID
			event.AgentID = agent.ID
			event.AgentExternalID = agent.AgentID
		}
		ingest.timelineEvents = []domain.TimelineEvent{historical, fresh}
		return hub, findings, notifications, now
	}

	t.Run("automatic", func(t *testing.T) {
		hub, findings, notifications, now := setup(t)
		result, err := hub.CorrelateEvents(context.Background(), CorrelateEventsInput{
			OrganizationSlug: "acme",
			ProjectSlug:      "customer-site",
			EnvironmentSlug:  "production",
			AppSlug:          "main-web",
			Since:            now.Add(-30 * time.Minute),
			Window:           30 * time.Minute,
			SaveFindings:     true,
			TriggerEventIDs:  []domain.ID{"event-fresh"},
		})
		if err != nil {
			t.Fatalf("CorrelateEvents returned error: %v", err)
		}
		if len(result.Chains) != 2 {
			t.Fatalf("chains = %#v, want historical and fresh candidate chains", result.Chains)
		}
		if len(result.Findings) != 1 || !slices.Contains(result.Findings[0].EventIDs, domain.ID("event-fresh")) {
			t.Fatalf("findings = %#v, want only the trigger-intersecting finding", result.Findings)
		}
		if len(findings.byKey) != 1 {
			t.Fatalf("stored findings = %#v, want no automatic historical replacement row", findings.byKey)
		}
		if len(notifications.items) != 1 || !slices.Contains(notifications.items[0].Finding.EventIDs, domain.ID("event-fresh")) {
			t.Fatalf("notifications = %#v, want only the fresh observed finding", notifications.items)
		}
	})

	t.Run("manual", func(t *testing.T) {
		hub, findings, notifications, now := setup(t)
		result, err := hub.CorrelateEvents(context.Background(), CorrelateEventsInput{
			OrganizationSlug: "acme",
			ProjectSlug:      "customer-site",
			EnvironmentSlug:  "production",
			AppSlug:          "main-web",
			Since:            now.Add(-30 * time.Minute),
			Window:           30 * time.Minute,
			SaveFindings:     true,
		})
		if err != nil {
			t.Fatalf("CorrelateEvents returned error: %v", err)
		}
		if len(result.Findings) != 2 || len(findings.byKey) != 2 || len(notifications.items) != 2 {
			t.Fatalf(
				"manual result/stored/notifications = %d/%d/%d, want unrestricted 2/2/2",
				len(result.Findings),
				len(findings.byKey),
				len(notifications.items),
			)
		}
	})
}

func TestFindingsIntersectingEventIDsHonorsAutomaticEmptySet(t *testing.T) {
	findings := []domain.HubFinding{
		{ID: "finding-old", EventIDs: []domain.ID{"event-old"}},
		{ID: "finding-new", EventIDs: []domain.ID{"event-new", "event-shared"}},
		{ID: "finding-shared", EventIDs: []domain.ID{"event-shared"}},
	}
	if got := findingsIntersectingEventIDs(findings, []domain.ID{}); len(got) != 0 {
		t.Fatalf("empty automatic trigger set returned %#v, want none", got)
	}
	got := findingsIntersectingEventIDs(findings, []domain.ID{"event-shared", "event-shared"})
	if len(got) != 2 || got[0].ID != "finding-new" || got[1].ID != "finding-shared" {
		t.Fatalf("intersecting findings = %#v, want new and shared in input order", got)
	}
}

func TestCorrelateEventsBuildsSuspiciousFilePathChains(t *testing.T) {
	now := time.Date(2026, 5, 12, 13, 0, 0, 0, time.UTC)
	chains := correlateTimelineEvents([]domain.TimelineEvent{
		{
			ID:        "evt-upload-php",
			EventTime: now,
			EventType: "file.created",
			Target:    "wp-content/uploads/avatar.php",
			Severity:  domain.SeverityInfo,
			HostSlug:  "web-01",
			Payload:   map[string]any{"relative_path": "wp-content/uploads/avatar.php", "sha256": "upload-php"},
		},
		{
			ID:        "evt-config",
			EventTime: now.Add(time.Minute),
			EventType: "file.modified",
			Target:    "wp-config.php",
			Severity:  domain.SeverityInfo,
			HostSlug:  "web-01",
			Payload:   map[string]any{"relative_path": "wp-config.php", "sha256": "config"},
		},
		{
			ID:        "evt-plugin",
			EventTime: now.Add(2 * time.Minute),
			EventType: "file.modified",
			Target:    "wp-content/plugins/shop/plugin.php",
			Severity:  domain.SeverityInfo,
			HostSlug:  "web-01",
			Payload:   map[string]any{"relative_path": "wp-content/plugins/shop/plugin.php", "sha256": "plugin"},
		},
		{
			ID:        "evt-php",
			EventTime: now.Add(3 * time.Minute),
			EventType: "file.modified",
			Target:    "public/index.php",
			Severity:  domain.SeverityInfo,
			HostSlug:  "web-01",
			Payload:   map[string]any{"relative_path": "public/index.php", "sha256": "php"},
		},
		{
			ID:        "evt-shell-name",
			EventTime: now.Add(4 * time.Minute),
			EventType: "file.created",
			Target:    "assets/shell.txt",
			Severity:  domain.SeverityInfo,
			HostSlug:  "web-01",
			Payload:   map[string]any{"relative_path": "assets/shell.txt", "sha256": "shell-name"},
		},
		{
			ID:        "evt-static",
			EventTime: now.Add(5 * time.Minute),
			EventType: "file.created",
			Target:    "wp-content/uploads/logo.png",
			Severity:  domain.SeverityInfo,
			HostSlug:  "web-01",
			Payload:   map[string]any{"relative_path": "wp-content/uploads/logo.png", "sha256": "static"},
		},
	}, 30*time.Minute)

	byRule := map[string]CorrelationChain{}
	for _, chain := range chains {
		byRule[chain.RuleID] = chain
	}
	for _, ruleID := range []string{
		"file-php-in-writable-path",
		"file-sensitive-config-changed",
		"file-plugin-theme-module-changed",
		"file-php-changed",
		"file-suspicious-path-pattern",
	} {
		if _, ok := byRule[ruleID]; !ok {
			t.Fatalf("chains = %#v, missing %s", chains, ruleID)
		}
	}
	if len(chains) != 5 {
		t.Fatalf("chains = %#v, want five suspicious file path findings", chains)
	}
	if byRule["file-php-in-writable-path"].Severity != domain.SeverityHigh ||
		byRule["file-sensitive-config-changed"].Severity != domain.SeverityHigh {
		t.Fatalf("chains = %#v, want high severity upload PHP and config findings", chains)
	}
}

func TestCorrelateEventsGroupsPluginFileChanges(t *testing.T) {
	now := time.Date(2026, 5, 12, 13, 15, 0, 0, time.UTC)
	chains := correlateTimelineEvents([]domain.TimelineEvent{
		{
			ID:        "evt-plugin-main",
			EventTime: now,
			EventType: "file.created",
			Target:    "wp-content/plugins/shop/shop.php",
			Severity:  domain.SeverityInfo,
			HostSlug:  "web-01",
			Payload:   map[string]any{"relative_path": "wp-content/plugins/shop/shop.php", "sha256": "plugin-main"},
		},
		{
			ID:        "evt-plugin-readme",
			EventTime: now.Add(time.Minute),
			EventType: "file.created",
			Target:    "wp-content/plugins/shop/readme.txt",
			Severity:  domain.SeverityInfo,
			HostSlug:  "web-01",
			Payload:   map[string]any{"relative_path": "wp-content/plugins/shop/readme.txt", "sha256": "plugin-readme"},
		},
		{
			ID:        "evt-plugin-admin",
			EventTime: now.Add(2 * time.Minute),
			EventType: "file.created",
			Target:    "wp-content/plugins/shop/includes/admin.php",
			Severity:  domain.SeverityInfo,
			HostSlug:  "web-01",
			Payload:   map[string]any{"relative_path": "wp-content/plugins/shop/includes/admin.php", "sha256": "plugin-admin"},
		},
	}, 30*time.Minute)

	if len(chains) != 1 {
		t.Fatalf("chains = %#v, want one grouped plugin finding", chains)
	}
	chain := chains[0]
	if chain.RuleID != "file-plugin-theme-module-changed" || len(chain.Events) != 3 {
		t.Fatalf("chain = %#v, want one plugin chain with three events", chain)
	}
	if !strings.Contains(chain.Title, "shop") || !strings.Contains(chain.Summary, "3 created file(s)") {
		t.Fatalf("chain title/summary = %q / %q, want grouped plugin context", chain.Title, chain.Summary)
	}
	files, ok := chain.Metadata["files"].([]string)
	if !ok || len(files) != 3 || files[0] != "wp-content/plugins/shop/shop.php" {
		t.Fatalf("files metadata = %#v, want changed file list", chain.Metadata["files"])
	}
}

func TestCorrelateEventsKeepsHighSeverityDeploymentFileFindingVisible(t *testing.T) {
	inventory := newMemoryInventoryRepository()
	ingest := &memoryIngestRepository{}
	findings := newMemoryHubFindingRepository()
	hub := New(Dependencies{Inventory: inventory, Ingest: ingest, Findings: findings})
	ctx := context.Background()

	environment, app, host, agent := bootstrapDatabaseDiffInventory(t, ctx, hub, "wordpress")
	now := time.Date(2026, 5, 12, 13, 18, 0, 0, time.UTC)
	finishedAt := now.Add(5 * time.Minute)
	if _, err := hub.SaveDeploymentMarker(ctx, SaveDeploymentMarkerInput{
		OrganizationSlug: "acme",
		ProjectSlug:      "customer-site",
		EnvironmentSlug:  "production",
		AppSlug:          "main-web",
		Version:          "v1.8.3",
		Actor:            "github-actions",
		StartedAt:        now.Add(-time.Minute),
		FinishedAt:       &finishedAt,
	}); err != nil {
		t.Fatalf("SaveDeploymentMarker returned error: %v", err)
	}
	ingest.timelineEvents = []domain.TimelineEvent{
		deploymentFileEvent("evt-deploy-index", environment.ID, app.ID, host.ID, host.Slug, agent.ID, agent.AgentID, now, "file.modified", "public/index.php", domain.SeverityHigh),
	}

	result, err := hub.CorrelateEvents(ctx, CorrelateEventsInput{
		OrganizationSlug: "acme",
		ProjectSlug:      "customer-site",
		EnvironmentSlug:  "production",
		AppSlug:          "main-web",
		Since:            now.Add(-time.Hour),
		SaveFindings:     true,
	})
	if err != nil {
		t.Fatalf("CorrelateEvents returned error: %v", err)
	}
	if len(result.Chains) != 1 {
		t.Fatalf("chains = %#v, want one raw correlation chain", result.Chains)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("findings = %#v, want deployment-context finding to remain visible", result.Findings)
	}
	finding := result.Findings[0]
	if finding.RuleID != "file-php-changed" || finding.Severity != domain.SeverityHigh || finding.Status != "open" {
		t.Fatalf("finding = %#v, want open high-severity expected-rule finding", finding)
	}
	deploymentContext, ok := finding.Metadata["deployment_context"].(map[string]any)
	if !ok || deploymentContext["active"] != true || deploymentContext["severity_adjusted"] != false ||
		deploymentContext["original_severity"] != "high" || deploymentContext["adjusted_severity"] != "high" {
		t.Fatalf("deployment context = %#v, want annotation without severity adjustment", finding.Metadata["deployment_context"])
	}
	stored, err := hub.ListHubFindings(ctx, ListHubFindingsInput{
		OrganizationSlug: "acme",
		ProjectSlug:      "customer-site",
		EnvironmentSlug:  "production",
		AppSlug:          "main-web",
		Limit:            20,
	})
	if err != nil {
		t.Fatalf("ListHubFindings returned error: %v", err)
	}
	if len(stored) != 1 || stored[0].RuleID != "file-php-changed" || stored[0].Severity != domain.SeverityHigh || stored[0].Status != "open" {
		t.Fatalf("stored findings = %#v, want visible high-severity deployment-context finding", stored)
	}
}

func TestSaveDeploymentMarkerDoesNotAcknowledgeExistingFindings(t *testing.T) {
	inventory := newMemoryInventoryRepository()
	ingest := &memoryIngestRepository{}
	findings := newMemoryHubFindingRepository()
	hub := New(Dependencies{Inventory: inventory, Ingest: ingest, Findings: findings})
	ctx := context.Background()

	environment, app, host, agent := bootstrapDatabaseDiffInventory(t, ctx, hub, "wordpress")
	now := time.Date(2026, 5, 12, 13, 19, 0, 0, time.UTC)
	ingest.timelineEvents = []domain.TimelineEvent{
		deploymentFileEvent("evt-deploy-index", environment.ID, app.ID, host.ID, host.Slug, agent.ID, agent.AgentID, now, "file.modified", "public/index.php", domain.SeverityInfo),
		deploymentFileEvent("evt-upload-php", environment.ID, app.ID, host.ID, host.Slug, agent.ID, agent.AgentID, now.Add(time.Minute), "file.created", "wp-content/uploads/avatar.php", domain.SeverityHigh),
	}

	result, err := hub.CorrelateEvents(ctx, CorrelateEventsInput{
		OrganizationSlug: "acme",
		ProjectSlug:      "customer-site",
		EnvironmentSlug:  "production",
		AppSlug:          "main-web",
		Since:            now.Add(-time.Hour),
		SaveFindings:     true,
	})
	if err != nil {
		t.Fatalf("CorrelateEvents returned error: %v", err)
	}
	if len(result.Findings) != 2 {
		t.Fatalf("findings = %#v, want expected and high-risk file findings before deployment marker", result.Findings)
	}

	finishedAt := now.Add(10 * time.Minute)
	deployment, err := hub.SaveDeploymentMarker(ctx, SaveDeploymentMarkerInput{
		OrganizationSlug: "acme",
		ProjectSlug:      "customer-site",
		EnvironmentSlug:  "production",
		AppSlug:          "main-web",
		Version:          "v1.8.4",
		Actor:            "github-actions",
		StartedAt:        now.Add(-time.Minute),
		FinishedAt:       &finishedAt,
	})
	if err != nil {
		t.Fatalf("SaveDeploymentMarker returned error: %v", err)
	}
	if deployment.ID == "" {
		t.Fatalf("deployment=%#v, want a saved context marker", deployment)
	}
	stored, err := hub.ListHubFindings(ctx, ListHubFindingsInput{
		OrganizationSlug: "acme",
		ProjectSlug:      "customer-site",
		EnvironmentSlug:  "production",
		AppSlug:          "main-web",
		Limit:            20,
	})
	if err != nil {
		t.Fatalf("ListHubFindings returned error: %v", err)
	}
	statusByRule := map[string]string{}
	for _, finding := range stored {
		statusByRule[finding.RuleID] = finding.Status + ":" + finding.StatusReason
	}
	if statusByRule["file-php-changed"] != "open:" {
		t.Fatalf("statusByRule = %#v, want expected PHP change left open", statusByRule)
	}
	if statusByRule["file-php-in-writable-path"] != "open:" {
		t.Fatalf("statusByRule = %#v, want high-risk writable PHP finding left open", statusByRule)
	}
}

func TestCorrelateEventsIgnoresRoutineDatabaseChecksAfterFileChange(t *testing.T) {
	now := time.Date(2026, 5, 12, 13, 20, 0, 0, time.UTC)
	chains := correlateTimelineEvents([]domain.TimelineEvent{
		{
			ID:        "evt-file",
			EventTime: now,
			EventType: "file.deleted",
			Target:    "modules/netreviews/logs/logs.txt",
			Severity:  domain.SeverityLow,
			HostSlug:  "web-01",
			Payload:   map[string]any{"relative_path": "modules/netreviews/logs/logs.txt"},
		},
		{
			ID:        "evt-db-check",
			EventTime: now.Add(time.Minute),
			EventType: "db.snapshot.check",
			Target:    "prestashop:ps_module:modules",
			Severity:  domain.SeverityInfo,
			HostSlug:  "web-01",
			Message:   "Database check prestashop.modules.count observed count 99",
		},
	}, 30*time.Minute)

	for _, chain := range chains {
		if chain.RuleID == "file-change-to-db-security-change" {
			t.Fatalf("chains = %#v, routine database check should not be a security tail", chains)
		}
	}
}

func TestCorrelateEventsTreatsDatabaseDiffsAsSecurityTails(t *testing.T) {
	now := time.Date(2026, 5, 12, 13, 25, 0, 0, time.UTC)
	chains := correlateTimelineEvents([]domain.TimelineEvent{
		{
			ID:        "evt-file",
			EventTime: now,
			EventType: "file.modified",
			Target:    "modules/payment/payment.php",
			Severity:  domain.SeverityLow,
			HostSlug:  "web-01",
			Payload:   map[string]any{"relative_path": "modules/payment/payment.php"},
		},
		{
			ID:        "evt-db-change",
			EventTime: now.Add(time.Minute),
			EventType: "db.snapshot.check_changed",
			Target:    "prestashop:ps_module:payment",
			Severity:  domain.SeverityMedium,
			HostSlug:  "web-01",
			Message:   "Database check prestashop.modules.enabled changed",
		},
	}, 30*time.Minute)

	for _, chain := range chains {
		if chain.RuleID == "file-change-to-db-security-change" {
			return
		}
	}
	t.Fatalf("chains = %#v, want database diff linked as a security tail", chains)
}

func TestCorrelateEventsDoesNotTreatCronNamedFilesOrWPCronRequestsAsPersistence(t *testing.T) {
	now := time.Date(2026, 11, 22, 3, 0, 0, 0, time.UTC)
	pluginFile := func(id string, offset time.Duration, path string) domain.TimelineEvent {
		return domain.TimelineEvent{
			ID:        domain.ID(id),
			EventTime: now.Add(offset),
			EventType: "file.modified",
			Target:    path,
			Severity:  domain.SeverityLow,
			HostSlug:  "web-01",
			Payload:   map[string]any{"relative_path": path},
		}
	}
	chains := correlateTimelineEvents([]domain.TimelineEvent{
		pluginFile("evt-plugin-main", 0, "wp-content/plugins/better-wp-security/core/core.php"),
		pluginFile("evt-plugin-cron", time.Second, "wp-content/plugins/better-wp-security/core/lib/class-itsec-scheduler-cron.php"),
		accessEvent("evt-wp-cron", now.Add(2*time.Minute), "GET", "/wp-cron.php?doing_wp_cron=1764300000", 200, "203.0.113.90", nil),
	}, 30*time.Minute)

	for _, chain := range chains {
		if chain.RuleID == "file-change-to-persistence" || chain.RuleID == "probable-incident-chain" {
			t.Fatalf("chains = %#v, cron-named plugin files and wp-cron.php requests are not persistence", chains)
		}
	}
}

func TestIsPersistenceEventRecognizesSchedulerEvidence(t *testing.T) {
	cronEntity := func(eventType string, suspicious bool) domain.TimelineEvent {
		return domain.TimelineEvent{
			EventType: eventType,
			Target:    "wordpress:wordpress_cron:site:hook",
			Message:   "Database entity wordpress_cron added for wordpress",
			Payload: map[string]any{
				"profile":     "wordpress",
				"entity_type": "wordpress_cron",
				"current": map[string]any{
					"privileged": suspicious,
					"attributes": map[string]any{"suspicious": suspicious},
				},
			},
		}
	}
	fileEvent := func(path string) domain.TimelineEvent {
		return domain.TimelineEvent{EventType: "file.created", Target: path, Payload: map[string]any{"relative_path": path}}
	}
	for _, tc := range []struct {
		name  string
		event domain.TimelineEvent
		want  bool
	}{
		{name: "host cron event", event: domain.TimelineEvent{EventType: "cron.job.created"}, want: true},
		{name: "systemd unit event", event: domain.TimelineEvent{EventType: "systemd.unit.created"}, want: true},
		{name: "suspicious wordpress cron hook", event: cronEntity("db.entity.added", true), want: true},
		{name: "plugin wordpress cron hook", event: cronEntity("db.entity.added", false), want: false},
		{name: "removed suspicious cron hook", event: cronEntity("db.entity.removed", true), want: false},
		{name: "system cron file", event: fileEvent("etc/cron.d/updater"), want: true},
		{name: "user crontab spool", event: fileEvent("/var/spool/cron/crontabs/www-data"), want: true},
		{name: "systemd service file", event: fileEvent("/etc/systemd/system/update.service"), want: true},
		{name: "plugin cron file", event: fileEvent("wp-content/plugins/wp-optimize/cron.php"), want: false},
		{name: "wordpress cron digest", event: domain.TimelineEvent{EventType: "db.snapshot.check_changed", Target: "wordpress:wordpress.cron.digest"}, want: false},
		{name: "wp-cron request", event: accessEvent("evt", time.Time{}, "GET", "/wp-cron.php", 200, "203.0.113.91", nil), want: false},
	} {
		if got := isPersistenceEvent(tc.event); got != tc.want {
			t.Errorf("%s: isPersistenceEvent = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestCorrelateEventsDoesNotTreatAccessTokenRotationAsSecurityFollowup(t *testing.T) {
	now := time.Date(2026, 11, 22, 4, 0, 0, 0, time.UTC)
	tokenRotation := domain.TimelineEvent{
		ID:        "evt-paypal-token",
		EventTime: now.Add(5 * time.Minute),
		EventType: "db.entity.changed",
		Target:    "prestashop:prestashop_configuration:PAYPAL_ACCESS_TOKEN",
		Severity:  domain.SeverityMedium,
		HostSlug:  "web-01",
		Message:   "Database entity prestashop_configuration changed for prestashop",
		Payload: map[string]any{
			"profile":     "prestashop",
			"entity_type": "prestashop_configuration",
			"entity_key":  "prestashop_configuration:PAYPAL_ACCESS_TOKEN",
			"current": map[string]any{
				"signature":  "sig-token-new",
				"attributes": map[string]any{"category": "payment", "config_name": "PAYPAL_ACCESS_TOKEN", "sensitive": true},
			},
			"previous": map[string]any{
				"signature":  "sig-token-old",
				"attributes": map[string]any{"category": "payment", "config_name": "PAYPAL_ACCESS_TOKEN", "sensitive": true},
			},
		},
	}
	chains := correlateTimelineEvents([]domain.TimelineEvent{
		{
			ID:        "evt-module-file",
			EventTime: now,
			EventType: "file.modified",
			Target:    "modules/paypal/paypal.php",
			Severity:  domain.SeverityMedium,
			HostSlug:  "web-01",
			Payload:   map[string]any{"relative_path": "modules/paypal/paypal.php"},
		},
		tokenRotation,
	}, 30*time.Minute)

	for _, chain := range chains {
		for _, event := range chain.Events {
			if event.EventID == tokenRotation.ID {
				t.Fatalf("chain = %#v, access token rotation should stay out of findings", chain)
			}
		}
	}
	if isDatabaseSecurityEvent(tokenRotation) || isDatabaseIdentitySecurityEvent(tokenRotation) {
		t.Fatalf("access token rotation classified as a database security change")
	}
}

func TestCorrelateEventsIgnoresAdminPageViewBeforePluginUpdate(t *testing.T) {
	now := time.Date(2026, 11, 22, 5, 0, 0, 0, time.UTC)
	pluginUpdate := domain.TimelineEvent{
		ID:        "evt-plugin-update",
		EventTime: now.Add(15 * time.Minute),
		EventType: "file.modified",
		Target:    "wp-content/plugins/woocommerce/woocommerce.php",
		Severity:  domain.SeverityMedium,
		HostSlug:  "web-01",
		Payload:   map[string]any{"relative_path": "wp-content/plugins/woocommerce/woocommerce.php"},
	}
	pageView := accessEvent("evt-login-page", now, "GET", "/wp-login.php", 200, "203.0.113.92", nil)
	if _, ok := chainsByRule(correlateTimelineEvents([]domain.TimelineEvent{pageView, pluginUpdate}, 30*time.Minute))["web-to-file-change"]; ok {
		t.Fatalf("a login page view before a plugin update should not raise web-to-file-change")
	}

	adminPost := accessEvent("evt-admin-post", now, "POST", "/wp-admin/update.php", 200, "203.0.113.92", nil)
	if _, ok := chainsByRule(correlateTimelineEvents([]domain.TimelineEvent{adminPost, pluginUpdate}, 30*time.Minute))["web-to-file-change"]; !ok {
		t.Fatalf("an admin POST before a plugin update should still raise web-to-file-change")
	}
}

func TestCorrelateEventsBuildsAdminRequestAnomalyChains(t *testing.T) {
	now := time.Date(2026, 5, 12, 13, 30, 0, 0, time.UTC)
	events := []domain.TimelineEvent{
		adminAccessEvent("evt-admin-fail-1", now, "GET", "/wp-admin/", 403, "203.0.113.10"),
		adminAccessEvent("evt-admin-fail-2", now.Add(time.Minute), "GET", "/wp-admin/", 403, "203.0.113.10"),
		adminAccessEvent("evt-admin-fail-3", now.Add(2*time.Minute), "GET", "/wp-admin/", 403, "203.0.113.10"),
		adminAccessEvent("evt-admin-success", now.Add(3*time.Minute), "POST", "/wp-login.php?redirect_to=/wp-admin/&token=abc", 302, "203.0.113.10"),
		adminAccessEvent("evt-login-post-1", now.Add(10*time.Minute), "POST", "/wp-login.php", 200, "203.0.113.20"),
		adminAccessEvent("evt-login-post-2", now.Add(11*time.Minute), "POST", "/wp-login.php", 200, "203.0.113.20"),
		adminAccessEvent("evt-login-post-3", now.Add(12*time.Minute), "POST", "/wp-login.php", 200, "203.0.113.20"),
		adminAccessEvent("evt-login-post-4", now.Add(13*time.Minute), "POST", "/wp-login.php", 200, "203.0.113.20"),
		adminAccessEvent("evt-login-post-5", now.Add(14*time.Minute), "POST", "/wp-login.php", 200, "203.0.113.20"),
		adminAccessEvent("evt-tool-probe", now.Add(20*time.Minute), "GET", "/phpmyadmin/index.php", 404, "203.0.113.30"),
		adminAccessEvent("evt-admin-ajax", now.Add(21*time.Minute), "POST", "/wp-admin/admin-ajax.php", 200, "203.0.113.40"),
		adminAccessEvent("evt-unknown-fail-1", now.Add(22*time.Minute), "GET", "/wp-admin/", 403, ""),
		adminAccessEvent("evt-unknown-fail-2", now.Add(23*time.Minute), "GET", "/wp-admin/", 403, ""),
		adminAccessEvent("evt-unknown-fail-3", now.Add(24*time.Minute), "GET", "/wp-admin/", 403, ""),
		adminAccessEvent("evt-unknown-success", now.Add(25*time.Minute), "POST", "/wp-login.php", 302, ""),
	}

	chains := correlateTimelineEvents(events, 30*time.Minute)
	byRule := map[string]CorrelationChain{}
	for _, chain := range chains {
		byRule[chain.RuleID] = chain
	}
	for _, ruleID := range []string{
		"web-admin-success-after-failures",
		"web-admin-login-post-burst",
		"web-admin-tool-probe",
	} {
		if _, ok := byRule[ruleID]; !ok {
			t.Fatalf("chains = %#v, missing %s", chains, ruleID)
		}
	}
	if _, ok := byRule["web-admin-failed-request-burst"]; ok {
		t.Fatalf("chains = %#v, failure burst should be suppressed by success-after-failures", chains)
	}
	if len(chains) != 3 {
		t.Fatalf("chains = %#v, want three admin request anomaly findings", chains)
	}
	if byRule["web-admin-success-after-failures"].Severity != domain.SeverityHigh ||
		byRule["web-admin-success-after-failures"].Confidence != domain.ConfidenceMedium {
		t.Fatalf("success chain = %#v, want high/medium", byRule["web-admin-success-after-failures"])
	}
	if len(byRule["web-admin-login-post-burst"].Events) != 5 {
		t.Fatalf("login post burst = %#v, want five events", byRule["web-admin-login-post-burst"])
	}
	for _, event := range byRule["web-admin-success-after-failures"].Events {
		if strings.Contains(event.Target, "?") {
			t.Fatalf("success chain event target = %q, want query string redacted", event.Target)
		}
	}
}

func TestCorrelateEventsBuildsAdminLoginRequestChain(t *testing.T) {
	now := time.Date(2026, 5, 12, 14, 0, 0, 0, time.UTC)
	events := []domain.TimelineEvent{
		adminAccessEvent("evt-login", now, "POST", "/login", 302, "203.0.113.10"),
		adminAccessEvent("evt-admin-action", now.Add(time.Minute), "POST", "/wp-admin/admin-ajax.php", 200, "203.0.113.10"),
	}

	chains := correlateTimelineEvents(events, 30*time.Minute)
	byRule := map[string]CorrelationChain{}
	for _, chain := range chains {
		byRule[chain.RuleID] = chain
	}
	loginChain, ok := byRule["web-admin-login-request"]
	if !ok {
		t.Fatalf("chains = %#v, missing admin login request chain", chains)
	}
	if loginChain.Severity != domain.SeverityInfo || loginChain.Confidence != domain.ConfidenceMedium {
		t.Fatalf("login chain = %#v, want info/medium", loginChain)
	}
	if len(loginChain.Events) != 1 || !strings.Contains(loginChain.Summary, "success likely") {
		t.Fatalf("login chain = %#v, want one likely-success login event", loginChain)
	}
	if !strings.Contains(loginChain.Summary, "203.0.113.10") {
		t.Fatalf("login chain summary = %q, want source IP", loginChain.Summary)
	}
	if _, ok := byRule["web-password-reset-request"]; ok {
		t.Fatalf("chains = %#v, login should not be classified as password reset", chains)
	}
}

func TestCorrelateEventsBuildsPasswordResetRequestChain(t *testing.T) {
	now := time.Date(2026, 5, 12, 14, 10, 0, 0, time.UTC)
	events := []domain.TimelineEvent{
		accessEvent("evt-reset", now, "POST", "/wp-login.php", 302, "203.0.113.20", map[string]any{
			"query_redacted":          "action=lostpassword&token=%5BREDACTED%5D",
			"request_target_redacted": "/wp-login.php?action=lostpassword&token=%5BREDACTED%5D",
		}),
		accessEvent("evt-reset-repeat", now.Add(2*time.Minute), "POST", "/wp-login.php", 200, "203.0.113.20", map[string]any{
			"query_redacted":          "action=lostpassword",
			"request_target_redacted": "/wp-login.php?action=lostpassword",
		}),
	}

	chains := correlateTimelineEvents(events, 30*time.Minute)
	byRule := map[string]CorrelationChain{}
	for _, chain := range chains {
		byRule[chain.RuleID] = chain
	}
	resetChain, ok := byRule["web-password-reset-request"]
	if !ok {
		t.Fatalf("chains = %#v, missing password reset request chain", chains)
	}
	if resetChain.Severity != domain.SeverityMedium || resetChain.Confidence != domain.ConfidenceMedium {
		t.Fatalf("reset chain = %#v, want medium/medium", resetChain)
	}
	if len(resetChain.Events) != 2 {
		t.Fatalf("reset chain = %#v, want grouped reset events", resetChain)
	}
	if !strings.Contains(resetChain.Summary, "203.0.113.20") {
		t.Fatalf("reset chain summary = %q, want source IP", resetChain.Summary)
	}
	if !strings.Contains(resetChain.Events[0].Target, "lostpassword") {
		t.Fatalf("reset event target = %q, want reset action context", resetChain.Events[0].Target)
	}
	if _, ok := byRule["web-admin-login-request"]; ok {
		t.Fatalf("chains = %#v, password reset should not be classified as admin login", chains)
	}
}

func TestCorrelateEventsIgnoresWordPressCustomerPasswordRoutes(t *testing.T) {
	now := time.Date(2026, 5, 12, 14, 20, 0, 0, time.UTC)
	events := []domain.TimelineEvent{
		accessEvent("evt-customer-reset-page", now, "GET", "/reset-password/", 200, "203.0.113.20", nil),
		accessEvent("evt-customer-reset-submit", now.Add(time.Minute), "POST", "/reset-password/", 302, "203.0.113.20", nil),
	}
	for index := range events {
		events[index].Labels = map[string]string{"site_kind": "wordpress"}
	}

	chains := correlateTimelineEvents(events, 30*time.Minute)
	for _, chain := range chains {
		if chain.RuleID == "web-password-reset-request" || chain.RuleID == "web-admin-login-request" {
			t.Fatalf("chains = %#v, customer password route should not create admin/account finding", chains)
		}
	}
}

func TestCorrelateEventsIgnoresLocalizedRestAPITraffic(t *testing.T) {
	now := time.Date(2026, 5, 12, 14, 25, 0, 0, time.UTC)
	events := []domain.TimelineEvent{
		accessEvent("evt-fr-api-login", now, "POST", "/fr/api/restapi/user/login", 200, "203.0.113.20", nil),
		accessEvent("evt-us-api-login-denied", now.Add(time.Minute), "POST", "/us/api/restapi/user/login", 403, "203.0.113.21", nil),
	}

	chains := correlateTimelineEvents(events, 30*time.Minute)
	for _, chain := range chains {
		if strings.Contains(chain.RuleID, "admin") || strings.Contains(chain.RuleID, "password") || strings.Contains(chain.RuleID, "web-request") {
			t.Fatalf("chains = %#v, localized API traffic should not create web/admin findings", chains)
		}
	}

	apiServerError := accessEvent("evt-fr-api-error", now.Add(2*time.Minute), "POST", "/fr/api/restapi/user/login", 500, "203.0.113.22", nil)
	if !isCorrelationCandidateTimelineEvent(apiServerError) {
		t.Fatalf("server error API event should stay eligible for correlation")
	}
	apiClientError := domain.IngestEvent{EventType: "log.access", Target: "access.log", Payload: map[string]any{
		"method":      "POST",
		"path":        "/fr/api/restapi/user/login",
		"status_code": 403,
		"remote_addr": "203.0.113.23",
	}}
	if isIngestLogAccessCorrelationCandidate(apiClientError) {
		t.Fatalf("localized API client/login traffic should not enqueue correlation")
	}
}

func TestCorrelateEventsBuildsTrafficAndTorWebRequestChains(t *testing.T) {
	now := time.Date(2026, 5, 12, 14, 30, 0, 0, time.UTC)
	var events []domain.TimelineEvent
	for index := range 100 {
		events = append(events, accessEvent(fmt.Sprintf("evt-volume-%02d", index), now.Add(time.Duration(index)*5*time.Second), "GET", "/unknown-probe", 404, "198.51.100.10", nil))
	}
	for index := range 6 {
		events = append(events, accessEvent(fmt.Sprintf("evt-error-%02d", index), now.Add(time.Minute+time.Duration(index)*10*time.Second), "GET", "/checkout", 500, fmt.Sprintf("198.51.100.%d", 20+index), nil))
	}
	for index := range 10 {
		events = append(events, accessEvent(fmt.Sprintf("evt-admin-post-%02d", index), now.Add(2*time.Minute+time.Duration(index)*10*time.Second), "POST", "/wp-login.php", 200, fmt.Sprintf("203.0.113.%d", 10+index), nil))
	}
	events = append(events,
		accessEvent("evt-tor-admin", now.Add(4*time.Minute), "POST", "/wp-admin/post.php", 302, "203.0.113.200", map[string]any{"remote_is_tor": true}),
		accessEvent("evt-tor-public", now.Add(5*time.Minute), "GET", "/", 200, "203.0.113.201", map[string]any{"remote_network": "tor_exit"}),
	)

	chains := correlateTimelineEvents(events, 30*time.Minute)
	byRule := map[string]CorrelationChain{}
	for _, chain := range chains {
		byRule[chain.RuleID] = chain
	}
	for _, ruleID := range []string{
		"web-request-volume-spike",
		"web-error-rate-spike",
		"web-admin-post-volume-spike",
		"web-tor-admin-request",
		"web-tor-request-observed",
	} {
		if _, ok := byRule[ruleID]; !ok {
			t.Fatalf("chains = %#v, missing %s", chains, ruleID)
		}
	}
	if len(chains) != 5 {
		t.Fatalf("chains = %#v, want five web request traffic findings", chains)
	}
	if byRule["web-error-rate-spike"].Confidence != domain.ConfidenceHigh ||
		byRule["web-tor-admin-request"].Severity != domain.SeverityMedium ||
		byRule["web-tor-request-observed"].Severity != domain.SeverityInfo {
		t.Fatalf("chains = %#v, want high-confidence errors, medium tor admin and info tor public findings", chains)
	}
	if len(byRule["web-request-volume-spike"].Events) != 100 {
		t.Fatalf("volume spike = %#v, want 100 events", byRule["web-request-volume-spike"])
	}
	if !strings.Contains(byRule["web-request-volume-spike"].Summary, "198.51.100.10") ||
		!strings.Contains(byRule["web-tor-admin-request"].Summary, "203.0.113.200") {
		t.Fatalf("chains = %#v, want web request summaries to show source IPs", chains)
	}
}

func TestCorrelateEventsIgnoresRoutinePrestashopBackOfficePosts(t *testing.T) {
	now := time.Date(2026, 5, 22, 6, 51, 0, 0, time.UTC)
	requests := []struct {
		path   string
		status int
		remote string
	}{
		{"/admin430oqyeka/index.php", 302, "198.51.100.41"},
		{"/admin430oqyeka/index.php", 403, "198.51.100.41"},
		{"/admin430oqyeka/ajax.php", 200, "198.51.100.41"},
		{"/admin430oqyeka/ajax.php", 200, "198.51.100.41"},
		{"/admin430oqyeka/index.php", 303, "198.51.100.41"},
		{"/admin430oqyeka/ajax.php", 200, "198.51.100.42"},
		{"/admin430oqyeka/ajax.php", 200, "198.51.100.42"},
		{"/admin430oqyeka/ajax.php", 200, "198.51.100.43"},
		{"/admin430oqyeka/ajax.php", 200, "198.51.100.42"},
		{"/admin430oqyeka/ajax.php", 200, "198.51.100.43"},
		{"/admin430oqyeka/ajax.php", 200, "198.51.100.41"},
		{"/admin430oqyeka/ajax.php", 200, "198.51.100.42"},
	}
	events := make([]domain.TimelineEvent, 0, len(requests))
	for index, request := range requests {
		events = append(events, accessEvent(
			fmt.Sprintf("evt-presta-admin-%02d", index),
			now.Add(time.Duration(index)*25*time.Second),
			"POST",
			request.path,
			request.status,
			request.remote,
			nil,
		))
	}

	chains := correlateTimelineEvents(events, 30*time.Minute)
	for _, chain := range chains {
		if chain.RuleID == "web-admin-post-volume-spike" {
			t.Fatalf("chains = %#v, want no spike for routine PrestaShop back-office POST activity", chains)
		}
	}
}

func TestCorrelateEventsIgnoresNormalPublicRequestVolume(t *testing.T) {
	now := time.Date(2026, 5, 17, 15, 0, 0, 0, time.UTC)
	var events []domain.TimelineEvent
	for index := range 30 {
		events = append(events, accessEvent(
			fmt.Sprintf("evt-locale-%02d", index),
			now.Add(time.Duration(index)*10*time.Second),
			"GET",
			"/fr",
			200,
			"198.51.100.10",
			nil,
		))
	}
	for index := range 30 {
		events = append(events, accessEvent(
			fmt.Sprintf("evt-api-%02d", index),
			now.Add(time.Duration(index)*10*time.Second),
			"GET",
			"/api/catalog",
			200,
			"198.51.100.11",
			nil,
		))
	}
	for index := range 100 {
		events = append(events, accessEvent(
			fmt.Sprintf("evt-static-%02d", index),
			now.Add(time.Duration(index)*5*time.Second),
			"GET",
			"/modules/sendinblue/views/js/back-in-stock.js",
			404,
			"198.51.100.12",
			nil,
		))
	}

	chains := correlateTimelineEvents(events, 30*time.Minute)
	for _, chain := range chains {
		if chain.RuleID == "web-request-volume-spike" {
			t.Fatalf("chains = %#v, want no normal public/API volume spike", chains)
		}
	}
}

func TestCorrelateEventsIgnoresAegrailCrawlerTraffic(t *testing.T) {
	now := time.Date(2026, 5, 17, 15, 0, 0, 0, time.UTC)
	var events []domain.TimelineEvent
	for index := range 25 {
		events = append(events, accessEvent(
			fmt.Sprintf("evt-self-%02d", index),
			now.Add(time.Duration(index)*10*time.Second),
			"GET",
			"/",
			403,
			"172.18.0.1",
			map[string]any{"user_agent": "AegrailBot/0.1 (+https://aegrail.com/monitoring; Aegrail bot)"},
		))
	}

	chains := correlateTimelineEvents(events, 30*time.Minute)
	for _, chain := range chains {
		if chain.RuleID == "web-request-volume-spike" {
			t.Fatalf("chains = %#v, want no self-monitoring volume spike", chains)
		}
	}
}

func TestCorrelateEventsIgnoresPrivateRemoteVolumeSpike(t *testing.T) {
	now := time.Date(2026, 5, 17, 15, 0, 0, 0, time.UTC)
	var events []domain.TimelineEvent
	for index := range 25 {
		events = append(events, accessEvent(
			fmt.Sprintf("evt-private-%02d", index),
			now.Add(time.Duration(index)*10*time.Second),
			"GET",
			"/",
			403,
			"172.18.0.1",
			map[string]any{"user_agent": "Mozilla/5.0 fallback browser"},
		))
	}

	chains := correlateTimelineEvents(events, 30*time.Minute)
	for _, chain := range chains {
		if chain.RuleID == "web-request-volume-spike" {
			t.Fatalf("chains = %#v, want no private-remote volume spike", chains)
		}
	}
}

func TestListTimelineEventsResolvesEnvironmentAndOptionalApp(t *testing.T) {
	inventory := newMemoryInventoryRepository()
	ingest := &memoryIngestRepository{}
	hub := New(Dependencies{Inventory: inventory, Ingest: ingest})
	ctx := context.Background()

	environment, app, host, agent := bootstrapDatabaseDiffInventory(t, ctx, hub, "wordpress")
	now := time.Date(2026, 5, 12, 14, 0, 0, 0, time.UTC)
	ingest.timelineEvents = []domain.TimelineEvent{
		{
			ID:              "evt-old",
			EnvironmentID:   environment.ID,
			AppID:           app.ID,
			HostID:          host.ID,
			HostSlug:        host.Slug,
			AgentID:         agent.ID,
			AgentExternalID: agent.AgentID,
			EventTime:       now.Add(-2 * time.Hour),
			EventType:       "file.modified",
		},
		{
			ID:              "evt-current",
			EnvironmentID:   environment.ID,
			AppID:           app.ID,
			HostID:          host.ID,
			HostSlug:        host.Slug,
			AgentID:         agent.ID,
			AgentExternalID: agent.AgentID,
			EventTime:       now,
			EventType:       "db.entity.changed",
		},
	}

	events, err := hub.ListTimelineEvents(ctx, ListTimelineEventsInput{
		OrganizationSlug: "acme",
		ProjectSlug:      "customer-site",
		EnvironmentSlug:  "production",
		AppSlug:          "main-web",
		Since:            now.Add(-time.Hour),
	})
	if err != nil {
		t.Fatalf("ListTimelineEvents returned error: %v", err)
	}
	if len(events) != 1 || events[0].ID != "evt-current" {
		t.Fatalf("events = %#v, want current app event", events)
	}
}

func TestListTimelineEventsByIDHydratesLinkedFindingEvents(t *testing.T) {
	inventory := newMemoryInventoryRepository()
	ingest := &memoryIngestRepository{}
	hub := New(Dependencies{Inventory: inventory, Ingest: ingest})
	ctx := context.Background()

	environment, app, host, agent := bootstrapDatabaseDiffInventory(t, ctx, hub, "wordpress")
	otherApp, err := hub.SaveMonitoredApp(ctx, SaveMonitoredAppInput{
		OrganizationSlug: "acme",
		ProjectSlug:      "customer-site",
		EnvironmentSlug:  "production",
		Slug:             "api",
		Kind:             "nodejs",
	})
	if err != nil {
		t.Fatalf("SaveMonitoredApp api returned error: %v", err)
	}
	now := time.Date(2026, 5, 12, 14, 0, 0, 0, time.UTC)
	ingest.timelineEvents = []domain.TimelineEvent{
		{
			ID:              "evt-linked-old",
			EnvironmentID:   environment.ID,
			AppID:           app.ID,
			HostID:          host.ID,
			HostSlug:        host.Slug,
			AgentID:         agent.ID,
			AgentExternalID: agent.AgentID,
			EventTime:       now.Add(-72 * time.Hour),
			EventType:       "file.modified",
		},
		{
			ID:              "evt-linked-current",
			EnvironmentID:   environment.ID,
			AppID:           app.ID,
			HostID:          host.ID,
			HostSlug:        host.Slug,
			AgentID:         agent.ID,
			AgentExternalID: agent.AgentID,
			EventTime:       now,
			EventType:       "db.entity.changed",
		},
		{
			ID:              "evt-other-app",
			EnvironmentID:   environment.ID,
			AppID:           otherApp.ID,
			HostID:          host.ID,
			HostSlug:        host.Slug,
			AgentID:         agent.ID,
			AgentExternalID: agent.AgentID,
			EventTime:       now,
			EventType:       "log.access",
		},
	}

	events, err := hub.ListTimelineEventsByID(ctx, ListTimelineEventsByIDInput{
		OrganizationSlug: "acme",
		ProjectSlug:      "customer-site",
		EnvironmentSlug:  "production",
		AppSlug:          "main-web",
		EventIDs:         []string{"evt-linked-current", "evt-missing", "evt-linked-old", "evt-other-app"},
	})
	if err != nil {
		t.Fatalf("ListTimelineEventsByID returned error: %v", err)
	}
	if got, want := len(events), 2; got != want {
		t.Fatalf("events = %#v, want %d linked app events", events, want)
	}
	if events[0].ID != "evt-linked-current" || events[1].ID != "evt-linked-old" {
		t.Fatalf("events = %#v, want requested ID order", events)
	}
}

type memoryHubFindingRepository struct {
	byKey map[string]domain.HubFinding
}

func newMemoryHubFindingRepository() *memoryHubFindingRepository {
	return &memoryHubFindingRepository{byKey: map[string]domain.HubFinding{}}
}

func (r *memoryHubFindingRepository) SaveHubFindings(ctx context.Context, findings []domain.HubFinding) ([]domain.HubFinding, error) {
	saved := make([]domain.HubFinding, 0, len(findings))
	now := time.Now().UTC()
	for _, finding := range findings {
		key := string(finding.EnvironmentID) + ":" + finding.RuleID + ":" + finding.DedupeKey
		existing, ok := r.byKey[key]
		saveCreated := !ok
		if ok {
			if memoryHubFindingContentEqual(existing, finding) {
				returned := existing
				markMemoryHubFindingSaveCreated(&returned, false)
				saved = append(saved, returned)
				continue
			}
			finding.ID = existing.ID
			finding.CreatedAt = existing.CreatedAt
			finding.Status = existing.Status
			finding.StatusReason = existing.StatusReason
			finding.StatusNote = existing.StatusNote
			finding.StatusActor = existing.StatusActor
			finding.StatusUpdatedAt = existing.StatusUpdatedAt
		} else {
			finding.ID = domain.ID(fmt.Sprintf("finding-%d", len(r.byKey)+1))
			finding.CreatedAt = now
			finding.Status = "open"
			finding.StatusUpdatedAt = now
		}
		finding.UpdatedAt = now
		r.byKey[key] = finding
		returned := finding
		markMemoryHubFindingSaveCreated(&returned, saveCreated)
		saved = append(saved, returned)
	}
	return saved, nil
}

func markMemoryHubFindingSaveCreated(finding *domain.HubFinding, created bool) {
	if finding.Metadata == nil {
		finding.Metadata = map[string]any{}
	}
	finding.Metadata[domain.HubFindingMetadataSaveCreated] = created
}

func memoryHubFindingContentEqual(existing domain.HubFinding, incoming domain.HubFinding) bool {
	return existing.RuleVersion == incoming.RuleVersion &&
		existing.Severity == incoming.Severity &&
		existing.Confidence == incoming.Confidence &&
		existing.Title == incoming.Title &&
		existing.Summary == incoming.Summary &&
		existing.Description == incoming.Description &&
		existing.FirstEventAt.Equal(incoming.FirstEventAt) &&
		existing.LastEventAt.Equal(incoming.LastEventAt) &&
		reflect.DeepEqual(existing.EventIDs, incoming.EventIDs) &&
		reflect.DeepEqual(existing.Metadata, incoming.Metadata)
}

func (r *memoryHubFindingRepository) ListHubFindings(ctx context.Context, environmentID domain.ID, appID domain.ID, limit int) ([]domain.HubFinding, error) {
	var findings []domain.HubFinding
	for _, finding := range r.byKey {
		if finding.EnvironmentID != environmentID {
			continue
		}
		if appID != "" && finding.AppID != appID {
			continue
		}
		findings = append(findings, finding)
	}
	return findings, nil
}

func (r *memoryHubFindingRepository) GetHubFinding(ctx context.Context, findingID domain.ID, environmentID domain.ID, appID domain.ID) (domain.HubFinding, error) {
	for _, finding := range r.byKey {
		if finding.ID != findingID || finding.EnvironmentID != environmentID {
			continue
		}
		if appID != "" && finding.AppID != appID {
			continue
		}
		return finding, nil
	}
	return domain.HubFinding{}, fmt.Errorf("finding %q was not found", findingID)
}

func adminAccessEvent(id string, eventTime time.Time, method string, path string, status int, remoteAddr string) domain.TimelineEvent {
	return accessEvent(id, eventTime, method, path, status, remoteAddr, nil)
}

func accessEvent(id string, eventTime time.Time, method string, path string, status int, remoteAddr string, extraPayload map[string]any) domain.TimelineEvent {
	payload := map[string]any{
		"method":      method,
		"path":        path,
		"status_code": status,
		"remote_addr": remoteAddr,
	}
	maps.Copy(payload, extraPayload)
	return domain.TimelineEvent{
		ID:        domain.ID(id),
		HostSlug:  "web-01",
		EventTime: eventTime,
		EventType: "log.access",
		Target:    "access.log",
		Severity:  domain.SeverityInfo,
		Message:   fmt.Sprintf("HTTP %d %s %s", status, method, path),
		Payload:   payload,
	}
}

func deploymentFileEvent(id string, environmentID domain.ID, appID domain.ID, hostID domain.ID, hostSlug string, agentID domain.ID, agentExternalID string, eventTime time.Time, eventType string, path string, severity domain.Severity) domain.TimelineEvent {
	return domain.TimelineEvent{
		ID:              domain.ID(id),
		EnvironmentID:   environmentID,
		AppID:           appID,
		AppSlug:         "main-web",
		HostID:          hostID,
		HostSlug:        hostSlug,
		AgentID:         agentID,
		AgentExternalID: agentExternalID,
		EventTime:       eventTime,
		EventType:       eventType,
		Target:          path,
		Severity:        severity,
		Message:         eventType + " " + path,
		Payload: map[string]any{
			"relative_path": path,
			"sha256":        id + "-sha256",
		},
	}
}

func (r *memoryHubFindingRepository) UpdateHubFindingStatus(ctx context.Context, findingID domain.ID, environmentID domain.ID, update domain.HubFindingStatusUpdate) (domain.HubFinding, error) {
	now := time.Now().UTC()
	for key, finding := range r.byKey {
		if finding.ID != findingID || finding.EnvironmentID != environmentID {
			continue
		}
		finding.Status = update.Status
		finding.StatusReason = update.Reason
		finding.StatusNote = update.Note
		finding.StatusActor = update.Actor
		finding.StatusUpdatedAt = now
		finding.UpdatedAt = now
		r.byKey[key] = finding
		return finding, nil
	}
	return domain.HubFinding{}, fmt.Errorf("finding %q was not found", findingID)
}

func (r *memoryHubFindingRepository) UpdateOpenHubFindingStatuses(ctx context.Context, environmentID domain.ID, appID domain.ID, update domain.HubFindingStatusUpdate) (int, error) {
	now := time.Now().UTC()
	updated := 0
	for key, finding := range r.byKey {
		if finding.EnvironmentID != environmentID || finding.Status != "open" {
			continue
		}
		if appID != "" && finding.AppID != appID {
			continue
		}
		if severityRank(finding.Severity) >= severityRank(domain.SeverityHigh) {
			continue
		}
		finding.Status = update.Status
		finding.StatusReason = update.Reason
		finding.StatusNote = update.Note
		finding.StatusActor = update.Actor
		finding.StatusUpdatedAt = now
		finding.UpdatedAt = now
		r.byKey[key] = finding
		updated++
	}
	return updated, nil
}
