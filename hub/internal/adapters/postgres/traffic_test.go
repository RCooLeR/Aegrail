package postgres

import (
	"strings"
	"testing"
	"time"

	"github.com/rcooler/aegrail/hub/internal/domain"
)

func TestTrafficTimelineBucketAdaptsToDashboardWindows(t *testing.T) {
	tests := []struct {
		window time.Duration
		stride string
		label  string
	}{
		{15 * time.Minute, "1 minute", "minute"},
		{30 * time.Minute, "1 minute", "minute"},
		{time.Hour, "1 minute", "minute"},
		{3 * time.Hour, "5 minutes", "5 minutes"},
		{6 * time.Hour, "5 minutes", "5 minutes"},
		{12 * time.Hour, "30 minutes", "30 minutes"},
		{24 * time.Hour, "30 minutes", "30 minutes"},
		{3 * 24 * time.Hour, "1 hour", "hour"},
		{7 * 24 * time.Hour, "6 hours", "6 hours"},
		{10 * 24 * time.Hour, "6 hours", "6 hours"},
		{14 * 24 * time.Hour, "6 hours", "6 hours"},
		{30 * 24 * time.Hour, "1 day", "day"},
	}

	for _, test := range tests {
		stride, label := trafficTimelineBucket(test.window)
		if stride != test.stride || label != test.label {
			t.Fatalf("trafficTimelineBucket(%s) = %q, %q; want %q, %q", test.window, stride, label, test.stride, test.label)
		}
	}
}

func TestTrafficQueryBuildersAvoidOptionalORPredicates(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	base := domain.TrafficLiveRequestsFilter{
		TrafficFilter: domain.TrafficFilter{
			Scope: domain.TrafficScope{
				OrganizationID: "org-1",
				ProjectID:      "proj-1",
				EnvironmentID:  "env-1",
			},
			Since: now.Add(-time.Hour),
			Until: now,
		},
	}

	accessNoSearch, accessArgs := buildLiveAccessQuery(base, "", 100)
	if strings.Contains(accessNoSearch, "ILIKE") || strings.Contains(accessNoSearch, "app_id =") || strings.Contains(accessNoSearch, "nullif") {
		t.Fatalf("expected clean no-search no-app query, got:\n%s", accessNoSearch)
	}
	if !strings.Contains(accessNoSearch, "WITH limited AS") {
		t.Fatalf("expected CTE limiting rows before joins, got:\n%s", accessNoSearch)
	}
	if len(accessArgs) != 6 {
		t.Fatalf("expected 6 args (org, proj, env, since, until, limit), got %d", len(accessArgs))
	}

	withAppAndSearch := base
	withAppAndSearch.Scope.AppID = "app-1"
	withAppAndSearch.Action = "bots"
	accessFiltered, filteredArgs := buildLiveAccessQuery(withAppAndSearch, "%admin%", 50)
	if !strings.Contains(accessFiltered, "requests.app_id = $4::uuid") {
		t.Fatalf("expected direct app_id predicate, got:\n%s", accessFiltered)
	}
	if !strings.Contains(accessFiltered, "requests.ua_is_bot") || !strings.Contains(accessFiltered, "ILIKE $7") {
		t.Fatalf("expected bots filter and ILIKE search predicate, got:\n%s", accessFiltered)
	}
	if len(filteredArgs) != 8 {
		t.Fatalf("expected 8 args, got %d", len(filteredArgs))
	}

	wafNoSearch, wafArgs := buildLiveWAFQuery(base, "", 100)
	if strings.Contains(wafNoSearch, "ILIKE") || strings.Contains(wafNoSearch, "app_id =") {
		t.Fatalf("expected clean no-search waf query, got:\n%s", wafNoSearch)
	}
	if !strings.Contains(wafNoSearch, "WITH limited AS") {
		t.Fatalf("expected WAF CTE limiting rows before policy join, got:\n%s", wafNoSearch)
	}
	if len(wafArgs) != 6 {
		t.Fatalf("expected 6 waf args, got %d", len(wafArgs))
	}
}
