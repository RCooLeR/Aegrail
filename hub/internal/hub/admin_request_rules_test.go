package hub

import (
	"fmt"
	"testing"
	"time"

	"github.com/rcooler/aegrail/hub/internal/domain"
)

func TestCorrelateEventsNeedsManyAdminNotFoundRequestsForFailedBurst(t *testing.T) {
	now := time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)
	var scanner []domain.TimelineEvent
	for index := range adminNotFoundBurstThreshold - 1 {
		scanner = append(scanner, adminAccessEvent(fmt.Sprintf("evt-scan-%02d", index), now.Add(time.Duration(index)*10*time.Second), "GET", fmt.Sprintf("/admin/panel-%d.php", index), 404, "198.51.100.40"))
	}
	if chains := chainsByRule(correlateTimelineEvents(scanner, 30*time.Minute)); chains["web-admin-failed-request-burst"].ID != "" {
		t.Fatalf("burst = %#v, want no burst below %d admin 404s", chains["web-admin-failed-request-burst"], adminNotFoundBurstThreshold)
	}

	scanner = append(scanner, adminAccessEvent("evt-scan-last", now.Add(5*time.Minute), "GET", "/administrator/index.php", 404, "198.51.100.40"))
	burst, ok := chainsByRule(correlateTimelineEvents(scanner, 30*time.Minute))["web-admin-failed-request-burst"]
	if !ok || len(burst.Events) != adminNotFoundBurstThreshold {
		t.Fatalf("burst = %#v, want one burst of %d admin 404s", burst, adminNotFoundBurstThreshold)
	}
	if burst.Severity != domain.SeverityMedium || burst.Confidence != domain.ConfidenceHigh {
		t.Fatalf("burst = %#v, want medium/high", burst)
	}
}

func TestCorrelateEventsRaisesFailedBurstOnThreeDeniedAdminRequests(t *testing.T) {
	now := time.Date(2026, 11, 20, 9, 30, 0, 0, time.UTC)
	events := []domain.TimelineEvent{
		adminAccessEvent("evt-denied-1", now, "GET", "/wp-admin/", 403, "198.51.100.41"),
		adminAccessEvent("evt-missing-1", now.Add(20*time.Second), "GET", "/admin/login.php", 404, "198.51.100.41"),
		adminAccessEvent("evt-denied-2", now.Add(40*time.Second), "GET", "/wp-admin/options.php", 401, "198.51.100.41"),
		adminAccessEvent("evt-denied-3", now.Add(time.Minute), "GET", "/wp-login.php", 429, "198.51.100.41"),
	}

	burst, ok := chainsByRule(correlateTimelineEvents(events, 30*time.Minute))["web-admin-failed-request-burst"]
	if !ok {
		t.Fatalf("want a failed burst from three denied admin requests")
	}
	if len(burst.Events) != 4 {
		t.Fatalf("burst = %#v, want the denied requests and the 404 between them", burst)
	}
}

func TestCorrelateEventsIgnoresPasswordResetProbesThatFailed(t *testing.T) {
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	events := []domain.TimelineEvent{
		accessEvent("evt-reset-plugin-probe", now, "GET", "/wp-json/kirki/v1/forgot-password", 404, "198.51.100.42", nil),
		accessEvent("evt-reset-denied", now.Add(time.Minute), "GET", "/password/reset", 403, "198.51.100.43", nil),
		accessEvent("evt-reset-api-probe", now.Add(2*time.Minute), "POST", "/api/session/reset_password", 401, "198.51.100.44", nil),
	}

	for _, chain := range correlateTimelineEvents(events, 30*time.Minute) {
		if chain.RuleID == "web-password-reset-request" {
			t.Fatalf("chain = %#v, failed reset probes should not raise password reset findings", chain)
		}
	}
	if !isPasswordResetReachedApplication(302) || !isPasswordResetReachedApplication(0) || isPasswordResetReachedApplication(404) {
		t.Fatalf("reset status classification changed")
	}
}

func TestAdminLoginAndToolProbeFindingsAreInformational(t *testing.T) {
	now := time.Date(2026, 11, 20, 10, 30, 0, 0, time.UTC)
	chains := chainsByRule(correlateTimelineEvents([]domain.TimelineEvent{
		adminAccessEvent("evt-login", now, "POST", "/wp-login.php", 302, "198.51.100.45"),
		adminAccessEvent("evt-probe", now.Add(time.Minute), "POST", "/xmlrpc.php", 403, "198.51.100.46"),
	}, 30*time.Minute))

	for _, ruleID := range []string{"web-admin-login-request", "web-admin-tool-probe"} {
		chain, ok := chains[ruleID]
		if !ok || chain.Severity != domain.SeverityInfo {
			t.Fatalf("%s = %#v, want an info finding", ruleID, chain)
		}
	}
}

func chainsByRule(chains []CorrelationChain) map[string]CorrelationChain {
	byRule := make(map[string]CorrelationChain, len(chains))
	for _, chain := range chains {
		if _, exists := byRule[chain.RuleID]; !exists {
			byRule[chain.RuleID] = chain
		}
	}
	return byRule
}
