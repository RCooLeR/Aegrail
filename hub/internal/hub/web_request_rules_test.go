package hub

import (
	"fmt"
	"testing"
	"time"

	"github.com/rcooler/aegrail/hub/internal/domain"
)

func TestCorrelateEventsIgnoresServiceUnavailableBlockPagesForOneRemote(t *testing.T) {
	now := time.Date(2026, 11, 21, 8, 0, 0, 0, time.UTC)
	var events []domain.TimelineEvent
	for index := range 12 {
		events = append(events, accessEvent(fmt.Sprintf("evt-blocked-%02d", index), now.Add(time.Duration(index)*15*time.Second), "POST", "/xmlrpc.php", 503, "198.51.100.50", nil))
	}

	if spike, ok := chainsByRule(correlateTimelineEvents(events, 30*time.Minute))["web-error-rate-spike"]; ok {
		t.Fatalf("spike = %#v, 503 block pages for one remote are not a server error spike", spike)
	}
}

func TestCorrelateEventsKeepsServiceUnavailableSpikeAcrossRemotes(t *testing.T) {
	now := time.Date(2026, 11, 21, 8, 30, 0, 0, time.UTC)
	var events []domain.TimelineEvent
	for index := range webErrorRateThreshold {
		events = append(events, accessEvent(fmt.Sprintf("evt-outage-%02d", index), now.Add(time.Duration(index)*10*time.Second), "GET", "/checkout", 503, fmt.Sprintf("198.51.100.%d", 60+index), nil))
	}

	if _, ok := chainsByRule(correlateTimelineEvents(events, 30*time.Minute))["web-error-rate-spike"]; !ok {
		t.Fatalf("want 503 answers to many remotes reported as a server error spike")
	}
}

func TestCorrelateEventsKeepsOneErrorRateSpikeFindingPerPathFamilyAndDay(t *testing.T) {
	day := time.Date(2026, 11, 21, 0, 0, 0, 0, time.UTC)
	spike := func(prefix string, start time.Time) []domain.TimelineEvent {
		events := make([]domain.TimelineEvent, 0, webErrorRateThreshold)
		for index := range webErrorRateThreshold {
			events = append(events, accessEvent(fmt.Sprintf("%s-%02d", prefix, index), start.Add(time.Duration(index)*10*time.Second), "GET", "/fr/api/restapi/pets/12/images", 500, "198.51.100.70", nil))
		}
		return events
	}
	events := append(spike("evt-morning", day.Add(9*time.Hour)), spike("evt-noon", day.Add(12*time.Hour))...)

	var spikes []CorrelationChain
	for _, chain := range correlateTimelineEvents(events, 30*time.Minute) {
		if chain.RuleID == "web-error-rate-spike" {
			spikes = append(spikes, chain)
		}
	}
	if len(spikes) != 1 || len(spikes[0].Events) != 2*webErrorRateThreshold {
		t.Fatalf("spikes = %#v, want one finding holding both spike windows of the day", spikes)
	}
	if want := webRequestChainID("web-error-rate-spike", "/fr", day); spikes[0].ID != want {
		t.Fatalf("spike id = %q, want day-bucket id %q", spikes[0].ID, want)
	}
	if spikes[0].Events[0].EventID != "evt-morning-00" || spikes[0].Events[len(spikes[0].Events)-1].EventID != "evt-noon-05" {
		t.Fatalf("spike events = %#v, want chronological evidence", spikes[0].Events)
	}

	nextDay := spike("evt-next-day", day.Add(33*time.Hour))
	next, ok := chainsByRule(correlateTimelineEvents(nextDay, 30*time.Minute))["web-error-rate-spike"]
	if !ok || next.ID == spikes[0].ID {
		t.Fatalf("next day spike = %#v, want a new finding on a new UTC day", next)
	}
}

func TestCorrelateEventsRecordsTorAdminPageViewsAsPlainTorRequests(t *testing.T) {
	now := time.Date(2026, 11, 21, 15, 0, 0, 0, time.UTC)
	tor := map[string]any{"remote_is_tor": true}
	chains := correlateTimelineEvents([]domain.TimelineEvent{
		accessEvent("evt-tor-login-view", now, "GET", "/wp-login.php", 302, "198.51.100.80", tor),
		accessEvent("evt-tor-admin-denied", now.Add(time.Minute), "GET", "/wp-admin/", 403, "198.51.100.81", tor),
		accessEvent("evt-tor-login-post", now.Add(2*time.Minute), "POST", "/wp-login.php", 200, "198.51.100.82", tor),
	}, 30*time.Minute)

	byEvent := map[domain.ID]CorrelationChain{}
	for _, chain := range chains {
		for _, event := range chain.Events {
			byEvent[event.EventID] = chain
		}
	}
	for _, eventID := range []domain.ID{"evt-tor-login-view", "evt-tor-admin-denied"} {
		chain := byEvent[eventID]
		if chain.RuleID != "web-tor-request-observed" || chain.Severity != domain.SeverityInfo {
			t.Fatalf("%s chain = %#v, want info web-tor-request-observed", eventID, chain)
		}
	}
	if chain := byEvent["evt-tor-login-post"]; chain.RuleID != "web-tor-admin-request" || chain.Severity != domain.SeverityMedium {
		t.Fatalf("login POST chain = %#v, want medium web-tor-admin-request", chain)
	}
}
