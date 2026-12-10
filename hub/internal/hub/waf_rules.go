package hub

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/rcooler/aegrail/hub/internal/domain"
	"github.com/rcooler/aegrail/hub/internal/ports"
)

const (
	GateIPFeedSchema     = "aegrail.gate.ip_feed.v1"
	maxGateIPFeedEntries = 1024
	wafBypassWindow      = 10 * time.Minute
)

type GateIPPolicyFeed struct {
	Schema      string   `json:"schema"`
	GeneratedAt string   `json:"generated_at"`
	BlockIPs    []string `json:"block_ips"`
	AllowIPs    []string `json:"allow_ips"`
}

// GetGateIPPolicyFeed builds a bounded IP block/allow snapshot from the
// organization's manual IP policies for AegrailGate's opt-in feed puller.
func (h *Hub) GetGateIPPolicyFeed(ctx context.Context, orgSlug string, now time.Time) (GateIPPolicyFeed, error) {
	if err := h.requireInventory(); err != nil {
		return GateIPPolicyFeed{}, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	feed := GateIPPolicyFeed{
		Schema:      GateIPFeedSchema,
		GeneratedAt: now.UTC().Format(time.RFC3339),
		BlockIPs:    []string{},
		AllowIPs:    []string{},
	}
	lister, ok := h.traffic.(ports.TrafficIPPolicyLister)
	if !ok {
		return feed, nil
	}
	orgSlug = strings.TrimSpace(orgSlug)
	if orgSlug == "" {
		return GateIPPolicyFeed{}, errors.New("org is required")
	}
	org, err := h.resolveOrganization(ctx, orgSlug)
	if err != nil {
		return GateIPPolicyFeed{}, err
	}
	policies, err := lister.ListTrafficIPPolicies(ctx, org.ID, maxGateIPFeedEntries*2)
	if err != nil {
		return GateIPPolicyFeed{}, wrapStorageError(err)
	}
	for _, item := range policies {
		ip := strings.TrimSpace(item.IP)
		if ip == "" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(item.Policy)) {
		case "blocked":
			if len(feed.BlockIPs) < maxGateIPFeedEntries {
				feed.BlockIPs = append(feed.BlockIPs, ip)
			}
		case "trusted":
			if len(feed.AllowIPs) < maxGateIPFeedEntries {
				feed.AllowIPs = append(feed.AllowIPs, ip)
			}
		}
	}
	return feed, nil
}

// EvaluateWAFCorrelationEvents correlates AegrailGate waf.* events with file
// modification events in the same scope, escalating to a critical
// waf-bypass-to-file-change finding when a file change follows recent WAF hits.
func (h *Hub) EvaluateWAFCorrelationEvents(
	ctx context.Context,
	orgID, projectID, envID, appID domain.ID,
	orgSlug, projectSlug, envSlug, appSlug string,
	events []domain.IngestEvent,
) error {
	if h == nil || h.findings == nil || len(events) == 0 {
		return nil
	}
	var fileChanges []domain.IngestEvent
	var batchWAF []domain.IngestEvent
	for _, ev := range events {
		switch strings.TrimSpace(ev.EventType) {
		case "file.created", "file.modified":
			if isCodeLikeFileTarget(ev.Target) {
				fileChanges = append(fileChanges, ev)
			}
		case "waf.detected", "waf.blocked", "waf.lockout":
			batchWAF = append(batchWAF, ev)
		}
	}
	if len(fileChanges) == 0 {
		return nil
	}

	earliest := fileChanges[0].EventTime.UTC()
	for _, fc := range fileChanges[1:] {
		if fc.EventTime.UTC().Before(earliest) {
			earliest = fc.EventTime.UTC()
		}
	}
	if earliest.IsZero() {
		earliest = time.Now().UTC()
	}

	// Collect recent WAF events either from the same batch or the timeline store.
	type wafObs struct {
		time   time.Time
		typ    string
		ip     string
		route  string
		ruleID int
	}
	var recentWAF []wafObs
	for _, w := range batchWAF {
		rid, _ := payloadIntAny(w.Payload, "rule_id")
		recentWAF = append(recentWAF, wafObs{
			time:   w.EventTime.UTC(),
			typ:    w.EventType,
			ip:     payloadStringAny(w.Payload, "ip", ""),
			route:  payloadStringAny(w.Payload, "route", w.Target),
			ruleID: rid,
		})
	}
	if len(recentWAF) == 0 && h.ingest != nil {
		timelineWAF, err := h.listTimelineEventsByTypes(ctx, ListTimelineEventsInput{
			OrganizationSlug: orgSlug,
			ProjectSlug:      projectSlug,
			EnvironmentSlug:  envSlug,
			AppSlug:          appSlug,
			Since:            earliest.Add(-wafBypassWindow),
		}, []string{"waf.detected", "waf.blocked", "waf.lockout"}, 100)
		if err == nil {
			for _, w := range timelineWAF {
				rid, _ := payloadIntAny(w.Payload, "rule_id")
				recentWAF = append(recentWAF, wafObs{
					time:   w.EventTime.UTC(),
					typ:    w.EventType,
					ip:     payloadStringAny(w.Payload, "ip", ""),
					route:  payloadStringAny(w.Payload, "route", w.Target),
					ruleID: rid,
				})
			}
		}
	}
	if len(recentWAF) == 0 {
		return nil
	}

	var toSave []domain.HubFinding
	for _, fc := range fileChanges {
		ft := fc.EventTime.UTC()
		if ft.IsZero() {
			ft = time.Now().UTC()
		}
		var matched *wafObs
		for i := range recentWAF {
			w := &recentWAF[i]
			if !w.time.After(ft.Add(30*time.Second)) && ft.Sub(w.time) <= wafBypassWindow {
				matched = w
				break
			}
		}
		if matched == nil {
			continue
		}
		toSave = append(toSave, domain.HubFinding{
			OrganizationID: orgID,
			ProjectID:      projectID,
			EnvironmentID:  envID,
			AppID:          appID,
			RuleID:         "waf-bypass-to-file-change",
			RuleVersion:    ruleVersion("waf-bypass-to-file-change"),
			DedupeKey:      "waf-bypass-file-" + strings.TrimSpace(fc.Target) + "-" + ft.Format("2006010215"),
			Severity:       domain.SeverityCritical,
			Confidence:     domain.ConfidenceHigh,
			Title:          fmt.Sprintf("File modified shortly after WAF alert: %s", fc.Target),
			Summary:        fmt.Sprintf("Code file %s changed within %s of AegrailGate %s (rule %d, IP %s).", fc.Target, ft.Sub(matched.time).Round(time.Second), matched.typ, matched.ruleID, matched.ip),
			Description:    "A watched application file was created or modified immediately after an inbound WAF alert. Investigate for a WAF bypass, webshell drop, or unauthorized upload.",
			FirstEventAt:   matched.time,
			LastEventAt:    ft,
			Metadata: ruleMetadata("waf-bypass-to-file-change", map[string]any{
				"file_path":      fc.Target,
				"waf_event_type": matched.typ,
				"waf_rule_id":    matched.ruleID,
				"waf_ip":         matched.ip,
				"waf_route":      matched.route,
			}),
		})
	}
	if len(toSave) > 0 {
		if _, err := h.saveHubFindingsObserved(ctx, toSave, "waf-correlation"); err != nil {
			return wrapStorageError(err)
		}
	}
	return nil
}

func isCodeLikeFileTarget(target string) bool {
	lower := strings.ToLower(strings.TrimSpace(target))
	for _, ext := range []string{".php", ".phtml", ".phar", ".js", ".mjs", ".cjs", ".htaccess", ".user.ini", ".py", ".sh"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}
