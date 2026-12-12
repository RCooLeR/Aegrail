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
	Schema        string   `json:"schema"`
	GeneratedAt   string   `json:"generated_at"`
	BlockIPs      []string `json:"block_ips"`
	AllowIPs      []string `json:"allow_ips"`
	TotalBlockIPs int      `json:"total_block_ips,omitempty"`
	TotalAllowIPs int      `json:"total_allow_ips,omitempty"`
	Truncated     bool     `json:"truncated,omitempty"`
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
	queryLimit := maxGateIPFeedEntries*2 + 1
	policies, err := lister.ListTrafficIPPolicies(ctx, org.ID, queryLimit)
	if err != nil {
		return GateIPPolicyFeed{}, wrapStorageError(err)
	}
	if len(policies) >= queryLimit {
		feed.Truncated = true
	}
	for _, item := range policies {
		ip := strings.TrimSpace(item.IP)
		if ip == "" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(item.Policy)) {
		case "blocked":
			feed.TotalBlockIPs++
			if len(feed.BlockIPs) < maxGateIPFeedEntries {
				feed.BlockIPs = append(feed.BlockIPs, ip)
			} else {
				feed.Truncated = true
			}
		case "trusted":
			feed.TotalAllowIPs++
			if len(feed.AllowIPs) < maxGateIPFeedEntries {
				feed.AllowIPs = append(feed.AllowIPs, ip)
			} else {
				feed.Truncated = true
			}
		}
	}
	return feed, nil
}

// EvaluateWAFCorrelationEvents correlates AegrailGate waf.* events with file
// modification events in the same scope, escalating to a critical
// waf-bypass-to-file-change finding when a file change follows recent WAF hits,
// regardless of which batch arrives first.
func (h *Hub) EvaluateWAFCorrelationEvents(
	ctx context.Context,
	orgID, projectID, envID, appID domain.ID,
	orgSlug, projectSlug, envSlug, appSlug string,
	events []domain.IngestEvent,
) error {
	if h == nil || h.findings == nil || len(events) == 0 {
		return nil
	}
	type fileObs struct {
		id     domain.ID
		time   time.Time
		target string
	}
	type wafObs struct {
		id     domain.ID
		time   time.Time
		typ    string
		ip     string
		route  string
		ruleID int
	}

	var (
		fileChanges []fileObs
		wafEvents   []wafObs
		seenFileID  = map[domain.ID]struct{}{}
		seenWAFID   = map[domain.ID]struct{}{}
	)
	now := time.Now().UTC()
	normalizeTime := func(t time.Time) time.Time {
		if t.IsZero() {
			return now
		}
		return t.UTC()
	}

	for _, ev := range events {
		switch strings.TrimSpace(ev.EventType) {
		case "file.created", "file.modified":
			if isCodeLikeFileTarget(ev.Target) {
				if ev.ID != "" {
					seenFileID[ev.ID] = struct{}{}
				}
				fileChanges = append(fileChanges, fileObs{
					id:     ev.ID,
					time:   normalizeTime(ev.EventTime),
					target: ev.Target,
				})
			}
		case "waf.detected", "waf.blocked", "waf.lockout":
			rid, _ := payloadIntAny(ev.Payload, "rule_id")
			if ev.ID != "" {
				seenWAFID[ev.ID] = struct{}{}
			}
			wafEvents = append(wafEvents, wafObs{
				id:     ev.ID,
				time:   normalizeTime(ev.EventTime),
				typ:    ev.EventType,
				ip:     payloadStringAny(ev.Payload, "ip", ""),
				route:  payloadStringAny(ev.Payload, "route", ev.Target),
				ruleID: rid,
			})
		}
	}
	if len(fileChanges) == 0 && len(wafEvents) == 0 {
		return nil
	}

	const wafClockSkew = 30 * time.Second
	const lookupLimit = 500

	// When file changes arrive, also load stored WAF events in the bounded window.
	if len(fileChanges) > 0 && h.ingest != nil {
		earliest, latest := fileChanges[0].time, fileChanges[0].time
		for _, fc := range fileChanges[1:] {
			if fc.time.Before(earliest) {
				earliest = fc.time
			}
			if fc.time.After(latest) {
				latest = fc.time
			}
		}
		timelineWAF, err := h.listTimelineEventsByTypesInWindow(ctx, ListTimelineEventsInput{
			OrganizationSlug: orgSlug,
			ProjectSlug:      projectSlug,
			EnvironmentSlug:  envSlug,
			AppSlug:          appSlug,
			Since:            earliest.Add(-wafBypassWindow),
		}, latest.Add(wafClockSkew), []string{"waf.detected", "waf.blocked", "waf.lockout"}, lookupLimit)
		if err != nil {
			return fmt.Errorf("load recent waf events for correlation: %w", err)
		}
		for _, w := range timelineWAF {
			switch strings.TrimSpace(w.EventType) {
			case "waf.detected", "waf.blocked", "waf.lockout":
			default:
				continue
			}
			if w.ID != "" {
				if _, dup := seenWAFID[w.ID]; dup {
					continue
				}
				seenWAFID[w.ID] = struct{}{}
			}
			rid, _ := payloadIntAny(w.Payload, "rule_id")
			wafEvents = append(wafEvents, wafObs{
				id:     w.ID,
				time:   normalizeTime(w.EventTime),
				typ:    w.EventType,
				ip:     payloadStringAny(w.Payload, "ip", ""),
				route:  payloadStringAny(w.Payload, "route", w.Target),
				ruleID: rid,
			})
		}
	}

	// When WAF events arrive (possibly after file changes were already stored),
	// load stored code-file changes in the forward correlation window.
	if len(wafEvents) > 0 && h.ingest != nil {
		earliest, latest := wafEvents[0].time, wafEvents[0].time
		for _, w := range wafEvents[1:] {
			if w.time.Before(earliest) {
				earliest = w.time
			}
			if w.time.After(latest) {
				latest = w.time
			}
		}
		timelineFiles, err := h.listTimelineEventsByTypesInWindow(ctx, ListTimelineEventsInput{
			OrganizationSlug: orgSlug,
			ProjectSlug:      projectSlug,
			EnvironmentSlug:  envSlug,
			AppSlug:          appSlug,
			Since:            earliest.Add(-wafClockSkew),
		}, latest.Add(wafBypassWindow), []string{"file.created", "file.modified"}, lookupLimit)
		if err != nil {
			return fmt.Errorf("load recent file events for waf correlation: %w", err)
		}
		for _, fc := range timelineFiles {
			switch strings.TrimSpace(fc.EventType) {
			case "file.created", "file.modified":
			default:
				continue
			}
			if !isCodeLikeFileTarget(fc.Target) {
				continue
			}
			if fc.ID != "" {
				if _, dup := seenFileID[fc.ID]; dup {
					continue
				}
				seenFileID[fc.ID] = struct{}{}
			}
			fileChanges = append(fileChanges, fileObs{
				id:     fc.ID,
				time:   normalizeTime(fc.EventTime),
				target: fc.Target,
			})
		}
	}

	if len(fileChanges) == 0 || len(wafEvents) == 0 {
		return nil
	}

	var toSave []domain.HubFinding
	seenDedupe := map[string]struct{}{}
	for _, fc := range fileChanges {
		var matched *wafObs
		for i := range wafEvents {
			w := &wafEvents[i]
			if !w.time.After(fc.time.Add(wafClockSkew)) && fc.time.Sub(w.time) <= wafBypassWindow {
				if matched == nil || w.time.After(matched.time) {
					matched = w
				}
			}
		}
		if matched == nil {
			continue
		}
		dedupeKey := "waf-bypass-file-" + strings.TrimSpace(fc.target) + "-" + fc.time.Format("2006010215")
		if _, dup := seenDedupe[dedupeKey]; dup {
			continue
		}
		seenDedupe[dedupeKey] = struct{}{}

		var eventIDs []domain.ID
		if matched.id != "" {
			eventIDs = append(eventIDs, matched.id)
		}
		if fc.id != "" {
			eventIDs = append(eventIDs, fc.id)
		}
		toSave = append(toSave, domain.HubFinding{
			OrganizationID: orgID,
			ProjectID:      projectID,
			EnvironmentID:  envID,
			AppID:          appID,
			RuleID:         "waf-bypass-to-file-change",
			RuleVersion:    ruleVersion("waf-bypass-to-file-change"),
			DedupeKey:      dedupeKey,
			Severity:       domain.SeverityCritical,
			Confidence:     domain.ConfidenceHigh,
			Title:          fmt.Sprintf("File modified shortly after WAF alert: %s", fc.target),
			Summary:        fmt.Sprintf("Code file %s changed within %s of AegrailGate %s (rule %d, IP %s).", fc.target, fc.time.Sub(matched.time).Round(time.Second), matched.typ, matched.ruleID, matched.ip),
			Description:    "A watched application file was created or modified immediately after an inbound WAF alert. Investigate for a WAF bypass, webshell drop, or unauthorized upload.",
			EventIDs:       eventIDs,
			FirstEventAt:   matched.time,
			LastEventAt:    fc.time,
			Metadata: ruleMetadata("waf-bypass-to-file-change", map[string]any{
				"file_path":      fc.target,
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
