package hub

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/rcooler/aegrail/hub/internal/domain"
	"github.com/rcooler/aegrail/hub/internal/ports"
)

func (h *Hub) listOpenHubFindingsByRule(ctx context.Context, envID domain.ID, ruleID string) ([]domain.HubFinding, error) {
	if h == nil || h.findings == nil {
		return nil, nil
	}
	if pageRepo, ok := h.findings.(ports.HubFindingPageRepository); ok {
		var (
			matched []domain.HubFinding
			after   *ports.HubFindingPageCursor
		)
		for range 20 {
			page, err := pageRepo.ListHubFindingsPage(ctx, envID, "", ports.HubFindingPageOptions{
				Limit:       500,
				Statuses:    []string{"open"},
				After:       after,
				SkipSummary: true,
			})
			if err != nil {
				return nil, err
			}
			for _, f := range page.Findings {
				if f.RuleID == ruleID {
					matched = append(matched, f)
				}
			}
			if !page.HasMore || len(page.Findings) == 0 {
				break
			}
			last := page.Findings[len(page.Findings)-1]
			after = &ports.HubFindingPageCursor{CreatedAt: last.CreatedAt, ID: last.ID}
		}
		return matched, nil
	}
	existing, err := h.findings.ListHubFindings(ctx, envID, "", 5000)
	if err != nil {
		return nil, err
	}
	var matched []domain.HubFinding
	for _, f := range existing {
		if f.RuleID == ruleID && (strings.TrimSpace(f.Status) == "" || f.Status == "open") {
			matched = append(matched, f)
		}
	}
	return matched, nil
}

func (h *Hub) listRecentHubFindingsByRule(ctx context.Context, envID domain.ID, ruleID string) ([]domain.HubFinding, error) {
	if h == nil || h.findings == nil {
		return nil, nil
	}
	if pageRepo, ok := h.findings.(ports.HubFindingPageRepository); ok {
		page, err := pageRepo.ListHubFindingsPage(ctx, envID, "", ports.HubFindingPageOptions{
			Limit:       500,
			SkipSummary: true,
		})
		if err != nil {
			return nil, err
		}
		var matched []domain.HubFinding
		for _, f := range page.Findings {
			if f.RuleID == ruleID {
				matched = append(matched, f)
			}
		}
		return matched, nil
	}
	existing, err := h.findings.ListHubFindings(ctx, envID, "", 5000)
	if err != nil {
		return nil, err
	}
	var matched []domain.HubFinding
	for _, f := range existing {
		if f.RuleID == ruleID {
			matched = append(matched, f)
		}
	}
	return matched, nil
}

func agentStaleFindingMatchesAgent(f domain.HubFinding, agentID string) bool {
	trimmed := strings.TrimSpace(agentID)
	if trimmed == "" {
		return false
	}
	if payloadStringAny(f.Metadata, "agent_id", "") == trimmed {
		return true
	}
	base := "agent-stale-" + trimmed
	return f.DedupeKey == base || strings.HasPrefix(f.DedupeKey, base+"-")
}

func coverageFindingMatchesSite(f domain.HubFinding, siteSlug string) bool {
	trimmed := strings.TrimSpace(siteSlug)
	if trimmed == "" {
		return false
	}
	if payloadStringAny(f.Metadata, "site_slug", "") == trimmed {
		return true
	}
	base := "collector-coverage-" + trimmed
	return f.DedupeKey == base || strings.HasPrefix(f.DedupeKey, base+"-")
}

type AgentLivenessResult struct {
	Checked      int
	Stale        int
	Raised       int
	AutoResolved int
}

type LivenessWorkerOptions struct {
	Interval   time.Duration
	StaleAfter time.Duration
	OnError    func(error)
}

// EvaluateAgentLiveness inspects active agents across the estate, opens
// deterministic agent-heartbeat-stale findings when a previously reporting
// agent exceeds staleAfter, and auto-resolves them once the agent reports again.
func (h *Hub) EvaluateAgentLiveness(ctx context.Context, now time.Time, staleAfter time.Duration) (AgentLivenessResult, error) {
	if h == nil || h.findings == nil {
		return AgentLivenessResult{}, nil
	}
	if err := h.requireInventory(); err != nil {
		return AgentLivenessResult{}, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	if staleAfter <= 0 {
		staleAfter = DefaultAgentStaleAfter
	}
	tree, err := h.ListInventoryScopeTree(ctx)
	if err != nil {
		return AgentLivenessResult{}, err
	}
	result := AgentLivenessResult{}
	cutoff := now.Add(-staleAfter)

	for _, orgScope := range tree.Organizations {
		for _, projScope := range orgScope.Projects {
			for _, envScope := range projScope.Environments {
				openStale, err := h.listOpenHubFindingsByRule(ctx, envScope.Environment.ID, "agent-heartbeat-stale")
				if err != nil {
					return result, wrapStorageError(err)
				}
				var primaryAppID domain.ID
				if len(envScope.Apps) > 0 {
					primaryAppID = envScope.Apps[0].App.ID
				}
				var toSave []domain.HubFinding
				for _, hostScope := range envScope.Hosts {
					for _, ag := range hostScope.Agents {
						if ag.LastSeenAt == nil || ag.LastSeenAt.IsZero() {
							continue
						}
						result.Checked++
						lastSeen := ag.LastSeenAt.UTC()
						// Key each outage by the agent's frozen last_seen timestamp so it
						// stays stable throughout one outage (preserving manual triage) and
						// creates a fresh open finding + notification on a subsequent outage.
						dedupeKey := "agent-stale-" + strings.TrimSpace(ag.AgentID) + "-" + lastSeen.Format("20060102T150405Z")
						if lastSeen.Before(cutoff) {
							result.Stale++
							age := now.Sub(lastSeen).Round(time.Second)
							toSave = append(toSave, domain.HubFinding{
								OrganizationID: orgScope.Organization.ID,
								ProjectID:      projScope.Project.ID,
								EnvironmentID:  envScope.Environment.ID,
								AppID:          primaryAppID,
								RuleID:         "agent-heartbeat-stale",
								RuleVersion:    ruleVersion("agent-heartbeat-stale"),
								DedupeKey:      dedupeKey,
								Severity:       domain.SeverityHigh,
								Confidence:     domain.ConfidenceHigh,
								Title:          fmt.Sprintf("Agent %s stopped reporting", ag.AgentID),
								Summary:        fmt.Sprintf("Agent %s on host %s has not reported for %s (threshold %s).", ag.AgentID, hostScope.Host.Slug, age, staleAfter),
								Description:    fmt.Sprintf("Last heartbeat from agent %s on host %s was at %s. Check the agent process, network connectivity, and local queue status.", ag.AgentID, hostScope.Host.Slug, lastSeen.Format(time.RFC3339)),
								FirstEventAt:   lastSeen,
								LastEventAt:    now,
								Metadata: ruleMetadata("agent-heartbeat-stale", map[string]any{
									"agent_id":           ag.AgentID,
									"host":               hostScope.Host.Slug,
									"last_seen_at":       lastSeen.Format(time.RFC3339),
									"stale_after":        staleAfter.String(),
									"seconds_since_seen": int64(age / time.Second),
								}),
							})
						} else {
							for _, openFinding := range openStale {
								if !agentStaleFindingMatchesAgent(openFinding, ag.AgentID) {
									continue
								}
								if _, err := h.findings.UpdateHubFindingStatus(ctx, openFinding.ID, envScope.Environment.ID, domain.HubFindingStatusUpdate{
									Status: "resolved",
									Reason: "agent_recovered",
									Note:   fmt.Sprintf("Agent %s resumed reporting at %s.", ag.AgentID, lastSeen.Format(time.RFC3339)),
									Actor:  "hub-liveness",
								}); err != nil {
									return result, wrapStorageError(err)
								}
								result.AutoResolved++
							}
						}
					}
				}
				if len(toSave) > 0 {
					saved, err := h.saveHubFindingsObserved(ctx, toSave, "liveness")
					if err != nil {
						return result, wrapStorageError(err)
					}
					result.Raised += len(saved)
				}
			}
		}
	}
	return result, nil
}

// EvaluateCollectorCoverageEvents inspects ingested agent.config.coverage
// events, raising a collector-coverage-degraded finding when a site reports
// degraded/error collector status and auto-resolving it once healthy again.
func (h *Hub) EvaluateCollectorCoverageEvents(ctx context.Context, orgID, projectID, envID, appID domain.ID, events []domain.IngestEvent) error {
	if h == nil || h.findings == nil || len(events) == 0 {
		return nil
	}
	var coverageEvents []domain.IngestEvent
	for _, ev := range events {
		if strings.TrimSpace(ev.EventType) == "agent.config.coverage" {
			coverageEvents = append(coverageEvents, ev)
		}
	}
	if len(coverageEvents) == 0 {
		return nil
	}
	openCoverage, err := h.listOpenHubFindingsByRule(ctx, envID, "collector-coverage-degraded")
	if err != nil {
		return wrapStorageError(err)
	}
	recentCoverage, err := h.listRecentHubFindingsByRule(ctx, envID, "collector-coverage-degraded")
	if err != nil {
		return wrapStorageError(err)
	}
	var toSave []domain.HubFinding
	for _, ev := range coverageEvents {
		site := payloadMap(ev.Payload, "site")
		coverage := payloadMap(ev.Payload, "coverage")
		siteSlug := firstNonEmpty(
			payloadStringAny(site, "slug", ""),
			ev.Labels["site_slug"],
			ev.Target,
			"default",
		)
		level := strings.ToLower(strings.TrimSpace(firstNonEmpty(
			payloadStringAny(coverage, "level", ""),
			ev.Labels["coverage_level"],
		)))
		warnings := payloadStringSlice(ev.Payload, "warnings")
		failedCollectors := payloadStringSlice(coverage, "failed_collectors")
		degraded := level == "degraded" || level == "error" || level == "none" || len(failedCollectors) > 0
		eventTime := ev.EventTime.UTC()
		if eventTime.IsZero() {
			eventTime = time.Now().UTC()
		}
		if degraded {
			dedupeKey := "collector-coverage-" + strings.TrimSpace(siteSlug)
			var latestForSite *domain.HubFinding
			for i := range recentCoverage {
				if recentCoverage[i].AppID != appID || !coverageFindingMatchesSite(recentCoverage[i], siteSlug) {
					continue
				}
				if latestForSite == nil || recentCoverage[i].LastEventAt.After(latestForSite.LastEventAt) ||
					(recentCoverage[i].LastEventAt.Equal(latestForSite.LastEventAt) && recentCoverage[i].CreatedAt.After(latestForSite.CreatedAt)) {
					latestForSite = &recentCoverage[i]
				}
			}
			if latestForSite != nil {
				if latestForSite.Status == "resolved" && latestForSite.StatusActor == "hub-liveness" {
					// Previous incident auto-resolved: start a fresh incident key so repeat degradation opens and notifies.
					dedupeKey = "collector-coverage-" + strings.TrimSpace(siteSlug) + "-" + eventTime.Format("20060102T150405Z")
				} else {
					// Preserve active open finding or manual operator triage on the current incident.
					dedupeKey = latestForSite.DedupeKey
				}
			}
			toSave = append(toSave, domain.HubFinding{
				OrganizationID: orgID,
				ProjectID:      projectID,
				EnvironmentID:  envID,
				AppID:          appID,
				RuleID:         "collector-coverage-degraded",
				RuleVersion:    ruleVersion("collector-coverage-degraded"),
				DedupeKey:      dedupeKey,
				Severity:       domain.SeverityMedium,
				Confidence:     domain.ConfidenceHigh,
				Title:          fmt.Sprintf("Collector coverage degraded for %s", siteSlug),
				Summary:        fmt.Sprintf("Agent coverage for %s reported level %q (%d warning(s), %d failed collector(s)).", siteSlug, level, len(warnings), len(failedCollectors)),
				Description:    "One or more configured collectors failed or dropped below expected coverage. Inspect the agent server config and host permissions.",
				FirstEventAt:   eventTime,
				LastEventAt:    eventTime,
				Metadata: ruleMetadata("collector-coverage-degraded", map[string]any{
					"site_slug":         siteSlug,
					"coverage_level":    level,
					"warnings":          warnings,
					"failed_collectors": failedCollectors,
				}),
			})
		} else {
			for _, openFinding := range openCoverage {
				if openFinding.AppID != appID || !coverageFindingMatchesSite(openFinding, siteSlug) {
					continue
				}
				if _, err := h.findings.UpdateHubFindingStatus(ctx, openFinding.ID, envID, domain.HubFindingStatusUpdate{
					Status: "resolved",
					Reason: "coverage_restored",
					Note:   fmt.Sprintf("Collector coverage for %s returned to %q.", siteSlug, level),
					Actor:  "hub-liveness",
				}); err != nil {
					return wrapStorageError(err)
				}
			}
		}
	}
	if len(toSave) > 0 {
		if _, err := h.saveHubFindingsObserved(ctx, toSave, "coverage"); err != nil {
			return wrapStorageError(err)
		}
	}
	return nil
}

func (h *Hub) StartLivenessWorker(ctx context.Context, options LivenessWorkerOptions) bool {
	if h == nil || h.findings == nil || h.inventory == nil {
		return false
	}
	interval := options.Interval
	if interval <= 0 {
		interval = 5 * time.Minute
	}
	staleAfter := options.StaleAfter
	if staleAfter <= 0 {
		staleAfter = DefaultAgentStaleAfter
	}
	h.workersWG.Add(1)
	go runHubWorker(ctx, "liveness", func(ctx context.Context) {
		defer h.workersWG.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				runCtx, cancel := context.WithTimeout(ctx, minDuration(interval, 2*time.Minute))
				_, err := h.EvaluateAgentLiveness(runCtx, time.Now().UTC(), staleAfter)
				cancel()
				if err != nil {
					if options.OnError != nil {
						options.OnError(err)
					} else if h.backgroundError != nil {
						h.backgroundError(err)
					}
				}
			}
		}
	})
	return true
}
