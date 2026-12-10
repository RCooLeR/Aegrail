package hub

import (
	"context"
	"strings"
	"time"

	"github.com/rcooler/aegrail/hub/internal/domain"
	"github.com/rcooler/aegrail/hub/internal/ports"
)

const DefaultAgentStaleAfter = 15 * time.Minute

type EstateSummary struct {
	GeneratedAt        time.Time          `json:"generated_at"`
	AgentStaleAfterSec int64              `json:"agent_stale_after_seconds"`
	TotalOrganizations int                `json:"total_organizations"`
	TotalProjects      int                `json:"total_projects"`
	TotalApps          int                `json:"total_apps"`
	TotalAgents        int                `json:"total_agents"`
	StaleAgents        int                `json:"stale_agents"`
	OpenFindings       int64              `json:"open_findings"`
	OpenSeverityCounts map[string]int64   `json:"open_severity_counts"`
	Apps               []EstateAppSummary `json:"apps"`
}

type EstateAppSummary struct {
	OrganizationSlug   string           `json:"org"`
	OrganizationName   string           `json:"org_name"`
	ProjectSlug        string           `json:"project"`
	ProjectName        string           `json:"project_name"`
	EnvironmentSlug    string           `json:"environment"`
	EnvironmentName    string           `json:"environment_name"`
	AppSlug            string           `json:"app"`
	AppName            string           `json:"app_name"`
	AppKind            string           `json:"app_kind"`
	OpenFindings       int64            `json:"open_findings"`
	OpenSeverityCounts map[string]int64 `json:"open_severity_counts"`
	AgentCount         int              `json:"agent_count"`
	StaleAgentCount    int              `json:"stale_agent_count"`
	LatestAgentSeenAt  *time.Time       `json:"latest_agent_seen_at,omitempty"`
}

// GetEstateSummary aggregates estate-wide health, open findings, and agent
// liveness across all inventory scopes in a single Hub call.
func (h *Hub) GetEstateSummary(ctx context.Context, now time.Time, staleAfter time.Duration) (EstateSummary, error) {
	if err := h.requireInventory(); err != nil {
		return EstateSummary{}, err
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
		return EstateSummary{}, err
	}
	summary := EstateSummary{
		GeneratedAt:        now,
		AgentStaleAfterSec: int64(staleAfter / time.Second),
		TotalOrganizations: len(tree.Organizations),
		OpenSeverityCounts: emptySeverityCounts(),
		Apps:               []EstateAppSummary{},
	}
	staleCutoff := now.Add(-staleAfter)

	for _, orgScope := range tree.Organizations {
		summary.TotalProjects += len(orgScope.Projects)
		for _, projScope := range orgScope.Projects {
			for _, envScope := range projScope.Environments {
				envAgents := 0
				envStale := 0
				var latestSeen *time.Time
				for _, hostScope := range envScope.Hosts {
					for _, ag := range hostScope.Agents {
						envAgents++
						summary.TotalAgents++
						if ag.LastSeenAt != nil && !ag.LastSeenAt.IsZero() {
							seen := ag.LastSeenAt.UTC()
							if latestSeen == nil || seen.After(*latestSeen) {
								t := seen
								latestSeen = &t
							}
							if seen.Before(staleCutoff) {
								envStale++
								summary.StaleAgents++
							}
						}
					}
				}
				for _, appScope := range envScope.Apps {
					summary.TotalApps++
					openCounts := emptySeverityCounts()
					var openTotal int64
					if h.findings != nil {
						openCounts, openTotal, err = h.countOpenFindingsBySeverity(ctx, envScope.Environment.ID, appScope.App.ID)
						if err != nil {
							return EstateSummary{}, wrapStorageError(err)
						}
					}
					summary.OpenFindings += openTotal
					for sev, count := range openCounts {
						summary.OpenSeverityCounts[sev] += count
					}
					summary.Apps = append(summary.Apps, EstateAppSummary{
						OrganizationSlug:   orgScope.Organization.Slug,
						OrganizationName:   orgScope.Organization.Name,
						ProjectSlug:        projScope.Project.Slug,
						ProjectName:        projScope.Project.Name,
						EnvironmentSlug:    envScope.Environment.Slug,
						EnvironmentName:    envScope.Environment.Name,
						AppSlug:            appScope.App.Slug,
						AppName:            appScope.App.Name,
						AppKind:            appScope.App.Kind,
						OpenFindings:       openTotal,
						OpenSeverityCounts: openCounts,
						AgentCount:         envAgents,
						StaleAgentCount:    envStale,
						LatestAgentSeenAt:  latestSeen,
					})
				}
			}
		}
	}
	return summary, nil
}

func (h *Hub) countOpenFindingsBySeverity(ctx context.Context, environmentID domain.ID, appID domain.ID) (map[string]int64, int64, error) {
	counts := emptySeverityCounts()
	if pageRepo, ok := h.findings.(ports.HubFindingPageRepository); ok {
		page, err := pageRepo.ListHubFindingsPage(ctx, environmentID, appID, ports.HubFindingPageOptions{Limit: 1})
		if err != nil {
			return nil, 0, err
		}
		if page.SummaryIncluded {
			var total int64
			for sev, count := range page.Summary.OpenSeverityCounts {
				key := strings.ToLower(strings.TrimSpace(sev))
				counts[key] += count
				total += count
			}
			return counts, total, nil
		}
	}
	findings, err := h.findings.ListHubFindings(ctx, environmentID, appID, 5000)
	if err != nil {
		return nil, 0, err
	}
	var total int64
	for _, f := range findings {
		if strings.TrimSpace(f.Status) != "" && f.Status != "open" {
			continue
		}
		sev := strings.ToLower(strings.TrimSpace(string(f.Severity)))
		if sev == "" {
			sev = "info"
		}
		counts[sev]++
		total++
	}
	return counts, total, nil
}

func emptySeverityCounts() map[string]int64 {
	return map[string]int64{
		"critical": 0,
		"high":     0,
		"medium":   0,
		"low":      0,
		"info":     0,
	}
}
