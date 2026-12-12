package hub

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/rcooler/aegrail/hub/internal/domain"
)

const (
	deploymentWindowPadding = 5 * time.Minute
	openDeploymentWindow    = 30 * time.Minute
)

func (h *Hub) applyDeploymentContextToFindings(ctx context.Context, environmentID domain.ID, scopeAppID domain.ID, findings []domain.HubFinding) ([]domain.HubFinding, error) {
	if len(findings) == 0 || h.inventory == nil {
		return findings, nil
	}
	deployments, err := h.inventory.ListDeploymentMarkers(ctx, environmentID, "")
	if err != nil {
		// Deployment data is optional investigation context. A marker-store
		// outage must not suppress otherwise valid findings or alerts.
		if h.backgroundError != nil {
			h.backgroundError(fmt.Errorf("load deployment context: %w", err))
		}
		return findings, nil
	}
	var (
		maintenanceWindows []domain.HubMaintenanceWindow
		scopeResolver      *findingScopeResolver
	)
	if h.operations != nil {
		if windows, mwErr := h.operations.ListHubMaintenanceWindows(ctx); mwErr == nil && len(windows) > 0 {
			maintenanceWindows = windows
			scopeResolver = h.newFindingScopeResolver(ctx)
		}
	}
	if len(deployments) == 0 && len(maintenanceWindows) == 0 {
		return findings, nil
	}

	enriched := make([]domain.HubFinding, len(findings))
	copy(enriched, findings)
	for index := range enriched {
		appID := enriched[index].AppID
		if appID == "" {
			appID = scopeAppID
		}
		if active := activeDeploymentMarkers(deployments, appID, enriched[index].FirstEventAt, enriched[index].LastEventAt); len(active) > 0 {
			enriched[index] = annotateFindingWithDeploymentContext(enriched[index], active)
		}
		if len(maintenanceWindows) > 0 {
			findingForScope := enriched[index]
			if findingForScope.EnvironmentID == "" {
				findingForScope.EnvironmentID = environmentID
			}
			if findingForScope.AppID == "" {
				findingForScope.AppID = appID
			}
			if windows := matchMaintenanceWindows(maintenanceWindows, findingForScope, scopeResolver.resolve(findingForScope)); len(windows) > 0 {
				meta := cloneAnyMap(enriched[index].Metadata)
				meta["maintenance_window"] = true
				meta["maintenance_window_label"] = windows[0].Label
				enriched[index].Metadata = meta
			}
		}
	}
	return enriched, nil
}

func activeDeploymentMarkers(deployments []domain.DeploymentMarker, appID domain.ID, firstEventAt time.Time, lastEventAt time.Time) []domain.DeploymentMarker {
	eventStart, eventEnd, ok := findingEventWindow(firstEventAt, lastEventAt)
	if !ok {
		return nil
	}

	active := make([]domain.DeploymentMarker, 0)
	for _, deployment := range deployments {
		if !deploymentAppliesToApp(deployment, appID) {
			continue
		}
		windowStart, windowEnd, ok := deploymentScoringWindow(deployment)
		if !ok {
			continue
		}
		if eventEnd.Before(windowStart) || eventStart.After(windowEnd) {
			continue
		}
		active = append(active, deployment)
	}
	slices.SortFunc(active, func(a domain.DeploymentMarker, b domain.DeploymentMarker) int {
		if a.StartedAt.Equal(b.StartedAt) {
			return strings.Compare(string(a.ID), string(b.ID))
		}
		if a.StartedAt.Before(b.StartedAt) {
			return -1
		}
		return 1
	})
	return active
}

func findingEventWindow(firstEventAt time.Time, lastEventAt time.Time) (time.Time, time.Time, bool) {
	if firstEventAt.IsZero() && lastEventAt.IsZero() {
		return time.Time{}, time.Time{}, false
	}
	if firstEventAt.IsZero() {
		firstEventAt = lastEventAt
	}
	if lastEventAt.IsZero() {
		lastEventAt = firstEventAt
	}
	if lastEventAt.Before(firstEventAt) {
		firstEventAt, lastEventAt = lastEventAt, firstEventAt
	}
	return firstEventAt.UTC(), lastEventAt.UTC(), true
}

func deploymentAppliesToApp(deployment domain.DeploymentMarker, appID domain.ID) bool {
	return deployment.AppID == "" || deployment.AppID == appID
}

func deploymentScoringWindow(deployment domain.DeploymentMarker) (time.Time, time.Time, bool) {
	if deployment.StartedAt.IsZero() {
		return time.Time{}, time.Time{}, false
	}
	start := deployment.StartedAt.UTC().Add(-deploymentWindowPadding)
	end := deployment.StartedAt.UTC().Add(openDeploymentWindow)
	if deployment.FinishedAt != nil && !deployment.FinishedAt.IsZero() {
		end = deployment.FinishedAt.UTC()
	}
	end = end.Add(deploymentWindowPadding)
	if end.Before(start) {
		end = start
	}
	return start, end, true
}

func annotateFindingWithDeploymentContext(finding domain.HubFinding, deployments []domain.DeploymentMarker) domain.HubFinding {
	metadata := cloneAnyMap(finding.Metadata)
	metadata["deployment_context"] = map[string]any{
		"active":                 true,
		"severity_adjusted":      false,
		"original_severity":      string(finding.Severity),
		"adjusted_severity":      string(finding.Severity),
		"window_padding_seconds": int(deploymentWindowPadding.Seconds()),
		"open_window_seconds":    int(openDeploymentWindow.Seconds()),
		"deployments":            deploymentMetadataRecords(deployments),
	}
	finding.Metadata = metadata
	return finding
}
func deploymentMetadataRecords(deployments []domain.DeploymentMarker) []map[string]any {
	records := make([]map[string]any, 0, len(deployments))
	for _, deployment := range deployments {
		record := map[string]any{
			"id":         string(deployment.ID),
			"app_id":     string(deployment.AppID),
			"version":    deployment.Version,
			"commit_sha": deployment.CommitSHA,
			"actor":      deployment.Actor,
			"started_at": deployment.StartedAt.UTC().Format(time.RFC3339Nano),
		}
		if deployment.FinishedAt != nil && !deployment.FinishedAt.IsZero() {
			record["finished_at"] = deployment.FinishedAt.UTC().Format(time.RFC3339Nano)
		} else {
			record["finished_at"] = nil
		}
		records = append(records, record)
	}
	return records
}
