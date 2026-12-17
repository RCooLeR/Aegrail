package hub

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/rcooler/aegrail/hub/internal/domain"
)

// EvaluateSurfaceAndInventoryEvents evaluates external attack-surface drift
// (TLS, security headers, DNS) and software version inventory change events.
func (h *Hub) EvaluateSurfaceAndInventoryEvents(ctx context.Context, orgID, projectID, envID, appID domain.ID, events []domain.IngestEvent) error {
	if h == nil || h.findings == nil || len(events) == 0 {
		return nil
	}
	var relevant []domain.IngestEvent
	for _, ev := range events {
		switch strings.TrimSpace(ev.EventType) {
		case "surface.tls.changed", "surface.headers.changed", "surface.dns.changed", "inventory.software.observed":
			relevant = append(relevant, ev)
		}
	}
	if len(relevant) == 0 {
		return nil
	}

	openTLSExpiring, err := h.listOpenHubFindingsByRule(ctx, envID, "surface-tls-expiring")
	if err != nil {
		return wrapStorageError(err)
	}
	recentTLSExpiring, err := h.listRecentHubFindingsByRule(ctx, envID, "surface-tls-expiring")
	if err != nil {
		return wrapStorageError(err)
	}

	var toSave []domain.HubFinding
	for _, ev := range relevant {
		ts := ev.EventTime.UTC()
		if ts.IsZero() {
			ts = time.Now().UTC()
		}
		target := strings.TrimSpace(firstNonEmpty(payloadStringAny(ev.Payload, "domain", ""), ev.Target, "site"))

		switch ev.EventType {
		case "surface.tls.changed":
			daysRemaining, hasDays := payloadIntAny(ev.Payload, "days_remaining")
			expiring := payloadBoolAny(ev.Payload, "expiring") || (hasDays && daysRemaining <= 14)
			changed := payloadBoolAny(ev.Payload, "changed")
			baseExpDedupe := "surface-tls-expiring-" + target
			certEpoch := strings.TrimSpace(firstNonEmpty(
				payloadStringAny(ev.Payload, "sha256_fingerprint", ""),
				payloadStringAny(ev.Payload, "not_after", ""),
			))
			expDedupe := baseExpDedupe
			if certEpoch != "" {
				expDedupe = baseExpDedupe + "-" + certEpoch
			} else {
				var latestForTarget *domain.HubFinding
				for i := range recentTLSExpiring {
					if recentTLSExpiring[i].AppID != appID || !tlsExpiringFindingMatchesTarget(recentTLSExpiring[i], target) {
						continue
					}
					if latestForTarget == nil || recentTLSExpiring[i].LastEventAt.After(latestForTarget.LastEventAt) {
						latestForTarget = &recentTLSExpiring[i]
					}
				}
				if latestForTarget != nil {
					if latestForTarget.Status == "resolved" && latestForTarget.StatusActor == "hub-surface" {
						expDedupe = baseExpDedupe + "-" + ts.Format("20060102T150405Z")
					} else {
						expDedupe = latestForTarget.DedupeKey
					}
				}
			}
			if expiring {
				sev := domain.SeverityMedium
				if daysRemaining <= 7 {
					sev = domain.SeverityHigh
				}
				toSave = append(toSave, domain.HubFinding{
					OrganizationID: orgID,
					ProjectID:      projectID,
					EnvironmentID:  envID,
					AppID:          appID,
					RuleID:         "surface-tls-expiring",
					RuleVersion:    ruleVersion("surface-tls-expiring"),
					DedupeKey:      expDedupe,
					Severity:       sev,
					Confidence:     domain.ConfidenceHigh,
					Title:          fmt.Sprintf("TLS certificate expiring soon for %s (%d day(s) left)", target, daysRemaining),
					Summary:        fmt.Sprintf("Certificate for %s expires on %s (%d day(s) remaining).", target, payloadStringAny(ev.Payload, "not_after", "unknown"), daysRemaining),
					Description:    "Renew the TLS certificate before expiration to avoid HTTPS outages and browser warnings.",
					FirstEventAt:   ts,
					LastEventAt:    ts,
					Metadata:       ruleMetadata("surface-tls-expiring", ev.Payload),
				})
			} else {
				for _, open := range openTLSExpiring {
					if open.AppID != appID || !tlsExpiringFindingMatchesTarget(open, target) {
						continue
					}
					if _, err := h.findings.UpdateHubFindingStatus(ctx, open.ID, envID, domain.HubFindingStatusUpdate{
						Status: "resolved",
						Reason: "tls_renewed",
						Note:   fmt.Sprintf("TLS certificate for %s now has %d day(s) remaining.", target, daysRemaining),
						Actor:  "hub-surface",
					}); err != nil {
						return wrapStorageError(err)
					}
				}
			}
			if changed {
				prevIssuer := payloadStringAny(ev.Payload, "previous_issuer", "")
				currIssuer := payloadStringAny(ev.Payload, "issuer", "")
				sev := domain.SeverityMedium
				if prevIssuer != "" && currIssuer != "" && prevIssuer != currIssuer {
					sev = domain.SeverityHigh
				}
				toSave = append(toSave, domain.HubFinding{
					OrganizationID: orgID,
					ProjectID:      projectID,
					EnvironmentID:  envID,
					AppID:          appID,
					RuleID:         "surface-tls-changed",
					RuleVersion:    ruleVersion("surface-tls-changed"),
					DedupeKey:      "surface-tls-changed-" + target + "-" + payloadStringAny(ev.Payload, "sha256_fingerprint", ts.Format("20060102")),
					Severity:       sev,
					Confidence:     domain.ConfidenceHigh,
					Title:          fmt.Sprintf("TLS certificate changed for %s", target),
					Summary:        fmt.Sprintf("Leaf TLS certificate changed for %s (issuer: %s).", target, currIssuer),
					Description:    "Verify whether this TLS certificate change corresponds to an expected renewal or reverse-proxy change.",
					FirstEventAt:   ts,
					LastEventAt:    ts,
					Metadata:       ruleMetadata("surface-tls-changed", ev.Payload),
				})
			}

		case "surface.headers.changed":
			removed := payloadStringSlice(ev.Payload, "removed_headers")
			modified := payloadStringSlice(ev.Payload, "modified_headers")
			sev := domain.SeverityMedium
			if slices.Contains(removed, "content-security-policy") || slices.Contains(removed, "strict-transport-security") {
				sev = domain.SeverityHigh
			}
			toSave = append(toSave, domain.HubFinding{
				OrganizationID: orgID,
				ProjectID:      projectID,
				EnvironmentID:  envID,
				AppID:          appID,
				RuleID:         "surface-security-header-drift",
				RuleVersion:    ruleVersion("surface-security-header-drift"),
				DedupeKey:      "surface-headers-" + target + "-" + ts.Format("20060102"),
				Severity:       sev,
				Confidence:     domain.ConfidenceHigh,
				Title:          fmt.Sprintf("HTTP security headers drifted for %s", target),
				Summary:        fmt.Sprintf("Security header changes detected on %s (removed: %d, modified: %d).", target, len(removed), len(modified)),
				Description:    "Inspect reverse proxy, CDN, or application header configuration for unexpected removals or policy weakenings.",
				FirstEventAt:   ts,
				LastEventAt:    ts,
				Metadata:       ruleMetadata("surface-security-header-drift", ev.Payload),
			})

		case "surface.dns.changed":
			changedRecords := payloadStringSlice(ev.Payload, "changed_records")
			if isCloudflareDNSRotation(ev.Payload, changedRecords) {
				continue
			}
			sev := domain.SeverityMedium
			for _, rec := range changedRecords {
				if rec == "A" || rec == "AAAA" || rec == "CNAME" || rec == "MX" {
					sev = domain.SeverityHigh
					break
				}
			}
			toSave = append(toSave, domain.HubFinding{
				OrganizationID: orgID,
				ProjectID:      projectID,
				EnvironmentID:  envID,
				AppID:          appID,
				RuleID:         "surface-dns-record-changed",
				RuleVersion:    ruleVersion("surface-dns-record-changed"),
				DedupeKey:      "surface-dns-" + target + "-" + strings.Join(changedRecords, ",") + "-" + ts.Format("20060102"),
				Severity:       sev,
				Confidence:     domain.ConfidenceHigh,
				Title:          fmt.Sprintf("DNS records changed for %s (%s)", target, strings.Join(changedRecords, ", ")),
				Summary:        fmt.Sprintf("DNS baseline changed for %s on record types: %s.", target, strings.Join(changedRecords, ", ")),
				Description:    "Confirm that this DNS change was authorized to rule out domain hijacking or mail/origin misdirection.",
				FirstEventAt:   ts,
				LastEventAt:    ts,
				Metadata:       ruleMetadata("surface-dns-record-changed", ev.Payload),
			})

		case "inventory.software.observed":
			rawChanges, _ := ev.Payload["changes"].([]any)
			if len(rawChanges) == 0 {
				continue
			}
			toSave = append(toSave, domain.HubFinding{
				OrganizationID: orgID,
				ProjectID:      projectID,
				EnvironmentID:  envID,
				AppID:          appID,
				RuleID:         "software-version-changed",
				RuleVersion:    ruleVersion("software-version-changed"),
				DedupeKey:      "software-version-" + target + "-" + ts.Format("20060102"),
				Severity:       domain.SeverityLow,
				Confidence:     domain.ConfidenceHigh,
				Title:          fmt.Sprintf("Software versions changed on %s (%d component(s))", target, len(rawChanges)),
				Summary:        fmt.Sprintf("Observed %d CMS/package version change(s) on %s.", len(rawChanges), target),
				Description:    "Review software inventory changes against expected deployments, plugin updates, or maintenance activity.",
				FirstEventAt:   ts,
				LastEventAt:    ts,
				Metadata:       ruleMetadata("software-version-changed", ev.Payload),
			})
		}
	}

	if len(toSave) > 0 {
		if _, err := h.saveHubFindingsObserved(ctx, toSave, "surface"); err != nil {
			return wrapStorageError(err)
		}
	}
	return nil
}

func payloadIntAny(payload map[string]any, key string) (int, bool) {
	if len(payload) == 0 {
		return 0, false
	}
	v, ok := payload[key]
	if !ok || v == nil {
		return 0, false
	}
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case float64:
		return int(n), true
	default:
		return 0, false
	}
}

func tlsExpiringFindingMatchesTarget(f domain.HubFinding, target string) bool {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(payloadStringAny(f.Metadata, "domain", "")), trimmed) {
		return true
	}
	base := "surface-tls-expiring-" + trimmed
	return f.DedupeKey == base || strings.HasPrefix(f.DedupeKey, base+"-")
}
