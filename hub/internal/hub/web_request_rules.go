package hub

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/rcooler/aegrail/hub/internal/domain"
)

const (
	webRequestSpikeWindow = 10 * time.Minute
	// A failing endpoint keeps failing for hours. Server-error spikes are
	// detected per 10-minute window but kept as one finding per path family
	// and UTC day, so later windows update it instead of opening new ones.
	webErrorRateDedupeWindow           = 24 * time.Hour
	webRequestVolumeThreshold          = 100
	webErrorRateThreshold              = 6
	webAdminPostVolumeThreshold        = 10
	webAdminPostDistinctRemoteMinCount = 3
)

type webRequestObservation struct {
	Event             domain.TimelineEvent
	Key               string
	RemoteFingerprint string
	RemoteAddress     string
	RemoteDisplay     string
	RemoteKnown       bool
	Method            string
	Path              string
	PathFamily        string
	Status            int
}

type webRequestRule struct {
	RuleID      string
	Title       string
	Severity    domain.Severity
	Confidence  domain.Confidence
	Summary     string
	DedupeGroup string
	WindowStart time.Time
	Events      []webRequestObservation
}

func buildWebRequestTrafficChains(events []domain.TimelineEvent, coveredWebEvents map[string]struct{}) []CorrelationChain {
	observations := webRequestObservations(events, coveredWebEvents)
	var chains []CorrelationChain
	seen := map[string]struct{}{}
	coveredTrafficEvents := map[string]struct{}{}

	for _, chain := range webErrorRateSpikeChains(observations, coveredTrafficEvents) {
		addCorrelationChain(&chains, seen, chain)
	}
	for _, chain := range webAdminPostVolumeSpikeChains(observations, coveredTrafficEvents) {
		addCorrelationChain(&chains, seen, chain)
	}
	for _, chain := range webRequestVolumeSpikeChains(observations, coveredTrafficEvents) {
		addCorrelationChain(&chains, seen, chain)
	}
	for _, chain := range webTorNetworkChains(observations, map[string]struct{}{}) {
		addCorrelationChain(&chains, seen, chain)
	}
	return chains
}

func webRequestObservations(events []domain.TimelineEvent, coveredWebEvents map[string]struct{}) []webRequestObservation {
	observations := make([]webRequestObservation, 0)
	for _, event := range events {
		if event.EventType != "log.access" {
			continue
		}
		if _, covered := coveredWebEvents[correlationEventKey(event)]; covered {
			continue
		}
		observation, ok := webRequestObservationFromEvent(event)
		if !ok {
			continue
		}
		observations = append(observations, observation)
	}
	return observations
}

func webRequestObservationFromEvent(event domain.TimelineEvent) (webRequestObservation, bool) {
	if isAegrailSelfMonitoringRequest(event.Payload) {
		return webRequestObservation{}, false
	}
	path := normalizedRequestPath(payloadStringAny(event.Payload, "path", event.Target))
	if path == "" {
		return webRequestObservation{}, false
	}
	method := strings.ToUpper(payloadStringAny(event.Payload, "method", ""))
	remoteFingerprint, remoteKnown := remoteAddressFingerprint(event.Payload)
	remoteAddress := webRequestRemoteAddress(event.Payload)
	remoteDisplay := remoteAddressDisplayLabel(event.Payload, remoteFingerprint)
	status := payloadInt(event.Payload, "status_code")
	return webRequestObservation{
		Event:             event,
		Key:               correlationEventKey(event),
		RemoteFingerprint: remoteFingerprint,
		RemoteAddress:     remoteAddress,
		RemoteDisplay:     remoteDisplay,
		RemoteKnown:       remoteKnown,
		Method:            method,
		Path:              path,
		PathFamily:        webRequestPathFamily(path),
		Status:            status,
	}, true
}

func isAegrailSelfMonitoringRequest(payload map[string]any) bool {
	userAgent := strings.ToLower(payloadStringAny(payload, "user_agent", ""))
	return strings.Contains(userAgent, "aegrailbot/") ||
		strings.Contains(userAgent, "aegrail bot")
}

func webRequestRemoteAddress(payload map[string]any) string {
	remote := payloadStringAny(payload, "remote_addr", "")
	if remote == "" {
		remote = payloadStringAny(payload, "client_ip", "")
	}
	if remote == "" {
		remote = payloadStringAny(payload, "real_ip", "")
	}
	return strings.TrimSpace(remote)
}

func isPrivateWebRequestRemote(remote string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(remote))
	if err != nil {
		addrPort, portErr := netip.ParseAddrPort(strings.TrimSpace(remote))
		if portErr != nil {
			return false
		}
		addr = addrPort.Addr()
	}
	return addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsUnspecified()
}

func webRequestVolumeSpikeChains(observations []webRequestObservation, covered map[string]struct{}) []CorrelationChain {
	return webRequestWindowChains(observations, covered, webRequestWindowRule{
		ruleID:     "web-request-volume-spike",
		title:      "Web request volume spike",
		threshold:  webRequestVolumeThreshold,
		severity:   domain.SeverityMedium,
		confidence: domain.ConfidenceMedium,
		match:      isWebRequestVolumeSpikeCandidate,
		groupKey: func(observation webRequestObservation) string {
			return observation.RemoteFingerprint + ":" + observation.PathFamily
		},
		summary: func(group []webRequestObservation) string {
			first := group[0]
			return fmt.Sprintf("%d request(s) from remote %s to %s within %s", len(group), first.RemoteDisplay, first.PathFamily, webRequestSpikeWindow)
		},
	})
}

func isWebRequestVolumeSpikeCandidate(observation webRequestObservation) bool {
	if !observation.RemoteKnown ||
		isPrivateWebRequestRemote(observation.RemoteAddress) ||
		isAdminRequestPath(observation.Path) ||
		isRoutinePublicPath(observation.Path, observation.PathFamily) {
		return false
	}
	// Normal successful public/API traffic is volume, not an issue. Keep this rule
	// for repeated denied/not-found/throttled traffic; 5xx spikes have their own rule.
	return observation.Status >= 400 && observation.Status < 500
}

func isRoutinePublicPath(path string, family string) bool {
	path = normalizedRequestPath(path)
	family = normalizedRequestPath(family)
	if path == "" {
		return true
	}
	if family == "/" || isLocalePathFamily(family) {
		return true
	}
	if isStaticAssetRequestPath(path) {
		return true
	}
	for _, prefix := range []string{
		"/api",
		"/wp-json",
		"/graphql",
		"/assets",
		"/asset",
		"/static",
		"/dist",
		"/build",
		"/media",
		"/images",
		"/image",
		"/img",
		"/css",
		"/js",
		"/fonts",
		"/font",
		"/uploads",
		"/upload",
		"/wp-content",
		"/favicon",
		"/robots.txt",
		"/sitemap",
		"/feed",
	} {
		if family == prefix || strings.HasPrefix(path, prefix+"/") || strings.HasPrefix(path, prefix+".") {
			return true
		}
	}
	return false
}

func isStaticAssetRequestPath(path string) bool {
	clean := normalizedRequestPath(path)
	clean, _, _ = strings.Cut(clean, "?")
	clean, _, _ = strings.Cut(clean, "#")
	for _, suffix := range []string{
		".avif", ".bmp", ".css", ".eot", ".gif", ".ico", ".jpeg", ".jpg",
		".js", ".map", ".mp3", ".mp4", ".ogg", ".otf", ".pdf", ".png",
		".svg", ".ttf", ".txt", ".wav", ".webm", ".webp", ".woff", ".woff2",
	} {
		if strings.HasSuffix(clean, suffix) {
			return true
		}
	}
	return false
}

func isLocalePathFamily(family string) bool {
	locale := strings.TrimPrefix(strings.TrimSpace(family), "/")
	if len(locale) == 2 {
		return locale[0] >= 'a' && locale[0] <= 'z' && locale[1] >= 'a' && locale[1] <= 'z'
	}
	if len(locale) == 5 && locale[2] == '-' {
		return locale[0] >= 'a' && locale[0] <= 'z' &&
			locale[1] >= 'a' && locale[1] <= 'z' &&
			locale[3] >= 'a' && locale[3] <= 'z' &&
			locale[4] >= 'a' && locale[4] <= 'z'
	}
	return false
}

func webErrorRateSpikeChains(observations []webRequestObservation, covered map[string]struct{}) []CorrelationChain {
	return webRequestWindowChains(observations, covered, webRequestWindowRule{
		ruleID:       "web-error-rate-spike",
		title:        "Web error rate spike",
		threshold:    webErrorRateThreshold,
		dedupeWindow: webErrorRateDedupeWindow,
		severity:     domain.SeverityMedium,
		confidence:   domain.ConfidenceHigh,
		match: func(observation webRequestObservation) bool {
			return observation.Status >= 500
		},
		groupKey: func(observation webRequestObservation) string {
			return observation.PathFamily
		},
		validate: func(group []webRequestObservation) bool {
			return !isSingleRemoteServiceUnavailableGroup(group)
		},
		summary: func(group []webRequestObservation) string {
			return fmt.Sprintf("%d server-error response(s) on %s within %s", len(group), group[0].PathFamily, webRequestSpikeWindow)
		},
	})
}

// isSingleRemoteServiceUnavailableGroup reports 503 answers sent to one client
// only. Rate limiters and security plugins refuse a single client with 503 and
// a fixed block page; an outage answers many clients.
func isSingleRemoteServiceUnavailableGroup(group []webRequestObservation) bool {
	if len(group) == 0 {
		return false
	}
	first := group[0]
	for _, observation := range group {
		if observation.Status != 503 ||
			!observation.RemoteKnown ||
			observation.RemoteFingerprint != first.RemoteFingerprint {
			return false
		}
	}
	return true
}

func webAdminPostVolumeSpikeChains(observations []webRequestObservation, covered map[string]struct{}) []CorrelationChain {
	return webRequestWindowChains(observations, covered, webRequestWindowRule{
		ruleID:     "web-admin-post-volume-spike",
		title:      "Distributed admin POST volume spike",
		threshold:  webAdminPostVolumeThreshold,
		severity:   domain.SeverityMedium,
		confidence: domain.ConfidenceHigh,
		match:      isAdminPostVolumeSpikeCandidate,
		groupKey: func(observation webRequestObservation) string {
			return observation.PathFamily
		},
		validate: func(group []webRequestObservation) bool {
			return countDistinctWebRequestRemotes(group) >= webAdminPostDistinctRemoteMinCount
		},
		summary: func(group []webRequestObservation) string {
			return fmt.Sprintf("%d admin POST request(s) from %d remote IP(s) to %s within %s", len(group), countDistinctWebRequestRemotes(group), group[0].PathFamily, webRequestSpikeWindow)
		},
	})
}

func isAdminPostVolumeSpikeCandidate(observation webRequestObservation) bool {
	if observation.Method != "POST" ||
		!observation.RemoteKnown ||
		isPrivateWebRequestRemote(observation.RemoteAddress) ||
		!isAdminRequestPath(observation.Path) {
		return false
	}
	return !isRoutineSuccessfulBackOfficePost(observation)
}

func isRoutineSuccessfulBackOfficePost(observation webRequestObservation) bool {
	if observation.Status < 200 || observation.Status >= 400 {
		return false
	}
	path := normalizedRequestPath(observation.Path)
	if path == "/wp-admin/admin-ajax.php" {
		return true
	}
	if isPrestashopHiddenAdminBackOfficePath(path) {
		return true
	}
	return false
}

func isPrestashopHiddenAdminBackOfficePath(path string) bool {
	path = normalizedRequestPath(path)
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) < 2 {
		return false
	}
	adminDir := parts[0]
	if !strings.HasPrefix(adminDir, "admin") || adminDir == "admin" || adminDir == "administrator" {
		return false
	}
	switch parts[1] {
	case "ajax.php", "index.php":
		return true
	default:
		return false
	}
}

type webRequestWindowRule struct {
	ruleID    string
	title     string
	threshold int
	// dedupeWindow, when set, keys the finding by a longer window than the
	// detection window; spikes inside it share one finding.
	dedupeWindow time.Duration
	severity     domain.Severity
	confidence   domain.Confidence
	match        func(webRequestObservation) bool
	groupKey     func(webRequestObservation) string
	validate     func([]webRequestObservation) bool
	summary      func([]webRequestObservation) string
}

func webRequestWindowChains(observations []webRequestObservation, covered map[string]struct{}, rule webRequestWindowRule) []CorrelationChain {
	var chains []CorrelationChain
	seenWindow := map[string]struct{}{}
	chainIndex := map[string]int{}
	chainGroups := map[string][]webRequestObservation{}
	for index, observation := range observations {
		if webRequestObservationCovered(observation, covered) || !rule.match(observation) {
			continue
		}
		windowStart := observation.Event.EventTime.Truncate(webRequestSpikeWindow)
		windowKey := rule.ruleID + ":" + rule.groupKey(observation) + ":" + windowStart.Format(time.RFC3339)
		if _, ok := seenWindow[windowKey]; ok {
			continue
		}
		until := observation.Event.EventTime.Add(webRequestSpikeWindow)
		group := []webRequestObservation{observation}
		for nextIndex := index + 1; nextIndex < len(observations); nextIndex++ {
			next := observations[nextIndex]
			if next.Event.EventTime.After(until) {
				break
			}
			if webRequestObservationCovered(next, covered) ||
				!rule.match(next) ||
				rule.groupKey(next) != rule.groupKey(observation) {
				continue
			}
			group = append(group, next)
			if len(group) >= rule.threshold {
				break
			}
		}
		if len(group) < rule.threshold {
			continue
		}
		if rule.validate != nil && !rule.validate(group) {
			continue
		}
		seenWindow[windowKey] = struct{}{}
		for _, item := range group {
			covered[item.Key] = struct{}{}
		}
		dedupeStart := windowStart
		if rule.dedupeWindow > 0 {
			dedupeStart = observation.Event.EventTime.UTC().Truncate(rule.dedupeWindow)
		}
		chain := buildWebRequestChain(webRequestRule{
			RuleID:      rule.ruleID,
			Title:       rule.title,
			Severity:    rule.severity,
			Confidence:  rule.confidence,
			Summary:     rule.summary(group),
			DedupeGroup: rule.groupKey(observation),
			WindowStart: dedupeStart,
			Events:      group,
		})
		if existing, ok := chainIndex[chain.ID]; ok {
			// Another spike window of the same dedupe window: keep its
			// evidence on the one finding.
			chainGroups[chain.ID] = append(chainGroups[chain.ID], group...)
			chains[existing].Events = append(chains[existing].Events, chain.Events...)
			slices.SortStableFunc(chains[existing].Events, func(a CorrelationEvent, b CorrelationEvent) int {
				return a.EventTime.Compare(b.EventTime)
			})
			chains[existing].Summary = rule.summary(chainGroups[chain.ID])
			continue
		}
		chainIndex[chain.ID] = len(chains)
		chainGroups[chain.ID] = append([]webRequestObservation(nil), group...)
		chains = append(chains, chain)
	}
	return chains
}

func webTorNetworkChains(observations []webRequestObservation, covered map[string]struct{}) []CorrelationChain {
	var chains []CorrelationChain
	seen := map[string]struct{}{}
	for _, observation := range observations {
		if webRequestObservationCovered(observation, covered) || !isTorMarkedRequest(observation.Event.Payload) {
			continue
		}
		ruleID := "web-tor-request-observed"
		title := "Tor network request observed"
		severity := domain.SeverityInfo
		confidence := domain.ConfidenceMedium
		if isAdminRequestPath(observation.Path) && isTorAdminInteraction(observation) {
			ruleID = "web-tor-admin-request"
			title = "Tor network request to admin path"
			severity = domain.SeverityMedium
			confidence = domain.ConfidenceHigh
		}
		windowKey := ruleID + ":" + observation.RemoteFingerprint + ":" + observation.PathFamily + ":" + observation.Event.EventTime.Truncate(webRequestSpikeWindow).Format(time.RFC3339)
		if _, ok := seen[windowKey]; ok {
			continue
		}
		seen[windowKey] = struct{}{}
		covered[observation.Key] = struct{}{}
		chains = append(chains, buildWebRequestChain(webRequestRule{
			RuleID:      ruleID,
			Title:       title,
			Severity:    severity,
			Confidence:  confidence,
			Summary:     fmt.Sprintf("Tor-marked request observed on %s from remote %s", observation.PathFamily, observation.RemoteDisplay),
			DedupeGroup: observation.RemoteFingerprint + ":" + observation.PathFamily,
			WindowStart: observation.Event.EventTime.Truncate(webRequestSpikeWindow),
			Events:      []webRequestObservation{observation},
		}))
	}
	return chains
}

// isTorAdminInteraction reports a Tor request that did something on an admin
// path: a write method, or a page the server actually served (2xx). A GET or
// HEAD that was redirected, denied or not found is a visit, recorded as a
// plain Tor request.
func isTorAdminInteraction(observation webRequestObservation) bool {
	switch observation.Method {
	case "GET", "HEAD", "OPTIONS":
		return observation.Status == 0 || (observation.Status >= 200 && observation.Status < 300)
	default:
		return true
	}
}

func buildWebRequestChain(rule webRequestRule) CorrelationChain {
	events := make([]CorrelationEvent, 0, len(rule.Events))
	for _, item := range rule.Events {
		events = append(events, CorrelationEvent{
			EventID:   item.Event.ID,
			EventTime: item.Event.EventTime,
			HostSlug:  item.Event.HostSlug,
			EventType: item.Event.EventType,
			Target:    fmt.Sprintf("%s %s %d", item.Method, item.Path, item.Status),
			Severity:  item.Event.Severity,
			Message:   item.Event.Message,
		})
	}
	return CorrelationChain{
		ID:         webRequestChainID(rule.RuleID, rule.DedupeGroup, rule.WindowStart),
		RuleID:     rule.RuleID,
		Title:      rule.Title,
		Severity:   rule.Severity,
		Confidence: rule.Confidence,
		Summary:    rule.Summary,
		Events:     events,
	}
}

func webRequestChainID(ruleID string, dedupeGroup string, windowStart time.Time) string {
	// A finding represents the logical rule/group/window, not the exact set of
	// events visible during one correlation pass. The event set grows while a
	// window is active; including event IDs here would create and notify a new
	// finding on every pass.
	parts := []string{
		ruleID,
		strings.TrimSpace(dedupeGroup),
		windowStart.UTC().Format(time.RFC3339),
	}
	return "web-request-" + sha256Short(strings.Join(parts, "\n"))
}

func webRequestPathFamily(path string) string {
	path = normalizedRequestPath(path)
	switch {
	case path == "":
		return "/"
	case path == "/wp-login.php":
		return "/wp-login.php"
	case strings.HasPrefix(path, "/wp-admin"):
		return "/wp-admin"
	case isAdminToolProbePath(path):
		return "/admin-tool"
	case isAdminRequestPath(path):
		return "/admin"
	case path == "/":
		return "/"
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(parts) == 0 || strings.TrimSpace(parts[0]) == "" {
		return "/"
	}
	return "/" + parts[0]
}

func countDistinctWebRequestRemotes(group []webRequestObservation) int {
	seen := map[string]struct{}{}
	for _, observation := range group {
		if !observation.RemoteKnown {
			continue
		}
		seen[observation.RemoteFingerprint] = struct{}{}
	}
	return len(seen)
}

func webRequestObservationCovered(observation webRequestObservation, covered map[string]struct{}) bool {
	_, ok := covered[observation.Key]
	return ok
}

func isTorMarkedRequest(payload map[string]any) bool {
	if payloadBool(payload, "remote_is_tor") || payloadBool(payload, "is_tor") {
		return true
	}
	for _, key := range []string{"remote_network", "client_network", "network", "remote_reputation", "ip_reputation"} {
		if torMarkerString(payloadStringAny(payload, key, "")) {
			return true
		}
	}
	for _, key := range []string{"remote_tags", "network_tags", "reputation_tags", "tags"} {
		if torMarkerList(payloadStringList(payload, key)) {
			return true
		}
	}
	return false
}

func torMarkerString(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	return value == "tor" ||
		value == "tor_exit" ||
		value == "tor-exit" ||
		strings.Contains(value, "tor exit") ||
		strings.Contains(value, "tor_exit") ||
		strings.Contains(value, "tor-exit")
}

func torMarkerList(values []string) bool {
	return slices.ContainsFunc(values, torMarkerString)
}

func payloadStringList(payload map[string]any, key string) []string {
	switch value := payload[key].(type) {
	case []string:
		return append([]string(nil), value...)
	case []any:
		values := make([]string, 0, len(value))
		for _, item := range value {
			text, ok := item.(string)
			if !ok {
				continue
			}
			values = append(values, text)
		}
		return values
	case string:
		if strings.TrimSpace(value) == "" {
			return nil
		}
		parts := strings.FieldsFunc(value, func(r rune) bool {
			return r == ',' || r == ';' || r == '|' || r == ' '
		})
		values := make([]string, 0, len(parts))
		for _, part := range parts {
			if strings.TrimSpace(part) != "" {
				values = append(values, part)
			}
		}
		return values
	default:
		return nil
	}
}
