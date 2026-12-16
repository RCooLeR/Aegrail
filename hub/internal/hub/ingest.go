package hub

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"

	"github.com/rcooler/aegrail/hub/internal/domain"
	"github.com/rcooler/aegrail/hub/internal/ports"
	"github.com/rcooler/aegrail/hub/internal/redaction"
)

type IngestEventsInput struct {
	OrganizationSlug string
	ProjectSlug      string
	EnvironmentSlug  string
	AppSlug          string
	ServiceSlug      string
	HostSlug         string
	AgentID          string
	ExternalBatchID  string
	Source           string
	Signature        string
	Region           string
	Labels           map[string]string
	Events           []IngestEventInput
}

type IngestEventInput struct {
	EventTime time.Time
	Type      string
	Target    string
	Severity  string
	Message   string
	Region    string
	Labels    map[string]string
	Payload   map[string]any
}

type IngestEventsResult struct {
	Batch  domain.IngestBatch
	Events []domain.IngestEvent
	Reused bool
}

type autoCorrelationRunState struct {
	pending *CorrelateEventsInput
}

type autoBrowserDriftRunState struct {
	pending *AnalyzeBrowserScriptDriftInput
}

const (
	// MaxIngestEvents is enforced both by the streaming decoder and on direct calls.
	MaxIngestEvents       = 1000
	maxExpandedLabelBytes = 4 << 20
	maxIngestLabels       = 128
	maxIngestRegionBytes  = 256
	maxEventClockSkew     = 5 * time.Minute

	autoCorrelationLookback      = 30 * time.Minute
	autoCorrelationWindow        = 30 * time.Minute
	autoCorrelationLimit         = 5000
	autoCorrelationInlineTimeout = 45 * time.Second
)

func (h *Hub) IngestEvents(ctx context.Context, input IngestEventsInput) (IngestEventsResult, error) {
	if h.ingest == nil {
		return IngestEventsResult{}, fmt.Errorf("%w: ingest repository is not configured", ErrHubUnavailable)
	}
	if err := h.requireInventory(); err != nil {
		return IngestEventsResult{}, err
	}

	externalID := strings.TrimSpace(input.ExternalBatchID)
	if externalID == "" {
		return IngestEventsResult{}, errors.New("external batch id is required")
	}
	if err := validateIngestSize(input); err != nil {
		return IngestEventsResult{}, err
	}

	scope, err := h.resolveIngestScope(ctx, input)
	if err != nil {
		return IngestEventsResult{}, err
	}

	receivedAt := time.Now().UTC()
	batchLabels := cloneStringMap(input.Labels)
	events := make([]domain.IngestEvent, 0, len(input.Events))
	for _, eventInput := range input.Events {
		event, err := h.buildIngestEvent(eventInput, batchLabels, receivedAt)
		if err != nil {
			return IngestEventsResult{}, err
		}
		event.OrganizationID = scope.Organization.ID
		event.ProjectID = scope.Project.ID
		event.EnvironmentID = scope.Environment.ID
		event.AppID = scope.App.ID
		event.ServiceID = scope.Service.ID
		event.HostID = scope.Host.ID
		event.AgentID = scope.Agent.ID
		events = append(events, event)
	}

	bodyHash, err := hashEvents(events)
	if err != nil {
		return IngestEventsResult{}, err
	}
	batch := domain.IngestBatch{
		ExternalID:     externalID,
		OrganizationID: scope.Organization.ID,
		ProjectID:      scope.Project.ID,
		EnvironmentID:  scope.Environment.ID,
		AppID:          scope.App.ID,
		ServiceID:      scope.Service.ID,
		HostID:         scope.Host.ID,
		AgentID:        scope.Agent.ID,
		Source:         strings.TrimSpace(input.Source),
		BodySHA256:     bodyHash,
		Signature:      strings.TrimSpace(input.Signature),
		Status:         "accepted",
		EventCount:     len(events),
		ReceivedAt:     receivedAt,
		Metadata: map[string]any{
			"labels": batchLabels,
		},
	}

	savedBatch, savedEvents, created, err := h.ingest.SaveIngestBatch(ctx, batch, events)
	if err != nil {
		return IngestEventsResult{}, wrapStorageError(err)
	}
	if created {
		if err := h.autoCorrelateIngestEvents(context.Background(), scope.Organization.Slug, scope.Project.Slug, scope.Environment.Slug, scope.App.Slug, savedEvents); err != nil {
			if h.backgroundError != nil {
				h.backgroundError(err)
			}
			if h.jobs != nil {
				h.enqueueAutoCorrelation(ctx, scope.Organization.Slug, scope.Project.Slug, scope.Environment.Slug, scope.App.Slug, savedEvents)
			}
		}
		if err := h.autoAnalyzeBrowserDriftIngestEvents(context.Background(), scope.Organization.Slug, scope.Project.Slug, scope.Environment.Slug, scope.App.Slug, savedEvents); err != nil {
			if h.backgroundError != nil {
				h.backgroundError(err)
			}
		}
		if err := h.EvaluateCollectorCoverageEvents(context.Background(), scope.Organization.ID, scope.Project.ID, scope.Environment.ID, scope.App.ID, savedEvents); err != nil {
			if h.backgroundError != nil {
				h.backgroundError(err)
			}
		}
		if err := h.EvaluateSurfaceAndInventoryEvents(context.Background(), scope.Organization.ID, scope.Project.ID, scope.Environment.ID, scope.App.ID, savedEvents); err != nil {
			if h.backgroundError != nil {
				h.backgroundError(err)
			}
		}
		if err := h.EvaluateWAFCorrelationEvents(context.Background(), scope.Organization.ID, scope.Project.ID, scope.Environment.ID, scope.App.ID, scope.Organization.Slug, scope.Project.Slug, scope.Environment.Slug, scope.App.Slug, savedEvents); err != nil {
			if h.backgroundError != nil {
				h.backgroundError(err)
			}
			if h.jobs != nil {
				h.enqueueAutoCorrelation(ctx, scope.Organization.Slug, scope.Project.Slug, scope.Environment.Slug, scope.App.Slug, savedEvents)
			}
		}
		h.publishStreamEvent(StreamEvent{
			Type:        "ingest.accepted",
			Org:         scope.Organization.Slug,
			Project:     scope.Project.Slug,
			Environment: scope.Environment.Slug,
			App:         scope.App.Slug,
		})
	}
	return IngestEventsResult{
		Batch:  savedBatch,
		Events: savedEvents,
		Reused: !created,
	}, nil
}

// Shared labels are copied, hashed and persisted for every event. Count their
// JSON size before merging, including overhead for many short keys.
func validateIngestSize(input IngestEventsInput) error {
	if len(input.Events) == 0 {
		return errors.New("at least one event is required")
	}
	if len(input.Events) > MaxIngestEvents {
		return fmt.Errorf("batch exceeds %d events", MaxIngestEvents)
	}
	if len(input.Labels) > maxIngestLabels || len(input.Region) > maxIngestRegionBytes {
		return errors.New("batch labels or region exceed ingest limits")
	}
	labels, err := json.Marshal(input.Labels)
	if err != nil {
		return err
	}
	if len(labels) > maxExpandedLabelBytes/len(input.Events) {
		return errors.New("expanded batch labels exceed ingest limit")
	}
	for _, event := range input.Events {
		if len(event.Labels) > maxIngestLabels || len(event.Region) > maxIngestRegionBytes {
			return errors.New("event labels or region exceed ingest limits")
		}
	}
	return nil
}

func (h *Hub) resolveIngestScope(ctx context.Context, input IngestEventsInput) (ports.InventoryIngestScopePath, error) {
	orgSlug := strings.TrimSpace(input.OrganizationSlug)
	projectSlug := strings.TrimSpace(input.ProjectSlug)
	environmentSlug := strings.TrimSpace(input.EnvironmentSlug)
	hostSlug := strings.TrimSpace(input.HostSlug)
	agentID := strings.TrimSpace(input.AgentID)
	appSlug := strings.TrimSpace(input.AppSlug)
	serviceSlug := strings.TrimSpace(input.ServiceSlug)

	if scopeRepository, ok := h.inventory.(ports.InventoryIngestScopeRepository); ok {
		scope, found, err := scopeRepository.GetInventoryIngestScope(ctx, orgSlug, projectSlug, environmentSlug, hostSlug, agentID, appSlug, serviceSlug)
		if err != nil {
			return ports.InventoryIngestScopePath{}, wrapStorageError(err)
		}
		if found {
			return scope, nil
		}
	}

	org, err := h.resolveOrganization(ctx, orgSlug)
	if err != nil {
		return ports.InventoryIngestScopePath{}, err
	}
	project, err := h.resolveProjectPath(ctx, orgSlug, projectSlug)
	if err != nil {
		return ports.InventoryIngestScopePath{}, err
	}
	environment, err := h.resolveEnvironmentPath(ctx, orgSlug, projectSlug, environmentSlug)
	if err != nil {
		return ports.InventoryIngestScopePath{}, err
	}
	host, hostErr := h.resolveHostPath(ctx, orgSlug, projectSlug, environmentSlug, hostSlug)
	var agent domain.Agent
	if hostErr == nil {
		agent, err = h.resolveAgent(ctx, host.ID, agentID)
	}
	if hostErr != nil || err != nil {
		// Allow an explicitly org-scoped shared edge agent registered on a host
		// in the same organization to ingest into any project/environment of
		// that organization.
		orgHost, orgAgent, ok, orgErr := h.resolveOrgScopedAgent(ctx, org.ID, hostSlug, agentID)
		if orgErr != nil {
			return ports.InventoryIngestScopePath{}, orgErr
		}
		if !ok {
			if hostErr != nil {
				return ports.InventoryIngestScopePath{}, hostErr
			}
			return ports.InventoryIngestScopePath{}, err
		}
		host = orgHost
		agent = orgAgent
	}

	var app domain.MonitoredApp
	if appSlug != "" {
		app, err = h.resolveAppPath(ctx, orgSlug, projectSlug, environmentSlug, appSlug)
		if err != nil {
			return ports.InventoryIngestScopePath{}, err
		}
	}

	var service domain.Service
	if serviceSlug != "" {
		service, err = h.resolveServicePath(ctx, orgSlug, projectSlug, environmentSlug, appSlug, serviceSlug)
		if err != nil {
			return ports.InventoryIngestScopePath{}, err
		}
	}

	return ports.InventoryIngestScopePath{
		Organization: org,
		Project:      project,
		Environment:  environment,
		Host:         host,
		Agent:        agent,
		App:          app,
		Service:      service,
	}, nil
}

func (h *Hub) resolveOrgScopedAgent(ctx context.Context, organizationID domain.ID, hostSlug string, agentID string) (domain.Host, domain.Agent, bool, error) {
	if strings.TrimSpace(agentID) == "" || strings.TrimSpace(hostSlug) == "" {
		return domain.Host{}, domain.Agent{}, false, nil
	}
	agent, ok, err := h.inventory.FindAgentByAgentID(ctx, agentID)
	if err != nil {
		return domain.Host{}, domain.Agent{}, false, wrapStorageError(err)
	}
	if !ok || !agent.OrgScope {
		return domain.Host{}, domain.Agent{}, false, nil
	}
	tree, err := h.ListInventoryScopeTree(ctx)
	if err != nil {
		return domain.Host{}, domain.Agent{}, false, err
	}
	for _, orgScope := range tree.Organizations {
		if orgScope.Organization.ID != organizationID {
			continue
		}
		for _, projScope := range orgScope.Projects {
			for _, envScope := range projScope.Environments {
				for _, hostScope := range envScope.Hosts {
					if hostScope.Host.ID == agent.HostID && hostScope.Host.Slug == hostSlug {
						return hostScope.Host, agent, true, nil
					}
				}
			}
		}
	}
	return domain.Host{}, domain.Agent{}, false, nil
}

func (h *Hub) enqueueAutoCorrelation(ctx context.Context, organizationSlug string, projectSlug string, environmentSlug string, appSlug string, events []domain.IngestEvent) bool {
	if h.jobs == nil || h.findings == nil || len(events) == 0 || !shouldAutoCorrelateIngestEvents(events) {
		return false
	}
	queuedAt := time.Now().UTC()
	since := earliestIngestEventTime(events)
	if since.IsZero() {
		since = queuedAt
	}
	payload, err := json.Marshal(ingestCorrelationJob{
		Schema:           ingestCorrelationJobSchema,
		OrganizationSlug: organizationSlug,
		ProjectSlug:      projectSlug,
		EnvironmentSlug:  environmentSlug,
		AppSlug:          appSlug,
		Since:            since.Add(-autoCorrelationLookback).UTC(),
		Window:           autoCorrelationWindow,
		Limit:            autoCorrelationLimit,
		QueuedAt:         queuedAt,
		TriggerEventIDs:  ingestEventIDs(events),
	})
	if err != nil {
		return false
	}
	if err := h.jobs.Enqueue(ctx, ingestCorrelationQueueName, payload); err != nil {
		if h.backgroundError != nil {
			h.backgroundError(err)
		}
		return false
	}
	return true
}

func (h *Hub) autoCorrelateIngestEvents(ctx context.Context, organizationSlug string, projectSlug string, environmentSlug string, appSlug string, events []domain.IngestEvent) error {
	if h.findings == nil || len(events) == 0 || !shouldAutoCorrelateIngestEvents(events) {
		return nil
	}
	since := earliestIngestEventTime(events)
	if since.IsZero() {
		since = time.Now().UTC()
	}
	return h.runAutoCorrelationSingleFlight(ctx, CorrelateEventsInput{
		OrganizationSlug: organizationSlug,
		ProjectSlug:      projectSlug,
		EnvironmentSlug:  environmentSlug,
		AppSlug:          appSlug,
		Since:            since.Add(-autoCorrelationLookback),
		Window:           autoCorrelationWindow,
		Limit:            autoCorrelationLimit,
		SaveFindings:     true,
		TriggerEventIDs:  ingestEventIDs(events),
	}, autoCorrelationInlineTimeout)
}

func shouldAutoCorrelateIngestEvents(events []domain.IngestEvent) bool {
	for _, event := range events {
		eventType := strings.ToLower(strings.TrimSpace(event.EventType))
		if strings.HasPrefix(eventType, "db.") ||
			isFileMutationEventType(eventType) ||
			eventType == "log.php_error" ||
			(eventType == "log.access" && isIngestLogAccessCorrelationCandidate(event)) {
			return true
		}
	}
	return false
}

func (h *Hub) autoAnalyzeBrowserDriftIngestEvents(ctx context.Context, organizationSlug string, projectSlug string, environmentSlug string, appSlug string, events []domain.IngestEvent) error {
	if h.findings == nil || strings.TrimSpace(appSlug) == "" || len(events) == 0 {
		return nil
	}
	observeSince, ok := earliestBrowserDriftEventTime(events)
	if !ok {
		return nil
	}
	return h.runAutoBrowserDriftSingleFlight(ctx, AnalyzeBrowserScriptDriftInput{
		OrganizationSlug: organizationSlug,
		ProjectSlug:      projectSlug,
		EnvironmentSlug:  environmentSlug,
		AppSlug:          appSlug,
		ObserveSince:     observeSince,
		SaveFindings:     true,
	}, autoCorrelationInlineTimeout)
}

func earliestBrowserDriftEventTime(events []domain.IngestEvent) (time.Time, bool) {
	var earliest time.Time
	found := false
	for _, event := range events {
		eventType := strings.ToLower(strings.TrimSpace(event.EventType))
		if eventType != "browser.script.observed" && eventType != "browser.tag_manager.detected" {
			continue
		}
		found = true
		if event.EventTime.IsZero() {
			continue
		}
		if earliest.IsZero() || event.EventTime.Before(earliest) {
			earliest = event.EventTime.UTC()
		}
	}
	if !found {
		return time.Time{}, false
	}
	if earliest.IsZero() {
		earliest = time.Now().UTC()
	}
	return earliest, true
}

func (h *Hub) runAutoBrowserDriftSingleFlight(ctx context.Context, input AnalyzeBrowserScriptDriftInput, timeout time.Duration) error {
	scopeKey := autoCorrelationScopeKey(input.OrganizationSlug, input.ProjectSlug, input.EnvironmentSlug, input.AppSlug)
	if !h.beginAutoBrowserDriftRun(scopeKey, input) {
		return nil
	}
	current := input
	for {
		runCtx := ctx
		cancel := func() {}
		if timeout > 0 {
			if _, hasDeadline := runCtx.Deadline(); !hasDeadline {
				runCtx, cancel = context.WithTimeout(runCtx, timeout)
			}
		}
		_, runErr := h.AnalyzeBrowserScriptDrift(runCtx, current)
		cancel()

		next, rerun := h.completeAutoBrowserDriftRun(scopeKey)
		if !rerun {
			return runErr
		}
		if runErr != nil {
			if h.backgroundError != nil {
				h.backgroundError(runErr)
			}
			next = mergeAutoBrowserDriftInputs(current, next)
		}
		current = next
	}
}

func (h *Hub) beginAutoBrowserDriftRun(scopeKey string, input AnalyzeBrowserScriptDriftInput) bool {
	if h == nil {
		return false
	}
	h.browserDriftRunMu.Lock()
	defer h.browserDriftRunMu.Unlock()
	if h.browserDriftRuns == nil {
		h.browserDriftRuns = map[string]*autoBrowserDriftRunState{}
	}
	if state, running := h.browserDriftRuns[scopeKey]; running {
		pending := input
		if state.pending != nil {
			pending = mergeAutoBrowserDriftInputs(*state.pending, input)
		}
		state.pending = &pending
		return false
	}
	h.browserDriftRuns[scopeKey] = &autoBrowserDriftRunState{}
	return true
}

func (h *Hub) completeAutoBrowserDriftRun(scopeKey string) (AnalyzeBrowserScriptDriftInput, bool) {
	if h == nil {
		return AnalyzeBrowserScriptDriftInput{}, false
	}
	h.browserDriftRunMu.Lock()
	defer h.browserDriftRunMu.Unlock()
	state := h.browserDriftRuns[scopeKey]
	if state == nil {
		return AnalyzeBrowserScriptDriftInput{}, false
	}
	if state.pending == nil {
		delete(h.browserDriftRuns, scopeKey)
		return AnalyzeBrowserScriptDriftInput{}, false
	}
	next := *state.pending
	state.pending = nil
	return next, true
}

func mergeAutoBrowserDriftInputs(current AnalyzeBrowserScriptDriftInput, incoming AnalyzeBrowserScriptDriftInput) AnalyzeBrowserScriptDriftInput {
	if current.ObserveSince.IsZero() || (!incoming.ObserveSince.IsZero() && incoming.ObserveSince.Before(current.ObserveSince)) {
		current.ObserveSince = incoming.ObserveSince
	}
	if current.BaselineSince.IsZero() || (!incoming.BaselineSince.IsZero() && incoming.BaselineSince.Before(current.BaselineSince)) {
		current.BaselineSince = incoming.BaselineSince
	}
	if incoming.Limit > current.Limit {
		current.Limit = incoming.Limit
	}
	current.SaveFindings = current.SaveFindings || incoming.SaveFindings
	return current
}

func (h *Hub) runAutoCorrelationSingleFlight(ctx context.Context, input CorrelateEventsInput, timeout time.Duration) error {
	scopeKey := autoCorrelationScopeKey(input.OrganizationSlug, input.ProjectSlug, input.EnvironmentSlug, input.AppSlug)
	if !h.beginAutoCorrelationRun(scopeKey, input) {
		return nil
	}

	current := input
	for {
		runCtx := ctx
		cancel := func() {}
		if timeout > 0 {
			if _, hasDeadline := runCtx.Deadline(); !hasDeadline {
				runCtx, cancel = context.WithTimeout(runCtx, timeout)
			}
		}
		_, runErr := h.CorrelateEvents(runCtx, current)
		cancel()

		next, rerun := h.completeAutoCorrelationRun(scopeKey)
		if !rerun {
			return runErr
		}
		if runErr != nil {
			if h.backgroundError != nil {
				h.backgroundError(runErr)
			}
			// Carry failed trigger events forward into the coalesced rerun so
			// a transient failure in run 1 never drops its triggering events.
			next = mergeAutoCorrelationInputs(current, next)
		}
		current = next
	}
}

func (h *Hub) beginAutoCorrelationRun(scopeKey string, input CorrelateEventsInput) bool {
	if h == nil {
		return false
	}
	h.correlationRunMu.Lock()
	defer h.correlationRunMu.Unlock()
	if h.correlationRuns == nil {
		h.correlationRuns = map[string]*autoCorrelationRunState{}
	}
	if state, running := h.correlationRuns[scopeKey]; running {
		pending := input
		if state.pending != nil {
			pending = mergeAutoCorrelationInputs(*state.pending, input)
		}
		state.pending = &pending
		return false
	}
	h.correlationRuns[scopeKey] = &autoCorrelationRunState{}
	return true
}

func (h *Hub) completeAutoCorrelationRun(scopeKey string) (CorrelateEventsInput, bool) {
	if h == nil {
		return CorrelateEventsInput{}, false
	}
	h.correlationRunMu.Lock()
	defer h.correlationRunMu.Unlock()
	state := h.correlationRuns[scopeKey]
	if state == nil {
		return CorrelateEventsInput{}, false
	}
	if state.pending == nil {
		delete(h.correlationRuns, scopeKey)
		return CorrelateEventsInput{}, false
	}
	next := *state.pending
	state.pending = nil
	return next, true
}

func mergeAutoCorrelationInputs(current CorrelateEventsInput, incoming CorrelateEventsInput) CorrelateEventsInput {
	if current.Since.IsZero() || (!incoming.Since.IsZero() && incoming.Since.Before(current.Since)) {
		current.Since = incoming.Since
	}
	if incoming.Window > current.Window {
		current.Window = incoming.Window
	}
	if incoming.Limit > current.Limit {
		current.Limit = incoming.Limit
	}
	current.SaveFindings = current.SaveFindings || incoming.SaveFindings
	current.TriggerEventIDs = mergeTriggerEventIDs(current.TriggerEventIDs, incoming.TriggerEventIDs)
	return current
}

func mergeTriggerEventIDs(current []domain.ID, incoming []domain.ID) []domain.ID {
	if current == nil || incoming == nil {
		return nil
	}
	merged := make([]domain.ID, 0, len(current)+len(incoming))
	seen := make(map[domain.ID]struct{}, len(current)+len(incoming))
	for _, eventIDs := range [][]domain.ID{current, incoming} {
		for _, eventID := range eventIDs {
			if eventID == "" {
				continue
			}
			if _, ok := seen[eventID]; ok {
				continue
			}
			seen[eventID] = struct{}{}
			merged = append(merged, eventID)
		}
	}
	return merged
}

func autoCorrelationScopeKey(organizationSlug string, projectSlug string, environmentSlug string, appSlug string) string {
	return strings.Join([]string{
		strings.TrimSpace(organizationSlug),
		strings.TrimSpace(projectSlug),
		strings.TrimSpace(environmentSlug),
		strings.TrimSpace(appSlug),
	}, "\x00")
}

func isIngestLogAccessCorrelationCandidate(event domain.IngestEvent) bool {
	status := payloadInt(event.Payload, "status_code")
	method := strings.ToUpper(strings.TrimSpace(payloadStringAny(event.Payload, "method", "")))
	path := strings.ToLower(payloadStringAny(event.Payload, "path", event.Target))
	remoteNetwork := strings.ToLower(payloadStringAny(event.Payload, "remote_network", ""))
	if remoteNetwork == "tor_exit" || payloadBoolAny(event.Payload, "remote_is_tor") {
		return true
	}
	if isRoutineLocalizedRestAPIAccess(path, method, status, event.Payload) {
		return false
	}
	if status >= 400 {
		return true
	}
	if isAdminLikePath(path) {
		return true
	}
	return method == "POST" && (strings.Contains(path, "login") || strings.Contains(path, "password") || strings.Contains(path, "reset"))
}

func payloadBoolAny(payload map[string]any, key string) bool {
	switch value := payload[key].(type) {
	case bool:
		return value
	case string:
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "true", "1", "yes":
			return true
		default:
			return false
		}
	default:
		return false
	}
}

func isFileMutationEventType(eventType string) bool {
	switch strings.ToLower(strings.TrimSpace(eventType)) {
	case "file.created", "file.modified", "file.deleted":
		return true
	default:
		return false
	}
}

func earliestIngestEventTime(events []domain.IngestEvent) time.Time {
	var earliest time.Time
	for _, event := range events {
		if event.EventTime.IsZero() {
			continue
		}
		if earliest.IsZero() || event.EventTime.Before(earliest) {
			earliest = event.EventTime
		}
	}
	return earliest
}

func ingestEventIDs(events []domain.IngestEvent) []domain.ID {
	eventIDs := make([]domain.ID, 0, len(events))
	for _, event := range events {
		if event.ID != "" {
			eventIDs = append(eventIDs, event.ID)
		}
	}
	return eventIDs
}

func (h *Hub) ListIngestBatches(ctx context.Context, organizationSlug string, projectSlug string, environmentSlug string, limit int) ([]domain.IngestBatch, error) {
	if h.ingest == nil {
		return nil, errors.New("ingest repository is not configured")
	}
	environment, err := h.resolveEnvironmentPath(ctx, organizationSlug, projectSlug, environmentSlug)
	if err != nil {
		return nil, err
	}
	return h.ingest.ListIngestBatches(ctx, environment.ID, limit)
}

func (h *Hub) buildIngestEvent(input IngestEventInput, batchLabels map[string]string, receivedAt time.Time) (domain.IngestEvent, error) {
	eventType := strings.TrimSpace(input.Type)
	if eventType == "" {
		return domain.IngestEvent{}, errors.New("event type is required")
	}
	severity, err := normalizeSeverity(input.Severity)
	if err != nil {
		return domain.IngestEvent{}, err
	}
	eventTime := input.EventTime
	if eventTime.IsZero() {
		eventTime = receivedAt
	} else if eventTime.After(receivedAt.Add(maxEventClockSkew)) {
		return domain.IngestEvent{}, errors.New("event time is more than five minutes ahead of the Hub")
	}
	labels := cloneStringMap(batchLabels)
	for key, value := range input.Labels {
		key = strings.TrimSpace(key)
		if key != "" {
			labels[key] = strings.TrimSpace(value)
		}
	}
	payload := input.Payload
	if payload == nil {
		payload = map[string]any{}
	}
	// Older Agents can send the raw request more than once. Redact before
	// hashing, projecting traffic or making the event available to rules.
	if strings.HasPrefix(eventType, "log.") || eventType == "traffic.request" {
		payload = maps.Clone(payload)
		input.Message = redaction.RedactResetPaths(input.Message)
		input.Target = redaction.RedactResetPaths(input.Target)
		for key, value := range payload {
			if text, ok := value.(string); ok {
				payload[key] = redaction.RedactResetPaths(text)
			}
		}
	}
	region := strings.TrimSpace(input.Region)
	return domain.IngestEvent{
		EventTime:  eventTime.UTC(),
		ReceivedAt: receivedAt,
		EventType:  eventType,
		Target:     strings.TrimSpace(input.Target),
		Severity:   severity,
		Message:    strings.TrimSpace(input.Message),
		Region:     region,
		Labels:     labels,
		Payload:    payload,
	}, nil
}

func (h *Hub) resolveServicePath(ctx context.Context, organizationSlug string, projectSlug string, environmentSlug string, appSlug string, serviceSlug string) (domain.Service, error) {
	app, err := h.resolveAppPath(ctx, organizationSlug, projectSlug, environmentSlug, appSlug)
	if err != nil {
		return domain.Service{}, err
	}
	slug, err := domain.NormalizeSlug("service", serviceSlug)
	if err != nil {
		return domain.Service{}, err
	}
	service, ok, err := h.inventory.FindServiceBySlug(ctx, app.ID, slug)
	if err != nil {
		return domain.Service{}, wrapStorageError(err)
	}
	if !ok {
		return domain.Service{}, fmt.Errorf("%w: service %q does not exist in app %q", ErrHubNotFound, slug, app.Slug)
	}
	return service, nil
}

func (h *Hub) resolveAgent(ctx context.Context, hostID domain.ID, agentID string) (domain.Agent, error) {
	agentID = strings.TrimSpace(agentID)
	if agentID == "" {
		return domain.Agent{}, errors.New("agent id is required")
	}
	agent, ok, err := h.inventory.FindAgentByAgentID(ctx, agentID)
	if err != nil {
		return domain.Agent{}, wrapStorageError(err)
	}
	if !ok {
		return domain.Agent{}, fmt.Errorf("%w: agent %q does not exist", ErrHubNotFound, agentID)
	}
	if agent.HostID != hostID {
		return domain.Agent{}, fmt.Errorf("agent %q is not registered to the selected host", agentID)
	}
	return agent, nil
}

func normalizeSeverity(value string) (domain.Severity, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return domain.SeverityInfo, nil
	}
	severity := domain.Severity(value)
	switch severity {
	case domain.SeverityInfo, domain.SeverityLow, domain.SeverityMedium, domain.SeverityHigh, domain.SeverityCritical:
		return severity, nil
	default:
		return "", fmt.Errorf("severity %q is not supported", value)
	}
}

func cloneStringMap(values map[string]string) map[string]string {
	clone := make(map[string]string, len(values))
	for key, value := range values {
		key = strings.TrimSpace(key)
		if key != "" {
			clone[key] = strings.TrimSpace(value)
		}
	}
	return clone
}

func hashEvents(events []domain.IngestEvent) (string, error) {
	bytes, err := json.Marshal(events)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(bytes)
	return hex.EncodeToString(sum[:]), nil
}
