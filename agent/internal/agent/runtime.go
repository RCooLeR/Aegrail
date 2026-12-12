package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/rcooler/aegrail/agent/internal/domain"
	"github.com/rcooler/aegrail/agent/internal/fsutil"
	"github.com/rcooler/aegrail/agent/internal/wire"
)

const (
	ConfigSchema             = "aegrail.agent.config.v1"
	QueueSchema              = "aegrail.agent.queue.v1"
	queueCleanupMinInterval  = 5 * time.Minute
	defaultDiscardedRetention = 7 * 24 * time.Hour
)

type Runtime struct {
	Config          Config
	client          *http.Client
	now             func() time.Time
	torExitCache    torExitRuntimeCache
	cleanupMu       sync.Mutex
	lastSentCleanup time.Time
}

type Config struct {
	ConfigPath      string
	QueueDir        string
	HubTimeout      time.Duration
	SentRetention   time.Duration
	MaxPendingFiles int
	Identity        *Identity
}

type Identity struct {
	Schema        string            `json:"schema"`
	HubURL        string            `json:"hub_url"`
	HubProtocol   string            `json:"hub_protocol,omitempty"`
	HubPublicKey  string            `json:"hub_public_key,omitempty"`
	NodeSecret    string            `json:"node_secret,omitempty"`
	NodeSecretEnv string            `json:"node_secret_env,omitempty"`
	QueueDir      string            `json:"queue_dir"`
	Org           string            `json:"org"`
	Project       string            `json:"project"`
	Environment   string            `json:"environment"`
	App           string            `json:"app,omitempty"`
	Service       string            `json:"service,omitempty"`
	Host          string            `json:"host"`
	AgentID       string            `json:"agent_id"`
	Region        string            `json:"region,omitempty"`
	Labels        map[string]string `json:"labels,omitempty"`
	InstalledAt   time.Time         `json:"installed_at"`
}

func (i Identity) UsesWireProtocol() bool {
	return strings.TrimSpace(i.HubProtocol) == "" || strings.TrimSpace(i.HubProtocol) == "aegrail-wire-v1"
}

type EnqueueEventInput struct {
	BatchID     string
	EventTime   time.Time
	Project     string
	Environment string
	App         string
	Service     string
	Type        string
	Target      string
	Severity    string
	Message     string
	Region      string
	Labels      map[string]string
	Payload     map[string]any
}

type EnqueueEventsInput struct {
	BatchID     string
	Project     string
	Environment string
	App         string
	Service     string
	Source      string
	Region      string
	Labels      map[string]string
	Events      []EnqueueEventInput
}

type QueuedBatch struct {
	Schema      string            `json:"schema"`
	QueuedAt    time.Time         `json:"queued_at"`
	Org         string            `json:"org"`
	Project     string            `json:"project"`
	Environment string            `json:"environment"`
	App         string            `json:"app,omitempty"`
	Service     string            `json:"service,omitempty"`
	Host        string            `json:"host"`
	AgentID     string            `json:"agent_id"`
	BatchID     string            `json:"batch_id"`
	Source      string            `json:"source"`
	Region      string            `json:"region,omitempty"`
	Labels      map[string]string `json:"labels,omitempty"`
	Events      []QueuedEvent     `json:"events"`
}

type QueuedEvent struct {
	Time     time.Time         `json:"time"`
	Type     string            `json:"type"`
	Target   string            `json:"target,omitempty"`
	Severity string            `json:"severity,omitempty"`
	Message  string            `json:"message,omitempty"`
	Region   string            `json:"region,omitempty"`
	Labels   map[string]string `json:"labels,omitempty"`
	Payload  map[string]any    `json:"payload,omitempty"`
}

type QueueStatus struct {
	ConfigPath string
	QueueDir   string
	Installed  bool
	Pending    int
	Sent       int
	Failed     int
	Discarded  int
}

type SendResult struct {
	PendingBefore int
	Sent          int
	Failed        int
	PendingAfter  int
	Errors        []string
}

type DiscardPendingResult struct {
	PendingBefore int
	Discarded     int
	PendingAfter  int
	DiscardDir    string
	Errors        []string
}

type FailedBatchInfo struct {
	File      string
	BatchID   string
	AgentID   string
	Events    int
	QueuedAt  time.Time
	SizeBytes int64
	ParseErr  string
}

type RetryFailedResult struct {
	FailedBefore int
	Requeued     int
	FailedAfter  int
	PendingAfter int
	Errors       []string
}

func NewRuntime(config Config) *Runtime {
	if config.Identity != nil && strings.TrimSpace(config.Identity.QueueDir) != "" {
		config.QueueDir = config.Identity.QueueDir
	}
	if strings.TrimSpace(config.ConfigPath) == "" {
		config.ConfigPath = ".aegrail/agent.json"
	}
	if strings.TrimSpace(config.QueueDir) == "" {
		config.QueueDir = ".aegrail/queue"
	}
	hubTimeout := config.HubTimeout
	if hubTimeout <= 0 {
		hubTimeout = 60 * time.Second
	}
	config.HubTimeout = hubTimeout
	return &Runtime{
		Config: config,
		client: &http.Client{Timeout: hubTimeout},
		now:    time.Now,
	}
}

func (r *Runtime) Install(_ context.Context, identity Identity) (Identity, error) {
	identity.Schema = ConfigSchema
	identity.HubURL = strings.TrimSpace(identity.HubURL)
	identity.HubProtocol = strings.TrimSpace(identity.HubProtocol)
	identity.HubPublicKey = strings.TrimSpace(identity.HubPublicKey)
	identity.NodeSecret = strings.TrimSpace(identity.NodeSecret)
	identity.NodeSecretEnv = strings.TrimSpace(identity.NodeSecretEnv)
	identity.QueueDir = strings.TrimSpace(identity.QueueDir)
	if identity.QueueDir == "" {
		identity.QueueDir = r.Config.QueueDir
	}
	identity.Org = strings.TrimSpace(identity.Org)
	identity.Project = strings.TrimSpace(identity.Project)
	identity.Environment = strings.TrimSpace(identity.Environment)
	identity.App = strings.TrimSpace(identity.App)
	identity.Service = strings.TrimSpace(identity.Service)
	identity.Host = strings.TrimSpace(identity.Host)
	identity.AgentID = strings.TrimSpace(identity.AgentID)
	identity.Region = strings.TrimSpace(identity.Region)
	identity.Labels = cloneStringMap(identity.Labels)
	identity.InstalledAt = r.now().UTC()
	if err := validateIdentity(identity); err != nil {
		return Identity{}, err
	}
	if err := ensureQueueDirs(identity.QueueDir); err != nil {
		return Identity{}, err
	}
	if err := os.MkdirAll(filepath.Dir(r.Config.ConfigPath), 0o700); err != nil {
		return Identity{}, err
	}
	content, err := json.MarshalIndent(identity, "", "  ")
	if err != nil {
		return Identity{}, err
	}
	if err := fsutil.WriteFileAtomicSync(r.Config.ConfigPath, append(content, '\n'), 0o600); err != nil {
		return Identity{}, err
	}
	return identity, nil
}

func (r *Runtime) LoadIdentity(_ context.Context) (Identity, error) {
	if r.Config.Identity != nil {
		identity := *r.Config.Identity
		identity.Labels = cloneStringMap(identity.Labels)
		if strings.TrimSpace(identity.QueueDir) == "" {
			identity.QueueDir = r.Config.QueueDir
		}
		if err := validateIdentity(identity); err != nil {
			return Identity{}, err
		}
		return identity, nil
	}
	content, err := os.ReadFile(r.Config.ConfigPath)
	if err != nil {
		return Identity{}, err
	}
	var identity Identity
	if err := json.Unmarshal(content, &identity); err != nil {
		return Identity{}, err
	}
	if strings.TrimSpace(identity.QueueDir) == "" {
		identity.QueueDir = r.Config.QueueDir
	}
	if err := validateIdentity(identity); err != nil {
		return Identity{}, err
	}
	return identity, nil
}

func (r *Runtime) Status(ctx context.Context) (QueueStatus, error) {
	status := QueueStatus{
		ConfigPath: r.Config.ConfigPath,
		QueueDir:   r.Config.QueueDir,
	}
	identity, err := r.LoadIdentity(ctx)
	if err == nil {
		status.Installed = true
		status.QueueDir = identity.QueueDir
	} else if !errors.Is(err, os.ErrNotExist) {
		return QueueStatus{}, err
	}
	status.Pending = countQueueFiles(filepath.Join(status.QueueDir, "pending"))
	status.Sent = countQueueFiles(filepath.Join(status.QueueDir, "sent"))
	status.Failed = countQueueFiles(filepath.Join(status.QueueDir, "failed"))
	status.Discarded = countQueueFiles(filepath.Join(status.QueueDir, "discarded"))
	return status, nil
}

func (r *Runtime) EnqueueEvent(ctx context.Context, input EnqueueEventInput) (QueuedBatch, string, error) {
	return r.EnqueueEvents(ctx, EnqueueEventsInput{
		BatchID:     input.BatchID,
		Project:     input.Project,
		Environment: input.Environment,
		App:         input.App,
		Service:     input.Service,
		Region:      input.Region,
		Labels:      input.Labels,
		Events:      []EnqueueEventInput{input},
	})
}

func (r *Runtime) EnqueueEvents(ctx context.Context, input EnqueueEventsInput) (QueuedBatch, string, error) {
	identity, err := r.LoadIdentity(ctx)
	if err != nil {
		return QueuedBatch{}, "", err
	}
	if err := ensureQueueDirs(identity.QueueDir); err != nil {
		return QueuedBatch{}, "", err
	}
	batchID := strings.TrimSpace(input.BatchID)
	if batchID == "" {
		batchID = newBatchID(r.now)
	}
	region := strings.TrimSpace(input.Region)
	if region == "" {
		region = identity.Region
	}
	app := strings.TrimSpace(input.App)
	if app == "" {
		app = identity.App
	}
	service := strings.TrimSpace(input.Service)
	if service == "" {
		service = identity.Service
	}
	labels := cloneStringMap(identity.Labels)
	for key, value := range input.Labels {
		key = strings.TrimSpace(key)
		if key != "" {
			labels[key] = strings.TrimSpace(value)
		}
	}
	if len(input.Events) == 0 {
		return QueuedBatch{}, "", errors.New("at least one event is required")
	}
	source := strings.TrimSpace(input.Source)
	if source == "" {
		source = "agent-queue"
	}
	events := make([]QueuedEvent, 0, len(input.Events))
	for _, eventInput := range input.Events {
		eventType := strings.TrimSpace(eventInput.Type)
		if eventType == "" {
			return QueuedBatch{}, "", errors.New("event type is required")
		}
		severity := strings.TrimSpace(eventInput.Severity)
		if severity == "" {
			severity = string(domain.SeverityInfo)
		}
		eventTime := eventInput.EventTime
		if eventTime.IsZero() {
			eventTime = r.now().UTC()
		}
		payload := eventInput.Payload
		if payload == nil {
			payload = map[string]any{}
		}
		events = append(events, QueuedEvent{
			Time:     eventTime.UTC(),
			Type:     eventType,
			Target:   strings.TrimSpace(eventInput.Target),
			Severity: severity,
			Message:  strings.TrimSpace(eventInput.Message),
			Region:   region,
			Labels:   cloneStringMap(eventInput.Labels),
			Payload:  payload,
		})
	}
	project := firstNonEmptyString(input.Project, identity.Project)
	environment := firstNonEmptyString(input.Environment, identity.Environment)
	batch := QueuedBatch{
		Schema:      QueueSchema,
		QueuedAt:    r.now().UTC(),
		Org:         identity.Org,
		Project:     project,
		Environment: environment,
		App:         app,
		Service:     service,
		Host:        identity.Host,
		AgentID:     identity.AgentID,
		BatchID:     batchID,
		Source:      source,
		Region:      region,
		Labels:      labels,
		Events:      events,
	}
	content, err := json.MarshalIndent(batch, "", "  ")
	if err != nil {
		return QueuedBatch{}, "", err
	}
	path := filepath.Join(identity.QueueDir, "pending", safeFilename(batchID)+".json")
	if existingBytes, readErr := os.ReadFile(path); readErr == nil {
		if queuedBatchMatchesDestinationAndEvents(existingBytes, batch) {
			return batch, path, nil
		}
		// Distinct destination or content collided on the same batchID: disambiguate
		// deterministically from the serialized body so neither batch is silently dropped.
		sum := sha256.Sum256(content)
		batchID = batchID + "-" + hex.EncodeToString(sum[:])[:12]
		batch.BatchID = batchID
		content, err = json.MarshalIndent(batch, "", "  ")
		if err != nil {
			return QueuedBatch{}, "", err
		}
		path = filepath.Join(identity.QueueDir, "pending", safeFilename(batchID)+".json")
		if _, statErr := os.Stat(path); statErr == nil {
			return batch, path, nil
		}
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return QueuedBatch{}, "", readErr
	}
	if err := enforcePendingQueueLimit(identity.QueueDir, r.Config.MaxPendingFiles, 1); err != nil {
		return QueuedBatch{}, "", err
	}
	if err := fsutil.WriteFileAtomicSync(path, append(content, '\n'), 0o600); err != nil {
		if errors.Is(err, os.ErrExist) {
			return batch, path, nil
		}
		return QueuedBatch{}, "", err
	}
	return batch, path, nil
}

func queuedBatchMatchesDestinationAndEvents(existingBytes []byte, incoming QueuedBatch) bool {
	var existing QueuedBatch
	if err := json.Unmarshal(existingBytes, &existing); err != nil {
		return false
	}
	if existing.Org != incoming.Org ||
		existing.Project != incoming.Project ||
		existing.Environment != incoming.Environment ||
		existing.App != incoming.App ||
		existing.Service != incoming.Service ||
		existing.Source != incoming.Source ||
		len(existing.Events) != len(incoming.Events) {
		return false
	}
	for i := range existing.Events {
		if existing.Events[i].Type != incoming.Events[i].Type ||
			existing.Events[i].Target != incoming.Events[i].Target {
			return false
		}
	}
	return true
}

func enforcePendingQueueLimit(queueDir string, maxFiles int, incoming int) error {
	if maxFiles <= 0 || incoming <= 0 {
		return nil
	}
	pendingDir := filepath.Join(queueDir, "pending")
	entries, err := os.ReadDir(pendingDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	// Fast path: count .json files without stat or sort when under cap.
	jsonCount := 0
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".json") {
			jsonCount++
		}
	}
	if jsonCount+incoming <= maxFiles {
		return nil
	}
	type pendingEntry struct {
		path    string
		modTime time.Time
	}
	files := make([]pendingEntry, 0, jsonCount)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		fullPath := filepath.Join(pendingDir, entry.Name())
		var modTime time.Time
		if info, infoErr := entry.Info(); infoErr == nil {
			modTime = info.ModTime()
		}
		files = append(files, pendingEntry{path: fullPath, modTime: modTime})
	}
	// Evict genuinely oldest batches first instead of lexicographical filename order.
	sort.Slice(files, func(i, j int) bool {
		if !files[i].modTime.Equal(files[j].modTime) {
			return files[i].modTime.Before(files[j].modTime)
		}
		return files[i].path < files[j].path
	})
	discardedDir := filepath.Join(queueDir, "discarded")
	if err := os.MkdirAll(discardedDir, 0o700); err != nil {
		return err
	}
	toDiscard := len(files) + incoming - maxFiles
	if toDiscard > len(files) {
		toDiscard = len(files)
	}
	for _, item := range files[:toDiscard] {
		destination := filepath.Join(discardedDir, filepath.Base(item.path))
		if err := os.Rename(item.path, uniquePath(destination)); err != nil {
			return err
		}
	}
	return nil
}

func (r *Runtime) SendQueued(ctx context.Context, limit int) (SendResult, error) {
	identity, err := r.LoadIdentity(ctx)
	if err != nil {
		return SendResult{}, err
	}
	if strings.TrimSpace(identity.HubPublicKey) == "" {
		return SendResult{}, errors.New("hub public key is required")
	}
	nodeSecret := identity.ResolvedNodeSecret()
	if strings.TrimSpace(nodeSecret) == "" {
		return SendResult{}, errors.New("node secret is required")
	}
	pendingDir := filepath.Join(identity.QueueDir, "pending")
	sentDir := filepath.Join(identity.QueueDir, "sent")
	failedDir := filepath.Join(identity.QueueDir, "failed")
	if err := ensureQueueDirs(identity.QueueDir); err != nil {
		return SendResult{}, err
	}
	files, err := queueFiles(pendingDir)
	if err != nil {
		return SendResult{}, err
	}
	pendingBefore := len(files)
	if limit > 0 && limit < len(files) {
		files = files[:limit]
	}
	result := SendResult{PendingBefore: pendingBefore}
	for _, path := range files {
		content, err := os.ReadFile(path)
		if err != nil {
			result.Failed++
			result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", filepath.Base(path), err))
			continue
		}
		batchAgentID, err := queuedBatchAgentID(content)
		if err != nil {
			result.Failed++
			if quarantineErr := quarantineQueuedBatch(path, failedDir); quarantineErr != nil {
				result.Errors = append(result.Errors, fmt.Sprintf("%s: invalid queued batch json: %v; failed to move to failed queue: %v", filepath.Base(path), err, quarantineErr))
				continue
			}
			result.Errors = append(result.Errors, fmt.Sprintf("%s: invalid queued batch json: %v; moved to failed queue", filepath.Base(path), err))
			continue
		}
		if batchAgentID == "" {
			result.Failed++
			if quarantineErr := quarantineQueuedBatch(path, failedDir); quarantineErr != nil {
				result.Errors = append(result.Errors, fmt.Sprintf("%s: queued batch agent_id is empty; failed to move to failed queue: %v", filepath.Base(path), quarantineErr))
				continue
			}
			result.Errors = append(result.Errors, fmt.Sprintf("%s: queued batch agent_id is empty; moved to failed queue", filepath.Base(path)))
			continue
		}
		if batchAgentID != identity.AgentID {
			result.Failed++
			if quarantineErr := quarantineQueuedBatch(path, failedDir); quarantineErr != nil {
				result.Errors = append(result.Errors, fmt.Sprintf("%s: queued batch agent_id %q does not match configured agent_id %q; failed to move to failed queue: %v", filepath.Base(path), batchAgentID, identity.AgentID, quarantineErr))
				continue
			}
			result.Errors = append(result.Errors, fmt.Sprintf("%s: queued batch agent_id %q does not match configured agent_id %q; moved to failed queue", filepath.Base(path), batchAgentID, identity.AgentID))
			continue
		}
		if err := r.sendBatch(ctx, identity, nodeSecret, content); err != nil {
			result.Failed++
			var hubErr hubSendError
			if errors.As(err, &hubErr) && hubErr.Permanent() {
				if quarantineErr := quarantineQueuedBatch(path, failedDir); quarantineErr != nil {
					result.Errors = append(result.Errors, fmt.Sprintf("%s: %v; failed to move to failed queue: %v", filepath.Base(path), err, quarantineErr))
					continue
				}
				result.Errors = append(result.Errors, fmt.Sprintf("%s: %v; moved to failed queue", filepath.Base(path), err))
				continue
			}
			result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", filepath.Base(path), err))
			// Stop draining on transient Hub/transport failure instead of sending
			// the rest of the backlog into the same outage.
			break
		}
		if err := r.archiveOrDeleteSentBatch(path, sentDir); err != nil {
			result.Failed++
			result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", filepath.Base(path), err))
			continue
		}
		result.Sent++
	}
	status, err := r.Status(ctx)
	if err != nil {
		return result, err
	}
	result.PendingAfter = status.Pending
	return result, nil
}

// DefaultSendDrainBudget bounds how long one drain pass may keep sending
// before yielding back to the scan loop. The queue must drain faster than
// scans refill it or findings (and their notifications) arrive hours late.
const DefaultSendDrainBudget = 2 * time.Minute

// SendQueuedAll repeatedly calls SendQueued until the pending queue is empty,
// a pass makes no progress (for example the hub is unreachable), the context
// is cancelled, or the budget elapses. Quarantining a permanently rejected
// batch counts as progress because it unblocks newer batches. A budget of 0
// means no time limit.
func (r *Runtime) SendQueuedAll(ctx context.Context, limit int, budget time.Duration) (SendResult, error) {
	total := SendResult{}
	startedAt := r.now()
	sendCtx := ctx
	var cancel context.CancelFunc
	if budget > 0 {
		sendCtx, cancel = context.WithTimeout(ctx, budget)
		defer cancel()
	}
	first := true
	for {
		result, err := r.SendQueued(sendCtx, limit)
		if first {
			total.PendingBefore = result.PendingBefore
			first = false
		}
		total.Sent += result.Sent
		total.Failed += result.Failed
		total.Errors = append(total.Errors, result.Errors...)
		total.PendingAfter = result.PendingAfter
		if err != nil {
			if budget > 0 && ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded) {
				return total, nil
			}
			return total, err
		}
		if result.PendingAfter == 0 {
			return total, nil
		}
		if result.Sent == 0 && result.PendingAfter >= result.PendingBefore {
			return total, nil
		}
		if ctx.Err() != nil {
			return total, ctx.Err()
		}
		if budget > 0 && r.now().Sub(startedAt) >= budget {
			return total, nil
		}
	}
}

func queuedBatchAgentID(content []byte) (string, error) {
	var header struct {
		AgentID string `json:"agent_id"`
	}
	if err := json.Unmarshal(content, &header); err != nil {
		return "", err
	}
	return strings.TrimSpace(header.AgentID), nil
}

func quarantineQueuedBatch(path string, failedDir string) error {
	if err := os.MkdirAll(failedDir, 0o700); err != nil {
		return err
	}
	destination := filepath.Join(failedDir, filepath.Base(path))
	return os.Rename(path, uniquePath(destination))
}

type hubSendError struct {
	StatusCode int
	Status     string
	Body       string
}

func (e hubSendError) Error() string {
	if strings.TrimSpace(e.Body) == "" {
		return fmt.Sprintf("Hub returned %s", e.Status)
	}
	return fmt.Sprintf("Hub returned %s: %s", e.Status, e.Body)
}

func (e hubSendError) Permanent() bool {
	switch e.StatusCode {
	case http.StatusRequestTimeout, http.StatusTooEarly, http.StatusTooManyRequests:
		return false
	}
	if e.StatusCode >= 500 {
		return false
	}
	return e.StatusCode >= 400
}

func (r *Runtime) archiveOrDeleteSentBatch(path string, sentDir string) error {
	if r.Config.SentRetention <= 0 {
		return os.Remove(path)
	}
	destination := filepath.Join(sentDir, filepath.Base(path))
	if err := os.Rename(path, uniquePath(destination)); err != nil {
		return err
	}
	now := r.now()
	r.cleanupMu.Lock()
	shouldRun := r.lastSentCleanup.IsZero() || now.Sub(r.lastSentCleanup) >= queueCleanupMinInterval
	if shouldRun {
		r.lastSentCleanup = now
	}
	r.cleanupMu.Unlock()
	if !shouldRun {
		return nil
	}
	if err := cleanupQueueDir(sentDir, r.Config.SentRetention, now); err != nil {
		return err
	}
	discardedDir := filepath.Join(filepath.Dir(sentDir), "discarded")
	discardRetention := r.Config.SentRetention
	if discardRetention < defaultDiscardedRetention {
		discardRetention = defaultDiscardedRetention
	}
	_ = cleanupQueueDir(discardedDir, discardRetention, now)
	return nil
}

func (r *Runtime) DiscardPending(ctx context.Context, limit int) (DiscardPendingResult, error) {
	identity, err := r.LoadIdentity(ctx)
	if err != nil {
		return DiscardPendingResult{}, err
	}
	if err := ensureQueueDirs(identity.QueueDir); err != nil {
		return DiscardPendingResult{}, err
	}
	pendingDir := filepath.Join(identity.QueueDir, "pending")
	discardedDir := filepath.Join(identity.QueueDir, "discarded")
	files, err := queueFiles(pendingDir)
	if err != nil {
		return DiscardPendingResult{}, err
	}
	if limit > 0 && limit < len(files) {
		files = files[:limit]
	}
	result := DiscardPendingResult{
		PendingBefore: len(files),
		DiscardDir:    discardedDir,
	}
	for _, path := range files {
		destination := filepath.Join(discardedDir, filepath.Base(path))
		if err := os.Rename(path, uniquePath(destination)); err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", filepath.Base(path), err))
			continue
		}
		result.Discarded++
	}
	status, err := r.Status(ctx)
	if err != nil {
		return result, err
	}
	result.PendingAfter = status.Pending
	return result, nil
}

func (r *Runtime) InspectFailed(ctx context.Context, limit int) ([]FailedBatchInfo, error) {
	queueDir := r.Config.QueueDir
	if identity, err := r.LoadIdentity(ctx); err == nil && strings.TrimSpace(identity.QueueDir) != "" {
		queueDir = identity.QueueDir
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	failedDir := filepath.Join(queueDir, "failed")
	files, err := queueFiles(failedDir)
	if err != nil {
		return nil, err
	}
	if limit > 0 && limit < len(files) {
		files = files[:limit]
	}
	items := make([]FailedBatchInfo, 0, len(files))
	for _, path := range files {
		info := FailedBatchInfo{File: filepath.Base(path)}
		if stat, statErr := os.Stat(path); statErr == nil {
			info.SizeBytes = stat.Size()
		}
		content, readErr := os.ReadFile(path)
		if readErr != nil {
			info.ParseErr = readErr.Error()
			items = append(items, info)
			continue
		}
		var batch QueuedBatch
		if unmarshalErr := json.Unmarshal(content, &batch); unmarshalErr != nil {
			info.ParseErr = unmarshalErr.Error()
		} else {
			info.BatchID = batch.BatchID
			info.AgentID = batch.AgentID
			info.Events = len(batch.Events)
			info.QueuedAt = batch.QueuedAt
		}
		items = append(items, info)
	}
	return items, nil
}

func (r *Runtime) RetryFailed(ctx context.Context, limit int) (RetryFailedResult, error) {
	queueDir := r.Config.QueueDir
	if identity, err := r.LoadIdentity(ctx); err == nil && strings.TrimSpace(identity.QueueDir) != "" {
		queueDir = identity.QueueDir
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return RetryFailedResult{}, err
	}
	if err := ensureQueueDirs(queueDir); err != nil {
		return RetryFailedResult{}, err
	}
	failedDir := filepath.Join(queueDir, "failed")
	pendingDir := filepath.Join(queueDir, "pending")
	files, err := queueFiles(failedDir)
	if err != nil {
		return RetryFailedResult{}, err
	}
	result := RetryFailedResult{FailedBefore: len(files)}
	if limit > 0 && limit < len(files) {
		files = files[:limit]
	}
	for _, path := range files {
		destination := filepath.Join(pendingDir, filepath.Base(path))
		if err := os.Rename(path, uniquePath(destination)); err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", filepath.Base(path), err))
			continue
		}
		result.Requeued++
	}
	result.FailedAfter = countQueueFiles(failedDir)
	result.PendingAfter = countQueueFiles(pendingDir)
	return result, nil
}

func (r *Runtime) sendBatch(ctx context.Context, identity Identity, nodeSecret string, body []byte) error {
	endpoint := strings.TrimRight(strings.TrimSpace(identity.HubURL), "/") + "/api/v1/ingest/events"
	var (
		envelope wire.Envelope
		err      error
	)
	if strings.TrimSpace(identity.HubProtocol) == "aegrail-wire-v2" {
		envelope, err = wire.EncryptV2(body, identity.AgentID, nodeSecret, identity.HubPublicKey, r.now())
	} else {
		envelope, err = wire.Encrypt(body, identity.AgentID, nodeSecret, identity.HubPublicKey, r.now())
	}
	if err != nil {
		return err
	}
	requestBody, err := jsonv2.Marshal(envelope)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(requestBody))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := r.client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		return hubSendError{
			StatusCode: response.StatusCode,
			Status:     response.Status,
			Body:       strings.TrimSpace(string(body)),
		}
	}
	return nil
}

func (identity Identity) ResolvedNodeSecret() string {
	if strings.TrimSpace(identity.NodeSecret) != "" {
		return strings.TrimSpace(identity.NodeSecret)
	}
	if strings.TrimSpace(identity.NodeSecretEnv) == "" {
		return ""
	}
	return strings.TrimSpace(os.Getenv(identity.NodeSecretEnv))
}

func validateIdentity(identity Identity) error {
	switch {
	case identity.HubURL == "":
		return errors.New("hub url is required")
	case strings.TrimSpace(identity.HubProtocol) != "" && strings.TrimSpace(identity.HubProtocol) != "aegrail-wire-v1" && strings.TrimSpace(identity.HubProtocol) != "aegrail-wire-v2":
		return errors.New("hub protocol must be aegrail-wire-v1")
	case identity.Org == "":
		return errors.New("organization is required")
	case identity.Project == "":
		return errors.New("project is required")
	case identity.Environment == "":
		return errors.New("environment is required")
	case identity.Host == "":
		return errors.New("host is required")
	case identity.AgentID == "":
		return errors.New("agent id is required")
	}
	return nil
}

func ensureQueueDirs(queueDir string) error {
	for _, name := range []string{"pending", "sent", "failed", "discarded"} {
		if err := os.MkdirAll(filepath.Join(queueDir, name), 0o700); err != nil {
			return err
		}
	}
	return nil
}

func countQueueFiles(dir string) int {
	files, err := queueFiles(dir)
	if err != nil {
		return 0
	}
	return len(files)
}

func queueFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	files := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".json") {
			files = append(files, filepath.Join(dir, entry.Name()))
		}
	}
	sort.Strings(files)
	return files, nil
}

func cleanupQueueDir(dir string, retention time.Duration, now time.Time) error {
	if retention <= 0 {
		return nil
	}
	files, err := queueFiles(dir)
	if err != nil {
		return err
	}
	cutoff := now.UTC().Add(-retention)
	var errs []string
	for _, path := range files {
		info, err := os.Stat(path)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, fmt.Sprintf("%s: %v", filepath.Base(path), err))
			}
			continue
		}
		if info.ModTime().After(cutoff) {
			continue
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, fmt.Sprintf("%s: %v", filepath.Base(path), err))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("cleanup queue dir %s: %s", dir, strings.Join(errs, "; "))
	}
	return nil
}

func newBatchID(now func() time.Time) string {
	return now().UTC().Format("20060102T150405Z") + "-" + randomHex(8)
}

func randomHex(bytesLen int) string {
	bytes := make([]byte, bytesLen)
	if _, err := rand.Read(bytes); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(bytes)
}

func safeFilename(value string) string {
	var builder strings.Builder
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			builder.WriteRune(r)
			continue
		}
		builder.WriteByte('_')
	}
	if builder.Len() == 0 {
		return randomHex(8)
	}
	return builder.String()
}

func uniquePath(path string) string {
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return path
	}
	ext := filepath.Ext(path)
	base := strings.TrimSuffix(path, ext)
	return fmt.Sprintf("%s-%s%s", base, randomHex(4), ext)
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

func mergeStringMaps(base map[string]string, overlays ...map[string]string) map[string]string {
	merged := cloneStringMap(base)
	for _, overlay := range overlays {
		for key, value := range overlay {
			key = strings.TrimSpace(key)
			if key != "" {
				merged[key] = strings.TrimSpace(value)
			}
		}
	}
	return merged
}
