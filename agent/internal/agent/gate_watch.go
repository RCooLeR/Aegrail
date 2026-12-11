package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rcooler/aegrail/agent/internal/fsutil"
)

const (
	GateWatchStateSchema = "aegrail.agent.gate_watch_state.v1"
	GateEventSinkSchema  = "aegrail.gate.event.v1"
	maxGateEventsPerScan = 250
)

type GateEventsWatchOptions struct {
	Path        string
	SiteID      string
	SiteSlug    string
	StatePath   string
	NoEvents    bool
	Project     string
	Environment string
	App         string
	Service     string
	Region      string
	Labels      map[string]string
}

type GateEventsWatchResult struct {
	Read      int
	Queued    int
	Baselined bool
}

type gateWatchState struct {
	Schema    string    `json:"schema"`
	Path      string    `json:"path"`
	Offset    int64     `json:"offset"`
	UpdatedAt time.Time `json:"updated_at"`
}

type gateSinkLine struct {
	Schema    string    `json:"schema"`
	Time      time.Time `json:"time"`
	SiteID    string    `json:"site_id"`
	EventType string    `json:"event_type"`
	Action    string    `json:"action"`
	IP        string    `json:"ip"`
	Method    string    `json:"method"`
	Route     string    `json:"route"`
	Status    int       `json:"status"`
	RuleID    int       `json:"rule_id"`
	RequestID string    `json:"request_id"`
	Class     string    `json:"class"`
}

// ScanGateEvents tails AegrailGate's opt-in rotating JSONL event sink and
// enqueues normalized waf.* events into the Agent queue.
func (r *Runtime) ScanGateEvents(ctx context.Context, options GateEventsWatchOptions) (GateEventsWatchResult, error) {
	path := strings.TrimSpace(options.Path)
	if path == "" {
		return GateEventsWatchResult{}, errors.New("gate events path is required")
	}
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return GateEventsWatchResult{}, nil
	}
	if err != nil {
		return GateEventsWatchResult{}, err
	}

	var prev gateWatchState
	hadState := false
	if strings.TrimSpace(options.StatePath) != "" {
		if data, readErr := os.ReadFile(options.StatePath); readErr == nil {
			if json.Unmarshal(data, &prev) == nil && prev.Schema != "" {
				hadState = true
			}
		} else if !errors.Is(readErr, os.ErrNotExist) {
			return GateEventsWatchResult{}, readErr
		}
	}

	now := r.now().UTC()
	if options.NoEvents {
		if err := saveGateWatchState(options.StatePath, gateWatchState{
			Schema:    GateWatchStateSchema,
			Path:      path,
			Offset:    info.Size(),
			UpdatedAt: now,
		}); err != nil {
			return GateEventsWatchResult{}, err
		}
		return GateEventsWatchResult{Baselined: true}, nil
	}

	offset := prev.Offset
	if !hadState || offset < 0 || info.Size() < offset {
		offset = 0
	}

	f, err := os.Open(path)
	if err != nil {
		return GateEventsWatchResult{}, err
	}
	defer f.Close()
	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return GateEventsWatchResult{}, err
		}
	}

	var events []EnqueueEventInput
	reader := bufio.NewReaderSize(f, 32<<10)
	currentOffset := offset
	readLines := 0
	for readLines < maxGateEventsPerScan {
		line, readErr := reader.ReadBytes('\n')
		if len(line) > 0 {
			if readErr != nil && !errors.Is(readErr, io.EOF) {
				return GateEventsWatchResult{}, readErr
			}
			// Do not advance past a partial line without trailing newline.
			if line[len(line)-1] != '\n' {
				break
			}
			currentOffset += int64(len(line))
			trimmed := strings.TrimSpace(string(line))
			if trimmed != "" {
				var parsed gateSinkLine
				if json.Unmarshal([]byte(trimmed), &parsed) == nil && parsed.Schema == GateEventSinkSchema && strings.HasPrefix(parsed.EventType, "waf.") {
					filterSite := strings.TrimSpace(options.SiteID)
					if filterSite != "" && !strings.EqualFold(strings.TrimSpace(parsed.SiteID), filterSite) {
						continue
					}
					ts := parsed.Time.UTC()
					if ts.IsZero() {
						ts = now
					}
					sev := "medium"
					if parsed.EventType == "waf.blocked" || parsed.EventType == "waf.lockout" {
						sev = "high"
					}
					evLabels := cloneStringMap(options.Labels)
					if siteID := strings.TrimSpace(parsed.SiteID); siteID != "" {
						evLabels["gate_site_id"] = siteID
					}
					events = append(events, EnqueueEventInput{
						EventTime: ts,
						Type:      parsed.EventType,
						Target:    firstNonEmptyString(parsed.Route, options.SiteSlug, "gate"),
						Severity:  sev,
						Message:   "AegrailGate " + parsed.Action + " request",
						Labels:    evLabels,
						Payload: map[string]any{
							"site_id":    parsed.SiteID,
							"action":     parsed.Action,
							"ip":         parsed.IP,
							"method":     parsed.Method,
							"route":      parsed.Route,
							"status":     parsed.Status,
							"rule_id":    parsed.RuleID,
							"request_id": parsed.RequestID,
							"class":      parsed.Class,
						},
					})
					readLines++
				}
			}
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return GateEventsWatchResult{}, readErr
		}
	}

	queued := 0
	if len(events) > 0 {
		if _, _, err := r.EnqueueEvents(ctx, EnqueueEventsInput{
			Project:     options.Project,
			Environment: options.Environment,
			App:         options.App,
			Service:     options.Service,
			Source:      "agent.gate_events",
			Region:      options.Region,
			Labels:      options.Labels,
			Events:      events,
		}); err != nil {
			return GateEventsWatchResult{}, err
		}
		queued = len(events)
	}

	if err := saveGateWatchState(options.StatePath, gateWatchState{
		Schema:    GateWatchStateSchema,
		Path:      path,
		Offset:    currentOffset,
		UpdatedAt: now,
	}); err != nil {
		return GateEventsWatchResult{}, err
	}

	return GateEventsWatchResult{
		Read:      readLines,
		Queued:    queued,
		Baselined: !hadState,
	}, nil
}

func saveGateWatchState(statePath string, state gateWatchState) error {
	if strings.TrimSpace(statePath) == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(statePath), 0o750); err != nil {
		return err
	}
	encoded, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomicSync(statePath, encoded, 0o600)
}
