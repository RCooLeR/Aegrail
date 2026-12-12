package agent

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rcooler/aegrail/agent/internal/fsutil"
)

const (
	GateWatchStateSchema  = "aegrail.agent.gate_watch_state.v1"
	GateEventSinkSchema   = "aegrail.gate.event.v1"
	maxGateEventsPerBatch = 250
	maxGateEventsPerPass  = 5000
	gatePrefixHashBytes   = 4096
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
	Rotated   bool
	Missing   bool
}

type gateWatchState struct {
	Schema       string    `json:"schema"`
	Path         string    `json:"path"`
	Offset       int64     `json:"offset"`
	FileIdentity string    `json:"file_identity,omitempty"`
	PrefixSHA256 string    `json:"prefix_sha256,omitempty"`
	Generation   uint64    `json:"generation,omitempty"`
	UpdatedAt    time.Time `json:"updated_at"`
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

func gateFilePrefixSHA256(f *os.File) string {
	if f == nil {
		return ""
	}
	var buf [gatePrefixHashBytes]byte
	n, err := f.ReadAt(buf[:], 0)
	if n == 0 && err != nil {
		return ""
	}
	sum := sha256.Sum256(buf[:n])
	return hex.EncodeToString(sum[:])
}

func gateBatchID(options GateEventsWatchOptions, generation uint64, startOffset int64, endOffset int64) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\n%s\n%s\n%s\n%s\n%s\n%d\n%d\n%d\n",
		options.Project,
		options.Environment,
		options.App,
		options.Service,
		strings.TrimSpace(options.SiteID),
		strings.TrimSpace(options.Path),
		generation,
		startOffset,
		endOffset,
	)
	return "gate-" + hex.EncodeToString(h.Sum(nil))[:24]
}

// ScanGateEvents tails AegrailGate's opt-in rotating JSONL event sink and
// enqueues normalized waf.* events into the Agent queue, draining rotated .1
// generations and checkpointing state after each durable enqueue.
func (r *Runtime) ScanGateEvents(ctx context.Context, options GateEventsWatchOptions) (GateEventsWatchResult, error) {
	path := strings.TrimSpace(options.Path)
	if path == "" {
		return GateEventsWatchResult{}, errors.New("gate events path is required")
	}
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return GateEventsWatchResult{Missing: true}, nil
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

	f, err := os.Open(path)
	if err != nil {
		return GateEventsWatchResult{}, err
	}
	defer f.Close()
	if fInfo, statErr := f.Stat(); statErr == nil {
		info = fInfo
	}
	currentIdentity := logFileIdentity(f, info)
	currentPrefix := gateFilePrefixSHA256(f)

	now := r.now().UTC()
	if options.NoEvents {
		if err := saveGateWatchState(options.StatePath, gateWatchState{
			Schema:       GateWatchStateSchema,
			Path:         path,
			Offset:       info.Size(),
			FileIdentity: currentIdentity,
			PrefixSHA256: currentPrefix,
			Generation:   prev.Generation,
			UpdatedAt:    now,
		}); err != nil {
			return GateEventsWatchResult{}, err
		}
		return GateEventsWatchResult{Baselined: true}, nil
	}

	offset := prev.Offset
	generation := prev.Generation
	rotated := false
	if !hadState || offset < 0 {
		offset = 0
	} else {
		identityChanged := prev.FileIdentity != "" && currentIdentity != "" && prev.FileIdentity != currentIdentity
		prefixChanged := prev.PrefixSHA256 != "" && currentPrefix != "" && prev.PrefixSHA256 != currentPrefix
		if info.Size() < offset || identityChanged || prefixChanged {
			rotated = true
		}
	}

	totalRead := 0
	totalQueued := 0

	// Drain any remaining unread records from the rotated .1 generation first
	// when it matches the previously tracked file identity or prefix.
	if rotated && prev.Offset >= 0 {
		rotatedPath := path + ".1"
		if rf, openErr := os.Open(rotatedPath); openErr == nil {
			rInfo, statErr := rf.Stat()
			if statErr == nil && rInfo.Size() > prev.Offset {
				rIdentity := logFileIdentity(rf, rInfo)
				rPrefix := gateFilePrefixSHA256(rf)
				matchesPrev := (prev.FileIdentity != "" && rIdentity != "" && prev.FileIdentity == rIdentity) ||
					(prev.PrefixSHA256 != "" && rPrefix != "" && prev.PrefixSHA256 == rPrefix) ||
					(prev.FileIdentity == "" && prev.PrefixSHA256 == "")
				if matchesPrev {
					drainedRead, drainedQueued, _, drainErr := r.drainGateEventsFile(ctx, rf, prev.Offset, generation, options, now, maxGateEventsPerPass)
					rf.Close()
					if drainErr != nil {
						return GateEventsWatchResult{}, drainErr
					}
					totalRead += drainedRead
					totalQueued += drainedQueued
				} else {
					rf.Close()
				}
			} else {
				rf.Close()
			}
		}
		offset = 0
		generation++
	}

	remainingBudget := maxGateEventsPerPass - totalRead
	if remainingBudget < maxGateEventsPerBatch {
		remainingBudget = maxGateEventsPerBatch
	}
	readCount, queuedCount, finalOffset, err := r.drainGateEventsFile(ctx, f, offset, generation, options, now, remainingBudget)
	if err != nil {
		return GateEventsWatchResult{}, err
	}
	totalRead += readCount
	totalQueued += queuedCount

	if err := saveGateWatchState(options.StatePath, gateWatchState{
		Schema:       GateWatchStateSchema,
		Path:         path,
		Offset:       finalOffset,
		FileIdentity: currentIdentity,
		PrefixSHA256: currentPrefix,
		Generation:   generation,
		UpdatedAt:    now,
	}); err != nil {
		return GateEventsWatchResult{}, err
	}

	return GateEventsWatchResult{
		Read:      totalRead,
		Queued:    totalQueued,
		Baselined: !hadState,
		Rotated:   rotated,
	}, nil
}

func (r *Runtime) drainGateEventsFile(
	ctx context.Context,
	f *os.File,
	startOffset int64,
	generation uint64,
	options GateEventsWatchOptions,
	now time.Time,
	maxEvents int,
) (int, int, int64, error) {
	if startOffset > 0 {
		if _, err := f.Seek(startOffset, io.SeekStart); err != nil {
			return 0, 0, startOffset, err
		}
	} else {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return 0, 0, startOffset, err
		}
	}
	reader := bufio.NewReaderSize(f, 32<<10)
	currentOffset := startOffset
	batchStartOffset := startOffset
	var batch []EnqueueEventInput
	totalRead := 0
	totalQueued := 0

	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		if _, _, err := r.EnqueueEvents(ctx, EnqueueEventsInput{
			BatchID:     gateBatchID(options, generation, batchStartOffset, currentOffset),
			Project:     options.Project,
			Environment: options.Environment,
			App:         options.App,
			Service:     options.Service,
			Source:      "agent.gate_events",
			Region:      options.Region,
			Labels:      options.Labels,
			Events:      batch,
		}); err != nil {
			return err
		}
		totalQueued += len(batch)
		batch = batch[:0]
		batchStartOffset = currentOffset
		return nil
	}

	filterSite := strings.TrimSpace(options.SiteID)
	for totalRead < maxEvents {
		line, readErr := reader.ReadBytes('\n')
		if len(line) > 0 {
			if readErr != nil && !errors.Is(readErr, io.EOF) {
				return totalRead, totalQueued, currentOffset, readErr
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
					batch = append(batch, EnqueueEventInput{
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
					totalRead++
					if len(batch) >= maxGateEventsPerBatch {
						if err := flush(); err != nil {
							return totalRead, totalQueued, currentOffset, err
						}
					}
				}
			}
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return totalRead, totalQueued, currentOffset, readErr
		}
	}
	if err := flush(); err != nil {
		return totalRead, totalQueued, currentOffset, err
	}
	return totalRead, totalQueued, currentOffset, nil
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
