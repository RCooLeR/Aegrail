package httpadapter

import (
	"net/http"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/rcooler/aegrail/hub/internal/domain"
	hubapp "github.com/rcooler/aegrail/hub/internal/hub"
)

const maxWireReplayEntries = 65536

type wireReplayCache struct {
	mu      sync.Mutex
	entries map[string]time.Time
}

func newWireReplayCache() *wireReplayCache {
	return &wireReplayCache{entries: make(map[string]time.Time)}
}

// checkAndMark returns false if (nodeID, nonce) was already accepted within its
// validity window, or records it and returns true.
func (c *wireReplayCache) checkAndMark(nodeID, nonce string, now time.Time, ttl time.Duration) bool {
	if c == nil || nodeID == "" || nonce == "" {
		return true
	}
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	key := nodeID + "\x00" + nonce
	c.mu.Lock()
	defer c.mu.Unlock()
	if exp, exists := c.entries[key]; exists && now.Before(exp) {
		return false
	}
	if len(c.entries) >= maxWireReplayEntries {
		for k, exp := range c.entries {
			if !now.Before(exp) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= maxWireReplayEntries {
			c.entries = make(map[string]time.Time)
		}
	}
	c.entries[key] = now.Add(ttl)
	return true
}

func rotateInventoryAgentKeyHandler(hub *hubapp.Hub, options HubOptions) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rotated, err := hub.RotateAgentKey(r.Context(), domain.ID(chi.URLParam(r, "id")), options.Now())
		if err != nil {
			writeHubError(w, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, map[string]any{
			"agent": map[string]any{
				"id":                       string(rotated.Agent.ID),
				"agent_id":                 rotated.Agent.AgentID,
				"fingerprint":              rotated.Fingerprint,
				"node_public_key":          rotated.NodePublicKey,
				"previous_key_active":      rotated.Agent.PreviousNodePublicKey != "",
				"key_rotated_at":           rotated.Agent.KeyRotatedAt,
			},
			"node_secret":     rotated.NodeSecret,
			"node_public_key": rotated.NodePublicKey,
			"fingerprint":     rotated.Fingerprint,
		})
	}
}
