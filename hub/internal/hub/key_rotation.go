package hub

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/rcooler/aegrail/hub/internal/domain"
	"github.com/rcooler/aegrail/hub/internal/ports"
	"github.com/rcooler/aegrail/hub/internal/wire"
)

type RotateAgentKeyResult struct {
	Agent         domain.Agent `json:"agent"`
	NodeSecret    string       `json:"node_secret"`
	NodePublicKey string       `json:"node_public_key"`
	Fingerprint   string       `json:"fingerprint"`
}

// PreviousAgentKeyActive bounds cutover even if the new key is never used.
// Only the Hub's clock and recorded rotation time determine the deadline.
func PreviousAgentKeyActive(agent domain.Agent, now time.Time) bool {
	return strings.TrimSpace(agent.PreviousNodePublicKey) != "" && agent.KeyRotatedAt != nil &&
		!now.Before(*agent.KeyRotatedAt) && now.Before(agent.KeyRotatedAt.Add(time.Hour))
}

// RotateAgentKey starts a cutover that ends on first use of the new key or after one hour.
func (h *Hub) RotateAgentKey(ctx context.Context, agentRowID domain.ID, now time.Time) (RotateAgentKeyResult, error) {
	if err := h.requireInventory(); err != nil {
		return RotateAgentKeyResult{}, err
	}
	rotator, ok := h.inventory.(ports.AgentKeyRotationRepository)
	if !ok {
		return RotateAgentKeyResult{}, errors.New("inventory repository does not support agent key rotation")
	}
	if strings.TrimSpace(string(agentRowID)) == "" {
		return RotateAgentKeyResult{}, errors.New("agent id is required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	priv, pub, err := wire.GenerateKeyPair()
	if err != nil {
		return RotateAgentKeyResult{}, err
	}
	fingerprint, err := wire.PublicKeyFingerprint(pub)
	if err != nil {
		return RotateAgentKeyResult{}, err
	}
	updated, err := rotator.RotateAgentPublicKey(ctx, agentRowID, pub, fingerprint, now.UTC())
	if err != nil {
		return RotateAgentKeyResult{}, wrapStorageError(err)
	}
	return RotateAgentKeyResult{
		Agent:         updated,
		NodeSecret:    priv,
		NodePublicKey: pub,
		Fingerprint:   fingerprint,
	}, nil
}

func (h *Hub) ClearPreviousAgentPublicKey(ctx context.Context, agentID, currentPublicKey string) error {
	if h == nil || h.inventory == nil || strings.TrimSpace(agentID) == "" {
		return nil
	}
	rotator, ok := h.inventory.(ports.AgentKeyRotationRepository)
	if !ok {
		return nil
	}
	return rotator.ClearPreviousAgentPublicKey(ctx, strings.TrimSpace(agentID), currentPublicKey)
}
