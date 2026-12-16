package httpadapter

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rcooler/aegrail/hub/internal/domain"
	hubapp "github.com/rcooler/aegrail/hub/internal/hub"
	"github.com/rcooler/aegrail/hub/internal/wire"
)

type rotatableHTTPInventoryRepo struct {
	*httpTestInventoryRepository
}

func (r *rotatableHTTPInventoryRepo) RotateAgentPublicKey(_ context.Context, agentRowID domain.ID, newPublicKey string, newFingerprint string, rotatedAt time.Time) (domain.Agent, error) {
	for hostID, agents := range r.agents {
		for i, ag := range agents {
			if ag.ID == agentRowID {
				ag.PreviousNodePublicKey = ag.NodePublicKey
				ag.NodePublicKey = newPublicKey
				ag.Fingerprint = newFingerprint
				t := rotatedAt.UTC()
				ag.KeyRotatedAt = &t
				r.agents[hostID][i] = ag
				return ag, nil
			}
		}
	}
	return domain.Agent{}, errors.New("agent not found")
}

func (r *rotatableHTTPInventoryRepo) ClearPreviousAgentPublicKey(_ context.Context, agentID, currentPublicKey string) error {
	for hostID, agents := range r.agents {
		for i, ag := range agents {
			if ag.AgentID == agentID && ag.NodePublicKey == currentPublicKey {
				ag.PreviousNodePublicKey = ""
				r.agents[hostID][i] = ag
			}
		}
	}
	return nil
}

func TestWireV2ReplayCacheAndOptionalZeroDowntimeRotation(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	hubPriv, hubPub, err := wire.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	oldPriv, oldPub, err := wire.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	baseRepo := newHTTPTestInventoryRepository()
	hostID := baseRepo.hosts[0].ID
	ag := baseRepo.agents[hostID][0]
	ag.NodePublicKey = oldPub
	ag.WireProtocol = wire.EnvelopeSchemaV2
	baseRepo.agents[hostID][0] = ag

	repo := &rotatableHTTPInventoryRepo{httpTestInventoryRepository: baseRepo}
	h := hubapp.New(hubapp.Dependencies{Inventory: repo})
	opts := HubOptions{
		WirePrivateKey:    hubPriv,
		WireTimestampSkew: time.Minute,
		Now:               func() time.Time { return now },
		wireReplay:        newWireReplayCache(),
	}
	router := NewHubRouter(domain.AppMeta{Name: "Aegrail"}, h, opts)

	// 1. wire.v2 decrypts cleanly and rejects exact replay.
	plaintext := []byte(`{"schema":"aegrail.agent.queue.v1","agent_id":"agt_web_01","batch_id":"b1","events":[]}`)
	env1, err := wire.EncryptV2(plaintext, ag.AgentID, oldPriv, hubPub, now)
	if err != nil {
		t.Fatalf("EncryptV2: %v", err)
	}
	body1, _ := json.Marshal(env1)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/ingest/events", nil)
	dec, sig, err := decodeIngestBody(req, body1, h, opts)
	if err != nil {
		t.Fatalf("decodeIngestBody v2: %v", err)
	}
	if string(dec) != string(plaintext) || !strings.HasPrefix(sig, "wire:v2:") {
		t.Fatalf("dec=%q sig=%q", dec, sig)
	}
	if _, _, err := decodeIngestBody(req, body1, h, opts); err == nil {
		t.Fatal("expected replayed envelope nonce to be rejected")
	}

	// 2. Operator triggers optional key rotation via HTTP admin endpoint.
	rotRec := httptest.NewRecorder()
	router.ServeHTTP(rotRec, httptest.NewRequest(http.MethodPost, "/api/v1/inventory/agents/"+string(ag.ID)+"/rotate-key", nil))
	if rotRec.Code != http.StatusOK {
		t.Fatalf("rotate-key status=%d body=%s", rotRec.Code, rotRec.Body.String())
	}
	var rotated struct {
		NodeSecret string `json:"node_secret"`
	}
	if err := json.Unmarshal(rotRec.Body.Bytes(), &rotated); err != nil || rotated.NodeSecret == "" {
		t.Fatalf("rotate response: %s err=%v", rotRec.Body.String(), err)
	}

	// 3. Old key STILL works during zero-downtime cutover.
	envOld, err := wire.EncryptV2(plaintext, ag.AgentID, oldPriv, hubPub, now)
	if err != nil {
		t.Fatal(err)
	}
	bodyOld, _ := json.Marshal(envOld)
	if _, _, err := decodeIngestBody(req, bodyOld, h, opts); err != nil {
		t.Fatalf("old key failed during cutover: %v", err)
	}

	// An offline Agent must not extend the previous key's lifetime.
	for _, elapsed := range []time.Duration{time.Hour, 24 * time.Hour} {
		later := now.Add(elapsed)
		lateOpts := opts
		lateOpts.Now = func() time.Time { return later }
		env, err := wire.Encrypt(plaintext, ag.AgentID, oldPriv, hubPub, later)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := json.Marshal(env)
		if _, _, err := decodeIngestBody(req, body, h, lateOpts); err == nil {
			t.Errorf("previous key accepted after %s", elapsed)
		}
	}

	// An older successful envelope must not retire a different rotation.
	if err := h.ClearPreviousAgentPublicKey(t.Context(), ag.AgentID, oldPub); err != nil {
		t.Fatal(err)
	}
	if repo.agents[hostID][0].PreviousNodePublicKey == "" {
		t.Fatal("stale rotation cleared a newer key")
	}

	// 4. First valid batch with NEW key succeeds and auto-clears PreviousNodePublicKey.
	envNew, err := wire.EncryptV2(plaintext, ag.AgentID, rotated.NodeSecret, hubPub, now)
	if err != nil {
		t.Fatal(err)
	}
	bodyNew, _ := json.Marshal(envNew)
	if _, _, err := decodeIngestBody(req, bodyNew, h, opts); err != nil {
		t.Fatalf("new key failed: %v", err)
	}

	// 5. Old key is now rejected automatically after cutover completed.
	envOldAfter, err := wire.EncryptV2(plaintext, ag.AgentID, oldPriv, hubPub, now)
	if err != nil {
		t.Fatal(err)
	}
	bodyOldAfter, _ := json.Marshal(envOldAfter)
	if _, _, err := decodeIngestBody(req, bodyOldAfter, h, opts); err == nil {
		t.Fatal("expected old key to be rejected after new key cutover completed")
	}
}
