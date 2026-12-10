package wire

import (
	"testing"
	"time"
)

func TestAgentWireV2GeneratesUniqueEphemeralKeyPerEnvelope(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	_, hubPub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	nodePriv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	e1, err := EncryptV2([]byte("hello"), "agt-1", nodePriv, hubPub, now)
	if err != nil {
		t.Fatalf("EncryptV2 #1: %v", err)
	}
	e2, err := EncryptV2([]byte("hello"), "agt-1", nodePriv, hubPub, now)
	if err != nil {
		t.Fatalf("EncryptV2 #2: %v", err)
	}
	if e1.Schema != EnvelopeSchemaV2 || e1.EphemeralPublicKey == "" {
		t.Fatalf("unexpected v2 envelope: %+v", e1)
	}
	if e1.EphemeralPublicKey == e2.EphemeralPublicKey {
		t.Fatal("ephemeral public key was reused across envelopes")
	}
}
