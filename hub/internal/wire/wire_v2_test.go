package wire

import (
	"testing"
	"time"
)

func TestWireV2EncryptDecryptAndTamperDetection(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	hubPriv, hubPub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	nodePriv, nodePub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	plaintext := []byte(`{"batch_id":"b-v2","events":[]}`)
	env1, err := EncryptV2(plaintext, "agt-01", nodePriv, hubPub, now)
	if err != nil {
		t.Fatalf("EncryptV2 #1: %v", err)
	}
	env2, err := EncryptV2(plaintext, "agt-01", nodePriv, hubPub, now)
	if err != nil {
		t.Fatalf("EncryptV2 #2: %v", err)
	}
	if env1.Schema != EnvelopeSchemaV2 || env1.EphemeralPublicKey == "" {
		t.Fatalf("env1 missing v2 schema or epk: %+v", env1)
	}
	if env1.EphemeralPublicKey == env2.EphemeralPublicKey || env1.Ciphertext == env2.Ciphertext {
		t.Fatal("expected distinct ephemeral keys and ciphertexts per envelope")
	}

	dec, err := Decrypt(env1, nodePub, hubPriv, now, time.Minute)
	if err != nil {
		t.Fatalf("Decrypt v2: %v", err)
	}
	if string(dec) != string(plaintext) {
		t.Fatalf("decrypted = %q, want %q", dec, plaintext)
	}

	// Tampering with epk must fail authentication.
	tampered := env1
	tampered.EphemeralPublicKey = env2.EphemeralPublicKey
	if _, err := Decrypt(tampered, nodePub, hubPriv, now, time.Minute); err == nil {
		t.Fatal("expected tampered epk to fail decryption")
	}

	// v1 envelopes remain accepted alongside v2 indefinitely.
	envV1, err := Encrypt(plaintext, "agt-01", nodePriv, hubPub, now)
	if err != nil {
		t.Fatalf("Encrypt v1: %v", err)
	}
	decV1, err := Decrypt(envV1, nodePub, hubPriv, now, time.Minute)
	if err != nil || string(decV1) != string(plaintext) {
		t.Fatalf("Decrypt v1 failed: dec=%q err=%v", decV1, err)
	}
}
