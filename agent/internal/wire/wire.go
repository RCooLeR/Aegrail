package wire

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	EnvelopeSchema   = "aegrail.agent.wire.v1"
	EnvelopeSchemaV2 = "aegrail.agent.wire.v2"
)

type Envelope struct {
	Schema             string `json:"schema"`
	NodeID             string `json:"node_id"`
	Timestamp          string `json:"timestamp"`
	EphemeralPublicKey string `json:"epk,omitempty"`
	Nonce              string `json:"nonce"`
	Ciphertext         string `json:"ciphertext"`
}

func GenerateKeyPair() (privateKey string, publicKey string, err error) {
	privateBytes := make([]byte, 32)
	if _, err := rand.Read(privateBytes); err != nil {
		return "", "", err
	}
	private, err := ecdh.X25519().NewPrivateKey(privateBytes)
	if err != nil {
		return "", "", err
	}
	return encode(private.Bytes()), encode(private.PublicKey().Bytes()), nil
}

func PublicKeyFromPrivate(privateKey string) (string, error) {
	private, err := parsePrivateKey(privateKey)
	if err != nil {
		return "", err
	}
	return encode(private.PublicKey().Bytes()), nil
}

func Encrypt(plaintext []byte, nodeID string, nodeSecret string, hubPublicKey string, now time.Time) (Envelope, error) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return Envelope{}, errors.New("node id is required")
	}
	private, err := parsePrivateKey(nodeSecret)
	if err != nil {
		return Envelope{}, fmt.Errorf("node secret: %w", err)
	}
	public, err := parsePublicKey(hubPublicKey)
	if err != nil {
		return Envelope{}, fmt.Errorf("hub public key: %w", err)
	}
	shared, err := private.ECDH(public)
	if err != nil {
		return Envelope{}, err
	}
	key := deriveKey(shared, nodeID)
	block, err := aes.NewCipher(key)
	if err != nil {
		return Envelope{}, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return Envelope{}, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return Envelope{}, err
	}
	timestamp := now.UTC().Format(time.RFC3339)
	ad := associatedData(EnvelopeSchema, nodeID, timestamp)
	ciphertext := aead.Seal(nil, nonce, plaintext, ad)
	return Envelope{
		Schema:     EnvelopeSchema,
		NodeID:     nodeID,
		Timestamp:  timestamp,
		Nonce:      encode(nonce),
		Ciphertext: encode(ciphertext),
	}, nil
}

// EncryptV2 seals plaintext with per-envelope ephemeral X25519 forward secrecy
// combined with static node-to-hub authentication.
func EncryptV2(plaintext []byte, nodeID string, nodeSecret string, hubPublicKey string, now time.Time) (Envelope, error) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return Envelope{}, errors.New("node id is required")
	}
	staticPriv, err := parsePrivateKey(nodeSecret)
	if err != nil {
		return Envelope{}, fmt.Errorf("node secret: %w", err)
	}
	hubPub, err := parsePublicKey(hubPublicKey)
	if err != nil {
		return Envelope{}, fmt.Errorf("hub public key: %w", err)
	}
	ephPrivBytes := make([]byte, 32)
	if _, err := rand.Read(ephPrivBytes); err != nil {
		return Envelope{}, err
	}
	ephPriv, err := ecdh.X25519().NewPrivateKey(ephPrivBytes)
	if err != nil {
		return Envelope{}, err
	}
	staticShared, err := staticPriv.ECDH(hubPub)
	if err != nil {
		return Envelope{}, err
	}
	ephShared, err := ephPriv.ECDH(hubPub)
	if err != nil {
		return Envelope{}, err
	}
	epk := encode(ephPriv.PublicKey().Bytes())
	key := deriveKeyV2(staticShared, ephShared, nodeID, epk)
	block, err := aes.NewCipher(key)
	if err != nil {
		return Envelope{}, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return Envelope{}, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return Envelope{}, err
	}
	timestamp := now.UTC().Format(time.RFC3339)
	ad := associatedDataV2(EnvelopeSchemaV2, nodeID, timestamp, epk)
	ciphertext := aead.Seal(nil, nonce, plaintext, ad)
	return Envelope{
		Schema:             EnvelopeSchemaV2,
		NodeID:             nodeID,
		Timestamp:          timestamp,
		EphemeralPublicKey: epk,
		Nonce:              encode(nonce),
		Ciphertext:         encode(ciphertext),
	}, nil
}

func parsePrivateKey(value string) (*ecdh.PrivateKey, error) {
	raw, err := decode(value)
	if err != nil {
		return nil, err
	}
	if len(raw) != 32 {
		return nil, fmt.Errorf("expected 32 bytes, got %d", len(raw))
	}
	return ecdh.X25519().NewPrivateKey(raw)
}

func parsePublicKey(value string) (*ecdh.PublicKey, error) {
	raw, err := decode(value)
	if err != nil {
		return nil, err
	}
	if len(raw) != 32 {
		return nil, fmt.Errorf("expected 32 bytes, got %d", len(raw))
	}
	return ecdh.X25519().NewPublicKey(raw)
}

func deriveKey(shared []byte, nodeID string) []byte {
	salt := sha256.Sum256([]byte("aegrail-wire-v1:" + nodeID))
	prkMAC := hmac.New(sha256.New, salt[:])
	prkMAC.Write(shared)
	prk := prkMAC.Sum(nil)
	outMAC := hmac.New(sha256.New, prk)
	outMAC.Write([]byte("aegrail agent-to-hub aes-256-gcm v1"))
	outMAC.Write([]byte{1})
	return outMAC.Sum(nil)[:32]
}

func deriveKeyV2(staticShared, ephShared []byte, nodeID, epk string) []byte {
	salt := sha256.Sum256([]byte("aegrail-wire-v2:" + nodeID + ":" + epk))
	prkMAC := hmac.New(sha256.New, salt[:])
	prkMAC.Write(staticShared)
	prkMAC.Write(ephShared)
	prk := prkMAC.Sum(nil)
	outMAC := hmac.New(sha256.New, prk)
	outMAC.Write([]byte("aegrail agent-to-hub aes-256-gcm v2"))
	outMAC.Write([]byte{1})
	return outMAC.Sum(nil)[:32]
}

func associatedData(schema string, nodeID string, timestamp string) []byte {
	return []byte(schema + "\n" + nodeID + "\n" + timestamp)
}

func associatedDataV2(schema string, nodeID string, timestamp string, epk string) []byte {
	return []byte(schema + "\n" + nodeID + "\n" + timestamp + "\n" + epk)
}

func encode(value []byte) string {
	return base64.RawURLEncoding.EncodeToString(value)
}

func decode(value string) ([]byte, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, errors.New("empty value")
	}
	return base64.RawURLEncoding.DecodeString(value)
}
