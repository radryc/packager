package pipeline

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
)

func TestHybridKEMEnvelopeRoundTrip(t *testing.T) {
	pair, err := GenerateHybridKEMKeyPair("pq-key-v1")
	if err != nil {
		t.Fatalf("GenerateHybridKEMKeyPair: %v", err)
	}
	provider, err := NewHybridKEMKeyProvider(pair)
	if err != nil {
		t.Fatalf("NewHybridKEMKeyProvider: %v", err)
	}

	ctx := context.Background()
	aad := []byte("tenant=acme/archive=cfg-001")
	plaintext := []byte("super-secret-post-quantum-protected-payload")

	sealed, err := EncryptEnvelope(ctx, provider, aad, plaintext)
	if err != nil {
		t.Fatalf("EncryptEnvelope: %v", err)
	}
	opened, err := DecryptEnvelope(ctx, provider, aad, sealed)
	if err != nil {
		t.Fatalf("DecryptEnvelope: %v", err)
	}
	if !bytes.Equal(opened, plaintext) {
		t.Fatalf("opened = %q, want %q", opened, plaintext)
	}

	// Wrong AAD must fail authentication.
	if _, err := DecryptEnvelope(ctx, provider, []byte("wrong-aad"), sealed); !errors.Is(err, ErrDecryption) {
		t.Fatalf("wrong AAD err = %v, want ErrDecryption", err)
	}

	// Tampered ciphertext must fail authentication.
	tampered := append([]byte(nil), sealed...)
	tampered[len(tampered)-1] ^= 0xff
	if _, err := DecryptEnvelope(ctx, provider, aad, tampered); !errors.Is(err, ErrDecryption) {
		t.Fatalf("tampered err = %v, want ErrDecryption", err)
	}

	// Wrong key ID must fail with ErrUnknownKey.
	otherPair, err := GenerateHybridKEMKeyPair("pq-key-other")
	if err != nil {
		t.Fatal(err)
	}
	otherProvider, err := NewHybridKEMKeyProvider(otherPair)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptEnvelope(ctx, otherProvider, aad, sealed); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("other key err = %v, want ErrUnknownKey", err)
	}
}

func TestHybridKEMKeyRingRotation(t *testing.T) {
	k1, err := GenerateHybridKEMKeyPair("epoch-1")
	if err != nil {
		t.Fatal(err)
	}
	k2, err := GenerateHybridKEMKeyPair("epoch-2")
	if err != nil {
		t.Fatal(err)
	}

	ring, err := NewHybridKEMKeyRingProvider("epoch-1", k1)
	if err != nil {
		t.Fatalf("NewHybridKEMKeyRingProvider: %v", err)
	}

	ctx := context.Background()
	sealedV1, err := EncryptEnvelope(ctx, ring, []byte("v1"), []byte("payload-v1"))
	if err != nil {
		t.Fatal(err)
	}

	if err := ring.Rotate(k2); err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if ring.KeyID() != "epoch-2" {
		t.Fatalf("KeyID after rotate = %q, want epoch-2", ring.KeyID())
	}

	sealedV2, err := EncryptEnvelope(ctx, ring, []byte("v2"), []byte("payload-v2"))
	if err != nil {
		t.Fatal(err)
	}

	// Both historical and new envelopes decrypt cleanly.
	gotV1, err := DecryptEnvelope(ctx, ring, []byte("v1"), sealedV1)
	if err != nil || string(gotV1) != "payload-v1" {
		t.Fatalf("v1 decrypt = %q, err=%v", gotV1, err)
	}
	gotV2, err := DecryptEnvelope(ctx, ring, []byte("v2"), sealedV2)
	if err != nil || string(gotV2) != "payload-v2" {
		t.Fatalf("v2 decrypt = %q, err=%v", gotV2, err)
	}
}

func TestHybridKEMJSONSerialization(t *testing.T) {
	pair, err := GenerateHybridKEMKeyPair("json-key")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := pair.PublicKey()
	if err != nil {
		t.Fatal(err)
	}

	privJSON, err := json.Marshal(pair)
	if err != nil {
		t.Fatalf("marshal private: %v", err)
	}
	pubJSON, err := json.Marshal(pub)
	if err != nil {
		t.Fatalf("marshal public: %v", err)
	}

	var parsedPair HybridKEMKeyPair
	if err := json.Unmarshal(privJSON, &parsedPair); err != nil {
		t.Fatalf("unmarshal private: %v", err)
	}
	var parsedPub HybridKEMPublicKey
	if err := json.Unmarshal(pubJSON, &parsedPub); err != nil {
		t.Fatalf("unmarshal public: %v", err)
	}

	dek := bytes.Repeat([]byte{0x42}, EnvelopeKeySize)
	wrapped, err := parsedPub.WrapDEK(dek)
	if err != nil {
		t.Fatalf("WrapDEK: %v", err)
	}
	unwrapped, err := parsedPair.UnwrapDEK(wrapped)
	if err != nil {
		t.Fatalf("UnwrapDEK: %v", err)
	}
	if !bytes.Equal(unwrapped, dek) {
		t.Fatalf("unwrapped DEK mismatch")
	}
}
