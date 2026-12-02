package pipeline

import (
	"bytes"
	"context"
	"crypto/cipher"
	"errors"
	"math"
	"strings"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

// fakeKeyProvider lets tests drive every error branch of the envelope helpers
// without needing a real KMS.
type fakeKeyProvider struct {
	keyID        string
	wrapErr      error
	wrapResult   []byte
	unwrapErr    error
	unwrapResult []byte
}

func (f *fakeKeyProvider) KeyID() string { return f.keyID }

func (f *fakeKeyProvider) WrapDEK(ctx context.Context, dek []byte) ([]byte, error) {
	if f.wrapErr != nil {
		return nil, f.wrapErr
	}
	if f.wrapResult != nil {
		return f.wrapResult, nil
	}
	return []byte("wrapped-dek"), nil
}

func (f *fakeKeyProvider) UnwrapDEK(ctx context.Context, keyID string, wrappedDEK []byte) ([]byte, error) {
	if f.unwrapErr != nil {
		return nil, f.unwrapErr
	}
	if f.unwrapResult != nil {
		return f.unwrapResult, nil
	}
	return make([]byte, EnvelopeKeySize), nil
}

func longKeyID() string { return strings.Repeat("k", math.MaxUint16+1) }

func TestNewStaticKeyProviderValidation(t *testing.T) {
	cases := []struct {
		name  string
		keyID string
		kek   []byte
	}{
		{"empty key ID", "", testKey()},
		{"oversized key ID", longKeyID(), testKey()},
		{"short KEK", "k1", []byte("too-short")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewStaticKeyProvider(tc.keyID, tc.kek); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}

func TestNewKeyRingProviderValidation(t *testing.T) {
	key := testKey()
	cases := []struct {
		name   string
		active string
		keys   map[string][]byte
	}{
		{"empty active key ID", "", map[string][]byte{"k1": key}},
		{"oversized active key ID", longKeyID(), map[string][]byte{"k1": key}},
		{"empty key ring", "k1", nil},
		{"empty key ID in ring", "k1", map[string][]byte{"": key, "k1": key}},
		{"short KEK in ring", "k1", map[string][]byte{"k1": []byte("short")}},
		{"active key missing from ring", "k2", map[string][]byte{"k1": key}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewKeyRingProvider(tc.active, tc.keys); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}

func TestKeyRingProviderMissingKeys(t *testing.T) {
	ctx := context.Background()
	ring := &KeyRingProvider{
		activeKeyID: "gone",
		keys:        map[string]cipher.AEAD{},
	}

	if _, err := ring.WrapDEK(ctx, make([]byte, EnvelopeKeySize)); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("WrapDEK error = %v, want ErrUnknownKey", err)
	}
	if _, err := ring.UnwrapDEK(ctx, "gone", []byte("wrapped")); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("UnwrapDEK error = %v, want ErrUnknownKey", err)
	}
}

func TestKeyRingRotateAndAddKeyValidation(t *testing.T) {
	ring, err := NewKeyRingProvider("k1", map[string][]byte{"k1": testKey()})
	if err != nil {
		t.Fatalf("NewKeyRingProvider: %v", err)
	}

	if err := ring.Rotate("", testKey()); err == nil {
		t.Fatal("Rotate with empty key ID must fail")
	}
	if err := ring.Rotate(longKeyID(), testKey()); err == nil {
		t.Fatal("Rotate with oversized key ID must fail")
	}
	if err := ring.Rotate("k2", []byte("short")); err == nil {
		t.Fatal("Rotate with invalid KEK must fail")
	}
	if err := ring.AddKey("", testKey()); err == nil {
		t.Fatal("AddKey with empty key ID must fail")
	}
	if err := ring.AddKey(longKeyID(), testKey()); err == nil {
		t.Fatal("AddKey with oversized key ID must fail")
	}
	if err := ring.AddKey("k2", []byte("short")); err == nil {
		t.Fatal("AddKey with invalid KEK must fail")
	}

	// AddKey must add an unwrapping key without changing the active key.
	k2 := testKey()
	if err := ring.AddKey("k2", k2); err != nil {
		t.Fatalf("AddKey: %v", err)
	}
	if got := ring.KeyID(); got != "k1" {
		t.Fatalf("active key ID = %q, want %q", got, "k1")
	}

	source, err := NewStaticKeyProvider("k2", k2)
	if err != nil {
		t.Fatalf("NewStaticKeyProvider: %v", err)
	}
	dek := make([]byte, EnvelopeKeySize)
	wrapped, err := source.WrapDEK(context.Background(), dek)
	if err != nil {
		t.Fatalf("WrapDEK: %v", err)
	}
	got, err := ring.UnwrapDEK(context.Background(), "k2", wrapped)
	if err != nil {
		t.Fatalf("UnwrapDEK after AddKey: %v", err)
	}
	if !bytes.Equal(got, dek) {
		t.Fatal("unwrapped DEK mismatch after AddKey")
	}
}

func TestEncryptEnvelopeValidation(t *testing.T) {
	ctx := context.Background()
	provider, err := NewStaticKeyProvider("k1", testKey())
	if err != nil {
		t.Fatalf("NewStaticKeyProvider: %v", err)
	}

	cancelled, cancel := context.WithCancel(ctx)
	cancel()

	if _, err := EncryptEnvelope(cancelled, provider, nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled context error = %v, want context.Canceled", err)
	}
	if _, err := EncryptEnvelope(ctx, nil, nil, nil); !errors.Is(err, ErrEncryption) {
		t.Fatalf("nil provider error = %v, want ErrEncryption", err)
	}
	for _, id := range []string{"", longKeyID()} {
		if _, err := EncryptEnvelope(ctx, &fakeKeyProvider{keyID: id}, nil, nil); !errors.Is(err, ErrEncryption) {
			t.Fatalf("key ID %q error = %v, want ErrEncryption", id, err)
		}
	}

	if _, err := EncryptEnvelope(ctx, &fakeKeyProvider{keyID: "k1", wrapErr: errors.New("boom")}, nil, nil); err == nil {
		t.Fatal("expected WrapDEK error to propagate")
	}
	if _, err := EncryptEnvelope(ctx, &fakeKeyProvider{keyID: "k1", wrapResult: []byte{}}, nil, nil); !errors.Is(err, ErrEncryption) {
		t.Fatalf("empty wrapped DEK error = %v, want ErrEncryption", err)
	}
	if _, err := EncryptEnvelope(ctx, &fakeKeyProvider{
		keyID:      "k1",
		wrapResult: make([]byte, math.MaxUint16+1),
	}, nil, nil); !errors.Is(err, ErrEncryption) {
		t.Fatalf("oversized wrapped DEK error = %v, want ErrEncryption", err)
	}
}

func TestDecryptEnvelopeValidation(t *testing.T) {
	ctx := context.Background()
	provider, err := NewStaticKeyProvider("k1", testKey())
	if err != nil {
		t.Fatalf("NewStaticKeyProvider: %v", err)
	}
	env, err := EncryptEnvelope(ctx, provider, nil, []byte("payload"))
	if err != nil {
		t.Fatalf("EncryptEnvelope: %v", err)
	}

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := DecryptEnvelope(cancelled, provider, nil, env); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled context error = %v, want context.Canceled", err)
	}

	// A nil option must be ignored rather than panic.
	if _, err := DecryptEnvelope(ctx, provider, nil, env, nil); err != nil {
		t.Fatalf("DecryptEnvelope with nil option: %v", err)
	}

	if _, err := DecryptEnvelope(ctx, nil, nil, env); !errors.Is(err, ErrDecryption) {
		t.Fatalf("nil provider error = %v, want ErrDecryption", err)
	}

	// Non-envelope input with no legacy material configured.
	if _, err := DecryptEnvelope(ctx, provider, nil, []byte("not an envelope"), WithLegacyKey(nil)); !errors.Is(err, ErrDecryption) {
		t.Fatalf("missing legacy fallback error = %v, want ErrDecryption", err)
	}
}

func TestDecryptEnvelopeTruncatedHeaders(t *testing.T) {
	ctx := context.Background()
	provider, err := NewStaticKeyProvider("k1", testKey())
	if err != nil {
		t.Fatalf("NewStaticKeyProvider: %v", err)
	}

	magic := []byte(EnvelopeMagic)
	cases := []struct {
		name string
		ct   []byte
	}{
		{"missing key ID length", append(bytes.Clone(magic), 0x00)},
		{"zero key ID length", append(bytes.Clone(magic), 0x00, 0x00, 0x00, 0x00)},
		{"truncated key ID", append(bytes.Clone(magic), 0x00, 0x05, 'a', 'b')},
		{"zero wrapped DEK length", append(bytes.Clone(magic), 0x00, 0x02, 'k', '1', 0x00, 0x00)},
		{"truncated wrapped DEK", append(bytes.Clone(magic), 0x00, 0x02, 'k', '1', 0x00, 0x05, 'a', 'b', 'c')},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DecryptEnvelope(ctx, provider, nil, tc.ct)
			if !errors.Is(err, ErrDecryption) {
				t.Fatalf("error = %v, want ErrDecryption", err)
			}
		})
	}
}

func TestDecryptEnvelopeUnwrapFailures(t *testing.T) {
	ctx := context.Background()
	provider, err := NewStaticKeyProvider("k1", testKey())
	if err != nil {
		t.Fatalf("NewStaticKeyProvider: %v", err)
	}
	env, err := EncryptEnvelope(ctx, provider, []byte("aad"), []byte("payload"))
	if err != nil {
		t.Fatalf("EncryptEnvelope: %v", err)
	}

	if _, err := DecryptEnvelope(ctx, &fakeKeyProvider{unwrapErr: errors.New("boom")}, nil, env); err == nil {
		t.Fatal("expected UnwrapDEK error to propagate")
	}
	if _, err := DecryptEnvelope(ctx, &fakeKeyProvider{unwrapResult: []byte("short")}, nil, env); !errors.Is(err, ErrDecryption) {
		t.Fatalf("short DEK error = %v, want ErrDecryption", err)
	}
}

func TestWrapUnwrapDEKContextAndValidation(t *testing.T) {
	ctx := context.Background()
	provider, err := NewStaticKeyProvider("k1", testKey())
	if err != nil {
		t.Fatalf("NewStaticKeyProvider: %v", err)
	}

	cancelled, cancel := context.WithCancel(ctx)
	cancel()

	if _, err := provider.WrapDEK(cancelled, make([]byte, EnvelopeKeySize)); !errors.Is(err, context.Canceled) {
		t.Fatalf("WrapDEK cancelled error = %v, want context.Canceled", err)
	}
	if _, err := provider.WrapDEK(ctx, nil); !errors.Is(err, ErrEncryption) {
		t.Fatalf("WrapDEK empty DEK error = %v, want ErrEncryption", err)
	}

	wrapped, err := provider.WrapDEK(ctx, make([]byte, EnvelopeKeySize))
	if err != nil {
		t.Fatalf("WrapDEK: %v", err)
	}

	if _, err := provider.UnwrapDEK(cancelled, "k1", wrapped); !errors.Is(err, context.Canceled) {
		t.Fatalf("UnwrapDEK cancelled error = %v, want context.Canceled", err)
	}
	if _, err := provider.UnwrapDEK(ctx, "k1", []byte("short")); !errors.Is(err, ErrDecryption) {
		t.Fatalf("UnwrapDEK short input error = %v, want ErrDecryption", err)
	}

	tampered := bytes.Clone(wrapped)
	tampered[len(tampered)-1] ^= 0xFF
	if _, err := provider.UnwrapDEK(ctx, "k1", tampered); !errors.Is(err, ErrDecryption) {
		t.Fatalf("UnwrapDEK tampered error = %v, want ErrDecryption", err)
	}
}

func TestDecryptEnvelopeLegacyKeyErrors(t *testing.T) {
	ctx := context.Background()
	provider, err := NewStaticKeyProvider("k1", testKey())
	if err != nil {
		t.Fatalf("NewStaticKeyProvider: %v", err)
	}

	// Legacy key of the wrong length is rejected.
	if _, err := DecryptEnvelope(ctx, provider, nil, []byte("not an envelope"), WithLegacyKey(make([]byte, 16))); !errors.Is(err, ErrDecryption) {
		t.Fatalf("short legacy key error = %v, want ErrDecryption", err)
	}

	// Ciphertext shorter than the nonce size.
	if _, err := DecryptEnvelope(ctx, provider, nil, []byte("short"), WithLegacyKey(testKey())); !errors.Is(err, ErrDecryption) {
		t.Fatalf("short legacy payload error = %v, want ErrDecryption", err)
	}

	// Structurally valid length but failing authentication.
	if _, err := DecryptEnvelope(ctx, provider, nil, make([]byte, chacha20poly1305.NonceSize+1), WithLegacyKey(testKey())); !errors.Is(err, ErrDecryption) {
		t.Fatalf("bad legacy ciphertext error = %v, want ErrDecryption", err)
	}
}
