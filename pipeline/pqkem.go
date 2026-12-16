package pipeline

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"sync"
)

const (
	pqWrappedMagic     = "PKPQ"
	pqWrappedVersion   = byte(1)
	pqWrappedAlgHybrid = byte(1)

	pqAlgHybridName = "X25519MLKEM768"
	pqSaltSize      = 32
	pqNonceSize     = 12
	pqX25519PubSize = 32
)

// HybridKEMKeyPair holds an X25519 + ML-KEM-768 decapsulation key pair for
// post-quantum DEK wrapping in PKGRv2 envelopes.
type HybridKEMKeyPair struct {
	KeyID     string
	Algorithm string
	decap     *mlkem.DecapsulationKey768
	x25519    *ecdh.PrivateKey
}

// HybridKEMPublicKey is the encapsulation half of a HybridKEMKeyPair.
type HybridKEMPublicKey struct {
	KeyID     string
	Algorithm string
	mlkem     *mlkem.EncapsulationKey768
	x25519    *ecdh.PublicKey
}

// GenerateHybridKEMKeyPair generates a fresh X25519 + ML-KEM-768 key pair.
func GenerateHybridKEMKeyPair(keyID string) (*HybridKEMKeyPair, error) {
	if keyID == "" || len(keyID) > math.MaxUint16 {
		return nil, fmt.Errorf("%w: invalid key ID length %d", ErrEncryption, len(keyID))
	}
	decap, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, fmt.Errorf("%w: ml-kem-768 keygen: %v", ErrEncryption, err)
	}
	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("%w: x25519 keygen: %v", ErrEncryption, err)
	}
	return &HybridKEMKeyPair{
		KeyID:     keyID,
		Algorithm: pqAlgHybridName,
		decap:     decap,
		x25519:    xPriv,
	}, nil
}

// NewHybridKEMKeyPair reconstructs a hybrid KEM key pair from a 64-byte
// ML-KEM-768 seed and a 32-byte X25519 private key.
func NewHybridKEMKeyPair(keyID string, mlkemSeed, x25519Priv []byte) (*HybridKEMKeyPair, error) {
	if keyID == "" || len(keyID) > math.MaxUint16 {
		return nil, fmt.Errorf("%w: invalid key ID length %d", ErrEncryption, len(keyID))
	}
	decap, err := mlkem.NewDecapsulationKey768(mlkemSeed)
	if err != nil {
		return nil, fmt.Errorf("%w: ml-kem-768 key: %v", ErrEncryption, err)
	}
	xPriv, err := ecdh.X25519().NewPrivateKey(x25519Priv)
	if err != nil {
		return nil, fmt.Errorf("%w: x25519 key: %v", ErrEncryption, err)
	}
	return &HybridKEMKeyPair{
		KeyID:     keyID,
		Algorithm: pqAlgHybridName,
		decap:     decap,
		x25519:    xPriv,
	}, nil
}

// PublicKey returns the encapsulation public key half.
func (k *HybridKEMKeyPair) PublicKey() (*HybridKEMPublicKey, error) {
	if k == nil || k.decap == nil || k.x25519 == nil {
		return nil, fmt.Errorf("%w: uninitialised hybrid kem key pair", ErrEncryption)
	}
	return &HybridKEMPublicKey{
		KeyID:     k.KeyID,
		Algorithm: k.Algorithm,
		mlkem:     k.decap.EncapsulationKey(),
		x25519:    k.x25519.PublicKey(),
	}, nil
}

// MarshalJSON serializes the private hybrid KEM key pair.
func (k *HybridKEMKeyPair) MarshalJSON() ([]byte, error) {
	if k == nil || k.decap == nil || k.x25519 == nil {
		return nil, fmt.Errorf("%w: uninitialised hybrid kem key pair", ErrEncryption)
	}
	type wire struct {
		KeyID     string `json:"key_id"`
		Algorithm string `json:"algorithm"`
		MLKEM     string `json:"mlkem768_seed"`
		X25519    string `json:"x25519_private"`
	}
	return json.Marshal(wire{
		KeyID:     k.KeyID,
		Algorithm: k.Algorithm,
		MLKEM:     base64.StdEncoding.EncodeToString(k.decap.Bytes()),
		X25519:    base64.StdEncoding.EncodeToString(k.x25519.Bytes()),
	})
}

// UnmarshalJSON parses a serialized HybridKEMKeyPair.
func (k *HybridKEMKeyPair) UnmarshalJSON(data []byte) error {
	type wire struct {
		KeyID     string `json:"key_id"`
		Algorithm string `json:"algorithm"`
		MLKEM     string `json:"mlkem768_seed"`
		X25519    string `json:"x25519_private"`
	}
	var w wire
	if err := json.Unmarshal(data, &w); err != nil {
		return err
	}
	if w.Algorithm != "" && w.Algorithm != pqAlgHybridName {
		return fmt.Errorf("%w: unsupported algorithm %q", ErrEncryption, w.Algorithm)
	}
	seed, err := base64.StdEncoding.DecodeString(w.MLKEM)
	if err != nil {
		return fmt.Errorf("%w: decode mlkem seed: %v", ErrEncryption, err)
	}
	xPriv, err := base64.StdEncoding.DecodeString(w.X25519)
	if err != nil {
		return fmt.Errorf("%w: decode x25519 private: %v", ErrEncryption, err)
	}
	kp, err := NewHybridKEMKeyPair(w.KeyID, seed, xPriv)
	if err != nil {
		return err
	}
	*k = *kp
	return nil
}

// MarshalJSON serializes the public hybrid KEM key.
func (k *HybridKEMPublicKey) MarshalJSON() ([]byte, error) {
	if k == nil || k.mlkem == nil || k.x25519 == nil {
		return nil, fmt.Errorf("%w: uninitialised hybrid kem public key", ErrEncryption)
	}
	type wire struct {
		KeyID     string `json:"key_id"`
		Algorithm string `json:"algorithm"`
		MLKEM     string `json:"mlkem768_public"`
		X25519    string `json:"x25519_public"`
	}
	return json.Marshal(wire{
		KeyID:     k.KeyID,
		Algorithm: k.Algorithm,
		MLKEM:     base64.StdEncoding.EncodeToString(k.mlkem.Bytes()),
		X25519:    base64.StdEncoding.EncodeToString(k.x25519.Bytes()),
	})
}

// UnmarshalJSON parses a serialized HybridKEMPublicKey.
func (k *HybridKEMPublicKey) UnmarshalJSON(data []byte) error {
	type wire struct {
		KeyID     string `json:"key_id"`
		Algorithm string `json:"algorithm"`
		MLKEM     string `json:"mlkem768_public"`
		X25519    string `json:"x25519_public"`
	}
	var w wire
	if err := json.Unmarshal(data, &w); err != nil {
		return err
	}
	if w.KeyID == "" || len(w.KeyID) > math.MaxUint16 {
		return fmt.Errorf("%w: invalid key ID length %d", ErrEncryption, len(w.KeyID))
	}
	if w.Algorithm != "" && w.Algorithm != pqAlgHybridName {
		return fmt.Errorf("%w: unsupported algorithm %q", ErrEncryption, w.Algorithm)
	}
	mlkemRaw, err := base64.StdEncoding.DecodeString(w.MLKEM)
	if err != nil {
		return fmt.Errorf("%w: decode mlkem public: %v", ErrEncryption, err)
	}
	ek, err := mlkem.NewEncapsulationKey768(mlkemRaw)
	if err != nil {
		return fmt.Errorf("%w: mlkem public: %v", ErrEncryption, err)
	}
	xRaw, err := base64.StdEncoding.DecodeString(w.X25519)
	if err != nil {
		return fmt.Errorf("%w: decode x25519 public: %v", ErrEncryption, err)
	}
	xPub, err := ecdh.X25519().NewPublicKey(xRaw)
	if err != nil {
		return fmt.Errorf("%w: x25519 public: %v", ErrEncryption, err)
	}
	*k = HybridKEMPublicKey{
		KeyID:     w.KeyID,
		Algorithm: pqAlgHybridName,
		mlkem:     ek,
		x25519:    xPub,
	}
	return nil
}

// WrapDEK encapsulates a 32-byte DEK to k using X25519 + ML-KEM-768 and
// AES-256-GCM with an HKDF-SHA3-256 derived wrapping key.
func (k *HybridKEMPublicKey) WrapDEK(dek []byte) ([]byte, error) {
	if k == nil || k.mlkem == nil || k.x25519 == nil {
		return nil, fmt.Errorf("%w: uninitialised hybrid kem public key", ErrEncryption)
	}
	if len(dek) != EnvelopeKeySize {
		return nil, fmt.Errorf("%w: DEK must be %d bytes, got %d", ErrEncryption, EnvelopeKeySize, len(dek))
	}
	salt := make([]byte, pqSaltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, fmt.Errorf("%w: random salt: %v", ErrEncryption, err)
	}
	nonce := make([]byte, pqNonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("%w: random nonce: %v", ErrEncryption, err)
	}

	mlkemShared, kemCT := k.mlkem.Encapsulate()
	defer clear(mlkemShared)

	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("%w: x25519 ephemeral: %v", ErrEncryption, err)
	}
	xShared, err := eph.ECDH(k.x25519)
	if err != nil {
		return nil, fmt.Errorf("%w: x25519 ecdh: %v", ErrEncryption, err)
	}
	defer clear(xShared)

	ephPub := eph.PublicKey().Bytes()
	kek, err := derivePQKEK(mlkemShared, xShared, salt)
	if err != nil {
		return nil, err
	}
	defer clear(kek)

	aead, err := newPQAESGCM(kek)
	if err != nil {
		return nil, err
	}
	header := buildPQWrappedHeader(k.KeyID, salt, nonce, kemCT, ephPub)
	return aead.Seal(header, nonce, dek, header), nil
}

// UnwrapDEK decapsulates and authenticates a wrapped DEK produced by WrapDEK.
func (k *HybridKEMKeyPair) UnwrapDEK(wrappedDEK []byte) ([]byte, error) {
	if k == nil || k.decap == nil || k.x25519 == nil {
		return nil, fmt.Errorf("%w: uninitialised hybrid kem key pair", ErrDecryption)
	}
	keyID, salt, nonce, kemCT, ephPub, sealed, headerLen, err := parsePQWrappedHeader(wrappedDEK)
	if err != nil {
		return nil, err
	}
	if keyID != k.KeyID {
		return nil, fmt.Errorf("%w: %q (have %q)", ErrUnknownKey, keyID, k.KeyID)
	}

	mlkemShared, err := k.decap.Decapsulate(kemCT)
	if err != nil {
		return nil, fmt.Errorf("%w: ml-kem decapsulate: %v", ErrDecryption, err)
	}
	defer clear(mlkemShared)

	xPub, err := ecdh.X25519().NewPublicKey(ephPub)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid x25519 ephemeral key: %v", ErrDecryption, err)
	}
	xShared, err := k.x25519.ECDH(xPub)
	if err != nil {
		return nil, fmt.Errorf("%w: x25519 ecdh: %v", ErrDecryption, err)
	}
	defer clear(xShared)

	kek, err := derivePQKEK(mlkemShared, xShared, salt)
	if err != nil {
		return nil, err
	}
	defer clear(kek)

	aead, err := newPQAESGCM(kek)
	if err != nil {
		return nil, err
	}
	dek, err := aead.Open(nil, nonce, sealed, wrappedDEK[:headerLen])
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDecryption, err)
	}
	if len(dek) != EnvelopeKeySize {
		clear(dek)
		return nil, fmt.Errorf("%w: unwrapped DEK length %d", ErrDecryption, len(dek))
	}
	return dek, nil
}

// HybridKEMKeyProvider adapts a HybridKEMKeyPair to pipeline.KeyProvider so
// PKGRv2 envelopes wrap DEKs post-quantum with X25519 + ML-KEM-768.
type HybridKEMKeyProvider struct {
	pair *HybridKEMKeyPair
	pub  *HybridKEMPublicKey
}

// NewHybridKEMKeyProvider wraps pair as a KeyProvider.
func NewHybridKEMKeyProvider(pair *HybridKEMKeyPair) (*HybridKEMKeyProvider, error) {
	if pair == nil {
		return nil, fmt.Errorf("%w: nil hybrid kem key pair", ErrEncryption)
	}
	pub, err := pair.PublicKey()
	if err != nil {
		return nil, err
	}
	return &HybridKEMKeyProvider{pair: pair, pub: pub}, nil
}

// KeyID returns the key identifier.
func (p *HybridKEMKeyProvider) KeyID() string {
	if p == nil || p.pair == nil {
		return ""
	}
	return p.pair.KeyID
}

// WrapDEK encapsulates dek using X25519 + ML-KEM-768.
func (p *HybridKEMKeyProvider) WrapDEK(ctx context.Context, dek []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if p == nil || p.pub == nil {
		return nil, fmt.Errorf("%w: uninitialised hybrid kem provider", ErrEncryption)
	}
	return p.pub.WrapDEK(dek)
}

// UnwrapDEK decapsulates wrappedDEK if keyID matches the provider's key.
func (p *HybridKEMKeyProvider) UnwrapDEK(ctx context.Context, keyID string, wrappedDEK []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if p == nil || p.pair == nil {
		return nil, fmt.Errorf("%w: uninitialised hybrid kem provider", ErrDecryption)
	}
	if keyID != p.pair.KeyID {
		return nil, fmt.Errorf("%w: %q", ErrUnknownKey, keyID)
	}
	return p.pair.UnwrapDEK(wrappedDEK)
}

// HybridKEMKeyRingProvider is a concurrency-safe KeyProvider supporting
// rotation across multiple X25519 + ML-KEM-768 key pairs.
type HybridKEMKeyRingProvider struct {
	mu          sync.RWMutex
	activeKeyID string
	pairs       map[string]*HybridKEMKeyPair
	pubs        map[string]*HybridKEMPublicKey
}

// NewHybridKEMKeyRingProvider constructs a rotating post-quantum KeyProvider.
func NewHybridKEMKeyRingProvider(activeKeyID string, pairs ...*HybridKEMKeyPair) (*HybridKEMKeyRingProvider, error) {
	if activeKeyID == "" || len(activeKeyID) > math.MaxUint16 {
		return nil, fmt.Errorf("%w: invalid active key ID length %d", ErrEncryption, len(activeKeyID))
	}
	if len(pairs) == 0 {
		return nil, fmt.Errorf("%w: hybrid key ring cannot be empty", ErrEncryption)
	}
	r := &HybridKEMKeyRingProvider{
		activeKeyID: activeKeyID,
		pairs:       make(map[string]*HybridKEMKeyPair, len(pairs)),
		pubs:        make(map[string]*HybridKEMPublicKey, len(pairs)),
	}
	for _, pair := range pairs {
		if err := r.AddKey(pair); err != nil {
			return nil, err
		}
	}
	if _, ok := r.pairs[activeKeyID]; !ok {
		return nil, fmt.Errorf("%w: active key ID %q not present in key ring", ErrUnknownKey, activeKeyID)
	}
	return r, nil
}

// KeyID returns the currently active wrapping key ID.
func (r *HybridKEMKeyRingProvider) KeyID() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.activeKeyID
}

// WrapDEK encapsulates dek under the active X25519 + ML-KEM-768 public key.
func (r *HybridKEMKeyRingProvider) WrapDEK(ctx context.Context, dek []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.mu.RLock()
	activeID := r.activeKeyID
	pub := r.pubs[activeID]
	r.mu.RUnlock()
	if pub == nil {
		return nil, fmt.Errorf("%w: active key %q missing", ErrUnknownKey, activeID)
	}
	return pub.WrapDEK(dek)
}

// UnwrapDEK decapsulates wrappedDEK using any historical or active key in the ring.
func (r *HybridKEMKeyRingProvider) UnwrapDEK(ctx context.Context, keyID string, wrappedDEK []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.mu.RLock()
	pair := r.pairs[keyID]
	r.mu.RUnlock()
	if pair == nil {
		return nil, fmt.Errorf("%w: %q", ErrUnknownKey, keyID)
	}
	return pair.UnwrapDEK(wrappedDEK)
}

// AddKey registers a historical or staged key pair without changing the active key.
func (r *HybridKEMKeyRingProvider) AddKey(pair *HybridKEMKeyPair) error {
	if pair == nil {
		return fmt.Errorf("%w: nil hybrid kem key pair", ErrEncryption)
	}
	pub, err := pair.PublicKey()
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pairs[pair.KeyID] = pair
	r.pubs[pair.KeyID] = pub
	return nil
}

// Rotate adds pair and promotes its KeyID to be the active wrapping key while
// retaining all prior keys for unwrapping historical envelopes.
func (r *HybridKEMKeyRingProvider) Rotate(pair *HybridKEMKeyPair) error {
	if err := r.AddKey(pair); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.activeKeyID = pair.KeyID
	return nil
}

var (
	_ KeyProvider = (*HybridKEMKeyProvider)(nil)
	_ KeyProvider = (*HybridKEMKeyRingProvider)(nil)
)

func buildPQWrappedHeader(keyID string, salt, nonce, kemCT, ephPub []byte) []byte {
	headerLen := 4 + 1 + 1 + 2 + len(keyID) + len(salt) + len(nonce) + 2 + len(kemCT) + 1 + len(ephPub)
	out := make([]byte, headerLen)
	pos := 0
	pos += copy(out[pos:], pqWrappedMagic)
	out[pos] = pqWrappedVersion
	pos++
	out[pos] = pqWrappedAlgHybrid
	pos++
	binary.BigEndian.PutUint16(out[pos:pos+2], uint16(len(keyID)))
	pos += 2
	pos += copy(out[pos:], keyID)
	pos += copy(out[pos:], salt)
	pos += copy(out[pos:], nonce)
	binary.BigEndian.PutUint16(out[pos:pos+2], uint16(len(kemCT)))
	pos += 2
	pos += copy(out[pos:], kemCT)
	out[pos] = byte(len(ephPub))
	pos++
	copy(out[pos:], ephPub)
	return out
}

func parsePQWrappedHeader(data []byte) (keyID string, salt, nonce, kemCT, ephPub, sealed []byte, headerLen int, err error) {
	minHeader := 4 + 1 + 1 + 2 + 1 + pqSaltSize + pqNonceSize + 2 + 1 + pqX25519PubSize
	if len(data) < minHeader {
		return "", nil, nil, nil, nil, nil, 0, fmt.Errorf("%w: wrapped PQ DEK truncated", ErrDecryption)
	}
	if string(data[:4]) != pqWrappedMagic {
		return "", nil, nil, nil, nil, nil, 0, fmt.Errorf("%w: invalid wrapped PQ DEK magic", ErrDecryption)
	}
	pos := 4
	if data[pos] != pqWrappedVersion {
		return "", nil, nil, nil, nil, nil, 0, fmt.Errorf("%w: unsupported PQ DEK version %d", ErrDecryption, data[pos])
	}
	pos++
	if data[pos] != pqWrappedAlgHybrid {
		return "", nil, nil, nil, nil, nil, 0, fmt.Errorf("%w: unsupported PQ DEK algorithm %d", ErrDecryption, data[pos])
	}
	pos++
	keyIDLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2
	if keyIDLen == 0 || len(data) < pos+keyIDLen+pqSaltSize+pqNonceSize+2+1 {
		return "", nil, nil, nil, nil, nil, 0, fmt.Errorf("%w: invalid PQ DEK key ID", ErrDecryption)
	}
	keyID = string(data[pos : pos+keyIDLen])
	pos += keyIDLen
	salt = data[pos : pos+pqSaltSize]
	pos += pqSaltSize
	nonce = data[pos : pos+pqNonceSize]
	pos += pqNonceSize
	kemLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2
	if kemLen == 0 || len(data) < pos+kemLen+1 {
		return "", nil, nil, nil, nil, nil, 0, fmt.Errorf("%w: invalid PQ KEM ciphertext length", ErrDecryption)
	}
	kemCT = data[pos : pos+kemLen]
	pos += kemLen
	ephLen := int(data[pos])
	pos++
	if ephLen != pqX25519PubSize || len(data) < pos+ephLen+1 {
		return "", nil, nil, nil, nil, nil, 0, fmt.Errorf("%w: invalid PQ X25519 ephemeral length %d", ErrDecryption, ephLen)
	}
	ephPub = data[pos : pos+ephLen]
	pos += ephLen
	return keyID, salt, nonce, kemCT, ephPub, data[pos:], pos, nil
}

func derivePQKEK(mlkemShared, xShared, salt []byte) ([]byte, error) {
	h := sha3.New256()
	writeLP := func(b []byte) {
		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(b)))
		_, _ = h.Write(lenBuf[:])
		_, _ = h.Write(b)
	}
	writeLP([]byte("packager-pq-kem-combiner-v1"))
	writeLP([]byte(pqAlgHybridName))
	writeLP(mlkemShared)
	writeLP(xShared)
	ikm := h.Sum(nil)
	defer clear(ikm)

	kek, err := hkdf.Key(sha3.New256, ikm, salt, "packager/pq/v1/kek/"+pqAlgHybridName, EnvelopeKeySize)
	if err != nil {
		return nil, fmt.Errorf("%w: hkdf-sha3-256: %v", ErrEncryption, err)
	}
	return kek, nil
}

func newPQAESGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("%w: aes-256: %v", ErrEncryption, err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("%w: aes-gcm: %v", ErrEncryption, err)
	}
	return aead, nil
}
