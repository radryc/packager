package pipeline

import (
	"bytes"
	"errors"
	"testing"
)

func TestPipelineResetEncoder(t *testing.T) {
	p, err := NewPipeline(testKey())
	if err != nil {
		t.Fatalf("NewPipeline: %v", err)
	}
	defer p.Close()

	original := []byte("compress me before and after an encoder reset")
	p.ResetEncoder()

	after := p.Compress(original)
	got, err := p.Decompress(after)
	if err != nil {
		t.Fatalf("Decompress after reset: %v", err)
	}
	if !bytes.Equal(got, original) {
		t.Fatalf("round-trip after reset = %q, want %q", got, original)
	}
	// Resetting must leave a working (non-nil) encoder behind.
	if len(after) == 0 {
		t.Fatal("expected non-empty compressed output after reset")
	}
}

func TestPipelineCloseIdempotent(t *testing.T) {
	p, err := NewPipeline(testKey())
	if err != nil {
		t.Fatalf("NewPipeline: %v", err)
	}

	p.Close()
	if p.encoder != nil || p.decoder != nil {
		t.Fatal("Close must release encoder and decoder")
	}
	// A second Close must be a no-op rather than panicking.
	p.Close()

	// ResetEncoder after Close must also be a no-op.
	p.ResetEncoder()
	if p.encoder != nil {
		t.Fatal("ResetEncoder must not resurrect a closed encoder")
	}
}

func TestDecompressInvalidData(t *testing.T) {
	p, err := NewPipeline(testKey())
	if err != nil {
		t.Fatalf("NewPipeline: %v", err)
	}
	defer p.Close()

	if _, err := p.Decompress([]byte("this is not zstd data")); !errors.Is(err, ErrDecompression) {
		t.Fatalf("Decompress error = %v, want ErrDecompression", err)
	}
}

func TestUnpackErrorPaths(t *testing.T) {
	p, err := NewPipeline(testKey())
	if err != nil {
		t.Fatalf("NewPipeline: %v", err)
	}
	defer p.Close()

	// Decryption failure surfaces before decompression.
	if _, err := p.Unpack([]byte("not ciphertext"), false, true); !errors.Is(err, ErrDecryption) {
		t.Fatalf("Unpack decrypt error = %v, want ErrDecryption", err)
	}

	// Decompression failure on plaintext input.
	if _, err := p.Unpack([]byte("not compressed"), true, false); !errors.Is(err, ErrDecompression) {
		t.Fatalf("Unpack decompress error = %v, want ErrDecompression", err)
	}
}

func TestPackUnpackNeitherMode(t *testing.T) {
	p, err := NewPipeline(testKey())
	if err != nil {
		t.Fatalf("NewPipeline: %v", err)
	}
	defer p.Close()

	original := []byte("passthrough payload")
	packed, err := p.Pack(original, false, false)
	if err != nil {
		t.Fatalf("Pack: %v", err)
	}
	if !bytes.Equal(packed, original) {
		t.Fatalf("Pack(no-op) = %q, want %q", packed, original)
	}
	unpacked, err := p.Unpack(packed, false, false)
	if err != nil {
		t.Fatalf("Unpack: %v", err)
	}
	if !bytes.Equal(unpacked, original) {
		t.Fatalf("Unpack(no-op) = %q, want %q", unpacked, original)
	}
}
