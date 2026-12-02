package storage

import (
	"bytes"
	"testing"
)

func TestMemReaderBytes(t *testing.T) {
	data := []byte("hello")
	r := NewMemReader(data)
	if got := r.Bytes(); !bytes.Equal(got, data) {
		t.Fatalf("Bytes() = %q, want %q", got, data)
	}
}

func TestNewMemReaderFromBuffer(t *testing.T) {
	buf := bytes.NewBufferString("buffered")
	r := NewMemReaderFromBuffer(buf)

	size, err := r.Size()
	if err != nil {
		t.Fatalf("Size: %v", err)
	}
	if size != int64(len("buffered")) {
		t.Fatalf("Size = %d, want %d", size, len("buffered"))
	}

	out := make([]byte, len("buffered"))
	if _, err := r.ReadAt(out, 0); err != nil {
		t.Fatalf("ReadAt: %v", err)
	}
	if !bytes.Equal(out, []byte("buffered")) {
		t.Fatalf("ReadAt = %q, want %q", out, "buffered")
	}
}

func TestMemReaderReadAtOffsetOutOfRange(t *testing.T) {
	r := NewMemReader([]byte("hello"))

	for _, off := range []int64{-1, 6} {
		if _, err := r.ReadAt(make([]byte, 1), off); err == nil {
			t.Fatalf("expected error for offset %d", off)
		}
	}
}
