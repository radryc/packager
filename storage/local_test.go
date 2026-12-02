package storage

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestLocalFileReaderReadSizeClose(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "data.bin")
	content := []byte("0123456789")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	r, err := NewLocalFileReader(path)
	if err != nil {
		t.Fatalf("NewLocalFileReader: %v", err)
	}

	size, err := r.Size()
	if err != nil {
		t.Fatalf("Size: %v", err)
	}
	if size != int64(len(content)) {
		t.Fatalf("Size = %d, want %d", size, len(content))
	}

	buf := make([]byte, 4)
	n, err := r.ReadAt(buf, 2)
	if err != nil {
		t.Fatalf("ReadAt: %v", err)
	}
	if n != 4 || string(buf) != "2345" {
		t.Fatalf("ReadAt = (%d, %q), want (4, %q)", n, buf, "2345")
	}

	// A read that extends past EOF must return the short count and io.EOF.
	buf = make([]byte, 4)
	n, err = r.ReadAt(buf, int64(len(content)-2))
	if n != 2 || !errors.Is(err, io.EOF) {
		t.Fatalf("ReadAt past EOF = (%d, %v), want (2, io.EOF)", n, err)
	}

	if err := r.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Operating on a closed reader must surface the underlying file error.
	if _, err := r.ReadAt(make([]byte, 1), 0); err == nil {
		t.Fatal("expected error reading from closed local reader")
	}
	if _, err := r.Size(); err == nil {
		t.Fatal("expected error calling Size on closed local reader")
	}
}

func TestNewLocalFileReaderMissingFile(t *testing.T) {
	_, err := NewLocalFileReader(filepath.Join(t.TempDir(), "does-not-exist"))
	if err == nil {
		t.Fatal("expected error opening a missing file")
	}
}
