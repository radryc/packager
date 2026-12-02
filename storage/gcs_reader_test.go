package storage

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

var fakeGCSObject = []byte("0123456789abcde")

// newFakeGCSReader wires a GCS client to an in-process fake of the GCS JSON
// API using STORAGE_EMULATOR_HOST, then returns a reader for fakeObject.
func newFakeGCSReader(t *testing.T, object string, mediaCalls, attrCalls *int32) *GCSReader {
	t.Helper()

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/missing") || strings.Contains(r.URL.Path, "/error/") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":{"code":404,"message":"not found"}}`)
			return
		}

		// Reads use the XML API (path /{bucket}/{object}); metadata uses the
		// JSON API (path /storage/v1/...).
		if !strings.HasPrefix(r.URL.Path, "/storage/v1/") || r.URL.Query().Get("alt") == "media" {
			atomic.AddInt32(mediaCalls, 1)
			start, end, ok := parseRangeHeader(r.Header.Get("Range"), int64(len(fakeGCSObject)))
			if !ok {
				w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
				return
			}
			body := fakeGCSObject[start : end+1]
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(fakeGCSObject)))
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(body)
			return
		}

		atomic.AddInt32(attrCalls, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"kind":"storage#object","name":%q,"bucket":"bucket","size":"%d"}`, object, len(fakeGCSObject))
	})

	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	t.Setenv("STORAGE_EMULATOR_HOST", srv.URL)

	client, err := NewGCSClient(context.Background(), GCSConfig{})
	if err != nil {
		t.Fatalf("NewGCSClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	return NewGCSReader(client.Bucket("bucket"), object, WithGCSContext(context.Background()))
}

func TestGCSReaderReadAtAndSize(t *testing.T) {
	var mediaCalls, attrCalls int32
	r := newFakeGCSReader(t, "obj", &mediaCalls, &attrCalls)

	buf := make([]byte, 5)
	n, err := r.ReadAt(buf, 0)
	if err != nil {
		t.Fatalf("ReadAt: %v", err)
	}
	if n != 5 || string(buf) != "01234" {
		t.Fatalf("ReadAt = (%d, %q), want (5, %q)", n, buf, "01234")
	}

	if _, err := r.ReadAt(make([]byte, 0), 0); err != nil {
		t.Fatalf("zero-length ReadAt: %v", err)
	}
	if got := atomic.LoadInt32(&mediaCalls); got != 1 {
		t.Fatalf("media requests after zero-length read = %d, want 1", got)
	}

	// A range that extends past the end of the object is a short read.
	buf = make([]byte, 10)
	n, err = r.ReadAt(buf, 10)
	if err != io.EOF {
		t.Fatalf("ReadAt past end error = %v, want io.EOF", err)
	}
	if n != 5 || string(buf[:n]) != "abcde" {
		t.Fatalf("ReadAt past end = (%d, %q), want (5, %q)", n, buf[:n], "abcde")
	}

	size, err := r.Size()
	if err != nil {
		t.Fatalf("Size: %v", err)
	}
	if size != int64(len(fakeGCSObject)) {
		t.Fatalf("Size = %d, want %d", size, len(fakeGCSObject))
	}
	if _, err := r.Size(); err != nil {
		t.Fatalf("second Size: %v", err)
	}
	if got := atomic.LoadInt32(&attrCalls); got != 1 {
		t.Fatalf("Attrs calls = %d, want 1", got)
	}
}

func TestGCSReaderErrorPaths(t *testing.T) {
	var mediaCalls, attrCalls int32
	r := newFakeGCSReader(t, "missing", &mediaCalls, &attrCalls)

	if _, err := r.ReadAt(make([]byte, 4), 0); err == nil {
		t.Fatal("expected NewRangeReader error")
	}
	if _, err := r.Size(); err == nil {
		t.Fatal("expected Attrs error")
	}
	// The failed Attrs lookup is cached.
	if _, err := r.Size(); err == nil {
		t.Fatal("expected cached Attrs error")
	}
}

func TestNewGCSReaderFromConfigWithEmulator(t *testing.T) {
	var mediaCalls, attrCalls int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/storage/v1/") {
			atomic.AddInt32(&mediaCalls, 1)
			w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-%d/%d", len(fakeGCSObject)-1, len(fakeGCSObject)))
			w.Header().Set("Content-Length", strconv.Itoa(len(fakeGCSObject)))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(fakeGCSObject)
			return
		}
		atomic.AddInt32(&attrCalls, 1)
		_, _ = fmt.Fprintf(w, `{"name":"obj","size":"%d"}`, len(fakeGCSObject))
	})
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	t.Setenv("STORAGE_EMULATOR_HOST", srv.URL)

	ctx := context.Background()
	r, err := NewGCSReaderFromConfig(ctx, GCSConfig{}, "bucket", "obj", WithGCSContext(ctx))
	if err != nil {
		t.Fatalf("NewGCSReaderFromConfig: %v", err)
	}
	defer r.Close()

	buf := make([]byte, len(fakeGCSObject))
	n, err := r.ReadAt(buf, 0)
	if err != nil {
		t.Fatalf("ReadAt: %v", err)
	}
	if n != len(fakeGCSObject) {
		t.Fatalf("ReadAt n = %d, want %d", n, len(fakeGCSObject))
	}
}

func TestNewGCSReaderFromConfigInvalidCredentials(t *testing.T) {
	if _, err := NewGCSReaderFromConfig(context.Background(), GCSConfig{
		CredentialsJSON: []byte("not-valid-json"),
	}, "bucket", "obj"); err == nil {
		t.Fatal("expected error propagating from client creation")
	}
}

func TestNewGCSClientInvalidCredentials(t *testing.T) {
	if _, err := NewGCSClient(context.Background(), GCSConfig{
		CredentialsJSON: []byte("not-valid-json"),
	}); err == nil {
		t.Fatal("expected error for invalid credentials JSON")
	}

	if _, err := NewGCSClient(context.Background(), GCSConfig{
		CredentialsFile: "/nonexistent/credentials.json",
	}); err == nil {
		t.Fatal("expected error for missing credentials file")
	}
}
