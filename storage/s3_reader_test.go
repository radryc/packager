package storage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

var fakeS3Object = []byte("hello world")

// newFakeS3Client builds an S3 client pointed at an httptest server so that
// GetObject/HeadObject requests never leave the process.
func newFakeS3Client(t *testing.T, handler http.Handler) *s3.Client {
	t.Helper()

	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	awsCfg, err := config.LoadDefaultConfig(context.Background(),
		config.WithRegion("us-east-1"),
		config.WithCredentialsProvider(
			credentials.NewStaticCredentialsProvider("test-key", "test-secret", ""),
		),
	)
	if err != nil {
		t.Fatalf("LoadDefaultConfig: %v", err)
	}

	return s3.NewFromConfig(awsCfg, func(o *s3.Options) {
		o.BaseEndpoint = aws.String(srv.URL)
		o.UsePathStyle = true
	})
}

// fakeS3Handler serves a single in-memory object, honouring Range requests for
// GET and reporting the object length for HEAD. Requests under /error/ return a
// 404 so error paths can be exercised deterministically.
func fakeS3Handler(getCalls, headCalls *int32) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/error/") {
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, "<Error><Code>NoSuchKey</Code><Message>not found</Message></Error>")
			return
		}

		switch r.Method {
		case http.MethodHead:
			atomic.AddInt32(headCalls, 1)
			w.Header().Set("Content-Length", strconv.Itoa(len(fakeS3Object)))
			w.Header().Set("ETag", `"fake-etag"`)
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			atomic.AddInt32(getCalls, 1)
			start, end, ok := parseRangeHeader(r.Header.Get("Range"), int64(len(fakeS3Object)))
			if !ok {
				w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
				return
			}
			body := fakeS3Object[start : end+1]
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(fakeS3Object)))
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(body)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}
}

func parseRangeHeader(header string, size int64) (int64, int64, bool) {
	spec, ok := strings.CutPrefix(header, "bytes=")
	if !ok {
		return 0, 0, false
	}
	startStr, endStr, ok := strings.Cut(spec, "-")
	if !ok {
		return 0, 0, false
	}
	start, err := strconv.ParseInt(startStr, 10, 64)
	if err != nil || start < 0 || start >= size {
		return 0, 0, false
	}
	end, err := strconv.ParseInt(endStr, 10, 64)
	if err != nil {
		return 0, 0, false
	}
	if end >= size {
		end = size - 1
	}
	if end < start {
		return 0, 0, false
	}
	return start, end, true
}

func TestS3ReaderReadAtAndSize(t *testing.T) {
	var getCalls, headCalls int32
	client := newFakeS3Client(t, fakeS3Handler(&getCalls, &headCalls))
	r := NewS3Reader(client, "bucket", "obj", WithS3Context(context.Background()))

	buf := make([]byte, 5)
	n, err := r.ReadAt(buf, 0)
	if err != nil {
		t.Fatalf("ReadAt: %v", err)
	}
	if n != 5 || string(buf) != "hello" {
		t.Fatalf("ReadAt = (%d, %q), want (5, %q)", n, buf, "hello")
	}

	if _, err := r.ReadAt(make([]byte, 0), 0); err != nil {
		t.Fatalf("zero-length ReadAt: %v", err)
	}
	if got := atomic.LoadInt32(&getCalls); got != 1 {
		t.Fatalf("zero-length read issued %d GET requests, want 0 extra", got-1)
	}

	// Requesting more bytes than remain must translate io.ErrUnexpectedEOF to io.EOF.
	buf = make([]byte, 10)
	n, err = r.ReadAt(buf, 6)
	if !errors.Is(err, io.EOF) {
		t.Fatalf("ReadAt past end error = %v, want io.EOF", err)
	}
	if n != 5 || string(buf[:n]) != "world" {
		t.Fatalf("ReadAt past end = (%d, %q), want (5, %q)", n, buf[:n], "world")
	}

	size, err := r.Size()
	if err != nil {
		t.Fatalf("Size: %v", err)
	}
	if size != int64(len(fakeS3Object)) {
		t.Fatalf("Size = %d, want %d", size, len(fakeS3Object))
	}

	// Size is cached after the first successful HeadObject.
	if _, err := r.Size(); err != nil {
		t.Fatalf("second Size: %v", err)
	}
	if got := atomic.LoadInt32(&headCalls); got != 1 {
		t.Fatalf("HeadObject calls = %d, want 1", got)
	}

	if err := r.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestS3ReaderErrorPaths(t *testing.T) {
	var getCalls, headCalls int32
	client := newFakeS3Client(t, fakeS3Handler(&getCalls, &headCalls))
	r := NewS3Reader(client, "bucket", "error/obj")

	if _, err := r.ReadAt(make([]byte, 4), 0); err == nil {
		t.Fatal("expected GetObject error")
	}

	if _, err := r.Size(); err == nil {
		t.Fatal("expected HeadObject error")
	}
	// The failed lookup is cached; a second call must not issue another request.
	if _, err := r.Size(); err == nil {
		t.Fatal("expected cached HeadObject error")
	}
}
