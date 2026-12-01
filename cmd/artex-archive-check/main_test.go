package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func setS3Env(t *testing.T, endpoint string) {
	t.Setenv("ARTEX_ARCHIVE_STORAGE", "s3")
	t.Setenv("ARTEX_ARCHIVE_S3_ENDPOINT", endpoint)
	t.Setenv("ARTEX_ARCHIVE_S3_BUCKET", "test-bucket")
	t.Setenv("ARTEX_ARCHIVE_S3_ACCESS_KEY_ID", "test")
	t.Setenv("ARTEX_ARCHIVE_S3_SECRET_ACCESS_KEY", "test")
	t.Setenv("ARTEX_ARCHIVE_S3_PATH_STYLE", "true")
}

func TestCheckRejectsMissingOrBadConfig(t *testing.T) {
	for _, tc := range []struct{ storage, endpoint, want string }{
		{"", "", "not configured"},
		{"local", "", "not configured"},
		{"ftp", "", "must be local or s3"},
		{"s3", "http://example.com", "HTTPS origin"},
	} {
		t.Setenv("ARTEX_ARCHIVE_STORAGE", tc.storage)
		t.Setenv("ARTEX_ARCHIVE_S3_ENDPOINT", tc.endpoint)
		t.Setenv("ARTEX_ARCHIVE_S3_BUCKET", "test-bucket")
		if err := check(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("storage=%q endpoint=%q: err=%v, want %q", tc.storage, tc.endpoint, err, tc.want)
		}
	}
}

// fakeS3 is a single-object S3: just enough for upload, readback and delete.
func fakeS3(t *testing.T, failPut bool) (*httptest.Server, *[]string) {
	var mu sync.Mutex
	var object []byte
	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, r.Method)
		w.Header().Set("ETag", `"etag"`)
		switch r.Method {
		case "PUT":
			if failPut {
				w.WriteHeader(403) // not retried by the SDK, keeps the test fast
				return
			}
			object, _ = io.ReadAll(r.Body)
		case "HEAD":
			w.Header().Set("X-Amz-Server-Side-Encryption", "AES256")
			w.Header().Set("Content-Length", strconv.Itoa(len(object)))
		case "GET":
			var start, end int
			if _, err := fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-%d", &start, &end); err != nil || end >= len(object) {
				w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
				return
			}
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(object)))
			w.Header().Set("Content-Length", strconv.Itoa(end-start+1))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(object[start : end+1])
		case "DELETE":
			object = nil
			w.WriteHeader(204)
		default:
			w.WriteHeader(400)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

func TestCheckRoundTrip(t *testing.T) {
	srv, calls := fakeS3(t, false)
	setS3Env(t, srv.URL)
	if err := check(); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(*calls, " ")
	for _, m := range []string{"PUT", "GET", "DELETE"} {
		if !strings.Contains(got, m) {
			t.Fatalf("calls %q missing %s", got, m)
		}
	}
}

// A failed upload is reported, and the deferred cleanup still tries a delete.
func TestCheckReportsUploadFailure(t *testing.T) {
	srv, calls := fakeS3(t, true)
	setS3Env(t, srv.URL)
	if err := check(); err == nil {
		t.Fatal("check passed against a failing store")
	}
	if got := strings.Join(*calls, " "); !strings.Contains(got, "DELETE") {
		t.Fatalf("calls %q: cleanup delete not attempted", got)
	}
}
