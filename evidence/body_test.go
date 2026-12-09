package evidence

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// stagingEntries lists what a write left behind in the staging directory.
func stagingEntries(t *testing.T, dir string) []os.DirEntry {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(dir, ".staging"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return entries
}

// writeBlob stores body through writeBody and returns its hash.
func writeBlob(t *testing.T, s *Store, body []byte) string {
	t.Helper()
	hash, err := s.writeBody(bytes.NewReader(body), int64(len(body)), "")
	if err != nil {
		t.Fatal(err)
	}
	return hash
}

// hashPath accepts only a lowercase 64-hex sha256 and shards it by its first byte.
func TestHashPath(t *testing.T) {
	good := sha256Hex([]byte("x"))
	if got, err := hashPath("/ev", good); err != nil || got != filepath.Join("/ev", "blobs", good[:2], good+".bin") {
		t.Fatalf("hashPath(valid) = (%q, %v)", got, err)
	}
	for name, hash := range map[string]string{
		"empty":     "",
		"too short": good[:63],
		"too long":  good + "0",
		"uppercase": strings.ToUpper(good),
		"non-hex":   "g" + good[1:],
		"traversal": "../" + good[3:],
	} {
		if _, err := hashPath("/ev", hash); err == nil || err.Error() != "invalid evidence hash" {
			t.Errorf("%s: err = %v, want invalid evidence hash", name, err)
		}
	}
}

// verifyFile passes only when both the length and the sha256 match.
func TestVerifyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "b")
	body := []byte("evidence")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	hash := sha256Hex(body)
	if err := verifyFile(path, hash, int64(len(body))); err != nil {
		t.Fatalf("matching file rejected: %v", err)
	}
	for name, tc := range map[string]struct {
		hash   string
		length int64
	}{
		"wrong length": {hash, int64(len(body)) + 1},
		"wrong hash":   {sha256Hex([]byte("other")), int64(len(body))},
	} {
		if err := verifyFile(path, tc.hash, tc.length); err == nil || !strings.Contains(err.Error(), "evidence body verification failed: "+tc.hash) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if err := verifyFile(filepath.Join(t.TempDir(), "missing"), hash, 1); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file: err = %v", err)
	}
}

// writeBody stores a body at its content address, leaves no staging file, and
// a repeat write of the same body reuses the blob and refreshes its GC clock.
func TestWriteBodyContentAddressed(t *testing.T) {
	s := &Store{Dir: t.TempDir()}
	body := []byte("hello evidence")
	hash := writeBlob(t, s, body)
	if hash != sha256Hex(body) {
		t.Fatalf("hash = %s, want sha256 of body", hash)
	}
	path, err := hashPath(s.Dir, hash)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, body) {
		t.Fatalf("blob = %q (%v)", got, err)
	}
	if left := stagingEntries(t, s.Dir); len(left) != 0 {
		t.Fatalf("staging left %d file(s)", len(left))
	}

	old := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	again, err := s.writeBody(bytes.NewReader(body), int64(len(body)), hash)
	if err != nil || again != hash {
		t.Fatalf("repeat write = (%s, %v)", again, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if time.Since(info.ModTime()) > time.Hour {
		t.Fatalf("repeat write kept mtime %v; the GC grace period was not refreshed", info.ModTime())
	}
	if left := stagingEntries(t, s.Dir); len(left) != 0 {
		t.Fatalf("repeat write left %d staging file(s)", len(left))
	}
}

// writeBody refuses a short read, a hash that differs from the capture's, a
// failing reader and a corrupted existing blob — and never leaves staging files
// or a new blob behind.
func TestWriteBodyRejects(t *testing.T) {
	body := []byte("hello")
	readErr := errors.New("disk gone")
	for _, tc := range []struct {
		name    string
		r       io.Reader
		length  int64
		hash    string
		corrupt bool // pre-seed a damaged blob at the body's address
		msg     string
		is      error
	}{
		{name: "short body", r: bytes.NewReader(body), length: 6, msg: "incomplete body: expected 6 bytes, read 5 bytes"},
		{name: "long body", r: bytes.NewReader(body), length: 4, msg: "incomplete body: expected 4 bytes, read 5 bytes"},
		{name: "capture hash mismatch", r: bytes.NewReader(body), length: 5, hash: sha256Hex([]byte("other")), msg: "original traffic body hash mismatch"},
		{name: "reader error", r: iotest.ErrReader(readErr), length: 5, is: readErr},
		{name: "corrupted existing blob", r: bytes.NewReader(body), length: 5, corrupt: true, msg: "evidence body verification failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Store{Dir: t.TempDir()}
			path, _ := hashPath(s.Dir, sha256Hex(body))
			if tc.corrupt {
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte("HELLO"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			_, err := s.writeBody(tc.r, tc.length, tc.hash)
			if err == nil {
				t.Fatal("write accepted")
			}
			if tc.msg != "" && !strings.Contains(err.Error(), tc.msg) {
				t.Fatalf("err = %v, want %q", err, tc.msg)
			}
			if tc.is != nil && !errors.Is(err, tc.is) {
				t.Fatalf("err = %v, want %v", err, tc.is)
			}
			if left := stagingEntries(t, s.Dir); len(left) != 0 {
				t.Fatalf("staging left %d file(s)", len(left))
			}
			if got, _ := os.ReadFile(path); !tc.corrupt && got != nil {
				t.Fatalf("rejected write still created blob %q", got)
			} else if tc.corrupt && string(got) != "HELLO" {
				t.Fatalf("corrupted blob replaced by %q", got)
			}
		})
	}
}

// OpenBody serves the requested side after verifying it, and rejects an unknown
// side, a malformed hash, a tampered blob and a missing one.
func TestOpenBody(t *testing.T) {
	s := &Store{Dir: t.TempDir()}
	req, resp := []byte("GET body"), []byte("response body")
	snap := db.TrafficEvidenceSnapshot{ReqHash: writeBlob(t, s, req), ReqLen: int64(len(req)), RespHash: writeBlob(t, s, resp), RespLen: int64(len(resp))}
	for side, want := range map[string][]byte{"request": req, "response": resp} {
		f, n, err := s.OpenBody(snap, side)
		if err != nil {
			t.Fatalf("%s: %v", side, err)
		}
		got, err := io.ReadAll(f)
		f.Close()
		if err != nil || !bytes.Equal(got, want) || n != int64(len(want)) {
			t.Fatalf("%s = %q (len %d, %v), want %q", side, got, n, err, want)
		}
	}
	if _, _, err := s.OpenBody(snap, "headers"); err == nil || err.Error() != "side must be request or response" {
		t.Fatalf("unknown side: %v", err)
	}
	bad := snap
	bad.ReqHash = "nothex"
	if _, _, err := s.OpenBody(bad, "request"); err == nil || err.Error() != "invalid evidence hash" {
		t.Fatalf("malformed hash: %v", err)
	}
	missing := snap
	missing.RespHash = sha256Hex([]byte("never written"))
	if _, _, err := s.OpenBody(missing, "response"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing blob: %v", err)
	}
	path, _ := hashPath(s.Dir, snap.RespHash)
	if err := os.WriteFile(path, []byte("RESPONSE BODY"), 0o600); err != nil {
		t.Fatal(err)
	}
	if f, _, err := s.OpenBody(snap, "response"); err == nil || !strings.Contains(err.Error(), "verification failed") {
		if f != nil {
			f.Close()
		}
		t.Fatalf("tampered blob served: %v", err)
	}
}

// copySnapshots writes verified copies of both sides into dest, is idempotent
// over an identical copy, and refuses a damaged copy or a missing source.
func TestCopySnapshotsIntoDestination(t *testing.T) {
	s := &Store{Dir: t.TempDir()}
	req, resp := []byte("req"), []byte("resp")
	snap := db.TrafficEvidenceSnapshot{ReqHash: writeBlob(t, s, req), ReqLen: 3, RespHash: writeBlob(t, s, resp), RespLen: 4}
	dest := t.TempDir()
	for i := 0; i < 2; i++ { // the second pass meets the existing copies
		if err := s.copySnapshots([]db.TrafficEvidenceSnapshot{snap}, dest); err != nil {
			t.Fatalf("pass %d: %v", i, err)
		}
	}
	for hash, want := range map[string][]byte{snap.ReqHash: req, snap.RespHash: resp} {
		path, _ := hashPath(dest, hash)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			t.Fatalf("copy %s: %v (mode %v), want a regular file", hash, err, info)
		}
		if got, _ := os.ReadFile(path); !bytes.Equal(got, want) {
			t.Fatalf("copy %s = %q, want %q", hash, got, want)
		}
	}

	damaged := t.TempDir()
	path, _ := hashPath(damaged, snap.ReqHash)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("REQ"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.copySnapshots([]db.TrafficEvidenceSnapshot{snap}, damaged); err == nil || !strings.Contains(err.Error(), "verification failed") {
		t.Fatalf("damaged destination copy accepted: %v", err)
	}

	gone := snap
	gone.RespHash = sha256Hex([]byte("absent"))
	if err := s.copySnapshots([]db.TrafficEvidenceSnapshot{gone}, t.TempDir()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing source: %v", err)
	}
}

// TrafficExists answers from the live capture and refuses without a store.
func TestTrafficExists(t *testing.T) {
	var nilStore *Store
	if ok, err := nilStore.TrafficExists(context.Background(), "x"); ok || err == nil || err.Error() != "evidence store unavailable" {
		t.Fatalf("nil store = (%v, %v)", ok, err)
	}
	dir := t.TempDir()
	tr, err := traffic.Open(filepath.Join(dir, "traffic"), ":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	s := New(nil, tr, filepath.Join(dir, "evidence"))
	seedExchange(t, s, "present", []byte("x"), false)
	for id, want := range map[string]bool{"present": true, "absent": false} {
		if ok, err := s.TrafficExists(context.Background(), id); err != nil || ok != want {
			t.Errorf("TrafficExists(%q) = (%v, %v), want %v", id, ok, err, want)
		}
	}
}

// RunGC returns as soon as its context ends.
func TestRunGCStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { (&Store{}).RunGC(ctx); close(done) }()
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("RunGC kept running after cancel")
	}
}

// Binding returns one binding's metadata, and ErrEvidenceNotFound for an id the
// finding does not have.
func TestEvidenceBindingLookup(t *testing.T) {
	s, in, _ := evidenceFixture(t)
	ctx := context.Background()
	seedExchange(t, s, "lookup", []byte("lookup body"), false)
	r, err := s.Record(ctx, in, []db.TrafficRef{{TrafficID: "lookup", Role: "proof", Note: "n"}})
	if err != nil {
		t.Fatal(err)
	}
	want := r.Traffic.Bindings[0]
	got, err := s.Binding(ctx, r.FindingID, want.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != want.ID || got.SnapshotID != want.SnapshotID || got.Role != "proof" || got.Snapshot.SourceTrafficID != "lookup" {
		t.Fatalf("binding = %+v, want %+v", got, want)
	}
	if _, err := s.Binding(ctx, r.FindingID, want.ID+1_000_000); !errors.Is(err, db.ErrEvidenceNotFound) {
		t.Fatalf("unknown binding: %v", err)
	}
}

// StageFindingsExport fills each finding's bindings, counts, evidence versions
// and report from the database, and copies bodies only when asked.
func TestStageFindingsExport(t *testing.T) {
	s, in, _ := evidenceFixture(t)
	ctx := context.Background()
	bodies := map[string][]byte{"exp-a": []byte("first body"), "exp-b": []byte("second body")}
	for id, body := range bodies {
		seedExchange(t, s, id, body, false)
	}
	r, err := s.Record(ctx, in, []db.TrafficRef{{TrafficID: "exp-a"}, {TrafficID: "exp-b"}})
	if err != nil {
		t.Fatal(err)
	}
	v := r.Traffic.Version
	if _, err := s.DB.SetFindingReportVersionByNodeID(ctx, r.NodeID, "staged report", &v); err != nil {
		t.Fatal(err)
	}

	for _, copyBodies := range []bool{true, false} {
		f := &db.DBFinding{ID: r.FindingID}
		dest := t.TempDir()
		if err := s.StageFindingsExport(ctx, []*db.DBFinding{f}, dest, copyBodies); err != nil {
			t.Fatalf("copy=%v: %v", copyBodies, err)
		}
		if f.TrafficCount != 2 || len(f.TrafficBindings) != 2 || f.EvidenceVersion != v || f.ReportEvidenceVersion != v || f.Report != "staged report" {
			t.Fatalf("copy=%v: staged finding = count %d bindings %d versions %d/%d report %q",
				copyBodies, f.TrafficCount, len(f.TrafficBindings), f.EvidenceVersion, f.ReportEvidenceVersion, f.Report)
		}
		_, statErr := os.Stat(filepath.Join(dest, "blobs"))
		if !copyBodies {
			if !os.IsNotExist(statErr) {
				t.Fatalf("copy=false still wrote bodies: %v", statErr)
			}
			continue
		}
		var snaps []db.TrafficEvidenceSnapshot
		for _, b := range f.TrafficBindings {
			path, _ := hashPath(dest, b.Snapshot.RespHash)
			if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, bodies[b.Snapshot.SourceTrafficID]) {
				t.Fatalf("staged body for %s = %q (%v)", b.Snapshot.SourceTrafficID, got, err)
			}
			snaps = append(snaps, b.Snapshot)
		}
		// The staged package installs into an empty store and serves the same bodies.
		fresh := New(s.DB, nil, t.TempDir())
		if err := fresh.InstallSnapshots(ctx, snaps, dest); err != nil {
			t.Fatalf("install staged package: %v", err)
		}
		for _, snap := range snaps {
			body, n, err := fresh.OpenBody(snap, "response")
			if err != nil {
				t.Fatalf("installed body for %s: %v", snap.SourceTrafficID, err)
			}
			got, _ := io.ReadAll(body)
			body.Close()
			if !bytes.Equal(got, bodies[snap.SourceTrafficID]) || n != int64(len(got)) {
				t.Fatalf("installed body for %s = %q", snap.SourceTrafficID, got)
			}
		}
	}

	if err := s.StageFindingsExport(ctx, []*db.DBFinding{{ID: -1}}, t.TempDir(), false); err == nil {
		t.Fatal("staged a finding that does not exist")
	}
}

// Collect reaps abandoned staging files after the 24h grace period and keeps
// younger ones (a write may still be in flight).
func TestEvidenceGCReapsStaleStaging(t *testing.T) {
	s, _, _ := evidenceFixture(t)
	stage := filepath.Join(s.Dir, ".staging")
	if err := os.MkdirAll(stage, 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	stale, fresh := filepath.Join(stage, "body-stale"), filepath.Join(stage, "body-fresh")
	for _, p := range []string{stale, fresh} {
		if err := os.WriteFile(p, []byte("partial"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chtimes(stale, now.Add(-25*time.Hour), now.Add(-25*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.Collect(context.Background(), now); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("stale staging file kept: %v", err)
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Fatalf("fresh staging file reaped: %v", err)
	}
}
