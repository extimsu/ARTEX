package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// NormalizeTrafficRefs trims ids, defaults the role to supporting, keeps the
// first ref per traffic id, and rejects an empty id or an unknown role.
func TestNormalizeTrafficRefs(t *testing.T) {
	got, err := NormalizeTrafficRefs([]TrafficRef{
		{TrafficID: " t1 ", Role: "proof", Note: "first"},
		{TrafficID: "t2"},
		{TrafficID: "t1", Role: "baseline", Note: "dup"},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []TrafficRef{{TrafficID: "t1", Role: "proof", Note: "first"}, {TrafficID: "t2", Role: "supporting"}}
	if !slices.Equal(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	if got, err := NormalizeTrafficRefs(nil); err != nil || got == nil || len(got) != 0 {
		t.Fatalf("nil refs = %v, %v; want empty non-nil", got, err)
	}
	for _, tc := range []struct {
		name string
		ref  TrafficRef
		want string
	}{
		{"blank id", TrafficRef{TrafficID: "  "}, "traffic_id must not be empty"},
		{"unknown role", TrafficRef{TrafficID: "t", Role: "exploit"}, `invalid traffic role "exploit"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := NormalizeTrafficRefs([]TrafficRef{{TrafficID: "ok"}, tc.ref}); err == nil || err.Error() != tc.want || got != nil {
				t.Fatalf("got (%v, %v), want error %q", got, err, tc.want)
			}
		})
	}
}

// trafficFixture is a task whose findings get traffic evidence; the snapshots it
// creates are removed after the task (and so the bindings) are gone.
type trafficFixture struct {
	d     *DB
	task  *Task
	es    *ExplorationStore
	key   string
	snaps []string
}

func newTrafficFixture(t *testing.T, d *DB) *trafficFixture {
	t.Helper()
	f := &trafficFixture{d: d, key: uniqueKey(t)}
	// Registered before the task so it runs after the task cleanup.
	t.Cleanup(func() {
		for _, id := range f.snaps {
			cleanupExec(t, d, `DELETE FROM traffic_evidence_snapshots s WHERE id=$1
AND NOT EXISTS (SELECT 1 FROM finding_traffic_bindings b WHERE b.snapshot_id=s.id)`, id)
		}
	})
	f.task = eventTask(t, d, "finding traffic", "goal")
	f.es = d.Exploration(f.task.ExplorationID)
	return f
}

func (f *trafficFixture) finding(t *testing.T, assets ...int64) *RecordedFinding {
	t.Helper()
	rf, err := f.es.RecordFinding(t.Context(), RecordFindingInput{TaskID: f.task.ID, Summary: "traffic finding", Severity: "low", AssetIDs: assets})
	if err != nil {
		t.Fatal(err)
	}
	return rf
}

// evidence builds a snapshot for one captured exchange; trafficID "" leaves the
// source id empty.
func (f *trafficFixture) evidence(trafficID, rawURL, role string) PreparedTrafficEvidence {
	s := TrafficEvidenceSnapshot{SourceTrafficID: trafficID, CapturedAt: 1, URL: rawURL, Method: "GET", Status: 200,
		ReqHead: "GET / HTTP/1.1\n", RespHead: "HTTP/1.1 200 OK\n", ReqHash: "rh-" + f.key + trafficID + rawURL, RespHash: "ph"}
	s.ID = TrafficSnapshotID(s)
	f.snaps = append(f.snaps, s.ID)
	return PreparedTrafficEvidence{Ref: TrafficRef{TrafficID: trafficID, Role: role, Note: "note " + role}, Snapshot: s}
}

func (f *trafficFixture) bind(t *testing.T, findingID int64, items ...PreparedTrafficEvidence) {
	t.Helper()
	if err := f.d.WithEvidenceTx(t.Context(), func(tx *sql.Tx) error { return AddFindingTrafficTx(tx, findingID, items) }); err != nil {
		t.Fatal(err)
	}
}

func (f *trafficFixture) traffic(t *testing.T, findingID int64) *FindingTraffic {
	t.Helper()
	ft, err := f.d.GetFindingTraffic(t.Context(), findingID)
	if err != nil {
		t.Fatal(err)
	}
	return ft
}

// bindingSummary is "snapshot-url:role:note" per binding, in read order.
func bindingSummary(ft *FindingTraffic) []string {
	var out []string
	for _, b := range ft.Bindings {
		out = append(out, b.Snapshot.URL+":"+b.Role+":"+b.Note)
	}
	return out
}

// Binding evidence appends after the current last position, ignores a snapshot
// already bound to the finding, and bumps the evidence version only when a
// binding was added. Reads return bindings in position order with the snapshot.
func TestAddFindingTrafficAppendsOnce(t *testing.T) {
	d := notifyTestDB(t)
	f := newTrafficFixture(t, d)
	rf := f.finding(t)
	if rf.Traffic == nil || rf.Traffic.Version != 0 || len(rf.Traffic.Bindings) != 0 {
		t.Fatalf("new finding traffic = %+v", rf.Traffic)
	}
	a, b, c := f.evidence(f.key+"-a", "http://a/", "baseline"), f.evidence(f.key+"-b", "http://b/", "proof"), f.evidence(f.key+"-c", "http://c/", "verification")
	f.bind(t, rf.FindingID, a, b)
	f.bind(t, rf.FindingID, b, c)
	f.bind(t, rf.FindingID, a)

	ft := f.traffic(t, rf.FindingID)
	if ft.Version != 2 {
		t.Fatalf("version = %d, want 2 (the no-op bind must not bump it)", ft.Version)
	}
	if got := bindingSummary(ft); !slices.Equal(got, []string{"http://a/:baseline:note baseline", "http://b/:proof:note proof", "http://c/:verification:note verification"}) {
		t.Fatalf("bindings = %v", got)
	}
	for i, bd := range ft.Bindings {
		if bd.Position != i || bd.FindingID != rf.FindingID || bd.SnapshotID != bd.Snapshot.ID || bd.Snapshot.ReqHead != "GET / HTTP/1.1\n" {
			t.Fatalf("binding %d = %+v", i, bd)
		}
	}

	// Rebinding a snapshot marked unreferenced revives it.
	if _, err := d.Exec(`UPDATE traffic_evidence_snapshots SET unreferenced_at=now() WHERE id=$1`, a.Snapshot.ID); err != nil {
		t.Fatal(err)
	}
	f.bind(t, f.finding(t).FindingID, a)
	var unref sql.NullTime
	if err := d.QueryRow(`SELECT unreferenced_at FROM traffic_evidence_snapshots WHERE id=$1`, a.Snapshot.ID).Scan(&unref); err != nil {
		t.Fatal(err)
	}
	if unref.Valid {
		t.Fatal("rebound snapshot still marked unreferenced")
	}
}

// A snapshot whose id does not hash its content is refused and not stored.
func TestInsertEvidenceSnapshotRejectsHashMismatch(t *testing.T) {
	d := notifyTestDB(t)
	f := newTrafficFixture(t, d)
	s := f.evidence(f.key, "http://x/", "proof").Snapshot
	s.URL = "http://tampered/"
	err := d.WithEvidenceTx(t.Context(), func(tx *sql.Tx) error { return InsertEvidenceSnapshotTx(tx, s) })
	if err == nil || !strings.Contains(err.Error(), "hash mismatch") {
		t.Fatalf("err = %v, want hash mismatch", err)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM traffic_evidence_snapshots WHERE id=$1`, s.ID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("stored %d rows, %v", n, err)
	}
}

// Reading evidence of an unknown finding is ErrFindingNotFound.
func TestGetFindingTrafficUnknownFinding(t *testing.T) {
	d := notifyTestDB(t)
	if _, err := d.GetFindingTraffic(t.Context(), -1); !errors.Is(err, ErrFindingNotFound) {
		t.Fatalf("err = %v, want ErrFindingNotFound", err)
	}
}

// EditFindingTraffic updates role and note, removes, or reorders bindings under
// optimistic versioning: each successful edit bumps the version, and a stale
// version, an unknown binding or a reorder that does not name every binding
// exactly once changes nothing.
func TestEditFindingTraffic(t *testing.T) {
	d := notifyTestDB(t)
	f := newTrafficFixture(t, d)
	rf := f.finding(t)
	f.bind(t, rf.FindingID, f.evidence(f.key+"-a", "http://a/", "baseline"), f.evidence(f.key+"-b", "http://b/", "proof"), f.evidence(f.key+"-c", "http://c/", "supporting"))
	ft := f.traffic(t, rf.FindingID)
	ida, idb, idc := ft.Bindings[0].ID, ft.Bindings[1].ID, ft.Bindings[2].ID
	ctx := t.Context()
	str := func(s string) *string { return &s }
	v := ft.Version

	if err := d.EditFindingTraffic(ctx, rf.FindingID, ida, v, str("exploit"), nil, false, nil); err == nil || err.Error() != "invalid traffic role" {
		t.Fatalf("invalid role: %v", err)
	}
	for _, tc := range []struct {
		name      string
		finding   int64
		binding   int64
		version   int64
		remove    bool
		order     []int64
		wantError error
	}{
		{"unknown finding", -1, ida, v, false, nil, ErrFindingNotFound},
		{"stale version", rf.FindingID, ida, v - 1, false, nil, ErrEvidenceConflict},
		{"unknown binding", rf.FindingID, -1, v, false, nil, ErrEvidenceNotFound},
		{"remove unknown binding", rf.FindingID, -1, v, true, nil, ErrEvidenceNotFound},
		{"order too short", rf.FindingID, 0, v, false, []int64{ida, idb}, ErrEvidenceConflict},
		{"order with a foreign id", rf.FindingID, 0, v, false, []int64{ida, idb, -1}, ErrEvidenceConflict},
		{"order repeats an id", rf.FindingID, 0, v, false, []int64{ida, ida, idb}, ErrEvidenceConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := d.EditFindingTraffic(ctx, tc.finding, tc.binding, tc.version, str("proof"), str("x"), tc.remove, tc.order)
			if !errors.Is(err, tc.wantError) {
				t.Fatalf("err = %v, want %v", err, tc.wantError)
			}
		})
	}
	if got := f.traffic(t, rf.FindingID); got.Version != v || !slices.Equal(bindingSummary(got), bindingSummary(ft)) {
		t.Fatalf("rejected edits changed evidence: v%d %v", got.Version, bindingSummary(got))
	}

	// A nil field keeps its value.
	if err := d.EditFindingTraffic(ctx, rf.FindingID, ida, v, nil, str("edited"), false, nil); err != nil {
		t.Fatal(err)
	}
	if err := d.EditFindingTraffic(ctx, rf.FindingID, idb, v+1, str("verification"), nil, false, nil); err != nil {
		t.Fatal(err)
	}
	if err := d.EditFindingTraffic(ctx, rf.FindingID, 0, v+2, nil, nil, false, []int64{idc, ida, idb}); err != nil {
		t.Fatal(err)
	}
	got := f.traffic(t, rf.FindingID)
	want := []string{"http://c/:supporting:note supporting", "http://a/:baseline:edited", "http://b/:verification:note proof"}
	if got.Version != v+3 || !slices.Equal(bindingSummary(got), want) {
		t.Fatalf("after edits: v%d %v\nwant v%d %v", got.Version, bindingSummary(got), v+3, want)
	}

	if err := d.EditFindingTraffic(ctx, rf.FindingID, ida, v+3, nil, nil, true, nil); err != nil {
		t.Fatal(err)
	}
	got = f.traffic(t, rf.FindingID)
	if got.Version != v+4 || !slices.Equal(bindingSummary(got), []string{want[0], want[2]}) {
		t.Fatalf("after remove: v%d %v", got.Version, bindingSummary(got))
	}
}

// Evidence of a deleted task, or of a task whose archive is under way, is
// frozen; a failed archive releases it again.
func TestFindingEvidenceFrozenByTaskArchive(t *testing.T) {
	d := notifyTestDB(t)
	f := newTrafficFixture(t, d)
	rf := f.finding(t)
	edit := func() error {
		return d.EditFindingTraffic(t.Context(), rf.FindingID, -1, 0, nil, nil, false, nil)
	}
	if _, err := d.Exec(`INSERT INTO task_archives(task_id, state) VALUES ($1, 'archive_queued')`, f.task.ID); err != nil {
		t.Fatal(err)
	}
	if err := edit(); !errors.Is(err, ErrTaskArchiveState) {
		t.Fatalf("archive queued: err = %v, want ErrTaskArchiveState", err)
	}
	if _, err := d.Exec(`UPDATE task_archives SET state=$2 WHERE task_id=$1`, f.task.ID, ArchiveFailed); err != nil {
		t.Fatal(err)
	}
	if err := edit(); !errors.Is(err, ErrEvidenceNotFound) {
		t.Fatalf("archive failed: err = %v, want the edit to reach the binding lookup", err)
	}
	softDeleteTask(t, d, f.task.ID)
	if err := edit(); !errors.Is(err, ErrTaskArchiveState) {
		t.Fatalf("deleted task: err = %v, want ErrTaskArchiveState", err)
	}
	if _, err := f.es.RecordFinding(t.Context(), RecordFindingInput{TaskID: f.task.ID, Summary: "late"}); !errors.Is(err, ErrTaskArchiveState) {
		t.Fatalf("record on deleted task: err = %v, want ErrTaskArchiveState", err)
	}
}

// RecordFinding stores a canonical severity, anchors the finding node to its
// assets, links it from its intent, and refuses a task from another exploration
// or an intent that is not an intent of this exploration.
func TestRecordFindingLinksAndValidates(t *testing.T) {
	d := notifyTestDB(t)
	f := newTrafficFixture(t, d)
	other := eventTask(t, d, "finding other", "")
	key := strings.ToLower(f.key)
	asset := seedTreeAsset(t, d, "root_domain", map[string]any{"domain": key + ".example"})
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM assets WHERE id=$1`, asset) })
	intent := mustIntent(t, f.es, "probe login")
	fact := mustNode(t, f.es, KindFact, "not an intent")
	foreignIntent := mustIntent(t, d.Exploration(other.ExplorationID), "other intent")

	rf, err := f.es.RecordFinding(t.Context(), RecordFindingInput{
		TaskID: f.task.ID, IntentID: intent, VulnClass: "sqli", Name: "login sqli", Severity: "  High ",
		Summary: "boolean based", Evidence: "' or 1=1", Worker: "worker-1", AssetIDs: []int64{asset},
	})
	if err != nil {
		t.Fatal(err)
	}
	if id, err := d.FindingIDByNodeID(rf.NodeID); err != nil || id != rf.FindingID {
		t.Fatalf("FindingIDByNodeID = %d, %v; want %d", id, err, rf.FindingID)
	}
	if _, err := d.FindingIDByNodeID(-1); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("unknown node: err = %v", err)
	}
	var sev, assetsRaw string
	if err := d.QueryRow(`SELECT severity, asset_ids::text FROM findings WHERE id=$1`, rf.FindingID).Scan(&sev, &assetsRaw); err != nil {
		t.Fatal(err)
	}
	if sev != "high" || assetsRaw != fmt.Sprintf("[%d]", asset) {
		t.Fatalf("finding row severity=%q asset_ids=%s", sev, assetsRaw)
	}
	n, err := f.es.GetNode(rf.NodeID)
	if err != nil || n == nil {
		t.Fatalf("finding node: %v, %v", n, err)
	}
	var p struct {
		Severity, Summary string
		Evidence          struct{ By, Poc string }
	}
	if err := json.Unmarshal(n.Payload, &p); err != nil {
		t.Fatal(err)
	}
	if n.Kind != KindFinding || n.State != "confirmed" || n.Origin != "worker-1" || p.Severity != "high" || p.Evidence.By != "worker-1" || p.Evidence.Poc != "' or 1=1" {
		t.Fatalf("finding node = %+v, payload %+v", n, p)
	}
	if got, err := f.es.NodeAssets([]int64{rf.NodeID}); err != nil || !slices.Equal(got[rf.NodeID], []int64{asset}) {
		t.Fatalf("finding anchors = %v, %v; want [%d]", got, err, asset)
	}
	var edges int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_edges WHERE src_id=$1 AND rel=$2 AND dst_id=$3`, intent, RelYields, rf.NodeID).Scan(&edges); err != nil || edges != 1 {
		t.Fatalf("intent yields edges = %d, %v", edges, err)
	}

	for _, tc := range []struct {
		name string
		in   RecordFindingInput
		want string
	}{
		{"task of another exploration", RecordFindingInput{TaskID: other.ID}, "does not match the exploration"},
		{"fact as intent", RecordFindingInput{TaskID: f.task.ID, IntentID: fact}, "intent_id must be an intent of this task"},
		{"intent of another exploration", RecordFindingInput{TaskID: f.task.ID, IntentID: foreignIntent}, "intent_id must be an intent of this task"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.in.Summary = "rejected " + tc.name
			if _, err := f.es.RecordFinding(t.Context(), tc.in); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			var n int
			if err := d.QueryRow(`SELECT count(*) FROM findings WHERE summary=$1`, tc.in.Summary).Scan(&n); err != nil || n != 0 {
				t.Fatalf("rejected finding stored: %d, %v", n, err)
			}
		})
	}
}

// PopulateFindingTrafficIDs fills finding id and traffic count on the finding
// nodes passed in, once per node id, and leaves other nodes untouched.
func TestPopulateFindingTrafficIDs(t *testing.T) {
	d := notifyTestDB(t)
	f := newTrafficFixture(t, d)
	withTraffic, without := f.finding(t), f.finding(t)
	f.bind(t, withTraffic.FindingID, f.evidence(f.key+"-1", "http://a/", "proof"), f.evidence(f.key+"-2", "http://b/", "proof"))
	bare := mustNode(t, f.es, KindFinding, "finding node without a findings row")
	fact := mustNode(t, f.es, KindFact, "fact")

	if err := f.es.PopulateFindingTrafficIDs(nil); err != nil {
		t.Fatalf("no nodes: %v", err)
	}
	n1 := &Node{ID: withTraffic.NodeID, Kind: KindFinding}
	n2 := &Node{ID: without.NodeID, Kind: KindFinding}
	nb := &Node{ID: bare, Kind: KindFinding}
	nf := &Node{ID: fact, Kind: KindFact}
	if err := f.es.PopulateFindingTrafficIDs([]*Node{nil, n1, n1, n2, nb, nf}); err != nil {
		t.Fatal(err)
	}
	if n1.FindingID != withTraffic.FindingID || n1.FindingNodeID != withTraffic.NodeID || n1.TrafficCount != 2 {
		t.Fatalf("with traffic = %+v", n1)
	}
	if n2.FindingID != without.FindingID || n2.TrafficCount != 0 {
		t.Fatalf("without traffic = %+v", n2)
	}
	if nb.FindingID != 0 || nb.FindingNodeID != 0 || nf.FindingID != 0 {
		t.Fatalf("untouched nodes changed: bare=%+v fact=%+v", nb, nf)
	}
}

// VerifyFindingProofForNode proves a finding only through bound traffic that
// exists in the capture store and whose host matches one of the finding's
// assets (domain, IP, bound domain, URL host, or under a root domain). Every
// other shape fails with a reason, and a missing or failing capture check is
// an error rather than a verdict.
func TestVerifyFindingProofForNode(t *testing.T) {
	d := notifyTestDB(t)
	f := newTrafficFixture(t, d)
	key := strings.ToLower(f.key)
	n := time.Now().UnixNano()
	ip := fmt.Sprintf("10.%d.%d.%d", n>>16&255, n>>8&255, n&255)
	asset := func(kind string, cols map[string]any) int64 {
		t.Helper()
		id := seedTreeAsset(t, d, kind, cols)
		t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM assets WHERE id=$1`, id) })
		return id
	}
	root := "root-" + key + ".example"
	rootID := asset("root_domain", map[string]any{"domain": root + ".", "root_domain": root})
	subID := asset("subdomain", map[string]any{"domain": "API." + root, "root_domain": root})
	ipID := asset("ip", map[string]any{"ip": ip, "bound_domains": []string{"bound-" + key + ".example"}})
	urlID := asset("service", map[string]any{"service_type": "http", "url": "https://svc-" + key + ".example:8443/x"})
	hostless := asset("app", map[string]any{"app_name": "app-" + key})

	exists := func(ctx context.Context, id string) (bool, error) { return !strings.HasSuffix(id, "-gone"), nil }
	type ev struct{ id, url string }
	for _, tc := range []struct {
		name    string
		assets  []int64
		traffic []ev
		check   func(context.Context, string) (bool, error)
		proven  []string // matched traffic ids when proven
		reason  string   // reason fragment when not proven
		wantErr string
	}{
		{name: "no traffic", assets: []int64{subID}, check: exists, reason: "no bound traffic_ref"},
		{name: "no assets", traffic: []ev{{"t", "https://api." + root}}, check: exists, reason: "no linked asset"},
		{name: "hostless asset", assets: []int64{hostless}, traffic: []ev{{"t", "https://api." + root}}, check: exists, reason: "have no host"},
		{name: "subdomain host, any case", assets: []int64{subID}, traffic: []ev{{"t", "https://Api." + root + "./login"}}, check: exists, proven: []string{"t"}},
		{name: "under root domain", assets: []int64{rootID}, traffic: []ev{{"t", "http://deep.api." + root}}, check: exists, proven: []string{"t"}},
		{name: "root suffix needs a dot", assets: []int64{rootID}, traffic: []ev{{"t", "http://evil" + root}}, check: exists, reason: "host does not match"},
		{name: "ip host", assets: []int64{ipID}, traffic: []ev{{"t", "http://" + ip + ":8080/"}}, check: exists, proven: []string{"t"}},
		{name: "bound domain", assets: []int64{ipID}, traffic: []ev{{"t", "http://bound-" + key + ".example/"}}, check: exists, proven: []string{"t"}},
		{name: "url asset host", assets: []int64{urlID}, traffic: []ev{{"t", "https://svc-" + key + ".example/"}}, check: exists, proven: []string{"t"}},
		{name: "only matching refs are listed", assets: []int64{subID}, traffic: []ev{{"t1-gone", "https://api." + root}, {"t2", "https://other.example"}, {"t3", "https://api." + root}}, check: exists, proven: []string{"t3"}},
		{name: "host mismatch", assets: []int64{subID}, traffic: []ev{{"t", "https://other.example"}, {"t2", "not a url"}}, check: exists, reason: "host does not match"},
		{name: "unparsable url", assets: []int64{subID}, traffic: []ev{{"t", "http://a b/"}}, check: exists, reason: "host does not match"},
		{name: "missing from capture wins", assets: []int64{subID}, traffic: []ev{{"t-gone", "https://api." + root}, {"t2", "https://other.example"}}, check: exists, reason: "does not exist in this task's capture"},
		{name: "empty source id", assets: []int64{subID}, traffic: []ev{{"", "https://api." + root}}, check: exists, reason: "does not exist in this task's capture"},
		{name: "no capture checker", assets: []int64{subID}, traffic: []ev{{"t", "https://api." + root}}, wantErr: "traffic capture verification is unavailable"},
		{name: "capture lookup fails", assets: []int64{subID}, traffic: []ev{{"t", "https://api." + root}}, check: func(context.Context, string) (bool, error) { return false, errors.New("store down") }, wantErr: "store down"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rf := f.finding(t, tc.assets...)
			prefix := strings.ReplaceAll(t.Name(), "/", "-") + "-"
			var items []PreparedTrafficEvidence
			for _, e := range tc.traffic {
				id := e.id
				if id != "" {
					id = prefix + id
				}
				items = append(items, f.evidence(id, e.url, "proof"))
			}
			if len(items) > 0 {
				f.bind(t, rf.FindingID, items...)
			}
			got, err := f.es.VerifyFindingProofForNode(t.Context(), rf.NodeID, tc.check)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.FindingID != rf.FindingID || got.Proven != (tc.proven != nil) {
				t.Fatalf("check = %+v", got)
			}
			if tc.proven != nil {
				var want []string
				for _, id := range tc.proven {
					want = append(want, prefix+id)
				}
				if !slices.Equal(got.MatchedTrafficIDs, want) || got.Reason != "" {
					t.Fatalf("matched = %v (reason %q), want %v", got.MatchedTrafficIDs, got.Reason, want)
				}
			} else if !strings.Contains(got.Reason, tc.reason) || got.MatchedTrafficIDs != nil {
				t.Fatalf("reason = %q (matched %v), want %q", got.Reason, got.MatchedTrafficIDs, tc.reason)
			}
		})
	}

	got, err := f.es.VerifyFindingProofForNode(t.Context(), mustNode(t, f.es, KindFact, "not a finding"), exists)
	if err != nil || got.Proven || got.FindingID != 0 || !strings.Contains(got.Reason, "no finding record") {
		t.Fatalf("node without finding = %+v, %v", got, err)
	}
	var nilStore *ExplorationStore
	if _, err := nilStore.VerifyFindingProofForNode(t.Context(), 1, exists); err == nil {
		t.Fatal("nil store: want an error")
	}
}

// SetFindingReportVersionByNodeID ignores a node without a finding, records -1
// when the report was written without a version against existing evidence,
// and refuses a stale version.
func TestSetFindingReportVersionByNodeID(t *testing.T) {
	d := notifyTestDB(t)
	f := newTrafficFixture(t, d)
	rf := f.finding(t)
	f.bind(t, rf.FindingID, f.evidence(f.key, "http://a/", "proof"))
	ctx := t.Context()

	if n, err := d.SetFindingReportVersionByNodeID(ctx, -1, "report", nil); err != nil || n != 0 {
		t.Fatalf("unknown node = %d, %v; want 0, nil", n, err)
	}
	stale := int64(0)
	if _, err := d.SetFindingReportVersionByNodeID(ctx, rf.NodeID, "stale", &stale); !errors.Is(err, ErrEvidenceConflict) {
		t.Fatalf("stale version: err = %v, want ErrEvidenceConflict", err)
	}
	if n, err := d.SetFindingReportVersionByNodeID(ctx, rf.NodeID, "unversioned", nil); err != nil || n != 1 {
		t.Fatalf("unversioned = %d, %v", n, err)
	}
	var report string
	var rv int64
	if err := d.QueryRow(`SELECT report, report_evidence_version FROM findings WHERE id=$1`, rf.FindingID).Scan(&report, &rv); err != nil {
		t.Fatal(err)
	}
	if report != "unversioned" || rv != -1 {
		t.Fatalf("report=%q version=%d, want unversioned / -1", report, rv)
	}
}
