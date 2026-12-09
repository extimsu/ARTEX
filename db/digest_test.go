package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
)

// digestExp returns the exploration store of a fresh task and the id of the
// origin fact CreateTask seeds it with.
func digestExp(t *testing.T, d *DB) (*ExplorationStore, int64) {
	t.Helper()
	es := d.Exploration(eventTask(t, d, "cold digest", "").ExplorationID)
	var origin int64
	if err := d.QueryRow(`SELECT id FROM exploration_nodes WHERE exploration_id=$1 AND state='origin'`, es.ID()).Scan(&origin); err != nil {
		t.Fatal(err)
	}
	return es, origin
}

// BumpRound advances the planner round by one per call and RoundNo reads it
// back; both fail on an unknown exploration.
func TestBumpRound(t *testing.T) {
	d := notifyTestDB(t)
	es, _ := digestExp(t, d)
	start, err := es.RoundNo()
	if err != nil {
		t.Fatal(err)
	}
	for i := int64(1); i <= 2; i++ {
		r, err := es.BumpRound()
		if err != nil || r != start+i {
			t.Fatalf("bump %d = %d, %v; want %d", i, r, err, start+i)
		}
	}
	if r, err := es.RoundNo(); err != nil || r != start+2 {
		t.Fatalf("RoundNo = %d, %v; want %d", r, err, start+2)
	}
	missing := d.Exploration(-1)
	if _, err := missing.BumpRound(); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("BumpRound on missing exploration: %v", err)
	}
	if _, err := missing.RoundNo(); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("RoundNo on missing exploration: %v", err)
	}
}

// ColdStamps covers only this exploration's intents and facts; ApplyStampOps
// sets and clears stamps atomically and ignores nodes of other explorations.
func TestColdStampsAndApplyStampOps(t *testing.T) {
	d := notifyTestDB(t)
	es, origin := digestExp(t, d)
	other, _ := digestExp(t, d)
	intent := mustIntent(t, es, "cold intent")
	fact := mustNode(t, es, KindFact, "cold fact")
	mustNode(t, es, KindFinding, "not foldable")
	foreign := mustNode(t, other, KindFact, "other exploration")

	stamps, err := es.ColdStamps()
	if err != nil {
		t.Fatal(err)
	}
	if got := slices.Sorted(maps.Keys(stamps)); !slices.Equal(got, []int64{origin, intent, fact}) {
		t.Fatalf("stamped nodes = %v, want [%d %d %d]", got, origin, intent, fact)
	}
	if stamps[origin] != nil || stamps[intent] != nil || stamps[fact] != nil {
		t.Fatalf("fresh nodes carry stamps: %v", stamps)
	}

	if err := es.ApplyStampOps(nil); err != nil {
		t.Fatalf("empty batch: %v", err)
	}
	if err := es.ApplyStampOps([]StampOp{{ID: intent, Set: true, Round: 7}, {ID: fact, Set: true, Round: 8}, {ID: foreign, Set: true, Round: 9}}); err != nil {
		t.Fatal(err)
	}
	if err := es.ApplyStampOps([]StampOp{{ID: fact}}); err != nil {
		t.Fatal(err)
	}
	stamps, err = es.ColdStamps()
	if err != nil {
		t.Fatal(err)
	}
	if stamps[intent] == nil || *stamps[intent] != 7 || stamps[fact] != nil {
		t.Fatalf("after ops: intent=%v fact=%v, want 7 and cleared", stamps[intent], stamps[fact])
	}
	otherStamps, err := other.ColdStamps()
	if err != nil {
		t.Fatal(err)
	}
	if otherStamps[foreign] != nil {
		t.Fatalf("op through another exploration stamped node %d: %d", foreign, *otherStamps[foreign])
	}
}

// ContentVersions maps every node of this exploration (any kind) to its
// content_version and nothing from other explorations.
func TestContentVersions(t *testing.T) {
	d := notifyTestDB(t)
	es, origin := digestExp(t, d)
	other, _ := digestExp(t, d)
	a := mustIntent(t, es, "a")
	b := mustNode(t, es, KindFinding, "b")
	mustNode(t, other, KindFact, "elsewhere")
	if _, err := d.Exec(`UPDATE exploration_nodes SET content_version=3 WHERE id=$1`, b); err != nil {
		t.Fatal(err)
	}
	got, err := es.ContentVersions()
	if err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(got, map[int64]int{origin: 0, a: 0, b: 3}) {
		t.Fatalf("versions = %v, want {%d:0 %d:0 %d:3}", got, origin, a, b)
	}
}

// A digest is written as an active compactor node with one covers edge per
// distinct member. CoveredMembers resolves each member to the lowest active
// digest covering it; superseding a digest retires the node, drops its edges
// and hands its members to the remaining digest.
func TestDigestLifecycle(t *testing.T) {
	d := notifyTestDB(t)
	es, _ := digestExp(t, d)
	other, _ := digestExp(t, d)
	m1, m2, m3 := mustIntent(t, es, "m1"), mustNode(t, es, KindFact, "m2"), mustNode(t, es, KindFact, "m3")

	if got, err := es.ActiveDigests(); err != nil || len(got) != 0 {
		t.Fatalf("no digests yet: %v, %v", got, err)
	}
	d1, err := es.AddDigest(map[string]any{"body": "first", "generation": 1}, []int64{m2, m1, m2})
	if err != nil {
		t.Fatal(err)
	}
	d2, err := es.AddDigest(map[string]any{"body": "second"}, []int64{m2, m3})
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := other.AddDigest(map[string]any{"body": "other"}, []int64{m1})
	if err != nil {
		t.Fatal(err)
	}

	n, err := es.GetNode(d1)
	if err != nil || n == nil {
		t.Fatalf("GetNode(%d) = %v, %v", d1, n, err)
	}
	var body struct {
		Body       string
		Generation int
	}
	if err := json.Unmarshal(n.Payload, &body); err != nil {
		t.Fatal(err)
	}
	if n.Kind != KindDigest || n.State != StateDigestActive || n.Origin != "compactor" || body.Body != "first" || body.Generation != 1 {
		t.Fatalf("digest node = %+v (payload %s)", n, n.Payload)
	}
	members, err := es.DigestMembers(d1)
	if err != nil {
		t.Fatal(err)
	}
	if want := slices.Sorted(slices.Values([]int64{m1, m2})); !slices.Equal(members, want) {
		t.Fatalf("members = %v, want sorted %v without the duplicate", members, want)
	}
	if got, err := es.DigestMembers(foreign); err != nil || len(got) != 0 {
		t.Fatalf("other exploration's digest through this store: %v, %v", got, err)
	}
	active, err := es.ActiveDigests()
	if err != nil {
		t.Fatal(err)
	}
	if got := nodeIDs(active); !slices.Equal(got, []int64{d1, d2}) {
		t.Fatalf("active = %v, want [%d %d]", got, d1, d2)
	}
	covered, err := es.CoveredMembers()
	if err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(covered, map[int64]int64{m1: d1, m2: d1, m3: d2}) {
		t.Fatalf("covered = %v, want m2 held by the lower digest %d", covered, d1)
	}

	if err := es.SupersedeDigests(nil); err != nil {
		t.Fatalf("empty supersede: %v", err)
	}
	// A non-digest id and another exploration's digest are left alone.
	if err := es.SupersedeDigests([]int64{d1, m3, foreign}); err != nil {
		t.Fatal(err)
	}
	if n, _ := es.GetNode(d1); n == nil || n.State != StateDigestSuperseded {
		t.Fatalf("superseded digest = %+v, want kept with state superseded", n)
	}
	if n, _ := es.GetNode(m3); n == nil || n.State != "confirmed" {
		t.Fatalf("member state changed: %+v", n)
	}
	if got, _ := es.DigestMembers(d1); len(got) != 0 {
		t.Fatalf("superseded digest still covers %v", got)
	}
	active, err = es.ActiveDigests()
	if err != nil {
		t.Fatal(err)
	}
	if got := nodeIDs(active); !slices.Equal(got, []int64{d2}) {
		t.Fatalf("active after supersede = %v, want [%d]", got, d2)
	}
	covered, err = es.CoveredMembers()
	if err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(covered, map[int64]int64{m2: d2, m3: d2}) {
		t.Fatalf("covered after supersede = %v", covered)
	}
	otherActive, err := other.ActiveDigests()
	if err != nil {
		t.Fatal(err)
	}
	if got := nodeIDs(otherActive); !slices.Equal(got, []int64{foreign}) {
		t.Fatalf("other exploration's digests = %v, want [%d]", got, foreign)
	}
}

func nodeIDs(ns []*Node) []int64 {
	var out []int64
	for _, n := range ns {
		out = append(out, n.ID)
	}
	return out
}

// NodeAssets maps the requested nodes of this exploration to their anchored
// asset ids; nodes without anchors, unrequested nodes and other explorations'
// nodes are absent.
func TestNodeAssets(t *testing.T) {
	d := notifyTestDB(t)
	es, _ := digestExp(t, d)
	other, _ := digestExp(t, d)
	key := strings.ToLower(uniqueKey(t))
	asset := func(name string) int64 {
		t.Helper()
		id := seedTreeAsset(t, d, "root_domain", map[string]any{"domain": name + "." + key + ".example"})
		t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM assets WHERE id=$1`, id) })
		return id
	}
	a1, a2 := asset("a1"), asset("a2")
	anchored := func(s *ExplorationStore, anchors ...int64) int64 {
		t.Helper()
		id, err := s.AddNode(KindFact, map[string]any{"summary": "anchored"}, 1, "confirmed", "worker", anchors)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	two, one, none, unasked := anchored(es, a1, a2), anchored(es, a2), anchored(es), anchored(es, a1)
	foreign := anchored(other, a1)

	if got, err := es.NodeAssets(nil); err != nil || got == nil || len(got) != 0 {
		t.Fatalf("no ids = %v, %v; want empty non-nil map", got, err)
	}
	got, err := es.NodeAssets([]int64{two, one, none, foreign})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got[unasked]; ok {
		t.Fatal("unrequested node listed")
	}
	slices.Sort(got[two])
	want := map[int64][]int64{two: slices.Sorted(slices.Values([]int64{a1, a2})), one: {a2}}
	if !maps.EqualFunc(got, want, slices.Equal) {
		t.Fatalf("NodeAssets = %v, want %v", got, want)
	}
}
