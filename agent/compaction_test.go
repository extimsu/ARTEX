package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

// compactProvider scripts the compressor model: every call runs answer and
// replies with its text, or fails with its error. calls counts the requests.
func compactProvider(answer func(context.Context) (string, error)) (captureUsageProvider, *atomic.Int32) {
	calls := &atomic.Int32{}
	return captureUsageProvider{stream: func(ctx context.Context, yield func(llm.StreamEvent, error) bool) {
		calls.Add(1)
		text, err := answer(ctx)
		if err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		if yield(llm.StreamEvent{Type: llm.SETextDelta, Text: text}, nil) {
			yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
		}
	}}, calls
}

func replyText(text string) func(context.Context) (string, error) {
	return func(context.Context) (string, error) { return text, nil }
}

// digestNode wraps a digestPayload in a db.Node the way ActiveDigests returns it.
func digestNode(t *testing.T, id int64, payload map[string]any) *db.Node {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return &db.Node{ID: id, Kind: db.KindDigest, State: db.StateDigestActive, Payload: raw}
}

// A digest payload splits members by kind (a member missing from the index counts
// as a fact), and digestSigGen / digestMemberIDs read it back unchanged.
func TestDigestPayloadRoundTrip(t *testing.T) {
	nodes := map[int64]*db.Node{
		1: {ID: 1, Kind: db.KindIntent},
		2: {ID: 2, Kind: db.KindFact},
	}
	p := digestPayload("body", block{Members: []int64{1, 2, 3}, Anchors: []int64{9}}, nodes, 4, "sig-x")
	if p["body"] != "body" || p["generation"] != 4 || p["signature"] != "sig-x" {
		t.Fatalf("payload scalars: %#v", p)
	}
	ids := p["member_ids"].(map[string]any)
	if !slices.Equal(ids["intents"].([]int64), []int64{1}) || !slices.Equal(ids["facts"].([]int64), []int64{2, 3}) {
		t.Fatalf("member_ids: %#v", ids)
	}
	if !slices.Equal(p["anchor_ids"].([]int64), []int64{9}) {
		t.Fatalf("anchor_ids: %#v", p["anchor_ids"])
	}

	n := digestNode(t, 50, p)
	if sig, gen := digestSigGen(n); sig != "sig-x" || gen != 4 {
		t.Fatalf("digestSigGen = (%q, %d), want (sig-x, 4)", sig, gen)
	}
	if got := digestMemberIDs(n); !slices.Equal(got, []int64{2, 3, 1}) {
		t.Fatalf("digestMemberIDs = %v, want facts then intents [2 3 1]", got)
	}
}

// A digest with an unreadable payload has no signature, generation or members, so
// a major run treats it as stale instead of failing.
func TestDigestPayloadMalformed(t *testing.T) {
	n := &db.Node{ID: 1, Kind: db.KindDigest, Payload: json.RawMessage(`not json`)}
	if sig, gen := digestSigGen(n); sig != "" || gen != 0 {
		t.Fatalf("digestSigGen = (%q, %d), want empty", sig, gen)
	}
	if got := digestMemberIDs(n); len(got) != 0 {
		t.Fatalf("digestMemberIDs = %v, want none", got)
	}
}

// generationFor is 1 for a fresh fold and max(generation)+1 over the active
// digests sharing a member with the block; disjoint digests do not count.
func TestCompactorGenerationFor(t *testing.T) {
	c := NewCompactor(nil, "m")
	b := block{Members: []int64{1, 2, 3}}
	gen2 := digestNode(t, 10, digestPayload("", block{Members: []int64{1, 7}}, nil, 2, "a"))
	gen5 := digestNode(t, 11, digestPayload("", block{Members: []int64{3}}, nil, 5, "b"))
	gen9Disjoint := digestNode(t, 12, digestPayload("", block{Members: []int64{8, 9}}, nil, 9, "c"))
	for _, tc := range []struct {
		name   string
		active []*db.Node
		want   int
	}{
		{"no active digests", nil, 1},
		{"one overlapping digest", []*db.Node{gen2}, 3},
		{"highest overlapping generation wins", []*db.Node{gen2, gen5}, 6},
		{"disjoint digest ignored", []*db.Node{gen9Disjoint}, 1},
		{"disjoint ignored next to overlapping", []*db.Node{gen9Disjoint, gen2}, 3},
	} {
		if got := c.generationFor(b, tc.active); got != tc.want {
			t.Errorf("%s: generationFor = %d, want %d", tc.name, got, tc.want)
		}
	}
}

// tryStart admits one compaction per exploration at a time, refuses a new one
// during the cooldown after finish, and keeps explorations independent.
func TestCompactorTryStartCooldown(t *testing.T) {
	c := NewCompactor(nil, "m")
	if !c.tryStart(1) {
		t.Fatal("first start refused")
	}
	if c.tryStart(1) {
		t.Fatal("second start admitted while the first is running")
	}
	if !c.tryStart(2) {
		t.Fatal("another exploration was blocked by exploration 1")
	}
	c.finish(1)
	if c.tryStart(1) {
		t.Fatal("start admitted inside the cooldown")
	}
	c.cooldown = 0
	if !c.tryStart(1) {
		t.Fatal("start refused once the cooldown elapsed")
	}
}

// Stamp ops convert field for field to the db type, and folding them into the
// in-memory map sets the round on Set and clears the stamp otherwise.
func TestStampOpsHelpers(t *testing.T) {
	ops := []stampOp{{ID: 1, Set: true, Round: 4}, {ID: 2, Set: false}}
	if got := toDBStampOps(ops); !slices.Equal(got, []db.StampOp{{ID: 1, Set: true, Round: 4}, {ID: 2}}) {
		t.Fatalf("toDBStampOps = %+v", got)
	}
	old := int64(1)
	stamps := map[int64]*int64{2: &old, 3: &old}
	applyStampsInPlace(stamps, ops)
	if stamps[1] == nil || *stamps[1] != 4 {
		t.Fatalf("node 1 stamp = %v, want 4", stamps[1])
	}
	if v, ok := stamps[2]; !ok || v != nil {
		t.Fatalf("node 2 stamp = %v (present=%v), want cleared", v, ok)
	}
	if stamps[3] != &old {
		t.Fatal("node 3 stamp changed without an op")
	}
}

// nodeSummary prefers payload.summary, falls back to payload.text, and is empty
// for a nil node, a non-string summary without text, or a malformed payload.
func TestNodeSummary(t *testing.T) {
	for _, tc := range []struct {
		name    string
		payload string
		want    string
	}{
		{"summary wins over text", `{"summary":"s","text":"t"}`, "s"},
		{"text fallback", `{"text":"t"}`, "t"},
		{"non-string summary falls back to text", `{"summary":5,"text":"t"}`, "t"},
		{"neither", `{"other":"x"}`, ""},
		{"malformed", `{`, ""},
	} {
		if got := nodeSummary(&db.Node{Payload: json.RawMessage(tc.payload)}); got != tc.want {
			t.Errorf("%s: nodeSummary = %q, want %q", tc.name, got, tc.want)
		}
	}
	if nodeSummary(nil) != "" || nodeConfidence(nil) != "" || nodeSource(nil) != "" {
		t.Fatal("nil node produced text")
	}
}

// The compressor input lists every member, only the lineage edges between
// members (sorted), and the anchors as context; a member missing from the node
// index still renders as an empty fact.
func TestBuildCompressionInputEdgesAndAnchors(t *testing.T) {
	nodes := map[int64]*db.Node{
		9: {ID: 9, Kind: db.KindIntent, State: "done", Payload: json.RawMessage(`{"summary":"recon /api"}`)},
		1: {ID: 1, Kind: db.KindIntent, State: "done", Payload: json.RawMessage(`{"summary":"scan login"}`)},
		2: {ID: 2, Kind: db.KindFact, State: "confirmed", Payload: json.RawMessage(`{"summary":"401 on bad creds"}`)},
		5: {ID: 5, Kind: db.KindFact, State: "confirmed", Payload: json.RawMessage(`{"summary":"outside"}`)},
	}
	g := newColdGraph(
		[]cgNode{{ID: 9, Kind: db.KindIntent, State: "done"}, {ID: 1, Kind: db.KindIntent, State: "done"}, {ID: 2, Kind: db.KindFact}, {ID: 3, Kind: db.KindFact}, {ID: 5, Kind: db.KindFact}},
		[]cgEdge{{From: 9, Rel: db.RelSpawns, To: 1}, {From: 1, Rel: db.RelYields, To: 3}, {From: 1, Rel: db.RelYields, To: 2}, {From: 2, Rel: db.RelYields, To: 5}},
	)
	in := buildCompressionInput(g, block{Members: []int64{1, 2, 3}, Anchors: []int64{9}}, nodes)
	for _, want := range []string{
		"- #1 [intent/done] scan login\n",
		"- #2 [fact/confirmed] 401 on bad creds\n",
		"- #3 [fact/] \n",
		"- #1 yields/derives→ #2\n- #1 yields/derives→ #3\n",
		"- #9 [done] recon /api\n",
	} {
		if !strings.Contains(in, want) {
			t.Errorf("input lacks %q:\n%s", want, in)
		}
	}
	for _, unwanted := range []string{"#9 yields", "#5", "- #9 [intent"} {
		if strings.Contains(in, unwanted) {
			t.Errorf("input has %q (anchor or outside node leaked in):\n%s", unwanted, in)
		}
	}
	if strings.Index(in, "[Lineage edges") > strings.Index(in, "[Common parents") {
		t.Errorf("edges section after anchors section:\n%s", in)
	}

	// A block without internal edges or anchors carries the member section only.
	bare := buildCompressionInput(newColdGraph(nil, nil), block{Members: []int64{2}}, nodes)
	if strings.Contains(bare, "[Lineage edges") || strings.Contains(bare, "[Common parents") {
		t.Fatalf("bare block grew extra sections:\n%s", bare)
	}
}

// Only an error that names both "thinking" and "between_tools" (any case)
// triggers the thinking-mode retry.
func TestIsThinkingBetweenToolsError(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{nil, false},
		{errors.New("rate limited"), false},
		{errors.New("send between_tools"), false},
		{errors.New("thinking is not supported"), false},
		{errors.New(`400: THINKING must be {"type":"Between_Tools"}`), true},
	} {
		if got := isThinkingBetweenToolsError(tc.err); got != tc.want {
			t.Errorf("isThinkingBetweenToolsError(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

// compress sends the compactor system prompt, a 1500-token cap and the rendered
// block as the only user message.
func TestCompactorCompressRequestShape(t *testing.T) {
	prov := &captureReqProvider{}
	c := NewCompactor(prov, "m")
	g, b, nodes := sampleCompactionInputs()
	if got, err := c.compress(context.Background(), g, b, nodes); err != nil || got != "done" {
		t.Fatalf("compress = (%q, %v)", got, err)
	}
	req := prov.last()
	if !slices.Equal(req.System, []string{compressionSystem}) {
		t.Fatalf("system = %q", req.System)
	}
	if req.MaxTokens != 1500 || req.Thinking != "" {
		t.Fatalf("max tokens = %d, thinking = %q; want 1500 and unset", req.MaxTokens, req.Thinking)
	}
	if len(req.Messages) != 1 || req.Messages[0].Text() != buildCompressionInput(g, b, nodes) {
		t.Fatalf("messages = %+v", req.Messages)
	}
}

// compress trims the body, rejects a blank one, returns a plain provider error
// without retrying, and gives up after one between_tools retry.
func TestCompactorCompressOutcomes(t *testing.T) {
	plain := errors.New("upstream 503")
	thinking := errors.New(`thinking: send {"type":"between_tools"}`)
	for _, tc := range []struct {
		name      string
		answer    func(context.Context) (string, error)
		want      string
		wantErr   error
		wantMsg   string
		wantCalls int32
	}{
		{name: "trims body", answer: replyText("  folded (#10,#11)\n"), want: "folded (#10,#11)", wantCalls: 1},
		{name: "blank body", answer: replyText(" \n\t"), wantMsg: "empty body from model", wantCalls: 1},
		{name: "plain error, no retry", answer: func(context.Context) (string, error) { return "", plain }, wantErr: plain, wantCalls: 1},
		{name: "thinking error retried once", answer: func(context.Context) (string, error) { return "", thinking }, wantErr: thinking, wantCalls: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prov, calls := compactProvider(tc.answer)
			g, b, nodes := sampleCompactionInputs()
			got, err := NewCompactor(prov, "m").compress(context.Background(), g, b, nodes)
			switch {
			case tc.wantErr != nil:
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
			case tc.wantMsg != "":
				if err == nil || err.Error() != tc.wantMsg {
					t.Fatalf("err = %v, want %q", err, tc.wantMsg)
				}
			default:
				if err != nil || got != tc.want {
					t.Fatalf("compress = (%q, %v), want %q", got, err, tc.want)
				}
			}
			if calls.Load() != tc.wantCalls {
				t.Fatalf("provider calls = %d, want %d", calls.Load(), tc.wantCalls)
			}
		})
	}
}

// OnPlannerRound is a no-op without a compactor, a provider or a store.
func TestCompactorOnPlannerRoundNilSafe(t *testing.T) {
	var nilC *Compactor
	nilC.OnPlannerRound(context.Background(), nil)
	NewCompactor(nil, "m").OnPlannerRound(context.Background(), &db.ExplorationStore{})
	prov, _ := compactProvider(replyText("x"))
	NewCompactor(prov, "m").OnPlannerRound(context.Background(), nil)
}

// compactFixture is one exploration with a settled branch (done intent + two
// facts: the cold block) and a live branch (a fact that spawned an open intent,
// and that intent's own fact: all hot).
type compactFixture struct {
	ts           *db.ExplorationStore
	expID        int64
	done, f1, f2 int64
	seed, open   int64
	fresh        int64
}

func newCompactFixture(t *testing.T) compactFixture {
	t.Helper()
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	expID, err := d.CreateExploration("compaction probe", "fold cold nodes")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	ts := d.Exploration(expID)
	f := compactFixture{ts: ts, expID: expID}
	f.done = addGuardNode(t, ts, db.KindIntent, map[string]any{"summary": "scan /api/login"}, "done")
	f.f1 = addGuardNode(t, ts, db.KindFact, map[string]any{"summary": "login returns 401"}, "confirmed")
	f.f2 = addGuardNode(t, ts, db.KindFact, map[string]any{"summary": "no lockout after 50 tries"}, "confirmed")
	f.seed = addGuardNode(t, ts, db.KindFact, map[string]any{"summary": "admin panel exists"}, "confirmed")
	f.open = addGuardNode(t, ts, db.KindIntent, map[string]any{"summary": "probe admin panel"}, "open")
	f.fresh = addGuardNode(t, ts, db.KindFact, map[string]any{"summary": "panel needs auth"}, "confirmed")
	for _, e := range [][2]int64{{f.done, f.f1}, {f.done, f.f2}, {f.seed, f.open}, {f.open, f.fresh}} {
		if err := ts.Link(e[0], db.RelYields, e[1]); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

// coldBlock is the members the settled branch folds into.
func (f compactFixture) coldBlock() []int64 { return []int64{f.done, f.f1, f.f2} }

// immediateCompactor makes cold nodes eligible the round they go cold (R=0).
func immediateCompactor(prov llm.Provider) *Compactor {
	c := NewCompactor(prov, "m")
	c.params.R = 0
	return c
}

func activeDigests(t *testing.T, ts *db.ExplorationStore) []*db.Node {
	t.Helper()
	ds, err := ts.ActiveDigests()
	if err != nil {
		t.Fatal(err)
	}
	return ds
}

func digestMembers(t *testing.T, ts *db.ExplorationStore, id int64) []int64 {
	t.Helper()
	ms, err := ts.DigestMembers(id)
	if err != nil {
		t.Fatal(err)
	}
	return ms
}

// maintain stamps the settled branch cold, counts it as uncompressed only once it
// has been cold R rounds, and never counts the live branch.
func TestCompactorMaintainDebounce(t *testing.T) {
	f := newCompactFixture(t)
	c := NewCompactor(nil, "m") // default R=6
	for want := int64(1); want <= 7; want++ {
		round, uncompressed, digests, err := c.maintain(f.ts)
		if err != nil {
			t.Fatal(err)
		}
		if round != want || digests != 0 {
			t.Fatalf("round = %d, digests = %d; want %d, 0", round, digests, want)
		}
		wantUncompressed := 0
		if round-1 >= 6 { // stamped in round 1
			wantUncompressed = 3
		}
		if uncompressed != wantUncompressed {
			t.Fatalf("round %d: uncompressed = %d, want %d", round, uncompressed, wantUncompressed)
		}
	}
	stamps, err := f.ts.ColdStamps()
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range f.coldBlock() {
		if stamps[id] == nil || *stamps[id] != 1 {
			t.Fatalf("cold node %d stamp = %v, want round 1 (never re-stamped)", id, stamps[id])
		}
	}
	for _, id := range []int64{f.seed, f.open, f.fresh} {
		if stamps[id] != nil {
			t.Fatalf("hot node %d stamped cold at round %d", id, *stamps[id])
		}
	}
}

// A settled intent that goes live again has its branch's cold stamps cleared.
func TestCompactorMaintainClearsRevivedStamps(t *testing.T) {
	f := newCompactFixture(t)
	c := immediateCompactor(nil)
	if _, uncompressed, _, err := c.maintain(f.ts); err != nil || uncompressed != 3 {
		t.Fatalf("maintain = (%d, %v), want 3 uncompressed", uncompressed, err)
	}
	if err := f.ts.SetNodeState(f.done, "running"); err != nil {
		t.Fatal(err)
	}
	if _, uncompressed, _, err := c.maintain(f.ts); err != nil || uncompressed != 0 {
		t.Fatalf("maintain after revive = (%d, %v), want 0 uncompressed", uncompressed, err)
	}
	stamps, err := f.ts.ColdStamps()
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range f.coldBlock() {
		if stamps[id] != nil {
			t.Fatalf("revived node %d still stamped cold at round %d", id, *stamps[id])
		}
	}
}

// minor folds the cold block into one generation-1 digest covering only the
// cold members, after which maintain counts it covered.
func TestCompactorMinorFoldsColdBlock(t *testing.T) {
	f := newCompactFixture(t)
	prov, calls := compactProvider(replyText("login is 401 with no lockout (#1,#2,#3)"))
	c := immediateCompactor(prov)
	if _, _, _, err := c.maintain(f.ts); err != nil {
		t.Fatal(err)
	}
	c.minor(context.Background(), f.ts)

	ds := activeDigests(t, f.ts)
	if len(ds) != 1 || calls.Load() != 1 {
		t.Fatalf("digests = %d, provider calls = %d; want 1, 1", len(ds), calls.Load())
	}
	if got := digestMembers(t, f.ts, ds[0].ID); !slices.Equal(got, f.coldBlock()) {
		t.Fatalf("digest covers %v, want %v", got, f.coldBlock())
	}
	var p struct {
		Body       string `json:"body"`
		Generation int    `json:"generation"`
		Signature  string `json:"signature"`
		MemberIDs  struct {
			Facts   []int64 `json:"facts"`
			Intents []int64 `json:"intents"`
		} `json:"member_ids"`
	}
	if err := json.Unmarshal(ds[0].Payload, &p); err != nil {
		t.Fatal(err)
	}
	cvers, err := f.ts.ContentVersions()
	if err != nil {
		t.Fatal(err)
	}
	if p.Body != "login is 401 with no lockout (#1,#2,#3)" || p.Generation != 1 ||
		p.Signature != blockSignature(block{Members: f.coldBlock()}, cvers) ||
		!slices.Equal(p.MemberIDs.Intents, []int64{f.done}) || !slices.Equal(p.MemberIDs.Facts, []int64{f.f1, f.f2}) {
		t.Fatalf("digest payload = %+v", p)
	}
	if _, uncompressed, digests, err := c.maintain(f.ts); err != nil || uncompressed != 0 || digests != 1 {
		t.Fatalf("maintain after fold = (%d uncompressed, %d digests, %v), want (0, 1)", uncompressed, digests, err)
	}
}

// minor writes nothing when the model fails, and nothing when the block's
// intent goes live again while its body is being generated.
func TestCompactorMinorWritesNoDigest(t *testing.T) {
	for _, tc := range []struct {
		name   string
		revive bool
	}{
		{"provider error", false},
		{"block revived during compression", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCompactFixture(t)
			prov, calls := compactProvider(func(context.Context) (string, error) {
				if !tc.revive {
					return "", errors.New("upstream 503")
				}
				return "stale body", f.ts.SetNodeState(f.done, "running")
			})
			c := immediateCompactor(prov)
			if _, _, _, err := c.maintain(f.ts); err != nil {
				t.Fatal(err)
			}
			c.minor(context.Background(), f.ts)
			if calls.Load() != 1 {
				t.Fatalf("provider calls = %d, want 1", calls.Load())
			}
			if tc.revive && nodeState(t, f.ts, f.done) != "running" {
				t.Fatal("the revive inside the model call did not land")
			}
			if ds := activeDigests(t, f.ts); len(ds) != 0 {
				t.Fatalf("wrote %d digest(s), want none", len(ds))
			}
		})
	}
}

// minor makes no model call when the eligible set holds no block of ≥K nodes.
func TestCompactorMinorSkipsSingletons(t *testing.T) {
	f := newCompactFixture(t)
	prov, calls := compactProvider(replyText("x"))
	c := immediateCompactor(prov)
	c.params.K = 4 // the cold block has 3 members
	if _, _, _, err := c.maintain(f.ts); err != nil {
		t.Fatal(err)
	}
	c.minor(context.Background(), f.ts)
	if calls.Load() != 0 || len(activeDigests(t, f.ts)) != 0 {
		t.Fatalf("provider calls = %d, digests = %d; want none", calls.Load(), len(activeDigests(t, f.ts)))
	}
}

// When a minor pushes the digest count to M, the follow-up major keeps the
// unchanged digest and makes no second model call.
func TestCompactorMajorReusesUnchangedDigest(t *testing.T) {
	f := newCompactFixture(t)
	prov, calls := compactProvider(replyText("body"))
	c := immediateCompactor(prov)
	c.m = 1
	if _, _, _, err := c.maintain(f.ts); err != nil {
		t.Fatal(err)
	}
	c.minor(context.Background(), f.ts)
	first := activeDigests(t, f.ts)
	c.major(context.Background(), f.ts)
	after := activeDigests(t, f.ts)
	if calls.Load() != 1 || len(first) != 1 || len(after) != 1 || after[0].ID != first[0].ID {
		t.Fatalf("provider calls = %d, digests %d → %d; want one call and the same single digest", calls.Load(), len(first), len(after))
	}
}

// A member content change invalidates the digest signature: major supersedes the
// old digest (dropping its covers edges) and folds a generation-2 replacement.
func TestCompactorMajorRefoldsChangedBlock(t *testing.T) {
	f := newCompactFixture(t)
	var n atomic.Int32
	prov, calls := compactProvider(func(context.Context) (string, error) {
		return fmt.Sprintf("body v%d", n.Add(1)), nil
	})
	c := immediateCompactor(prov)
	if _, _, _, err := c.maintain(f.ts); err != nil {
		t.Fatal(err)
	}
	c.minor(context.Background(), f.ts)
	old := activeDigests(t, f.ts)
	if len(old) != 1 {
		t.Fatalf("minor wrote %d digests, want 1", len(old))
	}
	if err := f.ts.SetNodeState(f.f1, "confirmed"); err != nil { // bumps content_version
		t.Fatal(err)
	}
	c.major(context.Background(), f.ts)

	now := activeDigests(t, f.ts)
	if calls.Load() != 2 || len(now) != 1 || now[0].ID == old[0].ID {
		t.Fatalf("provider calls = %d, active digests = %d; want a second call and one new digest", calls.Load(), len(now))
	}
	if sig, gen := digestSigGen(now[0]); gen != 2 || sig == "" {
		t.Fatalf("replacement generation = %d (sig %q), want 2", gen, sig)
	}
	if !strings.Contains(string(now[0].Payload), "body v2") {
		t.Fatalf("replacement payload = %s", now[0].Payload)
	}
	if got := digestMembers(t, f.ts, old[0].ID); len(got) != 0 {
		t.Fatalf("superseded digest still covers %v", got)
	}
	if got := nodeState(t, f.ts, old[0].ID); got != db.StateDigestSuperseded {
		t.Fatalf("old digest state = %q, want superseded", got)
	}
	covered, err := f.ts.CoveredMembers()
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range f.coldBlock() {
		if covered[id] != now[0].ID {
			t.Fatalf("member %d covered by %d, want %d", id, covered[id], now[0].ID)
		}
	}
}

// Below both thresholds OnPlannerRound only bumps the round; it never claims
// the compaction slot.
func TestCompactorOnPlannerRoundBelowThreshold(t *testing.T) {
	f := newCompactFixture(t)
	prov, calls := compactProvider(replyText("x"))
	c := immediateCompactor(prov) // 3 uncompressed < n=20, 0 digests < m=8
	c.OnPlannerRound(context.Background(), f.ts)
	if round, err := f.ts.RoundNo(); err != nil || round != 1 {
		t.Fatalf("round = %d (%v), want 1", round, err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.running) != 0 || len(c.lastRun) != 0 || calls.Load() != 0 {
		t.Fatalf("compaction started below threshold: running=%v lastRun=%v calls=%d", c.running, c.lastRun, calls.Load())
	}
}

// Past the threshold OnPlannerRound still starts nothing while a compaction of
// the same exploration is running.
func TestCompactorOnPlannerRoundSkipsWhileRunning(t *testing.T) {
	f := newCompactFixture(t)
	prov, calls := compactProvider(replyText("x"))
	c := immediateCompactor(prov)
	c.n = 3
	c.running[f.expID] = true
	c.OnPlannerRound(context.Background(), f.ts)
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.running[f.expID] || len(c.lastRun) != 0 || calls.Load() != 0 {
		t.Fatalf("a second compaction started: running=%v lastRun=%v calls=%d", c.running, c.lastRun, calls.Load())
	}
}

// Past the minor threshold OnPlannerRound folds in the background under a
// per-exploration session id, on a context that survives the planner's.
func TestCompactorOnPlannerRoundBackgroundFold(t *testing.T) {
	f := newCompactFixture(t)
	type seen struct {
		session string
		ctxErr  error
	}
	got := make(chan seen, 1)
	prov, _ := compactProvider(func(ctx context.Context) (string, error) {
		got <- seen{transcript.SessionIDFrom(ctx), ctx.Err()}
		return "body", nil
	})
	c := immediateCompactor(prov)
	c.n = 3
	ctx, cancel := context.WithCancel(context.Background())
	c.OnPlannerRound(ctx, f.ts)
	cancel() // the planner round ends; the background fold must not care

	var s seen
	select {
	case s = <-got:
	case <-time.After(10 * time.Second):
		t.Fatal("background compaction never called the model")
	}
	if want := fmt.Sprintf("exp%d-compactor", f.expID); s.session != want || s.ctxErr != nil {
		t.Fatalf("model call session = %q, ctx err = %v; want %q and a live context", s.session, s.ctxErr, want)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		c.mu.Lock()
		done := !c.running[f.expID] && !c.lastRun[f.expID].IsZero()
		c.mu.Unlock()
		if done {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("background compaction never finished")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if ds := activeDigests(t, f.ts); len(ds) != 1 || !slices.Equal(digestMembers(t, f.ts, ds[0].ID), f.coldBlock()) {
		t.Fatalf("background fold wrote %d digest(s), want one covering %v", len(ds), f.coldBlock())
	}
}
