package llmrec

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"os"
	"reflect"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
	"github.com/google/uuid"
)

// eventsProvider streams a fixed event list; Complete comes from completeProvider.
type eventsProvider struct {
	completeProvider
	events []llm.StreamEvent
}

func (p eventsProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		for _, ev := range p.events {
			if !yield(ev, nil) {
				return
			}
		}
	}
}

func decodeJSON(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatalf("decode %q: %v", s, err)
	}
	return m
}

// serializeRequest records the effective thinking params (a per-request type
// overrides the profile's; effort always comes from the profile), tool names
// only, and temperature/stop only when set.
func TestSerializeRequest(t *testing.T) {
	temp := 0.2
	for _, tc := range []struct {
		name          string
		profType, eff string
		req           llm.CompletionRequest
		want          map[string]any
		absent        []string
	}{
		{
			name:   "bare request has no optional keys",
			req:    llm.CompletionRequest{System: []string{"sys"}, MaxTokens: 100},
			want:   map[string]any{"system": []any{"sys"}, "max_tokens": 100.0, "messages": nil},
			absent: []string{"thinking", "tools", "tools_count", "temperature", "stop"},
		},
		{
			name:     "profile thinking",
			profType: "enabled", eff: "high",
			want:   map[string]any{"thinking": map[string]any{"type": "enabled", "effort": "high"}},
			absent: []string{"tools"},
		},
		{
			name:     "request thinking overrides profile type",
			profType: "enabled", eff: "high",
			req:  llm.CompletionRequest{Thinking: "between_tools"},
			want: map[string]any{"thinking": map[string]any{"type": "between_tools", "effort": "high"}},
		},
		{
			name: "effort alone still recorded",
			eff:  "low",
			want: map[string]any{"thinking": map[string]any{"type": "", "effort": "low"}},
		},
		{
			name: "tools, temperature and stop",
			req: llm.CompletionRequest{
				Tools:       []llm.ToolSchema{{Name: "Bash", Description: "huge", InputSchema: map[string]any{"type": "object"}}, {Name: "Read"}},
				Temperature: &temp,
				Stop:        []string{"END"},
			},
			want: map[string]any{"tools": []any{"Bash", "Read"}, "tools_count": 2.0, "temperature": 0.2, "stop": []any{"END"}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := Wrap(nil, nil, "m", "p", tc.profType, tc.eff, nil)
			got := decodeJSON(t, r.serializeRequest(tc.req))
			for k, want := range tc.want {
				if !reflect.DeepEqual(got[k], want) {
					t.Errorf("%s = %#v, want %#v", k, got[k], want)
				}
			}
			for _, k := range tc.absent {
				if _, ok := got[k]; ok {
					t.Errorf("%s present: %#v", k, got[k])
				}
			}
		})
	}
}

// thinkingText joins the thinking blocks of a message and ignores everything else.
func TestThinkingText(t *testing.T) {
	msg := llm.Message{Content: []llm.ContentBlock{
		{Type: llm.BlockThinking, Thinking: "a"},
		llm.TextBlock("answer"),
		{Type: llm.BlockThinking},
		{Type: llm.BlockThinking, Thinking: "b"},
	}}
	if got := thinkingText(msg); got != "ab" {
		t.Fatalf("thinkingText = %q, want ab", got)
	}
	if got := thinkingText(llm.Message{}); got != "" {
		t.Fatalf("empty message thinking = %q", got)
	}
}

// WithWorker trims its label and leaves the context alone for a blank one.
func TestWithWorkerOverride(t *testing.T) {
	ctx := WithWorker(context.Background(), " judge ")
	if got := workerFrom(ctx); got != "judge" {
		t.Fatalf("workerFrom = %q, want judge", got)
	}
	if got := workerFrom(WithWorker(ctx, "  ")); got != "judge" {
		t.Fatalf("blank override replaced the parent label: %q", got)
	}
	if workerFrom(context.Background()) != "" || workerFrom(nil) != "" { //nolint:staticcheck // nil ctx is the case under test
		t.Fatal("unlabelled context produced a worker")
	}
}

// parseSession splits exp<N>[-role[-suffix]] and ignores anything else.
func TestParseSessionShapes(t *testing.T) {
	for _, tc := range []struct{ in, task, worker string }{
		{"exp5", "5", ""},
		{"exp7-planner", "7", "planner"},
		{"exp1-worker-i3", "1", "worker"},
		{"exp0-btw-test", "0", "btw"},
		{"", "", ""},
		{"task5-worker", "", ""},
	} {
		if task, worker := parseSession(tc.in); task != tc.task || worker != tc.worker {
			t.Errorf("parseSession(%q) = (%q, %q), want (%q, %q)", tc.in, task, worker, tc.task, tc.worker)
		}
	}
}

// A failed call is still metered, its error reaches the consumer once, and the
// stop sink — reserved for calls that complete — never hears about it.
func TestFailedCallsMeteredWithoutStopReport(t *testing.T) {
	var usages []llm.Usage
	var stops []string
	ctx := WithStopSink(WithUsageSink(context.Background(), func(u llm.Usage) { usages = append(usages, u) }), func(s string) { stops = append(stops, s) })
	boom := errors.New("upstream 500")
	r := Wrap(syntheticTelemetryProvider{usage: llm.Usage{InputTokens: 9}, streamErr: boom, completeEr: boom}, nil, "m", "p", "", "", func() bool { return false })

	var errs []error
	for _, err := range r.Stream(ctx, llm.CompletionRequest{}) {
		if err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) != 1 || !errors.Is(errs[0], boom) {
		t.Fatalf("stream errors = %v, want one %v", errs, boom)
	}
	if _, _, _, err := r.Complete(ctx, llm.CompletionRequest{}); !errors.Is(err, boom) {
		t.Fatalf("Complete err = %v, want %v", err, boom)
	}
	if want := []llm.Usage{{InputTokens: 9}, {InputTokens: 9}}; !reflect.DeepEqual(usages, want) {
		t.Fatalf("usage sink saw %+v, want %+v", usages, want)
	}
	if len(stops) != 0 {
		t.Fatalf("stop sink saw %q for failed calls", stops)
	}
}

// recorderPG opens the test database and removes a task's rows afterwards.
func recorderPG(t *testing.T, taskID string) *db.DB {
	t.Helper()
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN not set")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() {
		for _, table := range []string{"llm_records", "llm_usage", "llm_context"} {
			_, _ = pg.Exec(`DELETE FROM `+table+` WHERE task_id=$1`, taskID)
		}
		pg.Close()
	})
	return pg
}

// taskRecords loads every llm_records row of a task, oldest first.
func taskRecords(t *testing.T, pg *db.DB, taskID string) []*db.LLMRecord {
	t.Helper()
	rows, err := pg.Query(`SELECT id FROM llm_records WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	rows.Close()
	out := make([]*db.LLMRecord, 0, len(ids))
	for _, id := range ids {
		rec, err := pg.GetLLMRecord(id)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, rec)
	}
	return out
}

// With body recording on, a streamed call is stored with its session, the
// overridden lane, the accumulated text and thinking, the stop reason, usage,
// and the serialized request with the effective thinking params.
func TestRecordStoresStreamedCall(t *testing.T) {
	taskID := "rec-stream-" + uuid.NewString()
	pg := recorderPG(t, taskID)
	prov := eventsProvider{events: []llm.StreamEvent{
		{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 10, CacheReadTokens: 2}},
		{Type: llm.SEThinkingDelta, Text: "let me "},
		{Type: llm.SEThinkingDelta, Text: "think"},
		{Type: llm.SETextDelta, Text: "hel"},
		{Type: llm.SETextDelta, Text: "lo"},
		{Type: llm.SEMessageDelta, StopReason: "end_turn", Usage: llm.Usage{OutputTokens: 4}},
		{Type: llm.SEMessageStop},
	}}
	r := Wrap(prov, pg, "model-x", "prof-x", "enabled", "high", nil)
	ctx := WithWorker(transcript.WithSessionID(WithTaskID(context.Background(), taskID), "exp3-worker-i1"), "judge")
	var text string
	for ev, err := range r.Stream(ctx, llm.CompletionRequest{System: []string{"sys"}, MaxTokens: 50, Tools: []llm.ToolSchema{{Name: "Bash"}}}) {
		if err != nil {
			t.Fatal(err)
		}
		text += ev.Text
	}
	if text != "let me thinkhello" {
		t.Fatalf("consumer saw %q", text)
	}

	recs := taskRecords(t, pg, taskID)
	if len(recs) != 1 {
		t.Fatalf("records = %d, want 1", len(recs))
	}
	rec := recs[0]
	if rec.SessionID != "exp3-worker-i1" || rec.Worker != "judge" || rec.Model != "model-x" || rec.ProfileName != "prof-x" ||
		rec.Status != "ok" || rec.Error != "" || rec.InputTokens != 10 || rec.OutputTokens != 4 || rec.CacheRead != 2 {
		t.Fatalf("record = %+v", rec)
	}
	resp := decodeJSON(t, rec.ResponseBody)
	if resp["text"] != "hello" || resp["thinking"] != "let me think" || resp["stop_reason"] != "end_turn" {
		t.Fatalf("response body = %s", rec.ResponseBody)
	}
	if u := resp["usage"].(map[string]any); u["input_tokens"] != 10.0 || u["output_tokens"] != 4.0 || u["cache_read_tokens"] != 2.0 {
		t.Fatalf("response usage = %v", u)
	}
	req := decodeJSON(t, rec.RequestBody)
	if !reflect.DeepEqual(req["thinking"], map[string]any{"type": "enabled", "effort": "high"}) ||
		!reflect.DeepEqual(req["tools"], []any{"Bash"}) || req["max_tokens"] != 50.0 {
		t.Fatalf("request body = %s", rec.RequestBody)
	}
}

// Failed and atomic calls are stored too: a stream error and a Complete error
// carry status=error and the message; a successful Complete keeps its thinking
// and omits the thinking key when there is none.
func TestRecordStoresFailuresAndCompletions(t *testing.T) {
	taskID := "rec-fail-" + uuid.NewString()
	pg := recorderPG(t, taskID)
	ctx := transcript.WithSessionID(WithTaskID(context.Background(), taskID), "exp4-planner")
	boom := errors.New("upstream 500")

	failing := Wrap(syntheticTelemetryProvider{usage: llm.Usage{InputTokens: 3}, streamErr: boom, completeEr: boom}, pg, "m", "p", "", "", nil)
	for _, err := range failing.Stream(ctx, llm.CompletionRequest{}) {
		if err != nil {
			break
		}
	}
	if _, _, _, err := failing.Complete(ctx, llm.CompletionRequest{}); !errors.Is(err, boom) {
		t.Fatalf("Complete err = %v", err)
	}
	if _, _, _, err := Wrap(completeProvider{}, pg, "m", "p", "", "", nil).Complete(ctx, llm.CompletionRequest{}); err != nil {
		t.Fatal(err)
	}
	ok := Wrap(syntheticTelemetryProvider{usage: llm.Usage{InputTokens: 1, OutputTokens: 1}}, pg, "m", "p", "", "", nil)
	if _, _, _, err := ok.Complete(ctx, llm.CompletionRequest{}); err != nil {
		t.Fatal(err)
	}

	recs := taskRecords(t, pg, taskID)
	if len(recs) != 4 {
		t.Fatalf("records = %d, want 4", len(recs))
	}
	for i, rec := range recs[:2] {
		if rec.Status != "error" || rec.Error != "upstream 500" || rec.InputTokens != 3 || rec.Worker != "planner" {
			t.Fatalf("failed record %d = %+v", i, rec)
		}
	}
	if resp := decodeJSON(t, recs[2].ResponseBody); recs[2].Status != "ok" || resp["text"] != "answer" || resp["thinking"] != "reasoning" || resp["stop_reason"] != "stop" {
		t.Fatalf("atomic record = %+v", recs[2])
	}
	if resp := decodeJSON(t, recs[3].ResponseBody); resp["text"] != "done" {
		t.Fatalf("plain atomic record = %s", recs[3].ResponseBody)
	} else if _, has := resp["thinking"]; has {
		t.Fatalf("thinking key present without thinking: %s", recs[3].ResponseBody)
	}
}
