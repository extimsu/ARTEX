package db

import (
	"database/sql"
	"errors"
	"slices"
	"strings"
	"testing"
)

// toolRun appends a tool_use row and, when result is non-nil, its tool_result.
// It returns the tool_use id, which is the id ListCommands reports.
func toolRun(t *testing.T, es *ExplorationStore, useID, tool, input string, result *Activity) int64 {
	t.Helper()
	id, err := es.AppendActivity(Activity{Worker: "w-" + tool, Kind: "tool_use", Tool: tool, ToolUseID: useID, Detail: input})
	if err != nil {
		t.Fatal(err)
	}
	if result != nil {
		result.Kind, result.Tool, result.ToolUseID = "tool_result", tool, useID
		if _, err := es.AppendActivity(*result); err != nil {
			t.Fatal(err)
		}
	}
	return id
}

func commandIDs(cs []CommandRecord) []int64 {
	var out []int64
	for _, c := range cs {
		out = append(out, c.ID)
	}
	return out
}

// ListCommands lists one row per tool_use, newest first, paired with its
// tool_result output and error flag; tool_result rows are not listed on their
// own. Filters narrow by exploration and by a case-insensitive match on the
// tool name or its input, and the total counts the whole filtered set.
func TestListCommandsPairsFiltersAndPages(t *testing.T) {
	d := notifyTestDB(t)
	x := eventTask(t, d, "commands x", "")
	y := eventTask(t, d, "commands y", "")
	ex, ey := d.Exploration(x.ExplorationID), d.Exploration(y.ExplorationID)
	key := uniqueKey(t)

	a := toolRun(t, ex, key+"-a", "bash", `{"cmd":"whoami `+key+`"}`, &Activity{Detail: "root"})
	b := toolRun(t, ex, key+"-b", "http_request", `{"url":"/"}`, &Activity{Detail: "500", IsError: true})
	c := toolRun(t, ex, key+"-c", "bash", `{"cmd":"sleep"}`, nil)
	other := toolRun(t, ey, key+"-y", "bash", `{"cmd":"id `+key+`"}`, &Activity{Detail: "uid"})

	got, total, err := d.ListCommands(&x.ExplorationID, "", 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	if total != 3 || !slices.Equal(commandIDs(got), []int64{c, b, a}) {
		t.Fatalf("list = %v (total %d), want [%d %d %d] (3)", commandIDs(got), total, c, b, a)
	}
	byID := map[int64]CommandRecord{}
	for _, r := range got {
		byID[r.ID] = r
	}
	if r := byID[a]; r.ExpID != x.ExplorationID || r.Worker != "w-bash" || r.Tool != "bash" || r.Command != `{"cmd":"whoami `+key+`"}` || r.Output != "root" || r.IsError || r.CreatedAt.IsZero() {
		t.Fatalf("paired success = %+v", r)
	}
	if r := byID[b]; r.Output != "500" || !r.IsError {
		t.Fatalf("paired error = %+v", r)
	}
	if r := byID[c]; r.Output != "" || r.IsError {
		t.Fatalf("unanswered = %+v", r)
	}

	for _, tc := range []struct {
		name       string
		exp        *int64
		q          string
		page, size int
		want       []int64
		wantTotal  int
	}{
		{"first page", &x.ExplorationID, "", 0, 2, []int64{c, b}, 3},
		{"second page", &x.ExplorationID, "", 1, 2, []int64{a}, 3},
		{"past the end", &x.ExplorationID, "", 5, 2, nil, 3},
		{"negative page and size use defaults", &x.ExplorationID, "", -1, 0, []int64{c, b, a}, 3},
		{"tool name, any case", &x.ExplorationID, "HTTP_REQ", 0, 50, []int64{b}, 1},
		{"input text", &x.ExplorationID, key, 0, 50, []int64{a}, 1},
		{"input text across explorations", nil, key, 0, 50, []int64{other, a}, 2},
		{"no match", &x.ExplorationID, key + "-none", 0, 50, nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, total, err := d.ListCommands(tc.exp, tc.q, tc.page, tc.size)
			if err != nil {
				t.Fatal(err)
			}
			if got == nil {
				t.Fatal("nil slice, want empty")
			}
			if total != tc.wantTotal || !slices.Equal(commandIDs(got), tc.want) {
				t.Fatalf("got %v (total %d), want %v (total %d)", commandIDs(got), total, tc.want, tc.wantTotal)
			}
		})
	}
}

// ToolStats tallies the same filtered set ListCommands pages through: per tool,
// busiest first then by name, errors counted from the paired result, and a
// nameless tool reported as "-".
func TestToolStatsTalliesFilteredSet(t *testing.T) {
	d := notifyTestDB(t)
	x := eventTask(t, d, "tool stats", "")
	empty := eventTask(t, d, "tool stats empty", "")
	ex := d.Exploration(x.ExplorationID)
	key := uniqueKey(t)

	toolRun(t, ex, key+"-1", "nmap", `{}`, &Activity{IsError: true})
	toolRun(t, ex, key+"-2", "nmap", `{"`+key+`":1}`, &Activity{})
	toolRun(t, ex, key+"-3", "nmap", `{}`, nil)
	toolRun(t, ex, key+"-4", "bash", `{}`, &Activity{IsError: true})
	toolRun(t, ex, key+"-5", "curl", `{}`, &Activity{})
	toolRun(t, ex, key+"-6", "", `{}`, nil)
	toolRun(t, ex, key+"-7", "", `{}`, &Activity{})

	got, err := d.ToolStats(&x.ExplorationID, "")
	if err != nil {
		t.Fatal(err)
	}
	want := []ToolStat{{"nmap", 3, 1}, {"-", 2, 0}, {"bash", 1, 1}, {"curl", 1, 0}}
	if !slices.Equal(got, want) {
		t.Fatalf("stats = %+v, want %+v", got, want)
	}

	got, err = d.ToolStats(&x.ExplorationID, key)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []ToolStat{{"nmap", 1, 0}}) {
		t.Fatalf("filtered stats = %+v", got)
	}
	if got, err := d.ToolStats(&empty.ExplorationID, ""); err != nil || got == nil || len(got) != 0 {
		t.Fatalf("empty exploration = %v, %v; want empty non-nil", got, err)
	}
}

// llmRecordIDs lists LLM record ids with the given filters and checks that the
// list view leaves the bodies out.
func llmRecordIDs(t *testing.T, d *DB, model, session, task string, page, size int) ([]int64, int) {
	t.Helper()
	rs, total, err := d.ListLLMRecords(model, session, task, page, size)
	if err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for _, r := range rs {
		if r.RequestBody != "" || r.ResponseBody != "" || r.RawRequest != "" || r.RawResponse != "" {
			t.Fatalf("list carries bodies: %+v", r)
		}
		ids = append(ids, r.ID)
	}
	return ids, total
}

// LLM records round-trip through insert and get (empty optional columns stored
// as NULL and read back as ""), list newest first with model / session
// substring / exact task filters and paging, and delete by exact task id.
func TestLLMRecordsLifecycle(t *testing.T) {
	d := notifyTestDB(t)
	task, task2 := uniqueKey(t), uniqueKey(t)+"-2"
	session := uniqueKey(t) + "-Sess"
	t.Cleanup(func() {
		cleanupExec(t, d, `DELETE FROM llm_records WHERE task_id IN ($1,$2) OR session_id LIKE $3`, task, task2, session+"%")
	})

	full := LLMRecord{
		Model: "model-a", ProfileName: "prof", SessionID: session + "-1", TaskID: task, Worker: "planner",
		LatencyMs: 120, InputTokens: 10, OutputTokens: 20, CacheRead: 3, CacheWrite: 4, Status: "ok",
		RequestBody: "req", ResponseBody: "resp", RawRequest: "raw-req", RawResponse: "raw-resp",
	}
	sparse := LLMRecord{Model: "model-b", SessionID: session + "-2", TaskID: task, Status: "error", Error: "boom"}
	noTask := LLMRecord{Model: "model-a", SessionID: session + "-3", Status: "ok"}
	for _, r := range []*LLMRecord{&full, &sparse, &noTask} {
		if err := d.InsertLLMRecord(r); err != nil {
			t.Fatal(err)
		}
	}
	ids, total := llmRecordIDs(t, d, "", "", task, 0, 50)
	if total != 2 || len(ids) != 2 || ids[0] <= ids[1] {
		t.Fatalf("task records = %v (total %d), want 2 newest first", ids, total)
	}
	sparseID, fullID := ids[0], ids[1]

	got, err := d.GetLLMRecord(fullID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Ts.IsZero() {
		t.Fatal("ts not set")
	}
	full.ID, full.Ts = fullID, got.Ts
	if *got != full {
		t.Fatalf("get = %+v\nwant  %+v", *got, full)
	}
	got, err = d.GetLLMRecord(sparseID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Error != "boom" || got.ProfileName != "" || got.Worker != "" || got.RequestBody != "" || got.RawResponse != "" {
		t.Fatalf("sparse get = %+v", *got)
	}
	var nulls int
	if err := d.QueryRow(`SELECT num_nulls(profile_name, worker, request_body, response_body, raw_request, raw_response) FROM llm_records WHERE id=$1`, sparseID).Scan(&nulls); err != nil {
		t.Fatal(err)
	}
	if nulls != 6 {
		t.Fatalf("sparse record stores %d NULLs, want 6", nulls)
	}
	if _, err := d.GetLLMRecord(-1); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing record: err = %v, want sql.ErrNoRows", err)
	}

	for _, tc := range []struct {
		name                  string
		model, session, task  string
		page, size, wantTotal int
		want                  []int64
	}{
		{"model and task", "model-a", "", task, 0, 50, 1, []int64{fullID}},
		{"session substring, any case", "", strings.ToUpper(session[len(session)-8:] + "-2"), "", 0, 50, 1, []int64{sparseID}},
		{"task is exact", "", "", task[:len(task)-1], 0, 50, 0, nil},
		{"second page", "", "", task, 1, 1, 2, []int64{fullID}},
		{"defaults for bad paging", "", "", task, -3, -1, 2, []int64{sparseID, fullID}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ids, total := llmRecordIDs(t, d, tc.model, tc.session, tc.task, tc.page, tc.size)
			if total != tc.wantTotal || !slices.Equal(ids, tc.want) {
				t.Fatalf("got %v (total %d), want %v (total %d)", ids, total, tc.want, tc.wantTotal)
			}
		})
	}
	// A record without a task reads back with an empty task id.
	if rs, _, err := d.ListLLMRecords("", session+"-3", "", 0, 50); err != nil || len(rs) != 1 || rs[0].TaskID != "" {
		t.Fatalf("task-less record = %+v, %v", rs, err)
	}

	// The idempotent migration leaves existing rows alone.
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.InsertLLMRecord(&LLMRecord{Model: "model-c", SessionID: session + "-4", TaskID: task2}); err != nil {
		t.Fatal(err)
	}
	tasks, err := d.LLMTasks()
	if err != nil {
		t.Fatal(err)
	}
	var mine []LLMTask
	for _, lt := range tasks {
		if lt.TaskID == "" {
			t.Fatal("LLMTasks lists an empty task id")
		}
		if lt.TaskID == task || lt.TaskID == task2 {
			mine = append(mine, lt)
		}
	}
	if !slices.Equal(mine, []LLMTask{{task2, 1}, {task, 2}}) {
		t.Fatalf("LLMTasks = %+v, want most recent task first", mine)
	}

	for i, want := range []int64{2, 0} {
		n, err := d.DeleteLLMRecords(task)
		if err != nil || n != want {
			t.Fatalf("delete #%d = %d, %v; want %d", i+1, n, err, want)
		}
	}
	if _, total := llmRecordIDs(t, d, "", "", task, 0, 50); total != 0 {
		t.Fatalf("records left after delete: %d", total)
	}
	if _, total := llmRecordIDs(t, d, "", "", task2, 0, 50); total != 1 {
		t.Fatalf("other task lost records: %d left", total)
	}
}
