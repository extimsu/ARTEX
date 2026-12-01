package server

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// doInto is g.do for endpoints whose interesting fields are typed arrays: it
// decodes the body into out.
func (g *gateServer) doInto(t *testing.T, method, path string, out any) int {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	req.Header.Set("Authorization", "Bearer "+g.token)
	rec := httptest.NewRecorder()
	g.s.Handler().ServeHTTP(rec, req)
	if out != nil {
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
			t.Fatalf("%s %s: decode %q: %v", method, path, rec.Body.String(), err)
		}
	}
	return rec.Code
}

// The tool-execution list pairs each tool_use with its tool_result, scopes to
// ?task=<exploration id>, matches ?q= on tool name or input, and pages; the
// stats endpoint tallies the same filtered set per tool, counting errors.
func TestListCommandsAndToolStats(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	if _, err := g.m.pg.Exec(`
INSERT INTO activity(exploration_id, worker, kind, tool, tool_use_id, is_error, detail) VALUES
 ($1,'work#1','tool_use','Bash','cov-u1',false,'{"command":"nmap -sV target"}'),
 ($1,'work#1','tool_result','Bash','cov-u1',false,'22/tcp open ssh'),
 ($1,'work#1','tool_use','Bash','cov-u2',false,'{"command":"curl http://x"}'),
 ($1,'work#1','tool_result','Bash','cov-u2',true,'connection refused'),
 ($1,'work#2','tool_use','WebFetch','cov-u3',false,'{"url":"http://x"}')`, task.ExpID); err != nil {
		t.Fatal(err)
	}
	exp := strconv.FormatInt(task.ExpID, 10)

	type list struct {
		Commands []db.CommandRecord `json:"commands"`
		Total    int                `json:"total"`
	}
	var all list
	if code := g.doInto(t, "GET", "/api/commands?task="+exp, &all); code != 200 || all.Total != 3 || len(all.Commands) != 3 {
		t.Fatalf("list task: %d %+v, want 3 tool_use rows", code, all)
	}
	// Newest first; the unanswered WebFetch has no output, the failing curl is flagged.
	if c := all.Commands[0]; c.Tool != "WebFetch" || c.Output != "" || c.IsError || c.Worker != "work#2" {
		t.Fatalf("newest row=%+v", c)
	}
	if c := all.Commands[1]; c.Tool != "Bash" || c.Output != "connection refused" || !c.IsError {
		t.Fatalf("failed curl row=%+v", c)
	}
	if c := all.Commands[2]; c.Command != `{"command":"nmap -sV target"}` || c.Output != "22/tcp open ssh" || c.IsError || c.ExpID != task.ExpID {
		t.Fatalf("nmap row=%+v", c)
	}

	var page list
	if code := g.doInto(t, "GET", "/api/commands?task="+exp+"&size=2&page=1", &page); code != 200 || page.Total != 3 ||
		len(page.Commands) != 1 || page.Commands[0].ID != all.Commands[2].ID {
		t.Fatalf("second page of 2: %d %+v, want the oldest row only", code, page)
	}

	var byInput list
	if code := g.doInto(t, "GET", "/api/commands?task="+exp+"&q=NMAP", &byInput); code != 200 || byInput.Total != 1 ||
		byInput.Commands[0].ID != all.Commands[2].ID {
		t.Fatalf("q matching input case-insensitively: %d %+v", code, byInput)
	}
	var byTool list
	if code := g.doInto(t, "GET", "/api/commands?task="+exp+"&q=webfetch", &byTool); code != 200 || byTool.Total != 1 {
		t.Fatalf("q matching tool name: %d %+v", code, byTool)
	}

	// An unparsable task id means "no filter", not an error.
	var unfiltered list
	for _, task := range []string{"abc", ""} {
		if code := g.doInto(t, "GET", "/api/commands?task="+task+"&q=nmap%20-sV%20target", &unfiltered); code != 200 || unfiltered.Total < 1 {
			t.Fatalf("task=%q must not filter: %d %+v", task, code, unfiltered)
		}
	}

	var stats struct {
		Stats []db.ToolStat `json:"stats"`
	}
	if code := g.doInto(t, "GET", "/api/commands/stats?task="+exp, &stats); code != 200 {
		t.Fatalf("stats: %d", code)
	}
	want := []db.ToolStat{{Tool: "Bash", Total: 2, Errors: 1}, {Tool: "WebFetch", Total: 1, Errors: 0}}
	if fmt.Sprint(stats.Stats) != fmt.Sprint(want) {
		t.Fatalf("stats=%+v, want %+v", stats.Stats, want)
	}
	if code := g.doInto(t, "GET", "/api/commands/stats?task="+exp+"&q=curl", &stats); code != 200 ||
		fmt.Sprint(stats.Stats) != fmt.Sprint([]db.ToolStat{{Tool: "Bash", Total: 1, Errors: 1}}) {
		t.Fatalf("stats with q: %d %+v", code, stats.Stats)
	}
}

// The LLM-record endpoints filter by task and model, return full bodies only
// on the detail route, list recorded tasks with counts, and delete one task's
// records; missing or malformed parameters are rejected.
func TestLLMRecordEndpoints(t *testing.T) {
	g := newGateServer(t)
	taskID := fmt.Sprintf("cov-llm-%d", time.Now().UnixNano())
	t.Cleanup(func() { _, _ = g.m.pg.DeleteLLMRecords(taskID) })
	for _, r := range []db.LLMRecord{
		{TaskID: taskID, Model: "model-a", SessionID: "sess-1", Status: "ok", InputTokens: 10, RequestBody: "req-1", ResponseBody: "resp-1"},
		{TaskID: taskID, Model: "model-b", SessionID: "sess-2", Status: "error", Error: "boom"},
	} {
		if err := g.m.pg.InsertLLMRecord(&r); err != nil {
			t.Fatal(err)
		}
	}

	type list struct {
		Records []db.LLMRecord `json:"records"`
		Total   int            `json:"total"`
	}
	var all list
	if code := g.doInto(t, "GET", "/api/llm/records?task="+taskID, &all); code != 200 || all.Total != 2 || len(all.Records) != 2 {
		t.Fatalf("list by task: %d %+v", code, all)
	}
	if all.Records[0].Model != "model-b" || all.Records[0].Error != "boom" || all.Records[1].RequestBody != "" {
		t.Fatalf("list rows (newest first, no bodies)=%+v", all.Records)
	}
	var byModel list
	if code := g.doInto(t, "GET", "/api/llm/records?task="+taskID+"&model=model-a&session=SESS", &byModel); code != 200 ||
		byModel.Total != 1 || byModel.Records[0].SessionID != "sess-1" {
		t.Fatalf("list by model+session: %d %+v", code, byModel)
	}

	var one db.LLMRecord
	id := strconv.FormatInt(all.Records[1].ID, 10)
	if code := g.doInto(t, "GET", "/api/llm/records/"+id, &one); code != 200 || one.RequestBody != "req-1" ||
		one.ResponseBody != "resp-1" || one.InputTokens != 10 {
		t.Fatalf("detail: %d %+v", code, one)
	}
	var errBody map[string]any
	if code := g.doInto(t, "GET", "/api/llm/records/abc", &errBody); code != 400 || errBody["error"] != "invalid id" {
		t.Fatalf("detail bad id: %d %v", code, errBody)
	}
	if code := g.doInto(t, "GET", "/api/llm/records/0", &errBody); code != 404 || errBody["error"] != "not found" {
		t.Fatalf("detail unknown id: %d %v", code, errBody)
	}

	var tasks struct {
		Tasks []db.LLMTask `json:"tasks"`
	}
	if code := g.doInto(t, "GET", "/api/llm/records/tasks", &tasks); code != 200 {
		t.Fatalf("tasks: %d", code)
	}
	found := false
	for _, lt := range tasks.Tasks {
		if lt.TaskID == taskID {
			found = lt.Count == 2
		}
	}
	if !found {
		t.Fatalf("tasks=%+v, want %s with count 2", tasks.Tasks, taskID)
	}

	if code := g.doInto(t, "DELETE", "/api/llm/records?task=%20", &errBody); code != 400 || errBody["error"] != "missing task" {
		t.Fatalf("delete without task: %d %v", code, errBody)
	}
	var deleted struct {
		Deleted int64 `json:"deleted"`
	}
	if code := g.doInto(t, "DELETE", "/api/llm/records?task="+taskID, &deleted); code != 200 || deleted.Deleted != 2 {
		t.Fatalf("delete: %d %+v", code, deleted)
	}
	if code := g.doInto(t, "GET", "/api/llm/records?task="+taskID, &all); code != 200 || all.Total != 0 {
		t.Fatalf("list after delete: %d %+v", code, all)
	}
}

// Token usage per model sums one task's metering rows, and the global usage
// view groups the whole ledger by profile and by day.
func TestTokenUsageEndpoints(t *testing.T) {
	g := newGateServer(t)
	suffix := time.Now().UnixNano()
	taskID := fmt.Sprintf("cov-usage-%d", suffix)
	profile := fmt.Sprintf("cov-profile-%d", suffix)
	t.Cleanup(func() { _, _ = g.m.pg.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, taskID) })
	for _, u := range []db.LLMUsage{
		{TaskID: taskID, Model: "model-a", ProfileName: profile, InputTokens: 100, OutputTokens: 10, CacheRead: 5, Status: "ok"},
		{TaskID: taskID, Model: "model-a", ProfileName: profile, InputTokens: 50, OutputTokens: 5, CacheWrite: 2, Status: "ok"},
		{TaskID: taskID, Model: "", ProfileName: profile, InputTokens: 1, OutputTokens: 1, Status: "error"},
	} {
		if err := g.m.pg.InsertLLMUsage(&u); err != nil {
			t.Fatal(err)
		}
	}

	var errBody map[string]any
	if code := g.doInto(t, "GET", "/api/llm/records/by-model", &errBody); code != 400 || errBody["error"] != "missing task" {
		t.Fatalf("by-model without task: %d %v", code, errBody)
	}
	var byModel struct {
		Models []db.ModelTokenStat `json:"models"`
	}
	if code := g.doInto(t, "GET", "/api/llm/records/by-model?task="+taskID, &byModel); code != 200 {
		t.Fatalf("by-model: %d", code)
	}
	want := []db.ModelTokenStat{
		{Model: "model-a", Calls: 2, InputTokens: 150, OutputTokens: 15, CacheReadTokens: 5, CacheWriteTokens: 2},
		{Model: "(unknown)", Calls: 1, InputTokens: 1, OutputTokens: 1},
	}
	if fmt.Sprint(byModel.Models) != fmt.Sprint(want) {
		t.Fatalf("by-model=%+v, want %+v", byModel.Models, want)
	}

	var usage struct {
		ByProfile []db.ProfileUsage    `json:"by_profile"`
		Daily     []db.ProfileDayUsage `json:"daily"`
	}
	if code := g.doInto(t, "GET", "/api/tokens/usage?days=2", &usage); code != 200 {
		t.Fatalf("usage: %d", code)
	}
	var gotProfile *db.ProfileUsage
	for i := range usage.ByProfile {
		if usage.ByProfile[i].ProfileName == profile {
			gotProfile = &usage.ByProfile[i]
		}
	}
	if gotProfile == nil || gotProfile.Calls != 3 || gotProfile.Tasks != 1 || gotProfile.InputTokens != 151 || gotProfile.OutputTokens != 16 {
		t.Fatalf("by_profile entry for %s=%+v", profile, gotProfile)
	}
	dayInput := 0
	for _, d := range usage.Daily {
		if d.ProfileName == profile {
			dayInput += d.InputTokens
		}
	}
	if dayInput != 151 {
		t.Fatalf("daily input tokens for %s=%d, want 151", profile, dayInput)
	}
}
