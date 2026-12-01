package db

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"
)

// eventTask creates a task that is hard-deleted (findings included) when the
// test ends.
func eventTask(t *testing.T, d *DB, desc, goal string) *Task {
	t.Helper()
	task, err := d.CreateTask(desc, goal, nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, err := d.DeleteTaskCascade(task.ID, false, true)
		cleanupErr(t, fmt.Sprintf("task %d", task.ID), err)
	})
	return task
}

// softDeleteTask marks a task deleted the way the archive path does.
func softDeleteTask(t *testing.T, d *DB, id int64) {
	t.Helper()
	if _, err := d.Exec(`UPDATE tasks SET deleted_at=now() WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
}

// uniqueKey returns a key no earlier run of the test could have left behind.
func uniqueKey(t *testing.T) string {
	return fmt.Sprintf("%s-%d", t.Name(), time.Now().UnixNano())
}

// marshalToolNames stores an empty list as "" (the column default) and anything
// else as a JSON array.
func TestMarshalToolNames(t *testing.T) {
	for _, tc := range []struct {
		in   []string
		want string
	}{
		{nil, ""},
		{[]string{}, ""},
		{[]string{"bash"}, `["bash"]`},
		{[]string{"bash", "http_request"}, `["bash","http_request"]`},
	} {
		if got := marshalToolNames(tc.in); got != tc.want {
			t.Errorf("marshalToolNames(%#v) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// A trigger round-trips every column through create, list, update, touch and
// delete; update leaves last_fire alone and touch sets it.
func TestTriggerCRUDRoundTrip(t *testing.T) {
	d := notifyTestDB(t)
	agent := uniqueKey(t)
	t.Cleanup(func() { cleanupErr(t, "triggers", d.DeleteTriggersForAgent(agent)) })

	in := &AgentTrigger{
		AgentKey: agent, Enabled: true, IntervalSec: 300,
		OnFinding: true, OnGoalMet: true, OnTaskTimeout: true, OnToolCall: true, OnTaskCreate: true,
		IntervalMessage: "tick", FindingMessage: "finding", GoalMessage: "goal",
		TaskTimeoutMessage: "timeout", ToolCallMessage: "tool", TaskCreateMessage: "create",
		ToolNames: []string{"bash", "http_request"},
	}
	created, err := d.CreateTrigger(in)
	if err != nil {
		t.Fatal(err)
	}
	if created.ID == 0 || created.LastFire != nil {
		t.Fatalf("created = %+v, want an id and no last_fire", created)
	}
	want := *in
	want.ID = created.ID
	if !reflect.DeepEqual(*created, want) {
		t.Fatalf("created = %+v\nwant      %+v", *created, want)
	}
	var stored string
	if err := d.QueryRow(`SELECT tool_names FROM agent_triggers WHERE id=$1`, created.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != `["bash","http_request"]` {
		t.Fatalf("stored tool_names = %q", stored)
	}

	if err := d.TouchTriggerFire(created.ID); err != nil {
		t.Fatal(err)
	}
	upd := &AgentTrigger{ID: created.ID, AgentKey: agent, IntervalSec: 60, FindingMessage: "changed"}
	if err := d.UpdateTrigger(upd); err != nil {
		t.Fatal(err)
	}
	list, err := d.ListTriggersFor(agent)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 {
		t.Fatalf("ListTriggersFor = %d rows, want 1", len(list))
	}
	got := list[0]
	if got.LastFire == nil || time.Since(*got.LastFire) > time.Minute {
		t.Fatalf("last_fire = %v, want a recent time kept across update", got.LastFire)
	}
	got.LastFire = nil
	wantUpd := *upd
	wantUpd.ToolNames = []string{} // empty list reads back as [], never nil
	if !reflect.DeepEqual(*got, wantUpd) {
		t.Fatalf("after update = %+v\nwant          %+v", *got, wantUpd)
	}

	if err := d.DeleteTrigger(created.ID); err != nil {
		t.Fatal(err)
	}
	if list, err := d.ListTriggersFor(agent); err != nil || len(list) != 0 {
		t.Fatalf("after delete: %d rows, err %v", len(list), err)
	}
}

// ListTriggersFor is scoped to one agent and ordered by id; ListEnabledTriggers
// skips disabled triggers; DeleteTriggersForAgent leaves other agents alone.
func TestTriggerListingAndAgentDelete(t *testing.T) {
	d := notifyTestDB(t)
	a, b := uniqueKey(t)+"-a", uniqueKey(t)+"-b"
	t.Cleanup(func() {
		cleanupErr(t, "triggers a", d.DeleteTriggersForAgent(a))
		cleanupErr(t, "triggers b", d.DeleteTriggersForAgent(b))
	})
	mk := func(agent string, enabled bool) int64 {
		t.Helper()
		tr, err := d.CreateTrigger(&AgentTrigger{AgentKey: agent, Enabled: enabled, IntervalSec: 10})
		if err != nil {
			t.Fatal(err)
		}
		return tr.ID
	}
	a1, a2, b1 := mk(a, true), mk(a, false), mk(b, true)

	ids := func(ts []*AgentTrigger) []int64 {
		var out []int64
		for _, tr := range ts {
			out = append(out, tr.ID)
		}
		return out
	}
	forA, err := d.ListTriggersFor(a)
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(forA); !slices.Equal(got, []int64{a1, a2}) {
		t.Fatalf("ListTriggersFor(a) = %v, want [%d %d]", got, a1, a2)
	}
	if forA[1].Enabled {
		t.Fatal("disabled trigger read back enabled")
	}
	if none, err := d.ListTriggersFor(uniqueKey(t) + "-none"); err != nil || none == nil || len(none) != 0 {
		t.Fatalf("unknown agent: %v, %v; want an empty non-nil list", none, err)
	}

	enabled, err := d.ListEnabledTriggers()
	if err != nil {
		t.Fatal(err)
	}
	all := ids(enabled)
	if !slices.Contains(all, a1) || !slices.Contains(all, b1) || slices.Contains(all, a2) {
		t.Fatalf("ListEnabledTriggers = %v, want %d and %d but not %d", all, a1, b1, a2)
	}
	if !slices.IsSorted(all) {
		t.Fatalf("ListEnabledTriggers not ordered by id: %v", all)
	}

	if err := d.DeleteTriggersForAgent(a); err != nil {
		t.Fatal(err)
	}
	if forA, _ := d.ListTriggersFor(a); len(forA) != 0 {
		t.Fatalf("agent a still has %d triggers", len(forA))
	}
	if forB, _ := d.ListTriggersFor(b); len(forB) != 1 || forB[0].ID != b1 {
		t.Fatalf("agent b triggers = %v, want only %d", ids(forB), b1)
	}
}

// A tool_names value that is not JSON reads back as an empty list instead of
// failing the whole listing.
func TestTriggerCorruptToolNamesReadAsEmpty(t *testing.T) {
	d := notifyTestDB(t)
	agent := uniqueKey(t)
	t.Cleanup(func() { cleanupErr(t, "triggers", d.DeleteTriggersForAgent(agent)) })
	if _, err := d.Exec(`INSERT INTO agent_triggers(agent_key, tool_names) VALUES ($1, 'not json')`, agent); err != nil {
		t.Fatal(err)
	}
	list, err := d.ListTriggersFor(agent)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].ToolNames == nil || len(list[0].ToolNames) != 0 {
		t.Fatalf("got %+v, want one trigger with empty ToolNames", list)
	}
}

// GetSchedState reads a missing key as "" without error; SetSchedState upserts.
func TestSchedStateUpsert(t *testing.T) {
	d := notifyTestDB(t)
	key := uniqueKey(t)
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM scheduler_state WHERE key=$1`, key) })

	if v, err := d.GetSchedState(key); err != nil || v != "" {
		t.Fatalf("missing key = %q, %v; want empty, nil", v, err)
	}
	for _, v := range []string{"41", "42"} {
		if err := d.SetSchedState(key, v); err != nil {
			t.Fatal(err)
		}
		if got, err := d.GetSchedState(key); err != nil || got != v {
			t.Fatalf("after set %q: got %q, %v", v, got, err)
		}
	}
}

// eventIDs keeps the events that belong to the given tasks, in returned order.
func eventIDs(evs []TaskEvent, tasks ...int64) []int64 {
	var out []int64
	for _, e := range evs {
		if slices.Contains(tasks, e.TaskID) {
			out = append(out, e.NodeID)
		}
	}
	return out
}

// eventByNode returns the event for one node id.
func eventByNode(t *testing.T, evs []TaskEvent, node int64) TaskEvent {
	t.Helper()
	for _, e := range evs {
		if e.NodeID == node {
			return e
		}
	}
	t.Fatalf("no event for node %d", node)
	return TaskEvent{}
}

// NewFindingsSince returns finding nodes past the watermark, in id order, with
// the owning task and the payload's summary/vulnclass/severity; deleted tasks
// and non-finding nodes are skipped.
func TestNewFindingsSince(t *testing.T) {
	d := notifyTestDB(t)
	live := eventTask(t, d, "findings live", "find bugs")
	gone := eventTask(t, d, "findings gone", "find more")
	es, gs := d.Exploration(live.ExplorationID), d.Exploration(gone.ExplorationID)

	add := func(s *ExplorationStore, kind, state string, payload map[string]any) int64 {
		t.Helper()
		id, err := s.AddNode(kind, payload, 1, state, "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	f1 := add(es, KindFinding, "confirmed", map[string]any{"summary": "sqli", "vulnclass": "sql_injection", "severity": "high"})
	add(es, KindFact, "confirmed", map[string]any{"summary": "not a finding"})
	add(gs, KindFinding, "confirmed", map[string]any{"summary": "deleted task"})
	f2 := add(es, KindFinding, "confirmed", map[string]any{"summary": "xss"})
	softDeleteTask(t, d, gone.ID)

	evs, err := d.NewFindingsSince(f1 - 1)
	if err != nil {
		t.Fatal(err)
	}
	if got := eventIDs(evs, live.ID, gone.ID); !slices.Equal(got, []int64{f1, f2}) {
		t.Fatalf("findings = %v, want [%d %d]", got, f1, f2)
	}
	e := eventByNode(t, evs, f1)
	want := TaskEvent{NodeID: f1, TaskID: live.ID, TaskDesc: "findings live", TaskGoal: "find bugs", Summary: "sqli", VulnClass: "sql_injection", Severity: "high"}
	if e != want {
		t.Fatalf("event = %+v\nwant    %+v", e, want)
	}

	evs, err = d.NewFindingsSince(f1)
	if err != nil {
		t.Fatal(err)
	}
	if got := eventIDs(evs, live.ID, gone.ID); !slices.Equal(got, []int64{f2}) {
		t.Fatalf("past watermark %d: %v, want [%d]", f1, got, f2)
	}
}

// TimedOutTasks lists live timed-out tasks with the task id doubling as the
// node id and the goal as the summary.
func TestTimedOutTasks(t *testing.T) {
	d := notifyTestDB(t)
	timedOut := eventTask(t, d, "timed out", "goal one")
	running := eventTask(t, d, "running", "goal two")
	deleted := eventTask(t, d, "deleted", "goal three")
	for _, id := range []int64{timedOut.ID, deleted.ID} {
		if _, err := d.Exec(`UPDATE tasks SET status='timeout' WHERE id=$1`, id); err != nil {
			t.Fatal(err)
		}
	}
	softDeleteTask(t, d, deleted.ID)

	evs, err := d.TimedOutTasks()
	if err != nil {
		t.Fatal(err)
	}
	if got := eventIDs(evs, timedOut.ID, running.ID, deleted.ID); !slices.Equal(got, []int64{timedOut.ID}) {
		t.Fatalf("timed out = %v, want [%d]", got, timedOut.ID)
	}
	want := TaskEvent{NodeID: timedOut.ID, TaskID: timedOut.ID, TaskDesc: "timed out", TaskGoal: "goal one", Summary: "goal one"}
	if e := eventByNode(t, evs, timedOut.ID); e != want {
		t.Fatalf("event = %+v, want %+v", e, want)
	}
}

// NewTasksSince returns live tasks past the id watermark, ordered by id.
func TestNewTasksSince(t *testing.T) {
	d := notifyTestDB(t)
	first := eventTask(t, d, "first", "g1")
	second := eventTask(t, d, "second", "g2")
	deleted := eventTask(t, d, "deleted", "g3")
	softDeleteTask(t, d, deleted.ID)

	evs, err := d.NewTasksSince(first.ID - 1)
	if err != nil {
		t.Fatal(err)
	}
	if got := eventIDs(evs, first.ID, second.ID, deleted.ID); !slices.Equal(got, []int64{first.ID, second.ID}) {
		t.Fatalf("tasks = %v, want [%d %d]", got, first.ID, second.ID)
	}
	want := TaskEvent{NodeID: second.ID, TaskID: second.ID, TaskDesc: "second", TaskGoal: "g2", Summary: "g2"}
	if e := eventByNode(t, evs, second.ID); e != want {
		t.Fatalf("event = %+v, want %+v", e, want)
	}
	evs, err = d.NewTasksSince(first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got := eventIDs(evs, first.ID, second.ID, deleted.ID); !slices.Equal(got, []int64{second.ID}) {
		t.Fatalf("past watermark: %v, want [%d]", got, second.ID)
	}
}

// NewToolCallsSince is driven by tool_result rows past the watermark: it pairs
// each with its tool_use input in the same exploration, keeps unpaired results
// with an empty input, and skips results with no tool name or from deleted tasks.
func TestNewToolCallsSince(t *testing.T) {
	d := notifyTestDB(t)
	live := eventTask(t, d, "tool calls", "run tools")
	other := eventTask(t, d, "other exploration", "x")
	gone := eventTask(t, d, "deleted tool calls", "y")
	es := d.Exploration(live.ExplorationID)

	act := func(s *ExplorationStore, a Activity) int64 {
		t.Helper()
		id, err := s.AppendActivity(a)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	useID := uniqueKey(t)
	act(es, Activity{Kind: "tool_use", Tool: "bash", ToolUseID: useID, Detail: `{"cmd":"id"}`})
	// The same tool_use_id in another exploration must not lend its input.
	act(d.Exploration(other.ExplorationID), Activity{Kind: "tool_use", Tool: "bash", ToolUseID: useID + "-orphan", Detail: `{"cmd":"other"}`})
	r1 := act(es, Activity{Kind: "tool_result", Tool: "bash", ToolUseID: useID, Detail: "uid=0"})
	r2 := act(es, Activity{Kind: "tool_result", Tool: "http_request", ToolUseID: useID + "-orphan", Detail: "boom", IsError: true})
	act(es, Activity{Kind: "tool_result", ToolUseID: useID + "-noname", Detail: "no tool"})
	act(d.Exploration(gone.ExplorationID), Activity{Kind: "tool_result", Tool: "bash", ToolUseID: useID + "-gone"})
	softDeleteTask(t, d, gone.ID)

	evs, err := d.NewToolCallsSince(r1 - 1)
	if err != nil {
		t.Fatal(err)
	}
	if got := eventIDs(evs, live.ID, other.ID, gone.ID); !slices.Equal(got, []int64{r1, r2}) {
		t.Fatalf("tool calls = %v, want [%d %d]", got, r1, r2)
	}
	want1 := TaskEvent{NodeID: r1, TaskID: live.ID, TaskDesc: "tool calls", TaskGoal: "run tools", Tool: "bash", ToolInput: `{"cmd":"id"}`, ToolOutput: "uid=0"}
	if e := eventByNode(t, evs, r1); e != want1 {
		t.Fatalf("paired = %+v\nwant     %+v", e, want1)
	}
	want2 := TaskEvent{NodeID: r2, TaskID: live.ID, TaskDesc: "tool calls", TaskGoal: "run tools", Tool: "http_request", ToolOutput: "boom", ToolIsErr: true}
	if e := eventByNode(t, evs, r2); e != want2 {
		t.Fatalf("unpaired = %+v\nwant       %+v", e, want2)
	}

	evs, err = d.NewToolCallsSince(r1)
	if err != nil {
		t.Fatal(err)
	}
	if got := eventIDs(evs, live.ID, other.ID, gone.ID); !slices.Equal(got, []int64{r2}) {
		t.Fatalf("past watermark: %v, want [%d]", got, r2)
	}
}

// MetGoals returns met goals of live tasks in id order, preferring the payload
// text over its summary; open goals and deleted tasks are skipped.
func TestMetGoals(t *testing.T) {
	d := notifyTestDB(t)
	live := eventTask(t, d, "goals", "reach admin")
	gone := eventTask(t, d, "deleted goals", "z")
	es := d.Exploration(live.ExplorationID)
	goal := func(s *ExplorationStore, state string, payload map[string]any) int64 {
		t.Helper()
		id, err := s.AddNode(KindGoal, payload, 1, state, "planner", nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	g1 := goal(es, "met", map[string]any{"text": "text wins", "summary": "ignored"})
	goal(es, "open", map[string]any{"text": "still open"})
	g2 := goal(es, "met", map[string]any{"summary": "summary fallback"})
	goal(d.Exploration(gone.ExplorationID), "met", map[string]any{"text": "deleted"})
	softDeleteTask(t, d, gone.ID)

	evs, err := d.MetGoals()
	if err != nil {
		t.Fatal(err)
	}
	if got := eventIDs(evs, live.ID, gone.ID); !slices.Equal(got, []int64{g1, g2}) {
		t.Fatalf("met goals = %v, want [%d %d]", got, g1, g2)
	}
	if e := eventByNode(t, evs, g1); e.Summary != "text wins" || e.TaskDesc != "goals" || e.TaskGoal != "reach admin" {
		t.Fatalf("g1 = %+v", e)
	}
	if e := eventByNode(t, evs, g2); e.Summary != "summary fallback" {
		t.Fatalf("g2 summary = %q", e.Summary)
	}
}

// Every scheduler, retarget, command, digest and finding-evidence call reports
// a database failure instead of returning partial or empty results.
func TestStoreCallsFailOnClosedDB(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	d.Close()
	es := d.Exploration(1)
	ctx := t.Context()
	exists := func(context.Context, string) (bool, error) { return true, nil }
	calls := map[string]func() error{
		"CreateTrigger":          func() error { _, err := d.CreateTrigger(&AgentTrigger{}); return err },
		"UpdateTrigger":          func() error { return d.UpdateTrigger(&AgentTrigger{}) },
		"DeleteTrigger":          func() error { return d.DeleteTrigger(1) },
		"ListTriggersFor":        func() error { _, err := d.ListTriggersFor("a"); return err },
		"ListEnabledTriggers":    func() error { _, err := d.ListEnabledTriggers(); return err },
		"TouchTriggerFire":       func() error { return d.TouchTriggerFire(1) },
		"DeleteTriggersForAgent": func() error { return d.DeleteTriggersForAgent("a") },
		"GetSchedState":          func() error { _, err := d.GetSchedState("k"); return err },
		"SetSchedState":          func() error { return d.SetSchedState("k", "v") },
		"NewFindingsSince":       func() error { _, err := d.NewFindingsSince(0); return err },
		"TimedOutTasks":          func() error { _, err := d.TimedOutTasks(); return err },
		"NewTasksSince":          func() error { _, err := d.NewTasksSince(0); return err },
		"NewToolCallsSince":      func() error { _, err := d.NewToolCallsSince(0); return err },
		"MetGoals":               func() error { _, err := d.MetGoals(); return err },
		"RetargetTask":           func() error { _, err := d.RetargetTask(ctx, 1, "a.example", "http://b.example"); return err },
		"ToolStats":              func() error { _, err := d.ToolStats(nil, ""); return err },
		"ListCommands":           func() error { _, _, err := d.ListCommands(nil, "", 0, 0); return err },
		"InsertLLMRecord":        func() error { return d.InsertLLMRecord(&LLMRecord{}) },
		"ListLLMRecords":         func() error { _, _, err := d.ListLLMRecords("", "", "", 0, 0); return err },
		"LLMTasks":               func() error { _, err := d.LLMTasks(); return err },
		"DeleteLLMRecords":       func() error { _, err := d.DeleteLLMRecords("t"); return err },
		"GetLLMRecord":           func() error { _, err := d.GetLLMRecord(1); return err },
		"BumpRound":              func() error { _, err := es.BumpRound(); return err },
		"ColdStamps":             func() error { _, err := es.ColdStamps(); return err },
		"ApplyStampOps":          func() error { return es.ApplyStampOps([]StampOp{{ID: 1}}) },
		"ContentVersions":        func() error { _, err := es.ContentVersions(); return err },
		"ActiveDigests":          func() error { _, err := es.ActiveDigests(); return err },
		"AddDigest":              func() error { _, err := es.AddDigest(nil, nil); return err },
		"CoveredMembers":         func() error { _, err := es.CoveredMembers(); return err },
		"DigestMembers":          func() error { _, err := es.DigestMembers(1); return err },
		"SupersedeDigests":       func() error { return es.SupersedeDigests([]int64{1}) },
		"NodeAssets":             func() error { _, err := es.NodeAssets([]int64{1}); return err },
		"GetFindingTraffic":      func() error { _, err := d.GetFindingTraffic(ctx, 1); return err },
		"EditFindingTraffic":     func() error { return d.EditFindingTraffic(ctx, 1, 1, 0, nil, nil, true, nil) },
		"RecordFinding":          func() error { _, err := es.RecordFinding(ctx, RecordFindingInput{}); return err },
		"FindingIDByNodeID":      func() error { _, err := d.FindingIDByNodeID(1); return err },
		"PopulateFindingTrafficIDs": func() error {
			return es.PopulateFindingTrafficIDs([]*Node{{ID: 1, Kind: KindFinding}})
		},
		"VerifyFindingProofForNode": func() error { _, err := es.VerifyFindingProofForNode(ctx, 1, exists); return err },
		"SetFindingReportVersionByNodeID": func() error {
			_, err := d.SetFindingReportVersionByNodeID(ctx, 1, "r", nil)
			return err
		},
	}
	for name, call := range calls {
		if err := call(); err == nil {
			t.Errorf("%s on a closed database: nil error", name)
		}
	}
}
