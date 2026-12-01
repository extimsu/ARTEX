package server

import (
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Goal-management CRUD over the real mux: add links the goal under the task
// root and revives a finished task, edit rewrites the payload and revives it,
// delete removes the node, tells the planner, and leaves the task finished.
func TestGoalCRUDOverHTTP(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	base := "/api/tasks/" + task.ID + "/goals"

	if code, body := g.do(t, "GET", base, ""); code != 200 || len(body["goals"].([]any)) != 0 {
		t.Fatalf("list on a new task: %d %v, want an empty goal list", code, body)
	}

	// Add to a finished task: the goal is stored trimmed, comes back as a DTO,
	// hangs off the origin fact, and the task is pulled back to running.
	if err := g.m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	code, added := g.do(t, "POST", base, `{"text":"  find the admin panel  ","vulnclass":" idor "}`)
	if code != 200 || added["text"] != "find the admin panel" || added["vulnclass"] != "idor" ||
		added["state"] != "open" || added["origin"] != "human" {
		t.Fatalf("add: %d %v", code, added)
	}
	gid, err := strconv.ParseInt(added["id"].(string), 10, 64)
	if err != nil || gid <= 0 {
		t.Fatalf("add returned id %v", added["id"])
	}
	origin, err := task.Store.OriginFactID()
	if err != nil || origin <= 0 {
		t.Fatalf("origin fact: %d %v", origin, err)
	}
	var edges int
	if err := g.m.pg.QueryRow(`SELECT count(*) FROM exploration_edges WHERE exploration_id=$1 AND src_id=$2 AND rel=$3 AND dst_id=$4`,
		task.ExpID, origin, db.RelSpawns, gid).Scan(&edges); err != nil || edges != 1 {
		t.Fatalf("spawns edge origin→goal: count=%d err=%v, want 1", edges, err)
	}
	if got := task.lifecycleSnapshot().Status; got != "running" {
		t.Fatalf("status after add=%q, want running (add revives)", got)
	}

	code, listed := g.do(t, "GET", base, "")
	goals, _ := listed["goals"].([]any)
	if code != 200 || len(goals) != 1 || goals[0].(map[string]any)["id"] != added["id"] {
		t.Fatalf("list after add: %d %v", code, listed)
	}

	// Edit a finished task's goal: the new text and vulnclass are persisted and
	// the task is revived again. An empty vulnclass drops the field.
	if err := g.m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	code, edited := g.do(t, "PATCH", base+"/"+added["id"].(string), `{"text":" find the debug endpoint ","vulnclass":""}`)
	if code != 200 || edited["text"] != "find the debug endpoint" || edited["id"] != added["id"] {
		t.Fatalf("edit: %d %v", code, edited)
	}
	if _, has := edited["vulnclass"]; has {
		t.Fatalf("edit with an empty vulnclass kept it: %v", edited)
	}
	node, err := task.Store.GetNode(gid)
	if err != nil || node == nil || goalDTO(node).Text != "find the debug endpoint" {
		t.Fatalf("stored goal after edit: %+v %v", node, err)
	}
	if got := task.lifecycleSnapshot().Status; got != "running" {
		t.Fatalf("status after edit=%q, want running (edit revives)", got)
	}

	// Delete does not revive: a finished task stays finished, and the planner
	// is told which goal went away.
	if err := g.m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	task.drainTriggers()
	if code, body := g.do(t, "DELETE", base+"/"+added["id"].(string), ""); code != 200 || body["ok"] != true {
		t.Fatalf("delete: %d %v", code, body)
	}
	if node, err := task.Store.GetNode(gid); err != nil || node != nil {
		t.Fatalf("goal still stored after delete: %+v %v", node, err)
	}
	if got := task.lifecycleSnapshot().Status; got != "done" {
		t.Fatalf("status after delete=%q, want done (delete does not revive)", got)
	}
	triggers := task.drainTriggers()
	if len(triggers) != 1 || triggers[0].Kind != "goal_deleted" || triggers[0].Detail != "find the debug endpoint" {
		t.Fatalf("triggers after delete=%+v, want one goal_deleted with the old text", triggers)
	}
	if code, _ := g.do(t, "DELETE", base+"/"+added["id"].(string), ""); code != 404 {
		t.Fatalf("second delete: %d, want 404", code)
	}
}

// Every goal route answers 404 for an unknown task, and the write routes
// reject malformed ids, malformed bodies, empty text, and ids that are not
// goals of this task, before touching anything.
func TestGoalAPIRejectsBadRequests(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	other := g.newTask(t, db.TaskCreateOptions{})
	base := "/api/tasks/" + task.ID + "/goals"

	otherGoal, err := other.Store.AddGoal(map[string]any{"text": "other task's goal"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	origin, err := task.Store.OriginFactID()
	if err != nil || origin <= 0 {
		t.Fatalf("origin fact: %d %v", origin, err)
	}
	fact := strconv.FormatInt(origin, 10)
	foreign := strconv.FormatInt(otherGoal, 10)

	cases := []struct {
		name, method, path, body string
		code                     int
		msg                      string
	}{
		{"list unknown task", "GET", "/api/tasks/999999999/goals", "", 404, "task not found"},
		{"add unknown task", "POST", "/api/tasks/999999999/goals", `{"text":"x"}`, 404, "task not found"},
		{"edit unknown task", "PATCH", "/api/tasks/999999999/goals/1", `{"text":"x"}`, 404, "task not found"},
		{"delete unknown task", "DELETE", "/api/tasks/999999999/goals/1", "", 404, "task not found"},
		{"add bad JSON", "POST", base, `{"text":`, 400, "invalid JSON"},
		{"add blank text", "POST", base, `{"text":"   "}`, 400, "Goal text cannot be empty"},
		{"edit non-numeric id", "PATCH", base + "/abc", `{"text":"x"}`, 400, "bad goal id"},
		{"edit zero id", "PATCH", base + "/0", `{"text":"x"}`, 400, "bad goal id"},
		{"edit bad JSON", "PATCH", base + "/" + fact, `nope`, 400, "invalid JSON"},
		{"edit blank text", "PATCH", base + "/" + fact, `{"text":""}`, 400, "Goal text cannot be empty"},
		{"edit a fact node", "PATCH", base + "/" + fact, `{"text":"x"}`, 404, "goal not found"},
		{"edit another task's goal", "PATCH", base + "/" + foreign, `{"text":"x"}`, 404, "goal not found"},
		{"delete negative id", "DELETE", base + "/-3", "", 400, "bad goal id"},
		{"delete a fact node", "DELETE", base + "/" + fact, "", 404, "goal not found"},
		{"delete another task's goal", "DELETE", base + "/" + foreign, "", 404, "goal not found"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, body := g.do(t, tc.method, tc.path, tc.body)
			if code != tc.code || body["error"] != tc.msg {
				t.Fatalf("%s %s: %d %v, want %d %q", tc.method, tc.path, code, body, tc.code, tc.msg)
			}
		})
	}

	// None of the rejected writes reached either task's goals.
	if goals, _ := task.Store.ListByKind(db.KindGoal, 10); len(goals) != 0 {
		t.Fatalf("task goals after rejected writes: %d, want 0", len(goals))
	}
	if node, _ := other.Store.GetNode(otherGoal); node == nil || goalDTO(node).Text != "other task's goal" {
		t.Fatalf("other task's goal changed: %+v", node)
	}
}

// While a task is being deleted the write routes refuse with 409 instead of
// racing the delete; list still answers.
func TestGoalAPIRefusesWritesDuringDelete(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	gid, err := task.Store.AddGoal(map[string]any{"text": "keep me"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	if !g.s.engine.BeginDelete(task.ID) {
		t.Fatal("BeginDelete refused")
	}
	defer g.s.engine.AbortDelete(task.ID, false)

	base := "/api/tasks/" + task.ID + "/goals"
	path := base + "/" + strconv.FormatInt(gid, 10)
	for _, tc := range []struct{ method, path, body, msg string }{
		{"POST", base, `{"text":"x"}`, "Task is being deleted; cannot add goal"},
		{"PATCH", path, `{"text":"x"}`, "Task is being deleted; cannot edit goal"},
		{"DELETE", path, "", "Task is being deleted; cannot delete goal"},
	} {
		if code, body := g.do(t, tc.method, tc.path, tc.body); code != 409 || body["error"] != tc.msg {
			t.Fatalf("%s during delete: %d %v, want 409 %q", tc.method, code, body, tc.msg)
		}
	}
	if code, body := g.do(t, "GET", base, ""); code != 200 || len(body["goals"].([]any)) != 1 {
		t.Fatalf("list during delete: %d %v, want the one goal", code, body)
	}
	if node, _ := task.Store.GetNode(gid); node == nil || goalDTO(node).Text != "keep me" {
		t.Fatalf("goal changed by a refused write: %+v", node)
	}
}
