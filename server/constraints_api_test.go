package server

import (
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Constraint-management CRUD over the real mux: kind is normalized, the list
// puts allow before deny, edit rewrites kind and text, delete removes the row,
// and none of it wakes the planner.
func TestConstraintCRUDOverHTTP(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	base := "/api/tasks/" + task.ID + "/constraints"
	task.drainTriggers()

	if code, body := g.do(t, "GET", base, ""); code != 200 || len(body["constraints"].([]any)) != 0 {
		t.Fatalf("list on a new task: %d %v", code, body)
	}
	code, deny := g.do(t, "POST", base, `{"text":"  no DoS  ","kind":" DENY "}`)
	if code != 200 || deny["kind"] != "deny" || deny["text"] != "no DoS" || deny["origin"] != "human" {
		t.Fatalf("add deny: %d %v", code, deny)
	}
	code, allow := g.do(t, "POST", base, `{"text":"read-only scans","kind":"allow"}`)
	if code != 200 || allow["kind"] != "allow" {
		t.Fatalf("add allow: %d %v", code, allow)
	}

	code, listed := g.do(t, "GET", base, "")
	rows, _ := listed["constraints"].([]any)
	if code != 200 || len(rows) != 2 {
		t.Fatalf("list: %d %v", code, listed)
	}
	first, second := rows[0].(map[string]any), rows[1].(map[string]any)
	if first["id"] != allow["id"] || second["id"] != deny["id"] || second["origin"] != "human" || second["ts"] == "" {
		t.Fatalf("list order/fields=%v, want allow then deny", rows)
	}

	code, edited := g.do(t, "PATCH", base+"/"+deny["id"].(string), `{"text":"no brute force","kind":"Allow"}`)
	if code != 200 || edited["kind"] != "allow" || edited["text"] != "no brute force" || edited["id"] != deny["id"] {
		t.Fatalf("edit: %d %v", code, edited)
	}
	// Both are allow now, so the edited row (the older id) sorts first.
	stored, err := task.Store.ListConstraints()
	if err != nil || len(stored) != 2 || strconv.FormatInt(stored[0].ID, 10) != deny["id"] ||
		stored[0].Kind != "allow" || stored[0].Text != "no brute force" {
		t.Fatalf("stored after edit=%+v err=%v", stored, err)
	}

	if code, body := g.do(t, "DELETE", base+"/"+allow["id"].(string), ""); code != 200 || body["ok"] != true {
		t.Fatalf("delete: %d %v", code, body)
	}
	stored, _ = task.Store.ListConstraints()
	if len(stored) != 1 || strconv.FormatInt(stored[0].ID, 10) != deny["id"] {
		t.Fatalf("stored after delete=%+v, want only the edited one", stored)
	}
	if triggers := task.drainTriggers(); len(triggers) != 0 {
		t.Fatalf("constraint edits queued planner triggers: %+v", triggers)
	}
}

// Every constraint route answers 404 for an unknown task; writes reject a
// malformed id or body, empty text and an unknown kind.
func TestConstraintAPIRejectsBadRequests(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	base := "/api/tasks/" + task.ID + "/constraints"
	id, err := task.Store.AddConstraint("deny", "keep me", "human")
	if err != nil {
		t.Fatal(err)
	}
	path := base + "/" + strconv.FormatInt(id, 10)

	cases := []struct {
		name, method, path, body string
		code                     int
		msg                      string
	}{
		{"list unknown task", "GET", "/api/tasks/999999999/constraints", "", 404, "task not found"},
		{"add unknown task", "POST", "/api/tasks/999999999/constraints", `{"text":"x","kind":"deny"}`, 404, "task not found"},
		{"edit unknown task", "PATCH", "/api/tasks/999999999/constraints/1", `{"text":"x","kind":"deny"}`, 404, "task not found"},
		{"delete unknown task", "DELETE", "/api/tasks/999999999/constraints/1", "", 404, "task not found"},
		{"add bad JSON", "POST", base, `[`, 400, "invalid JSON"},
		{"add blank text", "POST", base, `{"text":" ","kind":"deny"}`, 400, "Constraint text cannot be empty"},
		{"add unknown kind", "POST", base, `{"text":"x","kind":"maybe"}`, 400, "kind must be allow or deny"},
		{"add missing kind", "POST", base, `{"text":"x"}`, 400, "kind must be allow or deny"},
		{"edit non-numeric id", "PATCH", base + "/x", `{"text":"x","kind":"deny"}`, 400, "bad constraint id"},
		{"edit zero id", "PATCH", base + "/0", `{"text":"x","kind":"deny"}`, 400, "bad constraint id"},
		{"edit bad JSON", "PATCH", path, `{`, 400, "invalid JSON"},
		{"edit blank text", "PATCH", path, `{"text":"","kind":"deny"}`, 400, "Constraint text cannot be empty"},
		{"edit unknown kind", "PATCH", path, `{"text":"x","kind":"block"}`, 400, "kind must be allow or deny"},
		{"delete negative id", "DELETE", base + "/-1", "", 400, "bad constraint id"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, body := g.do(t, tc.method, tc.path, tc.body)
			if code != tc.code || body["error"] != tc.msg {
				t.Fatalf("%s %s: %d %v, want %d %q", tc.method, tc.path, code, body, tc.code, tc.msg)
			}
		})
	}
	stored, _ := task.Store.ListConstraints()
	if len(stored) != 1 || stored[0].Text != "keep me" || stored[0].Kind != "deny" {
		t.Fatalf("stored after rejected writes=%+v, want the seeded row unchanged", stored)
	}
}

// Edit and delete are scoped to the task in the path: a constraint id from
// another task is refused and the row is left as it was.
func TestConstraintAPIIsScopedToItsTask(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	other := g.newTask(t, db.TaskCreateOptions{})
	id, err := other.Store.AddConstraint("deny", "other's rule", "human")
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/tasks/" + task.ID + "/constraints/" + strconv.FormatInt(id, 10)

	if code, body := g.do(t, "PATCH", path, `{"text":"hijacked","kind":"allow"}`); code == 200 {
		t.Fatalf("edit through another task succeeded: %v", body)
	}
	if code, body := g.do(t, "DELETE", path, ""); code == 200 {
		t.Fatalf("delete through another task succeeded: %v", body)
	}
	stored, _ := other.Store.ListConstraints()
	if len(stored) != 1 || stored[0].Text != "other's rule" || stored[0].Kind != "deny" {
		t.Fatalf("other task's constraint=%+v, want it untouched", stored)
	}
}

// While a task is being deleted the write routes refuse with 409.
func TestConstraintAPIRefusesWritesDuringDelete(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	id, err := task.Store.AddConstraint("allow", "keep me", "human")
	if err != nil {
		t.Fatal(err)
	}
	if !g.s.engine.BeginDelete(task.ID) {
		t.Fatal("BeginDelete refused")
	}
	defer g.s.engine.AbortDelete(task.ID, false)

	base := "/api/tasks/" + task.ID + "/constraints"
	path := base + "/" + strconv.FormatInt(id, 10)
	for _, tc := range []struct{ method, path, body, msg string }{
		{"POST", base, `{"text":"x","kind":"deny"}`, "Task is being deleted; cannot add constraint"},
		{"PATCH", path, `{"text":"x","kind":"deny"}`, "Task is being deleted; cannot edit constraint"},
		{"DELETE", path, "", "Task is being deleted; cannot delete constraint"},
	} {
		if code, body := g.do(t, tc.method, tc.path, tc.body); code != 409 || body["error"] != tc.msg {
			t.Fatalf("%s during delete: %d %v, want 409 %q", tc.method, code, body, tc.msg)
		}
	}
	stored, _ := task.Store.ListConstraints()
	if len(stored) != 1 || stored[0].Text != "keep me" {
		t.Fatalf("stored after refused writes=%+v", stored)
	}
}
