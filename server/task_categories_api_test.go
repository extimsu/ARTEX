package server

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// newCategory creates a uniquely named task category over HTTP and deletes it
// when the test ends. Categories are global rows in the shared database.
func (g *gateServer) newCategory(t *testing.T, prefix string) (string, map[string]any) {
	t.Helper()
	name := fmt.Sprintf("%s %d", prefix, time.Now().UnixNano())
	code, body := g.do(t, "POST", "/api/task-categories", fmt.Sprintf(`{"name":%q}`, name))
	if code != 201 {
		t.Fatalf("create category %q: %d %v", name, code, body)
	}
	id := strconv.FormatFloat(body["id"].(float64), 'f', -1, 64)
	t.Cleanup(func() {
		n, _ := strconv.ParseInt(id, 10, 64)
		_, _ = g.m.pg.DeleteTaskCategory(n)
	})
	return id, body
}

// Category CRUD over the real mux: create collapses whitespace and refuses a
// case-insensitive duplicate, rename refreshes live task DTOs and refuses a
// taken name, delete moves the category's tasks back to uncategorized.
func TestTaskCategoryCRUDOverHTTP(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	suffix := time.Now().UnixNano()

	code, created := g.do(t, "POST", "/api/task-categories", fmt.Sprintf(`{"name":"  Cov   Cat %d "}`, suffix))
	if code != 201 || created["name"] != fmt.Sprintf("Cov Cat %d", suffix) || created["task_count"] != float64(0) {
		t.Fatalf("create: %d %v", code, created)
	}
	id := strconv.FormatFloat(created["id"].(float64), 'f', -1, 64)
	t.Cleanup(func() {
		n, _ := strconv.ParseInt(id, 10, 64)
		_, _ = g.m.pg.DeleteTaskCategory(n)
	})
	if code, body := g.do(t, "POST", "/api/task-categories", fmt.Sprintf(`{"name":"cov cat %d"}`, suffix)); code != 409 || body["error"] != "category name already exists" {
		t.Fatalf("duplicate create: %d %v, want 409", code, body)
	}

	if code, body := g.do(t, "PATCH", "/api/tasks/"+task.ID+"/category", `{"category_id":`+id+`}`); code != 200 ||
		body["category_id"] != created["id"] || body["category_name"] != created["name"] {
		t.Fatalf("assign: %d %v", code, body)
	}
	findCategory := func() map[string]any {
		t.Helper()
		code, body := g.do(t, "GET", "/api/task-categories", "")
		if code != 200 {
			t.Fatalf("list: %d %v", code, body)
		}
		for _, c := range body["categories"].([]any) {
			if c := c.(map[string]any); c["id"] == created["id"] {
				return c
			}
		}
		return nil
	}
	if c := findCategory(); c == nil || c["task_count"] != float64(1) {
		t.Fatalf("listed category=%v, want task_count 1", c)
	}

	renamed := fmt.Sprintf("Renamed %d", suffix)
	if code, body := g.do(t, "PATCH", "/api/task-categories/"+id, fmt.Sprintf(`{"name":%q}`, renamed)); code != 200 ||
		body["name"] != renamed || body["task_count"] != float64(1) {
		t.Fatalf("rename: %d %v", code, body)
	}
	if lc := task.lifecycleSnapshot(); lc.CategoryName != renamed {
		t.Fatalf("live task category name=%q after rename, want %q", lc.CategoryName, renamed)
	}
	_, other := g.newCategory(t, "Cov Taken")
	if code, body := g.do(t, "PATCH", "/api/task-categories/"+id, fmt.Sprintf(`{"name":%q}`, other["name"])); code != 409 {
		t.Fatalf("rename onto a taken name: %d %v, want 409", code, body)
	}
	if code, body := g.do(t, "PATCH", "/api/task-categories/999999999", `{"name":"x"}`); code != 404 {
		t.Fatalf("rename unknown: %d %v, want 404", code, body)
	}

	if code, body := g.do(t, "DELETE", "/api/task-categories/"+id, ""); code != 200 || body["deleted"] != created["id"] {
		t.Fatalf("delete: %d %v", code, body)
	}
	if lc := task.lifecycleSnapshot(); lc.CategoryID != nil || lc.CategoryName != "" {
		t.Fatalf("live task after category delete: id=%v name=%q, want uncategorized", lc.CategoryID, lc.CategoryName)
	}
	if code, body := g.do(t, "DELETE", "/api/task-categories/"+id, ""); code != 404 || body["error"] != "task category not found" {
		t.Fatalf("second delete: %d %v", code, body)
	}
	if c := findCategory(); c != nil {
		t.Fatalf("deleted category still listed: %v", c)
	}
}

// Create and rename take a non-blank name of at most 80 characters in a small
// JSON body; ids in the path must be numeric.
func TestTaskCategoryRequestValidation(t *testing.T) {
	g := newGateServer(t)
	id, _ := g.newCategory(t, "Cov Valid")
	big := `{"name":"` + strings.Repeat("a", maxTaskCategoryRequestBytes) + `"}`
	long := strings.Repeat("é", db.MaxTaskCategoryNameRunes+1)

	cases := []struct {
		name, method, path, body string
		code                     int
		msg                      string
	}{
		{"create bad JSON", "POST", "/api/task-categories", `{"name":`, 400, ""},
		{"create no name", "POST", "/api/task-categories", `{}`, 400, "category name cannot be empty"},
		{"create blank name", "POST", "/api/task-categories", `{"name":" \t "}`, 400, "category name cannot be empty"},
		{"create 81 runes", "POST", "/api/task-categories", `{"name":"` + long + `"}`, 400, "category name must be at most 80 characters"},
		{"create oversized body", "POST", "/api/task-categories", big, 413, "request body too large"},
		{"rename bad id", "PATCH", "/api/task-categories/x", `{"name":"y"}`, 400, "bad task category id"},
		{"rename blank name", "PATCH", "/api/task-categories/" + id, `{"name":""}`, 400, "category name cannot be empty"},
		{"rename oversized body", "PATCH", "/api/task-categories/" + id, big, 413, "request body too large"},
		{"delete bad id", "DELETE", "/api/task-categories/1.5", "", 400, "bad task category id"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, body := g.do(t, tc.method, tc.path, tc.body)
			msg, _ := body["error"].(string)
			if code != tc.code || msg == "" || (tc.msg != "" && msg != tc.msg) {
				t.Fatalf("%s %s: %d %v, want %d %q", tc.method, tc.path, code, body, tc.code, tc.msg)
			}
		})
	}

	// Exactly 80 characters is accepted.
	name := fmt.Sprintf("%d", time.Now().UnixNano())
	name += strings.Repeat("é", db.MaxTaskCategoryNameRunes-len(name))
	code, body := g.do(t, "POST", "/api/task-categories", fmt.Sprintf(`{"name":%q}`, name))
	if code != 201 || body["name"] != name {
		t.Fatalf("80-character name: %d %v", code, body)
	}
	n := int64(body["id"].(float64))
	_, _ = g.m.pg.DeleteTaskCategory(n)
}

// Moving one task needs a live task and an explicit category_id: a positive
// existing id assigns, null clears, anything else is refused.
func TestUpdateTaskCategoryValidation(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	id, created := g.newCategory(t, "Cov Single")
	path := "/api/tasks/" + task.ID + "/category"

	for _, tc := range []struct {
		name, path, body string
		code             int
		msg              string
	}{
		{"unknown task", "/api/tasks/999999999/category", `{"category_id":null}`, 404, "task not found"},
		{"bad JSON", path, `{"category_id":`, 400, ""},
		{"missing field", path, `{}`, 400, "category_id is required"},
		{"string id", path, `{"category_id":"1"}`, 400, "invalid task category id"},
		{"zero id", path, `{"category_id":0}`, 400, "invalid task category id"},
		{"negative id", path, `{"category_id":-4}`, 400, "invalid task category id"},
		{"unknown category", path, `{"category_id":999999999}`, 404, "task category not found"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, body := g.do(t, "PATCH", tc.path, tc.body)
			msg, _ := body["error"].(string)
			if code != tc.code || msg == "" || (tc.msg != "" && msg != tc.msg) {
				t.Fatalf("PATCH %s %s: %d %v, want %d %q", tc.path, tc.body, code, body, tc.code, tc.msg)
			}
		})
	}
	if lc := task.lifecycleSnapshot(); lc.CategoryID != nil {
		t.Fatalf("rejected requests changed the category: %v", *lc.CategoryID)
	}

	if code, body := g.do(t, "PATCH", path, `{"category_id":`+id+`}`); code != 200 || body["category_id"] != created["id"] {
		t.Fatalf("assign: %d %v", code, body)
	}
	code, body := g.do(t, "PATCH", path, `{"category_id": null }`)
	if _, has := body["category_id"]; code != 200 || has {
		t.Fatalf("clear: %d %v, want no category_id", code, body)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	stored, err := g.m.pg.GetTask(taskID)
	if err != nil || stored == nil || stored.CategoryID != nil {
		t.Fatalf("stored task after clear=%+v err=%v", stored, err)
	}
}

// The batch move assigns every live task in one write, refreshes their live
// DTOs, returns the category, and clears with null; it refuses an oversized
// body and an invalid category id.
func TestTaskCategoryBatchMovesLiveTasks(t *testing.T) {
	g := newGateServer(t)
	a := g.newTask(t, db.TaskCreateOptions{})
	b := g.newTask(t, db.TaskCreateOptions{})
	id, created := g.newCategory(t, "Cov Batch")

	body := fmt.Sprintf(`{"task_ids":[%q,%q,"999999999"],"category_id":%s}`, a.ID, b.ID, id)
	code, resp := g.do(t, "POST", "/api/tasks/category/batch", body)
	if code != 200 {
		t.Fatalf("batch: %d %v", code, resp)
	}
	items := resp["items"].([]any)
	want := []string{"map[id:" + a.ID + " ok:true]", "map[id:" + b.ID + " ok:true]", "map[error:task not found id:999999999 ok:false]"}
	if fmt.Sprint(items) != "["+strings.Join(want, " ")+"]" {
		t.Fatalf("items=%v, want %v", items, want)
	}
	if c := resp["category"].(map[string]any); c["id"] != created["id"] || c["task_count"] != float64(2) {
		t.Fatalf("category=%v, want the target with task_count 2", c)
	}
	for _, task := range []*Task{a, b} {
		if lc := task.lifecycleSnapshot(); lc.CategoryID == nil || strconv.FormatInt(*lc.CategoryID, 10) != id || lc.CategoryName != created["name"] {
			t.Fatalf("task %s after batch: id=%v name=%q", task.ID, lc.CategoryID, lc.CategoryName)
		}
	}

	code, resp = g.do(t, "POST", "/api/tasks/category/batch", fmt.Sprintf(`{"task_ids":[%q],"category_id":null}`, a.ID))
	if code != 200 || resp["category"] != nil || a.lifecycleSnapshot().CategoryID != nil {
		t.Fatalf("batch clear: %d %v", code, resp)
	}

	big := `{"task_ids":["` + strings.Repeat("1", maxTaskCategoryRequestBytes) + `"],"category_id":null}`
	if code, resp := g.do(t, "POST", "/api/tasks/category/batch", big); code != 413 || resp["error"] != "request body too large" {
		t.Fatalf("oversized batch: %d %v", code, resp)
	}
	if code, resp := g.do(t, "POST", "/api/tasks/category/batch", `{"task_ids":["1"],"category_id":"x"}`); code != 400 || resp["error"] != "invalid task category id" {
		t.Fatalf("bad category id: %d %v", code, resp)
	}
	if code, resp := g.do(t, "POST", "/api/tasks/category/batch", `[`); code != 400 || resp["error"] == nil {
		t.Fatalf("bad JSON: %d %v", code, resp)
	}
	if code, resp := g.do(t, "POST", "/api/tasks/category/batch", fmt.Sprintf(`{"task_ids":[%q],"category_id":999999999}`, b.ID)); code != 404 {
		t.Fatalf("batch to unknown category: %d %v, want 404", code, resp)
	}
}
