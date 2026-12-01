package db

import (
	"database/sql"
	"errors"
	"slices"
	"strings"
	"testing"
)

// replaceHostCaseInsensitive replaces every case-insensitive, literal occurrence
// of the old host and reports whether it changed anything.
func TestReplaceHostCaseInsensitive(t *testing.T) {
	for _, tc := range []struct {
		name, text, old, new string
		want                 string
		ok                   bool
	}{
		{"empty old", "a.example", "", "b.example", "a.example", false},
		{"empty new", "a.example", "a.example", "", "a.example", false},
		{"same host other case", "A.example", "a.example", "A.EXAMPLE", "A.example", false},
		{"absent", "scan c.example", "a.example", "b.example", "scan c.example", false},
		{"dot is literal", "scan aXexample", "a.example", "b.example", "scan aXexample", false},
		{"mixed case, every occurrence", "scan A.Example and a.example/x", "a.example", "b.example", "scan b.example and b.example/x", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := replaceHostCaseInsensitive(tc.text, tc.old, tc.new)
			if got != tc.want || ok != tc.ok {
				t.Fatalf("got (%q, %v), want (%q, %v)", got, ok, tc.want, tc.ok)
			}
		})
	}
}

// RetargetTask rejects a base URL without a host and an empty old host before
// touching the database, and fails on a missing or deleted task.
func TestRetargetTaskRejectsBadInput(t *testing.T) {
	d := notifyTestDB(t)
	task := eventTask(t, d, "retarget bad input", "scan old.example")
	for _, tc := range []struct {
		name, oldHost, newURL, wantErr string
	}{
		{"no host", "old.example", "not a url", "invalid new base URL"},
		{"empty url", "old.example", "  ", "invalid new base URL"},
		{"scheme only", "old.example", "http://", "invalid new base URL"},
		{"empty old host", " . ", "http://new.example", "old_host is required"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := d.RetargetTask(t.Context(), task.ID, tc.oldHost, tc.newURL)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) || res != nil {
				t.Fatalf("got (%v, %v), want error containing %q", res, err, tc.wantErr)
			}
		})
	}
	if got := taskGoal(t, d, task.ID); got != "scan old.example" {
		t.Fatalf("goal changed on rejected input: %q", got)
	}

	if _, err := d.RetargetTask(t.Context(), -1, "old.example", "http://new.example"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing task: err = %v, want sql.ErrNoRows", err)
	}
	softDeleteTask(t, d, task.ID)
	if _, err := d.RetargetTask(t.Context(), task.ID, "old.example", "http://new.example"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("deleted task: err = %v, want sql.ErrNoRows", err)
	}
}

func taskGoal(t *testing.T, d *DB, id int64) string {
	t.Helper()
	var g string
	if err := d.QueryRow(`SELECT goal FROM tasks WHERE id=$1`, id).Scan(&g); err != nil {
		t.Fatal(err)
	}
	return g
}

func addScope(t *testing.T, d *DB, taskID int64, kind, col, v string) {
	t.Helper()
	if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, `+col+`) VALUES ($1,$2,$3)`, taskID, kind, v); err != nil {
		t.Fatal(err)
	}
}

// scopeRow is one task_scope row in a comparable form.
type scopeRow struct {
	kind, domain, value, source string
	approved                    bool
}

func scopeRows(t *testing.T, d *DB, taskID int64) []scopeRow {
	t.Helper()
	rows, err := d.Query(`SELECT kind, COALESCE(domain,''), COALESCE(value,''), source, approved_by_operator
FROM task_scope WHERE task_id=$1 ORDER BY kind, domain, value`, taskID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []scopeRow
	for rows.Next() {
		var r scopeRow
		if err := rows.Scan(&r.kind, &r.domain, &r.value, &r.source, &r.approved); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func nodeText(t *testing.T, d *DB, id int64) (text, other string) {
	t.Helper()
	if err := d.QueryRow(`SELECT COALESCE(payload->>'text',''), COALESCE(payload->>'other','') FROM exploration_nodes WHERE id=$1`, id).Scan(&text, &other); err != nil {
		t.Fatal(err)
	}
	return text, other
}

// RetargetTask rewrites the old host everywhere it is referenced for one task:
// task and exploration goal, open goal nodes, constraints, and host scope rows.
// Met goals, unrelated text, non-host scope rows and other tasks stay as they were.
func TestRetargetTaskRewritesTaskReferences(t *testing.T) {
	d := notifyTestDB(t)
	task := eventTask(t, d, "retarget", "Pentest https://OLD.example/app")
	bystander := eventTask(t, d, "retarget bystander", "Pentest old.example")
	es := d.Exploration(task.ExplorationID)

	goal := func(state string, payload map[string]any) int64 {
		t.Helper()
		id, err := es.AddNode(KindGoal, payload, 1, state, "planner", nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	openHit := goal("open", map[string]any{"text": "get admin on old.example", "other": "kept"})
	openMiss := goal("open", map[string]any{"text": "unrelated goal"})
	metHit := goal("met", map[string]any{"text": "done on old.example"})
	constraint := func(text string) int64 {
		t.Helper()
		id, err := es.AddConstraint("deny", text, "human")
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	cHit := constraint("no DoS against Old.Example")
	cMiss := constraint("no phishing")
	addScope(t, d, task.ID, "subdomain", "domain", "OLD.example")
	addScope(t, d, task.ID, "root_domain", "domain", "old.example")
	addScope(t, d, task.ID, "subdomain", "domain", "keep.example")
	addScope(t, d, task.ID, "keyword", "value", "old.example")
	addScope(t, d, bystander.ID, "subdomain", "domain", "old.example")

	res, err := d.RetargetTask(t.Context(), task.ID, "  Old.Example. ", " https://New.example:8443/ ")
	if err != nil {
		t.Fatal(err)
	}
	const wantGoal = "Pentest https://new.example/app"
	want := RetargetResult{
		TaskID: task.ID, OldHost: "old.example", NewHost: "new.example", NewBaseURL: "https://New.example:8443/",
		GoalsUpdated: 1, ConstraintsUpdated: 1, ScopesUpdated: 3, UpdatedGoal: wantGoal,
	}
	if *res != want {
		t.Fatalf("result = %+v\nwant     %+v", *res, want)
	}

	if g := taskGoal(t, d, task.ID); g != wantGoal {
		t.Fatalf("task goal = %q", g)
	}
	if _, g, err := es.Root(); err != nil || g != wantGoal {
		t.Fatalf("exploration goal = %q, %v", g, err)
	}
	if text, other := nodeText(t, d, openHit); text != "get admin on new.example" || other != "kept" {
		t.Fatalf("open goal = %q / %q", text, other)
	}
	if text, _ := nodeText(t, d, openMiss); text != "unrelated goal" {
		t.Fatalf("unrelated goal = %q", text)
	}
	if text, _ := nodeText(t, d, metHit); text != "done on old.example" {
		t.Fatalf("met goal rewritten: %q", text)
	}
	cs, err := es.ListConstraints()
	if err != nil {
		t.Fatal(err)
	}
	texts := map[int64]string{}
	for _, c := range cs {
		texts[c.ID] = c.Text
	}
	if texts[cHit] != "no DoS against new.example" || texts[cMiss] != "no phishing" {
		t.Fatalf("constraints = %v", texts)
	}
	wantScope := []scopeRow{
		{kind: "keyword", value: "old.example", source: "auto"},
		{kind: "subdomain", domain: "keep.example", source: "auto"},
		{kind: "subdomain", domain: "new.example", source: "manual", approved: true},
	}
	if got := scopeRows(t, d, task.ID); !slices.Equal(got, wantScope) {
		t.Fatalf("scope = %+v\nwant    %+v", got, wantScope)
	}
	if got := scopeRows(t, d, bystander.ID); len(got) != 1 || got[0].domain != "old.example" {
		t.Fatalf("bystander scope changed: %+v", got)
	}
	if g := taskGoal(t, d, bystander.ID); g != "Pentest old.example" {
		t.Fatalf("bystander goal changed: %q", g)
	}
}

// When the goal names neither host the new target is appended once; a goal
// that already names the new host is left as is. A pre-existing new-host scope
// row is approved in place rather than duplicated.
func TestRetargetTaskGoalWithoutOldHost(t *testing.T) {
	d := notifyTestDB(t)
	for _, tc := range []struct {
		name, goal, want string
	}{
		{"neither host", "  find bugs  ", "find bugs [Target: http://new.example]"},
		{"already new host", "find bugs on NEW.example", "find bugs on NEW.example"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			task := eventTask(t, d, "retarget append", tc.goal)
			addScope(t, d, task.ID, "subdomain", "domain", "new.example")
			res, err := d.RetargetTask(t.Context(), task.ID, "old.example", "http://new.example")
			if err != nil {
				t.Fatal(err)
			}
			if res.UpdatedGoal != tc.want || taskGoal(t, d, task.ID) != tc.want {
				t.Fatalf("goal = %q (result %q), want %q", taskGoal(t, d, task.ID), res.UpdatedGoal, tc.want)
			}
			if res.GoalsUpdated != 0 || res.ConstraintsUpdated != 0 || res.ScopesUpdated != 1 {
				t.Fatalf("counts = %+v", res)
			}
			want := []scopeRow{{kind: "subdomain", domain: "new.example", source: "manual", approved: true}}
			if got := scopeRows(t, d, task.ID); !slices.Equal(got, want) {
				t.Fatalf("scope = %+v, want %+v", got, want)
			}
		})
	}
}
