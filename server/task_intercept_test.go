package server

import (
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Task-level rules entered at creation are validated with the global rule
// validators: action defaults to block, patterns are canonicalized, and one
// bad rule rejects the whole set.
func TestBuildTaskInterceptRules(t *testing.T) {
	if out, err := buildTaskInterceptRules(nil); out != nil || err != nil {
		t.Fatalf("no rules: %v %v, want nil nil", out, err)
	}
	out, err := buildTaskInterceptRules([]taskInterceptRuleReq{
		{Enabled: true, Kind: "exact_domain", Pattern: "  Example.COM. ", Note: "n"},
		{Action: "allow", Kind: "cidr", Pattern: "10.1.2.3/8"},
		{Action: "block", Kind: "exact_ip", Pattern: " 192.0.2.7 "},
		{Action: "allow", Kind: "fuzzy_ip", Pattern: "FE80"},
		{Kind: "exact_url", Pattern: " https://x.test/a "},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []db.TaskInterceptRuleInput{
		{Enabled: true, Action: "block", Kind: "exact_domain", Pattern: "example.com", Note: "n"},
		{Action: "allow", Kind: "cidr", Pattern: "10.0.0.0/8"},
		{Action: "block", Kind: "exact_ip", Pattern: "192.0.2.7"},
		{Action: "allow", Kind: "fuzzy_ip", Pattern: "fe80"},
		{Action: "block", Kind: "exact_url", Pattern: "https://x.test/a"},
	}
	if fmt.Sprint(out) != fmt.Sprint(want) {
		t.Fatalf("built=%+v\nwant=%+v", out, want)
	}

	for _, tc := range []struct {
		name string
		req  taskInterceptRuleReq
		msg  string
	}{
		{"unknown action", taskInterceptRuleReq{Action: "deny", Kind: "exact_domain", Pattern: "a.test"}, "action must be block or allow"},
		{"unknown kind", taskInterceptRuleReq{Kind: "regex", Pattern: "a"}, "invalid kind: regex"},
		{"blank pattern", taskInterceptRuleReq{Kind: "exact_url", Pattern: "  "}, "pattern cannot be empty"},
		{"bad ip", taskInterceptRuleReq{Kind: "exact_ip", Pattern: "300.1.1.1"}, "exact_ip is not a valid IP address"},
		{"bad cidr", taskInterceptRuleReq{Kind: "cidr", Pattern: "10.0.0.0"}, "cidr is not a valid network"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			good := taskInterceptRuleReq{Kind: "exact_domain", Pattern: "ok.test"}
			out, err := buildTaskInterceptRules([]taskInterceptRuleReq{good, tc.req})
			if err == nil || !strings.Contains(err.Error(), tc.msg) || out != nil {
				t.Fatalf("got %v, %v; want nil and an error containing %q", out, err, tc.msg)
			}
		})
	}
}

// Task rule CRUD over the real mux: create normalizes, list orders allow
// before block and never returns null, update and toggle persist, delete
// reports whether a row went away.
func TestTaskInterceptRuleCRUDOverHTTP(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	base := "/api/tasks/" + task.ID + "/intercept-rules"

	if code, body := g.do(t, "GET", base, ""); code != 200 || body["rules"] == nil || len(body["rules"].([]any)) != 0 {
		t.Fatalf("list on a new task: %d %v, want an empty array", code, body)
	}
	code, block := g.do(t, "POST", base, `{"enabled":true,"kind":"exact_domain","pattern":" Admin.Example.TEST ","note":"prod"}`)
	if code != 200 || block["action"] != "block" || block["pattern"] != "admin.example.test" || block["enabled"] != true || block["note"] != "prod" {
		t.Fatalf("create block: %d %v", code, block)
	}
	code, allow := g.do(t, "POST", base, `{"enabled":true,"action":"allow","kind":"cidr","pattern":"192.0.2.9/24"}`)
	if code != 200 || allow["action"] != "allow" || allow["pattern"] != "192.0.2.0/24" {
		t.Fatalf("create allow: %d %v", code, allow)
	}

	code, listed := g.do(t, "GET", base, "")
	rules, _ := listed["rules"].([]any)
	if code != 200 || len(rules) != 2 || rules[0].(map[string]any)["id"] != allow["id"] || rules[1].(map[string]any)["id"] != block["id"] {
		t.Fatalf("list: %d %v, want allow then block", code, listed)
	}

	blockPath := base + "/" + strconv.FormatFloat(block["id"].(float64), 'f', -1, 64)
	code, updated := g.do(t, "PUT", blockPath, `{"enabled":false,"action":"allow","kind":"fuzzy_domain","pattern":"Example.test","note":"edited"}`)
	if code != 200 || updated["id"] != block["id"] || updated["action"] != "allow" || updated["kind"] != "fuzzy_domain" ||
		updated["pattern"] != "example.test" || updated["enabled"] != false || updated["note"] != "edited" {
		t.Fatalf("update: %d %v", code, updated)
	}

	if code, body := g.do(t, "POST", blockPath+"/toggle", `{"enabled":true}`); code != 200 || body["ok"] != true || body["enabled"] != true {
		t.Fatalf("toggle: %d %v", code, body)
	}
	stored, err := g.m.pg.Assets().ListTaskInterceptRules(taskID)
	if err != nil {
		t.Fatal(err)
	}
	var got *db.AssetInterceptRule
	for i := range stored {
		if float64(stored[i].ID) == block["id"].(float64) {
			got = &stored[i]
		}
	}
	if got == nil || !got.Enabled || got.Action != "allow" || got.Pattern != "example.test" {
		t.Fatalf("stored rule after update+toggle=%+v", got)
	}

	if code, body := g.do(t, "DELETE", blockPath, ""); code != 200 || body["deleted"] != true {
		t.Fatalf("delete: %d %v", code, body)
	}
	if code, body := g.do(t, "DELETE", blockPath, ""); code != 200 || body["deleted"] != false {
		t.Fatalf("second delete: %d %v, want deleted false", code, body)
	}
	if stored, _ := g.m.pg.Assets().ListTaskInterceptRules(taskID); len(stored) != 1 {
		t.Fatalf("rules left=%+v, want only the allow rule", stored)
	}
}

// Each route rejects a malformed task or rule id, and the write routes reject
// malformed bodies and invalid rules, with nothing written.
func TestTaskInterceptRuleAPIRejectsBadRequests(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	rule, err := g.m.pg.Assets().CreateTaskInterceptRule(taskID, "block", "exact_domain", "keep.test", "", true)
	if err != nil {
		t.Fatal(err)
	}
	base := "/api/tasks/" + task.ID + "/intercept-rules"
	path := base + "/" + strconv.FormatInt(rule.ID, 10)
	valid := `{"kind":"exact_domain","pattern":"x.test"}`

	cases := []struct {
		name, method, path, body string
		msg                      string
	}{
		{"list bad task id", "GET", "/api/tasks/abc/intercept-rules", "", "bad task id"},
		{"list zero task id", "GET", "/api/tasks/0/intercept-rules", "", "bad task id"},
		{"create bad task id", "POST", "/api/tasks/-1/intercept-rules", valid, "bad task id"},
		{"update bad task id", "PUT", "/api/tasks/x/intercept-rules/1", valid, "bad task id"},
		{"delete bad task id", "DELETE", "/api/tasks/x/intercept-rules/1", "", "bad task id"},
		{"toggle bad task id", "POST", "/api/tasks/x/intercept-rules/1/toggle", `{}`, "bad task id"},
		{"update bad rule id", "PUT", base + "/x", valid, "bad rule id"},
		{"delete zero rule id", "DELETE", base + "/0", "", "bad rule id"},
		{"toggle bad rule id", "POST", base + "/-2/toggle", `{}`, "bad rule id"},
		{"create bad JSON", "POST", base, `{`, ""},
		{"update bad JSON", "PUT", path, `{`, ""},
		{"toggle bad JSON", "POST", path + "/toggle", `{"enabled":"yes"}`, ""},
		{"create bad action", "POST", base, `{"action":"deny","kind":"exact_domain","pattern":"x.test"}`, "action must be block or allow"},
		{"create bad kind", "POST", base, `{"kind":"regex","pattern":"x"}`, "invalid kind: regex"},
		{"update bad pattern", "PUT", path, `{"kind":"cidr","pattern":"nope"}`, "cidr is not a valid network (e.g. 192.168.0.0/16): nope"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, body := g.do(t, tc.method, tc.path, tc.body)
			msg, _ := body["error"].(string)
			if code != 400 || msg == "" || (tc.msg != "" && msg != tc.msg) {
				t.Fatalf("%s %s: %d %v, want 400 %q", tc.method, tc.path, code, body, tc.msg)
			}
		})
	}
	stored, _ := g.m.pg.Assets().ListTaskInterceptRules(taskID)
	if len(stored) != 1 || stored[0].Pattern != "keep.test" || !stored[0].Enabled {
		t.Fatalf("rules after rejected writes=%+v, want the seeded rule unchanged", stored)
	}
}

// A rule belongs to its task: another task's routes neither list it nor
// change or delete it.
func TestTaskInterceptRulesAreScopedToTheirTask(t *testing.T) {
	g := newGateServer(t)
	owner := g.newTask(t, db.TaskCreateOptions{})
	other := g.newTask(t, db.TaskCreateOptions{})
	ownerID, _ := strconv.ParseInt(owner.ID, 10, 64)
	rule, err := g.m.pg.Assets().CreateTaskInterceptRule(ownerID, "block", "exact_domain", "owned.test", "", true)
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/tasks/" + other.ID + "/intercept-rules/" + strconv.FormatInt(rule.ID, 10)

	if code, body := g.do(t, "GET", "/api/tasks/"+other.ID+"/intercept-rules", ""); code != 200 || len(body["rules"].([]any)) != 0 {
		t.Fatalf("other task's list: %d %v, want empty", code, body)
	}
	if code, body := g.do(t, "PUT", path, `{"enabled":false,"action":"allow","kind":"exact_domain","pattern":"hijack.test"}`); code == 200 {
		t.Fatalf("update through another task succeeded: %v", body)
	}
	g.do(t, "POST", path+"/toggle", `{"enabled":false}`)
	if code, body := g.do(t, "DELETE", path, ""); code != 200 || body["deleted"] != false {
		t.Fatalf("delete through another task: %d %v, want deleted false", code, body)
	}

	stored, _ := g.m.pg.Assets().ListTaskInterceptRules(ownerID)
	if len(stored) != 1 || stored[0].Pattern != "owned.test" || stored[0].Action != "block" || !stored[0].Enabled {
		t.Fatalf("owner's rule=%+v, want it untouched", stored)
	}
}
