package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mcphttp"
)

// ssFake is a minimal Streamable-HTTP MCP server standing in for ScopeSentry.
// tool answers each tools/call with a text block and whether the call failed.
type ssFake struct {
	*httptest.Server
	mu     sync.Mutex
	calls  []ssCall
	apiKey string
}

type ssCall struct {
	Tool string
	Args map[string]any
}

func newSSFake(t *testing.T, tool func(name string, args map[string]any) (string, bool)) *ssFake {
	t.Helper()
	// The fake listens on loopback, which the MCP client refuses by default.
	t.Setenv(mcphttp.AllowLocalTargetsEnv, "1")
	f := &ssFake{}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     int64           `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		f.mu.Lock()
		f.apiKey = r.Header.Get("X-API-Key")
		f.mu.Unlock()
		var result any
		switch req.Method {
		case "initialize":
			result = map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "serverInfo": map[string]any{"name": "fake", "version": "0"}}
		case "tools/list":
			var tools []map[string]any
			for _, name := range []string{"get_project", "list_assets", "list_projects_data", "list_tasks"} {
				tools = append(tools, map[string]any{"name": name, "inputSchema": map[string]any{"type": "object"}})
			}
			result = map[string]any{"tools": tools}
		case "tools/call":
			var p struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			}
			_ = json.Unmarshal(req.Params, &p)
			f.mu.Lock()
			f.calls = append(f.calls, ssCall{p.Name, p.Arguments})
			f.mu.Unlock()
			text, failed := tool(p.Name, p.Arguments)
			result = map[string]any{"content": []map[string]any{{"type": "text", "text": text}}, "isError": failed}
		default: // notifications/initialized and the closing DELETE
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}))
	t.Cleanup(f.Close)
	return f
}

// callsTo returns the arguments of every call to tool, in order.
func (f *ssFake) callsTo(tool string) []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []map[string]any
	for _, c := range f.calls {
		if c.Tool == tool {
			out = append(out, c.Args)
		}
	}
	return out
}

// useScopeSentry points the seeded ScopeSentry data source at url with key,
// clears its tool cache, and puts the row back as it was when the test ends.
// The row is global, so every test that changes it goes through here.
func useScopeSentry(t *testing.T, g *gateServer, url, key string, enabled bool) *db.MCPServer {
	t.Helper()
	orig, err := g.s.findMCPByName(scopeSentryMCPName)
	if err != nil || orig == nil {
		t.Fatalf("seeded ScopeSentry row: %+v %v", orig, err)
	}
	tools, err := g.m.pg.MCPToolsDetailed(orig.ID)
	if err != nil {
		t.Fatal(err)
	}
	saved := *orig
	t.Cleanup(func() {
		if _, err := g.m.pg.SaveMCP(&saved); err != nil {
			t.Errorf("restore ScopeSentry row: %v", err)
		}
		if err := g.m.pg.SaveMCPTools(saved.ID, tools); err != nil {
			t.Errorf("restore ScopeSentry tools: %v", err)
		}
		if _, err := g.m.pg.Exec(`UPDATE mcp_servers SET last_connect_at=$2, last_connect_ok=$3, last_connect_err=$4 WHERE id=$1`,
			saved.ID, saved.LastConnectAt, saved.LastConnectOK, saved.LastConnectErr); err != nil {
			t.Errorf("restore ScopeSentry health: %v", err)
		}
	})
	row := *orig
	row.URL = url
	row.Env, _ = json.Marshal(map[string]string{"X-API-Key": key})
	row.Enabled = enabled
	row.Insecure = false
	row.TimeoutSeconds = 10
	if _, err := g.m.pg.SaveMCP(&row); err != nil {
		t.Fatal(err)
	}
	if err := g.m.pg.SaveMCPTools(row.ID, nil); err != nil {
		t.Fatal(err)
	}
	return &row
}

// hideScopeSentry renames the seeded row so the data source looks missing. On
// cleanup it drops any row the test created under the real name, then renames
// the seeded one back.
func hideScopeSentry(t *testing.T, g *gateServer) int64 {
	t.Helper()
	orig, err := g.s.findMCPByName(scopeSentryMCPName)
	if err != nil || orig == nil {
		t.Fatalf("seeded ScopeSentry row: %+v %v", orig, err)
	}
	if _, err := g.m.pg.Exec(`UPDATE mcp_servers SET name=$2 WHERE id=$1`, orig.ID, fmt.Sprintf("%s-hidden-%d", scopeSentryMCPName, orig.ID)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if m, _ := g.s.findMCPByName(scopeSentryMCPName); m != nil {
			_ = g.m.pg.DeleteMCP(m.ID)
		}
		if _, err := g.m.pg.Exec(`UPDATE mcp_servers SET name=$2 WHERE id=$1`, orig.ID, scopeSentryMCPName); err != nil {
			t.Errorf("restore ScopeSentry name: %v", err)
		}
	})
	return orig.ID
}

// The data-source endpoint fills in the seeded placeholder: it stays disabled
// until both URL and API key are set, then enables it and caches the tools
// discovered with that key. The status card reports each stage, and probes
// reachability only for a usable source.
func TestScopeSentryDatasourceAndStatus(t *testing.T) {
	g := newGateServer(t)
	fake := newSSFake(t, func(string, map[string]any) (string, bool) { return "{}", false })
	row := useScopeSentry(t, g, "", "", false)
	id := float64(row.ID)

	code, st := g.do(t, "GET", "/api/sync/scopesentry/status", "")
	if code != 200 || st["exists"] != true || st["configured"] != false || st["enabled"] != false ||
		st["reachable"] != false || len(st["tools"].([]any)) != 0 {
		t.Fatalf("placeholder status: %d %v", code, st)
	}

	if code, body := g.do(t, "POST", "/api/sync/scopesentry/datasource", ""); code != 200 || body["id"] != id || body["enabled"] != false {
		t.Fatalf("empty datasource body: %d %v", code, body)
	}
	if code, body := g.do(t, "POST", "/api/sync/scopesentry/datasource", `{"url":" `+fake.URL+` "}`); code != 200 || body["enabled"] != false {
		t.Fatalf("url only: %d %v, want still disabled without a key", code, body)
	}
	if m, _ := g.s.findMCPByName(scopeSentryMCPName); m == nil || m.URL != fake.URL || m.Enabled {
		t.Fatalf("row after url only=%+v", m)
	}

	if code, body := g.do(t, "POST", "/api/sync/scopesentry/datasource", `{"api_key":" k-123 "}`); code != 200 || body["id"] != id || body["enabled"] != true {
		t.Fatalf("api key: %d %v, want enabled", code, body)
	}
	m, _ := g.s.findMCPByName(scopeSentryMCPName)
	if m == nil || m.URL != fake.URL || !m.Enabled || jsonStrMap(m.Env)["X-API-Key"] != "k-123" {
		t.Fatalf("row after api key=%+v", m)
	}
	if !slices.Contains(m.Tools, mcphttp.ToolName(scopeSentryMCPName, "list_assets")) || len(m.Tools) != 4 {
		t.Fatalf("cached tools=%v, want the four discovered tools", m.Tools)
	}
	fake.mu.Lock()
	key := fake.apiKey
	fake.mu.Unlock()
	if key != "k-123" {
		t.Fatalf("fake saw X-API-Key %q, want k-123", key)
	}

	code, st = g.do(t, "GET", "/api/sync/scopesentry/status", "")
	if code != 200 || st["configured"] != true || st["enabled"] != true || st["reachable"] != true ||
		st["url"] != fake.URL || len(st["tools"].([]any)) != 4 {
		t.Fatalf("configured status: %d %v", code, st)
	}

	// Configured but down: still configured, no longer reachable.
	fake.Close()
	code, st = g.do(t, "GET", "/api/sync/scopesentry/status", "")
	if code != 200 || st["configured"] != true || st["reachable"] != false {
		t.Fatalf("status with the source down: %d %v", code, st)
	}
}

// With no ScopeSentry row the status says so, the proxy endpoints fail with a
// pointer to create it, and the data-source endpoint creates a fresh row.
func TestScopeSentryMissingDatasource(t *testing.T) {
	g := newGateServer(t)
	seeded := hideScopeSentry(t, g)

	code, st := g.do(t, "GET", "/api/sync/scopesentry/status", "")
	if code != 200 || st["exists"] != false || st["configured"] != false || len(st["tools"].([]any)) != 0 {
		t.Fatalf("status without a row: %d %v", code, st)
	}
	missing := "data source ScopeSentry does not exist; create it first"
	for _, path := range []string{"/api/sync/scopesentry/projects", "/api/sync/scopesentry/tasks"} {
		if code, body := g.do(t, "GET", path, ""); code != 502 || body["error"] != missing {
			t.Fatalf("GET %s without a row: %d %v", path, code, body)
		}
	}
	if code, body := g.do(t, "POST", "/api/sync/scopesentry/sync", `{"dimension":"task","targets":["t"]}`); code != 502 || body["error"] != missing {
		t.Fatalf("sync without a row: %d %v", code, body)
	}

	code, body := g.do(t, "POST", "/api/sync/scopesentry/datasource", `{"url":"http://scopesentry.invalid/mcp"}`)
	if code != 200 || body["enabled"] != false || body["id"] == float64(seeded) {
		t.Fatalf("create: %d %v, want a new disabled row", code, body)
	}
	m, _ := g.s.findMCPByName(scopeSentryMCPName)
	if m == nil || m.Transport != "http" || m.URL != "http://scopesentry.invalid/mcp" || m.Enabled ||
		jsonStrMap(m.Env)["X-API-Key"] != "" || float64(m.ID) != body["id"] {
		t.Fatalf("created row=%+v", m)
	}
}

// The project and task pickers forward paging and search to ScopeSentry and
// unwrap its envelopes; tool errors, unparsable replies and a source without
// a URL come back as 502.
func TestScopeSentryProjectsAndTasks(t *testing.T) {
	g := newGateServer(t)
	fake := newSSFake(t, func(name string, args map[string]any) (string, bool) {
		search, _ := args["search"].(string)
		switch search {
		case "fail":
			return "upstream down", true
		case "garbled":
			return "not json", false
		case "none":
			return `{"result":{}}`, false
		}
		if name == "list_projects_data" {
			return `{"result":{"All":[{"id":"p1","name":"Acme"}],"Acme":[{"id":"p1"}]},"tag":{"Acme":1}}`, false
		}
		return `{"list":[{"name":"t1"},{"name":"t2"}]}`, false
	})
	useScopeSentry(t, g, fake.URL, "k", true)

	code, body := g.do(t, "GET", "/api/sync/scopesentry/projects?page=3&size=7&search=acme", "")
	projects, _ := body["projects"].([]any)
	if code != 200 || len(projects) != 1 || projects[0].(map[string]any)["name"] != "Acme" || body["tag"].(map[string]any)["Acme"] != float64(1) {
		t.Fatalf("projects: %d %v", code, body)
	}
	if args := fake.callsTo("list_projects_data"); len(args) != 1 || args[0]["pageIndex"] != float64(3) ||
		args[0]["pageSize"] != float64(7) || args[0]["search"] != "acme" {
		t.Fatalf("list_projects_data args=%v", args)
	}
	code, body = g.do(t, "GET", "/api/sync/scopesentry/tasks?page=x&size=-4", "")
	tasks, _ := body["tasks"].([]any)
	if code != 200 || len(tasks) != 2 {
		t.Fatalf("tasks: %d %v", code, body)
	}
	if args := fake.callsTo("list_tasks"); len(args) != 1 || args[0]["pageIndex"] != float64(1) ||
		args[0]["pageSize"] != float64(50) || args[0]["search"] != nil {
		t.Fatalf("list_tasks args=%v, want the defaults and no search", args)
	}

	for _, tc := range []struct {
		path string
		code int
		key  string
		want string
	}{
		{"/api/sync/scopesentry/projects?search=none", 200, "projects", "[]"},
		{"/api/sync/scopesentry/tasks?search=none", 200, "tasks", "[]"},
		{"/api/sync/scopesentry/projects?search=fail", 502, "error", `list_projects_data failed: mcp tool "list_projects_data" error: upstream down`},
		{"/api/sync/scopesentry/tasks?search=fail", 502, "error", `list_tasks failed: mcp tool "list_tasks" error: upstream down`},
		{"/api/sync/scopesentry/projects?search=garbled", 502, "error", "failed to parse the project list"},
		{"/api/sync/scopesentry/tasks?search=garbled", 502, "error", "failed to parse the task list"},
	} {
		code, body := g.do(t, "GET", tc.path, "")
		got := fmt.Sprint(body[tc.key])
		if tc.key != "error" {
			raw, _ := json.Marshal(body[tc.key])
			got = string(raw)
		}
		if code != tc.code || !strings.HasPrefix(got, tc.want) {
			t.Fatalf("GET %s: %d %v, want %d %s=%q", tc.path, code, body, tc.code, tc.key, tc.want)
		}
	}

	useScopeSentry(t, g, "", "k", true)
	if code, body := g.do(t, "GET", "/api/sync/scopesentry/tasks", ""); code != 502 ||
		body["error"] != "data source ScopeSentry has no URL configured; configure it first" {
		t.Fatalf("tasks without a URL: %d %v", code, body)
	}
}

// The sync request is validated before ScopeSentry is contacted.
func TestScopeSentrySyncRejectsBadRequests(t *testing.T) {
	g := newGateServer(t)
	for _, tc := range []struct{ body, msg string }{
		{`{"dimension":`, "invalid JSON: "},
		{`{"dimension":"company","targets":["x"]}`, "dimension must be project or task"},
		{`{"dimension":"project","targets":[]}`, "targets cannot be empty"},
		{`{"dimension":"task"}`, "targets cannot be empty"},
	} {
		code, body := g.do(t, "POST", "/api/sync/scopesentry/sync", tc.body)
		if msg, _ := body["error"].(string); code != 400 || !strings.HasPrefix(msg, tc.msg) {
			t.Fatalf("sync %s: %d %v, want 400 %q", tc.body, code, body, tc.msg)
		}
	}
}

// A project sync with create_company makes the company and its scope from
// get_project, pages list_assets per type until a short page, ingests
// subdomains, IPs, apps and both service kinds, attributes the new assets to
// the company, and reports per-item failures without aborting the run.
func TestScopeSentrySyncProjects(t *testing.T) {
	g := newGateServer(t)
	suffix := time.Now().UnixNano()
	root := fmt.Sprintf("sscov%d.com", suffix)
	company := "SS Cov " + root
	app := fmt.Sprintf("sscov-app-%d", suffix)
	const ip1, ip2 = "203.0.113.217", "203.0.113.218"
	cleanupAssets := func() {
		_, _ = g.m.pg.Exec(`DELETE FROM assets WHERE domain LIKE '%' || $1 OR root_domain=$1 OR app_name=$2 OR ip IN ($3,$4)`, root, app, ip1, ip2)
	}
	cleanupAssets()
	t.Cleanup(func() {
		var cid int64
		if g.m.pg.QueryRow(`SELECT id FROM companies WHERE name=$1`, company).Scan(&cid) == nil {
			_, _ = g.m.pg.Companies().DeleteCompanyWithAssets(cid, true)
		}
		cleanupAssets()
	})

	fake := newSSFake(t, func(name string, args map[string]any) (string, bool) {
		if name == "get_project" {
			switch args["id"] {
			case "p-1":
				return fmt.Sprintf(`{"name":%q,"target":"%s\n\n  "}`, company, root), false
			case "p-garbled":
				return "not json", false
			}
			return "project gone", true
		}
		filter, _ := args["filter"].(map[string]any)
		project := fmt.Sprint(filter["project"])
		page := args["pageIndex"].(float64)
		if project == "[p-broken]" && args["asset_type"] == "app" {
			return "app index offline", true
		}
		if project != "[p-1]" {
			return `{"list":[]}`, false
		}
		switch {
		case args["asset_type"] == "subdomain" && page == 1:
			return fmt.Sprintf(`{"list":[{"host":"a.%[1]s","type":"A","value":["%[2]s"],"ip":["%[2]s","bogus-ip"]},"oops",{"host":""},{"host":"."}]}`, root, ip1), false
		case args["asset_type"] == "subdomain" && page == 2:
			return fmt.Sprintf(`{"list":[{"host":"b.%s","type":"CNAME","value":["c.example"]}]}`, root), false
		case args["asset_type"] == "app" && page == 1:
			return fmt.Sprintf(`{"list":[{"name":%q,"category":"tool","icp":"ICP-1"},{"name":""},"x"]}`, app), false
		case args["asset_type"] == "asset" && page == 1:
			return fmt.Sprintf(`{"list":[
{"service":"http","url":"https://www.%[1]s/","title":"Home","status":200,"products":["nginx"],"ip":"%[2]s"},
{"service":"ssh","ip":"%[3]s","port":"22"},
{"service":"http","url":""},
{"service":"ftp","ip":"not-an-ip","port":"21"},
{"url":"https://bad.%[1]s/","ip":"not-an-ip"},
"x"]}`, root, ip1, ip2), false
		}
		return `{"list":[]}`, false
	})
	useScopeSentry(t, g, fake.URL, "k", true)

	code, body := g.do(t, "POST", "/api/sync/scopesentry/sync", `{"dimension":"project","targets":["p-1","p-broken","p-garbled"],
		"asset_types":["subdomain","app","service","bogus"],"create_company":true,"page_size":2}`)
	if code != 200 {
		t.Fatalf("sync: %d %v", code, body)
	}
	synced, _ := body["synced"].(map[string]any)
	if fmt.Sprint(synced) != "map[app:1 ip:1 service:2 subdomain:2]" {
		t.Fatalf("synced=%v", synced)
	}
	if fmt.Sprint(body["companies"]) != "["+company+"]" {
		t.Fatalf("companies=%v, want only the project that resolved", body["companies"])
	}
	joined := func(key string) string { return fmt.Sprint(body[key]) }
	for _, want := range []string{
		"failed to fetch details of project p-broken",
		"failed to fetch details of project p-garbled",
		"unknown asset type, skipped: bogus",
	} {
		if !strings.Contains(joined("warnings"), want) {
			t.Fatalf("warnings=%v, missing %q", body["warnings"], want)
		}
	}
	for _, want := range []string{
		"subdomain parse failed",
		"subdomain .: domain is required",
		"app parse failed",
		"service parse failed",
		"service not-an-ip:21: ",
		"service https://bad." + root + "/: ",
		`app(p-broken) fetch failed: mcp tool "list_assets" error: app index offline`,
	} {
		if !strings.Contains(joined("errors"), want) {
			t.Fatalf("errors=%v, missing %q", body["errors"], want)
		}
	}

	// Paging: subdomain needed two pages (a full one, then a short one); every
	// call carried the page size and the project filter; service maps to "asset".
	var subPages []float64
	for _, a := range fake.callsTo("list_assets") {
		if fmt.Sprint(a["filter"]) == "map[project:[p-1]]" && a["asset_type"] == "subdomain" {
			subPages = append(subPages, a["pageIndex"].(float64))
		}
		if a["pageSize"] != float64(2) {
			t.Fatalf("list_assets args=%v, want pageSize 2", a)
		}
		if a["asset_type"] == "service" {
			t.Fatalf("service was requested as %v, want asset", a["asset_type"])
		}
	}
	if fmt.Sprint(subPages) != "[1 2]" {
		t.Fatalf("subdomain pages requested=%v, want [1 2]", subPages)
	}

	var cid int64
	if err := g.m.pg.QueryRow(`SELECT id FROM companies WHERE name=$1`, company).Scan(&cid); err != nil {
		t.Fatalf("company %q not created: %v", company, err)
	}
	var scopeRaw string
	if err := g.m.pg.QueryRow(`SELECT string_agg(raw, ',' ORDER BY raw) FROM company_scope WHERE company_id=$1`, cid).Scan(&scopeRaw); err != nil || scopeRaw != root {
		t.Fatalf("company scope=%q err=%v, want %q", scopeRaw, err, root)
	}
	for _, q := range []struct {
		where string
		arg   any
	}{
		{`type='subdomain' AND domain=$1`, "a." + root},
		{`type='subdomain' AND domain=$1`, "b." + root},
		{`type='service' AND service_type='http' AND domain=$1`, "www." + root},
	} {
		var owner *int64
		if err := g.m.pg.QueryRow(`SELECT company_id FROM assets WHERE `+q.where, q.arg).Scan(&owner); err != nil || owner == nil || *owner != cid {
			t.Fatalf("asset %s=%v: owner=%v err=%v, want company %d", q.where, q.arg, owner, err, cid)
		}
	}
	var n int
	if err := g.m.pg.QueryRow(`SELECT count(*) FROM assets WHERE (type='app' AND app_name=$1) OR (type='service' AND service_type='other' AND ip=$2 AND port=22)`,
		app, ip2).Scan(&n); err != nil || n != 2 {
		t.Fatalf("app + ssh service rows=%d err=%v, want 2", n, err)
	}
}

// A task sync filters list_assets by task name, never looks up a project or
// creates a company, defaults the asset types and an out-of-range page size.
func TestScopeSentrySyncTasks(t *testing.T) {
	g := newGateServer(t)
	fake := newSSFake(t, func(string, map[string]any) (string, bool) { return `{"list":[]}`, false })
	useScopeSentry(t, g, fake.URL, "k", true)

	code, body := g.do(t, "POST", "/api/sync/scopesentry/sync", `{"dimension":"task","targets":["nightly"],"create_company":true,"page_size":9999}`)
	if code != 200 || fmt.Sprint(body["synced"]) != "map[app:0 ip:0 service:0 subdomain:0]" || body["companies"] != nil {
		t.Fatalf("task sync: %d %v", code, body)
	}
	if calls := fake.callsTo("get_project"); len(calls) != 0 {
		t.Fatalf("task sync looked up projects: %v", calls)
	}
	var types []string
	for _, a := range fake.callsTo("list_assets") {
		if fmt.Sprint(a["filter"]) != "map[task:[nightly]]" || a["pageSize"] != float64(syncDefaultPage) {
			t.Fatalf("list_assets args=%v", a)
		}
		types = append(types, a["asset_type"].(string))
	}
	if fmt.Sprint(types) != "[subdomain asset app]" {
		t.Fatalf("asset types fetched=%v, want the three defaults", types)
	}
}

// Paging stops at the per-type cap and flags truncation; a failing or
// unparsable page returns what was collected with the error.
func TestScopeSentryPageAll(t *testing.T) {
	g := newGateServer(t)
	full := `{"list":[` + strings.TrimSuffix(strings.Repeat(`{},`, 500), ",") + `]}`
	fake := newSSFake(t, func(_ string, args map[string]any) (string, bool) {
		page := args["pageIndex"].(float64)
		switch args["asset_type"] {
		case "fail-on-2":
			if page == 2 {
				return "boom", true
			}
		case "garbled-on-2":
			if page == 2 {
				return "nope", false
			}
		}
		return full, false
	})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cl, err := mcphttp.New(ctx, scopeSentryMCPName, fake.URL, nil, false, 10)
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()

	items, truncated, err := g.s.ssPageAll(ctx, cl, "subdomain", nil, 500)
	if err != nil || !truncated || len(items) != syncMaxPerType {
		t.Fatalf("capped paging: %d items truncated=%v err=%v, want %d truncated", len(items), truncated, err, syncMaxPerType)
	}
	calls := fake.callsTo("list_assets")
	if len(calls) != syncMaxPerType/500 || calls[0]["filter"] != nil {
		t.Fatalf("list_assets calls=%d first=%v, want %d and no filter", len(calls), calls[0], syncMaxPerType/500)
	}

	for _, typ := range []string{"fail-on-2", "garbled-on-2"} {
		items, truncated, err := g.s.ssPageAll(ctx, cl, typ, map[string]any{"task": []string{"x"}}, 500)
		if err == nil || truncated || len(items) != 500 {
			t.Fatalf("%s: %d items truncated=%v err=%v, want page 1 and an error", typ, len(items), truncated, err)
		}
	}
}
