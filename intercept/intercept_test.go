package intercept

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// The conversation id rides on the context; none reads as 0.
func TestConvIDContext(t *testing.T) {
	if got := ConvIDFromContext(context.Background()); got != 0 {
		t.Fatalf("no conversation: %d, want 0", got)
	}
	if got := ConvIDFromContext(WithConvID(context.Background(), 42)); got != 42 {
		t.Fatalf("conversation: %d, want 42", got)
	}
}

// Every judge reason carries the model prefix exactly once, with a label for
// the action when the model gave no message.
func TestJudgeReasonCarriesModelPrefix(t *testing.T) {
	p := db.ModelReasonPrefix
	for _, tc := range []struct{ action, message, want string }{
		{"allow", "", p + " allow"},
		{"deny", "", p + " block"},
		{"ask", "", p + " escalated to manual approval"},
		{"other", "", p + " other"},
		{"deny", "too risky", p + " too risky"},
		{"deny", p + " already prefixed", p + " already prefixed"},
	} {
		if got := JudgeReason(tc.action, tc.message); got != tc.want {
			t.Errorf("JudgeReason(%q, %q) = %q, want %q", tc.action, tc.message, got, tc.want)
		}
	}
}

// The judge is off when disabled, or in freeform mode without a reviewer.
// Freeform arguments that cannot be reviewed faithfully go to a human even when
// the fail action is allow, and the reviewer is never called on them.
func TestJudgeOffAndIncompleteReviewContext(t *testing.T) {
	called := 0
	reviewer := func(context.Context, int64, string, ReviewInput) (Decision, error) {
		called++
		return Decision{Action: "allow"}, nil
	}
	off := closedCfg()
	off.Enabled = false
	if dec, ok := judgeWith(t.Context(), off, reviewer, nil, "Bash", benignArgs); ok {
		t.Fatalf("disabled judge answered %+v", dec)
	}
	free := closedCfg() // FailAction allow
	free.Mode = JudgeModeFreeform
	if dec, ok := judgeWith(t.Context(), free, nil, nil, "Bash", benignArgs); ok {
		t.Fatalf("freeform judge without a reviewer answered %+v", dec)
	}
	dec, ok := judgeWith(t.Context(), free, reviewer, nil, "Bash", json.RawMessage(`{not json`))
	if !ok || dec.Action != "ask" || !dec.ModelFallback || called != 0 || !strings.Contains(dec.Message, "review context incomplete") ||
		!dec.TimeoutEnabled || dec.TimeoutSeconds != free.AskTimeoutSeconds || dec.TimeoutAction != "deny" {
		t.Fatalf("unreviewable arguments: %+v (ok=%v, reviewer calls %d), want an ask with the ask timeout", dec, ok, called)
	}
}

// A rule matches only in the forms it defines: an argv allow rule on a program
// that runs arbitrary code never allows, and an argv rule with another action
// or target, or a rule on an unknown target, matches nothing.
func TestRuleMatchesOnlyDefinedForms(t *testing.T) {
	in := bashInput("bash -c id")
	for _, r := range []db.InterceptRule{
		{MatchType: "argv", MatchTarget: "tool_input", Pattern: `["bash"]`, Action: "allow"},
		{MatchType: "argv", MatchTarget: "tool_input", Pattern: `["bash"]`, Action: "log"},
		{MatchType: "argv", MatchTarget: "tool_name", Pattern: `["bash"]`, Action: "deny"},
		{MatchType: "contains", MatchTarget: "tool_output", Pattern: "bash", Action: "deny"},
		{MatchType: "regex", MatchTarget: "tool_result", Pattern: "bash", Action: "deny"},
	} {
		r.ID, r.Name, r.Enabled, r.Priority = 1, "rule", true, 100
		ic := New(nil)
		ic.SetRulesForTest([]db.InterceptRule{r})
		if dec, ok := ic.Match("Bash", in); ok {
			t.Errorf("%s %s rule on %s matched: %+v", r.MatchType, r.Action, r.MatchTarget, dec)
		}
	}
}

// MatchBuiltin answers only the built-in deny rules on gated tools: never a
// user rule, a built-in allow or ask rule, or a tool outside the rule system.
// An interceptor with neither a store nor loaded rules matches nothing.
func TestMatchBuiltinOnlyBuiltinDenies(t *testing.T) {
	rm := bashInput("rm -rf /")
	if dec, ok := New(nil).MatchBuiltin("Bash", rm); ok {
		t.Fatalf("no store, no rules: %+v", dec)
	}
	rule := func(id int64, name, action string) db.InterceptRule {
		return db.InterceptRule{ID: id, Name: name, Enabled: true, MatchTarget: "tool_input", MatchType: "regex", Pattern: `rm -rf`, Action: action}
	}
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{
		rule(1, "user deny rm", "deny"),
		rule(2, "[built-in] allow rm", "allow"),
		rule(3, "[built-in] ask rm", "ask"),
		rule(4, "[built-in] deny rm", "deny"),
	})
	dec, ok := ic.MatchBuiltin("Bash", rm)
	if !ok || dec.RuleID != 4 || dec.Action != "deny" || dec.RuleName != "[built-in] deny rm" ||
		dec.Message != "intercept rule [[built-in] deny rm] forbids executing this tool" || dec.ConfigDigest == "" {
		t.Fatalf("built-in deny: %+v, %v", dec, ok)
	}
	if dec, ok := ic.MatchBuiltin("Read", rm); ok {
		t.Fatalf("a tool outside the rule system matched: %+v", dec)
	}
	if dec, ok := ic.MatchBuiltin("Bash", bashInput("ls")); ok {
		t.Fatalf("a call no rule names matched: %+v", dec)
	}
}

// On an unreadable store an ask is never granted, a decision is not reported
// as made, the setting writers return the error, the judge configuration reads
// as its defaults, and logging is swallowed.
func TestStoreErrorPathsFailClosed(t *testing.T) {
	ic := New(closedStore(t))
	input := bashInput("nmap -p 80 x")
	if ic.HandleAsk(t.Context(), 0, Decision{Action: "ask"}, "Bash", input) {
		t.Fatal("an ask was granted with an unreadable store")
	}
	if err := ic.Decide(1, true, "ARTEX", ""); err == nil {
		t.Fatal("Decide succeeded with an unreadable store")
	}
	if _, err := ic.GetEnabledTools(); err == nil {
		t.Fatal("GetEnabledTools succeeded with an unreadable store")
	}
	if err := ic.SetEnabledTools([]string{"Bash"}); err == nil {
		t.Fatal("SetEnabledTools succeeded with an unreadable store")
	}
	if err := ic.SetJudgeConfig(closedCfg()); err == nil {
		t.Fatal("SetJudgeConfig succeeded with an unreadable store")
	}
	if got := ic.GetJudgeConfig(); got.Enabled || got.Mode != JudgeModeClosed || got.FailAction != "ask" || got.Prompt != DefaultJudgePrompt {
		t.Fatalf("judge configuration = %+v, want the defaults", got)
	}
	ic.Log(t.Context(), 0, Decision{Action: "deny"}, "Bash", input, "denied")
	New(nil).Log(t.Context(), 0, Decision{Action: "deny"}, "Bash", input, "denied")
}

// keepSettings puts keys back to their values before the test.
func keepSettings(t *testing.T, d *db.DB, keys ...string) {
	t.Helper()
	for _, key := range keys {
		prev, had, err := d.GetSetting(key)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if had {
				_ = d.SetSetting(key, prev)
				return
			}
			_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, key)
		})
	}
}

func clearSettings(t *testing.T, d *db.DB, keys ...string) {
	t.Helper()
	for _, key := range keys {
		if _, err := d.Exec(`DELETE FROM settings WHERE key=$1`, key); err != nil {
			t.Fatal(err)
		}
	}
}

// GetEnabledTools answers a copy of the defaults while nothing is saved, the
// saved list otherwise, and an error for a malformed value. SetEnabledTools
// drops the cached set, so the next check sees the new list.
func TestEnabledToolsSetting(t *testing.T) {
	d := targetTestDB(t)
	const key = "intercept_enabled_tools"
	keepSettings(t, d, key)
	clearSettings(t, d, key)
	ic := New(d)
	got, err := ic.GetEnabledTools()
	if err != nil || !slices.Equal(got, defaultEnabledTools) {
		t.Fatalf("unset: %v %v, want the defaults", got, err)
	}
	got[0] = "changed"
	if defaultEnabledTools[0] == "changed" {
		t.Fatal("GetEnabledTools handed out the defaults themselves")
	}
	if ic.IsToolEnabled("Read") {
		t.Fatal("Read is gated by default")
	}
	if err := ic.SetEnabledTools([]string{"Bash", "Read"}); err != nil {
		t.Fatal(err)
	}
	if !ic.IsToolEnabled("Read") || ic.IsToolEnabled("WebFetch") {
		t.Fatal("the cached set survived SetEnabledTools")
	}
	if got, err := ic.GetEnabledTools(); err != nil || !slices.Equal(got, []string{"Bash", "Read"}) {
		t.Fatalf("saved: %v %v", got, err)
	}
	if err := d.SetSetting(key, "{not json"); err != nil {
		t.Fatal(err)
	}
	if got, err := ic.GetEnabledTools(); err == nil {
		t.Fatalf("malformed: %v, want an error", got)
	}
}

var judgeKeys = []string{settingJudgeEnabled, settingJudgeMode, settingJudgeProfileID, settingJudgePrompt,
	settingJudgeTimeoutSecs, settingJudgeFailAction, settingJudgeAskTimeoutSecs, settingJudgeAskTimeoutAction}

// Unset or invalid judge settings read back as the defaults (off, closed mode,
// ask on failure, deny on ask timeout). A saved configuration reads back as
// saved, and saving the built-in prompt stores no override.
func TestJudgeConfigSettings(t *testing.T) {
	d := targetTestDB(t)
	keepSettings(t, d, judgeKeys...)
	clearSettings(t, d, judgeKeys...)
	ic := New(d)
	defaults := JudgeConfig{Mode: JudgeModeClosed, Prompt: DefaultJudgePrompt, TimeoutSeconds: 15, FailAction: "ask",
		AskTimeoutSeconds: 300, AskTimeoutAction: "deny"}
	if got := ic.GetJudgeConfig(); got != defaults {
		t.Fatalf("unset: %+v, want %+v", got, defaults)
	}
	for key, val := range map[string]string{
		settingJudgeMode: "weird", settingJudgeProfileID: "x", settingJudgePrompt: "   ",
		settingJudgeTimeoutSecs: "-5", settingJudgeFailAction: "maybe",
		settingJudgeAskTimeoutSecs: "0", settingJudgeAskTimeoutAction: "ask",
	} {
		if err := d.SetSetting(key, val); err != nil {
			t.Fatal(err)
		}
	}
	if got := ic.GetJudgeConfig(); got != defaults {
		t.Fatalf("invalid values: %+v, want %+v", got, defaults)
	}

	custom := JudgeConfig{Enabled: true, Mode: JudgeModeFreeform, ProfileID: 7, Prompt: "custom policy", TimeoutSeconds: 9,
		FailAction: "deny", AskTimeoutSeconds: 30, AskTimeoutAction: "allow"}
	if err := ic.SetJudgeConfig(custom); err != nil {
		t.Fatal(err)
	}
	if got := ic.GetJudgeConfig(); got != custom {
		t.Fatalf("saved: %+v, want %+v", got, custom)
	}
	custom.Prompt = DefaultJudgePrompt
	if err := ic.SetJudgeConfig(custom); err != nil {
		t.Fatal(err)
	}
	if v, _, _ := d.GetSetting(settingJudgePrompt); v != "" {
		t.Fatalf("the built-in prompt was stored as an override (%d bytes)", len(v))
	}
	if got := ic.GetJudgeConfig(); got != custom {
		t.Fatalf("built-in prompt: %+v, want %+v", got, custom)
	}
}

// Judge reads the stored configuration and the installed callbacks: off by
// default, the completer in closed mode, the reviewer in freeform mode, and
// off again in freeform mode once the reviewer is removed.
func TestJudgeUsesStoredConfigAndCallbacks(t *testing.T) {
	d := targetTestDB(t)
	keepSettings(t, d, judgeKeys...)
	clearSettings(t, d, judgeKeys...)
	ic := New(d)
	if dec, ok := ic.Judge(t.Context(), "Bash", benignArgs); ok {
		t.Fatalf("judge off by default answered %+v", dec)
	}
	if err := d.SetBool(settingJudgeEnabled, true); err != nil {
		t.Fatal(err)
	}
	f := &fakeCompleter{reply: closedReply(map[string]string{QPentestAction: "yes", QLiveConfig: "unknown"})}
	ic.SetCompleter(f.complete)
	dec, ok := ic.Judge(t.Context(), "Bash", benignArgs)
	if !ok || f.calls != 1 || dec.Action != "ask" || !dec.TimeoutEnabled || dec.TimeoutSeconds != 300 || dec.TimeoutAction != "deny" {
		t.Fatalf("closed mode: %+v (ok=%v, completer calls %d)", dec, ok, f.calls)
	}
	if err := d.SetSetting(settingJudgeMode, JudgeModeFreeform); err != nil {
		t.Fatal(err)
	}
	ic.SetReviewer(func(context.Context, int64, string, ReviewInput) (Decision, error) {
		return Decision{Action: "deny", Message: "no"}, nil
	})
	if dec, ok := ic.Judge(t.Context(), "Bash", benignArgs); !ok || dec.Action != "deny" || dec.Message != db.ModelReasonPrefix+" no" {
		t.Fatalf("freeform mode: %+v, %v", dec, ok)
	}
	ic.SetReviewer(nil)
	if dec, ok := ic.Judge(t.Context(), "Bash", benignArgs); ok {
		t.Fatalf("freeform without a reviewer answered %+v", dec)
	}
}

// Log records an explicit decision as an already-decided row of the task.
func TestLogRecordsDecidedRow(t *testing.T) {
	d := targetTestDB(t)
	const task = "log-decided-row"
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, task) })
	const msg = "intercept rule [no nmap] forbids executing this tool"
	New(d).Log(WithTaskContext(t.Context(), task, "tester", nil), 0, Decision{Action: "deny", Message: msg}, "Bash", bashInput("nmap x"), "denied")
	var id int64
	if err := d.QueryRow(`SELECT id FROM intercept_pending WHERE task_id=$1`, task).Scan(&id); err != nil {
		t.Fatal(err)
	}
	detail, err := d.GetInterceptDetail(id)
	if err != nil || detail == nil || detail.Status != "denied" || detail.Reason != msg || detail.ToolName != "Bash" || detail.AgentName != "tester" {
		t.Fatalf("row = %+v, %v", detail, err)
	}
}

// HandleAsk blocks until a decision and settles the row: a human's through
// Decide (a second decision is refused), the timeout policy when nobody
// decides, and a deny when the work ends. Each ask emits one card to the task.
func TestHandleAskOutcomes(t *testing.T) {
	d := targetTestDB(t)
	ic := New(d)
	const task = "handle-ask-outcomes"
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, task) })
	var mu sync.Mutex
	var cards []db.Activity
	emit := func(a db.Activity) {
		mu.Lock()
		cards = append(cards, a)
		mu.Unlock()
	}
	input := bashInput("nmap -p 80 x")
	ask := func(ctx context.Context, dec Decision) <-chan bool {
		out := make(chan bool, 1)
		go func() { out <- ic.HandleAsk(WithTaskContext(ctx, task, "tester", emit), 0, dec, "Bash", input) }()
		return out
	}
	wait := func(ch <-chan bool) bool {
		t.Helper()
		select {
		case v := <-ch:
			return v
		case <-time.After(20 * time.Second):
			t.Fatal("HandleAsk is still waiting")
			return false
		}
	}
	pendingID := func() int64 {
		t.Helper()
		var id int64
		eventually(t, "the ask row", func() bool {
			return d.QueryRow(`SELECT id FROM intercept_pending WHERE task_id=$1 AND status='pending' ORDER BY id DESC LIMIT 1`, task).Scan(&id) == nil
		})
		return id
	}
	status := func(id int64) string {
		t.Helper()
		detail, err := d.GetInterceptDetail(id)
		if err != nil || detail == nil {
			t.Fatalf("row %d: %+v %v", id, detail, err)
		}
		return detail.Status
	}

	ch := ask(t.Context(), Decision{Action: "ask", Message: "approve nmap"})
	id := pendingID()
	eventually(t, "the waiter", func() bool { return waiters(ic, id) == 1 })
	if err := ic.Decide(id, true, "ARTEX", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if !wait(ch) {
		t.Fatal("an approved ask was not granted")
	}
	if err := ic.Decide(id, false, "ARTEX", ""); !errors.Is(err, ErrAlreadyDecided) {
		t.Fatalf("second decision: %v, want ErrAlreadyDecided", err)
	}

	for _, dec := range []Decision{{Action: "ask"}, {Action: "ask", TimeoutEnabled: true, TimeoutSeconds: 60, TimeoutAction: "allow"}} {
		ctx, cancel := context.WithCancel(t.Context())
		ch := ask(ctx, dec)
		id := pendingID()
		cancel()
		if wait(ch) {
			t.Fatalf("an ask whose work ended was granted (%+v)", dec)
		}
		if s := status(id); s != "denied" {
			t.Fatalf("row after the work ended: %s, want denied", s)
		}
	}

	for _, action := range []string{"deny", "allow"} {
		ch := ask(t.Context(), Decision{Action: "ask", TimeoutEnabled: true, TimeoutSeconds: 1, TimeoutAction: action})
		id := pendingID()
		if got := wait(ch); got != (action == "allow") {
			t.Fatalf("timeout %s: granted=%v", action, got)
		}
		if s := status(id); s != "timeout" {
			t.Fatalf("row after the timeout: %s, want timeout", s)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(cards) != 5 || cards[0].Kind != "intercept_request" || !strings.Contains(cards[0].Summary, "tool Bash requests approval") {
		t.Fatalf("cards = %+v, want one intercept_request per ask", cards)
	}
}
