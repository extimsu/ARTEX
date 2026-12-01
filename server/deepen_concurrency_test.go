package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// mockWorkerLLM returns an immediate stop so a claimed worker intent settles fast.
func mockWorkerLLM(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "c_end", "object": "chat.completion", "model": "mock-worker",
			"choices": []map[string]any{{"index": 0, "message": map[string]any{"role": "assistant", "content": "done"}, "finish_reason": "stop"}},
			"usage":   map[string]any{"prompt_tokens": 10, "completion_tokens": 2, "total_tokens": 12},
		})
	}))
}

// deepenFindingOf posts a deepen request for a finding and returns the response.
func deepenFindingOf(t *testing.T, s *Server, findingID int64) (code int, intentID int64, queued bool) {
	t.Helper()
	rreq := httptest.NewRequest(http.MethodPost, "/x",
		strings.NewReader(`{"description":"verify the full exploitation chain and keep reproducible evidence"}`))
	rreq.SetPathValue("id", strconv.FormatInt(findingID, 10))
	rec := httptest.NewRecorder()
	s.deepenFinding(rec, rreq)
	var resp struct {
		IntentID string `json:"intent_id"`
		Queued   bool   `json:"queued"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	id, _ := strconv.ParseInt(resp.IntentID, 10, 64)
	return rec.Code, id, resp.Queued
}

func addFindingToTask(t *testing.T, m *Manager, task *Task) int64 {
	t.Helper()
	fnid, err := task.Store.AddNode(db.KindFinding, map[string]any{"summary": "source"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	fid, err := m.pg.AddFinding(tid, fnid, "test", "source", db.SeverityHigh, "source", "", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	return fid
}

func waitIntentClaimed(t *testing.T, store *db.ExplorationStore, intentID int64, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		node, err := store.GetNode(intentID)
		if err != nil {
			t.Fatal(err)
		}
		if node.State != "open" {
			return // claimed/running/done — a worker picked it up
		}
		if time.Now().After(deadline) {
			t.Fatalf("deepen intent #%d still 'open' after %s — no worker claimed it", intentID, within)
		}
		time.Sleep(150 * time.Millisecond)
	}
}

// Core regression: concurrency ON with every slot held by the task's own running
// subtasks must NOT strand a manual deepen in the FIFO queue. The forced admission
// runs it over the cap, and a worker claims the priority-10 intent immediately.
func TestDeepenRunsOverConcurrencyCap(t *testing.T) {
	skipWithoutDSN(t)
	mockLLM := mockWorkerLLM(t)
	defer mockLLM.Close()

	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	// Concurrency ON, single slot — tighter than default so one holder saturates it.
	// The setting is DB-backed and shared across tests, so restore it afterwards.
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(true, 1); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", m.dir, m.dir)
	t.Cleanup(func() { stopTestServer(t, s, cancel) })

	pid, err := m.pg.SaveProfile(&db.LLMProfile{Name: "mock-cap", Format: "openai", BaseURL: mockLLM.URL + "/v1", Model: "mock-worker", APIKey: "k"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteProfile(pid) })

	// A holder task occupies the only slot (running + live loops) — stands in for #34's subtasks.
	holder, err := m.CreateTaskWithOptions("holder subtask", "Audit example", db.TaskCreateOptions{LLMProfileIDs: []int64{pid}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(holder.ID, DeleteTaskOptions{}) })
	s.engine.Run(ctx, holder)
	if err := m.SetTaskStatus(holder.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if s.runningTaskCount("") < 1 {
		t.Fatalf("precondition: holder must occupy the only slot (running=%d)", s.runningTaskCount(""))
	}

	// The finished parent task whose finding we deepen.
	task, err := m.CreateTaskWithOptions("deepen parent", "Audit example", db.TaskCreateOptions{LLMProfileIDs: []int64{pid}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	fid := addFindingToTask(t, m, task)
	if err := m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}

	code, intentID, queued := deepenFindingOf(t, s, fid)
	if code != http.StatusOK {
		t.Fatalf("deepen status=%d", code)
	}
	if queued {
		t.Fatalf("BUG: manual deepen was queued behind the concurrency cap instead of running")
	}
	waitIntentClaimed(t, task.Store, intentID, 15*time.Second)
}

// A forced deepen must still queue (never hold a slot it cannot use) when the task
// has no runnable LLM — the capacity bypass does not override the LLM guard.
func TestDeepenForcedStillQueuesWithoutLLM(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(true, 1); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", m.dir, m.dir)
	t.Cleanup(func() { stopTestServer(t, s, cancel) })

	// No LLM profile and no global provider → ReadyFor is false.
	task, err := m.CreateTaskWithOptions("deepen no-llm", "Audit example", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	if s.engine.ReadyFor(task) {
		t.Skip("a global LLM provider is configured in this environment; cannot exercise the no-LLM guard")
	}
	fid := addFindingToTask(t, m, task)
	if err := m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}

	code, _, queued := deepenFindingOf(t, s, fid)
	if code != http.StatusOK {
		t.Fatalf("deepen status=%d", code)
	}
	if !queued {
		t.Fatalf("a deepen with no runnable LLM must queue, not take a slot it cannot use")
	}
}

// deriveTaskStatus (the orchestration list_tasks view) must report a queued task
// as "queued", matching resolvedTaskStatus — not fall through to "created".
func TestDeriveTaskStatusReportsQueued(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := newAdmissionTestServer(m, nil)
	s.ctx = ctx

	task, err := m.CreateTaskWithOptions("queued status", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	if err := m.EnqueueTask(task.ID, "resume"); err != nil {
		t.Fatal(err)
	}
	_ = tid
	if got := s.deriveTaskStatus(task); got != "queued" {
		t.Fatalf("deriveTaskStatus for a queued task = %q, want \"queued\"", got)
	}
	if got := s.resolvedTaskStatus(task); got != "queued" {
		t.Fatalf("resolvedTaskStatus for a queued task = %q, want \"queued\" (consistency)", got)
	}
}

// A manual rerun of a blocked intent must also run over the concurrency cap
// instead of starving in the FIFO behind the task's own subtasks.
func TestRerunIntentRunsOverConcurrencyCap(t *testing.T) {
	skipWithoutDSN(t)
	mockLLM := mockWorkerLLM(t)
	defer mockLLM.Close()

	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(true, 1); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", m.dir, m.dir)
	t.Cleanup(func() { stopTestServer(t, s, cancel) })

	pid, err := m.pg.SaveProfile(&db.LLMProfile{Name: "mock-rerun", Format: "openai", BaseURL: mockLLM.URL + "/v1", Model: "mock-worker", APIKey: "k"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteProfile(pid) })

	// Holder occupies the only slot.
	holder, err := m.CreateTaskWithOptions("holder subtask", "Audit example", db.TaskCreateOptions{LLMProfileIDs: []int64{pid}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(holder.ID, DeleteTaskOptions{}) })
	s.engine.Run(ctx, holder)
	if err := m.SetTaskStatus(holder.ID, "running"); err != nil {
		t.Fatal(err)
	}

	// The task with a blocked intent to rerun.
	task, err := m.CreateTaskWithOptions("rerun parent", "Audit example", db.TaskCreateOptions{LLMProfileIDs: []int64{pid}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	iid, err := task.Store.AddIntent(map[string]any{"summary": "rerun me"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.SetIntentState(iid, "blocked"); err != nil {
		t.Fatal(err)
	}
	if err := m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}

	rreq := httptest.NewRequest(http.MethodPost, "/x", nil)
	rreq.SetPathValue("id", task.ID)
	rreq.SetPathValue("iid", strconv.FormatInt(iid, 10))
	rec := httptest.NewRecorder()
	s.rerunIntent(rec, rreq)
	if rec.Code != http.StatusOK {
		t.Fatalf("rerun status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Queued bool `json:"queued"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.Queued {
		t.Fatalf("BUG: manual rerun was queued behind the concurrency cap instead of running")
	}
	waitIntentClaimed(t, task.Store, iid, 15*time.Second)
}
