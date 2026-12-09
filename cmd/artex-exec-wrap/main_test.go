//go:build unix

package main

import (
	"errors"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"testing"
	"time"
)

// TestMain lets the test binary act as artex-exec-wrap: wrap(t, args...) re-execs
// it with ARTEX_EXEC_WRAP_HELPER=1 so run() sees real argv and exit codes.
func TestMain(m *testing.M) {
	if os.Getenv("ARTEX_EXEC_WRAP_HELPER") == "1" {
		os.Args = append([]string{"artex-exec-wrap"}, os.Args[1:]...)
		os.Exit(run())
	}
	os.Exit(m.Run())
}

func wrap(t *testing.T, args ...string) (int, string) {
	t.Helper()
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(os.Environ(), "ARTEX_EXEC_WRAP_HELPER=1")
	out, err := cmd.CombinedOutput()
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		t.Fatal(err)
	}
	return cmd.ProcessState.ExitCode(), string(out)
}

func TestRunExitCodes(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want int
	}{
		{"success", []string{"5000", "--", "true"}, 0},
		{"child exit code passes through", []string{"5000", "--", "sh", "-c", "exit 7"}, 7},
		{"missing binary", []string{"5000", "--", "/nonexistent/artex-test-bin"}, 127},
		{"no separator", []string{"5000", "true"}, 2},
		{"no argv", []string{"5000", "--"}, 2},
		{"kill-uid not a number", []string{"--kill-uid", "abc"}, 2},
		{"kill-uid zero", []string{"--kill-uid", "0"}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, out := wrap(t, tc.args...); got != tc.want {
				t.Fatalf("exit=%d want %d, output=%q", got, tc.want, out)
			}
		})
	}
}

func TestRunPassesArgvWithoutShell(t *testing.T) {
	code, out := wrap(t, "5000", "--", "echo", "$HOME", "a;b")
	if code != 0 || out != "$HOME a;b\n" {
		t.Fatalf("exit=%d output=%q, want literal argv", code, out)
	}
}

// The timeout kills the whole process group, so a backgrounded grandchild
// cannot keep the wrapper (and its stdout pipe) alive.
func TestRunTimeoutKillsProcessGroup(t *testing.T) {
	start := time.Now()
	code, out := wrap(t, "200", "--", "sh", "-c", "sleep 30 & wait")
	if code != 124 {
		t.Fatalf("exit=%d want 124, output=%q", code, out)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("timeout took %v; group was not terminated", d)
	}
}

func TestExitCodeFrom(t *testing.T) {
	if got := exitCodeFrom(nil); got != 0 {
		t.Fatalf("nil -> %d", got)
	}
	if got := exitCodeFrom(errors.New("boom")); got != 1 {
		t.Fatalf("plain error -> %d", got)
	}
	err := exec.Command("sh", "-c", "exit 3").Run()
	if got := exitCodeFrom(err); got != 3 {
		t.Fatalf("exit error -> %d", got)
	}
}

func TestFindProcessesByUID(t *testing.T) {
	if runtime.GOOS != "linux" {
		if got := findProcessesByUID(os.Getuid(), os.Getpid()); got != nil {
			t.Fatalf("no /proc, got %v", got)
		}
		t.Skip("/proc scan needs linux")
	}
	child := exec.Command("sleep", "30")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = child.Process.Kill(); _ = child.Wait() })
	self := os.Getpid()
	got := findProcessesByUID(os.Getuid(), self)
	if !slices.Contains(got, child.Process.Pid) {
		t.Fatalf("child %d missing from %v", child.Process.Pid, got)
	}
	if slices.Contains(got, self) || slices.Contains(got, 1) {
		t.Fatalf("self or pid 1 not excluded: %v", got)
	}
	// Only processes owned by the target uid are returned; skip when run as root,
	// since nearly everything is uid 0 then.
	if os.Getuid() != 0 {
		if got := findProcessesByUID(0, self); slices.Contains(got, child.Process.Pid) {
			t.Fatalf("child listed under uid 0: %v", got)
		}
	}
}
