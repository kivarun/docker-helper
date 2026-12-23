package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func runR7PollerSelftest(t *testing.T, script, stateEnv string) string {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash unavailable")
	}
	ev := t.TempDir()
	st := t.TempDir()
	cmd := exec.Command("bash", script)
	cmd.Env = append(os.Environ(),
		"R7_POLLER_SELFTEST=1",
		"R7_EVIDENCE_DIR="+ev,
		stateEnv+"="+st,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s poller self-test failed: %v\n%s", script, err, out)
	}
	if strings.Contains(string(out), "ignored null byte") {
		t.Fatalf("%s poller self-test emitted NUL-byte warnings:\n%s", script, out)
	}
	return string(out)
}

func TestF12P18PollerSelftest(t *testing.T) {
	out := runR7PollerSelftest(t, "scripts/release-2.4-f12p18-guest.sh", "F12P18_STATE_DIR")
	if !strings.Contains(out, "P18-POLLER-SELFTEST=PASS") {
		t.Fatalf("P18 poller self-test output: %q", out)
	}
}

func TestF12P19PollerSelftest(t *testing.T) {
	out := runR7PollerSelftest(t, "scripts/release-2.4-f12p19a-guest.sh", "F12P19A_STATE_DIR")
	if !strings.Contains(out, "P18-POLLER-SELFTEST=PASS") {
		t.Fatalf("P19a poller self-test output: %q", out)
	}
	out = runR7PollerSelftest(t, "scripts/release-2.4-f12p19c-guest.sh", "F12P19C_STATE_DIR")
	if !strings.Contains(out, "P18-POLLER-SELFTEST=PASS") ||
		!strings.Contains(out, "P19C-CONFIG-POLLER-SELFTEST=PASS") {
		t.Fatalf("P19c poller self-test output: %q", out)
	}
}

func waitProcessGone(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		err := syscall.Kill(pid, 0)
		if errors.Is(err, syscall.ESRCH) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("poller pid %d survived its owning script", pid)
}

func TestF12P18PollerInterruptCleanup(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash unavailable")
	}
	for _, mode := range []string{"exit", "signal"} {
		t.Run(mode, func(t *testing.T) {
			ev := t.TempDir()
			st := t.TempDir()
			pidfile := filepath.Join(t.TempDir(), "poller.pid")
			cmd := exec.Command("bash", "scripts/release-2.4-f12p18-guest.sh")
			env := append(os.Environ(),
				"R7_POLLER_INTERRUPT_SELFTEST=1",
				"R7_POLLER_PIDFILE="+pidfile,
				"R7_EVIDENCE_DIR="+ev,
				"F12P18_STATE_DIR="+st,
			)
			if mode == "exit" {
				env = append(env, "R7_POLLER_EXIT_NOW=1")
			}
			cmd.Env = env
			var out bytes.Buffer
			cmd.Stdout = &out
			cmd.Stderr = &out
			if err := cmd.Start(); err != nil {
				t.Fatalf("start guest script: %v", err)
			}
			var raw []byte
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				raw, _ = os.ReadFile(pidfile)
				if strings.TrimSpace(string(raw)) != "" {
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			pidText := strings.TrimSpace(string(raw))
			if pidText == "" {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				t.Fatalf("poller pidfile was not written\n%s", out.String())
			}
			var pid int
			if _, err := fmt.Sscanf(pidText, "%d", &pid); err != nil {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				t.Fatalf("parse poller pid %q: %v", pidText, err)
			}
			if mode == "signal" {
				if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
					t.Fatalf("signal guest script: %v", err)
				}
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				_ = cmd.Process.Kill()
				t.Fatalf("guest script did not terminate\n%s", out.String())
			}
			waitProcessGone(t, pid)
			entries, err := os.ReadDir(filepath.Join(st, "r7-poller-pids"))
			if err == nil && len(entries) != 0 {
				t.Fatalf("poller registry survived cleanup: %v", entries)
			}
		})
	}
}

func TestR7PollerWiring(t *testing.T) {
	scripts := []string{
		"scripts/release-2.4-f12p18-guest.sh",
		"scripts/release-2.4-f12p19a-guest.sh",
		"scripts/release-2.4-f12p19c-guest.sh",
	}
	for _, name := range scripts {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		s := string(data)
		for _, want := range []string{
			"P18_PROC_ROOT=",
			"P18_BUILDER_CGROUP_ROOT=",
			"p18_read_proc_attr()",
			"p18_read_proc_cmdline()",
			"p18_proc_starttime_var()",
			"p18_collect_candidate_pids()",
			"p18_poller_registry_add()",
			"p18_poller_stop_pid()",
			"P18_LABEL_PID",
			"P18_INTEGRITY_PID",
			"P18_MOUNTINFO_PID",
			"p18_poller_registry_add \"$P18_ATTR_PID\"",
		} {
			if !strings.Contains(s, want) {
				t.Errorf("%s is missing %q", name, want)
			}
		}
		for _, bad := range []string{
			`cat "$PD/attr/current"`,
			`cat "/proc/$PAIR_PID_A/attr/current"`,
			`for PD in /proc/[0-9]*`,
			`for pd in /proc/[0-9]*`,
			`kill "$lp" "$ip" "$mp"`,
		} {
			if strings.Contains(s, bad) {
				t.Errorf("%s still contains inefficient pattern %q", name, bad)
			}
		}
	}
	p19c, err := os.ReadFile("scripts/release-2.4-f12p19c-guest.sh")
	if err != nil {
		t.Fatalf("read P19c: %v", err)
	}
	for _, want := range []string{
		"p19c_config_poller_start()",
		"p19c_config_poller_stop()",
		"P19C_CONFIG_PID",
		"p18_collect_candidate_pids pids",
	} {
		if !strings.Contains(string(p19c), want) {
			t.Errorf("P19c script is missing %q", want)
		}
	}
}
