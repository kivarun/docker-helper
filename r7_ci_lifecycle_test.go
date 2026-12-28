package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func runLifecycleBash(t *testing.T, script string, env ...string) (string, string) {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash unavailable")
	}
	cmd := exec.Command("bash", "-c", script)
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("bash lifecycle command failed: %v\n%s", err, out)
	}
	return string(out), ""
}

func parseLifecycleStatus(t *testing.T, path string) map[string]string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read status %s: %v", path, err)
	}
	fields := strings.Fields(string(raw))
	got := make(map[string]string, len(fields))
	for _, field := range fields {
		k, v, ok := strings.Cut(field, "=")
		if !ok {
			t.Fatalf("malformed status field %q in %s", field, path)
		}
		got[k] = v
	}
	return got
}

func TestR7PollerTerminationSelftests(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash unavailable")
	}
	cases := []struct {
		name     string
		script   string
		stateEnv string
	}{
		{"p18", "scripts/release-2.4-f12p18-guest.sh", "F12P18_STATE_DIR"},
		{"p19a", "scripts/release-2.4-f12p19a-guest.sh", "F12P19A_STATE_DIR"},
		{"p19c", "scripts/release-2.4-f12p19c-guest.sh", "F12P19C_STATE_DIR"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ev := t.TempDir()
			st := t.TempDir()
			cmd := exec.Command("bash", tc.script)
			cmd.Env = append(os.Environ(),
				"R7_POLLER_TERMINATION_SELFTEST=1",
				"R7_EVIDENCE_DIR="+ev,
				tc.stateEnv+"="+st,
			)
			outBytes, err := cmd.CombinedOutput()
			out := string(outBytes)
			if err != nil {
				t.Fatalf("%s termination self-test failed: %v\n%s", tc.script, err, out)
			}
			for _, token := range []string{
				"P18-TERM-CASE normal=PASS",
				"P18-TERM-CASE term_resistant=PASS",
				"P18-TERM-CASE descendant=PASS",
				"P18-TERM-CASE stale_identity=PASS",
				"P18-POLLER-TERMINATION-SELFTEST=PASS",
				"type=observer-start",
				"type=observer-stop ",
				"type=cleanup-start",
				"type=cleanup-end",
			} {
				if !strings.Contains(out, token) {
					t.Fatalf("%s output lacks %q:\n%s", tc.script, token, out)
				}
			}
			if strings.Contains(out, "R7-OBSERVER-TIMEOUT") {
				t.Fatalf("%s termination self-test emitted a timeout marker:\n%s", tc.script, out)
			}
			re := regexp.MustCompile(`P18-POLLER-TERMINATION-SELFTEST=PASS normal_ms=([0-9]+) term_resistant_ms=([0-9]+) descendant_ms=([0-9]+)`)
			m := re.FindStringSubmatch(out)
			if m == nil {
				t.Fatalf("%s termination self-test lacks measured durations:\n%s", tc.script, out)
			}
			for i, label := range []string{"normal", "term_resistant", "descendant"} {
				ms, err := strconv.Atoi(m[i+1])
				if err != nil || ms > 5000 {
					t.Fatalf("%s %s termination duration=%q ms is not bounded (err=%v):\n%s",
						tc.script, label, m[i+1], err, out)
				}
			}
		})
	}
}

func TestR7DiagRetryPolicyLifecycleOutcomes(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash unavailable")
	}
	cases := []struct {
		name      string
		verdict   string
		attempt   int
		attempts  int
		lifecycle string
		want      string
	}{
		{"guest-timeout-cannot-accept-pass-or-retry", "R7-F12P19C-VERDICT=PASS", 1, 8, "guest-timeout", "terminate-guest-timeout"},
		{"stream-failure-terminates", "R7-F12P19C-VERDICT=PASS", 1, 8, "stream-failure", "terminate-stream-failure"},
		{"evidence-timeout-terminates", "", 1, 8, "evidence-timeout", "terminate-evidence-timeout"},
		{"evidence-failure-terminates", "", 1, 8, "evidence-failure", "terminate-evidence-failure"},
		{"cleanup-timeout-terminates", "R7-F12P19C-VERDICT=PASS", 1, 8, "cleanup-timeout", "terminate-cleanup-timeout"},
		{"cleanup-failure-terminates", "", 1, 8, "cleanup-failure", "terminate-cleanup-failure"},
		{"expected-restore-reboot-retries-infra", "", 1, 8, "expected-ref-restore-reboot", "retry-infra"},
		{"expected-restore-reboot-exhausts-budget", "", 8, 8, "expected-ref-restore-reboot", "fail-no-verdict"},
		{"guest-transport-retries-infra", "", 1, 8, "guest-transport-failure", "retry-infra"},
		{"guest-transport-exhausts-budget", "", 8, 8, "guest-transport-failure", "fail-transport"},
		{"evidence-transport-retries-infra", "", 1, 8, "evidence-transport-failure", "retry-infra"},
		{"unknown-lifecycle-terminates", "", 1, 8, "weird-state", "terminate-lifecycle-failure"},
		{"ok-lifecycle-keeps-pass", "R7-F12P19C-VERDICT=PASS", 1, 8, "ok", "complete"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command("bash", "-c",
				`source scripts/release-2.4-r7-diag-retry-policy.sh; r7_diag_retry_decision "$1" "$2" "$3" "" "$4"`,
				"--", tc.verdict, strconv.Itoa(tc.attempt), strconv.Itoa(tc.attempts), tc.lifecycle)
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("lifecycle retry policy failed: %v", err)
			}
			if got := strings.TrimSpace(string(out)); got != tc.want {
				t.Fatalf("lifecycle=%q verdict=%q: got %q, want %q", tc.lifecycle, tc.verdict, got, tc.want)
			}
		})
	}
}

func TestR7DiagBoundedStreamLifecycle(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash unavailable")
	}
	if _, err := exec.LookPath("setsid"); err != nil {
		t.Skip("setsid unavailable")
	}

	t.Run("normal-status-redaction-and-complete-log", func(t *testing.T) {
		dir := t.TempDir()
		logPath := filepath.Join(dir, "guest.log")
		statusPath := filepath.Join(dir, "status")
		script := fmt.Sprintf(`source scripts/release-2.4-r7-diag-bounded.sh
r7_bounded_stream 5 %q "" %q bash -c 'echo first-line; echo dht_SECRETMARK123; echo last-line; exit 7'`,
			logPath, statusPath)
		out, _ := runLifecycleBash(t, script)
		if !strings.Contains(out, "first-line") || !strings.Contains(out, "last-line") || !strings.Contains(out, "[REDACTED]") {
			t.Fatalf("streamed console output incomplete or unredacted:\n%s", out)
		}
		if strings.Contains(out, "dht_SECRETMARK123") {
			t.Fatalf("streamed console leaked a secret marker:\n%s", out)
		}
		logBytes, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatalf("read streamed log: %v", err)
		}
		logText := string(logBytes)
		if !strings.Contains(logText, "first-line") || !strings.Contains(logText, "last-line") || !strings.Contains(logText, "[REDACTED]") {
			t.Fatalf("complete log missing streamed lines or redaction:\n%s", logText)
		}
		if strings.Contains(logText, "dht_SECRETMARK123") {
			t.Fatalf("complete log leaked a secret marker:\n%s", logText)
		}
		status := parseLifecycleStatus(t, statusPath)
		if status["outcome"] != "normal" || status["rc"] != "7" || status["timeout"] != "0" {
			t.Fatalf("unexpected normal stream status: %v", status)
		}
	})

	t.Run("timeout-bounds-descendant-descriptors-and-preserves-partial-log", func(t *testing.T) {
		dir := t.TempDir()
		logPath := filepath.Join(dir, "guest.log")
		statusPath := filepath.Join(dir, "status")
		childPath := filepath.Join(dir, "child.pid")
		script := fmt.Sprintf(`source scripts/release-2.4-r7-diag-bounded.sh
export CHILD_FILE=%q
R7_BOUNDED_KILL_AFTER_SECONDS=1
r7_bounded_stream 1 %q "" %q bash -c 'echo dht_LEAKMARK999; echo partial-line; (trap "" TERM; exec sleep 30) & echo $! > "$CHILD_FILE"; wait'`,
			childPath, logPath, statusPath)
		start := time.Now()
		out, _ := runLifecycleBash(t, script)
		elapsed := time.Since(start)
		if elapsed > 8*time.Second {
			t.Fatalf("bounded stream timeout took %s (expected bounded by timeout+grace)", elapsed)
		}
		if strings.Contains(out, "dht_LEAKMARK999") || !strings.Contains(out, "[REDACTED]") || !strings.Contains(out, "partial-line") {
			t.Fatalf("timeout stream output missing partial/redacted lines:\n%s", out)
		}
		logBytes, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatalf("read partial streamed log: %v", err)
		}
		if strings.Contains(string(logBytes), "dht_LEAKMARK999") || !strings.Contains(string(logBytes), "partial-line") {
			t.Fatalf("partial log missing redacted partial output:\n%s", logBytes)
		}
		status := parseLifecycleStatus(t, statusPath)
		if status["outcome"] != "timeout" || status["timeout"] != "1" {
			t.Fatalf("unexpected timeout stream status: %v", status)
		}
		childBytes, err := os.ReadFile(childPath)
		if err != nil {
			t.Fatalf("read descendant pid: %v", err)
		}
		childPID, err := strconv.Atoi(strings.TrimSpace(string(childBytes)))
		if err != nil {
			t.Fatalf("parse descendant pid %q: %v", string(childBytes), err)
		}
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if err := syscall.Kill(childPID, 0); errors.Is(err, syscall.ESRCH) {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if err := syscall.Kill(childPID, 0); !errors.Is(err, syscall.ESRCH) {
			_ = syscall.Kill(childPID, syscall.SIGKILL)
			t.Fatalf("descendant pid %d survived bounded stream timeout (kill error=%v)", childPID, err)
		}
	})

	t.Run("stream-filter-failure-is-distinct", func(t *testing.T) {
		dir := t.TempDir()
		binDir := filepath.Join(dir, "bin")
		if err := os.Mkdir(binDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(binDir, "awk"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		logPath := filepath.Join(dir, "guest.log")
		statusPath := filepath.Join(dir, "status")
		script := fmt.Sprintf(`source scripts/release-2.4-r7-diag-bounded.sh
r7_bounded_stream 5 %q "" %q bash -c 'echo hello; exit 0'`, logPath, statusPath)
		out, _ := runLifecycleBash(t, script, "PATH="+binDir+":"+os.Getenv("PATH"))
		_ = out
		status := parseLifecycleStatus(t, statusPath)
		if status["outcome"] != "stream-failure" {
			t.Fatalf("filter failure was not classified as stream-failure: %v", status)
		}
	})

	t.Run("capture-timeout-preserves-partial-output", func(t *testing.T) {
		dir := t.TempDir()
		outPath := filepath.Join(dir, "out")
		errPath := filepath.Join(dir, "err")
		statusPath := filepath.Join(dir, "status")
		script := fmt.Sprintf(`source scripts/release-2.4-r7-diag-bounded.sh
R7_BOUNDED_KILL_AFTER_SECONDS=1
r7_bounded_capture 1 %q %q "" %q bash -c 'echo out-partial; echo err-partial >&2; sleep 10'`,
			outPath, errPath, statusPath)
		start := time.Now()
		runLifecycleBash(t, script)
		if elapsed := time.Since(start); elapsed > 8*time.Second {
			t.Fatalf("bounded capture timeout took %s", elapsed)
		}
		status := parseLifecycleStatus(t, statusPath)
		if status["outcome"] != "timeout" || status["timeout"] != "1" {
			t.Fatalf("unexpected capture timeout status: %v", status)
		}
		outBytes, _ := os.ReadFile(outPath)
		errBytes, _ := os.ReadFile(errPath)
		if !strings.Contains(string(outBytes), "out-partial") || !strings.Contains(string(errBytes), "err-partial") {
			t.Fatalf("partial capture output lost: out=%q err=%q", outBytes, errBytes)
		}
	})

	t.Run("capture-normal-exit-status-and-output", func(t *testing.T) {
		dir := t.TempDir()
		outPath := filepath.Join(dir, "out")
		errPath := filepath.Join(dir, "err")
		statusPath := filepath.Join(dir, "status")
		script := fmt.Sprintf(`source scripts/release-2.4-r7-diag-bounded.sh
r7_bounded_capture 5 %q %q "" %q bash -c 'echo out-ok; echo err-ok >&2; exit 3'`,
			outPath, errPath, statusPath)
		runLifecycleBash(t, script)
		status := parseLifecycleStatus(t, statusPath)
		if status["outcome"] != "normal" || status["rc"] != "3" || status["timeout"] != "0" {
			t.Fatalf("unexpected capture normal status: %v", status)
		}
		outBytes, _ := os.ReadFile(outPath)
		errBytes, _ := os.ReadFile(errPath)
		if !strings.Contains(string(outBytes), "out-ok") || !strings.Contains(string(errBytes), "err-ok") {
			t.Fatalf("capture output lost: out=%q err=%q", outBytes, errBytes)
		}
	})
}

func TestR7DiagBoundedStreamLiveOutput(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash unavailable")
	}
	if _, err := exec.LookPath("setsid"); err != nil {
		t.Skip("setsid unavailable")
	}
	dir := t.TempDir()
	logPath := filepath.Join(dir, "guest.log")
	statusPath := filepath.Join(dir, "status")
	readyPath := filepath.Join(dir, "ready")
	releasePath := filepath.Join(dir, "release")
	script := fmt.Sprintf(`source scripts/release-2.4-r7-diag-bounded.sh
export LIVE_READY=%q
export LIVE_RELEASE=%q
r7_bounded_stream 20 %q "" %q bash -c 'echo "live-first dht_LIVEMARK777"; : > "$LIVE_READY"; while [ ! -e "$LIVE_RELEASE" ]; do sleep 0.05; done; echo live-second'`,
		readyPath, releasePath, logPath, statusPath)
	cmd := exec.Command("bash", "-c", script)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	lines := make(chan string, 8)
	go func() {
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			lines <- scanner.Text()
		}
		close(lines)
	}()
	var first string
	select {
	case first = <-lines:
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatalf("live output did not arrive before command completion; stderr=%q", stderr.String())
	}
	if !strings.Contains(first, "live-first") || !strings.Contains(first, "[REDACTED]") || strings.Contains(first, "dht_LIVEMARK777") {
		_ = cmd.Process.Kill()
		t.Fatalf("first live line was not streamed/redacted: %q", first)
	}
	if _, err := os.Stat(readyPath); err != nil {
		_ = cmd.Process.Kill()
		t.Fatalf("first live line arrived before command reached its ready gate: %v", err)
	}
	if err := os.WriteFile(releasePath, []byte("go\n"), 0o600); err != nil {
		_ = cmd.Process.Kill()
		t.Fatal(err)
	}
	second := ""
	select {
	case second = <-lines:
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatalf("second live line did not arrive after release; stderr=%q", stderr.String())
	}
	if !strings.Contains(second, "live-second") {
		_ = cmd.Process.Kill()
		t.Fatalf("second live line: %q", second)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("live stream command failed: %v stderr=%s", err, stderr.String())
	}
	status := parseLifecycleStatus(t, statusPath)
	if status["outcome"] != "normal" || status["rc"] != "0" {
		t.Fatalf("unexpected live stream status: %v", status)
	}
}

func TestR7DiagVmCleanupBoundedAndSshArgv(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash unavailable")
	}
	dir := t.TempDir()
	work := filepath.Join(dir, "vm")
	statusPath := filepath.Join(dir, "cleanup.status")
	script := fmt.Sprintf(`source scripts/uat-vm-tumbleweed.sh
set -euo pipefail
VM_WORKDIR=%q
mkdir -p "$VM_WORKDIR"
VM_CLEANUP_TIMEOUT_SECONDS=1
VM_CLEANUP_STATUS_FILE=%q
VM_KEEP=
bash -c 'trap "" TERM; while :; do sleep 0.2; done' &
pid=$!
echo "$pid" > "$VM_WORKDIR/qemu.pid"
start=$(date +%%s%%3N)
vm_cleanup
rc=$?
end=$(date +%%s%%3N)
printf 'cleanup_rc=%%s duration_ms=%%s pid=%%s\n' "$rc" "$((end-start))" "$pid"
if [ -d "$VM_WORKDIR" ]; then echo workdir_left; fi
if kill -0 "$pid" 2>/dev/null; then echo pid_alive; else echo pid_dead; fi
VM_SSH_OPTS=(-o TestOption=yes)
VM_SSH_PORT=2222
VM_USER=opc
argv=()
vm_ssh_argv argv echo hi
printf 'ssh_argv=%%s\n' "${argv[*]}"
ssh() { printf 'ssh_call=%%s\n' "$*"; }
vm_ssh remote-command
`, work, statusPath)
	start := time.Now()
	out, _ := runLifecycleBash(t, script)
	if elapsed := time.Since(start); elapsed > 6*time.Second {
		t.Fatalf("bounded VM cleanup took %s", elapsed)
	}
	if strings.Contains(out, "workdir_left") || strings.Contains(out, "pid_alive") {
		t.Fatalf("VM cleanup did not remove workdir or bounded kill qemu:\n%s", out)
	}
	if strings.Contains(out, "circular name reference") {
		t.Fatalf("vm_ssh emitted a circular nameref warning:\n%s", out)
	}
	if !strings.Contains(out, "ssh_call=-o TestOption=yes -p 2222 opc@127.0.0.1 remote-command") {
		t.Fatalf("vm_ssh did not produce expected ssh invocation:\n%s", out)
	}
	if strings.Contains(out, "ssh_argv=") == false || !strings.Contains(out, "ssh -o TestOption=yes -p 2222 opc@127.0.0.1 echo hi") {
		t.Fatalf("vm_ssh_argv did not produce expected ssh argv:\n%s", out)
	}
	status := parseLifecycleStatus(t, statusPath)
	if status["cleanup_outcome"] != "ok" || status["timeout"] != "0" {
		t.Fatalf("unexpected VM cleanup status: %v", status)
	}
}

func TestR7DiagDeadlineHierarchy(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash unavailable")
	}
	for _, tc := range []struct {
		name      string
		remaining int
		reserve   int
		cap       int
		min       int
		want      string
	}{
		{"guest-capped-at-configured-attempt", 6700, 540, 4200, 300, "4200"},
		{"remaining-deadline-caps-guest", 1000, 540, 4200, 300, "460"},
		{"retry-budget-caps-guest", 3000, 540, 900, 300, "900"},
		{"insufficient-budget-fails-closed", 800, 540, 4200, 300, "FAIL"},
		{"retry-cap-below-minimum-fails-closed", 3000, 540, 200, 300, "FAIL"},
		{"restore-continuation-reserves-retry-and-keeps-experiment-cap", 6300, 1740, 4200, 300, "4200"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			script := fmt.Sprintf(`source scripts/release-2.4-r7-diag-bounded.sh
if out="$(r7_bounded_attempt_timeout %d %d %d %d)"; then printf '%%s\n' "$out"; else echo FAIL; fi`,
				tc.remaining, tc.reserve, tc.cap, tc.min)
			out, _ := runLifecycleBash(t, script)
			if got := strings.TrimSpace(out); got != tc.want {
				t.Fatalf("budget result: got %q, want %q", got, tc.want)
			}
		})
	}
	orchRaw, err := os.ReadFile("scripts/release-2.4-r7-diag-tw-selinux-vm.sh")
	if err != nil {
		t.Fatal(err)
	}
	orch := string(orchRaw)
	defaults := map[string]int{}
	for _, key := range []string{
		"R7_WORKFLOW_TIMEOUT_SECONDS",
		"R7_WORKFLOW_POST_RESERVE_SECONDS",
		"R7_PROVISIONING_RESERVE_SECONDS",
		"R7_REF_RESTORE_TIMEOUT_SECONDS",
		"R7_GUEST_TIMEOUT_SECONDS",
		"R7_RETRY_BUDGET_SECONDS",
		"R7_EVIDENCE_TIMEOUT_SECONDS",
		"R7_CLEANUP_TIMEOUT_SECONDS",
		"R7_DEADLINE_SAFETY_SECONDS",
	} {
		re := regexp.MustCompile(key + `="\$\{` + key + `:-([0-9]+)\}"`)
		m := re.FindStringSubmatch(orch)
		if m == nil {
			t.Fatalf("could not find configured default for %s", key)
		}
		v, err := strconv.Atoi(m[1])
		if err != nil {
			t.Fatalf("parse %s default %q: %v", key, m[1], err)
		}
		defaults[key] = v
	}
	total := defaults["R7_WORKFLOW_POST_RESERVE_SECONDS"] +
		defaults["R7_PROVISIONING_RESERVE_SECONDS"] +
		defaults["R7_REF_RESTORE_TIMEOUT_SECONDS"] +
		defaults["R7_GUEST_TIMEOUT_SECONDS"] +
		defaults["R7_RETRY_BUDGET_SECONDS"] +
		defaults["R7_EVIDENCE_TIMEOUT_SECONDS"] +
		2*defaults["R7_CLEANUP_TIMEOUT_SECONDS"] +
		defaults["R7_DEADLINE_SAFETY_SECONDS"]
	if total != defaults["R7_WORKFLOW_TIMEOUT_SECONDS"] {
		t.Fatalf("deadline hierarchy must equal workflow budget: total=%d workflow=%d", total, defaults["R7_WORKFLOW_TIMEOUT_SECONDS"])
	}
	if defaults["R7_GUEST_TIMEOUT_SECONDS"] >= defaults["R7_WORKFLOW_TIMEOUT_SECONDS"] {
		t.Fatalf("guest deadline %d must be below workflow deadline %d",
			defaults["R7_GUEST_TIMEOUT_SECONDS"], defaults["R7_WORKFLOW_TIMEOUT_SECONDS"])
	}
	if !strings.Contains(orch, `log "attempt $attempt configured deadline: guest=${R7_ATTEMPT_TIMEOUT_SECONDS}s evidence=${R7_EVIDENCE_TIMEOUT_SECONDS}s cleanup=${R7_CLEANUP_TIMEOUT_SECONDS}s (ref_restore_continuation=${R7_REF_RESTORE_REBOOT_PENDING:-0})"`) {
		t.Fatal("orchestrator does not record the configured attempt deadline")
	}
	wfRaw, err := os.ReadFile(".github/workflows/release-2.4-r7-diag.yml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(wfRaw), "timeout-minutes: 20") {
		t.Fatal("workflow job timeout is not 20 minutes (1200s)")
	}
	if defaults["R7_WORKFLOW_TIMEOUT_SECONDS"] != 1200 {
		t.Fatalf("workflow deadline %d does not match 20-minute CI limit", defaults["R7_WORKFLOW_TIMEOUT_SECONDS"])
	}
}

func TestR7RefPreflightWiring(t *testing.T) {
	guestRaw, err := os.ReadFile("scripts/release-2.4-refpreflight-guest.sh")
	if err != nil {
		t.Fatal(err)
	}
	guest := string(guestRaw)
	for _, want := range []string{
		"reference.repo.repomd.sha256",
		"kernel-default=7.3.9-1.1",
		"kernel-default-base=7.3.9-1.1.37.6",
		"/boot/vmlinuz-",
		"systemctl reboot",
		"boot-id-before",
		"identity_diff",
		"policy_sha",
		"getenforce",
		"R7-REF-PREFLIGHT-VERDICT=PASS",
		"new_candidate_rpm_sha256",
		"R7-REF-RESTORE-REBOOT=requested",
		"R7-REF-RESTORE-REBOOT=completed",
		"R7_REF_OPT_PREFLIGHT",
		"run_reference_opt_preflight",
		"opt-operation-timings.tsv",
		"opt-equivalence.txt",
		"p19c_opt_composition_init",
		"p19c_opt_check_experiment_deadline",
		"p19c_opt_engine_results_assertions",
		"p19c_opt_engine_compare_results",
		"p19c_opt_restore_and_verify",
		"p19c_opt_emergency_exit",
		"closure_exact_batch_load",
		"accepted_exact_composition_identity=PASS",
		"closure_withdraw_c20",
		"accepted_withdrawal_policy",
		"closure_readd_c20",
		"closure_exact_direct_vs_readded",
		"closure_full_composition_restoration=PASS",
		"closure_final_batch_remove",
		"closure_base_vs_final_full",
		"closure_pure_policy_restoration=PASS",
		"p19c_opt_cli_withdraw_assert",
		"opt-budget.txt",
		"R7-REF-OPT-RESTORATION",
		"R7-REF-OPT-RESTORATION=UNRESOLVED",
		"original_failure=",
		"restoration_status=",
		"p19c_opt_module_listed",
		"REFOPT-MODULE-LIST-SELFTEST=PASS",
		"restoration_window_s=",
		"R7_REF_OPT_RESTORATION_RESERVE_SECONDS:-150",
		"R7_REF_OPT_SAFETY_SECONDS:-20",
		"setools-policy-metadata",
	} {
		if !strings.Contains(guest, want) {
			t.Fatalf("refpreflight guest lacks %q", want)
		}
	}
	if strings.Contains(guest, "p19c_phase_c") || strings.Contains(guest, "docker-helper build ") {
		t.Fatal("refpreflight guest must not contain the full P19c experiment")
	}
	closureStart := strings.Index(guest, "run_reference_opt_preflight() {")
	closureEnd := strings.Index(guest[closureStart:], "\np19c_opt_module_list_selftest() {")
	if closureStart < 0 || closureEnd < 0 {
		t.Fatal("could not isolate focused withdrawal-closure flow")
	}
	closureFlow := guest[closureStart : closureStart+closureEnd]
	for _, forbidden := range []string{
		"p19c_opt_engine_",
		"exact_seq_load",
		"p19c_opt_withdraw_queries",
		"sequential construction",
	} {
		if strings.Contains(closureFlow, forbidden) {
			t.Fatalf("focused withdrawal-closure flow repeats accepted benchmark/engine step %q", forbidden)
		}
	}
	for _, bad := range []string{
		"p19c_opt_prepare_modules",
		"p19c_opt_decl_queries",
		"p19c_opt_validate_decl_queries",
		"decl_seq_load",
		"opt_txn_base",
		"semodule -n -X 400",
	} {
		if strings.Contains(guest, bad) {
			t.Fatalf("refpreflight guest repeats completed declaration-only experiment %q", bad)
		}
	}
	p19cRaw, err := os.ReadFile("scripts/release-2.4-f12p19c-guest.sh")
	if err != nil {
		t.Fatal(err)
	}
	p19c := string(p19cRaw)
	for _, want := range []string{
		"p19c_ref_restore_environment()",
		"p19c_ref_verify_pre_diagnostic()",
		"p19c_ref_persist_and_reboot()",
		"R7-REF-RESTORE-REBOOT=requested",
		"R7-REF-RESTORE-REBOOT=completed",
		"p19c_ref_restore_environment\nheal_marks",
		"persisted-guest.sh",
		"p19c-dontaudit-released",
	} {
		if !strings.Contains(p19c, want) {
			t.Fatalf("P19c guest lacks reference restoration wiring %q", want)
		}
	}
	if strings.Contains(p19c, `  unload_all_diag
  sleep 1
  base=`) {
		t.Fatal("P19c normalize still has the measured fixed sleep")
	}
	orchRaw, err := os.ReadFile("scripts/release-2.4-r7-diag-tw-selinux-vm.sh")
	if err != nil {
		t.Fatal(err)
	}
	orch := string(orchRaw)
	for _, want := range []string{
		"refpreflight) GUEST_SCRIPT='release-2.4-refpreflight-guest.sh' ;;",
		"refopt) GUEST_SCRIPT='release-2.4-refpreflight-guest.sh' ;;",
		`[ "$R7_MODE" = "refpreflight" ]`,
		`[ "$R7_MODE" = "refopt" ]`,
		`export R7_REF_OPT_PREFLIGHT=`,
		`release-2.4-f12p19c-guest.sh`,
		`p19c-composition-owner.sh`,
		`release-2.4-refopt-query-engine.py`,
		`refopt-query-engine.py`,
		`R7_REF_OPT_OUTER_TIMEOUT_SECONDS`,
		`R7-REF-PREFLIGHT-VERDICT=`,
	} {
		if !strings.Contains(orch, want) {
			t.Fatalf("orchestrator lacks refpreflight wiring %q", want)
		}
	}
	wfRaw, err := os.ReadFile(".github/workflows/release-2.4-r7-diag.yml")
	if err != nil {
		t.Fatal(err)
	}
	wf := string(wfRaw)
	for _, want := range []string{
		"inputs.mode == 'f12p19c' || inputs.mode == 'f12p19c-qualify' || inputs.mode == 'refpreflight' || inputs.mode == 'refopt'",
		"inputs.mode != 'refpreflight' && inputs.mode != 'refopt'",
		"refpreflight = reference-environment preflight validation ONLY",
		"refopt = bounded reference-environment policy-management optimization preflight ONLY",
	} {
		if !strings.Contains(wf, want) {
			t.Fatalf("workflow lacks refpreflight wiring %q", want)
		}
	}
}

func TestR7DiagLifecycleWiring(t *testing.T) {
	guestScripts := []string{
		"scripts/release-2.4-f12p18-guest.sh",
		"scripts/release-2.4-f12p19a-guest.sh",
		"scripts/release-2.4-f12p19c-guest.sh",
	}
	for _, name := range guestScripts {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		s := string(raw)
		for _, want := range []string{
			"p18_poller_stop_pid()",
			"p18_collect_tree_identities()",
			"R7_POLLER_STOP_GRACE_MS",
			"R7_POLLER_KILL_GRACE_MS",
			"kill -TERM",
			"kill -KILL",
			"R7-OBSERVER-TIMEOUT",
			"type=%s %s\\n", // boundary emitter remains present
			"phase-start",
			"phase-end",
			"build-arm-start",
			"build-arm-end",
			"cleanup-start",
			"cleanup-end",
		} {
			if !strings.Contains(s, want) {
				t.Fatalf("%s lacks lifecycle wiring %q", name, want)
			}
		}
		if strings.Contains(s, "kill \"$__pid\"; wait \"$__pid\"") || strings.Contains(s, "kill \"$pid\"; wait \"$pid\"") {
			t.Fatalf("%s still contains the blocking stop sequence", name)
		}
	}
	orchestratorRaw, err := os.ReadFile("scripts/release-2.4-r7-diag-tw-selinux-vm.sh")
	if err != nil {
		t.Fatal(err)
	}
	orchestrator := string(orchestratorRaw)
	for _, want := range []string{
		"release-2.4-r7-diag-bounded.sh",
		"R7_GUEST_TIMEOUT_SECONDS",
		"R7_EVIDENCE_TIMEOUT_SECONDS",
		"R7_CLEANUP_TIMEOUT_SECONDS",
		"VM_CLEANUP_STATUS_FILE",
		"vm_ssh_argv guest_ssh",
		"r7_bounded_stream \"$R7_ATTEMPT_TIMEOUT_SECONDS\"",
		"r7_diag_prepare_attempt_timeout()",
		"R7_WORKFLOW_DEADLINE_MS",
		"R7_RETRY_SPENT_MS",
		"r7_bounded_capture \"$R7_EVIDENCE_TIMEOUT_SECONDS\"",
		"LIFECYCLE_OUTCOME",
		"LIFECYCLE_FAILURE",
		"lifecycle-attempt$attempt.txt",
		"R7_TRANSPORT_QUIESCE_SECONDS",
		"R7_TRANSPORT_VERIFY_TIMEOUT_SECONDS",
		"r7_wait_previous_guest_inactive()",
		"guest-invocation.pid",
		"exec bash /tmp/r7-diag/release-2.4-r7-diag-guest.sh",
		`r7_wait_previous_guest_inactive "$attempt"`,
		"previous guest invocation verified inactive",
		"R7_REF_RESTORE_REBOOT_PENDING",
		"R7_ATTEMPT_REF_RESTORE_CONTINUATION",
		"expected-ref-restore-reboot",
		"R7-REF-RESTORE-REBOOT=requested",
		"R7-REF-RESTORE-REBOOT=completed",
		"ref_restore_continuation",
		"persisted-guest.sh",
	} {
		if !strings.Contains(orchestrator, want) {
			t.Fatalf("orchestrator lacks lifecycle wiring %q", want)
		}
	}
	verifyIdx := strings.Index(orchestrator, `if ! r7_wait_previous_guest_inactive "$attempt"; then`)
	retryIdx := strings.Index(orchestrator, `log "attempt $attempt lifecycle transport failure ($LIFECYCLE_OUTCOME); retrying within the attempt budget`)
	if verifyIdx < 0 || retryIdx < 0 || verifyIdx > retryIdx {
		t.Fatalf("transport retry does not verify the previous guest invocation is inactive first (verify=%d retry=%d)", verifyIdx, retryIdx)
	}
	for _, forbidden := range []string{
		"vm_ssh 'sudo bash -s' <<RMT >\"$RUNNER_TEMP/r7-diag-guest.log\" 2>&1",
		"vm_ssh \"tar -C '$GUEST_EVIDENCE_DIR' -czf - .\" > \"$EVIDENCE_DIR/guest-evidence-attempt$attempt.tar.gz\"",
	} {
		if strings.Contains(orchestrator, forbidden) {
			t.Fatalf("orchestrator still contains unbounded execution pattern %q", forbidden)
		}
	}
	vmRaw, err := os.ReadFile("scripts/uat-vm-tumbleweed.sh")
	if err != nil {
		t.Fatal(err)
	}
	vm := string(vmRaw)
	for _, want := range []string{
		"vm_ssh_argv()",
		"ServerAliveInterval=15",
		"ServerAliveCountMax=2",
		"VM_CLEANUP_TIMEOUT_SECONDS",
		"R7-CLEANUP-TIMEOUT",
		"vm_cleanup_exit()",
	} {
		if !strings.Contains(vm, want) {
			t.Fatalf("VM harness lacks lifecycle wiring %q", want)
		}
	}
}
