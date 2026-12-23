package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The retry policy (scripts/release-2.4-r7-diag-retry-policy.sh) is
// the single owner of the diag orchestrator's retry decision. This
// test protects the distinctions it owns: a COMPLETED negative
// diagnostic verdict terminates the attempt loop after evidence
// collection (it must NEVER retry — the observed cost was ~34 minutes
// of identical re-measurement through the whole attempt budget), a
// PASS completes, a deterministic guest script failure (the guest's
// own fail()/ERR terminal as the last console line, no verdict)
// terminates without consuming the budget, a console that ends
// mid-stream (a killed boot) stays a transient infrastructure
// interruption that retries within the budget, and the budget
// exhaustion fails closed. r7_diag_final_exit is the owner of the job
// conclusion mapping: a FAILED verdict must surface as a failed job
// conclusion so the evidence upload cannot mask it.
func TestR7DiagRetryPolicyDecision(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash unavailable")
	}
	if _, err := os.Stat("scripts/release-2.4-r7-diag-retry-policy.sh"); err != nil {
		t.Fatalf("the retry policy owner is missing: %v", err)
	}
	cases := []struct {
		name     string
		verdict  string
		attempt  int
		attempts int
		logTail  string // optional guest console tail; "" means no log
		want     string
	}{
		{"pass-on-first-attempt-completes",
			"R7-F12P7-VERDICT=PASS (the measured round)", 1, 8, "", "complete"},
		{"completed-failed-verdict-terminates-immediately",
			"R7-F12P7-VERDICT=FAILED (the expectation ledger mismatched)", 1, 8, "", "terminate"},
		{"completed-failed-verdict-with-infra-signature-retries",
			"R7-F12P8-VERDICT=FAILED (the expectation ledger mismatched)", 1, 8,
			"[release-2.4-f12p8] s1 measuring\nerror: failed to solve: alpine:3.24: failed to resolve source metadata for docker.io/library/alpine:3.24: failed to copy: httpReadSeeker: failed open\nR7-F12P8-VERDICT=FAILED (the expectation ledger mismatched; every raw record is in the evidence set)",
			"retry-infra"},
		{"completed-failed-verdict-without-infra-signature-still-terminates",
			"R7-F12P8-VERDICT=FAILED (the expectation ledger mismatched)", 1, 8,
			"[release-2.4-f12p8] s3 measuring\nR7-F12P8-VERDICT=FAILED (the expectation ledger mismatched; every raw record is in the evidence set)",
			"terminate"},
		{"completed-failed-verdict-terminates-on-any-attempt",
			"R7-F12P6A-VERDICT=FAILED (the expectation ledger mismatched)", 5, 8, "", "terminate"},
		{"p19-pass-completes",
			"R7-F12P19C-VERDICT=PASS (history configuration validated)", 1, 8, "", "complete"},
		{"p19-failed-is-terminal-and-not-retried",
			"R7-F12P19C-VERDICT=FAILED (expectation mismatch recorded)", 1, 8, "", "terminate"},
		{"p19-unresolved-conflict-is-terminal",
			"R7-F12P19A-VERDICT=UNRESOLVED-CONFLICT (deterministic boundary)", 1, 8, "", "terminate"},
		{"p19-unresolved-is-terminal-not-pass",
			"R7-F12P19C-VERDICT=UNRESOLVED (measurement incomplete)", 1, 8, "", "terminate"},
		{"p19-incomplete-verdict-never-completes",
			"R7-F12P19C-VERDICT=", 1, 8, "", "retry"},
		{"p19-incomplete-verdict-fails-closed-at-budget-end",
			"R7-F12P19C-VERDICT=", 8, 8, "", "fail-no-verdict"},
		{"p19-failed-with-infra-signature-retries",
			"R7-F12P19C-VERDICT=FAILED (expectation mismatch recorded)", 1, 8,
			"[release-2.4-f12p19c] arm build failed: failed to resolve source metadata for docker.io/library/alpine:3.24\nR7-F12P19C-VERDICT=FAILED (expectation mismatch recorded)",
			"retry-infra"},
		{"p19-registry-unreachable-no-verdict-retries",
			"", 1, 8,
			"[release-2.4-f12p19c] R7-F12-REGISTRY-UNREACHABLE: the image prewarm pull failed after bounded retries",
			"retry-infra"},
		{"p19-deterministic-script-failure-terminates-immediately",
			"", 1, 8,
			"[release-2.4-f12p19c] C: corrected candidate BUILD\n[release-2.4-f12p19c] FAILED: new candidate service activation failed\n" +
				strings.Repeat("================ QEMU SERIAL LOG ================\nWelcome to openSUSE\n", 90),
			"terminate-script-failure"},
		{"p19-conflict-marker-terminates-immediately",
			"", 1, 8,
			"[release-2.4-f12p19a] R7-F12P19A-CONFLICT: architectural boundary recorded\n" +
				strings.Repeat("================ QEMU SERIAL LOG ================\nWelcome to openSUSE\n", 90),
			"terminate"},
		{"no-verdict-midstream-console-retries-within-budget",
			"", 2, 8, "[release-2.4-f12p8] phase_s2 measuring\n[release-2.4-f12p8] s2 gate cap-inv", "retry"},
		{"no-verdict-deterministic-fail-terminal-terminates",
			"", 2, 8,
			"[release-2.4-f12p8] s1 gate initw-map-denied\n[release-2.4-f12p8] FAILED: the s1 boundary did not reproduce",
			"terminate-script-failure"},
		{"no-verdict-deterministic-err-terminal-terminates",
			"", 3, 8,
			"[release-2.4-f12p8] s2 loading module\n[release-2.4-f12p8] ERR rc=1 line=900 cmd=semodule",
			"terminate-script-failure"},
		{"no-verdict-failure-terminal-before-serial-tail-still-terminates",
			"", 2, 8,
			"[release-2.4-f12p9] S3: the external-command arm\n" +
				"[release-2.4-f12p9] FAILED: the probe compile failed\n" +
				"\n================ QEMU SERIAL LOG (last 80) ================\n" +
				"Welcome to openSUSE Tumbleweed 20261209 - Kernel 7.3.8-1-default (ttyS0).\n" +
				"tw-vm-uat login: \n" +
				"============================================================",
			"terminate-script-failure"},
		{"no-verdict-p17b-conflict-terminates",
			"", 1, 8,
			"[release-2.4-f12p17b] R7-F12P17B-CONFLICT: authority outside the exact P17 envelope: (allow self listen)",
			"terminate"},
		{"no-verdict-retries-within-budget",
			"", 2, 8, "", "retry"},
		{"no-verdict-fails-closed-at-budget-end",
			"", 8, 8, "", "fail-no-verdict"},
		{"no-verdict-midstream-console-fails-closed-at-budget-end",
			"", 8, 8, "[release-2.4-f12p8] phase_s2 measuring", "fail-no-verdict"},
		{"garbage-verdict-fails-closed-at-budget-end",
			"some other output", 8, 8, "", "fail-no-verdict"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logPath := ""
			if tc.logTail != "" {
				logPath = t.TempDir() + "/guest.log"
				if err := os.WriteFile(logPath, []byte(tc.logTail), 0o600); err != nil {
					t.Fatalf("writing the guest console fixture failed: %v", err)
				}
			}
			args := []string{"-c",
				`source scripts/release-2.4-r7-diag-retry-policy.sh; r7_diag_retry_decision "$1" "$2" "$3" "${4:-}"`,
				"--", tc.verdict, itoa(tc.attempt), itoa(tc.attempts)}
			if logPath != "" {
				args = append(args, logPath)
			}
			cmd := exec.Command("bash", args...)
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("the policy decision failed: %v", err)
			}
			if got := strings.TrimSpace(string(out)); got != tc.want {
				t.Fatalf("decision for verdict=%q attempt=%d: got %q, want %q",
					tc.verdict, tc.attempt, got, tc.want)
			}
		})
	}
}

// The final-exit mapping protects the CI verdict integrity invariant:
// the evidence upload must not mask a negative diagnostic verdict in
// the job conclusion. The FAILED mapping (and only it) must fail the
// job; a PASS keeps the normal completion behavior. The mapping is
// exercised against the actual negative-verdict strings the F12
// verdict composition produces (the FAILED... form carries the gate
// detail after the keyword).
func TestR7DiagRetryPolicyFinalExit(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash unavailable")
	}
	cases := []struct {
		name    string
		verdict string
		want    string
	}{
		{"negative-verdict-fails-the-job",
			"R7-F12P7-VERDICT=FAILED (the expectation ledger mismatched)", "fail"},
		{"bare-negative-verdict-fails-the-job", "R7-F12P8-VERDICT=FAILED", "fail"},
		{"positive-verdict-completes-normally",
			"R7-F12P8-VERDICT=PASS (the measured round)", "ok"},
		{"no-verdict-is-not-a-pass-through", "", "fail"},
		{"incomplete-verdict-is-not-a-pass-through", "R7-F12P19C-VERDICT=", "fail"},
		{"unresolved-verdict-is-not-a-pass-through",
			"R7-F12P19C-VERDICT=UNRESOLVED (measurement incomplete)", "fail"},
		{"unresolved-conflict-verdict-is-not-a-pass-through",
			"R7-F12P19A-VERDICT=UNRESOLVED-CONFLICT (deterministic boundary)", "fail"},
		{"p19-positive-verdict-completes-normally",
			"R7-F12P19C-VERDICT=PASS (history configuration validated)", "ok"},
		{"garbage-verdict-is-not-a-pass-through", "some other output", "fail"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command("bash", "-c",
				`source scripts/release-2.4-r7-diag-retry-policy.sh; r7_diag_final_exit "$1"`,
				"--", tc.verdict)
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("the final-exit mapping failed: %v", err)
			}
			if got := strings.TrimSpace(string(out)); got != tc.want {
				t.Fatalf("final exit for verdict=%q: got %q, want %q", tc.verdict, got, tc.want)
			}
		})
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
