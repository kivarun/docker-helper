package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The retry policy (scripts/release-2.4-r7-diag-retry-policy.sh) is
// the single owner of the diag orchestrator's retry decision. This
// test protects the distinction it owns: a COMPLETED negative
// diagnostic verdict terminates the attempt loop after evidence
// collection (it must NEVER retry — the observed cost was ~34 minutes
// of identical re-measurement through the whole attempt budget), a
// PASS completes, and a missing verdict stays a transient
// infrastructure interruption that retries within the budget and
// fails closed when the budget is exhausted.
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
		want     string
	}{
		{"pass-on-first-attempt-completes",
			"R7-F12P7-VERDICT=PASS (the measured round)", 1, 8, "complete"},
		{"completed-failed-verdict-terminates-immediately",
			"R7-F12P7-VERDICT=FAILED (the expectation ledger mismatched)", 1, 8, "terminate"},
		{"completed-failed-verdict-terminates-on-any-attempt",
			"R7-F12P6A-VERDICT=FAILED (the expectation ledger mismatched)", 5, 8, "terminate"},
		{"no-verdict-retries-within-budget",
			"", 2, 8, "retry"},
		{"no-verdict-fails-closed-at-budget-end",
			"", 8, 8, "fail-no-verdict"},
		{"garbage-verdict-fails-closed-at-budget-end",
			"some other output", 8, 8, "fail-no-verdict"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command("bash", "-c",
				`source scripts/release-2.4-r7-diag-retry-policy.sh; r7_diag_retry_decision "$1" "$2" "$3"`,
				"--", tc.verdict, itoa(tc.attempt), itoa(tc.attempts))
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
