package main

import (
	"os"
	"os/exec"
	"testing"
)

// The P6a harness-regression driver exercises the REAL shipped diag
// guest machinery (the re-entry loop, the self-validating marks, the
// round-authoritative ledger, the mark healing, the mandatory-evidence
// fails-closed gate and the verdict composition) through the
// production guest script's documented test seam. This test is the CI
// wrapper: any harness false-pass regression fails the build.
func TestF12P6aHarnessRegressionDriver(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash unavailable")
	}
	if _, err := os.Stat("scripts/release-2.4-f12p6a-harness-regression.sh"); err != nil {
		t.Fatalf("the harness regression driver is missing: %v", err)
	}
	cmd := exec.Command("bash", "scripts/release-2.4-f12p6a-harness-regression.sh")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the harness regression driver regressed: %v\n%s", err, out)
	}
	if string(out[len(out)-len("ALL-PASS\n"):]) != "ALL-PASS\n" {
		t.Fatalf("the harness regression driver did not complete cleanly:\n%s", out)
	}
}
