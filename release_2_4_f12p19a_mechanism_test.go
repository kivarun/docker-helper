package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestF12P19aAuthorizationSelftest(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash unavailable")
	}
	cmd := exec.Command("bash", "scripts/release-2.4-f12p19a-guest.sh", "--p19a-authorization-selftest")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("P19a authorization self-test failed: %v\n%s", err, out)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) == 0 || lines[0] != "P19A-AUTHORIZATION-SELFTEST=PASS" {
		t.Fatalf("P19 authorization self-test output: %q", out)
	}
	for _, line := range lines[1:] {
		if !strings.Contains(line, "R7-BOUNDARY") {
			t.Fatalf("unexpected authorization self-test output line: %q", line)
		}
	}
}

func TestF12P19aWiring(t *testing.T) {
	script, err := os.ReadFile("scripts/release-2.4-f12p19a-guest.sh")
	if err != nil {
		t.Fatalf("read P19a guest script: %v", err)
	}
	s := string(script)
	for _, want := range []string{
		"P19A_INVENTORY_SHA='056a525fd6861ab099a5e915a7a6665e160f94d83e0d8dd1bc95a0e3338f9d07'",
		"P19A_BASE_SHA='7889cb2d2a5df84eb28c57e7cf446f5848656d92ccc7a25e7905ab10ec63c929'",
		"p19a_phase_a",
		"p19a_phase_b",
		"p19a_phase_c",
		"p19a_phase_w",
		"p19a_phase_v",
		"p19a_phase_z",
		"p19a_first_boundary",
		"p19a_cleanup_trap",
		"R7-F12P19A-VERDICT=PASS",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("P19a guest script is missing %q", want)
		}
	}
	orch, err := os.ReadFile("scripts/release-2.4-r7-diag-tw-selinux-vm.sh")
	if err != nil {
		t.Fatalf("read orchestrator: %v", err)
	}
	o := string(orch)
	for _, want := range []string{
		"f12p19a) GUEST_SCRIPT='release-2.4-f12p19a-guest.sh' ;;",
		"R7-F12P19A-VERDICT=",
		"export F12P19A_EXPECTED_PP_SHA256=",
		`[ "$R7_MODE" = "f12p19a" ]`,
	} {
		if !strings.Contains(o, want) {
			t.Fatalf("orchestrator is missing %q", want)
		}
	}
	wf, err := os.ReadFile(".github/workflows/release-2.4-r7-diag.yml")
	if err != nil {
		t.Fatalf("read workflow: %v", err)
	}
	w := string(wf)
	for _, want := range []string{
		"inputs.mode != 'f12p19a'",
		"inputs.mode == 'f12p19a'",
		"F12P19A_EXPECTED_PP_SHA256=$REF",
	} {
		if !strings.Contains(w, want) {
			t.Fatalf("workflow is missing %q", want)
		}
	}
	for _, scriptPath := range []string{
		"scripts/release-2.4-f12p19a-guest.sh",
		"scripts/release-2.4-r7-diag-tw-selinux-vm.sh",
	} {
		if out, err := exec.Command("bash", "-n", scriptPath).CombinedOutput(); err != nil {
			t.Fatalf("bash -n %s failed: %v\n%s", scriptPath, err, out)
		}
	}
}
