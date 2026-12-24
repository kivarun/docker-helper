package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestF12P19cAuthorizationSelftest(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash unavailable")
	}
	cmd := exec.Command("bash", "scripts/release-2.4-f12p19c-guest.sh", "--p19c-authorization-selftest")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("P19c authorization self-test failed: %v\n%s", err, out)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) == 0 || lines[0] != "P19C-AUTHORIZATION-SELFTEST=PASS" {
		t.Fatalf("P19 authorization self-test output: %q", out)
	}
	for _, line := range lines[1:] {
		if !strings.Contains(line, "R7-BOUNDARY") {
			t.Fatalf("unexpected authorization self-test output line: %q", line)
		}
	}
}

func TestF12P19cQuerySelftest(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash unavailable")
	}
	cmd := exec.Command("bash", "scripts/release-2.4-f12p19c-guest.sh", "--p19c-query-selftest")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("P19c query self-test failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "P19C-QUERY-SELFTEST=PASS") {
		t.Fatalf("P19c query self-test output lacks PASS marker: %q", out)
	}
}

func TestF12P19cWiring(t *testing.T) {
	script, err := os.ReadFile("scripts/release-2.4-f12p19c-guest.sh")
	if err != nil {
		t.Fatalf("read P19c guest script: %v", err)
	}
	s := string(script)
	for _, want := range []string{
		"P19C_INVENTORY_SHA='056a525fd6861ab099a5e915a7a6665e160f94d83e0d8dd1bc95a0e3338f9d07'",
		"P19C_BASE_SHA='7889cb2d2a5df84eb28c57e7cf446f5848656d92ccc7a25e7905ab10ec63c929'",
		"P19C_CONFIG_SHA='ba70cbb1968fd0f825c3d4901958e79f4e82bbdfbed61e7d74c3909f3b0aaa89'",
		"p19c_phase_a",
		"p19c_phase_b",
		"p19c_phase_c",
		"p19c_phase_w",
		"p19c_phase_v",
		"p19c_phase_z",
		"p19c_config_poller_start",
		"p19c_verify_config_arm",
		"p19c_verify_no_config_arm",
		"p19c_scan_procstat",
		"p19c_scan_omitted",
		"p19c_verify_wrapper_identity",
		"p19c_first_boundary",
		"p19c_cleanup_trap",
		"R7-F12P19C-VERDICT=PASS",
		"p18_se_query()",
		"p18_se_raw()",
		"p18_se_row_count()",
		"p18_se_match_count()",
		"p18_se_allow_join()",
		"malformed allow output",
		"query-errors.txt",
		"p19c_query_selftest",
		"--p19c-query-selftest",
		"--emit-p19c-composition",
		"P19C-COMPOSITION-PROMOTION-IDS",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("P19c guest script is missing %q", want)
		}
	}
	orch, err := os.ReadFile("scripts/release-2.4-r7-diag-tw-selinux-vm.sh")
	if err != nil {
		t.Fatalf("read orchestrator: %v", err)
	}
	o := string(orch)
	for _, want := range []string{
		"f12p19c) GUEST_SCRIPT='release-2.4-f12p19c-guest.sh' ;;",
		"R7-F12P19C-VERDICT",
		"export F12P19C_EXPECTED_PP_SHA256=",
		"export F12P19C_BASELINE_RPM_SHA256=",
		`[ "$R7_MODE" = "f12p19c" ]`,
		`[ "$R7_MODE" = f12p19c ]`,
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
		"inputs.mode != 'f12p19c'",
		"inputs.mode == 'f12p19c'",
		"f12p19c_baseline_run_id",
		"f12p19c_baseline_artifact_name",
		"F12P19C_EXPECTED_PP_SHA256=$REF",
		`F12P19C_BASELINE_RPM_SHA256="$F12P19C_BASELINE_RPM_SHA256"`,
	} {
		if !strings.Contains(w, want) {
			t.Fatalf("workflow is missing %q", want)
		}
	}
	for _, scriptPath := range []string{
		"scripts/release-2.4-f12p19c-guest.sh",
		"scripts/release-2.4-r7-diag-tw-selinux-vm.sh",
	} {
		if out, err := exec.Command("bash", "-n", scriptPath).CombinedOutput(); err != nil {
			t.Fatalf("bash -n %s failed: %v\n%s", scriptPath, err, out)
		}
	}
}
