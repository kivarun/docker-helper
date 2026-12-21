package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestF12P18AuthorizationSelftest(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash unavailable")
	}
	cmd := exec.Command("bash", "scripts/release-2.4-f12p18-guest.sh", "--authorization-selftest")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("authorization self-test failed: %v\n%s", err, out)
	}
	if strings.TrimSpace(string(out)) != "AUTHORIZATION-SELFTEST=PASS" {
		t.Fatalf("authorization self-test output: %q", out)
	}
}

func TestF12P18ExactTwelveRowEnvelope(t *testing.T) {
	script, err := os.ReadFile("scripts/release-2.4-f12p18-guest.sh")
	if err != nil {
		t.Fatalf("read guest script: %v", err)
	}
	s := string(script)
	const rowsStart = "P18_ROWS=(\n"
	start := strings.Index(s, rowsStart)
	if start < 0 {
		t.Fatal("the guest script has no P18_ROWS inventory")
	}
	rest := s[start+len(rowsStart):]
	end := strings.Index(rest, "\n)\n")
	if end < 0 {
		t.Fatal("the P18_ROWS inventory is unterminated")
	}
	lines := strings.Split(strings.TrimSpace(rest[:end]), "\n")
	if len(lines) != 12 {
		t.Fatalf("the authorized network composition has %d rows, want exactly 12", len(lines))
	}
	wantRows := []string{
		`(allow docker_helper_builder_workload_t self (udp_socket (create)))`,
		`(allow docker_helper_builder_workload_t self (udp_socket (bind)))`,
		`(allow docker_helper_builder_workload_t node_t (udp_socket (node_bind)))`,
		`(allow docker_helper_builder_workload_t self (udp_socket (write)))`,
		`(allow docker_helper_builder_workload_t self (udp_socket (read)))`,
		`(allow docker_helper_builder_workload_t self (udp_socket (connect)))`,
		`(allow docker_helper_builder_workload_t self (tcp_socket (create)))`,
		`(allow docker_helper_builder_workload_t self (tcp_socket (connect)))`,
		`(allow docker_helper_builder_workload_t self (tcp_socket (getopt)))`,
		`(allow docker_helper_builder_workload_t http_port_t (tcp_socket (name_connect)))`,
		`(allow docker_helper_builder_workload_t self (tcp_socket (write)))`,
		`(allow docker_helper_builder_workload_t self (tcp_socket (read)))`,
	}
	for i, want := range wantRows {
		got := strings.TrimSpace(lines[i])
		if !strings.HasPrefix(got, `"`) || !strings.HasSuffix(got, `"`) {
			t.Fatalf("P18_ROWS[%d] is not quoted: %q", i, got)
		}
		got = strings.TrimSuffix(strings.TrimPrefix(got, `"`), `"`)
		if got != want {
			t.Fatalf("P18_ROWS[%d]=%q, want %q", i, got, want)
		}
		if strings.Contains(got, "getattr") || strings.Contains(got, "listen") ||
			strings.Contains(got, "accept") || strings.Contains(got, "name_bind") ||
			strings.Contains(got, "setopt") {
			t.Fatalf("P18_ROWS[%d] contains a forbidden network permission: %q", i, got)
		}
	}
	for _, want := range []string{
		"P18_FORBIDDEN_PERMS='listen accept name_bind setopt'",
		"p18_reject_forbidden_tokens",
		"p18_validate_exact",
		"R7-F12P18-CONFLICT",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("the P18 authorization contract is missing %q", want)
		}
	}
}

func TestF12P18MeasurementAndPolicyContracts(t *testing.T) {
	script, err := os.ReadFile("scripts/release-2.4-f12p18-guest.sh")
	if err != nil {
		t.Fatalf("read guest script: %v", err)
	}
	s := string(script)
	for _, want := range []string{
		// Exact module inventory must notice stray diagnostic modules.
		"p18_diag_module_names() {\n  diag_modules_present | awk '{print $1}' | sort -u",
		// Base-policy package identity includes both version and release.
		"if evr != want:",
		"(ver.attrib.get('ver') or '') + '-' + (ver.attrib.get('rel') or '')",
		"(chk.attrib.get('type') or '')",
		"sha512sum",
		"20261208-1.1",
		"20261215-1.1",
		// Installed CIL modules are bzip2-compressed.
		"data = bz2.decompress(raw) if raw.startswith(b'BZh') else raw",
		// Rotated audit logs are included in the epoch-scoped window.
		`for f in "$file" "$file".1 "$file".2 "$file".3 "$file".4; do`,
		"s3.audit-log-files",
		// Base/current/loaded product and distro domain surfaces.
		"docker_helper_rootlesskit_t",
		"docker_helper_slirp4netns_t",
		"r1.rootlesskit-cap-userns-exact",
		"r1.slirp-cap-userns-exact",
		// Fresh execution/keyring boundary observation.
		"p18_attr_poller_start \"$EVIDENCE_DIR/r1-attr-poller.txt\"",
		"buildkit-runc|sh|busybox|init|*init*|f12p18-probe",
		"r1.keycreate-observation-source",
		"elif [ -n \"$ATTR_KEY\" ]; then",
		"KEY_SOURCE=attr-poller",
		"p18_strace_start r1",
		"trace=execve,write,keyctl,add_key,request_key,capget,capset",
		"r1.strace-keycreate-write-observed",
		"r1.strace-keyctl-join-observed",
		"r1.traceprobe-observer-effect-classified",
		// Label polling and content-plane denial classification.
		"p18_label_wait_observed() {",
		"p18_content_denial_classify() {",
		"p18_label_wait_observed r2-fromonly",
		"r2.fromonly-content-denials-classified",
		"r2.stable-committed-dirs-at-least-two",
		// Network probes and the management denial layer.
		"s2.udp-bind-privileged-1023-dac-eacces",
		"s2.udp-getattr-avc-classified",
		"diagnostic-probe-only",
		"s3.management-denial-layer-selinux-port",
		"\n  p18_phase_s4_summarize\n",
		// Phase gate/retry families include the new measurements.
		"for ph in p0 s1 r1 r2 s2 s3 s4; do",
		"r1) printf '%s' 'r1[.-]",
		"r2) printf '%s' 'r2[.-]",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("the P18 measurement/policy contract is missing %q", want)
		}
	}
	for _, obsolete := range []string{
		"\n  phase_s4_summarize\n",
		"s2.udp-getattr-no-avc",
		"raw[:3] == b'BZ'",
		"pgrep -f 'buildkit-runc|/init|f12p18'",
	} {
		if strings.Contains(s, obsolete) {
			t.Fatalf("the P18 guest harness still contains the run-1 defect %q", obsolete)
		}
	}
}

func TestF12P18Wiring(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash unavailable")
	}
	orch, err := os.ReadFile("scripts/release-2.4-r7-diag-tw-selinux-vm.sh")
	if err != nil {
		t.Fatalf("read orchestrator: %v", err)
	}
	o := string(orch)
	for _, want := range []string{
		"f12p18) GUEST_SCRIPT='release-2.4-f12p18-guest.sh' ;;",
		"R7-F12P18-VERDICT=(PASS|FAILED.*)",
		"export F12P18_EXPECTED_PP_SHA256=",
		`[ "$R7_MODE" = "f12p18" ]`,
	} {
		if !strings.Contains(o, want) {
			t.Fatalf("the orchestrator is missing %q", want)
		}
	}
	wf, err := os.ReadFile(".github/workflows/release-2.4-r7-diag.yml")
	if err != nil {
		t.Fatalf("read workflow: %v", err)
	}
	w := string(wf)
	for _, want := range []string{
		"inputs.mode != 'f12p18'",
		"inputs.mode == 'f12p18'",
		"F12P18_EXPECTED_PP_SHA256",
	} {
		if !strings.Contains(w, want) {
			t.Fatalf("the workflow is missing %q", want)
		}
	}
	pol, err := os.ReadFile("scripts/release-2.4-r7-diag-retry-policy.sh")
	if err != nil {
		t.Fatalf("read retry policy: %v", err)
	}
	if !strings.Contains(string(pol), "R7-F12P18-CONFLICT") {
		t.Fatal("the retry policy does not treat the P18 conflict marker as non-retryable")
	}
	logPath := filepath.Join(t.TempDir(), "guest.log")
	if err := os.WriteFile(logPath,
		[]byte("[release-2.4-f12p18] R7-F12P18-CONFLICT: authority outside the exact P18 envelope\n"), 0o600); err != nil {
		t.Fatalf("write conflict log: %v", err)
	}
	cmd := exec.Command("bash", "-c",
		`source scripts/release-2.4-r7-diag-retry-policy.sh; r7_diag_retry_decision "" 1 8 "$1"`,
		"--", logPath)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("retry policy conflict decision failed: %v", err)
	}
	if got := strings.TrimSpace(string(out)); got != "terminate" {
		t.Fatalf("P18 conflict retry decision=%q, want terminate", got)
	}
	for _, script := range []string{
		"scripts/release-2.4-f12p18-guest.sh",
		"scripts/release-2.4-r7-diag-tw-selinux-vm.sh",
		"scripts/release-2.4-r7-diag-retry-policy.sh",
	} {
		if out, err := exec.Command("bash", "-n", script).CombinedOutput(); err != nil {
			t.Fatalf("bash -n %s failed: %v\n%s", script, err, out)
		}
	}
}
