package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The R7-F12-P17b authorization stop-gate self-test owns the
// deterministic refusal contract: an incomplete inventory cannot pass as
// exact, and forbidden or non-envelope rows (including unauthorized
// baseline authority) terminate with the conflict marker. The Go seam
// executes the same guest-side function the round runs at p0.
func TestF12P17BAuthorizationSelftest(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash unavailable")
	}
	cmd := exec.Command("bash", "scripts/release-2.4-f12p17b-guest.sh", "--authorization-selftest")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("authorization self-test failed: %v\n%s", err, out)
	}
	if strings.TrimSpace(string(out)) != "AUTHORIZATION-SELFTEST=PASS" {
		t.Fatalf("authorization self-test output: %q", out)
	}
}

func TestF12P17BAuthorizationContract(t *testing.T) {
	script, err := os.ReadFile("scripts/release-2.4-f12p17b-guest.sh")
	if err != nil {
		t.Fatalf("read guest script: %v", err)
	}
	s := string(script)
	for _, want := range []string{
		"R7-F12P17B-CONFLICT",
		"P17B_FORBIDDEN_PERMS='listen accept name_bind setopt'",
		"p17b_validate_exact",
		"p17b_manifest_anchor_diff",
		"p17b_authorization_selftest",
		"(allow docker_helper_builder_workload_t self (udp_socket (bind)))",
		"(allow docker_helper_builder_workload_t node_t (udp_socket (node_bind)))",
		"(allow docker_helper_builder_workload_t http_port_t (tcp_socket (name_connect)))",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("the P17b authorization contract is missing %q", want)
		}
	}
}

func TestF12P17BWiring(t *testing.T) {
	orch, err := os.ReadFile("scripts/release-2.4-r7-diag-tw-selinux-vm.sh")
	if err != nil {
		t.Fatalf("read orchestrator: %v", err)
	}
	o := string(orch)
	for _, want := range []string{
		"f12p17b) GUEST_SCRIPT='release-2.4-f12p17b-guest.sh' ;;",
		"R7-F12P(6|6A|7|8|9|10|12|14|14A|14R3|15|17B|17)-VERDICT",
		"export F12P17B_EXPECTED_PP_SHA256=",
		`[ "$R7_MODE" = "f12p17b" ]`,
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
		"inputs.mode != 'f12p17b'",
		"inputs.mode == 'f12p17b'",
		"F12P17B_EXPECTED_PP_SHA256",
	} {
		if !strings.Contains(w, want) {
			t.Fatalf("the workflow is missing %q", want)
		}
	}
	pol, err := os.ReadFile("scripts/release-2.4-r7-diag-retry-policy.sh")
	if err != nil {
		t.Fatalf("read retry policy: %v", err)
	}
	if !strings.Contains(string(pol), "R7-F12P17B-CONFLICT") {
		t.Fatal("the retry policy does not treat the P17b conflict marker as non-retryable")
	}
}

func TestF12P17BProvisionsCandidateBeforeIdentityGate(t *testing.T) {
	script, err := os.ReadFile("scripts/release-2.4-f12p17b-guest.sh")
	if err != nil {
		t.Fatalf("read guest script: %v", err)
	}
	s := string(script)
	start := strings.Index(s, "\nphase_p0() {")
	if start < 0 {
		t.Fatal("the guest script has no phase_p0")
	}
	end := strings.Index(s[start:], "\nphase_s1() {")
	if end < 0 {
		t.Fatal("the guest script has no phase_s1 after phase_p0")
	}
	p0 := s[start : start+end]
	install := strings.Index(p0, `zypper --non-interactive install -y --allow-unsigned-rpm "$RPM"`)
	init := strings.Index(p0, `/usr/bin/docker-helper init --allowed-root "$PRINCIPAL_HOME"`)
	gate := strings.Index(p0, "\n  p17b_strict_identity_gate\n")
	if install < 0 || init < 0 || gate < 0 {
		t.Fatalf("phase_p0 must provision the candidate and initialize the host before the identity gate (install=%d init=%d gate=%d)", install, init, gate)
	}
	if !(install < init && init < gate) {
		t.Fatalf("candidate provisioning order is wrong (install=%d init=%d gate=%d)", install, init, gate)
	}
}

// The measurement arms must treat expected non-zero probe outcomes as data,
// select the allowed port by type membership, recognize a workload process by
// its current context category, and ignore non-envelope socket denials.
func TestF12P17BMeasurementGuards(t *testing.T) {
	script, err := os.ReadFile("scripts/release-2.4-f12p17b-guest.sh")
	if err != nil {
		t.Fatalf("read guest script: %v", err)
	}
	s := string(script)
	for _, want := range []string{
		`RUN /f12p17b-probe udp-bind 0.0.0.0 53 || true`,
		`RUN /f12p17b-probe udp-bind 0.0.0.0 1023 || true`,
		`RUN /f12p17b-probe udp-bind 0.0.0.0 18081 || true`,
		`RUN /f12p17b-probe udp-bind-first 40001 || true`,
		`GETATTR_RC=%d GETATTR_ERRNO=%d BOUND=%s`,
		`return grc == 0 ? 0 : -1;`,
		`expect_eq 's2.udp-bind-privileged-dac-eacces' '-1:13'`,
		`expect_eq 's2.udp-bind-unreserved-denied-eacces' '-1:13'`,
		`expect_eq 's2.udp-bind-name-bind-denial-ports' '53,1023,18081'`,
		`expect_eq 's2.reduced-withdrawn-row-denials' '0'`,
		`tctx="tcontext=system_u:system_r:$WL_DOMAIN:"`,
		`P17B_PAIR_HOLD=8`,
		`case "$TRANSCUR" in *"current=system_u:system_r:$WL_DOMAIN:s0:c"*) TRANSOK=yes ;; esac`,
		`"$(case ",$T_ALLOWED," in *,http_port_t,*) echo http_port_t ;; *) echo "measured=$T_ALLOWED" ;; esac)"`,
		`CROSS_A="$({ grep -aF "$TOKB" "$RAWA" 2>/dev/null || true; } | wc -l)"`,
		`p17b_row_denied "$EVIDENCE_DIR/s2-reduced-canon-audit-window.txt" "$i"`,
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("the P17b measurement guards are missing %q", want)
		}
	}
	unload := strings.LastIndex(s, "\n  unload_all_diag\n")
	member := strings.Index(s, `ev s4.restored-policy-sha`)
	if unload < 0 || member < 0 || unload > member {
		t.Fatal("s4 MCS membership render must run after diagnostic teardown")
	}
}

// The P17b canonical fixture must stay byte-identical to the repository
// owner (scripts/uat-blackbox.sh phase 6).
func TestF12P17BCanonicalFixtureMatchesOwner(t *testing.T) {
	script, err := os.ReadFile("scripts/release-2.4-f12p17b-guest.sh")
	if err != nil {
		t.Fatalf("read guest script: %v", err)
	}
	const marker = "f12canon)\n      cat > \"$dir/Dockerfile\" <<'CANONEOF'"
	start := strings.Index(string(script), marker)
	if start < 0 {
		t.Fatal("the P17b guest script does not embed the canonical fixture heredoc")
	}
	rest := string(script[start+len(marker):])
	end := strings.Index(rest, "\nCANONEOF\n")
	if end < 0 {
		t.Fatal("the canonical fixture heredoc is unterminated")
	}
	embedded := rest[:end]

	uat, err := os.ReadFile(filepath.Join("scripts", "uat-blackbox.sh"))
	if err != nil {
		t.Fatalf("read uat-blackbox.sh: %v", err)
	}
	const ownerMarker = "cat > \"$WS/buildctx/Dockerfile\" <<'EOF'"
	ostart := strings.Index(string(uat), ownerMarker)
	if ostart < 0 {
		t.Fatal("uat-blackbox.sh does not contain the phase 6 fixture heredoc")
	}
	orest := string(uat[ostart+len(ownerMarker):])
	oend := strings.Index(orest, "\nEOF\n")
	if oend < 0 {
		t.Fatal("the uat-blackbox.sh fixture heredoc is unterminated")
	}
	owner := orest[:oend]
	if embedded != owner {
		t.Fatalf("the embedded canonical fixture diverged from the owner\n--- embedded ---\n%s\n--- owner ---\n%s", embedded, owner)
	}
}
