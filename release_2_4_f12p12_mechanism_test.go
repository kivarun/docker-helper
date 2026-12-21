package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The R7-F12-P12 snapshot content-plane mechanism: the guest script's
// diagnostic modules must implement exactly the reviewed two-level
// filename-transition chain and must carry NO execution authority on
// the content plane. The RUN-attempt refusal arm only proves the
// intended invariant if the mirrored rows genuinely lack
// execute/execute_no_trans/entrypoint for every subject.
func TestF12P12ContentPlaneCarriesNoExecutionAuthority(t *testing.T) {
	script, err := os.ReadFile("scripts/release-2.4-f12p12-guest.sh")
	if err != nil {
		t.Fatalf("read guest script: %v", err)
	}
	s := string(script)
	for _, want := range []string{
		"SNAPROOT_T=docker_helper_builder_snaproot_t",
		"SNAP_T=docker_helper_builder_snap_t",
		`(typetransition docker_helper_buildkitd_t docker_helper_builder_state_t dir "snapshots" $SNAPROOT_T)`,
		`(typetransition docker_helper_buildkitd_t $SNAPROOT_T dir "snapshots" $SNAP_T)`,
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("the two-level transition chain is missing the line %q", want)
		}
	}
	for _, fn := range []string{"snapbk_cil()", "snapmgr_cil()"} {
		start := strings.Index(s, fn)
		if start < 0 {
			t.Fatalf("the module writer %s is missing", fn)
		}
		rest := s[start:]
		end := strings.Index(rest, "\n}")
		if end < 0 {
			t.Fatalf("the module writer %s is unterminated", fn)
		}
		body := rest[:end]
		for _, bad := range []string{"execute", "entrypoint"} {
			if strings.Contains(body, bad) {
				t.Fatalf("%s grants %q on the content plane: the RUN-attempt refusal would no longer prove the authority non-expansion", fn, bad)
			}
		}
		if !strings.Contains(body, "$SNAP_T") || !strings.Contains(body, "$SNAPROOT_T") {
			t.Fatalf("%s does not cover both new types", fn)
		}
	}
}

// The harness seed list must stay in exact sync with the guest
// summarizer's mandatory-gate list: the harness C2/C6 cases compose a
// PASS verdict from the seeded ledger, so a drifting seed list would
// let the harness PASS on evidence the real round still requires (or
// fail closed on evidence the real round no longer requires).
func TestF12P12HarnessSeedlistMatchesMandatoryGates(t *testing.T) {
	guest, err := os.ReadFile("scripts/release-2.4-f12p12-guest.sh")
	if err != nil {
		t.Fatalf("read guest script: %v", err)
	}
	g := string(guest)
	mstart := strings.Index(g, "for mg in p0.candidate-sha-matches")
	if mstart < 0 {
		t.Fatal("the mandatory-gate list is missing from the guest script")
	}
	mend := strings.Index(g[mstart:], "s4-policy-sha; do")
	if mend < 0 {
		t.Fatal("the mandatory-gate list is unterminated")
	}
	mandatory := strings.Fields(g[mstart : mstart+mend+len("s4-policy-sha")])
	for len(mandatory) > 0 && mandatory[0] != "p0.candidate-sha-matches" {
		mandatory = mandatory[1:]
	}
	gateRe := regexp.MustCompile(`^[a-z0-9][a-z0-9.\-]*[a-z0-9]$`)
	var gates []string
	for _, tok := range mandatory {
		if gateRe.MatchString(tok) {
			gates = append(gates, tok)
		}
	}
	mandatory = gates

	harness, err := os.ReadFile("scripts/release-2.4-f12p6a-harness-regression.sh")
	if err != nil {
		t.Fatalf("read harness: %v", err)
	}
	h := string(harness)
	sstart := strings.Index(h, "run_suite release-2.4-f12p12-guest.sh")
	if sstart < 0 {
		t.Fatal("the harness does not run the F12-P12 suite")
	}
	send := strings.Index(h[sstart:], "if [ -n \"$FAILED_CASES\" ]; then")
	if send < 0 {
		t.Fatal("the harness suite block is unterminated")
	}
	// the suite block ends at the next run_suite call (the F12-P14
	// suite was appended after this one) or at the failed-cases gate,
	// whichever comes first
	if next := strings.Index(h[sstart+10:], "\nrun_suite "); next >= 0 && sstart+10+next < sstart+send {
		send = next + 10
	}
	suite := h[sstart : sstart+send]
	suite = strings.NewReplacer("'", "", "\\", "").Replace(suite)
	re := regexp.MustCompile(`(?m)^\s*([a-z0-9][a-z0-9.\-]*[a-z0-9])\s*$`)
	seeded := re.FindAllStringSubmatch(suite, -1)
	seedSet := map[string]bool{}
	for _, m := range seeded {
		seedSet[m[1]] = true
	}
	for _, gte := range mandatory {
		if !seedSet[gte] {
			t.Fatalf("mandatory gate %q is not seeded in the harness F12-P12 suite", gte)
		}
	}
	if len(seedSet) != len(mandatory) {
		t.Fatalf("the harness seed list (%d entries) diverges from the mandatory list (%d entries)", len(seedSet), len(mandatory))
	}
}

// The dispatch wiring: the f12p12 mode must be reachable end to end.
func TestF12P12Wiring(t *testing.T) {
	orch, err := os.ReadFile("scripts/release-2.4-r7-diag-tw-selinux-vm.sh")
	if err != nil {
		t.Fatalf("read orchestrator: %v", err)
	}
	o := string(orch)
	if !strings.Contains(o, "f12p12) GUEST_SCRIPT='release-2.4-f12p12-guest.sh' ;;") {
		t.Fatal("the orchestrator does not dispatch the f12p12 guest script")
	}
	if !strings.Contains(o, "R7-F12P(6|6A|7|8|9|10|12|14|14A|14R3|15|17B|17)-VERDICT") {
		t.Fatal("the orchestrator verdict regex does not include the F12-P12 tag")
	}
	if !strings.Contains(o, "export F12P12_EXPECTED_PP_SHA256=") {
		t.Fatal("the orchestrator does not export the F12P12 pp digest")
	}
	wf, err := os.ReadFile(".github/workflows/release-2.4-r7-diag.yml")
	if err != nil {
		t.Fatalf("read workflow: %v", err)
	}
	w := string(wf)
	for _, want := range []string{
		"inputs.mode != 'f12p12'",
		"inputs.mode == 'f12p12'",
		"echo \"F12P12_EXPECTED_PP_SHA256=$REF\"",
		"F12P12_EXPECTED_PP_SHA256=\"${F12P1_EXPECTED_PP_SHA256}\"",
	} {
		if !strings.Contains(w, want) {
			t.Fatalf("the workflow is missing the F12-P12 touchpoint %q", want)
		}
	}
}
