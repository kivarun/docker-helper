package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The R7-F12-P14 content-plane functional validation: the new workload
// whitelist module must be scoped EXACTLY to the snapshot content type
// (no trusted-side row, no relabel permission, no transition), and the
// accepted P12 mirrored builder/manager rows must still carry NO
// execution authority — otherwise the RUN-attempt refusal arm and the
// committed-integrity measurement would not prove what they claim.
func TestF12P14ContentPlaneAuthorityScope(t *testing.T) {
	script, err := os.ReadFile("scripts/release-2.4-f12p14-guest.sh")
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
			t.Fatalf("the accepted two-level transition chain is missing the line %q", want)
		}
	}
	// the workload whitelist: content type only, no relabel, no
	// trusted-side row, no transition
	start := strings.Index(s, "snapcont_cil()")
	if start < 0 {
		t.Fatal("the workload whitelist module writer snapcont_cil() is missing")
	}
	body := s[start:]
	end := strings.Index(body, "\n}")
	if end < 0 {
		t.Fatal("the whitelist module writer is unterminated")
	}
	body = body[:end]
	if !strings.Contains(body, "$WL_DOMAIN") || !strings.Contains(body, "$SNAP_T") {
		t.Fatal("the whitelist does not grant the workload domain on the content type")
	}
	for _, bad := range []string{"$SNAPROOT_T", "builder_state_t", "relabelfrom", "relabelto", "typetransition"} {
		if strings.Contains(body, bad) {
			t.Fatalf("the whitelist grants or mentions %q: the trusted side and the relabel authority must stay untouched", bad)
		}
	}
	// the mirrored builder/manager rows still carry no execution
	// authority (the accepted P12 invariant, unchanged)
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
		b := rest[:end]
		for _, bad := range []string{"execute", "entrypoint"} {
			if strings.Contains(b, bad) {
				t.Fatalf("%s grants %q on the content plane: the RUN-attempt refusal would no longer prove the authority non-expansion", fn, bad)
			}
		}
	}
}

// The harness seed list must stay in exact sync with the guest
// summarizer's mandatory-gate list (the same contract the F12-P12
// round pinned).
func TestF12P14HarnessSeedlistMatchesMandatoryGates(t *testing.T) {
	guest, err := os.ReadFile("scripts/release-2.4-f12p14-guest.sh")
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
	sstart := strings.Index(h, "run_suite release-2.4-f12p14-guest.sh")
	if sstart < 0 {
		t.Fatal("the harness does not run the F12-P14 suite")
	}
	send := strings.Index(h[sstart:], "if [ -n \"$FAILED_CASES\" ]; then")
	// the F12-P14A suite follows: bound the extraction at the next
	// suite block so the seed comparison covers only this suite
	if next := strings.Index(h[sstart+1:], "\nrun_suite "); next >= 0 && next+1 < send {
		send = next + 1
	}
	if send < 0 {
		t.Fatal("the harness suite block is unterminated")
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
			t.Fatalf("mandatory gate %q is not seeded in the harness F12-P14 suite", gte)
		}
	}
	if len(seedSet) != len(mandatory) {
		t.Fatalf("the harness seed list (%d entries) diverges from the mandatory list (%d entries)", len(seedSet), len(mandatory))
	}
}

// The R2-approved narrowly scoped diagnostic evaluation of the measured
// old-domain execute requirement: exactly one row (buildkitd_t ->
// snap_t:file execute), map and execute_no_trans explicitly withheld,
// no other subject gains content rows, diagnostic-only (unloaded,
// never promoted), and the mut-arm refusal classification must
// distinguish a harness-integrity failure from a missing functional
// requirement beyond the approved scope.
func TestF12P14R2DiagnosticExecuteScope(t *testing.T) {
	s, err := os.ReadFile("scripts/release-2.4-f12p14-guest.sh")
	if err != nil {
		t.Fatalf("read guest script: %v", err)
	}
	g := string(s)
	for _, want := range []string{
		"M_SNAPEXEC=docker_helper_diag_f12p14_snapexec",
		`"$M_SNAPCONT" "$M_SNAPEXEC" "$M_WLOBS" "$V_MIN"`,
		"load_snapexec_with_review",
		"f14exec.delta-exactly-one-execute-row",
		"f14exec.no-map-or-execute-no-trans",
		"f14exec.no-other-subject-gains-content-rows",
		"f14exec[.-]|f14obs[.-]|f14mut[.-]",
		"HARNESS-INTEGRITY: the R2-approved diagnostic execute row was not in force",
		"MISSING-FUNCTIONAL-EVIDENCE: the functional mut arm did NOT complete",
		"R2-approved narrowly scoped diagnostic execute row buildkitd_t -> snap_t:file execute",
		"start_prepare_watcher",
		"the authoritative layer list: the saved manifest's Layers entries",
		"M_WLOBS=docker_helper_diag_f12p14_wlobs",
		"f14obs.exact-readonly-observer-rows",
		`"$M_SNAPEXEC" "$M_WLOBS" "$V_MIN"`,
	} {
		if !strings.Contains(g, want) {
			t.Fatalf("the f12p14 guest is missing the R2 diagnostic execute piece %q", want)
		}
	}
	// the observer module: read-only rows only, no process-class
	// permission, no ptrace
	wstart := strings.Index(g, "wlobs_cil()")
	if wstart < 0 {
		t.Fatal("the observer module writer wlobs_cil() is missing")
	}
	wbody := g[wstart:]
	wend := strings.Index(wbody, "\n}")
	if wend < 0 {
		t.Fatal("the observer module writer is unterminated")
	}
	wbody = wbody[:wend]
	for _, want := range []string{"(dir (getattr open read search))", "(file (getattr open read))", "(lnk_file (getattr read))", "(process (getattr))"} {
		if !strings.Contains(wbody, want) {
			t.Fatalf("the observer module is missing the row %q", want)
		}
	}
	// "process" appears only as the measured read-only getattr class;
	// any process-class permission beyond getattr is rejected
	if strings.Contains(wbody, "ptrace") || strings.Contains(wbody, "(process (") && !strings.Contains(wbody, "(process (getattr))") {
		t.Fatal("the observer module grants more than the read-only process getattr")
	}
	for _, bad := range []string{"write", "append", "entrypoint", "execute", "transition", "setexec", "dyntransition"} {
		if strings.Contains(wbody, bad) {
			t.Fatalf("the observer module grants or mentions %q: read-only observer rows only", bad)
		}
	}
	start := strings.Index(g, "snapexec_cil()")
	if start < 0 {
		t.Fatal("the diagnostic execute module writer snapexec_cil() is missing")
	}
	body := g[start:]
	end := strings.Index(body, "\n}")
	if end < 0 {
		t.Fatal("the diagnostic execute module writer is unterminated")
	}
	body = body[:end]
	if !strings.Contains(body, `(allow docker_helper_buildkitd_t $SNAP_T (file (execute)))`) {
		t.Fatal("the diagnostic execute module does not grant the single approved row")
	}
	rows := 0
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "(allow ") {
			rows++
		}
	}
	if rows != 1 {
		t.Fatalf("the diagnostic execute module carries %d allow rows; exactly one is approved", rows)
	}
	for _, bad := range []string{"map", "execute_no_trans", "entrypoint", "typetransition", "$SNAPROOT_T"} {
		if strings.Contains(body, bad) {
			t.Fatalf("the diagnostic execute module grants or mentions %q: outside the R2-approved scope", bad)
		}
	}
	// the load must follow the whitelist review so the R1-established
	// label-reproduction gates run under the reviewed composition
	wl := strings.Index(g, "load_snapcont_with_review\n")
	ex := strings.Index(g, "load_snapexec_with_review\n")
	if wl < 0 || ex < 0 || ex < wl {
		t.Fatalf("the diagnostic execute load must follow the whitelist review (wl=%d ex=%d)", wl, ex)
	}
}

// The dispatch wiring: the f12p14 mode must be reachable end to end.
func TestF12P14Wiring(t *testing.T) {
	orch, err := os.ReadFile("scripts/release-2.4-r7-diag-tw-selinux-vm.sh")
	if err != nil {
		t.Fatalf("read orchestrator: %v", err)
	}
	o := string(orch)
	if !strings.Contains(o, "f12p14) GUEST_SCRIPT='release-2.4-f12p14-guest.sh' ;;") {
		t.Fatal("the orchestrator does not dispatch the f12p14 guest script")
	}
	if !strings.Contains(o, "R7-F12P(6|6A|7|8|9|10|12|14|14A|14R3|15|17B|17)-VERDICT") {
		t.Fatal("the orchestrator verdict regex does not include the F12-P14 tag")
	}
	if !strings.Contains(o, "export F12P14_EXPECTED_PP_SHA256=") {
		t.Fatal("the orchestrator does not export the F12P14 pp digest")
	}
	// the P14 rerun runs under the accepted P14a reference-environment
	// machinery: the manifest rides along and reference restoration is
	// enabled, so a drifted image can never silently become the
	// experiment's environment
	// the conditionals grew with the rounds that reuse the reference
	// environment (f12p14a, then f12p14r3, then f12p15); assert the
	// membership rather than a frozen historical spelling
	if !strings.Contains(o, `if [ "$R7_MODE" = "f12p14" ] || [ "$R7_MODE" = "f12p14a" ] || [ "$R7_MODE" = "f12p14r3" ] || [ "$R7_MODE" = "f12p15" ] || [ "$R7_MODE" = "f12p17" ] || [ "$R7_MODE" = "f12p17b" ] || [ "$R7_MODE" = "f12p18" ] || [ "$R7_MODE" = "f12p19a" ] || [ "$R7_MODE" = "f12p19c" ] || [ "$R7_MODE" = "f12p19c-qualify" ] || [ "$R7_MODE" = "refpreflight" ] || [ "$R7_MODE" = "refopt" ]; then`) {
		t.Fatal("the orchestrator does not transfer the reference manifest for the reference-environment rounds")
	}
	if !strings.Contains(o, `{ [ "$R7_MODE" = f12p14 ] || [ "$R7_MODE" = f12p14a ] || [ "$R7_MODE" = f12p14r3 ] || [ "$R7_MODE" = f12p15 ] || [ "$R7_MODE" = f12p17 ] || [ "$R7_MODE" = f12p17b ] || [ "$R7_MODE" = f12p18 ] || [ "$R7_MODE" = f12p19a ] || [ "$R7_MODE" = f12p19c ] || [ "$R7_MODE" = f12p19c-qualify ] || [ "$R7_MODE" = refpreflight ] || [ "$R7_MODE" = refopt ]; } && echo 1`) {
		t.Fatal("the orchestrator does not enable reference restoration for the reference-environment rounds")
	}
	guest, err := os.ReadFile("scripts/release-2.4-f12p14-guest.sh")
	if err != nil {
		t.Fatalf("read f12p14 guest script: %v", err)
	}
	g := string(guest)
	for _, want := range []string{
		"reference_identity_gate",
		"repo_provenance_verify",
		"R7-F12P14A-ENVIRONMENT-REJECTED",
		"p0.reference-identity-gate-recorded",
		"s1env.reference-policy-sha",
	} {
		if !strings.Contains(g, want) {
			t.Fatalf("the f12p14 guest script is missing the reference-environment machinery piece %q", want)
		}
	}
	// the P14 experiment must NOT carry the P14a-only mechanism, and the
	// mutable-content experiment must stay intact
	for _, bad := range []string{"release-2.4-f12p14a-guest.sh"} {
		if strings.Contains(g, bad) {
			t.Fatalf("the f12p14 guest references %q", bad)
		}
	}
	for _, want := range []string{
		"ARM=\"f12p14-mut$MUTN\"",
		"build_arm \"$ARM\" none p14mut",
		"start_integrity_sampler",
		"load_snapcont_with_review",
	} {
		if !strings.Contains(g, want) {
			t.Fatalf("the f12p14 mutable-content experiment is missing %q", want)
		}
	}
	wf, err := os.ReadFile(".github/workflows/release-2.4-r7-diag.yml")
	if err != nil {
		t.Fatalf("read workflow: %v", err)
	}
	w := string(wf)
	for _, want := range []string{
		"inputs.mode != 'f12p14'",
		"inputs.mode == 'f12p14'",
		"F12P14_EXPECTED_PP_SHA256=$REF",
	} {
		if !strings.Contains(w, want) {
			t.Fatalf("the workflow is missing %q", want)
		}
	}
}
