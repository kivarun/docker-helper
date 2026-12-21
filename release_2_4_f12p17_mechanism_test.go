package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The R7-F12-P17 canonical fixture identity: the guest script's embedded
// canonical consumer fixture must be byte-identical to the repository
// owner (scripts/uat-blackbox.sh phase 6). The P17 round validates the
// network architecture against the SAME consumer requirement the P15
// round measured; a drifting copy would measure a different requirement.
func TestF12P17CanonicalFixtureMatchesOwner(t *testing.T) {
	script, err := os.ReadFile("scripts/release-2.4-f12p17-guest.sh")
	if err != nil {
		t.Fatalf("read guest script: %v", err)
	}
	const marker = "cat > \"$1/Dockerfile\" <<'CANONEOF'"
	start := strings.Index(string(script), marker)
	if start < 0 {
		t.Fatal("the guest script does not embed the canonical fixture heredoc")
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
	for _, want := range []string{
		"FROM alpine:3.24",
		"RUN apk add --no-cache curl ca-certificates",
		"USER 65534:65534",
	} {
		if !strings.Contains(embedded, want) {
			t.Fatalf("the canonical fixture lost the required directive %q", want)
		}
	}
}

// The P17 harness seed list must stay in exact sync with the guest
// summarizer's mandatory-gate list (the same contract the F12-P12,
// F12-P14, F12-P14A and F12-P15 rounds pinned). The P17 suite is the
// last suite block, so the extraction ends at the driver summary.
func TestF12P17HarnessSeedlistMatchesMandatoryGates(t *testing.T) {
	guest, err := os.ReadFile("scripts/release-2.4-f12p17-guest.sh")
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
	if len(mandatory) == 0 {
		t.Fatal("the mandatory-gate list is empty")
	}

	harness, err := os.ReadFile("scripts/release-2.4-f12p6a-harness-regression.sh")
	if err != nil {
		t.Fatalf("read harness: %v", err)
	}
	h := string(harness)
	sstart := strings.Index(h, "run_suite release-2.4-f12p17-guest.sh")
	if sstart < 0 {
		t.Fatal("the harness does not run the F12-P17 suite")
	}
	send := strings.Index(h[sstart:], "if [ -n \"$FAILED_CASES\" ]; then")
	if send < 0 {
		t.Fatal("the harness suite block is unterminated")
	}
	suite := h[sstart : sstart+send]
	suite = strings.NewReplacer("'", "", "\\", "").Replace(suite)
	seedRe := regexp.MustCompile(`(?m)^\s*([a-z0-9][a-z0-9.\-]*[a-z0-9])\s*$`)
	seeded := seedRe.FindAllStringSubmatch(suite, -1)
	seedSet := map[string]bool{}
	for _, m := range seeded {
		seedSet[m[1]] = true
	}
	for _, gte := range mandatory {
		if !seedSet[gte] {
			t.Fatalf("mandatory gate %q is not seeded in the harness F12-P17 suite", gte)
		}
	}
	if len(seedSet) != len(mandatory) {
		t.Fatalf("the harness seed list (%d entries) diverges from the mandatory list (%d entries)", len(seedSet), len(mandatory))
	}
}

// The M_WLNET ladder contract: ONE removable module that grows only by
// measured workload-sourced denial attribution, never carries
// server/listener authority, and is removed at closure.
func TestF12P17LadderAuthorityContract(t *testing.T) {
	script, err := os.ReadFile("scripts/release-2.4-f12p17-guest.sh")
	if err != nil {
		t.Fatalf("read guest script: %v", err)
	}
	s := string(script)
	const module = "M_WLNET=docker_helper_diag_f12p17_wlnet"
	if !strings.Contains(s, module) {
		t.Fatal("the M_WLNET module constant is missing")
	}
	// the module is in the unload walk (removable at closure)
	if unload := s[strings.Index(s, "unload_all_diag() {"):]; !strings.Contains(unload[:strings.Index(unload, "\n}")], "$M_WLNET") {
		t.Fatal("the M_WLNET module is not removed by the unload walk")
	}
	// the listener surface is exactly the listener authority: any
	// listen/accept/name_bind request stops the ladder, and so does a
	// bind toward a non-self target (the port-binding sense)
	if !strings.Contains(s, "P17_LISTENER_PERMS='listen accept name_bind'") {
		t.Fatal("the listener-permission contract line is missing or changed")
	}
	if !strings.Contains(s, "bind whose target is a port type (the port-binding sense)") {
		t.Fatal("the port-binding-sense bind conflict is missing")
	}
	// the ladder classes are exactly the client socket classes
	if !strings.Contains(s, "P17_LADDER_CLASSES='udp_socket tcp_socket'") {
		t.Fatal("the ladder class allowlist is missing or changed")
	}
	// the conflict stops: a listener-authority request (or a port-
	// binding-sense bind) must stop the ladder, never be granted
	if !strings.Contains(s, "CONFLICT: a measured workload denial requests withheld listener authority") {
		t.Fatal("the listener-permission conflict stop is missing")
	}
	if !strings.Contains(s, "CONFLICT: a measured workload bind denial names a non-self target") {
		t.Fatal("the port-binding-sense conflict stop is missing")
	}
	// the grant paths only ever emit the workload subject
	for _, want := range []string{
		"wlnet_row_self()",
		"wlnet_row_port()",
		"wlnet_collect_new_denials",
		"wlnet_restore_final",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("the ladder machinery is missing %q", want)
		}
	}
	// the row writers hard-code the workload domain as the subject
	selfFn := s[strings.Index(s, "wlnet_row_self()"):]
	selfFn = selfFn[:strings.Index(selfFn, "\n}")]
	if !strings.Contains(selfFn, "$WL_DOMAIN") {
		t.Fatal("the self-row writer does not bind the workload domain as the subject")
	}
	portFn := s[strings.Index(s, "wlnet_row_port()"):]
	portFn = portFn[:strings.Index(portFn, "\n}")]
	if !strings.Contains(portFn, "$WL_DOMAIN") {
		t.Fatal("the port-row writer does not bind the workload domain as the subject")
	}
	// the resolver switch must restore on every exit path
	if !strings.Contains(s, "trap 'p17_resolv_restore' EXIT") {
		t.Fatal("the resolv.conf fail-safe restore trap is missing")
	}
	// the baseline-reproduction arm refuses to continue on an
	// unexpectedly successful no-authority build
	if !strings.Contains(s, "the P15 ground truth is not reproduced in this environment") {
		t.Fatal("the baseline reproduction fail-closed guard is missing")
	}
	// the withdrawal control refuses to accept an unnecessary ladder
	if !strings.Contains(s, "the granted authority is not necessary and the sufficiency evidence is invalid") {
		t.Fatal("the withdrawal-control fail-closed guard is missing")
	}
	// the probe fixture's RUN steps swallow their own failures so one
	// arm exercises the whole probe sequence
	if !strings.Contains(s, "probe)\n      # the P17 DNS/R18 + isolation probe fixture") {
		t.Fatal("the probe fixture kind is missing from write_fixture")
	}
}

// The P17 verdict table carries exactly the twenty-one contracted
// verdicts.
func TestF12P17VerdictTable(t *testing.T) {
	script, err := os.ReadFile("scripts/release-2.4-f12p17-guest.sh")
	if err != nil {
		t.Fatalf("read guest script: %v", err)
	}
	s := string(script)
	start := strings.Index(s, "REFERENCE-ENVIRONMENT-IDENTITY=$V_ENV")
	if start < 0 {
		t.Fatal("the P17 verdict table is missing")
	}
	end := strings.Index(s[start:], "DIAGNOSTIC-CLEANUP=$V_DCLEAN")
	if end < 0 {
		t.Fatal("the P17 verdict table is truncated")
	}
	table := s[start : start+end+len("DIAGNOSTIC-CLEANUP=$V_DCLEAN")]
	for _, want := range []string{
		"REFERENCE-ENVIRONMENT-IDENTITY",
		"BASELINE-FAILURE-REPRODUCTION",
		"MINIMIZED-COMPOSITION-IDENTITY",
		"NETWORK-AUTHORITY-NECESSITY",
		"NETWORK-AUTHORITY-SUFFICIENCY",
		"WORKLOAD-DNS-RESOLUTION",
		"PACKAGE-REPOSITORY-ACQUISITION",
		"CANONICAL-BUILD-FUNCTIONALITY",
		"IMAGE-CONTENT-VERIFICATION",
		"IMAGE-CONFIGURATION-VERIFICATION",
		"HOST-LOOPBACK-ISOLATION",
		"MANAGEMENT-PLANE-ISOLATION",
		"CROSS-OPERATION-NETWORK-ISOLATION",
		"INBOUND-CONNECTIVITY-BOUNDARY",
		"EGRESS-SCOPE-CHARACTERIZATION",
		"R18-EVIDENCE-RECONCILIATION",
		"FILESYSTEM-SECURITY-INVARIANTS",
		"EFFECTIVE-AUTHORITY-DELTA",
		"HARNESS-EVIDENCE-INTEGRITY",
		"POLICY-RESTORE",
		"DIAGNOSTIC-CLEANUP",
	} {
		if !strings.Contains(table, want+"=$V_") {
			t.Fatalf("the verdict table is missing %q", want)
		}
	}
}

// The dispatch wiring: the f12p17 mode must be reachable end to end,
// ride the reference-environment contract, resolve the promoted .pp
// digest, and be accepted by both verdict extractors.
func TestF12P17Wiring(t *testing.T) {
	orch, err := os.ReadFile("scripts/release-2.4-r7-diag-tw-selinux-vm.sh")
	if err != nil {
		t.Fatalf("read orchestrator: %v", err)
	}
	o := string(orch)
	for _, want := range []string{
		"f12p17) GUEST_SCRIPT='release-2.4-f12p17-guest.sh' ;;",
		"R7-F12P(6|6A|7|8|9|10|12|14|14A|14R3|15|17B|17)-VERDICT",
		"export F12P17_EXPECTED_PP_SHA256=",
		"[ \"$R7_MODE\" = f12p17 ]",
	} {
		if !strings.Contains(o, want) {
			t.Fatalf("the orchestrator is missing %q", want)
		}
	}
	// both verdict-extraction sites must know the P17 tag
	if got := strings.Count(o, `"$R7_MODE" = "f12p17"`); got < 4 {
		t.Fatalf("the orchestrator names the f12p17 mode only %d times (want >= 4)", got)
	}
	wf, err := os.ReadFile(".github/workflows/release-2.4-r7-diag.yml")
	if err != nil {
		t.Fatalf("read workflow: %v", err)
	}
	w := string(wf)
	for _, want := range []string{
		"f12p17 = the R7-F12-P17 workload client-network functional and isolation validation",
		"inputs.mode != 'f12p17'",
		"inputs.mode == 'f12p17'",
		"F12P17_EXPECTED_PP_SHA256=$REF",
	} {
		if !strings.Contains(w, want) {
			t.Fatalf("the workflow is missing %q", want)
		}
	}
	// the harness driver runs the P17 suite and stubs its digest pin
	hr, err := os.ReadFile("scripts/release-2.4-f12p6a-harness-regression.sh")
	if err != nil {
		t.Fatalf("read harness: %v", err)
	}
	h := string(hr)
	for _, want := range []string{
		"run_suite release-2.4-f12p17-guest.sh F12P17_ R7-F12P17 f12p17-verdict-table.txt",
		"export F12P17_EXPECTED_PP_SHA256=n/a",
	} {
		if !strings.Contains(h, want) {
			t.Fatalf("the harness driver is missing %q", want)
		}
	}
}
