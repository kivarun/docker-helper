package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The R7-F12-P15 canonical fixture identity: the guest script's embedded
// canonical consumer fixture must be byte-identical to the repository
// owner (scripts/uat-blackbox.sh phase 6). The canonical BUILD round
// measures the real UAT fixture through the production chain; a drifting
// copy would measure a different requirement than the consumer round's
// contract.
func TestF12P15CanonicalFixtureMatchesOwner(t *testing.T) {
	script, err := os.ReadFile("scripts/release-2.4-f12p15-guest.sh")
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

// The P15 mandatory-gate list and the harness P15 suite seed list must
// stay in lockstep: the completeness gate fails closed over exactly the
// gates the round is required to record, and the false-pass driver
// seeds exactly that set.
func TestF12P15HarnessSeedlistMatchesMandatoryGates(t *testing.T) {
	guest, err := os.ReadFile("scripts/release-2.4-f12p15-guest.sh")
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
	sstart := strings.Index(h, "run_suite release-2.4-f12p15-guest.sh")
	if sstart < 0 {
		t.Fatal("the harness does not run the F12-P15 suite")
	}
	send := strings.Index(h[sstart:], "if [ -n \"$FAILED_CASES\" ]; then")
	// the R13/R14 focused-regression cases follow: bound the extraction
	// at the next section so the seed comparison covers only this suite
	if next := strings.Index(h[sstart:], "# ================= f12p15 R13/R14 focused regression"); next >= 0 && next < send {
		send = next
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
			t.Fatalf("mandatory gate %q is not seeded in the harness F12-P15 suite", gte)
		}
	}
	if len(seedSet) != len(mandatory) {
		t.Fatalf("the harness seed list (%d entries) diverges from the mandatory list (%d entries)", len(seedSet), len(mandatory))
	}
}

// The R13/R14 focused regression cases must run against the real P15
// machinery in the harness driver: the six D-cases protect the R3a
// properties (an unobserved transition cannot be manufactured by a
// successful build, a failed positive control invalidates the dependent
// comparison, unreached stays UNRESOLVED, the complete-record
// classification, unattributed never a confirmed property, a missing
// raw capture fails closed).
func TestF15R13R14FocusedRegressionsRegistered(t *testing.T) {
	harness, err := os.ReadFile("scripts/release-2.4-f12p6a-harness-regression.sh")
	if err != nil {
		t.Fatalf("read harness: %v", err)
	}
	h := string(harness)
	for _, c := range []string{
		"run_case \"D1[p15]-success-cannot-manufacture-unobserved-transition\"",
		"run_case \"D2[p15]-failed-positive-control-invalidates-comparison\"",
		"run_case \"D3[p15]-unreached-stays-unresolved\"",
		"run_case \"D4[p15]-complete-record-classification\"",
		"run_case \"D5[p15]-unattributed-denial-not-a-confirmed-property\"",
		"run_case \"D6[p15]-missing-raw-capture-fails-closed\"",
	} {
		if !strings.Contains(h, c) {
			t.Fatalf("the focused regression case is missing: %s", c)
		}
	}
}
