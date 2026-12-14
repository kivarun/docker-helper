package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The R7-F12-P10 canonical fixture identity: the guest script's embedded
// canonical consumer fixture must be byte-identical to the repository
// owner (scripts/uat-blackbox.sh phase 6). The canonical BUILD round
// measures the real UAT fixture through the production chain; a drifting
// copy would measure a different requirement than the consumer round's
// contract.
func TestF12P10CanonicalFixtureMatchesOwner(t *testing.T) {
	script, err := os.ReadFile("scripts/release-2.4-f12p10-guest.sh")
	if err != nil {
		t.Fatalf("read guest script: %v", err)
	}
	const marker = "cat > \"$WS/ctx-f12p10-canonical/Dockerfile\" <<'CANONEOF'"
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
