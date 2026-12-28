package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestF12P19cNoCrossReferencingLocalDeclarations(t *testing.T) {
	data, err := os.ReadFile("scripts/release-2.4-f12p19c-guest.sh")
	if err != nil {
		t.Fatalf("read P19c guest script: %v", err)
	}
	assign := regexp.MustCompile(`(?:^|\s)([A-Za-z_][A-Za-z0-9_]*)=`)
	for i, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if !strings.HasPrefix(line, "local ") && !strings.HasPrefix(line, "declare ") {
			continue
		}
		body := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(line, "local"), "declare"))
		if semi := strings.Index(body, ";"); semi >= 0 {
			body = strings.TrimSpace(body[:semi])
		}
		matches := assign.FindAllStringSubmatchIndex(body, -1)
		for m, match := range matches {
			name := body[match[2]:match[3]]
			rhsStart := match[1]
			rhsEnd := len(body)
			if m+1 < len(matches) {
				rhsEnd = matches[m+1][0]
			}
			rhs := body[rhsStart:rhsEnd]
			if regexp.MustCompile(`\$\{?` + regexp.QuoteMeta(name) + `\b`).MatchString(rhs) {
				t.Errorf("line %d: local %s uses itself in its own assignment: %s", i+1, name, line)
			}
			for j := 0; j < m; j++ {
				prev := body[matches[j][2]:matches[j][3]]
				if regexp.MustCompile(`\$\{?` + regexp.QuoteMeta(prev) + `\b`).MatchString(rhs) {
					t.Errorf("line %d: local %s uses earlier same-command local %s: %s", i+1, name, prev, line)
				}
			}
		}
	}
}

func TestR7P19RetryWiringAndMandatoryEvidence(t *testing.T) {
	orch, err := os.ReadFile("scripts/release-2.4-r7-diag-tw-selinux-vm.sh")
	if err != nil {
		t.Fatalf("read orchestrator: %v", err)
	}
	o := string(orch)
	for _, want := range []string{
		`DECISION="$(r7_diag_retry_decision "$VERDICT" "$attempt" "$ATTEMPTS" "$RUNNER_TEMP/r7-diag-guest.log")"`,
		`case "$(r7_diag_final_exit "$FINAL_VERDICT")" in`,
	} {
		if !strings.Contains(o, want) {
			t.Errorf("orchestrator is missing canonical retry/final-exit wiring %q", want)
		}
	}
	if strings.Contains(o, `"$P19_VERDICT_PREFIX"PASS*|"$P19_VERDICT_PREFIX"UNRESOLVED-CONFLICT*`) {
		t.Error("P19/P19c branch still bypasses the canonical retry owner")
	}
	if strings.Contains(o, `"$FINAL_TAG"PASS*|"$FINAL_TAG"UNRESOLVED-CONFLICT*|"$FINAL_TAG"UNRESOLVED*)`) {
		t.Error("P19/P19c final verdict block still treats UNRESOLVED as a successful completion")
	}
	collect := strings.Index(o, `cp "$RUNNER_TEMP/r7-diag-guest.log" "$EVIDENCE_DIR/guest-attempt$attempt.log"`)
	tarCollect := strings.Index(o, `vm_ssh_argv ev_ssh "tar -C '$GUEST_EVIDENCE_DIR' -czf - ."`)
	boundedEvidence := strings.Index(o, `r7_bounded_capture "$R7_EVIDENCE_TIMEOUT_SECONDS" "$EVIDENCE_DIR/guest-evidence-attempt$attempt.tar.gz"`)
	p19Branch := strings.Index(o, `elif [ "$R7_MODE" = "f12p19a" ] || [ "$R7_MODE" = "f12p19c" ] || [ "$R7_MODE" = "f12p19c-qualify" ]; then`)
	if collect < 0 || tarCollect < 0 || boundedEvidence < 0 || p19Branch < 0 || collect > p19Branch || tarCollect > p19Branch || boundedEvidence > p19Branch {
		t.Error("guest evidence collection is not mandatory before the P19 retry/verdict decision")
	}
	if strings.Count(o, `log "collect guest evidence`) < 1 {
		t.Error("orchestrator has no evidence collection owner for the retry loop")
	}
	vmLib, err := os.ReadFile("scripts/uat-vm-tumbleweed.sh")
	if err != nil {
		t.Fatalf("read VM cleanup lib: %v", err)
	}
	if !strings.Contains(string(vmLib), "trap vm_cleanup_exit EXIT") {
		t.Error("bounded VM cleanup trap is not registered as an EXIT trap")
	}
	wf, err := os.ReadFile(".github/workflows/release-2.4-r7-diag.yml")
	if err != nil {
		t.Fatalf("read workflow: %v", err)
	}
	w := string(wf)
	if !strings.Contains(w, "name: release-2.4-r7-diag-selinux-vm-${{ github.run_id }}-${{ github.run_attempt }}") ||
		!strings.Contains(w, "if: always()") {
		t.Error("workflow evidence upload is not mandatory/always")
	}
	pol, err := os.ReadFile("scripts/release-2.4-r7-diag-retry-policy.sh")
	if err != nil {
		t.Fatalf("read retry policy: %v", err)
	}
	p := string(pol)
	for _, want := range []string{
		"R7-F12P19A-CONFLICT",
		"R7-F12P19C-CONFLICT",
		`*"-VERDICT=UNRESOLVED-CONFLICT"*`,
		`*"-VERDICT=UNRESOLVED"*`,
	} {
		if !strings.Contains(p, want) {
			t.Errorf("canonical retry policy is missing P19 handling %q", want)
		}
	}
}

func TestR7P19DeterministicFailureStillCollectsEvidence(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash unavailable")
	}
	dir := t.TempDir()
	logPath := filepath.Join(dir, "guest.log")
	if err := os.WriteFile(logPath, []byte(
		"[release-2.4-f12p19c] C: corrected candidate BUILD\n"+
			"[release-2.4-f12p19c] FAILED: new candidate service activation failed\n"+
			strings.Repeat("================ QEMU SERIAL LOG ================\nWelcome to openSUSE\n", 90),
	), 0o600); err != nil {
		t.Fatalf("write guest log: %v", err)
	}
	evidence := filepath.Join(dir, "evidence")
	if err := os.MkdirAll(evidence, 0o700); err != nil {
		t.Fatalf("mkdir evidence: %v", err)
	}
	script := `set -e
source scripts/release-2.4-r7-diag-retry-policy.sh
attempts=0
for attempt in 1 2 3; do
  attempts=$attempt
  cp "$1" "$2/guest-attempt$attempt.log"
  verdict=""
  decision="$(r7_diag_retry_decision "$verdict" "$attempt" 3 "$1")"
  case "$decision" in
    terminate-script-failure|terminate|complete) break ;;
    retry|retry-infra) ;;
    *) exit 9 ;;
  esac
done
printf 'attempts=%s\n' "$attempts"
test -f "$2/guest-attempt1.log"
test ! -e "$2/guest-attempt2.log"
`
	out, err := exec.Command("bash", "-c", script, "--", logPath, evidence).CombinedOutput()
	if err != nil {
		t.Fatalf("deterministic-failure evidence simulation failed: %v\n%s", err, out)
	}
	if strings.TrimSpace(string(out)) != "attempts=1" {
		t.Fatalf("deterministic failure ran %q attempts, want 1", out)
	}
}
