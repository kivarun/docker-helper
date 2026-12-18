#!/bin/bash
# release-2.4-f12p6a-harness-regression.sh — the R7-F12 harness
# false-pass regression driver.
#
# Exercised here are the ACTUAL shipped guest implementations (the
# F12-P6 through F12-P12 guest scripts): the phase loop, the self-validating
# marks, the mandatory-evidence completeness gate, the verdict-table
# regeneration and the final verdict composition all run exactly as in
# production. Only the PER-PHASE BEHAVIOR is overridden — through the
# scripts' documented test seams (F12P*_PHASE_HOOK per suite),
# which the scripts source themselves and which stay inactive unless
# this driver sets them. No production behavior is modeled; the driver
# is a prosecutor that stages evidence states and lets the real
# machinery reach a verdict.
#
# The same six cases run against EACH suite (the F12-P6 machinery and
# the F12-P7 machinery share the shape but carry their own gate
# families and mandatory lists, so each is exercised explicitly):
#   C1 a failed phase must not be marked; the next attempt re-measures it
#   C2 a stale verdict table from an earlier invocation cannot stand in
#      for the fresh one (s4 always re-runs and regenerates)
#   C3 a resumed invocation with a mismatched ledger and every phase
#      marked must print FAILED (the exact P6 false-pass shape)
#   C4 missing mandatory gate evidence fails closed (the completeness
#      gate in the real s4)
#   C5 an interrupted final attempt (s4 killed mid-generation) leaves no
#      new marker and the next run regenerates the full verdict
#   C6 a legitimately completed invocation resumes cleanly
#
# Output: per-case PASS/FAIL lines and a summary rc; the caller (the
# Go test) fails the round when any case regresses.

set -u
# guest-script environment stubs: the hooked run never executes a
# production phase, so no VM artifacts are touched
export R7_ARTIFACT=/dev/null
export R7_ARTIFACT_SHA256=n/a
export F12P6_EXPECTED_PP_SHA256=n/a
export F12P7_EXPECTED_PP_SHA256=n/a
export F12P8_EXPECTED_PP_SHA256=n/a
export F12P9_EXPECTED_PP_SHA256=n/a
export F12P10_EXPECTED_PP_SHA256=n/a
export F12P12_EXPECTED_PP_SHA256=n/a
export F12P14_EXPECTED_PP_SHA256=n/a
export F12P14A_EXPECTED_PP_SHA256=n/a
export F12P15_EXPECTED_PP_SHA256=n/a
export F12P17_EXPECTED_PP_SHA256=n/a
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d /tmp/f12-harness-regression.XXXXXX)"
if [ -n "${F12_KEEP_WORK:-}" ]; then
  echo "KEEP-WORK=$WORK" >&2
else
  trap 'rm -rf "$WORK"' EXIT
fi

FAILED_CASES=""

run_case() { # $1=case-tag $2+=the probe function
  local tag="$1"
  shift
  if "$@"; then
    echo "C: $tag PASS"
  else
    echo "C: $tag FAIL"
    FAILED_CASES="$FAILED_CASES $tag"
  fi
}

make_hook() { # $1=hookfile; the hook redefines run_phase only (the
  # loop, marks, completeness gate and verdict composition are real).
  # The staged-closure helper is emitted INTO the hook because the hook
  # runs inside the guest bash, not the driver process.
  { printf 'stage_and_summarize() {\n  %s\n  phase_s4_summarize\n}\n' "$SUITE_STAGE4"; cat; } > "$1"
}

# ------------------------------------------------------------- suite
# per-suite state: the guest script, its env prefix, its verdict tag,
# its verdict-table file, its mandatory-gate seed list and the closure
# gates the hook must stage before the REAL summarizer runs
SUITE_SCRIPT="" SUITE_PREFIX="" SUITE_TAG="" SUITE_TABLE="" SUITE_STAGE4=""
SUITE_C3_GATE="" SUITE_C3_PHASE="" SUITE_C3_DEMOTE=""
SUITE_C6_S1_GATE="" SUITE_C6_S2_GATE="" SUITE_C6_S3_GATE=""
SUITE_C6_PHASES="4"

seed_ledger_clean() { # $1=evid; the suite's mandatory-gate seed list
  local E="$1"
  {
    for g in $SUITE_SEEDLIST completeness.mandatory-gates-all-present; do
      printf '%s: expected=ok measured=ok MATCH\n' "$g"
    done
  } > "$E/expectation-mismatches.txt"
}
guest_run() { # $1=evid $2=state $3=hook $4=outfile (stdout capture)
  local evid="$1" state="$2" hook="$3" out="$4"
  mkdir -p "$evid" "$state" "$WORK"
  env "${SUITE_PREFIX}PHASE_HOOK=$hook" R7_EVIDENCE_DIR="$evid" \
      "${SUITE_PREFIX}STATE_DIR=$state" \
      bash "$SUITE_SCRIPT" > "$out" 2>>"$evid/stderr.txt"
}

# ---------------------------------------------------------------- C1
c1_probe() {
  local E="$WORK/${SUITE_TAG}-c1-ev" S="$WORK/${SUITE_TAG}-c1-st" H="$WORK/c1-hook.sh"
  make_hook "$H" <<'HOOK'
run_phase() {
  case "$1" in
    p0)
      # the phase's measured surface: one legitimate mismatch
      expect_eq 'p0.no-permanent-key-authority-toward-workload' '0' '1'
      ;;
    *) return 0 ;;
  esac
}
HOOK
  guest_run "$E" "$S" "$H" "$E/attempt1.txt"
  grep -q '^p0$' "$S/phase-done" && { echo "C1: the failed phase WAS marked (the pre-fix behavior)"; return 1; }
  # second attempt: p0 must re-run and stay unmarked while failing
  guest_run "$E" "$S" "$H" "$E/attempt2.txt"
  grep -q '^p0$' "$S/phase-done" && { echo "C1: the failed phase WAS marked after re-entry"; return 1; }
  grep -aq "$SUITE_TAG-VERDICT=FAILED" "$E/attempt2.txt" \
    || { echo "C1: the verdict did not read FAILED with a live mismatch"; return 1; }
  # the phase then behaves: the real loop marks it; the verdict turns
  # PASS
  make_hook "$H" <<'HOOK'
run_phase() {
  case "$1" in
    p0)
      expect_eq 'p0.no-permanent-key-authority-toward-workload' '0' '0'
      ;;
    *) return 0 ;;
  esac
}
HOOK
  guest_run "$E" "$S" "$H" "$E/attempt3.txt"
  grep -q '^p0$' "$S/phase-done" || { echo "C1: the clean phase was not marked"; return 1; }
  grep -aq "$SUITE_TAG-VERDICT=PASS" "$E/attempt3.txt" \
    || { echo "C1: the legit completion did not read PASS"; return 1; }
  return 0
}

# ---------------------------------------------------------------- C2
c2_probe() {
  local E="$WORK/${SUITE_TAG}-c2-ev" S="$WORK/${SUITE_TAG}-c2-st" H="$WORK/c2-hook.sh"
  mkdir -p "$E" "$S"
  seed_ledger_clean "$E"
  printf '%s\n' "STALE-TABLE-MARKER=MISMATCH (stale)" > "$E/$SUITE_TABLE"
  local ph
  for ph in p0 s1 s2 s3; do printf '%s\n' "$ph" >> "$S/phase-done"; done
  make_hook "$H" <<'HOOK'
run_phase() {
  case "$1" in
    s4) stage_and_summarize ;;
    *) return 0 ;;
  esac
}
HOOK
  guest_run "$E" "$S" "$H" "$E/run.txt"
  grep -aq 'stale' "$E/$SUITE_TABLE" \
    && { echo "C2: the stale verdict table survived the s4 regeneration"; return 1; }
  grep -aq "$SUITE_TAG-VERDICT=PASS" "$E/run.txt" \
    || { echo "C2: the legit fresh run did not read PASS"; return 1; }
  return 0
}

# ---------------------------------------------------------------- C3
c3_probe() {
  local E="$WORK/${SUITE_TAG}-c3-ev" S="$WORK/${SUITE_TAG}-c3-st" H="$WORK/c3-hook.sh"
  mkdir -p "$E" "$S"
  seed_ledger_clean "$E"
  # the residue of the defective invocation: a LIVE mismatch in the
  # failing family beside a completion mark for its phase
  printf '%s\n' "$SUITE_C3_GATE: expected=present measured=absent MISMATCH" >> "$E/expectation-mismatches.txt"
  local ph
  for ph in p0 s1 s2 s3 s4; do printf '%s\n' "$ph" >> "$S/phase-done"; done
  make_hook "$H" <<'HOOK'
# the re-measurement of the failing phase keeps failing (the honest
# live state)
run_phase() {
  case "$1" in
    "$SUITE_C3_PHASE") expect_eq "$SUITE_C3_GATE" 'present' 'absent' ;;
    s4) stage_and_summarize ;;
    *) return 0 ;;
  esac
}
HOOK
  guest_run "$E" "$S" "$H" "$E/run.txt"
  grep -aq 'completion mark withdrawn' "$E/run.txt" \
    || { echo "C3: the stale mark was not healed"; return 1; }
  grep -aq "$SUITE_TAG-VERDICT=PASS" "$E/run.txt" \
    && { echo "C3: a stale-marked round with a live mismatch printed PASS (the P6 false pass)"; return 1; }
  grep -aq "$SUITE_TAG-VERDICT=FAILED" "$E/run.txt" \
    || { echo "C3: no FAILED verdict over the live mismatch"; return 1; }
  # the s4 table regeneration must reflect the demotion of the failing
  # family from the CURRENT ledger
  grep -aq "$SUITE_C3_DEMOTE" "$E/$SUITE_TABLE" \
    || { echo "C3: the regenerated table did not demote the failing family"; return 1; }
  return 0
}

# ---------------------------------------------------------------- C4
c4_probe() {
  local E="$WORK/${SUITE_TAG}-c4-ev" S="$WORK/${SUITE_TAG}-c4-st" H="$WORK/c4-hook.sh"
  make_hook "$H" <<'HOOK'
# every phase behaves; p0 emits NOTHING at all (its mandatory gate
# evidence is missing entirely); s4 runs the REAL summarizer
run_phase() {
  case "$1" in
    p0) return 0 ;;
    s4) stage_and_summarize ;;
    *) return 0 ;;
  esac
}
HOOK
  guest_run "$E" "$S" "$H" "$E/run.txt"
  grep -aq 'completeness.mandatory-gates-all-present: .* MISMATCH' "$E/expectation-mismatches.txt" \
    || { echo "C4: the completeness gate did not fire on missing evidence"; return 1; }
  grep -aq "$SUITE_TAG-VERDICT=FAILED" "$E/run.txt" \
    || { echo "C4: missing mandatory evidence did not fail the round closed"; return 1; }
  return 0
}

# ---------------------------------------------------------------- C5
c5_probe() {
  local E="$WORK/${SUITE_TAG}-c5-ev" S="$WORK/${SUITE_TAG}-c5-st" H="$WORK/c5-hook.sh"
  make_hook "$H" <<'HOOK'
run_phase() {
  case "$1" in
    s4)
      # simulate the interruption: a partial gate line, then die in
      # place before the verdict composition completes
      expect_eq 'policyr.deny-again-gate1-refusal' 'refused' 'refused'
      sleep 30
      ;;
    *) return 0 ;;
  esac
}
HOOK
  mkdir -p "$E" "$S"
  env "${SUITE_PREFIX}PHASE_HOOK=$H" R7_EVIDENCE_DIR="$E" "${SUITE_PREFIX}STATE_DIR=$S" \
      bash "$SUITE_SCRIPT" > "$E/txt" 2>>"$E/stderr.txt" &
  local BGPID=$!
  sleep 3
  kill -9 "$BGPID" 2>/dev/null
  wait "$BGPID" 2>/dev/null
  grep -q '^s4$' "$S/phase-done" && { echo "C5: an interrupted s4 got marked"; return 1; }
  # the next invocation re-runs s4 and completes cleanly
  make_hook "$H" <<'HOOK'
run_phase() {
  case "$1" in
    s4)
      expect_eq 'policyr.deny-again-gate1-refusal' 'refused' 'refused'
      ;;
    *) return 0 ;;
  esac
}
HOOK
  guest_run "$E" "$S" "$H" "$E/run2.txt"
  grep -aq "$SUITE_TAG-VERDICT=FAILED" "$E/run2.txt" \
    && { echo "C5: the resumed verdict stayed FAILED after a clean completion"; return 1; }
  grep -aq "$SUITE_TAG-VERDICT=PASS" "$E/run2.txt" \
    || { echo "C5: the resumed invocation did not complete"; return 1; }
  return 0
}

# ---------------------------------------------------------------- C6
c6_probe() {
  local E="$WORK/${SUITE_TAG}-c6-ev" S="$WORK/${SUITE_TAG}-c6-st" H="$WORK/c6-hook.sh"
  make_hook "$H" <<'HOOK'
run_phase() {
  case "$1" in
    p0) expect_eq 'p0.no-permanent-key-authority-toward-workload' '0' '0' ;;
    s1) expect_eq "$SUITE_C6_S1_GATE" 'ok' 'ok' ;;
    s2) expect_eq "$SUITE_C6_S2_GATE" 'ok' 'ok' ;;
    s3) expect_eq "$SUITE_C6_S3_GATE" 'ok' 'ok' ;;
    s4) expect_eq 'policyr.deny-again-gate1-refusal' 'refused' 'refused' ;;
  esac
}
HOOK
  guest_run "$E" "$S" "$H" "$E/run1.txt"
  guest_run "$E" "$S" "$H" "$E/run2.txt"
  # the completed-phase re-entry count: suites whose phase list is
  # longer than the classic four report their own count
  grep -ac 'already PASS' "$E/run2.txt" | grep -q "^${SUITE_C6_PHASES:-4}$" \
    || { echo "C6: the completed phases were not reported as re-entered"; return 1; }
  grep -aq "$SUITE_TAG-VERDICT=PASS" "$E/run2.txt" \
    || { echo "C6: the resumed legitimate invocation did not read PASS"; return 1; }
  return 0
}

run_suite() { # $1=script $2=prefix $3=tag $4=table $5=seedlist $6=stage4 $7..=fixtures
  SUITE_SCRIPT="$SCRIPT_DIR/$1"; SUITE_PREFIX="$2"; SUITE_TAG="$3"
  SUITE_TABLE="$4"; SUITE_SEEDLIST="$5"; SUITE_STAGE4="$6"
  SUITE_C3_GATE="$7"; SUITE_C3_PHASE="$8"; SUITE_C3_DEMOTE="${9}"
  SUITE_C6_S1_GATE="${10}"; SUITE_C6_S2_GATE="${11}"; SUITE_C6_S3_GATE="${12}"
  SUITE_C6_PHASES="${13:-4}"
  export SUITE_C3_GATE SUITE_C3_PHASE SUITE_C3_DEMOTE \
         SUITE_C6_S1_GATE SUITE_C6_S2_GATE SUITE_C6_S3_GATE SUITE_C6_PHASES
  [ -f "$SUITE_SCRIPT" ] || { echo "the guest script $SUITE_SCRIPT is missing" >&2; exit 2; }
  run_case "C1[$3]-failed-phase-not-marked-and-remeasured" c1_probe
  run_case "C2[$3]-stale-verdict-table-regenerated" c2_probe
  run_case "C3[$3]-stale-marked-ledger-mismatch-prints-FAILED" c3_probe
  run_case "C4[$3]-missing-mandatory-evidence-fails-closed" c4_probe
  run_case "C5[$3]-interrupted-final-attempt-regenerates" c5_probe
  run_case "C6[$3]-legitimate-reentry" c6_probe
}

# the C3/C6 per-suite fixtures: the failing gate, its owning phase, the
# demoted verdict row and the re-entry gates
run_suite release-2.4-f12p6-guest.sh F12P6_ R7-F12P6 f12p6-verdict-table.txt \
  'p0.no-permanent-key-authority-toward-workload
   s1baseline.key-rows-create-search-view
   setperm-loc.setperm-refused-verbatim
   setperm-loc.refusal-names-setattr
   isopres.r2.distinct-category-describe-refused
   initclosure.describe-succeeded
   setperm-comp.setperm-succeeded
   maskc.setperm-arg-matches-contract
   isopres.key-constraint-permset-and-expression-match
   effdelta.forward-delta-exactly-setattr
   kcrestore.context-restored-or-exec-replaced
   nextb.exec-direction-recorded
   policyr.deny-again-gate1-refusal
   s4-policy-sha' \
  "expect_eq 'policyr.deny-again-gate1-refusal' 'refused' 'refused'; expect_eq 's4-policy-sha' 'ok' 'ok'" \
  'initclosure.describe-succeeded' 's2' 'KEYRING-INITIALIZATION-CLOSURE=MISMATCH' \
  'setperm-loc.setperm-refused-verbatim' 'setperm-comp.setperm-succeeded' \
  'isopres.r2.distinct-category-describe-refused'

run_suite release-2.4-f12p7-guest.sh F12P7_ R7-F12P7 f12p7-verdict-table.txt \
  'p0.no-permanent-key-authority-toward-workload
   s1delta.comp-forward-delta-exactly-setattr
   effdelta.exec-forward-delta-exactly-entrypoint
   s1env.key-constraint-permset-and-expression-match
   initclosure.describe-succeeded
   setperm-comp.setperm-succeeded
   maskc.setperm-arg-matches-contract
   execloc.entrypoint-denial-avc
   execloc.attr-exec-write-succeeded
   execloc.exec-refused-recorded
   execloc.executable-object-recorded
   execloc.current-vs-prospective-recorded
   authrev.entrypoint-constraint-recorded
   s1env.file-constraint-render-captured
   s1env.membership.subject-type-listed
   s2env.membership.workload-type-listed
   initclosure.keycreate-assignment-row
   initclosure.session-keyring-join-row
   effdelta.exec-no-workload-securityt-authority
   transition.exec-succeeded
   transition.committed-domain-workload-t
   workload-exec.execution-evidence-recorded
   workload-exec.build-outcome-recorded
   lifecycle.post-exec-state-recorded
   lifecycle.committed-current-is-workload
   secboundary.workload-not-in-domain-attribute
   ctxid.committed-context-matches-requested
   authrev.workload-source-rows-exactly-one
   policyr.deny-again-gate1-refusal
   cleanup.diagnostic-modules-unloaded
   s4-policy-sha' \
  "expect_eq 'policyr.deny-again-gate1-refusal' 'refused' 'refused'; expect_eq 's4-policy-sha' 'ok' 'ok'; expect_eq 'cleanup.diagnostic-modules-unloaded' 'ok' 'ok'" \
  'initclosure.describe-succeeded' 's1' 'BASELINE-REPRODUCTION=MISMATCH' \
  'execloc.entrypoint-denial-avc' 'transition.exec-succeeded' \
  'policyr.deny-again-gate1-refusal'

run_suite release-2.4-f12p8-guest.sh F12P8_ R7-F12P8 f12p8-verdict-table.txt \
  'p0.no-permanent-key-authority-toward-workload
   p0.candidate-sha-matches
   p0.pp-digest-matches-accepted
   p0.product-and-constraint-modules-present
   p0.enforcing
   s1delta.comp-forward-delta-exactly-setattr
   s1delta.comp-no-workload-securityt-authority
   s2delta.forward-delta-exactly-entrypoint
   s1env.key-constraint-permset-and-expression-match
   initclosure.describe-succeeded
   setperm-comp.setperm-succeeded
   maskc.setperm-arg-matches-contract
   execloc.entrypoint-denial-avc
   execloc.attr-exec-write-succeeded
   execloc.exec-refused-recorded
   execloc.executable-object-recorded
   execloc.current-vs-prospective-recorded
   s2delta.entrypoint-constraint-recorded
   s1env.file-constraint-render-captured
   s1env.membership.subject-type-listed
   s1env.membership.workload-type-listed
   s2env.membership.workload-type-listed
   s2env.workload-not-in-domain-attribute
   initclosure.keycreate-assignment-row
   initclosure.session-keyring-join-row
   s2delta.no-workload-securityt-authority
   transition.exec-succeeded
   transition.committed-domain-workload-t
   ctxid.committed-context-matches-requested
   trarm.keyring-closure-proven-by-traced-s1-arm
   initcls.classification-written
   initcls.map-denial-present
   initcls.fduse-denial-present
   initcls.null-denial-present
   initcls.noatsecure-row-present
   initcls.siginh-rlimitinh-rows-present
   initcls.build-exit-code-recorded
   effdelta.payload-forward-delta-exactly-ladder
   authrev.workload-source-rows-exactly-ladder
   payload.build-completed-successfully
   payload.stamp-token-in-build-output
   payload.uid-token-in-build-output
   payload.ctx-token-in-build-output
   payload.loop-completed-token-in-build-output
   payload.evidence-not-image-export-inference
   payload.applet-exec-boundary-recorded
   lifecycle.observation-recorded
   lifecycle.post-exec-current-is-workload
   secboundary.workload-not-in-domain-attribute
   s3env.membership.workload-type-listed
   authrev.ladder-justification-recorded
   authrev.no-execute-row-for-the-workload
   effdelta.payload-backward-delta-empty
   effdelta.no-workload-securityt-authority
   s2delta.backward-delta-empty
   s2delta.workload-source-rows-exactly-one
   initcls.noatsecure-not-granted
   initcls.siginh-rlimitinh-not-granted
   initcls.no-further-row-granted-in-s2
   initcls.lifecycle-bounded-recorded
   trarm.keyring-closure-proven-by-traced-s1-arm
   policyr.deny-again-gate1-refusal
   cleanup.diagnostic-modules-unloaded
   cleanup.pure-store-assertion
   s4-policy-sha' \
  "expect_eq 'policyr.deny-again-gate1-refusal' 'refused' 'refused'; expect_eq 's4-policy-sha' 'ok' 'ok'; expect_eq 'cleanup.diagnostic-modules-unloaded' 'ok' 'ok'; expect_eq 'cleanup.pure-store-assertion' 'ok' 'ok'; printf 'observed\n' > \"\$EVIDENCE_DIR/lifecycle.exec-attr-state\"" \
  'payload.build-completed-successfully' 's3' 'WORKLOAD-PAYLOAD-EXECUTION=MISMATCH' \
  'execloc.entrypoint-denial-avc' 'transition.exec-succeeded' \
  'payload.build-completed-successfully'

run_suite release-2.4-f12p9-guest.sh F12P9_ R7-F12P9 f12p9-verdict-table.txt \
  'p0.candidate-sha-matches
   p0.pp-digest-matches-accepted
   p0.product-and-constraint-modules-present
   p0.enforcing
   p0.no-permanent-key-authority-toward-workload
   s1delta.no-workload-securityt-authority
   s1env.key-constraint-permset-and-expression-match
   s1env.file-constraint-render-captured
   s1env.membership.workload-type-listed
   s1env.workload-not-in-domain-attribute
   baseline.build-completed
   baseline.stamp-token-in-build-output
   baseline.loop-completed-token-in-build-output
   baseline.builtin-only-fixture-correct
   transition.exec-succeeded
   transition.committed-domain-workload-t
   ctxid.committed-context-matches-requested
   execmodel.classification-written
   execmodel.applet-terminal-in-build-output
   execmodel.applet-token-in-build-output
   s2delta.no-self-transition-row
   s2delta.pivot-module-withdrawn
   effdelta.no-workload-securityt-authority
   secboundary.workload-not-in-domain-attribute
   s3env.membership.workload-type-listed
   external.s2-support-classification-present
   external.walk-derivation-recorded
   external.command-executed-with-attributable-evidence
   external.build-completed
   external.probe-executed-token-in-build-output
   external.probe-uid-in-build-output
   external.probe-exit-status-in-build-output
   external.shell-dispatch-true-token-in-build-output
   external.builtin-stamp-still-correct
   external.builtin-loop-still-correct
   external.probe-context-report-recorded
   lifecycle.source-review-recorded
   policyr.deny-again-gate1-refusal
   cleanup.diagnostic-modules-unloaded
   cleanup.pure-store-assertion
   s4-policy-sha' \
  "expect_eq 'policyr.deny-again-gate1-refusal' 'refused' 'refused'; expect_eq 's4-policy-sha' 'ok' 'ok'; expect_eq 'cleanup.diagnostic-modules-unloaded' 'ok' 'ok'; expect_eq 'cleanup.pure-store-assertion' 'ok' 'ok'; printf 'unobserved\n' > \"\$EVIDENCE_DIR/lifecycle.exec-attr-state\"" \
  'external.build-completed' 's3' 'EXTERNAL-COMMAND-EXECUTION=MISMATCH' \
  'baseline.build-completed' 'execmodel.classification-written' \
  'external.build-completed'

run_suite release-2.4-f12p10-guest.sh F12P10_ R7-F12P10 f12p10-verdict-table.txt \
  'p0.candidate-sha-matches
   p0.pp-digest-matches-accepted
   p0.product-and-constraint-modules-present
   p0.enforcing
   p0.no-permanent-key-authority-toward-workload
   s1env.kernel-release-recorded
   s1env.pp-digest-matches-accepted
   s1env.enforcing
   s1env.two-product-modules
   s1env.accepted-composition-captured
   s1delta.no-workload-securityt-authority
   s1env.workload-not-in-domain-attribute
   s1env.membership.workload-type-listed
   s1env.key-constraint-permset-and-expression-match
   s1env.file-constraint-render-captured
   baseline.build-completed
   baseline.stamp-token-in-build-output
   baseline.loop-completed-token-in-build-output
   external.build-completed
   external.probe-executed-token-in-build-output
   external.probe-exit-status-in-build-output
   external.shell-dispatch-true-token-in-build-output
   external.builtin-still-correct
   necessity.ent-classification-recorded
   canonical.fixture-three-instructions
   canonical.fixture-user-directive-verbatim
   canonical.fixture-run-instruction-verbatim
   canonical.stage-classification-recorded
   canonical.boundary-classification-recorded
   canonical.build-executed
   s2delta.no-composition-change
   regression.baseline-build-completed
   regression.baseline-stamp-token
   regression.baseline-loop-completed
   regression.external-build-completed
   regression.external-probe-token
   regression.external-probe-exit
   regression.external-true-exit
   regression.external-loop-completed
   regression.committed-context-captured
   lifecycle.source-review-recorded
   policyr.deny-again-gate1-refusal
   cleanup.diagnostic-modules-unloaded
   cleanup.pure-store-assertion
   s4-policy-sha' \
  "expect_eq 'policyr.deny-again-gate1-refusal' 'refused' 'refused'; expect_eq 's4-policy-sha' 'ok' 'ok'; expect_eq 'cleanup.diagnostic-modules-unloaded' 'ok' 'ok'; expect_eq 'cleanup.pure-store-assertion' 'ok' 'ok'; printf 'unobserved\n' > \"\$EVIDENCE_DIR/lifecycle.exec-attr-state\"" \
  'canonical.build-executed' 's2' 'CANONICAL-BUILD-EXECUTION=MISMATCH' \
  'baseline.build-completed' 'canonical.stage-classification-recorded' \
  'canonical.build-executed'

run_suite release-2.4-f12p12-guest.sh F12P12_ R7-F12P12 f12p12-verdict-table.txt \
  'p0.candidate-sha-matches
   p0.pp-digest-matches-accepted
   p0.product-and-constraint-modules-present
   p0.enforcing
   p0.no-permanent-key-authority-toward-workload
   s1env.kernel-release-recorded
   s1env.pp-digest-matches-accepted
   s1env.enforcing
   s1env.two-product-modules
   s1env.accepted-composition-captured
   s1env.execute-no-trans-row-present
   s1delta.no-workload-securityt-authority
   s1env.workload-not-in-domain-attribute
   s1env.membership.workload-type-listed
   s1env.key-constraint-permset-and-expression-match
   s1env.file-constraint-render-captured
   baseline.build-completed
   baseline.stamp-token-in-build-output
   baseline.loop-completed-token-in-build-output
   external.build-completed
   external.probe-executed-token-in-build-output
   external.probe-exit-status-in-build-output
   external.shell-dispatch-true-token-in-build-output
   external.builtin-still-correct
   transition.exec-succeeded
   transition.committed-domain-workload-t
   ctxid.committed-context-matches-requested
   workload-exec.execution-evidence-recorded
   snaptype.no-preexisting-snapshots-transition
   snaptype.snapshotter-root-transition-present
   snaptype.content-container-transition-present
   snaptype.buildkitd-mirror-rows-present
   snaptype.manager-cleanup-rows-present
   snaptype.no-execute-authority-on-content-plane
   snaptype.category-preserved-on-all-content-entries
   snaptype.category-preserved-on-all-snaproot-entries
   authority.no-workload-rows-toward-new-types
   authority.workload-composition-unchanged
   s3auth.no-workload-rows-pre-arm
   s3auth.no-buildkitd-execute-on-content
   s3auth.no-workload-rows-post-arm
   s3auth.workload-composition-unchanged-post-arm
   s3auth.workload-domain-never-reached
   fromonly.build-completed
   fromonly.export-reached-in-build-output
   snaplabel.content-tree-classified
   snaplabel.snapshotter-root-classified
   snaplabel.snapshotter-root-is-the-first-snapshots-dir
   snaplabel.inner-container-is-the-second-snapshots-dir
   snaplabel.two-level-chain-observed
   snaplabel.runattempt-content-classified
   snaplabel.extracted-content-snap-type
   snaplabel.extracted-content-category-preserved
   snaptype.category-preserved-on-runattempt-content
   snapstate.label-poller-scans-positive
   snapstate.observed-opdirs
   snapstate.no-unexpected-content-plane-denial
   trusted.snapshotter-metadata-db-snaproot
   trusted.runc-native-dir-builder-state
   trusted.containerdmeta-db-builder-state
   trusted.no-snap-type-at-runc-native-level
   runattempt.build-refused
   denial.content-type-denial-present
   denial.exec-chain-perm-named
   denial.build-output-failure-recorded
   purge.new-type-subtrees-removed
   policyr.deny-again-gate1-refusal
   cleanup.diagnostic-modules-unloaded
   cleanup.pure-store-assertion
   s4-policy-sha' \
  "expect_eq 'policyr.deny-again-gate1-refusal' 'refused' 'refused'; expect_eq 's4-policy-sha' 'ok' 'ok'; expect_eq 'cleanup.diagnostic-modules-unloaded' 'ok' 'ok'; expect_eq 'cleanup.pure-store-assertion' 'ok' 'ok'; expect_eq 'purge.new-type-subtrees-removed' '0' '0'" \
  'fromonly.build-completed' 's2' 'SNAPSHOT-LIFECYCLE-COMPATIBILITY=MISMATCH' \
  'baseline.build-completed' 'snaptype.no-preexisting-snapshots-transition' \
  'runattempt.build-refused'

run_suite release-2.4-f12p14-guest.sh F12P14_ R7-F12P14 f12p14-verdict-table.txt \
  '   p0.candidate-sha-matches
   p0.pp-digest-matches-accepted
   p0.reference-manifest-complete
   p0.repo-provenance-verified
   p0.reference-identity-gate-recorded
   s1env.reference-policy-sha
   p0.product-and-constraint-modules-present
   p0.enforcing
   p0.no-permanent-key-authority-toward-workload
   s1env.kernel-release-recorded
   s1env.pp-digest-matches-accepted
   s1env.enforcing
   s1env.two-product-modules
   s1env.membership.workload-type-listed
   s1env.accepted-composition-captured
   s1env.execute-no-trans-row-present
   s1delta.no-workload-securityt-authority
   baseline.build-completed
   baseline.stamp-token-in-build-output
   baseline.loop-completed-token-in-build-output
   snaptype.no-preexisting-snapshots-transition
   snaptype.snapshotter-root-transition-present
   snaptype.content-container-transition-present
   snaptype.buildkitd-mirror-rows-present
   snaptype.manager-cleanup-rows-present
   snaptype.no-execute-authority-on-content-plane
   s1auth.no-workload-rows-toward-new-types
   s1auth.workload-composition-unchanged
   fromonly.build-completed
   fromonly.export-reached-in-build-output
   snapstate.label-poller-scans-positive
   snapstate.observed-opdirs
   snapstate.no-unexpected-content-plane-denial
   snaplabel.content-tree-classified
   snaplabel.snapshotter-root-classified
   snaplabel.snapshotter-root-is-the-first-snapshots-dir
   snaplabel.inner-container-is-the-second-snapshots-dir
   snaplabel.two-level-chain-observed
   snaplabel.runattempt-content-classified
   snaplabel.extracted-content-snap-type
   snaplabel.extracted-content-category-preserved
   snaptype.category-preserved-on-all-content-entries
   snaptype.category-preserved-on-all-snaproot-entries
   snaptype.category-preserved-on-runattempt-content
   trusted.snapshotter-metadata-db-snaproot
   trusted.runc-native-dir-builder-state
   trusted.containerdmeta-db-builder-state
   trusted.no-snap-type-at-runc-native-level
   s3auth.no-workload-rows-pre-arm
   s3auth.no-buildkitd-execute-on-content
   s3auth.no-workload-rows-post-arm
   s3auth.workload-composition-unchanged-post-arm
   s3auth.workload-domain-never-reached
   runattempt.build-refused
   denial.content-type-denial-present
   denial.exec-chain-perm-named
   denial.build-output-failure-recorded
   f14prep.workload-snap-rows-present
   f14prep.no-relabel-permission-on-content
   f14prep.no-workload-rows-toward-snaproot
   f14prep.no-workload-transition-toward-content
   f14prep.composition-delta-exactly-the-whitelist
   f14prep.buildkitd-composition-unchanged
   f14exec.delta-exactly-one-execute-row
   f14exec.no-map-or-execute-no-trans
   f14exec.no-other-subject-gains-content-rows
   f14obs.exact-readonly-observer-rows
   f14c.no-new-workload-rows-toward-builder-state
   f14mut1.build-completed
   f14mut1.marker-token-in-build-output
   f14mut1.busybox-digest-recorded
   f14mut1.op-tree-converged-at-terminal
   f14mut2.build-completed
   f14mut2.marker-token-in-build-output
   f14mut2.busybox-digest-recorded
   f14mut2.op-tree-converged-at-terminal
   f14img.mut1-content-verified
   f14img.mut1-no-selinux-xattrs-in-export
   f14img.mut1-no-trusted-metadata-in-export
   f14img.mut2-content-verified
   f14img.mut2-no-selinux-xattrs-in-export
   f14img.mut2-no-trusted-metadata-in-export
   f14b.active-dir-identified-and-mutable
   f14b.integrity-sampler-scans-positive
   f14b.mountinfo-workload-snapshot-mounts-exactly-one
   f14b.rootfs-bind-source-is-the-active-dir
   f14b.parent-copy-evidence-recorded
   f14c.metadata-db-stays-snaproot
   f14c.containerdmeta-db-stays-builder-state
   f14c.no-workload-audit-rows-toward-trusted-types
   f14c.no-unexpected-workload-denial-family
   f14d.cross-arm-base-busybox-digest-equal
   f14d.mut1-image-lacks-mut2-marker
   f14d.mut2-image-lacks-mut1-marker
   f14d.separate-op-trees-observed
   f14cat.category-preserved-on-mut1-content
   f14cat.category-preserved-on-mut2-content
   f14cat.category-preserved-on-mut1-snaproot
   f14life.prepare-stage-observed
   f14life.mount-stage-observed
   f14life.workload-mutation-observed
   f14life.export-stage-observed
   f14life.cleanup-stage-observed
   purge.new-type-subtrees-removed
   policyr.deny-again-gate1-refusal
   cleanup.diagnostic-modules-unloaded
   cleanup.pure-store-assertion
   s4-policy-sha' \
  "expect_eq 'policyr.deny-again-gate1-refusal' 'refused' 'refused'; expect_eq 's4-policy-sha' 'ok' 'ok'; expect_eq 'cleanup.diagnostic-modules-unloaded' 'ok' 'ok'; expect_eq 'cleanup.pure-store-assertion' 'ok' 'ok'; expect_eq 'purge.new-type-subtrees-removed' '0' '0'" \
  'fromonly.build-completed' 's1' 'LABELING-BASELINE-REPRODUCTION=MISMATCH' \
  'baseline.build-completed' 'f14mut1.build-completed' \
  'purge.new-type-subtrees-removed'
run_suite release-2.4-f12p14r3-guest.sh F12P14_ R7-F12P14R3 f12p14r3-verdict-table.txt \
  '   p0.candidate-sha-matches
   p0.pp-digest-matches-accepted
   p0.reference-manifest-complete
   p0.repo-provenance-verified
   p0.reference-identity-gate-recorded
   s1env.reference-policy-sha
   p0.product-and-constraint-modules-present
   p0.enforcing
   p0.no-permanent-key-authority-toward-workload
   s1env.kernel-release-recorded
   s1env.pp-digest-matches-accepted
   s1env.enforcing
   s1env.two-product-modules
   s1env.membership.workload-type-listed
   s1env.accepted-composition-captured
   s1env.execute-no-trans-row-present
   s1delta.no-workload-securityt-authority
   baseline.build-completed
   baseline.stamp-token-in-build-output
   baseline.loop-completed-token-in-build-output
   snaptype.no-preexisting-snapshots-transition
   snaptype.snapshotter-root-transition-present
   snaptype.content-container-transition-present
   snaptype.buildkitd-mirror-rows-present
   snaptype.manager-cleanup-rows-present
   snaptype.no-execute-authority-on-content-plane
   s1auth.no-workload-rows-toward-new-types
   s1auth.workload-composition-unchanged
   fromonly.build-completed
   fromonly.export-reached-in-build-output
   snapstate.label-poller-scans-positive
   snapstate.observed-opdirs
   snapstate.no-unexpected-content-plane-denial
   snaplabel.content-tree-classified
   snaplabel.snapshotter-root-classified
   snaplabel.snapshotter-root-is-the-first-snapshots-dir
   snaplabel.inner-container-is-the-second-snapshots-dir
   snaplabel.two-level-chain-observed
   snaplabel.runattempt-content-classified
   snaplabel.extracted-content-snap-type
   snaplabel.extracted-content-category-preserved
   snaptype.category-preserved-on-all-content-entries
   snaptype.category-preserved-on-all-snaproot-entries
   snaptype.category-preserved-on-runattempt-content
   trusted.snapshotter-metadata-db-snaproot
   trusted.runc-native-dir-builder-state
   trusted.containerdmeta-db-builder-state
   trusted.no-snap-type-at-runc-native-level
   s3auth.no-workload-rows-pre-arm
   s3auth.no-buildkitd-execute-on-content
   s3auth.no-workload-rows-post-arm
   s3auth.workload-composition-unchanged-post-arm
   s3auth.workload-domain-never-reached
   runattempt.build-refused
   denial.content-type-denial-present
   denial.exec-chain-perm-named
   denial.build-output-failure-recorded
   f14prep.workload-snap-rows-present
   f14prep.no-relabel-permission-on-content
   f14prep.no-workload-rows-toward-snaproot
   f14prep.no-workload-transition-toward-content
   f14prep.composition-delta-exactly-the-whitelist
   f14prep.buildkitd-composition-unchanged
   f14exec.delta-exactly-one-execute-row
   f14exec.no-map-or-execute-no-trans
   f14exec.no-other-subject-gains-content-rows
   f14obs.exact-readonly-observer-rows
   f14c.no-new-workload-rows-toward-builder-state
   f14r3.historical-rows-identified
   f14r3.other-workload-rows-unchanged
   f14r3.buildkitd-composition-unchanged
   f14r3.minimized-single-file-row
   f14r3.minimized-row-is-open-read-file-only
   f14r3.exec-family-absent-toward-trusted-type
   f14r3.no-dir-or-lnk-rows-toward-trusted-type
   f14r3.no-workload-rows-toward-snaproot-after-min
   f14r3.content-plane-whitelist-intact
   f14r3.snapexec-row-intact
   f14mut1.build-completed
   f14mut1.marker-token-in-build-output
   f14mut1.busybox-digest-recorded
   f14mut1.op-tree-converged-at-terminal
   f14mut2.build-completed
   f14mut2.marker-token-in-build-output
   f14mut2.busybox-digest-recorded
   f14mut2.op-tree-converged-at-terminal
   f14img.mut1-content-verified
   f14img.mut1-no-selinux-xattrs-in-export
   f14img.mut1-no-trusted-metadata-in-export
   f14img.mut2-content-verified
   f14img.mut2-no-selinux-xattrs-in-export
   f14img.mut2-no-trusted-metadata-in-export
   f14b.active-dir-identified-and-mutable
   f14b.integrity-sampler-scans-positive
   f14b.mountinfo-workload-snapshot-mounts-exactly-one
   f14b.rootfs-bind-source-is-the-active-dir
   f14b.parent-copy-evidence-recorded
   f14c.metadata-db-stays-snaproot
   f14c.containerdmeta-db-stays-builder-state
   f14c.no-workload-audit-rows-toward-trusted-types
   f14c.no-unexpected-workload-denial-family
   f14d.cross-arm-base-busybox-digest-equal
   f14d.mut1-image-lacks-mut2-marker
   f14d.mut2-image-lacks-mut1-marker
   f14d.separate-op-trees-observed
   f14cat.category-preserved-on-mut1-content
   f14cat.category-preserved-on-mut2-content
   f14cat.category-preserved-on-mut1-snaproot
   f14life.prepare-stage-observed
   f14life.mount-stage-observed
   f14life.workload-mutation-observed
   f14life.export-stage-observed
   f14life.cleanup-stage-observed
   f14r3c.probe-preconditions-recorded
   f14r3c.mcs-trace-recorded
   f14r3c.no-cross-read-success
   f14r3c.concA-build-completed
   f14r3c.concB-build-completed
   f14r3c.both-op-trees-converged
   f14r3c.content-classified-both-ops
   f14r3c.concA-image-verified
   f14r3c.concB-image-verified
   s2c-policy-sha-restored
   purge.new-type-subtrees-removed
   policyr.deny-again-gate1-refusal
   cleanup.diagnostic-modules-unloaded
   cleanup.pure-store-assertion
   s4-policy-sha' \
  "expect_eq 'policyr.deny-again-gate1-refusal' 'refused' 'refused'; expect_eq 's4-policy-sha' 'ok' 'ok'; expect_eq 'cleanup.diagnostic-modules-unloaded' 'ok' 'ok'; expect_eq 'cleanup.pure-store-assertion' 'ok' 'ok'; expect_eq 'purge.new-type-subtrees-removed' '0' '0'; expect_eq 'f14r3c.probe-preconditions-recorded' 'ok' 'ok'; expect_eq 'f14r3c.mcs-trace-recorded' 'ok' 'ok'; expect_eq 'f14r3c.no-cross-read-success' '0' '0'; expect_eq 'f14r3c.concA-build-completed' '0' '0'; expect_eq 'f14r3c.concB-build-completed' '0' '0'; expect_eq 'f14r3c.both-op-trees-converged' '0' '0'; expect_eq 'f14r3c.content-classified-both-ops' 'present' 'present'; expect_eq 'f14r3c.concA-image-verified' 'ok' 'ok'; expect_eq 'f14r3c.concB-image-verified' 'ok' 'ok'; expect_eq 's2c-policy-sha-restored' 'ok' 'ok'" \
  'f14r3.minimized-single-file-row' 's2' 'WORKLOAD-AUTHORITY-MINIMIZATION=MISMATCH' \
  'baseline.build-completed' 'f14r3c.no-cross-read-success' \
  'purge.new-type-subtrees-removed' 5
run_suite release-2.4-f12p14a-guest.sh F12P14A_ R7-F12P14A f12p14a-verdict-table.txt \
  '   p0.candidate-sha-matches
   p0.pp-digest-matches-accepted
   p0.reference-manifest-complete
   p0.repo-provenance-verified
   p0.reference-identity-gate-recorded
   p0.product-and-constraint-modules-present
   p0.enforcing
   p0.no-permanent-key-authority-toward-workload
   s1env.kernel-release-recorded
   s1env.pp-digest-matches-accepted
   s1env.enforcing
   s1env.reference-policy-sha
   s1env.two-product-modules
   s1env.membership.workload-type-listed
   s1env.accepted-composition-captured
   s1env.execute-no-trans-row-present
   s1delta.no-workload-securityt-authority
   recon.membership-post-composition-recorded
   baseline.build-completed
   baseline.stamp-token-in-build-output
   baseline.loop-completed-token-in-build-output
   baseline.builder-startup-no-rootlesskit-child-error
   baseline.builder-unit-active-after-build
   baseline.op-tree-observed-during-build
   f14img.baseline-content-verified
   snaptype.no-preexisting-snapshots-transition
   snaptype.snapshotter-root-transition-present
   snaptype.content-container-transition-present
   snaptype.buildkitd-mirror-rows-present
   snaptype.manager-cleanup-rows-present
   snaptype.no-execute-authority-on-content-plane
   snaptype.category-preserved-on-all-content-entries
   snaptype.category-preserved-on-all-snaproot-entries
   snaptype.category-preserved-on-runattempt-content
   s1auth.no-workload-rows-toward-new-types
   s1auth.workload-composition-unchanged
   fromonly.build-completed
   fromonly.export-reached-in-build-output
   snapstate.label-poller-scans-positive
   snapstate.observed-opdirs
   snapstate.no-unexpected-content-plane-denial
   snaplabel.content-tree-classified
   snaplabel.snapshotter-root-classified
   snaplabel.snapshotter-root-is-the-first-snapshots-dir
   snaplabel.inner-container-is-the-second-snapshots-dir
   snaplabel.two-level-chain-observed
   snaplabel.runattempt-content-classified
   snaplabel.extracted-content-snap-type
   snaplabel.extracted-content-category-preserved
   trusted.snapshotter-metadata-db-snaproot
   trusted.runc-native-dir-builder-state
   trusted.containerdmeta-db-builder-state
   trusted.no-snap-type-at-runc-native-level
   s3auth.no-workload-rows-pre-arm
   s3auth.no-buildkitd-execute-on-content
   s3auth.no-workload-rows-post-arm
   s3auth.workload-composition-unchanged-post-arm
   s3auth.workload-domain-never-reached
   runattempt.build-refused
   denial.content-type-denial-present
   denial.exec-chain-perm-named
   denial.build-output-failure-recorded
   purge.new-type-subtrees-removed
   policyr.deny-again-gate1-refusal
   refsep.repo-removed-or-absent-recorded
   refsep.separation-recorded
   cleanup.diagnostic-modules-unloaded
   cleanup.pure-store-assertion
   s4-policy-sha' \
  "expect_eq 'policyr.deny-again-gate1-refusal' 'refused' 'refused'; expect_eq 's4-policy-sha' 'ok' 'ok'; expect_eq 'cleanup.diagnostic-modules-unloaded' 'ok' 'ok'; expect_eq 'cleanup.pure-store-assertion' 'ok' 'ok'; expect_eq 'purge.new-type-subtrees-removed' '0' '0'; expect_eq 'refsep.repo-removed-or-absent-recorded' 'ok' 'ok'; expect_eq 'refsep.separation-recorded' 'ok' 'ok'" \
  'fromonly.build-completed' 's2' 'LABELING-BASELINE-REPRODUCTION=MISMATCH' \
  'baseline.build-completed' 'runattempt.build-refused' \
  'purge.new-type-subtrees-removed'

# ======================= f12p15 suite =======================
# The P15 canonical BUILD functional boundary localization. The suite
# identity mirror test extracts the mandatory gate list from the guest
# script, so the seedlist below is kept in lockstep with
# phase_s4_summarize. As in every suite the stage4 stages ONLY the
# closure gates and the VALUE EVIDENCE the verdict composition reads;
# the mandatory-evidence completeness gate stays real (C4 fails closed
# over the un-emitted per-phase gates).
run_suite release-2.4-f12p15-guest.sh F12P15_ R7-F12P15 f12p15-verdict-table.txt \
  '   p0.candidate-sha-matches
   p0.pp-digest-matches-accepted
   p0.reference-manifest-complete
   p0.repo-provenance-verified
   p0.reference-identity-gate-recorded
   p0.product-and-constraint-modules-present
   p0.enforcing
   p0.no-permanent-key-authority-toward-workload
   s1env.kernel-release-recorded
   s1env.pp-digest-matches-accepted
   s1env.enforcing
   s1env.two-product-modules
   s1env.reference-policy-sha
   s1env.membership.workload-type-listed
   s1comp.composition-loaded
   comp.minimized-single-file-row
   comp.minimized-row-is-open-read-file-only
   comp.exec-family-absent-toward-trusted-type
   comp.no-dir-or-lnk-rows-toward-trusted-type
   comp.no-workload-rows-toward-snaproot
   comp.content-plane-whitelist-intact
   comp.buildkitd-content-execute-row-exactly-one
   comp.no-workload-securityt-authority
   comp.transition-contract-present
   comp.no-unconfined-workload-transition
   ctrl.build-completed
   ctrl.marker-token-in-build-output
   ctrl.control-run-completed-token-in-build-output
   canon.fixture-three-instructions
   canon.fixture-user-directive-verbatim
   canon.fixture-run-instruction-verbatim
   canon.build-outcome-recorded
   canon.stage-classification-recorded
   canon.boundary-classification-recorded
   canon.mcs-trace-recorded
   canon.image-verification-attempted
   canon.policy-sha-unchanged-across-arms
   canon.positive-control-recorded
   bound.f12p15-canonical-raw-capture-present
   bound.f12p15-canonical-stage-classification-recorded
   bound.f12p15-canonical-outcome-classified
   reg.build-completed
   reg.marker-token-in-build-output
   reg.minimized-single-file-row
   reg.content-plane-whitelist-intact
   reg.composition-unchanged-recorded
   purge.new-type-subtrees-removed
   s3-policy-sha-restored
   policyr.deny-again-gate1-refusal
   cleanup.diagnostic-modules-unloaded
   cleanup.pure-store-assertion
   s4-policy-sha
' \
  '
  printf "passed\n" > "$EVIDENCE_DIR/canonmcs-positive-control";
  printf "rc=0\n" > "$EVIDENCE_DIR/f12p15-canonical.rc";
  printf "builder-startup=reached\nworkload-domain-transition=reached\npackage-manager-execution=attempted\nimage-export=reached\nimage-configuration=verified-by-host\ncleanup=converged\n" > "$EVIDENCE_DIR/f12p15-canonical-stage-record.txt";
  printf "classified-result=success (no functional boundary)\n" > "$EVIDENCE_DIR/f12p15-canonical-boundary-trace.txt";
  printf "curl-present-in-layers=1\nca-certificates-present-in-layers=1\nselinux-xattr-records=0\ntrusted-metadata-paths=0\nconfig-user=65534:65534 (expect 65534:65534)\n" > "$EVIDENCE_DIR/f12p15-canonical-img-verify.txt";
  printf "ok\n" > "$EVIDENCE_DIR/canon.image-verified";
expect_eq 'policyr.deny-again-gate1-refusal' 'refused' 'refused'; expect_eq 's4-policy-sha' 'ok' 'ok'; expect_eq 'cleanup.diagnostic-modules-unloaded' 'ok' 'ok'; expect_eq 'cleanup.pure-store-assertion' 'ok' 'ok'; expect_eq 'purge.new-type-subtrees-removed' '0' '0'; expect_eq 'completeness.mandatory-gates-all-present' 'no-missing' 'no-missing';
  ' \
  'comp.minimized-single-file-row' 's1' 'MINIMIZED-COMPOSITION-IDENTITY=MISMATCH' \
  's1comp.composition-loaded' 'canon.mcs-trace-recorded' 'reg.composition-unchanged-recorded' 4
# ================= f12p15 R13/R14 focused regression =================
# Six cases against the REAL P15 machinery (the same hooks/seams the
# suite uses). Each protects one property the R3a review established:
#   D1 a successful functional outcome cannot manufacture an unobserved
#      workload-domain transition (the observation failure is a
#      measurement defect, not a pass)
#   D2 a failed positive control invalidates the dependent comparison
#   D3 an unreached operation stays UNRESOLVED (never PASS, never FAIL)
#   D4 the denial classification considers the COMPLETE audit record
#      (subject-sourced, target-sourced and background rows)
#   D5 an unattributed denial is never classified as a confirmed
#      functional requirement (the boundary verdict fails, the
#      unattributed rows are recorded verbatim)
#   D6 a missing raw audit capture fails closed (R14)
p15_d_probe() { # $1=case-name $2=hook-file-content (heredoc body)
  local tag="$1"; shift
  local E="$WORK/p15d-$tag-ev" S="$WORK/p15d-$tag-st" H="$WORK/p15d-$tag-hook.sh"
  mkdir -p "$E" "$S"
  seed_ledger_clean "$E"
  make_hook "$H"
  cat >> "$H"
  guest_run "$E" "$S" "$H" "$E/run.txt"
}



# D1: the workload domain was never observed while the build "succeeded"
p15_d1_probe() {
  p15_d_probe d1 <<'HOOK'
run_phase() {
  case "$1" in
    s4)
  expect_eq 'policyr.deny-again-gate1-refusal' 'refused' 'refused'
  expect_eq 's4-policy-sha' 'ok' 'ok'
  expect_eq 'cleanup.diagnostic-modules-unloaded' 'ok' 'ok'
  expect_eq 'cleanup.pure-store-assertion' 'ok' 'ok'
  expect_eq 'purge.new-type-subtrees-removed' '0' '0'
      printf 'passed\n' > "$EVIDENCE_DIR/canonmcs-positive-control"
      printf 'rc=0\n' > "$EVIDENCE_DIR/f12p15-canonical.rc"
      printf 'builder-startup=reached\nworkload-domain-transition=not-reached\npackage-manager-execution=not-reached\nimage-export=not-reached\nimage-configuration=not-reached\ncleanup=converged\n' > "$EVIDENCE_DIR/f12p15-canonical-stage-record.txt"
      # the raw capture exists but names NO workload-sourced row
      printf 'type=AVC msg=audit(1.1): avc:  denied  { read } for  pid=99 comm=buildkitd scontext=system_u:system_r:container_runtime_t:s0 tcontext=system_u:object_r:var_lib_t:s0 tclass=file permissive=0\n' > "$EVIDENCE_DIR/f12p15-canonical-audit-since.txt"
      boundary_analyze f12p15-canonical
      phase_s4_summarize
      ;;
    *) return 0 ;;
  esac
}
HOOK
  grep -aq 'WORKLOAD-DOMAIN-TRANSITION=UNRESOLVED' "$WORK/p15d-d1-ev/f12p15-verdict-table.txt" \
    || { echo "D1: the unobserved transition did not stay UNRESOLVED"; return 1; }
  grep -aq 'WORKLOAD-DOMAIN-TRANSITION=PASS' "$WORK/p15d-d1-ev/f12p15-verdict-table.txt" \
    && { echo "D1: a successful build manufactured the unobserved transition verdict"; return 1; }
  grep -aq 'measurement-defect' "$WORK/p15d-d1-ev/f12p15-canonical-boundary-trace.txt" \
    || { echo "D1: the unobserved-transition build was not classified as a measurement defect"; return 1; }
  return 0
}

# D2: a failed positive control invalidates the dependent comparison
p15_d2_probe() {
  p15_d_probe d2 <<'HOOK'
run_phase() {
  case "$1" in
    s4)
  expect_eq 'policyr.deny-again-gate1-refusal' 'refused' 'refused'
  expect_eq 's4-policy-sha' 'ok' 'ok'
  expect_eq 'cleanup.diagnostic-modules-unloaded' 'ok' 'ok'
  expect_eq 'cleanup.pure-store-assertion' 'ok' 'ok'
  expect_eq 'purge.new-type-subtrees-removed' '0' '0'
      printf 'vehicle-failed\n' > "$EVIDENCE_DIR/canonmcs-positive-control"
      printf 'rc=0\n' > "$EVIDENCE_DIR/f12p15-canonical.rc"
      printf 'builder-startup=reached\nworkload-domain-transition=reached\npackage-manager-execution=attempted\nimage-export=reached\nimage-configuration=verified-by-host\ncleanup=converged\n' > "$EVIDENCE_DIR/f12p15-canonical-stage-record.txt"
      printf 'classified-result=success (no functional boundary)\n' > "$EVIDENCE_DIR/f12p15-canonical-boundary-trace.txt"
  printf 'curl-present-in-layers=1\nca-certificates-present-in-layers=1\nselinux-xattr-records=0\ntrusted-metadata-paths=0\nconfig-user=65534:65534 (expect 65534:65534)\n' > "$EVIDENCE_DIR/f12p15-canonical-img-verify.txt"
  printf 'ok\n' > "$EVIDENCE_DIR/canon.image-verified"
      phase_s4_summarize
      ;;
    *) return 0 ;;
  esac
}
HOOK
  grep -aq 'CANONICAL-BUILD-FUNCTIONALITY=UNRESOLVED' "$WORK/p15d-d2-ev/f12p15-verdict-table.txt" \
    || { echo "D2: the failed positive control did not invalidate the dependent comparison"; return 1; }
  [ -s "$WORK/p15d-d2-ev/canon.dependent-comparison-invalidated" ] \
    || { echo "D2: the invalidation was not recorded as evidence"; return 1; }
  # the dependent comparison is invalidated: no enforcement attribution
  # may be composed over it (the round itself still fails closed over
  # the completeness gate)
  grep -aq 'classified-result=enforcement-selinux' "$WORK/p15d-d2-ev/f12p15-canonical-boundary-trace.txt" \
    && { echo "D2: an enforcement attribution was composed over an invalidated comparison"; return 1; }
  grep -aq 'R7-F12P15-VERDICT=FAILED' "$WORK/p15d-d2-ev/run.txt" \
    || { echo "D2: the round did not fail closed"; return 1; }
  return 0
}

# D3: unreached operations stay UNRESOLVED while the localized negative
# is FAIL
p15_d3_probe() {
  p15_d_probe d3 <<'HOOK'
run_phase() {
  case "$1" in
    s4)
  expect_eq 'policyr.deny-again-gate1-refusal' 'refused' 'refused'
  expect_eq 's4-policy-sha' 'ok' 'ok'
  expect_eq 'cleanup.diagnostic-modules-unloaded' 'ok' 'ok'
  expect_eq 'cleanup.pure-store-assertion' 'ok' 'ok'
  expect_eq 'purge.new-type-subtrees-removed' '0' '0'
      printf 'passed\n' > "$EVIDENCE_DIR/canonmcs-positive-control"
      printf 'rc=1\n' > "$EVIDENCE_DIR/f12p15-canonical.rc"
      printf 'builder-startup=not-reached\nworkload-domain-transition=not-reached\npackage-manager-execution=not-reached\nimage-export=not-reached\nimage-configuration=not-reached\ncleanup=converged\n' > "$EVIDENCE_DIR/f12p15-canonical-stage-record.txt"
      printf 'classified-result=measurement-defect (no workload process observed)\n' > "$EVIDENCE_DIR/f12p15-canonical-boundary-trace.txt"
      printf 'ok\n' > "$EVIDENCE_DIR/canon.image-verified"
      phase_s4_summarize
      ;;
    *) return 0 ;;
  esac
}
HOOK
  grep -aq 'BUILDER-STARTUP=UNRESOLVED' "$WORK/p15d-d3-ev/f12p15-verdict-table.txt" \
    || { echo "D3: the unreached builder startup did not stay UNRESOLVED"; return 1; }
  grep -aq 'IMAGE-CONTENT-VERIFICATION=UNRESOLVED' "$WORK/p15d-d3-ev/f12p15-verdict-table.txt" \
    || { echo "D3: the unreached image verification did not stay UNRESOLVED"; return 1; }
  grep -aq 'CANONICAL-BUILD-FUNCTIONALITY=FAIL' "$WORK/p15d-d3-ev/f12p15-verdict-table.txt" \
    || { echo "D3: the localized negative was not recorded as FAIL"; return 1; }
  return 0
}

# D4: the denial classification considers the COMPLETE audit record
p15_d4_probe() {
  p15_d_probe d4 <<'HOOK'
run_phase() {
  case "$1" in
    s4)
      printf 'type=SYSCALL msg=audit(1.1): avc:  denied  { open } for  pid=10 comm=apk path="/sbin/apk" scontext=system_u:system_r:docker_helper_builder_workload_t:s0:c1 tcontext=system_u:object_r:builder_state_t:s0:c1 tclass=file permissive=0\n' > "$EVIDENCE_DIR/d4-subject.txt"
      printf 'type=SYSCALL msg=audit(1.2): avc:  denied  { getattr } for  pid=20 comm=runc scontext=system_u:system_r:container_runtime_t:s0 tcontext=system_u:object_r:docker_helper_builder_workload_t:s0:c1 tclass=dir permissive=0\n' > "$EVIDENCE_DIR/d4-target.txt"
      printf 'type=SYSCALL msg=audit(1.3): avc:  denied  { read } for  pid=30 comm=other scontext=system_u:system_r:unconfined_t:s0 tcontext=system_u:object_r:var_lib_t:s0 tclass=file permissive=0\n' > "$EVIDENCE_DIR/d4-background.txt"
      cat "$EVIDENCE_DIR/d4-subject.txt" "$EVIDENCE_DIR/d4-target.txt" "$EVIDENCE_DIR/d4-background.txt" > "$EVIDENCE_DIR/d4-audit.txt"
      classify_denials_complete "$EVIDENCE_DIR/d4-audit.txt" "$EVIDENCE_DIR/d4-inventory.txt"
      ;;
    *) return 0 ;;
  esac
}
HOOK
  grep -aq 'as SUBJECT' "$WORK/p15d-d4-ev/d4-inventory.txt" \
    || { echo "D4: the subject-sourced denial was not classified"; return 1; }
  grep -aq 'tcontext=system_u:object_r:docker_helper_builder_workload_t' "$WORK/p15d-d4-ev/d4-inventory.txt" \
    || { echo "D4: the tcontext-only row was dropped (the R3a scontext-only defect)"; return 1; }
  grep -aq 'background' "$WORK/p15d-d4-ev/d4-inventory.txt" \
    || { echo "D4: the background row was not classified"; return 1; }
  return 0
}

# D5: an unattributed denial is never a confirmed property
p15_d5_probe() {
  p15_d_probe d5 <<'HOOK'
run_phase() {
  case "$1" in
    s4)
  expect_eq 'policyr.deny-again-gate1-refusal' 'refused' 'refused'
  expect_eq 's4-policy-sha' 'ok' 'ok'
  expect_eq 'cleanup.diagnostic-modules-unloaded' 'ok' 'ok'
  expect_eq 'cleanup.pure-store-assertion' 'ok' 'ok'
  expect_eq 'purge.new-type-subtrees-removed' '0' '0'
      printf 'passed\n' > "$EVIDENCE_DIR/canonmcs-positive-control"
      printf 'rc=1\n' > "$EVIDENCE_DIR/f12p15-canonical.rc"
      printf 'builder-startup=reached\nworkload-domain-transition=reached\npackage-manager-execution=denied-at-exec\nimage-export=not-reached\nimage-configuration=not-reached\ncleanup=converged\n' > "$EVIDENCE_DIR/f12p15-canonical-stage-record.txt"
      printf 'classified-result=placeholder\n' > "$EVIDENCE_DIR/f12p15-canonical-boundary-trace.txt"
      printf 'ok\n' > "$EVIDENCE_DIR/canon.image-verified"
      # the window holds ONLY a background (builder-side) denial
      printf 'type=SYSCALL msg=audit(2.1): avc:  denied  { read } for  pid=40 comm=buildkitd scontext=system_u:system_r:container_runtime_t:s0 tcontext=system_u:object_r:var_lib_t:s0 tclass=file permissive=0\n' > "$EVIDENCE_DIR/f12p15-canonical-audit-since.txt"
      boundary_analyze f12p15-canonical
      phase_s4_summarize
      ;;
    *) return 0 ;;
  esac
}
HOOK
  grep -aq 'unattributed' "$WORK/p15d-d5-ev/f12p15-canonical-boundary-trace.txt" \
    || { echo "D5: the background-only window was not classified unattributed"; return 1; }
  grep -aq 'FUNCTIONAL-BOUNDARY-ATTRIBUTION=PASS' "$WORK/p15d-d5-ev/f12p15-verdict-table.txt" \
    && { echo "D5: an unattributed denial read as a confirmed property"; return 1; }
  grep -aq 'FUNCTIONAL-BOUNDARY-ATTRIBUTION=FAIL' "$WORK/p15d-d5-ev/f12p15-verdict-table.txt" \
    || { echo "D5: the unattributed outcome did not fail the boundary verdict"; return 1; }
  return 0
}

# D6: a missing raw audit capture fails closed (R14)
p15_d6_probe() {
  p15_d_probe d6 <<'HOOK'
run_phase() {
  case "$1" in
    s4)
  expect_eq 'policyr.deny-again-gate1-refusal' 'refused' 'refused'
  expect_eq 's4-policy-sha' 'ok' 'ok'
  expect_eq 'cleanup.diagnostic-modules-unloaded' 'ok' 'ok'
  expect_eq 'cleanup.pure-store-assertion' 'ok' 'ok'
  expect_eq 'purge.new-type-subtrees-removed' '0' '0'
  printf 'curl-present-in-layers=1\nca-certificates-present-in-layers=1\nselinux-xattr-records=0\ntrusted-metadata-paths=0\nconfig-user=65534:65534 (expect 65534:65534)\n' > "$EVIDENCE_DIR/f12p15-canonical-img-verify.txt"
  printf 'ok\n' > "$EVIDENCE_DIR/canon.image-verified"
      printf 'builder-startup=reached\nworkload-domain-transition=reached\npackage-manager-execution=attempted\nimage-export=reached\nimage-configuration=verified-by-host\ncleanup=converged\n' > "$EVIDENCE_DIR/f12p15-canonical-stage-record.txt"
      printf 'classified-result=success (no functional boundary)\n' > "$EVIDENCE_DIR/f12p15-canonical-boundary-trace.txt"
      # NO f12p15-canonical-audit-since.txt at all
      boundary_analyze f12p15-canonical
      phase_s4_summarize
      ;;
    *) return 0 ;;
  esac
}
HOOK
  grep -aq 'bound.f12p15-canonical-raw-capture-present: .* MISMATCH' "$WORK/p15d-d6-ev/expectation-mismatches.txt" \
    || { echo "D6: the missing raw capture did not fail the boundary gate"; return 1; }
  grep -aq 'R14-EVIDENCE-COMPLETENESS=MISMATCH' "$WORK/p15d-d6-ev/f12p15-verdict-table.txt" \
    || { echo "D6: the completeness verdict did not fail closed over the missing capture"; return 1; }
  grep -aq 'R7-F12P15-VERDICT=FAILED' "$WORK/p15d-d6-ev/run.txt" \
    || { echo "D6: the round did not fail closed over the missing raw capture"; return 1; }
  return 0
}

run_case "D1[p15]-success-cannot-manufacture-unobserved-transition" p15_d1_probe
run_case "D2[p15]-failed-positive-control-invalidates-comparison" p15_d2_probe
run_case "D3[p15]-unreached-stays-unresolved" p15_d3_probe
run_case "D4[p15]-complete-record-classification" p15_d4_probe
run_case "D5[p15]-unattributed-denial-not-a-confirmed-property" p15_d5_probe
run_case "D6[p15]-missing-raw-capture-fails-closed" p15_d6_probe

# ======================= f12p17 suite =======================
# The P17 workload client-network ladder round. The suite identity
# mirror test extracts the mandatory gate list from the guest script,
# so the seedlist below is kept in lockstep with phase_s4_summarize.
# As in every suite the stage4 stages ONLY the closure gates and the
# VALUE EVIDENCE the verdict composition reads; the mandatory-evidence
# completeness gate stays real (C4 fails closed over the un-emitted
# per-phase gates).
run_suite release-2.4-f12p17-guest.sh F12P17_ R7-F12P17 f12p17-verdict-table.txt \
' \
   p0.candidate-sha-matches \
   p0.pp-digest-matches-accepted \
   p0.reference-manifest-complete \
   p0.repo-provenance-verified \
   p0.reference-identity-gate-recorded \
   p0.product-and-constraint-modules-present \
   p0.enforcing \
   p0.no-permanent-key-authority-toward-workload \
   s1env.kernel-release-recorded \
   s1env.pp-digest-matches-accepted \
   s1env.enforcing \
   s1env.two-product-modules \
   s1env.reference-policy-sha \
   s1env.membership.workload-type-listed \
   s1comp.composition-loaded \
   comp.minimized-single-file-row \
   comp.minimized-row-is-open-read-file-only \
   comp.exec-family-absent-toward-trusted-type \
   comp.no-dir-or-lnk-rows-toward-trusted-type \
   comp.no-workload-rows-toward-snaproot \
   comp.content-plane-whitelist-intact \
   comp.buildkitd-content-execute-row-exactly-one \
   comp.no-workload-securityt-authority \
   comp.transition-contract-present \
   comp.no-unconfined-workload-transition \
   baseline.build-failed-under-pure-composition \
   baseline.workload-denials-captured \
   baseline.socket-class-workload-denial-present \
   baseline.policy-sha-unchanged-by-arm \
   s1net.authority-delta-empty-recorded \
   s1net.wlnet-module-not-loaded-at-baseline \
   ctrl.build-completed \
   ctrl.marker-token-in-build-output \
   ctrl.control-run-completed-token-in-build-output \
   iso.loopback-listener-host-positive \
   iso.hostip-listener-host-positive \
   iso.mgmt-tcp-endpoint-host-positive \
   iso.mgmt-unix-endpoint-host-positive \
   iso.loopback-listener-hit-count-baseline \
   dns.controlled-responder-host-positive \
   canon.fixture-three-instructions \
   canon.fixture-user-directive-verbatim \
   canon.fixture-run-instruction-verbatim \
   canon.build-outcome-recorded \
   canon.stage-classification-recorded \
   canon.boundary-classification-recorded \
   canon.mcs-trace-recorded \
   canon.policy-sha-unchanged-across-arms \
   canon.positive-control-recorded \
   probe.reached-run-stage \
   dns.controlled-name-resolved \
   dns.controlled-answer-in-output \
   r18.resolv-conf-readable \
   r18.resolv-provenance-recorded \
   r18.resolv-restored-post-phase \
   r18.oci-namespace-recorded \
   ladder.attribution-completed-or-conflict-or-stall \
   ladder.no-forbidden-permission-rows \
   ladder.no-forbidden-classes \
   ladder.rows-only-workload-subject \
   ladder.module-loaded-at-final \
   ladder.image-verification-attempted \
   iso.egress-host-interface-reachable \
   iso.host-loopback-unreachable \
   iso.mgmt-plane-unreachable \
   iso.gateway-loopback-unreachable \
   iso.loopback-listener-no-build-traffic \
   iso.inbound-listen-refused \
   iso.inbound-listen-denial-recorded \
   iso.crossop-both-builds-completed \
   iso.crossop-concatenate-markers-observed \
   iso.crossop-distinct-netns-identities \
   iso.crossop-overlap-samples-recorded \
   iso.crossop-context-netns-pairs-distinct \
   iso.crossop-categories-distinct \
   withdraw.build-failed \
   withdraw.boundary-denial-returned \
   wlnet.module-absent-before-withdrawal \
   restore-control.module-reloaded \
   restore-control.granted-rows-unchanged \
   restore-control.build-completed \
   restore-control.package-stage-marker \
   reg.build-completed \
   reg.marker-token-in-build-output \
   reg.minimized-single-file-row \
   reg.content-plane-whitelist-intact \
   reg.no-workload-securityt-authority \
   reg.transition-contract-present \
   reg.composition-unchanged-recorded \
   purge.new-type-subtrees-removed \
   s3-policy-sha-restored \
   policyr.deny-again-gate1-refusal \
   policyr.deny-again-socket-boundary-persists \
   cleanup.diagnostic-modules-unloaded \
   cleanup.pure-store-assertion \
   cleanup.no-workload-socket-authority \
   s4.fifo-constraint-recognized \
   s4.mcs-membership-unchanged \
   s4-policy-sha
' \
  '
  printf "f12p17-rung1\n" > "$STATE_DIR/final-arm.txt";
  printf "ok\n" > "$STATE_DIR/sufficiency";
  printf "rc=0\n" > "$EVIDENCE_DIR/f12p17-rung1.rc";
  printf "builder-startup=reached\nworkload-domain-transition=reached-by-audit\npackage-manager-execution=attempted\npackage-resolution-retrieval=observed\npackage-installation=observed\nimage-export=observed\nimage-configuration=verified-by-host\ncleanup=converged\n" > "$EVIDENCE_DIR/f12p17-rung1-stage-record.txt";
  printf "curl-present-in-layers=1\nca-certificates-present-in-layers=1\nselinux-xattr-records=0\ntrusted-metadata-paths=0\nconfig-user=65534:65534 (expect 65534:65534)\n" > "$EVIDENCE_DIR/f12p17-rung1-img-verify.txt";
  printf "ok\n" > "$EVIDENCE_DIR/ladder.image-verified";
  printf "0\n" > "$EVIDENCE_DIR/iso-egress-positive";
expect_eq 'policyr.deny-again-gate1-refusal' 'refused' 'refused'; expect_eq 'policyr.deny-again-socket-boundary-persists' 'present' 'present'; expect_eq 's4-policy-sha' 'ok' 'ok'; expect_eq 'cleanup.diagnostic-modules-unloaded' 'ok' 'ok'; expect_eq 'cleanup.pure-store-assertion' 'ok' 'ok'; expect_eq 'cleanup.no-workload-socket-authority' '0' '0'; expect_eq 's4.fifo-constraint-recognized' 'present' 'present'; expect_eq 's4.mcs-membership-unchanged' 'unchanged' 'unchanged'; expect_eq 'purge.new-type-subtrees-removed' '0' '0'; expect_eq 'completeness.mandatory-gates-all-present' 'no-missing' 'no-missing';
  ' \
  'comp.minimized-single-file-row' 's1' 'MINIMIZED-COMPOSITION-IDENTITY=MISMATCH' \
  's1comp.composition-loaded' 'canon.mcs-trace-recorded' 'reg.composition-unchanged-recorded' 4
if [ -n "$FAILED_CASES" ]; then
  echo "FAIL:$FAILED_CASES"
  exit 1
fi
echo "ALL-PASS"
exit 0
