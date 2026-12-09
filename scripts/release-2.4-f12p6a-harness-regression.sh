#!/bin/bash
# release-2.4-f12p6a-harness-regression.sh — the R7-F12-P6a harness
# false-pass regression driver.
#
# Exercised here is the ACTUAL shipped guest implementation
# (scripts/release-2.4-f12p6-guest.sh): the phase loop, the
# self-validating marks, the mandatory-evidence completeness gate, the
# verdict-table regeneration and the final verdict composition all run
# exactly as in production. Only the PER-PHASE BEHAVIOR is overridden —
# through the script's documented test seam (F12P6_PHASE_HOOK), which
# the script sources itself and which stays inactive unless this
# driver sets it. No production behavior is modeled; the driver is a
# prosecutor that stages evidence states and lets the real machinery
# reach a verdict.
#
# Cases (each against a fresh scratch evidence/state pair):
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
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REAL_SCRIPT="$SCRIPT_DIR/release-2.4-f12p6-guest.sh"
[ -f "$REAL_SCRIPT" ] || { echo "the guest script $REAL_SCRIPT is missing" >&2; exit 2; }
WORK="$(mktemp -d /tmp/f12p6a-harness-regression.XXXXXX)"
if [ -n "${F12P6_KEEP_WORK:-}" ]; then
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
  # loop, marks, completeness gate and verdict composition are real)
  cat > "$1"
}

seed_ledger_clean() { # $1=evid: a ledger with every mandatory gate
  # measured MATCH (the state of a legitimately completed invocation)
  local E="$1"
  {
    for g in p0.no-permanent-key-authority-toward-workload \
             s1baseline.key-rows-create-search-view \
             setperm-loc.setperm-refused-verbatim \
             setperm-loc.refusal-names-setattr \
             initclosure.describe-succeeded \
             setperm-comp.setperm-succeeded \
             maskc.setperm-arg-matches-contract \
             isopres.key-constraint-permset-and-expression-match \
             isopres.r2.distinct-category-describe-refused \
             effdelta.forward-delta-exactly-setattr \
             kcrestore.context-restored-or-exec-replaced \
             nextb.exec-direction-recorded \
             policyr.deny-again-gate1-refusal \
             s4-policy-sha \
             completeness.mandatory-gates-all-present; do
      printf '%s: expected=ok measured=ok MATCH\n' "$g"
    done
  } > "$E/expectation-mismatches.txt"
}
guest_run() { # $1=evid $2=state $3=hook $4=outfile (stdout capture)
  local evid="$1" state="$2" hook="$3" out="$4"
  mkdir -p "$evid" "$state" "$WORK"
  env F12P6_PHASE_HOOK="$hook" R7_EVIDENCE_DIR="$evid" \
      F12P6_STATE_DIR="$state" \
      bash "$REAL_SCRIPT" > "$out" 2>>"$evid/stderr.txt"
}

# ---------------------------------------------------------------- C1
c1_probe() {
  local E="$WORK/c1-ev" S="$WORK/c1-st" H="$WORK/c1-hook.sh"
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
  grep -aq 'R7-F12P6-VERDICT=FAILED' "$E/attempt2.txt" \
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
  grep -aq 'R7-F12P6-VERDICT=PASS' "$E/attempt3.txt" \
    || { echo "C1: the legit completion did not read PASS"; return 1; }
  return 0
}

# ---------------------------------------------------------------- C2
c2_probe() {
  local E="$WORK/c2-ev" S="$WORK/c2-st" H="$WORK/c2-hook.sh"
  mkdir -p "$E" "$S"
  seed_ledger_clean "$E"
  printf '%s\n' "P5-RECORD-RECONCILIATION=MISMATCH (stale)" > "$E/f12p6-verdict-table.txt"
  for ph in p0 s1 s2 s3; do printf '%s\n' "$ph" >> "$S/phase-done"; done
  make_hook "$H" <<'HOOK'
run_phase() {
  case "$1" in
    s4)
      expect_eq 'policyr.deny-again-gate1-refusal' 'refused' 'refused'
      expect_eq 's4-policy-sha' 'ok' 'ok'
      phase_s4_summarize
      ;;
    *) return 0 ;;
  esac
}
HOOK
  guest_run "$E" "$S" "$H" "$E/run.txt"
  grep -aq 'stale' "$E/f12p6-verdict-table.txt" \
    && { echo "C2: the stale verdict table survived the s4 regeneration"; return 1; }
  grep -aq 'R7-F12P6-VERDICT=PASS' "$E/run.txt" \
    || { echo "C2: the legit fresh run did not read PASS"; return 1; }
  return 0
}

# ---------------------------------------------------------------- C3
c3_probe() {
  local E="$WORK/c3-ev" S="$WORK/c3-st" H="$WORK/c3-hook.sh"
  mkdir -p "$E" "$S"
  seed_ledger_clean "$E"
  # the residue of the defective invocation: a LIVE mismatch in the s2
  # gate family beside an s2 completion mark
  printf '%s\n' 'initclosure.describe-succeeded: expected=present measured=absent MISMATCH' "$E/expectation-mismatches.txt" >/dev/null
  printf '%s\n' 'initclosure.describe-succeeded: expected=present measured=absent MISMATCH' >> "$E/expectation-mismatches.txt"
  for ph in p0 s1 s2 s3 s4; do printf '%s\n' "$ph" >> "$S/phase-done"; done
  make_hook "$H" <<'HOOK'
# the re-measurement of s2 keeps failing (the honest live state)
run_phase() {
  case "$1" in
    s2) expect_eq 'initclosure.describe-succeeded' 'present' 'absent' ;;
    s4)
      expect_eq 'policyr.deny-again-gate1-refusal' 'refused' 'refused'
      expect_eq 's4-policy-sha' 'ok' 'ok'
      phase_s4_summarize
      ;;
    *) return 0 ;;
  esac
}
HOOK
  guest_run "$E" "$S" "$H" "$E/run.txt"
  grep -aq 'completion mark withdrawn' "$E/run.txt" \
    || { echo "C3: the stale s2 mark was not healed"; return 1; }
  grep -aq 'R7-F12P6-VERDICT=PASS' "$E/run.txt" \
    && { echo "C3: a stale-marked round with a live mismatch printed PASS (the P6 false pass)"; return 1; }
  grep -aq 'R7-F12P6-VERDICT=FAILED' "$E/run.txt" \
    || { echo "C3: no FAILED verdict over the live mismatch"; return 1; }
  # the s4 table regeneration must reflect the demotion of the failing
  # family from the CURRENT ledger
  grep -aq 'KEYRING-INITIALIZATION-CLOSURE=MISMATCH' "$E/f12p6-verdict-table.txt" \
    || { echo "C3: the regenerated table did not demote the failing family"; return 1; }
  return 0
}

# ---------------------------------------------------------------- C4
c4_probe() {
  local E="$WORK/c4-ev" S="$WORK/c4-st" H="$WORK/c4-hook.sh"
  make_hook "$H" <<'HOOK'
# every phase behaves; p0 emits NOTHING at all (its mandatory gate
# evidence is missing entirely); s4 runs the REAL summarizer
run_phase() {
  case "$1" in
    p0) return 0 ;;
    s4)
      expect_eq 'policyr.deny-again-gate1-refusal' 'refused' 'refused'
      expect_eq 's4-policy-sha' 'ok' 'ok'
      phase_s4_summarize
      ;;
    *) return 0 ;;
  esac
}
HOOK
  guest_run "$E" "$S" "$H" "$E/run.txt"
  grep -aq 'completeness.mandatory-gates-all-present: .* MISMATCH' "$E/expectation-mismatches.txt" \
    || { echo "C4: the completeness gate did not fire on missing evidence"; return 1; }
  grep -aq 'R7-F12P6-VERDICT=FAILED' "$E/run.txt" \
    || { echo "C4: missing mandatory evidence did not fail the round closed"; return 1; }
  return 0
}

# ---------------------------------------------------------------- C5
c5_probe() {
  local E="$WORK/c5-ev" S="$WORK/c5-st" H="$WORK/c5-hook.sh"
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
  env F12P6_PHASE_HOOK="$H" R7_EVIDENCE_DIR="$E" F12P6_STATE_DIR="$S" \
      bash "$REAL_SCRIPT" > "$E/txt" 2>>"$E/stderr.txt" &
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
  grep -aq 'R7-F12P6-VERDICT=FAILED' "$E/run2.txt" \
    && { echo "C5: the resumed verdict stayed FAILED after a clean completion"; return 1; }
  grep -aq 'R7-F12P6-VERDICT=PASS' "$E/run2.txt" \
    || { echo "C5: the resumed invocation did not complete"; return 1; }
  return 0
}

# ---------------------------------------------------------------- C6
c6_probe() {
  local E="$WORK/c6-ev" S="$WORK/c6-st" H="$WORK/c6-hook.sh"
  make_hook "$H" <<'HOOK'
run_phase() {
  case "$1" in
    p0) expect_eq 'p0.no-permanent-key-authority-toward-workload' '0' '0' ;;
    s1) expect_eq 'setperm-loc.setperm-refused-verbatim' 'success' 'success' ;;
    s2) expect_eq 'setperm-comp.setperm-succeeded' 'present' 'present' ;;
    s3) expect_eq 'isopres.r2.distinct-category-describe-refused' 'ok' 'ok' ;;
    s4) expect_eq 'policyr.deny-again-gate1-refusal' 'refused' 'refused' ;;
  esac
}
HOOK
  guest_run "$E" "$S" "$H" "$E/run1.txt"
  guest_run "$E" "$S" "$H" "$E/run2.txt"
  grep -ac 'already PASS' "$E/run2.txt" | grep -q '^4$' \
    || { echo "C6: the four completed phases were not reported as re-entered"; return 1; }
  grep -aq 'R7-F12P6-VERDICT=PASS' "$E/run2.txt" \
    || { echo "C6: the resumed legitimate invocation did not read PASS"; return 1; }
  return 0
}

run_case "C1-failed-phase-not-marked-and-remeasured" c1_probe
run_case "C2-stale-verdict-table-regenerated" c2_probe
run_case "C3-stale-marked-ledger-mismatch-prints-FAILED" c3_probe
run_case "C4-missing-mandatory-evidence-fails-closed" c4_probe
run_case "C5-interrupted-final-attempt-regenerates" c5_probe
run_case "C6-legitimate-reentry" c6_probe

if [ -n "$FAILED_CASES" ]; then
  echo "FAIL:$FAILED_CASES"
  exit 1
fi
echo "ALL-PASS"
exit 0
