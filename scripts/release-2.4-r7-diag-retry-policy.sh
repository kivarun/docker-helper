#!/bin/bash
# release-2.4-r7-diag-retry-policy.sh — the single owner of the R7 diag
# orchestrator's retry decision.
#
# The distinction this policy owns (observed cost: a deterministic
# negative diagnostic verdict repeated through the whole attempt
# budget, ~34 minutes of identical re-measurement):
#
#   - a COMPLETED invocation that prints a PASS verdict is complete;
#   - a COMPLETED invocation that prints a FAILED verdict is a
#     deterministic negative diagnostic: the guest ran to its verdict
#     composition against its round-authoritative ledger, so re-running
#     the same boot cannot change the outcome — terminate after
#     evidence collection instead of retrying;
#   - NO verdict at all (a mid-phase boot interruption, an SSH loss, a
#     guest kill) is a transient infrastructure interruption: retry
#     within the budget, and fail closed when the budget is exhausted.
#
# Fail-closed semantics are preserved: a FAILED verdict still surfaces
# as a FAILED round (the caller breaks and reports the verdict); only
# the pointless repetition is removed.

r7_diag_retry_decision() { # $1=verdict-line $2=attempt $3=attempts
  local verdict="$1" attempt="$2" attempts="$3"
  case "$verdict" in
    *"-VERDICT=PASS"*)
      printf 'complete\n'
      ;;
    *"-VERDICT=FAILED"*)
      printf 'terminate\n'
      ;;
    *)
      if [ "$attempt" -ge "$attempts" ]; then
        printf 'fail-no-verdict\n'
      else
        printf 'retry\n'
      fi
      ;;
  esac
}
