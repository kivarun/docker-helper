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
# A fourth distinction (observed cost: deterministic guest script
# failures — a fail() refusal or a fatal ERR trap — consume the whole
# attempt budget because they print no verdict and were classified as
# transient infrastructure interruptions):
#
#   - a COMPLETED invocation whose console ends on the guest's own
#     failure terminal (fail() or the ERR trap) is a deterministic
#     script failure: re-running the same boot cannot change the
#     outcome — terminate after evidence collection instead of
#     retrying. The missing verdict then fails the post-loop verdict
#     gate, so this is fail-closed, not a pass-through;
#   - a console that ends mid-stream (a killed boot, an SSH loss,
#     output without a failure terminal) stays a transient
#     infrastructure interruption: retry within the budget.
#
# A seventh distinction (the CI lifecycle owner):
#
#   - bounded guest-command timeouts, stream redaction/tee failures,
#     evidence-collection timeouts/failures, and cleanup
#     timeouts/failures are explicit non-PASS lifecycle outcomes. A
#     guest timeout or stream/evidence/cleanup failure terminates
#     without retrying as ordinary CI infrastructure flakiness and
#     cannot be masked by a PASS string in the streamed console;
#   - SSH transport losses are retryable infrastructure interruptions
#     within the attempt budget and fail closed when the budget ends.
#
# Fail-closed semantics are preserved: a FAILED verdict still surfaces
# as a FAILED round (the caller breaks, and r7_diag_final_exit maps
# the negative verdict to a failed job conclusion so the evidence
# upload cannot mask it); only the pointless repetition is removed.

# A fifth distinction (measured cost: a transient registry failure
# inside the guest — the build's source-metadata resolve over the
# network — fails the arm, the round ledger mismatched and the guest
# still composed a FAILED verdict; the terminate rule above treated
# that as deterministic and burned the dispatch):
#
#   - a COMPLETED invocation whose FAILED verdict coincides with a
#     RECORDED transient-infrastructure signature in the console is
#     NOT a deterministic negative diagnostic: the narrow signature
#     list below covers the measured infrastructure failure shapes
#     (the registry source-metadata resolve failure). Retry within
#     the budget; fail closed at budget end.
#
# The signature list is deliberately narrow: a completed FAILED
# verdict WITHOUT one stays a deterministic negative diagnostic that
# terminates.
#
# A sixth distinction (the F12-P14a reference-environment contract):
#
#   - a COMPLETED invocation whose console ends on the guest's
#     reference-environment REJECTION terminal (the
#     R7-F12P14A-ENVIRONMENT-REJECTED marker: the live environment
#     does not match the reference manifest and the restoration
#     cannot change it — including a kernel delta or exhausted
#     candidate sets) is NON-RETRYABLE: the environment itself is the
#     failure and re-running the same boot cannot change it;
#   - a COMPLETED invocation whose console records the pinned
#     snapshot repository as UNREACHABLE (the
#     R7-F12P14A-ENVIRONMENT-UNREACHABLE-REPO marker) is a
#     transient infrastructure failure: retry within the budget.

r7_diag_retry_decision() { # $1=verdict-line $2=attempt $3=attempts [$4=guest-console-log] [$5=lifecycle-outcome]
  local verdict="$1" attempt="$2" attempts="$3" last="" lifecycle="${5:-ok}"
  case "$lifecycle" in
    ok) ;;
    guest-timeout)
      printf 'terminate-guest-timeout\n'
      return
      ;;
    stream-failure)
      printf 'terminate-stream-failure\n'
      return
      ;;
    evidence-timeout)
      printf 'terminate-evidence-timeout\n'
      return
      ;;
    evidence-failure)
      printf 'terminate-evidence-failure\n'
      return
      ;;
    cleanup-timeout)
      printf 'terminate-cleanup-timeout\n'
      return
      ;;
    cleanup-failure)
      printf 'terminate-cleanup-failure\n'
      return
      ;;
    expected-ref-restore-reboot)
      if [ "$attempt" -ge "$attempts" ]; then
        printf 'fail-no-verdict\n'
      else
        printf 'retry-infra\n'
      fi
      return
      ;;
    guest-transport-failure|evidence-transport-failure)
      if [ "$attempt" -ge "$attempts" ]; then
        printf 'fail-transport\n'
      else
        printf 'retry-infra\n'
      fi
      return
      ;;
    *)
      printf 'terminate-lifecycle-failure\n'
      return
      ;;
  esac
  case "$verdict" in
    *"-VERDICT=PASS"*)
      printf 'complete\n'
      return
      ;;
    *"-VERDICT=FAILED"*)
      if [ $# -ge 4 ] && [ -f "$4" ] \
        && grep -aqE 'failed to resolve source metadata for docker.io/|R7-F12-REGISTRY-UNREACHABLE' "$4" 2>/dev/null; then
        printf 'retry-infra\n'
        return
      fi
      printf 'terminate\n'
      return
      ;;
    *"-VERDICT=UNRESOLVED-CONFLICT"*)
      printf 'terminate\n'
      return
      ;;
    *"-VERDICT=UNRESOLVED"*)
      printf 'terminate\n'
      return
      ;;
  esac
  if [ $# -ge 4 ] && [ -f "$4" ]; then
    # The F12-P17b authorization/architecture conflict is a deterministic
    # stop-gate refusal: never retry the same boot against the same
    # unauthorized or mismatched authority inventory.
    if tail -n 200 "$4" 2>/dev/null | grep -aqE 'R7-F12P17B-CONFLICT|R7-F12P18-CONFLICT|R7-F12P19A-CONFLICT|R7-F12P19C-CONFLICT'; then
      printf 'terminate\n'
      return
    fi
    # The F12-P14a reference-environment markers are classified before the
    # generic guest failure terminals: the environment rejection is
    # non-retryable even though the
    # console also ends on the guest's fail() terminal, and the
    # repository outage is retryable for the same reason.
    if tail -n 200 "$4" 2>/dev/null | grep -aq 'R7-F12P14A-ENVIRONMENT-REJECTED'; then
      printf 'terminate\n'
      return
    fi
    if tail -n 200 "$4" 2>/dev/null | grep -aq 'R7-F12P14A-ENVIRONMENT-UNREACHABLE-REPO'; then
      printf 'retry-infra\n'
      return
    fi
    # the F12 guest's recorded registry-unreachability terminal: the
    # image prewarm/pull paths fail() after their own bounded retries
    # when the registry is unreachable — transient infrastructure,
    # not a deterministic script failure
    if tail -n 200 "$4" 2>/dev/null | grep -aq 'R7-F12-REGISTRY-UNREACHABLE'; then
      printf 'retry-infra\n'
      return
    fi
    # The guest's own failure terminals are matched in the recent
    # console window: the error trap appends the QEMU serial-log tail
    # AFTER the guest output, so the terminal is frequently not the
    # very last line. A killed boot still ends mid-stream without one.
    # The terminal shape ([release-...]) is orchestrator-owned and does
    # not occur in the serial console stream.
    if tail -n 200 "$4" 2>/dev/null | grep -aqE '\] FAILED: |\] ERR rc=' 2>/dev/null; then
      printf 'terminate-script-failure\n'
      return
    fi
  fi
  if [ "$attempt" -ge "$attempts" ]; then
    printf 'fail-no-verdict\n'
  else
    printf 'retry\n'
  fi
}

r7_diag_final_exit() { # $1=verdict-line -> fail|ok (the job conclusion owner)
  case "$1" in
    *"-VERDICT=PASS"*)
      printf 'ok\n'
      ;;
    *)
      printf 'fail\n'
      ;;
  esac
}
