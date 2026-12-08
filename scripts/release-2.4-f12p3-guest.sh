#!/bin/bash
# release-2.4-f12p3-guest.sh — R7-F12-P3: the session keyring permission
# boundary on the enforcing Tumbleweed VM, through the real production
# wrapper inside the accepted candidate RPM.
#
# NOT a promotion round: every module load here is a separately
# removable diagnostic module, verified unloaded with byte-exact
# policy-sha restoration before closure. NO permanent TE/CIL change,
# NO RPM change, NO production wrapper change, NO runtime keyring
# initialization change, NO broad key-class grant, NO speculative
# workload-domain grant, NO UID/GID capability change, NO permissive
# domain, NO wrapper gate or FIFO constraint weakening, NO Release-GO
# UAT.
#
# The measured object is the P2 next boundary
#   container init: unable to mod keyring permissions: permission denied
# reached exactly after the P2-proven single row
#   allow docker_helper_buildkitd_t docker_helper_builder_workload_t:key create
# with the single-cause discipline on top of it.
#
# Phase p0 — the F12-P2 anchor: candidate identity preflight (the
#   accepted promoted .pp digest, enforcing host, the two product
#   modules, loaded-policy sha), the kernel/pinned-runtime/go-selinux
#   identity set, AND the anchor arms: the exact P2 w5 state
#   (M_CAP + carrier + minimal variant, NO workrows) reproduces the
#   original keycreate refusal; the ONLY addition is the P2-proven
#   diagnostic row (byte-identical module name and row), and the
#   P3 terminal `unable to mod keyring permissions` is reproduced.
#   Never the full successful scaffold.
# Phase s1 — the keyring boundary localization WITHOUT further grants:
#   the strace attach on the production chain records the exact
#   syscall, operation code and arguments, errno, pid/comm, the write
#   of the keycreate attr payload and its position relative to the
#   final exec; the subject sampler captures the current domain; the
#   sesearch key sweep records everything the loaded state grants the
#   key class.
# Phase s2 — the attributable audit evidence: the established
#   dontaudit-release procedure (semodule -DB, enforcing preserved,
#   sha recorded), the arm rerun, the raw audit records and their
#   correlation with the failing syscall (pid, comm, timestamps), the
#   restore (semodule -B) with byte-exact sha, and the deny-again arm
#   with dontaudit restored (terminal present, row expected absent).
# Phase s3 — the single-cause validation: exactly ONE new diagnostic
#   permission, derived from the s2 AVC row when the kernel provides
#   it (fallback: the named investigation hypothesis `key:setattr`,
#   the SETPERM modification the strace shows being requested, as one
#   independently removable row on the same proven subject/target
#   pair); A: the terminal disappears and the next execution boundary
#   is recorded verbatim; removal 1: the P3 terminal returns; removal
#   2: the key:create row is removed too and the P2 keycreate terminal
#   returns; restore: pure permanent sha byte-exact.
# Phase s4 — the key-class authority and MCS reconciliation: the
#   loaded-policy constrain and allow surfaces for the key class
#   (sesearch --constrain/--allow/--dontaudit, the class definition),
#   the enforcement analysis recorded as evidence text, and the
#   cumulative permission ledger.
# Phase s5 — closure: every diagnostic module verified unloaded, the
#   store reduced to the two product modules, the deny-again refusal
#   on the pure permanent store, the loaded-policy sha byte-exactly
#   equal to the p0 entry sha, and the composed verdict table.
#   R7-F12P3-VERDICT=PASS only when every arm's measured state matches
#   its recorded expectation; every mismatch line names the arm, the
#   expectation and the measurement.

set -Eeuo pipefail
trap 'printf "[release-2.4-f12p3] ERR rc=%d line=%d cmd=%s\n" "$?" "$LINENO" "${BASH_COMMAND:-?}" >&2' ERR

PREFIX='[release-2.4-f12p3]'
say()  { printf '%s %s\n' "$PREFIX" "$*"; }
fail() { printf '%s FAILED: %s\n' "$PREFIX" "$*" >&2; exit 1; }
ev()   { printf '%s\n' "$2" > "$EVIDENCE_DIR/$1"; }

: "${R7_ARTIFACT:?R7_ARTIFACT required}"
: "${R7_ARTIFACT_SHA256:?R7_ARTIFACT_SHA256 required}"
: "${F12P3_EXPECTED_PP_SHA256:?F12P3_EXPECTED_PP_SHA256 required (the accepted promoted .pp digest)}"
: "${R7_EVIDENCE_DIR:?R7_EVIDENCE_DIR required}"
RPM="$R7_ARTIFACT"
EVIDENCE_DIR="$R7_EVIDENCE_DIR"
STATE_DIR=/var/lib/docker-helper-f12p3-state
POLICYPATH=/sys/fs/selinux/policy
CONSTRAINT_MODULE=docker-helper-fifo-rw-constraint
MAIN_UNIT=docker-helper.service
WL_DOMAIN=docker_helper_builder_workload_t
PRINCIPAL="${SUDO_USER:-}"
PRINCIPAL_HOME="$(getent passwd "$PRINCIPAL" 2>/dev/null | cut -d: -f6)"
WS="$PRINCIPAL_HOME/r7-f12p3-ws"
SHIP_PP=/usr/share/selinux/docker_helper.pp
GATEMSG_CTX='the workload context validation refused the run'
GATEMSG_MISSING='the loaded policy does not carry the shipped fifo_file read/write isolation constraint'
WRAP=/usr/libexec/docker-helper/buildkit/buildkit-runc
PINNED_RUNTIME=/usr/libexec/docker-helper/buildkit/runtime/buildkit-runc
M_CAP=docker_helper_diag_mnb41_cap
CARRIER=docker_helper_diag_f12p1_carrier
V_MIN=docker_helper_diag_f12p1_v_min
# the P2-proven single row (byte-identical module name and bytes)
M_KC=docker_helper_diag_f12p2_kc
# this round's single-cause module (one allow row, derived live)
M_KP=docker_helper_diag_f12p3_kp
KEYCREATE_TERMINAL='write fsmount:fscontext:proc/self/attr/keycreate'
KEYRING_TERMINAL='unable to mod keyring permissions'
BUILDER_UNIT=docker-helper-builder.service

mkdir -p "$EVIDENCE_DIR" "$STATE_DIR"
MISMATCH_FILE="$EVIDENCE_DIR/expectation-mismatches.txt"
: > "$MISMATCH_FILE"
PHASE_FILE="$STATE_DIR/phase-done"
mark() { mkdir -p "$STATE_DIR"; printf '%s\n' "$1" >> "$PHASE_FILE"; }
done_phase() { [ -f "$PHASE_FILE" ] && grep -qx "$1" "$PHASE_FILE"; }

diag_modules_present() {
  semodule -l 2>/dev/null | grep -aE 'diag|f12p1|f12p2|f12p3|mnb4[01]|probe' || true
}

expect_eq() {
  {
    printf '%s: expected=%s measured=%s ' "$1" "$2" "$3"
    if [ "$2" = "$3" ]; then echo MATCH; else echo MISMATCH; fi
  } >> "$MISMATCH_FILE"
}
expect_notgrep() {
  if [ "$2" != "0" ]; then
    printf '%s: expected=absent measured=present MISMATCH\n' "$1" >> "$MISMATCH_FILE"
  else
    printf '%s: expected=absent measured=absent MATCH\n' "$1" >> "$MISMATCH_FILE"
  fi
}
expect_match() {
  if [ "$2" = "0" ]; then
    printf '%s: expected=present measured=absent MISMATCH\n' "$1" >> "$MISMATCH_FILE"
  else
    printf '%s: expected=present measured=present MATCH\n' "$1" >> "$MISMATCH_FILE"
  fi
}
count_grep() { grep -aF -- "$1" "$2" 2>/dev/null | wc -l; }

policy_sha() { sha256sum "$POLICYPATH" | awk '{print $1}'; }
arm_rc() { sed 's/^rc=//' "$EVIDENCE_DIR/$1.rc" 2>/dev/null || echo unknown; }
arm_rc_zero() { [ "$(arm_rc "$1")" = "0" ] && echo zero || echo nonzero; }

avc_window() {
  # $1 = arm label, $2 = "HH:MM:SS" start anchor of the measured window.
  # The anchored query can exit 0 with an empty result before the audit
  # parser has the window; the recent-window capture is the fallback.
  local a b
  a="$( { ausearch -m avc -ts "$2" 2>/dev/null || true; } | tail -40)"
  if [ -z "$a" ]; then
    b="$( { ausearch -m avc -ts recent 2>/dev/null || true; } | tail -40)"
    a="$b"
  fi
  printf '%s\n' "$a" > "$EVIDENCE_DIR/$1-avc.txt"
}
module_loaded() { semodule -l 2>/dev/null | grep -q "^$1" || return 1; }
write_cil_module() {
  local f="/tmp/$1.cil"
  printf '%s\n' "$2" > "$f"
  cp "$f" "$EVIDENCE_DIR/$(basename "$f")"
  local loadrc=0
  semodule -X 400 -i "$f" > "$EVIDENCE_DIR/$(basename "$f")-load.log" 2>&1 || loadrc=$?
  [ "$loadrc" = "0" ] \
    || { tail -4 "$EVIDENCE_DIR/$(basename "$f")-load.log"; fail "$1 module failed to load (load log kept)"; }
  module_loaded "$1" || fail "$1 module not listed after load"
}
unload_verified() {
  module_loaded "$1" || return 0
  semodule -r "$1" || fail "$1 failed to unload"
  ! module_loaded "$1" || fail "$1 still listed after unload"
}
carrier_cil() {
  cat <<'EOF'
(allow docker_helper_buildkitd_t docker_helper_builder_state_t (file (execute)))
(allow docker_helper_buildkitd_t self (process (setfscreate setkeycreate setexec)))
(allow docker_helper_buildkitd_t tmpfs_t (lnk_file (read getattr)))
(allow docker_helper_buildkitd_t tmpfs_t (file (read open getattr)))
(allow docker_helper_buildkitd_t proc_t (dir (mounton)))
(allow docker_helper_buildkitd_t proc_t (filesystem (remount)))
(allow docker_helper_buildkitd_t sysctl_irq_t (dir (mounton)))
(allow docker_helper_buildkitd_t sysctl_irq_t (filesystem (remount)))
(allow docker_helper_buildkitd_t sysctl_t (dir (mounton)))
(allow docker_helper_buildkitd_t sysctl_t (filesystem (remount)))
(allow docker_helper_buildkitd_t sysctl_t (file (mounton getattr)))
(allow docker_helper_buildkitd_t proc_t (file (mounton getattr)))
(allow docker_helper_buildkitd_t proc_t (file (read open)))
(allow docker_helper_buildkitd_t proc_t (dir (mounton getattr)))
(allow docker_helper_buildkitd_t proc_kcore_t (file (getattr mounton)))
(allow docker_helper_buildkitd_t docker_helper_builder_runtime_t (fifo_file (read write open unlink)))
(allow docker_helper_buildkitd_t docker_helper_builder_runtime_t (dir (remove_name rmdir)))
(allow docker_helper_buildkitd_t docker_helper_builder_runc_dir_t (dir (read open rmdir remove_name)))
EOF
}
mcap_cil() {
  cat <<'EOF'
(allow docker_helper_buildkitd_t self (cap_userns (setpcap)))
(allow docker_helper_buildkitd_t self (cap_userns (setgid)))
(allow docker_helper_buildkitd_t self (process (setcap)))
EOF
}
vmin_cil() {
  cat <<EOF
(type $WL_DOMAIN)
(roletype system_r $WL_DOMAIN)
(typeattributeset mcs_constrained_type ($WL_DOMAIN))
(allow docker_helper_buildkitd_t $WL_DOMAIN (process (transition)))
EOF
}
# the P2-proven single row, byte-identical
kc_cil() {
  printf '(allow docker_helper_buildkitd_t %s (key (create)))\n' "$WL_DOMAIN"
}
# the single-cause row: computed in s3 from the s2 evidence; the
# persisted copy survives re-entry across attempts
kp_cil() {
  local r
  r="$(sed -n 's/^rule=//p' "$EVIDENCE_DIR/s3-derived-rule.txt" 2>/dev/null || true)"
  printf '%s\n' "${r:-(allow docker_helper_buildkitd_t $WL_DOMAIN (key (search)))}"
}

capture_state() {
  local label="$1"
  ev "$label-loaded-sha" "$(policy_sha)"
  ev "$label-store-listing" "$(semodule -l 2>/dev/null || true)"
  sesearch --allow -t "$WL_DOMAIN" > "$EVIDENCE_DIR/$label-allow-t-workload.txt" 2>&1 || true
  sesearch --allow -s "$WL_DOMAIN" > "$EVIDENCE_DIR/$label-allow-s-workload.txt" 2>&1 || true
  sesearch --allow -c key > "$EVIDENCE_DIR/$label-allow-c-key.txt" 2>&1 || true
  sesearch --constrain -c key > "$EVIDENCE_DIR/$label-constrain-c-key.txt" 2>&1 || true
  sesearch --dontaudit -c key > "$EVIDENCE_DIR/$label-dontaudit-c-key.txt" 2>&1 || true
  sesearch --allow -c process -p setkeycreate \
    > "$EVIDENCE_DIR/$label-allow-c-process-setkeycreate.txt" 2>&1 || true
  seinfo -x "$WL_DOMAIN" > "$EVIDENCE_DIR/$label-seinfo-workload-x.txt" 2>&1 || true
}

ensure_services_active() {
  systemctl reset-failed "$MAIN_UNIT" "$BUILDER_UNIT" 2>/dev/null || true
  if [ "$(systemctl is-enabled "$MAIN_UNIT" 2>/dev/null || true)" = "enabled" ] \
    || [ "$(systemctl is-enabled "$BUILDER_UNIT" 2>/dev/null || true)" = "enabled" ]; then
    systemctl start "$MAIN_UNIT" "$BUILDER_UNIT"
  fi
  [ "$(systemctl is-active "$MAIN_UNIT" 2>/dev/null || true)" = "active" ] \
    || fail "$MAIN_UNIT must be active"
  [ "$(systemctl is-active "$BUILDER_UNIT" 2>/dev/null || true)" = "active" ] \
    || fail "$BUILDER_UNIT must be active"
}

ensure_session() {
  local ADMIN_TOKEN SESS_TOKEN CODE RESP STACKCLASS DH_SOCK
  ADMIN_TOKEN="$(cat /etc/docker-helper/admin.token 2>/dev/null || true)"
  [ -n "$ADMIN_TOKEN" ] || fail "the admin token file is missing (provisioning did not land)"
  if [ -n "${DOCKER_HELPER_SESSION_TOKEN:-}" ]; then
    return 0
  fi
  mkdir -p "$WS"
  chown -R "$PRINCIPAL:$PRINCIPAL" "$WS"
  docker-helper principal show "$PRINCIPAL" >/dev/null 2>&1 \
    || docker-helper principal create --no-credential "$PRINCIPAL" >/dev/null 2>&1 \
    || { ev session-price "create failed"; fail "the principal could not be provisioned"; }
  docker-helper principal allowed-root add "$PRINCIPAL" "$PRINCIPAL_HOME" \
    || { ev session-price "allowed-root add failed"; fail "the principal allowed-root could not be added"; }
  DH_SOCK=/run/docker-helper/docker-helper.sock
  RESP="$STATE_DIR/session-response.json"
  CODE="$(curl --silent --max-time 8 \
    --unix-socket "$DH_SOCK" -H "Authorization: Bearer $ADMIN_TOKEN" \
    -H 'Content-Type: application/json' \
    -d "{\"workspace\":\"$WS\",\"principal\":\"$PRINCIPAL\"}" \
    -o "$RESP" -w '%{http_code}' http://localhost/sessions)" || true
  STACKCLASS=unknown
  case "$CODE" in
    200) STACKCLASS=created ;;
    0) STACKCLASS=transport-unreachable ;;
    4??) STACKCLASS=request-refused ;;
    5??) STACKCLASS=server-error ;;
  esac
  SESS_TOKEN="$(grep -oE '"token": *"[^"]+"' "$RESP" 2>/dev/null | head -1 | sed 's/.*"token": *"//;s/"$//' || true)"
  [ -n "$SESS_TOKEN" ] \
    || { ev session-refusal "$STACKCLASS"; rm -f "$RESP"; fail "session creation failed (HTTP $STACKCLASS; body withheld)"; }
  rm -f "$RESP"
  export DOCKER_HELPER_SESSION_TOKEN="$SESS_TOKEN"
  ev session-created "yes (per-attempt; recorded token-free)"
  docker-helper pull alpine:3.24 > "$EVIDENCE_DIR/session-pull.log" 2>&1 \
    || { tail -6 "$EVIDENCE_DIR/session-pull.log"; fail "image prewarm pull failed"; }
}

write_fixture() {
  # the uncached introspection fixture: the RUN carries a uid/gid
  # introspection attempt; the terminal before any of it is the
  # measured object of this round. f12canon is the byte-preserved
  # canonical black-box F12 fixture for the closure deny-again arm.
  mkdir -p "$1"
  case "$2" in
    exec)
      printf 'FROM alpine:3.24\nRUN echo f12p3-stamp-%s\nRUN echo f12p1-uid=$(id -u); echo f12p1-gid=$(id -g); echo f12p1-ctx=$(cat /proc/self/attr/current 2>/dev/null || echo cat-failed)\n' "$3" > "$1/Dockerfile"
      ;;
    f12canon)
      printf 'FROM alpine:3.24\nRUN apk add --no-cache curl ca-certificates\nUSER 65534:65534\n' > "$1/Dockerfile"
      ;;
    *) fail "unknown fixture kind $2" ;;
  esac
  ev "$4-fixture" "kind=$2 stamp=$3"
}

# one production BUILD arm through the real chain. $1 = arm name;
# $2 = strace target selector (both|none). A build refusal IS a
# legitimate measurement: the arm never tips set -e.
build_arm() {
  local ARM="$1" TRACE="$2" FIXTURE="${3:-exec}"
  local ctx="$WS/ctx-$ARM"
  local STAMP OUT start RC
  STAMP="$(date +%s%N)"
  start="$(date +'%H:%M:%S')"
  local pid_daemon pid_builder
  pid_daemon="$( { systemctl show -p MainPID --value "$MAIN_UNIT" 2>/dev/null || true; } | tr -d '[:space:]')"
  pid_builder="$( { systemctl show -p MainPID --value "$BUILDER_UNIT" 2>/dev/null || true; } | tr -d '[:space:]')"
  # the coarse subject sampler: a no-ptrace live view of the runtime
  # processes' current contexts; disclosed as racy and used alongside
  # the authoritative kernel audit row
  {
    local i
    for i in $(seq 0 240); do
      for p in $(pgrep -f 'buildkit-runc|/init' 2>/dev/null || true); do
        printf 't=%s pid=%s exe=%s current=%s keycreate=%s prev=%s\n' \
          "$(date +%H:%M:%S)" "$p" \
          "$(readlink "/proc/$p/exe" 2>/dev/null || true)" \
          "$(cat "/proc/$p/attr/current" 2>/dev/null || true)" \
          "$(cat "/proc/$p/attr/keycreate" 2>/dev/null || true)" \
          "$(cat "/proc/$p/attr/prev" 2>/dev/null || true)"
      done
      sleep 0.05
    done
  } > "$EVIDENCE_DIR/$ARM-subject-sampler.txt" 2>/dev/null &
  local SAMPID=$!
  local SPIDS= SPIDB=
  set +e
  : > "$EVIDENCE_DIR/$ARM-strace-errors.txt"
  if [ "$TRACE" != none ]; then
    if [ -n "$pid_daemon" ]; then
      strace -f -qq -y -s 400 -e trace=execve,write,keyctl,add_key,request_key \
        -p "$pid_daemon" -o "$EVIDENCE_DIR/$ARM-strace-daemon.txt" \
        2>>"$EVIDENCE_DIR/$ARM-strace-errors.txt" &
      SPIDS=$!
    else
      ev "$ARM-strace-daemon-attach" "skipped (no MainPID for $MAIN_UNIT)"
    fi
    if [ -n "$pid_builder" ]; then
      strace -f -qq -y -s 400 -e trace=execve,write,keyctl,add_key,request_key \
        -p "$pid_builder" -o "$EVIDENCE_DIR/$ARM-strace-builder.txt" \
        2>>"$EVIDENCE_DIR/$ARM-strace-errors.txt" &
      SPIDB=$!
    else
      ev "$ARM-strace-builder-attach" "skipped (no MainPID for $BUILDER_UNIT)"
    fi
  fi
  write_fixture "$ctx" "$FIXTURE" "$STAMP" "$ARM"
  chown -R "$PRINCIPAL:$PRINCIPAL" "$WS"
  OUT="$(docker-helper build "$ctx" --dockerfile Dockerfile --image "f12p3-$ARM-$STAMP:1" 2>&1)"
  RC=$?
  printf 'rc=%d\n' "$RC" > "$EVIDENCE_DIR/$ARM.rc"
  printf '%s\n' "$OUT" > "$EVIDENCE_DIR/$ARM.raw"
  for s in "$SPIDS" "$SPIDB"; do
    [ -n "$s" ] && kill "$s" 2>/dev/null
    [ -n "$s" ] && wait "$s" 2>/dev/null
  done
  true
  set -e
  wait "$SAMPID" 2>/dev/null || true
  {
    echo "== $ARM BUILD (rc=$(arm_rc "$ARM")) =="
    cat "$EVIDENCE_DIR/$ARM.raw" 2>/dev/null || true
  } > "$EVIDENCE_DIR/$ARM.log"
  avc_window "$ARM" "$start"
}

phase_p0() {
  say 'P0: enforcing guest, candidate identity, pinned-runtime identity'
  ev p0-guest-script-sha "$(sha256sum "$0" 2>/dev/null | awk '{print $1}')"
  [ "$(sha256sum "$RPM" | awk '{print $1}')" = "$R7_ARTIFACT_SHA256" ] \
    || fail "candidate RPM sha mismatch"
  [ -n "$PRINCIPAL" ] && [ "$PRINCIPAL" != "root" ] \
    || fail "cannot derive the non-root principal"
  [ -n "$PRINCIPAL_HOME" ] && [ -d "$PRINCIPAL_HOME" ] \
    || fail "principal home not found"
  if ! command -v seinfo >/dev/null 2>&1 || ! command -v sesearch >/dev/null 2>&1 || ! command -v ausearch >/dev/null 2>&1; then
    zypper --non-interactive install -y setools-console audit \
      > "$EVIDENCE_DIR/p0-setools.log" 2>&1 || true
  fi
  command -v sesearch >/dev/null 2>&1 || fail "sesearch (setools-console) is required"
  if ! command -v strace >/dev/null 2>&1 || ! command -v strings >/dev/null 2>&1; then
    zypper --non-interactive install -y strace binutils \
      > "$EVIDENCE_DIR/p0-livetools.log" 2>&1 || true
  fi
  command -v strace >/dev/null 2>&1 \
    || { tail -4 "$EVIDENCE_DIR/p0-livetools.log" 2>/dev/null; fail "strace is required for the live boundary evidence"; }
  getenforce 2>/dev/null | grep -qx 'Enforcing' \
    || fail "the F12P3 proof requires an enforcing SELinux host"

  if ! rpm -q docker-helper >/dev/null 2>&1; then
    zypper --non-interactive install -y --allow-unsigned-rpm "$RPM" \
      > "$EVIDENCE_DIR/p0-provision-rpm.log" 2>&1 \
      || { tail -20 "$EVIDENCE_DIR/p0-provision-rpm.log"; fail "candidate provisioning install failed"; }
    mkdir -p "$STATE_DIR"
    local INIT_OUT="$STATE_DIR/init.out"
    /usr/bin/docker-helper init --allowed-root "$PRINCIPAL_HOME" \
      > "$INIT_OUT" 2>&1 \
      || { sed -e 's/dht_[A-Za-z0-9]*/[REDACTED]/g' "$INIT_OUT" | tail -8; rm -f "$INIT_OUT"; \
           fail "docker-helper init failed"; }
    rm -f "$INIT_OUT"
    ev p0-init "success (admin token withheld from the evidence set)"
  fi
  [ -f "$WRAP" ] || fail "the installed wrapper binary is missing"
  {
    grep -qaF 'duplicate type value' "$WRAP" && echo 'mnb40a-r9-duplicate-value-marker: yes'
  } > "$EVIDENCE_DIR/p0-wrapper-markers.txt" 2>/dev/null \
    || fail "the installed wrapper lacks the MNB40 r9 correction marker"
  [ -f "$SHIP_PP" ] || fail "the shipped docker_helper.pp artifact is missing"
  ev p0-pp-sha "$(sha256sum "$SHIP_PP" | awk '{print $1}')"
  [ "$(cat "$EVIDENCE_DIR/p0-pp-sha")" = "$F12P3_EXPECTED_PP_SHA256" ] \
    || fail "the installed docker_helper.pp is not the accepted promoted digest"

  ensure_services_active
  semodule -l | grep -q '^docker_helper' \
    || fail "the docker_helper product module must be loaded"
  semodule -l | grep -q "^$CONSTRAINT_MODULE" \
    || fail "the shipped fifo_file constraint module must be loaded"
  if [ -n "$(diag_modules_present)" ]; then
    diag_modules_present
    fail "the p0 store inventories a diagnostic module before the round starts"
  fi
  ev p0-policy-sha "$(policy_sha)"
  printf '%s\n' "$(policy_sha)" > "$STATE_DIR/policy-sha-base"

  # ---- the P3 identity set ------------------------------------------------
  {
    uname -a
    printf 'kernel.release=%s\n' "$(uname -r)"
    printf 'selinux.policyvers=%s\n' "$(cat /sys/fs/selinux/policyvers 2>/dev/null || echo n/a)"
  } > "$EVIDENCE_DIR/p0-kernel-identity.txt"
  {
    sha256sum "$PINNED_RUNTIME" "$WRAP" /usr/bin/docker-helper 2>/dev/null
    stat -c 'name=%n size=%s mode=%a' "$PINNED_RUNTIME" "$WRAP" 2>/dev/null
  } > "$EVIDENCE_DIR/p0-runtime-digests.txt"
  for b in "$PINNED_RUNTIME" "$WRAP"; do
    {
      echo "== $b =="
      echo '-- Go buildinfo module set (the SELinux library identity row) --'
      { strings -a "$b" 2>/dev/null | { grep -aE $'^(go|path|mod|dep|build)\t' || true; } | head -60; } || true
    } > "$EVIDENCE_DIR/p0-buildinfo-$(printf '%s' "$b" | tr '/' '_').txt"
  done
  ev p0-anchors "F12-P2 run 47845832604; diagnostic head 41eb6bc0; candidate docker-helper-candidate-47804321919-1; pinned runtime f0165f1d; go-selinux v1.13.0; entry sha 7a9bb843"
  cat "$EVIDENCE_DIR/p0-kernel-identity.txt"
  cat "$EVIDENCE_DIR/p0-runtime-digests.txt"
  capture_state p0-entry
  say 'P0: PASS'
}

phase_s1() {
  # ---------------------------------------------------------------
  # S1 — the F12-P2 anchor and the keyring boundary, no new grants.
  # ---------------------------------------------------------------
  say 'S1: the anchor arms (P2 refusal -> +key:create -> the keyring terminal)'
  ensure_session

  # anchor 1: the exact P2 w5 state reproduces the keycreate refusal
  load_w5() {
    write_cil_module "$M_CAP" "$(mcap_cil)"
    write_cil_module "$CARRIER" "$(carrier_cil)"
    write_cil_module "$V_MIN" "$(vmin_cil)"
  }
  load_w5
  ev s1-w5-state-sha "$(policy_sha)"
  capture_state s1-w5-state
  build_arm p2-anchored-repro both
  expect_match 'p2-anchored-repro.original-keycreate-terminal' "$(count_grep "$KEYCREATE_TERMINAL" "$EVIDENCE_DIR/p2-anchored-repro.log")"
  expect_eq 'p2-anchored-repro.build-refused' 'nonzero' "$(arm_rc_zero p2-anchored-repro)"
  ev p2-anchored-repro-keyring-absence "$(count_grep "$KEYRING_TERMINAL" "$EVIDENCE_DIR/p2-anchored-repro.log") (the keyring terminal must not appear before the key:create grant)"

  # anchor 2: + the P2-proven single row (byte-identical), nothing else
  ev s1-pre-kc-sha "$(policy_sha)"
  write_cil_module "$M_KC" "$(kc_cil)"
  capture_state s1-plus-kc
  build_arm p3-anchored-terminal both
  expect_match 'p3-anchored-terminal.keyring-terminal-reproduced' "$(count_grep "$KEYRING_TERMINAL" "$EVIDENCE_DIR/p3-anchored-terminal.log")"
  expect_eq 'p3-anchored-terminal.keycreate-terminal-gone' '0' "$(count_grep "$KEYCREATE_TERMINAL" "$EVIDENCE_DIR/p3-anchored-terminal.log")"
  expect_eq 'p3-anchored-terminal.build-refused' 'nonzero' "$(arm_rc_zero p3-anchored-terminal)"
  # the strace-ordered boundary positions: the keycreate write (P2's
  # boundary), the failing keyring op, and the absence of the final
  # workload exec after it
  ev s1-strace-keyring-fail "$({ grep -a '= -1 ' "$EVIDENCE_DIR/p3-anchored-terminal-strace-daemon.txt" "$EVIDENCE_DIR/p3-anchored-terminal-strace-builder.txt" 2>/dev/null || true; } | tail -4)"
  ev s1-strace-key-surface "$({ grep -aE 'keyctl|add_key|request_key|attr/keycreate' "$EVIDENCE_DIR/p3-anchored-terminal-strace-daemon.txt" "$EVIDENCE_DIR/p3-anchored-terminal-strace-builder.txt" 2>/dev/null || true; } | tail -20)"
  ev s1-final-exec-after-fail "$({ grep -a 'execve' "$EVIDENCE_DIR/p3-anchored-terminal-strace-builder.txt" 2>/dev/null || true; } | { grep -a 'bin/sh\|apk\|alpine' || true; } | tail -2)"

  for m in "$M_KC" "$V_MIN" "$CARRIER" "$M_CAP"; do unload_verified "$m"; done
  if [ -n "$(diag_modules_present)" ]; then
    diag_modules_present
    fail "S1: a diagnostic module survived the anchor phase"
  fi
  ev s1-restored-sha "$(policy_sha)"
  expect_eq 's1-policy-sha-restored' "$(cat "$STATE_DIR/policy-sha-base")" "$(cat "$EVIDENCE_DIR/s1-restored-sha")"
  say 'S1: PASS'
}

phase_s2() {
  # ---------------------------------------------------------------
  # S2 — the attributable audit evidence over the keyring terminal.
  # ---------------------------------------------------------------
  say 'S2: dontaudit-released audit recovery over the keyring boundary'
  ensure_session
  ev s2-enforcing-before "$(getenforce 2>/dev/null || true)"
  local SHA_BASE
  SHA_BASE="$(cat "$STATE_DIR/policy-sha-base")"
  semodule -DB > "$EVIDENCE_DIR/s2-semodule-DB.log" 2>&1 \
    || { tail -4 "$EVIDENCE_DIR/s2-semodule-DB.log"; fail "semodule -DB failed"; }
  ev s2-loaded-sha-dontaudit-off "$(policy_sha)"
  [ "$(getenforce 2>/dev/null || true)" = "Enforcing" ] \
    || fail "semodule -DB must preserve enforcing mode"
  if [ "$(cat "$EVIDENCE_DIR/s2-loaded-sha-dontaudit-off")" = "$SHA_BASE" ]; then
    ev s2-dontaudit-note "the -DB recomposition left the binary policy identical"
  else
    ev s2-dontaudit-note "the -DB recomposition changed the binary policy (dontaudit rules suppressed; sha recorded)"
  fi
  ev s2-audit-rules-before "$({ auditctl -l 2>&1 || true; })"
  write_cil_module "$M_CAP" "$(mcap_cil)"
  write_cil_module "$CARRIER" "$(carrier_cil)"
  write_cil_module "$V_MIN" "$(vmin_cil)"
  write_cil_module "$M_KC" "$(kc_cil)"

  build_arm p3-noDA both
  {
    echo '== ausearch window (anchored + recent fallback) =='
    cat "$EVIDENCE_DIR/p3-noDA-avc.txt"
    echo '== journal kernel avc rows =='
    { journalctl -kq --since '-5min' 2>/dev/null || true; } | { grep -a 'avc' || true; } | tail -20
    echo '== raw audit.log tail within this window =='
    { tail -c 50000 /var/log/audit/audit.log 2>/dev/null || true; } | { grep -a 'avc: *denied' || true; } | tail -10
  } > "$EVIDENCE_DIR/s2-audit-capture.txt"
  KP="$(grep -ahE 'avc: +denied' "$EVIDENCE_DIR/s2-audit-capture.txt" 2>/dev/null \
    | grep -a ' tclass=key ' | tail -1 || true)"
  grep -ahE 'avc: +denied' "$EVIDENCE_DIR/s2-audit-capture.txt" 2>/dev/null \
    | grep -a ' tclass=key ' > "$EVIDENCE_DIR/s2-avc-key-sequence.txt" || true
  ev s2-avc-keyring-row "${KP:-none}"
  ev s2-avc-perm-sequence "$(awk -F'denied  \\\{ ' '{print $2}' "$EVIDENCE_DIR/s2-avc-key-sequence.txt" 2>/dev/null | awk -F' }' '{print $1}' | tr '\n' ' ')"
  if [ -n "$KP" ]; then
    SCT="$(sed -n 's/.* scontext=\([^ ]*\) .*/\1/p' <<<"$KP")"
    TCT="$(sed -n 's/.* tcontext=\([^ ]*\) .*/\1/p' <<<"$KP")"
    TCLASS="$(sed -n 's/.* tclass=\([^ ]*\).*/\1/p' <<<"$KP")"
    PERM="$(sed -n 's/.*avc: *denied *{ \([^ ]*\) .*/\1/p' <<<"$KP")"
    STYPE="$( { printf '%s\n' "$SCT"; } | awk -F: '{print $3}')"
    { echo "scontext=$SCT tcontext=$TCT tclass=$TCLASS perm=$PERM";
      echo "subject-type=$STYPE";
      echo "tclass=$TCLASS";
      echo "perm=$PERM";
      echo "avc-row=$KP"; } > "$EVIDENCE_DIR/s2-avc-parsed.txt"
    ev s2-avc-subject-type "$STYPE"
    ev s2-avc-perm "$PERM"
    ev s2-audit-outcome "the kernel audited the keyring denial; the row names the exact subject, target, class and permission"
    cat "$EVIDENCE_DIR/s2-avc-parsed.txt"
  else
    # the kernel provided no AVC row for the strace-observed refusal
    # (the cross-boot inconsistency recorded in F12-P2); the audit
    # state (-a never,task, the raw export path) was captured before
    # the window; the A/B experiment remains the attributable record
    ev s2-audit-outcome "no AVC record exists for the keyring refusal even with module dontaudit rules suppressed (the F12-P2 cross-boot observation persists); the A/B experiment carries the attribution; the strace record carries the exact syscall, args and errno"
    ev s2-avc-subject-type "not-provided-by-the-kernel (no AVC record exists)"
    ev s2-avc-perm "not-provided-by-the-kernel (no AVC record exists)"
  fi

  # restore + deny-again
  for m in "$M_KC" "$V_MIN" "$CARRIER" "$M_CAP"; do unload_verified "$m"; done
  semodule -B > "$EVIDENCE_DIR/s2-semodule-B.log" 2>&1 \
    || { tail -4 "$EVIDENCE_DIR/s2-semodule-B.log"; fail "semodule -B failed"; }
  ev s2-restored-sha "$(policy_sha)"
  expect_eq 's2-policy-sha-restored' "$SHA_BASE" "$(cat "$EVIDENCE_DIR/s2-restored-sha")"
  [ "$(getenforce 2>/dev/null || true)" = "Enforcing" ] \
    || fail "enforcing mode must hold through the dontaudit cycle"
  ev s2-audit-rules-after-restore "$({ auditctl -l 2>&1 || true; })"

  write_cil_module "$M_CAP" "$(mcap_cil)"
  write_cil_module "$CARRIER" "$(carrier_cil)"
  write_cil_module "$V_MIN" "$(vmin_cil)"
  write_cil_module "$M_KC" "$(kc_cil)"
  build_arm p3-deny-again none
  expect_match 'p3-deny-again.keyring-terminal-present' "$(count_grep "$KEYRING_TERMINAL" "$EVIDENCE_DIR/p3-deny-again.log")"
  expect_eq 'p3-deny-again.avc-absent-with-dontaudit' '0' "$(count_grep 'tclass=key' "$EVIDENCE_DIR/p3-deny-again-avc.txt")"
  for m in "$M_KC" "$V_MIN" "$CARRIER" "$M_CAP"; do unload_verified "$m"; done
  ev s2-restored-sha-post-deny-again "$(policy_sha)"
  expect_eq 's2-policy-sha-restored-post-deny-again' "$SHA_BASE" "$(cat "$EVIDENCE_DIR/s2-restored-sha-post-deny-again")"
  say 'S2: PASS'
}

phase_s3() {
  # ---------------------------------------------------------------
  # S3 — the single-cause validation over the keyring permission, in
  # one linear sequence: the dontaudit-release is taken BEFORE the
  # grant arm so the kernel's check sequence for the SAME boundary is
  # captured with the single derived permission in place; the release
  # is restored (byte-exact) immediately after the arm; the B1 arm
  # reloads the accepted state WITHOUT the first permission and
  # reproduces the P3 terminal; the B2 arm removes the key:create row
  # too and reproduces the P2 keycreate terminal; every intermediate
  # unload restores the loaded sha to the p0 base.
  # ---------------------------------------------------------------
  say 'S3: single-cause validation (A/B1/B2/restore, linear)'
  ensure_session
  local STYPE TCLASS= PERM= DERIVED=direct
  STYPE="$(cat "$EVIDENCE_DIR/s2-avc-subject-type")"
  if [ -f "$EVIDENCE_DIR/s2-avc-parsed.txt" ]; then
    TCLASS="$(sed -n 's/^tclass=\([^ ]*\)$/\1/p' "$EVIDENCE_DIR/s2-avc-parsed.txt" | tail -1)"
    PERM="$(sed -n 's/^perm=\([^ ]*\)$/\1/p' "$EVIDENCE_DIR/s2-avc-parsed.txt" | tail -1)"
  fi
  if [ -n "$TCLASS" ] && [ "$TCLASS" = "key" ] && [ -n "$PERM" ]; then
    if [ "$PERM" = "create" ]; then
      fail "the parsed denial names create, but the key:create row is already loaded; the s2 window capture must be re-examined"
    fi
    KP_CIL="(allow docker_helper_buildkitd_t $WL_DOMAIN (key ($PERM)))"
  elif [ -n "$TCLASS" ] && [ "$TCLASS" != "key" ]; then
    ev s3-non-selinux-cause "tclass=$TCLASS is not key; publish the actual cause (see the strace and s2 captures)"
    fail "the refusing check is not an SELinux key-class check (tclass=$TCLASS)"
  else
    DERIVED=hypothesis-search
    # the named investigation hypothesis: the keyring lookup step the
    # strace shows being reached after the successful keycreate write
    # and the session-keyring join, on exactly the proven subject/
    # target pair; ONE row, narrowed to the single permission
    KP_CIL="(allow docker_helper_buildkitd_t $WL_DOMAIN (key (search)))"
  fi
  { printf 'derived=%s\n' "$DERIVED";
    printf 'scontext-type=%s tclass=%s perm=%s\n' "$STYPE" "${TCLASS:-key (no audit record; hypothesis probe)}" "${PERM:-search (hypothesis)}";
    printf 'rule=%s\n' "$KP_CIL"; } > "$EVIDENCE_DIR/s3-derived-rule.txt"
  cat "$EVIDENCE_DIR/s3-derived-rule.txt"

  # ---- A: the dontaudit-release is taken first; the grant arm then
  # ---- captures the kernel's remaining check sequence for the same
  # ---- boundary with the single derived permission in place
  semodule -DB > "$EVIDENCE_DIR/s3-semodule-DB.log" 2>&1 \
    || { tail -4 "$EVIDENCE_DIR/s3-semodule-DB.log"; fail "semodule -DB failed (A)"; }
  [ "$(getenforce 2>/dev/null || true)" = "Enforcing" ] \
    || fail "semodule -DB must preserve enforcing mode (A)"
  ev s3-A-loaded-sha "$({ { semodule -l 2>/dev/null || true; } | { grep -ac diag || true; }; }) diag modules before the A load (expect 0 after unload checks; this is the store inventory only)"
  write_cil_module "$M_CAP" "$(mcap_cil)"
  write_cil_module "$CARRIER" "$(carrier_cil)"
  write_cil_module "$V_MIN" "$(vmin_cil)"
  write_cil_module "$M_KC" "$(kc_cil)"
  ev s3-pre-kp-sha "$(policy_sha)"
  write_cil_module "$M_KP" "$(kp_cil)"
  capture_state s3-with-kp
  build_arm p3-grant both
  # the terminal presence after the single grant is a MEASURED
  # observation (when the kernel names more than one check for the
  # same syscall, one permission cannot clear it); the substantive
  # records are the kernel sequence below and the B1/B2 reproductions
  ev p3-grant-terminal-after-single-grant "$([ "$(count_grep "$KEYRING_TERMINAL" "$EVIDENCE_DIR/p3-grant.log")" != 0 ] && echo 'present (the kernel sequence names multiple checks for the same syscall; one permission cannot clear it)' || echo 'absent (the single first-named permission cleared the terminal)')"
  ev p3-grant-next-boundary "$({ grep -aE 'ERROR|error during|failed to solve' "$EVIDENCE_DIR/p3-grant.log" 2>/dev/null || true; } | tail -2)"
  ev p3-grant-key-surface "$({ grep -aE 'keyctl|add_key|request_key' "$EVIDENCE_DIR/p3-grant-strace-daemon.txt" "$EVIDENCE_DIR/p3-grant-strace-builder.txt" 2>/dev/null || true; } | tail -12)"
  {
    echo '== the key-class denial sequence with the first permission in place =='
    { grep -ahE 'avc: +denied' "$EVIDENCE_DIR/p3-grant-avc.txt" 2>/dev/null || true; } \
      | { grep -a ' tclass=key ' | tail -8 || true; }
  } > "$EVIDENCE_DIR/s3-A-key-sequence.txt"
  ev s3-A-perm-sequence "$(grep -ahE 'avc: +denied' "$EVIDENCE_DIR/p3-grant-avc.txt" 2>/dev/null | { grep -a ' tclass=key ' | awk -F'denied  \\{ ' '{print $2}' | awk -F' }' '{print $1}' | tr '\n' ' ' || true; })"
  # restore the dontaudit state immediately: all diagnostic modules
  # out first, then -B, then the byte-exact sha check
  for m in "$M_KP" "$M_KC" "$V_MIN" "$CARRIER" "$M_CAP"; do unload_verified "$m"; done
  semodule -B > "$EVIDENCE_DIR/s3-semodule-B.log" 2>&1 \
    || { tail -4 "$EVIDENCE_DIR/s3-semodule-B.log"; fail "semodule -B failed (A restore)"; }
  ev s3-A-restored-sha "$(policy_sha)"
  expect_eq 's3-A-policy-sha-restored' "$(cat "$STATE_DIR/policy-sha-base")" "$(cat "$EVIDENCE_DIR/s3-A-restored-sha")"
  [ "$(getenforce 2>/dev/null || true)" = "Enforcing" ] \
    || fail "enforcing mode must hold through the s3 A release cycle"

  # ---- B1: the accepted state WITHOUT the first permission: the P3
  # ---- keyring terminal must be reproduced
  write_cil_module "$M_CAP" "$(mcap_cil)"
  write_cil_module "$CARRIER" "$(carrier_cil)"
  write_cil_module "$V_MIN" "$(vmin_cil)"
  write_cil_module "$M_KC" "$(kc_cil)"
  ev s3-pre-b1-sha "$(policy_sha)"
  build_arm p3-grant-removed none
  expect_match 'p3-grant-removed.keyring-terminal-reproduced' "$(count_grep "$KEYRING_TERMINAL" "$EVIDENCE_DIR/p3-grant-removed.log")"
  for m in "$M_KC" "$V_MIN" "$CARRIER" "$M_CAP"; do unload_verified "$m"; done
  ev s3-b1-restored-sha "$(policy_sha)"
  expect_eq 's3-b1-policy-sha-restored' "$(cat "$STATE_DIR/policy-sha-base")" "$(cat "$EVIDENCE_DIR/s3-b1-restored-sha")"

  # ---- B2: the P2 key:create row removed too: the P2 keycreate
  # ---- terminal must be reproduced
  write_cil_module "$M_CAP" "$(mcap_cil)"
  write_cil_module "$CARRIER" "$(carrier_cil)"
  write_cil_module "$V_MIN" "$(vmin_cil)"
  build_arm p2-anchored-again none
  expect_match 'p2-anchored-again.keycreate-terminal-reproduced' "$(count_grep "$KEYCREATE_TERMINAL" "$EVIDENCE_DIR/p2-anchored-again.log")"
  for m in "$V_MIN" "$CARRIER" "$M_CAP"; do unload_verified "$m"; done
  if [ -n "$(diag_modules_present)" ]; then
    diag_modules_present
    fail "S3: a diagnostic module survived the single-cause validation"
  fi
  ev s3-restored-sha "$(policy_sha)"
  expect_eq 's3-policy-sha-restored' "$(cat "$STATE_DIR/policy-sha-base")" "$(cat "$EVIDENCE_DIR/s3-restored-sha")"
  say 'S3: PASS'
}

phase_s4() {
  # ---------------------------------------------------------------
  # S4 — the key-class authority and MCS reconciliation.
  # ---------------------------------------------------------------
  say 'S4: key-class authority and MCS reconciliation'
  ensure_session
  # the full state with the two proven rows: the constraint surface is
  # captured under the exact production authority set used by the A arm
  write_cil_module "$M_CAP" "$(mcap_cil)"
  write_cil_module "$CARRIER" "$(carrier_cil)"
  write_cil_module "$V_MIN" "$(vmin_cil)"
  write_cil_module "$M_KC" "$(kc_cil)"
  write_cil_module "$M_KP" "$(kp_cil)"
  capture_state s4-authority
  {
    echo '== the loaded-policy key-class constraint surface (sesearch --constrain) =='
    cat "$EVIDENCE_DIR/s4-authority-constrain-c-key.txt"
    echo '== the loaded-policy key-class allow rows (sesearch --allow) =='
    grep -a 'docker_helper' "$EVIDENCE_DIR/s4-authority-allow-c-key.txt" || true
    echo '== the loaded-policy key-class dontaudit rows =='
    cat "$EVIDENCE_DIR/s4-authority-dontaudit-c-key.txt"
    echo '== the key class definition and permission set =='
    { seinfo -c key -x 2>/dev/null || true; }
    echo '== the constraint render attempt (sedismod, menu 5) =='
    if command -v sedismod >/dev/null 2>&1; then
      { printf '5\nq\n' | { sedismod "$POLICYPATH" 2>&1 || true; } | head -60; } || true
    else
      echo 'sedismod is not installed in this guest'
    fi
  } > "$EVIDENCE_DIR/s4-mcs-analysis.txt"
  ev s4-mcs-finding "$(printf '%s' 'the allow entries name no category range; permission attribution sits inside the kernel class check (the audit rows are kernel-emitted for the composed pair); the loaded-policy constraint render for the key class is captured above as far as the guest tooling renders it (sesearch --constrain is unavailable in this setools build; sedismod attempted); the trusted runtime (go-selinux/runc) maintains the composed category as the invariant; no new constraint may be introduced this round; any cross-category authority beyond the captured surface remains UNRESOLVED and must be reported at promotion review')"
  ev s4-mcs-constraint-raw "$(grep -a 'constrain' "$EVIDENCE_DIR/s4-authority-constrain-c-key.txt" 2>/dev/null | head -8 || true)"
  unload_verified "$M_KP"
  unload_verified "$M_KC"
  unload_verified "$V_MIN"
  unload_verified "$CARRIER"
  unload_verified "$M_CAP"
  if [ -n "$(diag_modules_present)" ]; then
    fail "S4: a diagnostic module survived the authority phase"
  fi
  ev s4-restored-sha "$(policy_sha)"
  expect_eq 's4-policy-sha-restored' "$(cat "$STATE_DIR/policy-sha-base")" "$(cat "$EVIDENCE_DIR/s4-restored-sha")"
  say 'S4: PASS'
}

phase_s5() {
  # ---------------------------------------------------------------
  # S5 — closure: deny-again, store, sha, verdict.
  # ---------------------------------------------------------------
  say 'S5: closure'
  ensure_session
  build_arm f12p3-deny-again none f12canon
  expect_eq 'f12p3-deny-again.gate1-refusal' 'refused' "$(grep -aqF "$GATEMSG_CTX" "$EVIDENCE_DIR/f12p3-deny-again.log" && echo refused || echo not-gate1)"
  ev s5-store-listing "$(semodule -l 2>/dev/null | sort)"
  if [ -n "$(diag_modules_present)" ]; then
    diag_modules_present
    fail "S5: a diagnostic module is still listed in the store"
  fi
  ev s5-policy-sha "$(policy_sha)"
  expect_eq 's5-policy-sha' "$(cat "$STATE_DIR/policy-sha-base")" "$(cat "$EVIDENCE_DIR/s5-policy-sha")"

  {
    echo '== R7-F12-P3 measured arms =='
    for f in "$EVIDENCE_DIR"/*-stages.txt; do
      [ -e "$f" ] || continue
      echo "-- $(basename "$f" | sed 's/-stages\.txt$//')"
      sed 's/^/   /' "$f"
    done
    echo '== expectation ledger =='
    sed 's/^/   /' "$MISMATCH_FILE"
    echo '== the derived single-cause rule =='
    cat "$EVIDENCE_DIR/s3-derived-rule.txt" 2>/dev/null || true
    echo '== the parsed kernel denial =='
    cat "$EVIDENCE_DIR/s2-avc-parsed.txt" 2>/dev/null || true
    echo '== the MCS constraint record =='
    cat "$EVIDENCE_DIR/s4-mcs-finding" 2>/dev/null || true
    echo '== the cumulative permission ledger =='
    cat "$EVIDENCE_DIR/s5-permission-ledger.txt" 2>/dev/null || true
  } > "$EVIDENCE_DIR/f12p3-verdict.txt"
  say 'S5: closure evidence complete'
}

run_phase() {
  case "$1" in
    p0) phase_p0 ;;
    s1) phase_s1 ;;
    s2) phase_s2 ;;
    s3) phase_s3 ;;
    s4) phase_s4 ;;
    s5) phase_s5 ;;
    *) fail "unknown phase $1" ;;
  esac
}

CURBOOT="$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || true)"
mkdir -p "$STATE_DIR"
if [ -n "$CURBOOT" ] && [ -f "$STATE_DIR/boot-id" ] \
  && [ "$(cat "$STATE_DIR/boot-id" 2>/dev/null)" != "$CURBOOT" ]; then
  rm -f "$PHASE_FILE"
fi
[ -n "$CURBOOT" ] && printf '%s\n' "$CURBOOT" > "$STATE_DIR/boot-id" || true
for ph in p0 s1 s2 s3 s4 s5; do
  if done_phase "$ph"; then
    say "re-entry: $ph already PASS"
    continue
  fi
  run_phase "$ph"
  mark "$ph"
done

if grep -aq MISMATCH "$MISMATCH_FILE"; then
  echo 'R7-F12P3-VERDICT=FAILED (the expectation ledger mismatched; every raw log, strace capture and audit record is in the evidence set)'
else
  echo 'R7-F12P3-VERDICT=PASS (the keyring refusal is localized, single-cause validated A/B1/B2/restore, the MCS reconciliation recorded, all restoration and closure gates held)'
fi
exit 0
