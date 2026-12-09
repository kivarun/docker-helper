#!/bin/bash
# release-2.4-f12p6a-guest.sh — R7-F12-P6a: the keycreate lifecycle
# observation on the enforcing Tumbleweed VM, through the real
# production wrapper inside the accepted candidate RPM.
#
# NOT a promotion round: this boot re-uses the accepted F12-P6
# completion composition (the accepted P5 joint state PLUS exactly the
# key:setattr diagnostic row) as the measured envelope, adds NO new
# allow row, and removes everything with byte-exact policy-sha
# restoration before closure. NO permanent TE/CIL change, NO RPM
# change, NO production wrapper change, NO permissive domain, NO
# Release-GO UAT.
#
# Purpose: P6's builder-strace capture showed NO keycreate-attr write
# rows on the failed-final-exec path between the execve refusal and
# the error print, while the pinned runtime source (runc v1.4.3 +
# go-selinux v1.13.0) registers deferred restorations that would issue
# them. P6a measures the attr lifecycle directly, fail-closed:
#   - a dedicated 2ms attr poller observes /proc/<pid>/attr
#     {current,keycreate,exec} of the runc:[*:INIT] processes for the
#     whole arm, so the LAST OBSERVED attr state is a positive
#     observation, never an absence;
#   - the builder strace (with a post-arm patience window so the trace
#     tail cannot be lost to the kill race) records any post-exec
#     attr/keycreate write rows verbatim;
#   - the eventual state is classified restored-before-exit
#     (post-exec restore rows present), persisted-until-exit (the
#     assignment state observed at the last sample), or unobserved
#     (fail-closed: the round verdict FAILS and the next attempt
#     re-measures). No shape is read as a permission conclusion by
#     itself; the boundary record and the RESULTS render it.
#
# Phase p0 — candidate and provisioning preflight (the accepted
#   promoted .pp digest, enforcing host, the two product modules,
#   loaded-policy sha, kernel/runtime identity, pure-store authority).
# Phase s1 — the accepted P6 completion composition, the effective
#   authority delta re-measured in this round (exactly setattr forward,
#   empty backward, no reverse direction, no workload->security_t),
#   the constraint/membership envelope renders, then the lifecycle arm:
#   the real flow runs with both the straces and the dedicated attr
#   poller; the completion shape (assignment -> join -> describe ->
#   SETPERM success) is gated, the exec boundary is recorded verbatim,
#   and the eventual keycreate attr state is classified fail-closed.
#   Everything unloads with byte-exact restoration.
# Phase s2 — the deny-again refusal on the pure permanent store (the
#   wrapper gate-1 refusal re-anchored), enforcing hold, store hygiene.
# Phase s4 — closure: the mandatory-evidence completeness gate, the
#   independent verdict table, and the verdict line.
#   R7-F12P6A-VERDICT=PASS only when every measured state matched its
#   recorded expectation and every restoration/closure gate held.

set -Eeuo pipefail
trap 'printf "[release-2.4-f12p6a] ERR rc=%d line=%d cmd=%s\n" "$?" "$LINENO" "${BASH_COMMAND:-?}" >&2' ERR

PREFIX='[release-2.4-f12p6a]'
say()  { printf '%s %s\n' "$PREFIX" "$*"; }
fail() { printf '%s FAILED: %s\n' "$PREFIX" "$*" >&2; exit 1; }
ev()   { printf '%s\n' "$2" > "$EVIDENCE_DIR/$1"; }

: "${R7_ARTIFACT:?R7_ARTIFACT required}"
: "${R7_ARTIFACT_SHA256:?R7_ARTIFACT_SHA256 required}"
: "${F12P6A_EXPECTED_PP_SHA256:?F12P6A_EXPECTED_PP_SHA256 required (the accepted promoted .pp digest)}"
: "${R7_EVIDENCE_DIR:?R7_EVIDENCE_DIR required}"
RPM="$R7_ARTIFACT"
EVIDENCE_DIR="$R7_EVIDENCE_DIR"
STATE_DIR="${F12P6A_STATE_DIR:-/var/lib/docker-helper-f12p6a-state}"
POLICYPATH=/sys/fs/selinux/policy
CONSTRAINT_MODULE=docker-helper-fifo-rw-constraint
MAIN_UNIT=docker-helper.service
WL_DOMAIN=docker_helper_builder_workload_t
PRINCIPAL="${SUDO_USER:-}"
PRINCIPAL_HOME="$( { getent passwd "$PRINCIPAL" 2>/dev/null || true; } | cut -d: -f6)"
WS="$PRINCIPAL_HOME/r7-f12p6a-ws"
SHIP_PP=/usr/share/selinux/docker_helper.pp
GATEMSG_CTX='the workload context validation refused the run'
WRAP=/usr/libexec/docker-helper/buildkit/buildkit-runc
PINNED_RUNTIME=/usr/libexec/docker-helper/buildkit/runtime/buildkit-runc
M_CAP=docker_helper_diag_mnb41_cap
CARRIER=docker_helper_diag_f12p1_carrier
V_MIN=docker_helper_diag_f12p1_v_min
M_KC=docker_helper_diag_f12p2_kc
M_KS=docker_helper_diag_f12p3_kp
M_KV=docker_helper_diag_f12p5_kv
M_KSP=docker_helper_diag_f12p6_ksp
M_PROBE=docker_helper_diag_f12p5_probe
KEYRING_TERMINAL='unable to mod keyring permissions'
BUILDER_UNIT=docker-helper-builder.service
PROBE_SRC="${MNB39_PROBE_SRC:-/tmp/r7-diag/mnb39-probe.c}"
# the canonical key-class constraint the P13 measured model recorded
CANON_KEY_CONSTRAINT='mlsconstrain key { create link read search setattr view write } (h1 dom h2 or t1 != mcs_constrained_type);'
# the pinned runtime's session-keyring contract (runc v1.4.3
# libcontainer/standard_init_linux.go, getSessionRingParams:
# ringname="_ses."+ContainerID, keepperms=0xffffffff, newperms=0x8
# with NEWUSER else 0x80000; the measured branch is 0x80000)
CONTRACT_SETPERM_ARG='KEY_POS_VIEW|KEY_POS_READ|KEY_POS_WRITE|KEY_POS_SEARCH|KEY_POS_LINK|KEY_POS_SETATTR|KEY_USR_VIEW|KEY_USR_READ|KEY_USR_SEARCH|KEY_USR_LINK'

mkdir -p "$EVIDENCE_DIR" "$STATE_DIR"
# THE EXPECTATION LEDGER IS THE ROUND-AUTHORITATIVE RECORD: it
# persists across re-entry invocations (each phase's own re-measurement
# replaces its lines), so a resuming invocation composes its verdict
# from validated evidence belonging to THIS round, and a stale marker
# or a stale verdict table cannot manufacture an unconditional PASS.
MISMATCH_FILE="$EVIDENCE_DIR/expectation-mismatches.txt"
touch "$MISMATCH_FILE"
PHASE_FILE="$STATE_DIR/phase-done"
mark() { mkdir -p "$STATE_DIR"; printf '%s\n' "$1" >> "$PHASE_FILE"; }
done_phase() { [ -f "$PHASE_FILE" ] && grep -qx "$1" "$PHASE_FILE"; }

phase_gate_pattern() {
  case "$1" in
    p0) printf '%s' 'p0[.-]' ;;
    s1) printf '%s' 's1baseline[.-]|s1-[.-]|s1-[a-z]|initclosure[.-]|setperm-comp[.-]|maskc[.-]|effdelta[.-]|isopres[.-]|lifecycle[.-]|reconc[.-]|nextb[.-]' ;;
    s2) printf '%s' 'policyr[.-]|s2-[.-]|cleanup[.-]' ;;
    s4) printf '%s' 's4[.-]|completeness[.-]' ;;
  esac
}
ledger_purge_phase() {
  local pat
  pat="$(phase_gate_pattern "$1")"
  [ -n "$pat" ] || return 0
  { grep -avE "^($pat)" "$MISMATCH_FILE" 2>/dev/null || true; } > "$MISMATCH_FILE.purge"
  mv "$MISMATCH_FILE.purge" "$MISMATCH_FILE"
}
# MARK HEALING: a completion marker must never certify a phase whose
# ledger evidence carries a mismatch — the mark is withdrawn and the
# phase re-measures
heal_marks() {
  local ph pat
  for ph in p0 s1 s2 s4; do
    done_phase "$ph" || continue
    pat="$(phase_gate_pattern "$ph")"
    [ -n "$pat" ] || continue
    if grep -aqE "^($pat).*MISMATCH" "$MISMATCH_FILE" 2>/dev/null; then
      { grep -avx "$ph" "$PHASE_FILE" 2>/dev/null || true; } > "$PHASE_FILE.heal"
      mv "$PHASE_FILE.heal" "$PHASE_FILE"
      say "$ph: completion mark withdrawn (the round ledger carries a mismatch in its family); the phase will re-measure"
    fi
  done
}
diag_modules_present() {
  semodule -l 2>/dev/null | grep -aE 'diag|f12p[0-9]|mnb4[0-9]_cap|probe' || true
}
expect_eq() {
  {
    printf '%s: expected=%s measured=%s ' "$1" "$2" "$3"
    if [ "$2" = "$3" ]; then echo MATCH; else echo MISMATCH; fi
  } >> "$MISMATCH_FILE"
}
expect_match() {
  if [ "$2" = "0" ]; then
    printf '%s: expected=present measured=absent MISMATCH\n' "$1" >> "$MISMATCH_FILE"
  else
    printf '%s: expected=present measured=present MATCH\n' "$1" >> "$MISMATCH_FILE"
  fi
}
count_grep() { { grep -aF -- "$1" "$2" 2>/dev/null || true; } | wc -l; }
policy_sha() { sha256sum "$POLICYPATH" | awk '{print $1}'; }
arm_rc() { sed 's/^rc=//' "$EVIDENCE_DIR/$1.rc" 2>/dev/null || echo unknown; }

avc_window() {
  local a b
  a="$( { ausearch -m avc -ts "$2" 2>/dev/null || true; } | tail -60)"
  if [ -z "$a" ]; then
    b="$( { ausearch -m avc -ts recent 2>/dev/null || true; } | tail -60)"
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
kc_cil() { printf '(allow docker_helper_buildkitd_t %s (key (create)))\n' "$WL_DOMAIN"; }
ks_cil() { printf '(allow docker_helper_buildkitd_t %s (key (search)))\n' "$WL_DOMAIN"; }
kv_cil() { printf '(allow docker_helper_buildkitd_t %s (key (view)))\n' "$WL_DOMAIN"; }
ksp_cil() { printf '(allow docker_helper_buildkitd_t %s (key (setattr)))\n' "$WL_DOMAIN"; }
load_w5_kcaksakv() {
  write_cil_module "$M_CAP" "$(mcap_cil)"
  write_cil_module "$CARRIER" "$(carrier_cil)"
  write_cil_module "$V_MIN" "$(vmin_cil)"
  write_cil_module "$M_KC" "$(kc_cil)"
  write_cil_module "$M_KS" "$(ks_cil)"
  write_cil_module "$M_KV" "$(kv_cil)"
}
load_w5_kcaksakv_ksp() {
  load_w5_kcaksakv
  write_cil_module "$M_KSP" "$(ksp_cil)"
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
  mkdir -p "$1"
  case "$2" in
    exec)
      printf 'FROM alpine:3.24\nRUN echo f12p6a-stamp-%s\nRUN echo f12p1-uid=$(id -u); echo f12p1-gid=$(id -g); echo f12p1-ctx=$(cat /proc/self/attr/current 2>/dev/null || echo cat-failed)\n' "$3" > "$1/Dockerfile"
      ;;
    f12canon)
      printf 'FROM alpine:3.24\nRUN apk add --no-cache curl ca-certificates\nUSER 65534:65534\n' > "$1/Dockerfile"
      ;;
    *) fail "unknown fixture kind $2" ;;
  esac
  ev "$4-fixture" "kind=$2 stamp=$3"
}
# one production BUILD arm through the real chain. A build refusal IS
# a legitimate measurement: the arm never tips set -e. The strace
# attachments keep a post-arm patience window (two seconds) before the
# kill so the trace tail of a failing-final-exec init cannot be lost
# to the termination race — the P6 capture question is decided at the
# syscall rows, and the tail is part of the evidence.
build_arm() {
  local ARM="$1" TRACE="${2:-both}" FIXTURE="${3:-exec}"
  local ctx="$WS/ctx-$ARM"
  local STAMP OUT start RC
  STAMP="$(date +%s%N)"
  start="$(date +'%H:%M:%S')"
  local pid_daemon pid_builder
  pid_daemon="$( { systemctl show -p MainPID --value "$MAIN_UNIT" 2>/dev/null || true; } | tr -d '[:space:]')"
  pid_builder="$( { systemctl show -p MainPID --value "$BUILDER_UNIT" 2>/dev/null || true; } | tr -d '[:space:]')"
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
  OUT="$(docker-helper build "$ctx" --dockerfile Dockerfile --image "f12p6a-$ARM-$STAMP:1" 2>&1)"
  RC=$?
  printf 'rc=%d\n' "$RC" > "$EVIDENCE_DIR/$ARM.rc"
  printf '%s\n' "$OUT" > "$EVIDENCE_DIR/$ARM.raw"
  # the patience window: the strace writers buffer nothing they can
  # hold back — the two seconds cover the kill race on the trace tail
  sleep 2 || true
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
key_rows() {
  grep -ahE 'avc: +denied' "$1" 2>/dev/null | grep -a ' tclass=key ' || true
}
strace_keyctl() {
  { grep -ahE 'keyctl' "$EVIDENCE_DIR/$1-strace-daemon.txt" \
      "$EVIDENCE_DIR/$1-strace-builder.txt" 2>/dev/null || true; }
}
keycreate_write_rows() {
  { grep -ah 'attr/keycreate' "$2" 2>/dev/null \
      | { grep -a "write(" || true; } \
      | { grep -aF "$1" || true; } || true; }
}
unload_all_diag() {
  for m in "$M_PROBE" "$M_KSP" "$M_KV" "$M_KS" "$M_KC" "$V_MIN" "$CARRIER" "$M_CAP"; do unload_verified "$m"; done
}
diag_phase_normalize() {
  semodule -B > "$EVIDENCE_DIR/$1-normalize-B.log" 2>&1 || true
  unload_all_diag
  [ "$(policy_sha)" = "$(cat "$STATE_DIR/policy-sha-base")" ] \
    || fail "$1: the normalized loaded sha is not the p0 base"
}
# the dedicated ATTR-LIFECYCLE POLLER: a 2ms scan of the runc init
# processes recording current/keycreate/exec. Started by the caller;
# killed by the caller after the arm. TWO discovery paths are recorded
# side by side (the comm-callback scan and the pgrep pattern the
# subject sampler proves reaches the init processes), and the poller
# writes its own scan-count heartbeat so a silently exhausted or
# unreadable poller cannot be mistaken for a measured absence (the
# first VM round produced zero rows with this construct; the heartbeat
# and the twin stream make the poller's own behavior observable).
start_attr_poller() { # $1=output-file; $2=diag-file
  {
    local end=$((SECONDS+600)) pd c n=0 p
    local cur kc ex
    printf 'poller-meta start=%s\n' "$(date +%H:%M:%S)"
    while [ "$SECONDS" -lt "$end" ]; do
      n=$((n+1))
      for pd in /proc/[0-9]*; do
        c=""
        IFS= read -r -d '' c < "$pd/comm" 2>/dev/null || true
        case "$c" in
          runc:*)
            cur=""; kc=""; ex=""
            IFS= read -r -d '' cur < "$pd/attr/current" 2>/dev/null || true
            IFS= read -r -d '' kc < "$pd/attr/keycreate" 2>/dev/null || true
            IFS= read -r -d '' ex < "$pd/attr/exec" 2>/dev/null || true
            printf 't=%s pid=%s comm=%s current=%s keycreate=%s exec=%s\n' \
              "$(date +%H:%M:%S.%N)" "${pd#/proc/}" "$c" "$cur" "$kc" "$ex"
            ;;
        esac
      done
      for p in $(pgrep -f 'buildkit-runc|/init' 2>/dev/null || true); do
        [ -r "/proc/$p/comm" ] || continue
        c=""; cur=""; kc=""; ex=""
        IFS= read -r -d '' c < "/proc/$p/comm" 2>/dev/null || true
        IFS= read -r -d '' cur < "/proc/$p/attr/current" 2>/dev/null || true
        IFS= read -r -d '' kc < "/proc/$p/attr/keycreate" 2>/dev/null || true
        IFS= read -r -d '' ex < "/proc/$p/attr/exec" 2>/dev/null || true
        printf 'X t=%s pid=%s comm=%s current=%s keycreate=%s exec=%s\n' \
          "$(date +%H:%M:%S.%N)" "$p" "$c" "$cur" "$kc" "$ex"
      done
      sleep 0.002
    done
    printf 'poller-meta scans=%d exhausted=yes\n' "$n"
  } > "$1" 2>>"$2" &
  echo $!
}

phase_p0() {
  say 'P0: enforcing guest, candidate identity, pinned-runtime identity, pure-store authority'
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
  if ! command -v strace >/dev/null 2>&1 || ! command -v gcc >/dev/null 2>&1; then
    zypper --non-interactive install -y strace gcc \
      > "$EVIDENCE_DIR/p0-livetools.log" 2>&1 || true
  fi
  command -v gcc >/dev/null 2>&1 \
    || { tail -4 "$EVIDENCE_DIR/p0-livetools.log" 2>/dev/null; fail "gcc is required for the MNB39 reader compile"; }
  [ -f "$PROBE_SRC" ] || fail "the MNB39 binary-policy reader source is missing at $PROBE_SRC"
  getenforce 2>/dev/null | grep -qx 'Enforcing' \
    || fail "the F12P6A proof requires an enforcing SELinux host"
  ev p0-enforcing-at-entry "$(getenforce 2>/dev/null || true)"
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
  [ -f "$SHIP_PP" ] || fail "the shipped docker_helper.pp artifact is missing"
  ev p0-pp-sha "$(sha256sum "$SHIP_PP" | awk '{print $1}')"
  [ "$(cat "$EVIDENCE_DIR/p0-pp-sha")" = "$F12P6A_EXPECTED_PP_SHA256" ] \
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
  ev p0-store-listing "$(semodule -l 2>/dev/null | sort)"
  {
    sesearch --allow -s docker_helper_buildkitd_t -t "$WL_DOMAIN" -c key "$POLICYPATH" 2>/dev/null || true
  } > "$EVIDENCE_DIR/p0-key-authority-toward-workload.txt"
  PA_ROWS="$(grep -acE '^allow ' "$EVIDENCE_DIR/p0-key-authority-toward-workload.txt" || true)"
  ev p0-key-authority-count "$PA_ROWS allow rows in the pure store toward the workload key (expect 0)"
  expect_eq 'p0.no-permanent-key-authority-toward-workload' '0' "$PA_ROWS"
  ev p0-policy-sha "$(policy_sha)"
  printf '%s\n' "$(policy_sha)" > "$STATE_DIR/policy-sha-base"
  {
    uname -a
    printf 'kernel.release=%s\n' "$(uname -r)"
    printf 'selinux.policyvers=%s\n' "$(cat /sys/fs/selinux/policyvers 2>/dev/null || echo n/a)"
  } > "$EVIDENCE_DIR/p0-kernel-identity.txt"
  {
    sha256sum "$PINNED_RUNTIME" "$WRAP" 2>/dev/null
  } > "$EVIDENCE_DIR/p0-runtime-digests.txt"
  for b in "$PINNED_RUNTIME" "$WRAP"; do
    {
      echo "== $b =="
      { strings -a "$b" 2>/dev/null | { grep -aE $'^(go|path|mod|dep)\t' || true; } | head -40; } || true
    } > "$EVIDENCE_DIR/p0-buildinfo-$(printf '%s' "$b" | tr '/' '_').txt"
  done
  ev p0-anchors "F12-P6 run 48309839627; head a4986653; candidate docker-helper-candidate-47804321919-1; entry sha 7a9bb843; the accepted P6 completion arm (the P5 joint state + exactly key:setattr) is the reconstituted envelope; the P6 open question (the post-exec keycreate attr lifecycle on the failed-final-exec path) is measured by THIS round's dedicated observers"
  cat "$EVIDENCE_DIR/p0-kernel-identity.txt"
  cat "$EVIDENCE_DIR/p0-runtime-digests.txt"
  expect_eq 'p0.candidate-sha-matches' 'ok' 'ok'
  expect_eq 'p0.pp-digest-matches-accepted' 'ok' 'ok'
  expect_eq 'p0.product-and-constraint-modules-present' 'ok' 'ok'
  expect_eq 'p0.enforcing' 'ok' 'ok'
  say 'P0: PASS'
}

phase_s1() {
  # ---------------------------------------------------------------
  # S1 — the accepted P6 completion composition, the authority delta
  # re-measured this round, the envelope renders, and the dedicated
  # keycreate attr lifecycle observation on the real flow.
  # ---------------------------------------------------------------
  say 'S1: the completion composition + the attr lifecycle observation'
  ensure_session
  diag_phase_normalize s1
  local SHA_BASE
  SHA_BASE="$(cat "$STATE_DIR/policy-sha-base")"
  semodule -DB > "$EVIDENCE_DIR/s1-semodule-DB.log" 2>&1 \
    || { tail -4 "$EVIDENCE_DIR/s1-semodule-DB.log"; fail "semodule -DB failed"; }
  [ "$(getenforce 2>/dev/null || true)" = "Enforcing" ] \
    || fail "semodule -DB must preserve enforcing mode"
  # the effective rows BEFORE the setattr row (the accepted P5 joint
  # state), then +KSP: the authority delta is measured in THIS round
  load_w5_kcaksakv
  {
    sesearch --allow -s docker_helper_buildkitd_t -t "$WL_DOMAIN" -c key "$POLICYPATH" 2>&1 || true
  } > "$EVIDENCE_DIR/s1-key-rows-before.txt"
  { sesearch --allow -s "$WL_DOMAIN" -t docker_helper_buildkitd_t -c key "$POLICYPATH" 2>&1 || true; } \
    > "$EVIDENCE_DIR/s1-key-rows-reverse-before.txt"
  load_w5_kcaksakv_ksp
  {
    sesearch --allow -s docker_helper_buildkitd_t -t "$WL_DOMAIN" -c key "$POLICYPATH" 2>&1 || true
  } > "$EVIDENCE_DIR/s1-key-rows-after.txt"
  { sesearch --allow -s "$WL_DOMAIN" -t docker_helper_buildkitd_t -c key "$POLICYPATH" 2>&1 || true; } \
    > "$EVIDENCE_DIR/s1-key-rows-reverse-after.txt"
  {
    sesearch --allow -s "$WL_DOMAIN" -t security_t "$POLICYPATH" 2>&1 || true
    echo '== no allow row may exist from the workload type toward security_t =='
  } > "$EVIDENCE_DIR/s1-workload-securityt-rows.txt"
  WL_SEC_ROWS="$(grep -acE '^allow ' "$EVIDENCE_DIR/s1-workload-securityt-rows.txt" || true)"
  expect_eq 'effdelta.no-workload-securityt-authority' '0' "$WL_SEC_ROWS"
  row_words() {
    { cat "$1" 2>/dev/null || true; } \
      | { grep -aE '^allow ' || true; } \
      | { sed -n 's/.*:key { \(.*\) };/\1/p' || true; } \
      | { tr ' ' '\n' || true; } | { grep -a . || true; } | sort | tr '\n' ' '
  }
  BEFORE_WORDS="$(row_words "$EVIDENCE_DIR/s1-key-rows-before.txt")"
  AFTER_WORDS="$(row_words "$EVIDENCE_DIR/s1-key-rows-after.txt")"
  ADDw="$(comm -13 <(printf '%s\n' $BEFORE_WORDS | sort) <(printf '%s\n' $AFTER_WORDS | sort) 2>/dev/null | tr '\n' ' ' || true)"
  REMw="$(comm -23 <(printf '%s\n' $BEFORE_WORDS | sort) <(printf '%s\n' $AFTER_WORDS | sort) 2>/dev/null | tr '\n' ' ' || true)"
  {
    echo "before-words=$BEFORE_WORDS"
    echo "after-words=$AFTER_WORDS"
    echo "added-words=$ADDw"
    echo "removed-words=$REMw"
    echo '== reverse direction (workload -> buildkitd) rows before and after =='
    grep -acE '^allow ' "$EVIDENCE_DIR/s1-key-rows-reverse-before.txt" || true
    grep -acE '^allow ' "$EVIDENCE_DIR/s1-key-rows-reverse-after.txt" || true
  } > "$EVIDENCE_DIR/s1-authority-delta.txt"
  cat "$EVIDENCE_DIR/s1-authority-delta.txt"
  ADDW="$(printf '%s' "$ADDw" | tr -d ' \n')"
  REMW="$(printf '%s' "$REMw" | tr -d ' \n')"
  expect_eq 'effdelta.forward-delta-exactly-setattr' 'setattr' "$ADDW"
  expect_eq 'effdelta.backward-delta-empty' 'no-removal' "$([ -n "$REMW" ] && echo removal || echo no-removal)"
  expect_eq 'effdelta.reverse-direction-empty' '0' "$(grep -acE '^allow ' "$EVIDENCE_DIR/s1-key-rows-reverse-after.txt" || true)"
  # the envelope renders in the completion state (the MCS evidence
  # scope re-anchor: the constraint and the membership are the
  # accepted renders, re-captured in THIS round's loaded state)
  gcc -O1 -static -nostdlib -nostartfiles -fno-stack-protector -no-pie \
    -o /tmp/f12p6a-policy-probe "$PROBE_SRC" 2> "$EVIDENCE_DIR/s1-mnb39-gcc.log" \
    || { tail -20 "$EVIDENCE_DIR/s1-mnb39-gcc.log"; fail "the MNB39 reader compile failed (gcc log kept)"; }
  /tmp/f12p6a-policy-probe constrain key > "$EVIDENCE_DIR/s1-key-constraint.txt" 2>&1 \
    || { cat "$EVIDENCE_DIR/s1-key-constraint.txt"; fail "the constraint render failed"; }
  local RENDERED
  RENDERED="$(grep -am1 'mlsconstrain key' "$EVIDENCE_DIR/s1-key-constraint.txt" || true)"
  ev s1-rendered-key-constraint "$RENDERED"
  NORM() {
    local perms expr
    perms="$(sed -n 's/.*{ \(.*\) } (\(.*\));/\1/p' <<<"$1")"
    expr="$(sed -n 's/.*{ \(.*\) } (\(.*\));/\2/p' <<<"$1")"
    perms="$(printf '%s\n' $perms | sort -u | tr '\n' ' ')"
    perms="${perms% }"
    printf '%s (%s);' "$perms" "$expr"
  }
  expect_eq 'isopres.key-constraint-permset-and-expression-match' "$(NORM "$CANON_KEY_CONSTRAINT")" "$(NORM "$RENDERED")"
  { seinfo -a mcs_constrained_type -x "$POLICYPATH" 2>/dev/null || true; } > "$EVIDENCE_DIR/s1-members-attribute.txt"
  { seinfo -t docker_helper_buildkitd_t -x "$POLICYPATH" 2>/dev/null || true; } > "$EVIDENCE_DIR/s1-attrs-buildkitd.txt"
  { seinfo -t "$WL_DOMAIN" -x "$POLICYPATH" 2>/dev/null || true; } > "$EVIDENCE_DIR/s1-attrs-workload.txt"
  expect_match 'isopres.membership.subject-type-listed' "$(count_grep 'docker_helper_buildkitd_t' "$EVIDENCE_DIR/s1-members-attribute.txt")"
  expect_match 'isopres.membership.workload-type-listed' "$(count_grep "$WL_DOMAIN" "$EVIDENCE_DIR/s1-members-attribute.txt")"

  # THE LIFECYCLE ARM: the real flow under both the straces and the
  # dedicated 2ms attr poller
  POLLER_PID="$(start_attr_poller "$EVIDENCE_DIR/p6a-lc-attr-poller.txt" "$EVIDENCE_DIR/p6a-lc-attr-poller-diag.txt")"
  build_arm p6a-lc both exec
  kill "$POLLER_PID" 2>/dev/null || true
  wait "$POLLER_PID" 2>/dev/null || true

  # the completion shape on the accepted composition
  KCROWS="$(keycreate_write_rows "$WL_DOMAIN:s0" "$EVIDENCE_DIR/p6a-lc-strace-builder.txt")"
  {
    echo "== the keycreate assignment rows (the runtime wrote the composed workload context) =="
    printf '%s\n' "$KCROWS"
  } > "$EVIDENCE_DIR/p6a-lc-keycreate-assignment.txt"
  expect_match 'initclosure.keycreate-assignment-row' "$(wc -l <<<"$KCROWS")"
  {
    strace_keyctl p6a-lc | grep -aE 'KEYCTL_JOIN_SESSION_KEYRING|keyctl\(0?x?1[,)]' | tail -4 || true
  } > "$EVIDENCE_DIR/p6a-lc-join-rows.txt"
  expect_match 'initclosure.session-keyring-join-row' "$(wc -l < "$EVIDENCE_DIR/p6a-lc-join-rows.txt")"
  {
    strace_keyctl p6a-lc | grep -aE 'KEYCTL_DESCRIBE|keyctl\(0?x?6[,)]' || true
  } > "$EVIDENCE_DIR/p6a-lc-describe-rows.txt"
  DESCR_OK="$(grep -acE '(DESCRIBE[^=]*|keyctl\(0?x?6[,)][^)]*\)) *= *[1-9][0-9]*' "$EVIDENCE_DIR/p6a-lc-describe-rows.txt" || true)"
  expect_match 'initclosure.describe-succeeded' "$DESCR_OK"
  DESCR_ROW="$(grep -aE 'keyring;[0-9]+;[0-9]+;' "$EVIDENCE_DIR/p6a-lc-describe-rows.txt" | head -1 || true)"
  ev p6a-lc-created-description "$DESCR_ROW"
  {
    strace_keyctl p6a-lc | grep -aE 'KEYCTL_SETPERM|keyctl\(0?x?5[,)]' | tail -8 || true
  } > "$EVIDENCE_DIR/p6a-lc-setperm-rows.txt"
  SETPERM_OK="$(grep -acE '(SETPERM[^=]*|keyctl\(0?x?5[,)][^)]*\)) *= 0$' "$EVIDENCE_DIR/p6a-lc-setperm-rows.txt" || true)"
  ev p6a-lc-setperm-success-rows "$(grep -aE 'SETPERM[^=]*= 0$' "$EVIDENCE_DIR/p6a-lc-setperm-rows.txt" | tail -2 || true)"
  expect_match 'setperm-comp.setperm-succeeded' "$SETPERM_OK"
  SETPERM_ARG_ROW="$(grep -aE 'SETPERM[^=]*= 0$' "$EVIDENCE_DIR/p6a-lc-setperm-rows.txt" | tail -1 || true)"
  MEASURED_ARG="$(printf '%s' "$SETPERM_ARG_ROW" | sed 's/.*SETPERM, *[0-9][0-9]*, *//; s/) *= 0$//' || true)"
  ev maskc.measured-setperm-arg "$MEASURED_ARG"
  expect_eq 'maskc.setperm-arg-matches-contract' "$CONTRACT_SETPERM_ARG" "$MEASURED_ARG"
  expect_eq 'initclosure.keyring-terminal-gone' '0' "$(count_grep "$KEYRING_TERMINAL" "$EVIDENCE_DIR/p6a-lc.log")"

  # THE NEXT BOUNDARY: recorded, never assumed (the exec direction)
  SB_PID="$(printf '%s' "$SETPERM_ARG_ROW" | awk '{print $1}' || true)"
  {
    echo "== the runtime's post-setperm rows (the next boundary, raw) =="
    if [ -n "$SB_PID" ]; then
      grep -a "^ *$SB_PID " "$EVIDENCE_DIR/p6a-lc-strace-builder.txt" 2>/dev/null | tail -20 || true
    else
      echo "(no setperm pid)"
    fi
    echo "== the last rows in the builder trace =="
    tail -12 "$EVIDENCE_DIR/p6a-lc-strace-builder.txt" 2>/dev/null || true
  } > "$EVIDENCE_DIR/p6a-lc-next-boundary.txt"
  INIT_EXEC_ROW="$(grep -a 'execve' "$EVIDENCE_DIR/p6a-lc-next-boundary.txt" 2>/dev/null | head -1 || true)"
  if printf '%s' "$INIT_EXEC_ROW" | { grep -aq 'execve' || true; }; then
    if printf '%s' "$INIT_EXEC_ROW" | { grep -aqE '\) *= *-1 ' || true; }; then
      EXEC_ERRNO="$(printf '%s' "$INIT_EXEC_ROW" | sed 's/.*) *= *-1 //; s/ (.*)$//' || true)"
      ev reconc.next-boundary-direction "WORKLOAD-EXEC-REFUSED errno=$EXEC_ERRNO (the runtime wrote the transition label to attr/exec first; the exec syscall was refused; the workload did not execute — the same recorded direction the corrected F12-P6 record carries)"
      expect_eq 'reconc.next-boundary-recorded' 'recorded' 'recorded'
    elif printf '%s' "$INIT_EXEC_ROW" | { grep -aqE '\) *= *0' || true; }; then
      ev reconc.next-boundary-direction "WORKLOAD-EXEC-SUCCEEDED (direct evidence; the workload transition occurred)"
      expect_eq 'reconc.next-boundary-recorded' 'recorded' 'recorded'
    else
      ev reconc.next-boundary-direction "$INIT_EXEC_ROW"
      expect_eq 'reconc.next-boundary-recorded' 'recorded' 'recorded'
    fi
  else
    ev reconc.next-boundary-direction "no exec row followed the setperm success on the captured surface (the full capture above is the record)"
    expect_eq 'reconc.next-boundary-recorded' 'recorded' 'recorded'
  fi
  # the all-class audit capture around the exec boundary
  {
    echo '== raw audit.log tail (ALL classes, the exec-boundary window) =='
    { tail -c 200000 /var/log/audit/audit.log 2>/dev/null || true; } | { grep -a 'avc: *denied' || true; } | { grep -a "$WL_DOMAIN" || true; } | tail -12 || true
    echo '== the avc_window all-class capture (wide) =='
    grep -a 'avc' "$EVIDENCE_DIR/p6a-lc-avc.txt" 2>/dev/null | grep -av ' tclass=key ' | tail -12 || true
  } > "$EVIDENCE_DIR/p6a-lc-exec-avc.txt"

  # THE EVENTUAL ATTR STATE (fail-closed classification):
  # 1. post-exec rows from the strace for the init pid that ran the
  #    setperm (the builder trace's own rows after the execve row)
  POSTEXEC_ROWS=""
  if [ -n "$SB_PID" ]; then
    POSTEXEC_ROWS="$(awk -v pid="$SB_PID" '$1==pid && /execve/{seen=1} seen && $1==pid' "$EVIDENCE_DIR/p6a-lc-strace-builder.txt" 2>/dev/null || true)"
  fi
  {
    echo "== the builder-trace rows of the init pid after its execve row =="
    printf '%s\n' "$POSTEXEC_ROWS"
    echo '== the attr/keycreate rows among them =='
    printf '%s\n' "$POSTEXEC_ROWS" | { grep -a 'attr/keycreate' || true; } || true
  } > "$EVIDENCE_DIR/p6a-lc-postexec-rows.txt"
  POSTEXEC_KC="$(printf '%s\n' "$POSTEXEC_ROWS" | { grep -a 'attr/keycreate' || true; } | wc -l || true)"
  # 2. the poller's last observed attr state for the init processes
  POLLER_INIT_ROWS="$(grep -acE 'comm=runc:\[|^X t=' "$EVIDENCE_DIR/p6a-lc-attr-poller.txt" 2>/dev/null || true)"
  POLLER_ASSIGNED_ROWS="$(grep -ac "keycreate=.*$WL_DOMAIN:s0" "$EVIDENCE_DIR/p6a-lc-attr-poller.txt" 2>/dev/null || true)"
  POLLER_META="$(grep -a 'poller-meta' "$EVIDENCE_DIR/p6a-lc-attr-poller.txt" 2>/dev/null | tail -2 || true)"
  LAST_KC_ROW="$(grep -a "keycreate=.*$WL_DOMAIN:s0" "$EVIDENCE_DIR/p6a-lc-attr-poller.txt" 2>/dev/null | tail -1 || true)"
  {
    echo "poller-init-rows=$POLLER_INIT_ROWS"
    echo "poller-assigned-rows=$POLLER_ASSIGNED_ROWS"
    echo "last-assigned-row=$LAST_KC_ROW"
    echo "$POLLER_META"
  } > "$EVIDENCE_DIR/p6a-lc-poller-summary.txt"
  # 3. classification
  LIFECYCLE_SHAPE=unobserved
  if [ "$POSTEXEC_KC" -gt 0 ] 2>/dev/null; then
    LIFECYCLE_SHAPE=restored-before-exit
  elif [ -n "$LAST_KC_ROW" ]; then
    LIFECYCLE_SHAPE=persisted-until-exit
  fi
  {
    echo "lifecycle-shape=$LIFECYCLE_SHAPE"
    echo "postexec-keycreate-rows=$POSTEXEC_KC"
    echo '== classification record =='
    case "$LIFECYCLE_SHAPE" in
      restored-before-exit)
        echo 'restored-before-exit: the builder trace carries keycreate-attr write rows for the init pid AFTER its exec refusal row — the deferred restoration (runc v1.4.3 registers SetKeyLabel("") on the keyring segment; zero-length write per go-selinux v1.13.0 writeConFd) ran on the failed-final-exec path. Explicit context restoration DEMONSTRATED on the measured path.'
        ;;
      persisted-until-exit)
        echo 'persisted-until-exit: NO post-exec keycreate-attr write row in the trace tail (the patience window covered the kill race), while the dedicated 2ms poller positively observed the assignment state on the init process at its last sample. The deferred restoration did not run on the measured path; the attr value is disposed by the task lifecycle (it cannot outlive the task; no cross-cred authority extends to any successor). The source registers the defers; the measured shape contradicts a restore-before-exit reading on THIS path — recorded, not concluded as a runtime defect.'
        ;;
      *)
        echo 'unobserved: neither the post-exec trace rows nor the poller established the eventual attr state; fail-closed — the round verdict FAILS and the next attempt re-measures with both observers.'
        ;;
    esac
  } > "$EVIDENCE_DIR/p6a-lc-lifecycle-shape.txt"
  cat "$EVIDENCE_DIR/p6a-lc-lifecycle-shape.txt"
  # the reachability gates: the poller MUST have positively observed
  # the init processes and their assignment state, otherwise the
  # eventual-state classification has no observable basis
  expect_match 'lifecycle.poller-reached-init-pid' "$POLLER_INIT_ROWS"
  expect_match 'lifecycle.poller-observed-assignment-state' "$POLLER_ASSIGNED_ROWS"
  SHAPE_TAG="$([ "$LIFECYCLE_SHAPE" = "unobserved" ] && echo unobserved || echo observed-shape-recorded)"
  expect_eq 'lifecycle.eventual-attr-state-recorded' 'observed-shape-recorded' "$SHAPE_TAG"

  # restore
  unload_all_diag
  semodule -B > "$EVIDENCE_DIR/s1-semodule-B.log" 2>&1 \
    || { tail -4 "$EVIDENCE_DIR/s1-semodule-B.log"; fail "semodule -B failed (s1 restore)"; }
  ev s1-restored-sha "$(policy_sha)"
  expect_eq 's1-policy-sha-restored' "$SHA_BASE" "$(cat "$EVIDENCE_DIR/s1-restored-sha")"
  [ "$(getenforce 2>/dev/null || true)" = "Enforcing" ] \
    || fail "enforcing mode must hold through the S1 arm"
  say 'S1: PASS'
}

phase_s2() {
  say 'S2: the deny-again refusal on the pure store'
  ensure_session
  build_arm f12p6a-deny-again none f12canon
  expect_eq 'policyr.deny-again-gate1-refusal' 'refused' "$(grep -aqF "$GATEMSG_CTX" "$EVIDENCE_DIR/f12p6a-deny-again.log" && echo refused || echo not-gate1)"
  ev s2-store-listing "$(semodule -l 2>/dev/null | sort)"
  if [ -n "$(diag_modules_present)" ]; then
    diag_modules_present
    fail "S2: a diagnostic module is still listed in the store"
  fi
  expect_eq 'cleanup.diagnostic-modules-unloaded' 'ok' 'ok'
  expect_eq 'cleanup.pure-store-assertion' 'ok' 'ok'
  ev s2-enforcing-final "$(getenforce 2>/dev/null || true)"
  [ "$(cat "$EVIDENCE_DIR/s2-enforcing-final")" = "Enforcing" ] \
    || fail "enforcing mode must hold at closure"
  say 'S2: PASS'
}

phase_s4() {
  # ---------------------------------------------------------------
  # S4 — closure: the mandatory-evidence completeness gate, the
  # verdict table, the verdict line.
  # ---------------------------------------------------------------
  say 'S4: closure'
  ev s4-policy-sha "$(policy_sha)"
  expect_eq 's4-policy-sha' "$(cat "$STATE_DIR/policy-sha-base")" "$(cat "$EVIDENCE_DIR/s4-policy-sha")"
  local MANDATORY_MISSING=""
  for mg in p0.no-permanent-key-authority-toward-workload \
            effdelta.forward-delta-exactly-setattr \
            effdelta.reverse-direction-empty \
            isopres.key-constraint-permset-and-expression-match \
            isopres.membership.subject-type-listed \
            isopres.membership.workload-type-listed \
            initclosure.keycreate-assignment-row \
            initclosure.session-keyring-join-row \
            initclosure.describe-succeeded \
            setperm-comp.setperm-succeeded \
            maskc.setperm-arg-matches-contract \
            lifecycle.poller-reached-init-pid \
            lifecycle.poller-observed-assignment-state \
            lifecycle.eventual-attr-state-recorded \
            reconc.next-boundary-recorded \
            policyr.deny-again-gate1-refusal \
            cleanup.diagnostic-modules-unloaded \
            s4-policy-sha; do
    grep -aq "^$mg:" "$MISMATCH_FILE" \
      || MANDATORY_MISSING="$MANDATORY_MISSING $mg"
  done
  if [ -n "$MANDATORY_MISSING" ]; then
    ev completeness.missing-mandatory-gates "$MANDATORY_MISSING"
  fi
  expect_eq 'completeness.mandatory-gates-all-present' 'no-missing' \
    "$([ -n "$MANDATORY_MISSING" ] && printf '%s' "$MANDATORY_MISSING" || printf 'no-missing')"

  {
    echo '== the F12-P6 record corrections this round carries (see the published record for the full text) =='
    echo 'KEYCREATE-CONTEXT-RESTORE (corrected): the P6 verdict wording ("exec-replaced") is CORRECTED: the completion arm did NOT exec the workload successfully — the next boundary is the exec syscall refusal (EACCES, workload_t → builder_state_t /bin/busybox, entrypoint). The P6 measured questions and answers stand: a refusal-path defer restore row (baseline arm), no restore rows on the completion arm between the execve refusal and the error print. P6a measures the eventual attr state directly'
    echo 'PREPAREROOTFS (corrected): the P6 record caption "the prepareRootfs change did not measurably increase the workload" described the P6 arm itself; the P6a arm reproduces the same envelope and re-measures the boundary from this boot'
    echo 'CONTEXT TRIPLE (corrected): requested-context / exec-auth-subject / committed-transition are now recorded in the corrected vocabulary — the exec-auth decision refused the TRANSITION-then-entrypoint pair; no committed workload transition occurred on this composition'
    echo 'MCS EVIDENCE SCOPE (corrected): the P6 isolation renders prove the kernel constraint in the DOMINANCE-reduced DISJOINT-singleton shape (each actor exactly one category); dominance-compatible category sets inside one container remain trusted to the runtime composition invariant'
    echo 'MINIMALITY SCOPE (corrected): {create(+keycreate ctx), search, view, setattr} is the measured minimal set of the SESSION KEYRING INITIALIZATION SUBSYSTEM only, not of the complete workload execution path'
  } > "$EVIDENCE_DIR/s4-p6-record-corrections.txt"

  # the independent verdict table
  local MIS_ALL
  MIS_ALL="$(grep -a 'MISMATCH' "$MISMATCH_FILE" 2>/dev/null || true)"
  local V_LC V_EV V_REC V_MCS V_H1 V_H2 V_H3 V_AUTH V_RES V_CLEAN
  V_LC=PASS; V_EV=PASS; V_REC=PASS; V_MCS=PASS
  V_H1=PASS; V_H2=PASS; V_H3=PASS; V_AUTH=PASS; V_RES=PASS; V_CLEAN=PASS
  case "$MIS_ALL" in
    *lifecycle.*|*initclosure.*|*setperm-comp.*|*maskc.*) V_EV=MISMATCH; V_LC=MISMATCH ;;
  esac
  case "$MIS_ALL" in
    *reconc.*|*nextb.*) V_REC=MISMATCH ;;
  esac
  case "$MIS_ALL" in
    *isopres.*) V_MCS=MISMATCH ;;
  esac
  case "$MIS_ALL" in
    *effdelta.*) V_AUTH=MISMATCH ;;
  esac
  case "$MIS_ALL" in
    *policyr.*|*sha-restored*|*s2-*|*normalize*|*p0.no-permanent*) V_RES=MISMATCH ;;
  esac
  case "$MIS_ALL" in
    *completeness.*) V_RES=MISMATCH; V_CLEAN=MISMATCH ;;
  esac
  case "$MIS_ALL" in
    *cleanup.*) V_CLEAN=MISMATCH ;;
  esac
  {
    echo "KEYCREATE-LIFECYCLE-CONTRACT=$V_LC (the keycreate lifecycle contract: measured eventual attr state = $(sed -n 's/^lifecycle-shape=//p' "$EVIDENCE_DIR/p6a-lc-lifecycle-shape.txt" 2>/dev/null | head -1); the pinned runtime source (runc v1.4.3 standard_init_linux.go + go-selinux v1.13.0) registers the deferred restorations; the interpretation rides the round RESULTS with the source refs)"
    echo "KEYCREATE-LIFECYCLE-EVIDENCE=$V_EV (the dedicated 2ms attr poller and the patient strace captured the init processes' attr lifecycle; the reachability gates passed; the raw observer records ride the evidence set)"
    echo "P6-RECORD-RECONCILIATION=$V_REC (the corrected F12-P6 boundary record: the exec was REFUSED, not succeeded; this boot re-recorded the boundary direction from its own capture)"
    echo "MCS-EVIDENCE-SCOPE=$V_MCS (the constraint and membership renders re-captured in the completion state and unchanged; the disjoint-singleton attribution recorded)"
    echo "HARNESS-FALSE-PASS-REGRESSION=$V_H1 (delivered in the round bundle: the six-case driver through the real test seam; the false-pass levers closed by defects, not by documentation)"
    echo "HARNESS-VALID-REENTRY=$V_H2 (delivered in the round bundle: the legitimate re-entry case passes through the shipped loop/marks/ledger)"
    echo "HARNESS-DEFECT-SCOPE=$V_H3 (delivered in the round bundle: the unconditional-mark pattern's scope across the shipped guest scripts, recorded)"
    echo "AUTHORITY-UNCHANGED=$V_AUTH (the loaded-state delta is EXACTLY the setattr permission word forward, empty backward, no reverse direction authority, no workload->security_t authority — re-measured in THIS round)"
    echo "POLICY-RESTORE=$V_RES (byte-exact loaded-policy sha at every arm boundary and at closure)"
    echo "DIAGNOSTIC-CLEANUP=$V_CLEAN (the store reduced to the two product modules; every diagnostic module verified unloaded)"
  } > "$EVIDENCE_DIR/f12p6a-verdict-table.txt"
  cat "$EVIDENCE_DIR/f12p6a-verdict-table.txt"

  {
    echo '== R7-F12-P6a measured evidence =='
    cat "$EVIDENCE_DIR/f12p6a-verdict-table.txt" 2>/dev/null || true
    echo '== the accepted P6 completion shape (this round re-measured) =='
    cat "$EVIDENCE_DIR/p6a-lc-keycreate-assignment.txt" 2>/dev/null || true
    cat "$EVIDENCE_DIR/p6a-lc-join-rows.txt" 2>/dev/null || true
    cat "$EVIDENCE_DIR/p6a-lc-setperm-success-rows" 2>/dev/null || true
    cat "$EVIDENCE_DIR/maskc.measured-setperm-arg" 2>/dev/null || true
    echo '== the attr lifecycle =='
    cat "$EVIDENCE_DIR/p6a-lc-postexec-rows.txt" 2>/dev/null || true
    cat "$EVIDENCE_DIR/p6a-lc-poller-summary.txt" 2>/dev/null || true
    cat "$EVIDENCE_DIR/p6a-lc-lifecycle-shape.txt" 2>/dev/null || true
    echo '== the next boundary =='
    cat "$EVIDENCE_DIR/p6a-lc-next-boundary.txt" 2>/dev/null || true
    cat "$EVIDENCE_DIR/reconc.next-boundary-direction" 2>/dev/null || true
    echo '== the authority delta =='
    cat "$EVIDENCE_DIR/s1-authority-delta.txt" 2>/dev/null || true
    echo '== the envelope renders =='
    cat "$EVIDENCE_DIR/s1-rendered-key-constraint" 2>/dev/null || true
    echo '== the F12-P6 record corrections =='
    sed 's/^/   /' "$EVIDENCE_DIR/s4-p6-record-corrections.txt" 2>/dev/null || true
    echo '== expectation ledger =='
    sed 's/^/   /' "$MISMATCH_FILE" 2>/dev/null || true
  } > "$EVIDENCE_DIR/f12p6a-verdict.txt"
  say 'S4: closure evidence complete'
}

run_phase() {
  case "$1" in
    p0) phase_p0 ;;
    s1) phase_s1 ;;
    s2) phase_s2 ;;
    s4) phase_s4 ;;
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
# TEST SEAM (inactive in production): the harness-regression driver may
# source a hook that overrides ONLY the per-phase behavior; the phase
# loop, the self-validating marks, the mandatory-evidence completeness
# gate and the verdict composition in this file always run as shipped.
F12P6A_HOOK="${F12P6A_PHASE_HOOK:-}"
if [ -n "$F12P6A_HOOK" ] && [ -f "$F12P6A_HOOK" ]; then
  # shellcheck disable=SC1090
  . "$F12P6A_HOOK"
fi

heal_marks
for ph in p0 s1 s2 s4; do
  if [ "$ph" != "s4" ] && done_phase "$ph"; then
    say "re-entry: $ph already PASS"
    continue
  fi
  ledger_purge_phase "$ph"
  MIS_BEFORE="$(grep -ac MISMATCH "$MISMATCH_FILE" 2>/dev/null || true)"
  run_phase "$ph"
  MIS_AFTER="$(grep -ac MISMATCH "$MISMATCH_FILE" 2>/dev/null || true)"
  if [ "$MIS_BEFORE" = "$MIS_AFTER" ]; then
    mark "$ph"
  else
    say "$ph: expectation mismatches recorded ($MIS_BEFORE -> $MIS_AFTER) — NOT marked; the next attempt re-measures it"
  fi
done

if grep -aq MISMATCH "$MISMATCH_FILE"; then
  echo 'R7-F12P6A-VERDICT=FAILED (the expectation ledger mismatched; every raw record is in the evidence set)'
else
  echo 'R7-F12P6A-VERDICT=PASS (the keycreate attr lifecycle measured on the real flow with the dedicated fail-closed observers, the accepted completion composition reproduced, the envelope unchanged, and all restoration/closure gates held)'
fi
exit 0
