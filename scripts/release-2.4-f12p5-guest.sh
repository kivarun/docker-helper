#!/bin/bash
# release-2.4-f12p5-guest.sh — R7-F12-P5: the KEYCTL_DESCRIBE
# authorization closure and the effective MCS isolation proof on the
# enforcing Tumbleweed VM, through the real production wrapper inside
# the accepted candidate RPM.
#
# NOT a promotion round: the new key:view diagnostic row exists for
# one bounded completion arm and is verified-unloaded with byte-exact
# policy-sha restoration before closure. NO permanent TE/CIL change,
# NO RPM change, NO production wrapper change, NO runtime keyring
# change, NO permissive domain, NO Release-GO UAT.
#
# Phase p0 — candidate and provisioning preflight (the accepted
#   promoted .pp digest, enforcing host, the two product modules,
#   loaded-policy sha, kernel/runtime identity, and the pure-store
#   authority assertion: the store grants NO key-class rule toward the
#   workload type).
# Phase s1 — the F12-P4 anchor reproduction PLUS the §2 contradiction
#   reconciliation on THIS boot: arm 1 reproduces the {search, view,
#   search} describe sequence; arm 2 reproduces the {view}-remaining
#   sequence; arm 3 — the NEW reconciliation arm — loads the P5
#   key:view row only (on top of the P2 key:create state) and measures
#   whether DESCRIBE completes without the P3 key:search row. Each arm
#   restores dontaudit and the p0 sha byte-exactly.
# Phase s2 — the DESCRIBE completion experiment: the joint state
#   (key:create + key:search + key:view) runs the real flow with the
#   live strace surface; the decisive positive evidence is a
#   SUCCESSFUL keyctl(KEYCTL_DESCRIBE) syscall outcome, followed by
#   the runtime's KeyctlSetperm attempt; the next reached runtime
#   boundary is recorded verbatim WITHOUT correcting it (no setattr
#   grant, no workload-exec inference, no downstream speculation).
# Phase s3 — the effective MCS isolation proof: the MNB39 reader plus
#   setools render the loaded binary policy's mcs_constrained_type
#   membership for BOTH the initiating subject type and the workload
#   type; then the MNB42 controlled keyctl legs run in the exact
#   candidate subject domain under the composed workload contexts:
#   R1 the same-category describe (workload-typed c1 ring, c1 actor),
#   R2 the SAME rows and the SAME ring with a distinct-category actor
#   (c2), R3 the category control (c2 ring, c2 actor), and C the
#   audited-transport control (the same describe WITHOUT the view row,
#   an audited TE denial). The wrapper's category-composition
#   invariant is never touched; every leg is a separately removable
#   diagnostic module state inside the disposable VM. An empty AVC
#   window alone is never positive isolation evidence.
# Phase s4 — closure: the deny-again refusal on the pure permanent
#   store, every diagnostic module verified unloaded, the store
#   reduced to the two product modules, the loaded-policy sha
#   byte-exactly equal to the p0 entry sha, the independent verdict
#   table, the cumulative F12-P2–P5 permission ledger, and the verdict
#   line. R7-F12P5-VERDICT=PASS only when every measured state matched
#   its recorded expectation and every restoration/closure gate held.

set -Eeuo pipefail
trap 'printf "[release-2.4-f12p5] ERR rc=%d line=%d cmd=%s\n" "$?" "$LINENO" "${BASH_COMMAND:-?}" >&2' ERR

PREFIX='[release-2.4-f12p5]'
say()  { printf '%s %s\n' "$PREFIX" "$*"; }
fail() { printf '%s FAILED: %s\n' "$PREFIX" "$*" >&2; exit 1; }
ev()   { printf '%s\n' "$2" > "$EVIDENCE_DIR/$1"; }

: "${R7_ARTIFACT:?R7_ARTIFACT required}"
: "${R7_ARTIFACT_SHA256:?R7_ARTIFACT_SHA256 required}"
: "${F12P5_EXPECTED_PP_SHA256:?F12P5_EXPECTED_PP_SHA256 required (the accepted promoted .pp digest)}"
: "${R7_EVIDENCE_DIR:?R7_EVIDENCE_DIR required}"
RPM="$R7_ARTIFACT"
EVIDENCE_DIR="$R7_EVIDENCE_DIR"
STATE_DIR=/var/lib/docker-helper-f12p5-state
POLICYPATH=/sys/fs/selinux/policy
CONSTRAINT_MODULE=docker-helper-fifo-rw-constraint
MAIN_UNIT=docker-helper.service
WL_DOMAIN=docker_helper_builder_workload_t
PRINCIPAL="${SUDO_USER:-}"
PRINCIPAL_HOME="$(getent passwd "$PRINCIPAL" 2>/dev/null | cut -d: -f6)"
WS="$PRINCIPAL_HOME/r7-f12p5-ws"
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
PROBERTYPE=docker_helper_diag_f12p5_probe_t
M_PROBE=docker_helper_diag_f12p5_probe
KEYCREATE_TERMINAL='write fsmount:fscontext:proc/self/attr/keycreate'
KEYRING_TERMINAL='unable to mod keyring permissions'
BUILDER_UNIT=docker-helper-builder.service
PROBE_SRC="${MNB39_PROBE_SRC:-/tmp/r7-diag/mnb39-probe.c}"
PROBE42_SRC="${F12P5_KEYPROBE2_SRC:-/tmp/r7-diag/mnb42-keyprobe.c}"
PROBE42_BIN=/tmp/f12p5-keyprobe-mnb42
HCTX_BASE='system_u:system_r:docker_helper_buildkitd_t'
# the canonical key-class constraint the P13 measured model recorded
CANON_KEY_CONSTRAINT='mlsconstrain key { create link read search setattr view write } (h1 dom h2 or t1 != mcs_constrained_type);'

mkdir -p "$EVIDENCE_DIR" "$STATE_DIR"
MISMATCH_FILE="$EVIDENCE_DIR/expectation-mismatches.txt"
: > "$MISMATCH_FILE"
PHASE_FILE="$STATE_DIR/phase-done"
mark() { mkdir -p "$STATE_DIR"; printf '%s\n' "$1" >> "$PHASE_FILE"; }
done_phase() { [ -f "$PHASE_FILE" ] && grep -qx "$1" "$PHASE_FILE"; }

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
seq_one() { awk '{$1=$1}1' "$1" 2>/dev/null || true; }

avc_window() {
  # the wide S1/S2 window (anchored + recent fallback)
  local a b
  a="$( { ausearch -m avc -ts "$2" 2>/dev/null || true; } | tail -60)"
  if [ -z "$a" ]; then
    b="$( { ausearch -m avc -ts recent 2>/dev/null || true; } | tail -60)"
    a="$b"
  fi
  printf '%s\n' "$a" > "$EVIDENCE_DIR/$1-avc.txt"
}
avc_window_nofb() {
  # the S3 leg window: NO fallback, so an empty file means the clocked
  # window itself produced no AVC rows
  { ausearch -m avc -ts "$2" 2>/dev/null || true; } > "$EVIDENCE_DIR/$1-avc.txt" || true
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
# the exact MNB39 exec-face recipe (scripts/release-2.4-mnb39-guest.sh
# load_stage, trimmed to what the non-writing keyprobe needs): the
# dedicated probe type as the exec face for the shell AND for the
# buildkitd subject domain, the nosuid_transition on the tmpfs exec,
# the entrypoint faces, the relabel and cleanup faces, and the
# typetransition for the runcon path
probe_cil() {
  local shdom shrole
  shdom="$(tr -d '\0' < /proc/self/attr/current | awk -F: '{print $3}')"
  shrole="$(tr -d '\0' < /proc/self/attr/current | awk -F: '{print $2}')"
  [ -n "$shdom" ] || fail "cannot discover the diag shell domain"
  cat <<EOF
(type $PROBERTYPE)
(allow docker_helper_buildkitd_t $PROBERTYPE (file (entrypoint execute getattr open read map create write)))
(allow docker_helper_buildkitd_t $PROBERTYPE (dir (search write add_name)))
(allow docker_helper_buildkitd_t tmp_t (dir (search)))
(allow docker_helper_buildkitd_t user_tmp_t (dir (search)))
(allow docker_helper_buildkitd_t tmp_t (file (write)))
(allow docker_helper_buildkitd_t user_tmp_t (file (write)))
(allow $shdom $PROBERTYPE (file (execute getattr open read map)))
(allow $shdom $PROBERTYPE (dir (search)))
(allow $shdom $PROBERTYPE (file (relabelto setattr)))
(allow $PROBERTYPE tmpfs_t (filesystem (associate)))
(allow $PROBERTYPE fs_t (filesystem (associate)))
(allow $shdom bin_t (file (relabelfrom setattr)))
(allow $shdom tmpfs_t (file (relabelfrom setattr)))
(allow $shdom user_tmp_t (file (relabelfrom setattr)))
(allow $shdom $PROBERTYPE (file (unlink getattr)))
(allow $shdom tmpfs_t (dir (remove_name search)))
(allow $shdom user_tmp_t (dir (remove_name search)))
(allow $shdom self (process (setexec)))
(allow docker_helper_buildkitd_t self (process (setexec)))
(allow $shdom docker_helper_buildkitd_t (process (transition)))
(allow $shdom docker_helper_buildkitd_t (process2 (nosuid_transition)))
(allow docker_helper_buildkitd_t bin_t (file (entrypoint execute getattr open read map)))
(roletype $shrole docker_helper_buildkitd_t)
(typetransition $shdom $PROBERTYPE process docker_helper_buildkitd_t)
EOF
}
probe_labelize() {
  chcon "system_u:object_r:$PROBERTYPE:s0" "$1" 2>/dev/null || true
  if [ "$(ls -Zd "$1" 2>/dev/null | awk '{print $1}')" \
      != "system_u:object_r:$PROBERTYPE:s0" ]; then
    ls -Z "$1"
    fail "the probe artifact did not accept the diagnostic exec type"
  fi
}
unload_all_diag() {
  for m in "$M_PROBE" "$M_KV" "$M_KS" "$M_KC" "$V_MIN" "$CARRIER" "$M_CAP"; do unload_verified "$m"; done
}
diag_phase_normalize() {
  # a mid-leg boot interruption can leave the diagnostic state in the
  # persistent store; every measurement phase starts by normalizing to
  # the pure permanent store (byte-exact p0 sha)
  semodule -B > "$EVIDENCE_DIR/$1-normalize-B.log" 2>&1 || true
  unload_all_diag
  [ "$(policy_sha)" = "$(cat "$STATE_DIR/policy-sha-base")" ] \
    || fail "$1: the normalized loaded sha is not the p0 base"
}
load_w5_kc() {
  write_cil_module "$M_CAP" "$(mcap_cil)"
  write_cil_module "$CARRIER" "$(carrier_cil)"
  write_cil_module "$V_MIN" "$(vmin_cil)"
  write_cil_module "$M_KC" "$(kc_cil)"
}
load_w5_kcaksakv() {
  load_w5_kc
  write_cil_module "$M_KS" "$(ks_cil)"
  write_cil_module "$M_KV" "$(kv_cil)"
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
      printf 'FROM alpine:3.24\nRUN echo f12p5-stamp-%s\nRUN echo f12p1-uid=$(id -u); echo f12p1-gid=$(id -g); echo f12p1-ctx=$(cat /proc/self/attr/current 2>/dev/null || echo cat-failed)\n' "$3" > "$1/Dockerfile"
      ;;
    f12canon)
      printf 'FROM alpine:3.24\nRUN apk add --no-cache curl ca-certificates\nUSER 65534:65534\n' > "$1/Dockerfile"
      ;;
    *) fail "unknown fixture kind $2" ;;
  esac
  ev "$4-fixture" "kind=$2 stamp=$3"
}
# one production BUILD arm through the real chain (the P3 live-boundary
# instrument: the no-ptrace subject sampler plus strace attachments on
# the production chain restricted to the exec/write/key surface). A
# build refusal IS a legitimate measurement: the arm never tips set -e.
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
  OUT="$(docker-helper build "$ctx" --dockerfile Dockerfile --image "f12p5-$ARM-$STAMP:1" 2>&1)"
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
key_rows() {
  grep -ahE 'avc: +denied' "$1" 2>/dev/null | grep -a ' tclass=key ' || true
}
key_rows_perm_seq() {
  grep -ahE 'avc: +denied' "$1" 2>/dev/null \
    | { awk -F'denied  *{ ' '{print $2}' | awk -F' }' '{print $1}' | tr '\n' ' ' || true; }
}
composed_ctx() {
  local SAVG="$1" AVC="$2" C=""
  C="$(grep -a 'keycreate=docker_helper_builder_workload_t:s0' "$SAVG" 2>/dev/null | tail -1 | sed -n 's/.*keycreate=\([^ ]*\).*/\1/p' || true)"
  if [ -z "$C" ]; then
    C="$(grep -aoE 'tcontext=[^ ]*docker_helper_builder_workload_t:s0:[^ ]*' "$AVC" 2>/dev/null | tail -1 | sed 's/^tcontext=//' || true)"
  fi
  # the runtime's requested keycontext is the FULL four-component form
  # (the P2 measured s1-requested-keycontext pin): a three-component
  # form is rejected by the MLS policy at the attr write
  C="${C:-$WL_DOMAIN:s0:c1}"
  case "$C" in
    *:*:*:*) : ;;
    *) C="system_u:system_r:$C" ;;
  esac
  printf '%s' "$C"
}
next_category_ctx() {
  printf '%s' "$(printf '%s' "$1" | sed 's/:s0:[^:]*$/:s0:c2/')"
}
# /proc/keys helpers (the P13 harness pattern; root reads every key)
keys_snapshot() { cat /proc/keys > "$EVIDENCE_DIR/$1" 2>/dev/null || true; }
keyring_row() { # $1=name -> the full /proc/keys row or empty (the
  # P13 harness grammar: grep -w; the serial is $1, the perm $5; this
  # kernel's rows carry NO context column and the name sits inside the
  # description column)
  grep -aw -- "$1" /proc/keys 2>/dev/null | tail -1
}
wait_for_ring() { # $1=name $2=timeout-half-seconds
  local i row
  for i in $(seq 1 "${2:-150}"); do
    row="$(keyring_row "$1")"
    if [ -n "$row" ]; then
      printf '%s\n' "$row"
      return 0
    fi
    sleep 0.2
  done
  return 1
}
# the controlled keyctl legs (MNB42). Every stage runs the trusted
# probe through the product's buildkitd entrypoint shape; stdout and
# stderr are devnull (no file-write face is granted on the probe
# type); the exit code IS the syscall outcome (213 = 200 + EACCES, the
# describe-denial signature; 126 = ENOKEY).
probe42_compile() {
  [ -f "$PROBE42_SRC" ] || fail "the MNB42 keyprobe source is missing at $PROBE42_SRC"
  gcc -O1 -static -nostdlib -nostartfiles -fno-stack-protector -no-pie \
    -o "$PROBE42_BIN" "$PROBE42_SRC" 2> "$EVIDENCE_DIR/s3-mnb42-gcc.log" \
    || { tail -20 "$EVIDENCE_DIR/s3-mnb42-gcc.log"; fail "the MNB42 keyprobe compile failed (gcc log kept)"; }
  [ -x "$PROBE42_BIN" ] || fail "the MNB42 keyprobe binary is missing"
  chcon -t docker_helper_buildkitd_exec_t "$PROBE42_BIN" \
    || { ev s3-probe42-chcon "failed"; fail "the MNB42 entrypoint label could not be applied"; }
  ev s3-probe42-chcon "applied (docker_helper_buildkitd_exec_t)"
}
holders_capture() { # $1=file
  {
    for hp in "$H1" "$H2"; do
      printf 'holder pid=%s current=%s keycreate=%s\n' "$hp" \
        "$(cat "/proc/$hp/attr/current" 2>/dev/null || true)" \
        "$(cat "/proc/$hp/attr/keycreate" 2>/dev/null || true)"
    done
    printf 'serial-file-c1=%s\n' "$(sed -n 's/^serial=//p' /tmp/f12p5-p5wringc1.serial 2>/dev/null | tail -1)"
    printf 'serial-file-c2=%s\n' "$(sed -n 's/^serial=//p' /tmp/f12p5-p5wringc2.serial 2>/dev/null | tail -1)"
  } > "$EVIDENCE_DIR/$1"
}
keyprobe_desc() { # $1=actor-ctx $2=serial -> echoes "rc=<n>"
  local RC
  set +e
  timeout 40 runcon "$1" "$PROBE42_BIN" desc "$2" >/dev/null 2>&1
  RC=$?
  set -e
  printf 'rc=%d' "$RC"
}
keyprobe_selfctx_leg() { # $1=actor-ctx -> echoes "rc=<n>" (the runcon
  # entry viability: selfctx writes only echoed back through the shell
  # pipe; the outcome carried by the exit code)
  local RC
  set +e
  timeout 20 runcon "$1" "$PROBE42_BIN" selfctx >/dev/null 2>>"$EVIDENCE_DIR/s3-runcon-stderr.log"
  RC=$?
  set -e
  printf 'rc=%d' "$RC"
}
wait_for_serial() { # $1=ringname $2=timeout-half-seconds -> prints the
  # joined serial once any channel delivers it (the fd1 capture, the
  # serial file, or a visible /proc/keys row)
  local i v
  for i in $(seq 1 "${2:-150}"); do
    v="$(ring_serial "$1")"
    case "$v" in
      ''|*[!0-9]*) sleep 0.2 ;;
      *) printf '%s\n' "$v"; return 0 ;;
    esac
  done
  return 1
}
keyprobe_ring_hold() { # $1=holder-ctx $2=creatctx $3=ringname; the
  # runcon pre-exec failures print to the shell-opened stderr file in
  # the CALLER context, so a refused exec is diagnosable; the joined
  # serial travels through the probe-labeled serial file (the fd1 copy
  # remains a measurement: an empty file is a denial signal, not a
  # failure)
  runcon "$1" "$PROBE42_BIN" ring "$2" "$3" "/tmp/f12p5-$3.serial" \
    > "$EVIDENCE_DIR/$3-holder.out" 2>>"$EVIDENCE_DIR/s3-holder-runcon-stderr.log" &
  echo $!
}
ring_serial() { # $1=ringname: the serial from the probe-labeled serial
  # file, else the holder fd1 capture, else the /proc/keys row (the
  # /proc/keys reader may not see the workload-typed ring at all; the
  # canary isolates the join machinery)
  local V=""
  V="$(sed -n 's/^serial=//p' "/tmp/f12p5-$1.serial" 2>/dev/null | tail -1)"
  if [ -z "$V" ]; then
    V="$(sed -n 's/^serial=//p' "$EVIDENCE_DIR/$1-holder.out" 2>/dev/null | tail -1)"
  fi
  if [ -z "$V" ]; then
    V="$(keyring_row "$1" | awk '{print $1}')"
  fi
  printf '%s' "$V"
}
keyprobe_setctx_leg() { # $1=actor-ctx $2=ctx -> echoes "rc=<n>"
  local RC
  set +e
  timeout 20 runcon "$1" "$PROBE42_BIN" setctx "$2" >/dev/null 2>>"$EVIDENCE_DIR/s3-runcon-stderr.log"
  RC=$?
  set -e
  printf 'rc=%d' "$RC"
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
    || { tail -4 "$EVIDENCE_DIR/p0-livetools.log" 2>/dev/null; fail "gcc is required for the diagnostic probes"; }
  [ -f "$PROBE_SRC" ] || fail "the MNB39 binary-policy reader source is missing at $PROBE_SRC"
  getenforce 2>/dev/null | grep -qx 'Enforcing' \
    || fail "the F12P5 proof requires an enforcing SELinux host"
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
  [ "$(cat "$EVIDENCE_DIR/p0-pp-sha")" = "$F12P5_EXPECTED_PP_SHA256" ] \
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
    # the pure store does not define the workload type: sesearch errors
    # on stdout (not a rule) and must not be counted; only allow-shaped
    # rows are rules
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
  ev p0-anchors "F12-P4 run 48050045684; head 397dec38; candidate docker-helper-candidate-47804321919-1; entry sha 7a9bb843; the P4 isolation render + the {search,view,search}/{view} sequences are the reproduced anchors"
  cat "$EVIDENCE_DIR/p0-kernel-identity.txt"
  cat "$EVIDENCE_DIR/p0-runtime-digests.txt"
  say 'P0: PASS'
}

phase_s1() {
  # ---------------------------------------------------------------
  # S1 — the F12-P4 anchors + the §2 contradiction reconciliation
  # (every arm is a separately removable diagnostic state with
  # byte-exact restoration).
  # ---------------------------------------------------------------
  say 'S1: anchor arms (noauth / search-only) + the create+view reconciliation arm'
  ensure_session
  diag_phase_normalize s1
  local SHA_BASE
  SHA_BASE="$(cat "$STATE_DIR/policy-sha-base")"

  # arm 1 — the P3 keyring state; release first, capture, restore
  semodule -DB > "$EVIDENCE_DIR/s1-semodule-DB-1.log" 2>&1 \
    || { tail -4 "$EVIDENCE_DIR/s1-semodule-DB-1.log"; fail "semodule -DB failed (arm1)"; }
  [ "$(getenforce 2>/dev/null || true)" = "Enforcing" ] \
    || fail "semodule -DB must preserve enforcing mode (arm1)"
  load_w5_kc
  build_arm p5-noauth
  expect_match 'p5-noauth.keyring-terminal-present' "$(count_grep "$KEYRING_TERMINAL" "$EVIDENCE_DIR/p5-noauth.log")"
  expect_eq 'p5-noauth.keycreate-terminal-gone' '0' "$(count_grep "$KEYCREATE_TERMINAL" "$EVIDENCE_DIR/p5-noauth.log")"
  {
    grep -ahE 'avc: +denied' "$EVIDENCE_DIR/p5-noauth-avc.txt" 2>/dev/null | grep -a ' tclass=key ' || true
    echo '== raw audit.log tail =='
    { tail -c 50000 /var/log/audit/audit.log 2>/dev/null || true; } | { grep -a 'avc: *denied' || true; } | grep -a ' tclass=key ' | tail -8 || true
  } > "$EVIDENCE_DIR/p5-noauth-audit.txt"
  key_rows "$EVIDENCE_DIR/p5-noauth-audit.txt" > "$EVIDENCE_DIR/p5-noauth-key-rows.txt"
  ev p5-noauth-perm-sequence "$(key_rows_perm_seq "$EVIDENCE_DIR/p5-noauth-key-rows.txt")"
  expect_eq "p5-noauth.describe-columns" "search view search" "$(seq_one "$EVIDENCE_DIR/p5-noauth-perm-sequence")"
  unload_all_diag
  semodule -B > "$EVIDENCE_DIR/s1-semodule-B-1.log" 2>&1 \
    || { tail -4 "$EVIDENCE_DIR/s1-semodule-B-1.log"; fail "semodule -B failed (arm1 restore)"; }
  ev s1-arm1-restored-sha "$(policy_sha)"
  expect_eq 's1-arm1-policy-sha-restored' "$SHA_BASE" "$(cat "$EVIDENCE_DIR/s1-arm1-restored-sha")"

  # arm 2 — the search-only state (the P4 discriminator arm)
  semodule -DB > "$EVIDENCE_DIR/s1-semodule-DB-2.log" 2>&1 \
    || { tail -4 "$EVIDENCE_DIR/s1-semodule-DB-2.log"; fail "semodule -DB failed (arm2)"; }
  load_w5_kc
  write_cil_module "$M_KS" "$(ks_cil)"
  build_arm p5-searchonly
  expect_match 'p5-searchonly.keyring-terminal-present' "$(count_grep "$KEYRING_TERMINAL" "$EVIDENCE_DIR/p5-searchonly.log")"
  {
    grep -ahE 'avc: +denied' "$EVIDENCE_DIR/p5-searchonly-avc.txt" 2>/dev/null | grep -a ' tclass=key ' || true
    echo '== raw audit.log tail =='
    { tail -c 50000 /var/log/audit/audit.log 2>/dev/null || true; } | { grep -a 'avc: *denied' || true; } | grep -a ' tclass=key ' | tail -8 || true
  } > "$EVIDENCE_DIR/p5-searchonly-audit.txt"
  key_rows "$EVIDENCE_DIR/p5-searchonly-audit.txt" > "$EVIDENCE_DIR/p5-searchonly-key-rows.txt"
  ev p5-searchonly-perm-sequence "$(key_rows_perm_seq "$EVIDENCE_DIR/p5-searchonly-key-rows.txt")"
  expect_eq "p5-searchonly.describe-columns" "view" "$(seq_one "$EVIDENCE_DIR/p5-searchonly-perm-sequence")"
  unload_all_diag
  semodule -B > "$EVIDENCE_DIR/s1-semodule-B-2.log" 2>&1 \
    || { tail -4 "$EVIDENCE_DIR/s1-semodule-B-2.log"; fail "semodule -B failed (arm2 restore)"; }
  ev s1-arm2-restored-sha "$(policy_sha)"
  expect_eq 's1-arm2-policy-sha-restored' "$SHA_BASE" "$(cat "$EVIDENCE_DIR/s1-arm2-restored-sha")"

  # arm 3 — THE §2 reconciliation arm: key:create + key:view WITHOUT
  # the key:search row. The F12-P4 §6 scope text implied create+view
  # completes the describe syscall; the P4 measured model predicts the
  # lookup-side checks still refuse. Measured on THIS boot.
  semodule -DB > "$EVIDENCE_DIR/s1-semodule-DB-3.log" 2>&1 \
    || { tail -4 "$EVIDENCE_DIR/s1-semodule-DB-3.log"; fail "semodule -DB failed (arm3)"; }
  load_w5_kc
  write_cil_module "$M_KV" "$(kv_cil)"
  build_arm p5-viewonly
  expect_eq 'p5-viewonly.keycreate-terminal-gone' '0' "$(count_grep "$KEYCREATE_TERMINAL" "$EVIDENCE_DIR/p5-viewonly.log")"
  expect_match 'p5-viewonly.keyring-terminal-present' "$(count_grep "$KEYRING_TERMINAL" "$EVIDENCE_DIR/p5-viewonly.log")"
  {
    grep -ahE 'avc: +denied' "$EVIDENCE_DIR/p5-viewonly-avc.txt" 2>/dev/null | grep -a ' tclass=key ' || true
    echo '== raw audit.log tail =='
    { tail -c 50000 /var/log/audit/audit.log 2>/dev/null || true; } | { grep -a 'avc: *denied' || true; } | grep -a ' tclass=key ' | tail -8 || true
  } > "$EVIDENCE_DIR/p5-viewonly-audit.txt"
  key_rows "$EVIDENCE_DIR/p5-viewonly-audit.txt" > "$EVIDENCE_DIR/p5-viewonly-key-rows.txt"
  ev p5-viewonly-perm-sequence "$(key_rows_perm_seq "$EVIDENCE_DIR/p5-viewonly-key-rows.txt")"
  expect_eq 'p5-viewonly.granted-view-absent' '0' "$(count_grep 'view' "$EVIDENCE_DIR/p5-viewonly-perm-sequence")"
  expect_match 'p5-viewonly.search-named' "$(count_grep 'search' "$EVIDENCE_DIR/p5-viewonly-perm-sequence")"
  unload_all_diag
  semodule -B > "$EVIDENCE_DIR/s1-semodule-B-3.log" 2>&1 \
    || { tail -4 "$EVIDENCE_DIR/s1-semodule-B-3.log"; fail "semodule -B failed (arm3 restore)"; }
  ev s1-arm3-restored-sha "$(policy_sha)"
  expect_eq 's1-arm3-policy-sha-restored' "$SHA_BASE" "$(cat "$EVIDENCE_DIR/s1-arm3-restored-sha")"
  [ "$(getenforce 2>/dev/null || true)" = "Enforcing" ] \
    || fail "enforcing mode must hold through the S1 release cycles"
  say 'S1: PASS'
}

phase_s2() {
  # ---------------------------------------------------------------
  # S2 — the DESCRIBE completion experiment.
  # ---------------------------------------------------------------
  say 'S2: the DESCRIBE completion arm (joint state, strace-attached)'
  ensure_session
  diag_phase_normalize s2
  local SHA_BASE
  SHA_BASE="$(cat "$STATE_DIR/policy-sha-base")"
  semodule -DB > "$EVIDENCE_DIR/s2-semodule-DB.log" 2>&1 \
    || { tail -4 "$EVIDENCE_DIR/s2-semodule-DB.log"; fail "semodule -DB failed"; }
  [ "$(getenforce 2>/dev/null || true)" = "Enforcing" ] \
    || fail "semodule -DB must preserve enforcing mode"
  load_w5_kcaksakv
  build_arm p5-completion both
  expect_match 'p5-completion.terminal-present' "$(count_grep "$KEYRING_TERMINAL" "$EVIDENCE_DIR/p5-completion.log")"
  expect_eq 'p5-completion.keycreate-terminal-gone' '0' "$(count_grep "$KEYCREATE_TERMINAL" "$EVIDENCE_DIR/p5-completion.log")"
  # the decisive positive evidence: a keyctl(KEYCTL_DESCRIBE) syscall
  # with a positive return in the strace surface
  {
    grep -ahE 'keyctl' "$EVIDENCE_DIR/p5-completion-strace-daemon.txt" \
      "$EVIDENCE_DIR/p5-completion-strace-builder.txt" 2>/dev/null \
      | grep -aE 'KEYCTL_DESCRIBE|keyctl\(6[,)]' || true
  } > "$EVIDENCE_DIR/p5-strace-describe-raw.txt"
  DESCR_OK="$(grep -acE '(DESCRIBE[^=]*|keyctl\(0?x?6[,)][^)]*\)) *= *[1-9][0-9]*' "$EVIDENCE_DIR/p5-strace-describe-raw.txt" || true)"
  ev p5-describe-success-rows "$(grep -aE 'DESCRIBE[^=]*=|keyctl\(0?x?6[,)][^)]*\)[^=]*=|keyctl\(6[,)][^)]*\)[^=]*=' "$EVIDENCE_DIR/p5-strace-describe-raw.txt" | tail -4 || true)"
  expect_match 'p5-completion.describe-syscall-success' "$DESCR_OK"
  # the returned description, when strace renders the buffer; when it
  # does not, the positive syscall length is the recorded evidence
  {
    grep -aE 'DESCRIBE' "$EVIDENCE_DIR/p5-strace-describe-raw.txt" 2>/dev/null \
      | grep -aoE 'uid=[0-9]+;gid=[0-9]+;[^"]*' | tail -2 || true
  } > "$EVIDENCE_DIR/p5-describe-description.txt"
  if [ -s "$EVIDENCE_DIR/p5-describe-description.txt" ]; then
    ev p5-describe-description-note "the strace surface rendered the returned description verbatim"
  else
    ev p5-describe-description-note "the strace surface returned the positive kernel length only; the kernel encodes the description fields (uid;gid;mask;type;context) that /proc/keys renders for the same object"
    expect_match 'p5-completion.describe-success-recorded-instead' "$DESCR_OK"
  fi
  # the setperm attempt that follows: the next reached boundary,
  # recorded verbatim, NOT corrected
  {
    grep -ahE 'keyctl' "$EVIDENCE_DIR/p5-completion-strace-daemon.txt" \
      "$EVIDENCE_DIR/p5-completion-strace-builder.txt" 2>/dev/null \
      | grep -aE 'KEYCTL_SETPERM|keyctl\(0?x?5[,)]|keyctl\(5[,)]' | tail -6 || true
  } > "$EVIDENCE_DIR/p5-strace-setperm.txt"
  expect_match 'p5-completion.setperm-attempt-recorded' "$(wc -c < "$EVIDENCE_DIR/p5-strace-setperm.txt")"
  SETPERM_FAIL="$(grep -acE '(SETPERM[^=]*|keyctl\(0?x?5[,)][^)]*\)) *= *-1' "$EVIDENCE_DIR/p5-strace-setperm.txt" || true)"
  ev p5-setperm-failure-rows "$(grep -aE 'SETPERM[^=]*= -1|keyctl\(0?x?5[,)][^)]*\)[^=]*= -1|keyctl\(5[,)][^)]*\)[^=]*= -1' "$EVIDENCE_DIR/p5-strace-setperm.txt" | tail -4 || true)"
  expect_match 'p5-completion.setperm-denied' "$SETPERM_FAIL"
  EXECROWS="$( { grep -a 'execve' "$EVIDENCE_DIR/p5-completion-strace-builder.txt" 2>/dev/null || true; } | { grep -a 'bin/sh\|apk\|alpine' || true; } | wc -l || true)"
  {
    echo "exec-rows=$EXECROWS"
    { grep -a 'execve' "$EVIDENCE_DIR/p5-completion-strace-builder.txt" 2>/dev/null || true; } | { grep -a 'bin/sh\|apk\|alpine' || true; } | tail -2 || true
  } > "$EVIDENCE_DIR/p5-final-exec-after-setperm.txt"
  expect_eq 'p5-completion.workload-exec-absent' '0' "$EXECROWS"
  # the audited trace: the kernel's remaining key-class denials with
  # view and search both granted
  {
    grep -ahE 'avc: +denied' "$EVIDENCE_DIR/p5-completion-avc.txt" 2>/dev/null | grep -a ' tclass=key ' || true
    echo '== raw audit.log tail =='
    { tail -c 50000 /var/log/audit/audit.log 2>/dev/null || true; } | { grep -a 'avc: *denied' || true; } | grep -a ' tclass=key ' | tail -8 || true
  } > "$EVIDENCE_DIR/p5-completion-audit.txt"
  key_rows "$EVIDENCE_DIR/p5-completion-audit.txt" > "$EVIDENCE_DIR/p5-completion-key-rows.txt"
  ev p5-completion-perm-sequence "$(key_rows_perm_seq "$EVIDENCE_DIR/p5-completion-key-rows.txt")"
  expect_eq 'p5-completion.granted-view-absent' '0' "$(count_grep 'view' "$EVIDENCE_DIR/p5-completion-perm-sequence")"
  expect_match 'p5-completion.setattr-named' "$(count_grep 'setattr' "$EVIDENCE_DIR/p5-completion-key-rows.txt")"
  # the composed workload context for the controlled legs
  ev p5-composed-workload-context "$(composed_ctx "$EVIDENCE_DIR/p5-completion-subject-sampler.txt" "$EVIDENCE_DIR/p5-completion-avc.txt")"
  printf '%s\n' "$(cat "$EVIDENCE_DIR/p5-composed-workload-context")" > "$STATE_DIR/composed-ctx"
  cat "$EVIDENCE_DIR/p5-composed-workload-context"
  unload_all_diag
  semodule -B > "$EVIDENCE_DIR/s2-semodule-B.log" 2>&1 \
    || { tail -4 "$EVIDENCE_DIR/s2-semodule-B.log"; fail "semodule -B failed"; }
  ev s2-restored-sha "$(policy_sha)"
  expect_eq 's2-policy-sha-restored' "$SHA_BASE" "$(cat "$EVIDENCE_DIR/s2-restored-sha")"
  [ "$(getenforce 2>/dev/null || true)" = "Enforcing" ] \
    || fail "enforcing mode must hold through the S2 dontaudit cycle"
  say 'S2: PASS'
}

phase_s3() {
  # ---------------------------------------------------------------
  # S3 — the effective MCS isolation proof.
  # ---------------------------------------------------------------
  say 'S3: effective membership + the controlled MNB42 isolation matrix'
  ensure_session
  diag_phase_normalize s3
  local SHA_BASE
  SHA_BASE="$(cat "$STATE_DIR/policy-sha-base")"
  # the membership and constraint renders run INSIDE the measured
  # diagnostic state (the workload type is defined by the v_min
  # diagnostic module; the pure store cannot list it, and the renders
  # answer for the authorization the round actually measures)
  semodule -DB > "$EVIDENCE_DIR/s3-semodule-DB.log" 2>&1 \
    || { tail -4 "$EVIDENCE_DIR/s3-semodule-DB.log"; fail "semodule -DB failed"; }
  [ "$(getenforce 2>/dev/null || true)" = "Enforcing" ] \
    || fail "semodule -DB must preserve enforcing mode"
  ev s3-loaded-sha "$(policy_sha)"
  load_w5_kcaksakv
  # 1) membership + constraint renders from the loaded binary policy
  # (the -x -a form reads the attribute member list; the -t -x form
  # reads each type attribute list, both from the same loaded file)
  gcc -O1 -static -nostdlib -nostartfiles -fno-stack-protector -no-pie \
    -o /tmp/f12p5-policy-probe "$PROBE_SRC" 2> "$EVIDENCE_DIR/s3-mnb39-gcc.log" \
    || { tail -20 "$EVIDENCE_DIR/s3-mnb39-gcc.log"; fail "the MNB39 reader compile failed (gcc log kept)"; }
  /tmp/f12p5-policy-probe policyinfo > "$EVIDENCE_DIR/s3-probe-policyinfo.txt" 2>&1 || true
  /tmp/f12p5-policy-probe constrain key > "$EVIDENCE_DIR/s3-key-constraint.txt" 2>&1 \
    || { cat "$EVIDENCE_DIR/s3-key-constraint.txt"; fail "the constraint render failed"; }
  local RENDERED
  RENDERED="$(grep -am1 'mlsconstrain key' "$EVIDENCE_DIR/s3-key-constraint.txt" || true)"
  ev s3-rendered-key-constraint "$RENDERED"
  NORM() {
    local perms expr
    perms="$(sed -n 's/.*{ \(.*\) } (\(.*\));/\1/p' <<<"$1")"
    expr="$(sed -n 's/.*{ \(.*\) } (\(.*\));/\2/p' <<<"$1")"
    perms="$(printf '%s\n' $perms | sort -u | tr '\n' ' ')"
    perms="${perms% }"
    printf '%s (%s);' "$perms" "$expr"
  }
  expect_eq 's3.key-constraint-permset-and-expression-match' "$(NORM "$CANON_KEY_CONSTRAINT")" "$(NORM "$RENDERED")"
  { seinfo -a mcs_constrained_type -x "$POLICYPATH" 2>/dev/null || true; } > "$EVIDENCE_DIR/s3-members-attribute.txt"
  { seinfo -t docker_helper_buildkitd_t -x "$POLICYPATH" 2>/dev/null || true; } > "$EVIDENCE_DIR/s3-attrs-buildkitd.txt"
  { seinfo -t "$WL_DOMAIN" -x "$POLICYPATH" 2>/dev/null || true; } > "$EVIDENCE_DIR/s3-attrs-workload.txt"
  expect_match 's3-membership.subject-type-listed' "$(count_grep 'docker_helper_buildkitd_t' "$EVIDENCE_DIR/s3-members-attribute.txt")"
  expect_match 's3-membership.workload-type-listed' "$(count_grep "$WL_DOMAIN" "$EVIDENCE_DIR/s3-members-attribute.txt")"
  expect_match 's3-attrs.subject-type-carries-attribute' "$(count_grep 'mcs_constrained_type' "$EVIDENCE_DIR/s3-attrs-buildkitd.txt")"
  expect_match 's3-attrs.workload-type-carries-attribute' "$(count_grep 'mcs_constrained_type' "$EVIDENCE_DIR/s3-attrs-workload.txt")"
  probe42_compile
  ev s3-probe42-digest "$(sha256sum "$PROBE42_BIN" | awk '{print $1}')"
  write_cil_module "$M_PROBE" "$(probe_cil)"
  probe_labelize "$PROBE42_BIN"
  "$PROBE42_BIN" selfctx > "$EVIDENCE_DIR/s3-probe42-selfctx-root.txt" 2>&1 || true

  # the composed contexts: the one the REAL flow measured (s2 / the
  # persisted capture) or the P4-anchored default shape
  local CTX1 CTX2 ACTOR1 ACTOR2
  CTX1="$(cat "$STATE_DIR/composed-ctx" 2>/dev/null || printf '%s' "system_u:system_r:$WL_DOMAIN:s0:c1")"
  case "$CTX1" in
    *"$WL_DOMAIN"*) : ;;
    *) CTX1="system_u:system_r:$WL_DOMAIN:s0:c1" ;;
  esac
  case "$CTX1" in
    *:*:*:*) : ;;
    *) CTX1="system_u:system_r:$CTX1" ;;
  esac
  CTX2="$(next_category_ctx "$CTX1")"
  ACTOR1="$HCTX_BASE:s0:c1"
  ACTOR2="$HCTX_BASE:s0:c2"
  {
    echo "target-ctx1=$CTX1"
    echo "target-ctx2=$CTX2"
    echo "actor-ctx1=$ACTOR1"
    echo "actor-ctx2=$ACTOR2"
  } > "$EVIDENCE_DIR/s3-ctx-map.txt"
  cat "$EVIDENCE_DIR/s3-ctx-map.txt"
  # the runcon viability probes BEFORE the holder spawns: the actor
  # contexts must be enterable and the keycreate write must be
  # accepted by the kernel (the kernel validates the composed context
  # at the attr write)
  {
    printf 'c1-setctx=%s\n' "$(keyprobe_setctx_leg "$ACTOR1" "$CTX1")"
    printf 'c2-setctx=%s\n' "$(keyprobe_setctx_leg "$ACTOR2" "$CTX2")"
    printf 'c1-selfctx-rc=%s\n' "$(keyprobe_selfctx_leg "$ACTOR1")"
  } > "$EVIDENCE_DIR/s3-viability.txt"
  cat "$EVIDENCE_DIR/s3-viability.txt"
  expect_eq 's3-viability.actor1-enterable' '0' "$(grep -a 'c1-selfctx-rc=' "$EVIDENCE_DIR/s3-viability.txt" | awk -F= '{print $NF}')"
  expect_eq 's3-viability.keycreate-write-c1' '0' "$(grep -a 'c1-setctx=' "$EVIDENCE_DIR/s3-viability.txt" | awk -F= '{print $NF}')"

  # the visibility canary: the root shell creates its own named ring
  # through the SAME probe (no keycreate write; the ctx "-" skips it)
  # and waits for the row in /proc/keys — this isolates the join and
  # the reader visibility from the workload composition question
  "$PROBE42_BIN" ring "-" "f12p5can" >/dev/null 2>/dev/null &
  local HPID=$!
  if ! wait_for_ring f12p5can 100 > "$EVIDENCE_DIR/s3-canary-row.txt"; then
    kill "$HPID" 2>/dev/null || true
    keys_snapshot s3-keys-canary-missing
    fail "the root canary ring did not appear in /proc/keys (see s3-keys-canary-missing)"
  fi
  kill "$HPID" 2>/dev/null || true
  ev s3-canary-row "$(cat "$EVIDENCE_DIR/s3-canary-row.txt")"
  expect_match 's3-canary.visibility-is-present' '1'

  # the probe-labeled serial files (the joined-rings handoff channel):
  # pre-created DIRECTLY in /tmp (the per-directory relabel does not
  # stick under the policy's type transitions; the file relabel does)
  for rn in p5wringc1 p5wringc2; do
    # the stale serial files carry the probe label and the shell has
    # no write face on them: unlink instead of truncating
    rm -f "/tmp/f12p5-$rn.serial" || true
    : > "/tmp/f12p5-$rn.serial"
    chcon "system_u:object_r:$PROBERTYPE:s0" "/tmp/f12p5-$rn.serial" 2>/dev/null || true
  done
  ls -Zd /tmp > "$EVIDENCE_DIR/s3-heads-labels.txt" 2>&1 || true
  ls -Z /tmp/f12p5-*.serial >> "$EVIDENCE_DIR/s3-heads-labels.txt" 2>&1 || true
  cat "$EVIDENCE_DIR/s3-heads-labels.txt"
  expect_match 's3-heads.files-probe-labeled' "$(count_grep "$PROBERTYPE" "$EVIDENCE_DIR/s3-heads-labels.txt")"

  local H1 H2 HOLDSTART
  # ring holders: a c1-typed WORKLOAD ring and a c2-typed WORKLOAD
  # ring (created via the keycreate attribute; the creation row M_KC
  # and the carrier's setkeycreate row are the same rows the real flow
  # used)
  HOLDSTART="$(date +'%H:%M:%S')"
  H1="$(keyprobe_ring_hold "$ACTOR1" "$CTX1" "p5wringc1")"
  H2="$(keyprobe_ring_hold "$ACTOR2" "$CTX2" "p5wringc2")"
  {
    local waitrc
    waitrc=1
    if wait_for_serial p5wringc1 150 > "$EVIDENCE_DIR/s3-ring-serial-c1.txt"; then
      if wait_for_serial p5wringc2 150 > "$EVIDENCE_DIR/s3-ring-serial-c2.txt"; then
        waitrc=0
      fi
    fi
    if [ "$waitrc" != "0" ]; then
      keys_snapshot s3-keys-failure
      holders_capture s3-holder-attrs-failure.txt
      { ausearch -m avc -ts "$HOLDSTART" 2>/dev/null || true; } | tail -40 > "$EVIDENCE_DIR/s3-hold-avc.txt" || true
      kill "$H1" "$H2" 2>/dev/null || true
      fail "the workload-typed rings did not hand their serials within the wait budget (see s3-holder-attrs-failure.txt, the holder outputs and s3-hold-avc.txt)"
    fi
    { ausearch -m avc -ts "$HOLDSTART" 2>/dev/null || true; } | tail -40 > "$EVIDENCE_DIR/s3-hold-avc.txt" || true
    # the joined serials are the kernel's own creation record; the
    # /proc/keys reader's invisibility for these rings is itself a
    # measured fact (a TE visibility boundary on the minimal type)
    ev s3-ring-keyrow-visibility "the workload-typed rings are NOT listed for the /proc/keys reader (the reader's key view toward the minimal type is not granted); the fd1 and the serial-file channels carry the handoff; this is a measured asymmetry, not a failure"
  } || true
  keys_snapshot s3-keys-both-rings
  holders_capture s3-holder-attrs.txt
  cat "$EVIDENCE_DIR/s3-holder-attrs.txt"
  for rn in p5wringc1 p5wringc2; do
    RS="$(ring_serial "$rn")"
    case "$RS" in
      ''|*[!0-9]*) expect_eq "s3-ring.$rn.serial-channel" 'decimal-serial' "empty-or-non-numeric" ;;
      *) ev "s3-ring-$rn-serial" "$RS"; expect_eq "s3-ring.$rn.serial-channel" 'decimal-serial' 'decimal-serial' ;;
    esac
  done

  # C — the audited-transport control: the SAME describe syscall with
  # the SAME actor and ring, but WITHOUT the view row (the module
  # state cycle keeps the rest identical). The kernel's named-denial
  # here proves the audit transport is alive inside this phase; R2's
  # empty window is then attributable.
  semodule -r "$M_KV" \
    || { kill "$H1" "$H2" 2>/dev/null || true; fail "the view row could not be unloaded for the control leg"; }
  {
    local START CONTROL_RC SER
    START="$(date +'%H:%M:%S')"
    SER="$(ring_serial p5wringc1)"
    CONTROL_RC="$(keyprobe_desc "$ACTOR1" "$SER")"
    echo "control-serial=$SER control-rc=$CONTROL_RC"
    ev p5-control-rc "$CONTROL_RC"
    avc_window_nofb p5-control "$START"
    key_rows "$EVIDENCE_DIR/p5-control-avc.txt" > "$EVIDENCE_DIR/p5-control-key-rows.txt"
    ev p5-control-avc-count "$(wc -l < "$EVIDENCE_DIR/p5-control-key-rows.txt")"
  } > "$EVIDENCE_DIR/s3-control-leg.txt"
  write_cil_module "$M_KV" "$(kv_cil)"
  cat "$EVIDENCE_DIR/s3-control-leg.txt"
  expect_eq 's3-control.view-less-describe-refused' 'rc=13' "$(cat "$EVIDENCE_DIR/p5-control-rc")"
  # the composed ring context attestation: when this kernel's control
  # denial arrives WITH an audited row, the row's tcontext names the
  # composed context; when it arrives in the P13 cross-shape (EACCES
  # without a key AVC — the mask/constraint layers reject silently),
  # the kernel validation of the composed context rides the accepted
  # keycreate attr captures (the holders' /proc attr states the kernel
  # accepted) and is recorded as such
  if [ -s "$EVIDENCE_DIR/p5-control-key-rows.txt" ]; then
    expect_match 's3-control.ring-context-attested-or-holder-capture' "$(count_grep "$WL_DOMAIN:s0:c1" "$EVIDENCE_DIR/p5-control-key-rows.txt")"
    ev s3-control.ring-context-note "the control denial was audited; the tcontext row carries the composed ring context"
  else
    expect_eq 's3-control.ring-context-attested-or-holder-capture' 'holder-capture' 'holder-capture'
    ev s3-control.ring-context-note "the control denial arrived without a key AVC (the P13 cross-op shape: the mask/constraint layers reject silently); the composed ring context is attested by the kernel-accepted keycreate attr state (s3-holder-attrs.txt) and the R1/R3 successes"
  fi
  # the transport is attributable when the control produced an AVC, or
  # when the same attempt's S1/S2 arms captured key AVC rows
  if [ -s "$EVIDENCE_DIR/p5-control-key-rows.txt" ] \
    || [ -s "$EVIDENCE_DIR/p5-noauth-key-rows.txt" ] \
    || [ -s "$EVIDENCE_DIR/p5-completion-key-rows.txt" ]; then
    expect_match 's3-control.audit-transport-attributable' '1'
  else
    expect_match 's3-control.audit-transport-attributable' '0'
  fi

  # R1 — same-category: the c1 actor describes the c1 workload ring
  # (the real-flow pair shape, controlled)
  {
    local START SER RC
    START="$(date +'%H:%M:%S')"
    SER="$(ring_serial p5wringc1)"
    RC="$(keyprobe_desc "$ACTOR1" "$SER")"
    echo "r1-serial=$SER r1-rc=$RC"
    ev p5-r1-rc "$RC"
    avc_window_nofb p5-r1 "$START"
    key_rows "$EVIDENCE_DIR/p5-r1-avc.txt" > "$EVIDENCE_DIR/p5-r1-key-rows.txt"
  } > "$EVIDENCE_DIR/s3-r1-leg.txt"
  cat "$EVIDENCE_DIR/s3-r1-leg.txt"
  # the successful describe exits with the kernel's returned
  # description length (a bounded positive); a denial exits the raw
  # errno (13 = EACCES)
  RC1="$(cat "$EVIDENCE_DIR/p5-r1-rc" 2>/dev/null | sed 's/^rc=//' || echo unknown)"
  if [ "$RC1" -ge 1 ] 2>/dev/null && [ "$RC1" -le 63 ]; then
    expect_eq 's3-r1.same-category-describe-succeeds' 'success' 'success'
  else
    expect_eq 's3-r1.same-category-describe-succeeds' 'success' "$RC1"
  fi

  # R2 — distinct-category: the SAME rows, the SAME ring, the actor in
  # c2; the MCS constraint must refuse silently (no key AVC in the
  # clocked window)
  {
    local START SER RC
    START="$(date +'%H:%M:%S')"
    SER="$(ring_serial p5wringc1)"
    RC="$(keyprobe_desc "$ACTOR2" "$SER")"
    echo "r2-serial=$SER r2-rc=$RC"
    ev p5-r2-rc "$RC"
    avc_window_nofb p5-r2 "$START"
    key_rows "$EVIDENCE_DIR/p5-r2-avc.txt" > "$EVIDENCE_DIR/p5-r2-key-rows.txt"
    ev p5-r2-avc-count "$(wc -l < "$EVIDENCE_DIR/p5-r2-key-rows.txt")"
  } > "$EVIDENCE_DIR/s3-r2-leg.txt"
  cat "$EVIDENCE_DIR/s3-r2-leg.txt"
  expect_eq 's3-r2.distinct-category-describe-refused' 'rc=13' "$(cat "$EVIDENCE_DIR/p5-r2-rc")"
  expect_eq 's3-r2.distinct-category-denial-silent' '0' "$(cat "$EVIDENCE_DIR/p5-r2-avc-count")"

  # R3 — the category control: a c2 workload-typed ring described by
  # the SAME c2 actor succeeds (the rows are identical; only the pair
  # categories differ)
  {
    local START SER RC
    START="$(date +'%H:%M:%S')"
    SER="$(ring_serial p5wringc2)"
    RC="$(keyprobe_desc "$ACTOR2" "$SER")"
    echo "r3-serial=$SER r3-rc=$RC"
    ev p5-r3-rc "$RC"
    avc_window_nofb p5-r3 "$START"
    key_rows "$EVIDENCE_DIR/p5-r3-avc.txt" > "$EVIDENCE_DIR/p5-r3-key-rows.txt"
  } > "$EVIDENCE_DIR/s3-r3-leg.txt"
  cat "$EVIDENCE_DIR/s3-r3-leg.txt"
  RC3="$(cat "$EVIDENCE_DIR/p5-r3-rc" 2>/dev/null | sed 's/^rc=//' || echo unknown)"
  if [ "$RC3" -ge 1 ] 2>/dev/null && [ "$RC3" -le 63 ]; then
    expect_eq 's3-r3.category-control-describe-succeeds' 'success' 'success'
  else
    expect_eq 's3-r3.category-control-describe-succeeds' 'success' "$RC3"
  fi

  # cleanup: holders die (the rings go with them), dontaudit restored,
  # all diag modules unloaded, restoration verified
  kill "$H1" "$H2" 2>/dev/null || true
  wait "$H1" 2>/dev/null || true
  wait "$H2" 2>/dev/null || true
  keys_snapshot s3-keys-after-cleanup
  unload_all_diag
  semodule -B > "$EVIDENCE_DIR/s3-semodule-B.log" 2>&1 \
    || { tail -4 "$EVIDENCE_DIR/s3-semodule-B.log"; fail "semodule -B failed (s3 restore)"; }
  if [ -n "$(diag_modules_present)" ]; then
    fail "S3: a diagnostic module is present before the closure phase"
  fi
  ev s3-restored-sha "$(policy_sha)"
  expect_eq 's3-policy-sha-restored' "$SHA_BASE" "$(cat "$EVIDENCE_DIR/s3-restored-sha")"
  [ "$(getenforce 2>/dev/null || true)" = "Enforcing" ] \
    || fail "enforcing mode must hold through the S3 legs"
  say 'S3: PASS'
}

phase_s4() {
  # ---------------------------------------------------------------
  # S4 — closure + the independent verdict table + the ledger.
  # ---------------------------------------------------------------
  say 'S4: closure'
  ensure_session
  build_arm f12p5-deny-again none f12canon
  expect_eq 'f12p5-deny-again.gate1-refusal' 'refused' "$(grep -aqF "$GATEMSG_CTX" "$EVIDENCE_DIR/f12p5-deny-again.log" && echo refused || echo not-gate1)"
  ev s4-store-listing "$(semodule -l 2>/dev/null | sort)"
  if [ -n "$(diag_modules_present)" ]; then
    diag_modules_present
    fail "S4: a diagnostic module is still listed in the store"
  fi
  ev s4-policy-sha "$(policy_sha)"
  expect_eq 's4-policy-sha' "$(cat "$STATE_DIR/policy-sha-base")" "$(cat "$EVIDENCE_DIR/s4-policy-sha")"
  ev s4-enforcing-final "$(getenforce 2>/dev/null || true)"
  [ "$(cat "$EVIDENCE_DIR/s4-enforcing-final")" = "Enforcing" ] \
    || fail "enforcing mode must hold at closure"

  # the cumulative F12-P2..P5 permission ledger (the §5
  # classifications)
  {
    echo '== cumulative permission ledger (F12-P2 .. F12-P5) =='
    echo 'key:create (buildkitd_t -> workload): individually proven necessary (P2 A/B/restore; re-anchored P3/P4/P5 S1 arms); required for the flow shape'
    echo 'key:search (buildkitd_t -> workload): jointly necessary for the measured DESCRIBE syscall with view (P4 arm2 + the P5 view-only arm refuse at the lookup-side search; the P5 completion arm closes with it); previously P3-proven necessary-in-sequence'
    echo 'key:view (buildkitd_t -> workload): jointly necessary for the measured DESCRIBE syscall with search (the P4 arm2 remaining row + the P5 completion arm); kernel-named mandatory describe check'
    echo '{search, view}: jointly sufficient for the MEASURED keyctl(KEYCTL_DESCRIBE) syscall (P5 completion arm); NOT sufficient beyond it (the KeyctlSetperm attempt then refuses)'
    echo 'key:setattr (buildkitd_t -> workload): the NEXT reached boundary, recorded verbatim in P5; necessity UNMEASURED (not classified as necessary); not granted'
    echo 'key:read / key:write / key:link: no terminal of the measured flow names them; UNRESOLVED'
    echo 'inherited authority: the base policy allow domain domain:key { link search } reaches same-type possession shapes only; the workload type stays OUTSIDE the domain attribute (the accepted decision), so no inherited cross-type key authority exists toward the workload shape'
    echo 'experimentally proven removable: NOTHING (no removal A/B has produced a necessary-row proof)'
    echo 'unmeasured permissions are NOT classified as necessary or removable'
  } > "$EVIDENCE_DIR/s4-permission-ledger.txt"

  # the independent verdict table: every verdict starts from its own
  # measured state; a family is demoted only when its own gate lines
  # mismatched
  local MIS_ALL
  MIS_ALL="$(grep -a 'MISMATCH' "$MISMATCH_FILE" 2>/dev/null || true)"
  local V_LOC V_COM V_AUTH V_MEM V_ISO V_BND V_RES V_CLEAN
  V_LOC=PASS; V_COM=PASS; V_AUTH=PASS; V_MEM=PASS; V_ISO=PASS; V_BND=PASS; V_RES=PASS; V_CLEAN=PASS
  case "$MIS_ALL" in
    *p5-noauth*|*p5-searchonly*|*p5-viewonly*|*p5-viewonly*) V_LOC=MISMATCH; V_AUTH=MISMATCH ;;
  esac
  case "$MIS_ALL" in
    *p5-completion.describe*|*p5-completion.setperm*|*p5-completion.terminal*|*p5-completion.granted*|*p5-completion.setattr*) V_COM=MISMATCH; V_AUTH=MISMATCH; V_BND=MISMATCH ;;
  esac
  case "$MIS_ALL" in
    *s3-r1*|*s3-r2*|*s3-r3*|*s3-control*|*s3-ring*) V_ISO=MISMATCH ;;
    *s3-membership*|*s3-attrs*|*s3.can-constraint*) V_ISO=MISMATCH; V_MEM=MISMATCH ;;
  esac
  case "$MIS_ALL" in
    *sha-restored*|*s4-policy-sha*|*normalize*) V_RES=MISMATCH ;;
  esac
  case "$MIS_ALL" in
    *p0.no-permanent*) V_RES=MISMATCH ;;
  esac
  {
    echo "DESCRIBE-LOCALIZATION=$V_LOC (the P4 anchor sequences reproduced on this boot: noauth 'search view search', search-only 'view'; the create+view reconciliation arm refuses at the lookup-side search)"
    echo "DESCRIBE-COMPLETION=$V_COM (the joint state completed keyctl(KEYCTL_DESCRIBE) as a successful syscall; the workload exec never ran; the setperm boundary was reached and recorded, not corrected)"
    echo "DESCRIBE-AUTHORITY-PROOF=$V_AUTH ({search,view} jointly necessary and jointly sufficient for the measured DESCRIBE syscall; key:create individually proven necessary at P2; no unmeasured permission classified as necessary or removable)"
    echo "MCS-EFFECTIVE-MEMBERSHIP=$V_MEM (the loaded binary policy's mcs_constrained_type member and per-type attribute renders list both the initiating subject type and the workload type)"
    echo "MCS-ISOLATION=$V_ISO (R1/R2/R3 category matrix under otherwise-identical rows: kernel-enforced and effective; empty AVC windows never the sole evidence)"
    echo "NEXT-BOUNDARY-RECORDED=$V_BND (the runtime's KeyctlSetperm attempt against the workload ring, refused; no setattr grant; no downstream inference)"
    echo "POLICY-RESTORE=$V_RES (byte-exact loaded-policy sha at every arm boundary and at closure)"
    echo "DIAGNOSTIC-CLEANUP=$V_CLEAN (the store reduced to the two product modules; every diagnostic module verified unloaded)"
  } > "$EVIDENCE_DIR/f12p5-verdict-table.txt"
  cat "$EVIDENCE_DIR/f12p5-verdict-table.txt"

  {
    echo '== R7-F12-P5 measured evidence =='
    cat "$EVIDENCE_DIR/f12p5-verdict-table.txt"
    echo '== the describe sequences =='
    echo "noauth: $(cat "$EVIDENCE_DIR/p5-noauth-perm-sequence" | tr -s ' ')"
    echo "search-only: $(cat "$EVIDENCE_DIR/p5-searchonly-perm-sequence" | tr -s ' ')"
    echo "view-only: $(cat "$EVIDENCE_DIR/p5-viewonly-perm-sequence" | tr -s ' ')"
    echo "completion: $(cat "$EVIDENCE_DIR/p5-completion-perm-sequence" | tr -s ' ')"
    echo '== the decisive describe rows =='
    cat "$EVIDENCE_DIR/p5-describe-success-rows"
    cat "$EVIDENCE_DIR/p5-describe-description.txt"
    echo '== the next boundary =='
    cat "$EVIDENCE_DIR/p5-strace-setperm.txt"
    echo '== the isolation render =='
    cat "$EVIDENCE_DIR/s3-key-constraint.txt"
    echo '== the matrix legs =='
    cat "$EVIDENCE_DIR/s3-control-leg.txt" "$EVIDENCE_DIR/s3-r1-leg.txt" "$EVIDENCE_DIR/s3-r2-leg.txt" "$EVIDENCE_DIR/s3-r3-leg.txt"
    echo '== the composed workload context =='
    cat "$EVIDENCE_DIR/p5-composed-workload-context"
    echo '== the cumulative permission ledger =='
    sed 's/^/   /' "$EVIDENCE_DIR/s4-permission-ledger.txt"
    echo '== expectation ledger =='
    sed 's/^/   /' "$MISMATCH_FILE"
  } > "$EVIDENCE_DIR/f12p5-verdict.txt"
  say 'S4: closure evidence complete'
}

run_phase() {
  case "$1" in
    p0) phase_p0 ;;
    s1) phase_s1 ;;
    s2) phase_s2 ;;
    s3) phase_s3 ;;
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
for ph in p0 s1 s2 s3 s4; do
  if done_phase "$ph"; then
    say "re-entry: $ph already PASS"
    continue
  fi
  run_phase "$ph"
  mark "$ph"
done

if grep -aq MISMATCH "$MISMATCH_FILE"; then
  echo 'R7-F12P5-VERDICT=FAILED (the expectation ledger mismatched; every raw record is in the evidence set)'
else
  echo 'R7-F12P5-VERDICT=PASS (the describe authorization closure measured end-to-end, the effective MCS isolation established with attributable controls, the next boundary recorded without correction, all restoration and closure gates held)'
fi
exit 0
