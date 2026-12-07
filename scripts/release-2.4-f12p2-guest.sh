#!/bin/bash
# release-2.4-f12p2-guest.sh — R7-F12-P2: the container-init keycreate
# denial localization on the enforcing Tumbleweed VM, through the real
# production wrapper inside the accepted candidate RPM.
#
# NOT a promotion round: every module load here is a separately
# removable diagnostic module, verified unloaded with byte-exact
# policy-sha restoration before closure. NO permanent TE/CIL change,
# NO RPM change, NO production wrapper change, NO runc mechanics
# change, NO additional UID/GID capability grant, NO permissive domain,
# NO Release-GO UAT.
#
# The measured object is the P1 terminal
#   container init: write fsmount:fscontext:proc/self/attr/keycreate:
#   permission denied
# with the single-cause discipline: the exact refusing check, its
# correct subject/target owner, one diagnostic change, A/B/restore.
#
# Phase p0 — candidate and provisioning preflight (the accepted
#   promoted .pp digest, enforcing host, the two product modules,
#   loaded-policy sha) PLUS the P2 identity set: the running guest
#   kernel (uname), the installed pinned runtime binary (sha256, size,
#   mode, the Go buildinfo module set including the SELinux library),
#   the wrapper binary's buildinfo, and the embedded runc version.
# Phase s1 — the w5-state reproduction WITHOUT any policy change: the
#   carrier + the minimal-variant state is reconstituted exactly, the
#   exec-introspection fixture build reproduces the original terminal,
#   and the live evidence is captured in the same window: an strace
#   attach on the production chain (execve/write/key-syscall surface,
#   fd paths resolved, write payloads sized), a subject sampler reading
#   /proc/<pid>/attr for every live runtime process, the sesearch
#   key-class sweep of the loaded state, and the dontaudit-ON AVC
#   window (expected empty; recorded).
# Phase s2 — the audit recovery: with enforcing preserved, dontaudit
#   rules are suppressed in the module store (semodule -DB; a
#   recomposition whose sha change is recorded), the w5 build is rerun,
#   and the recorded AVC row names the exact subject, target, class and
#   permission of the refusing check; the journal kernel ring is
#   captured as a second transport. dontaudit is restored (semodule
#   -B), the sha is verified byte-exact, and one deny-again arm is
#   measured with dontaudit back in place (terminal present, AVC
#   absent — proving the suppression, not the denial, was the P1
#   transport loss).
# Phase s3 — the single-cause diagnostic validation: from the s2 AVC
#   row the exact refusing permission and its correct owner are
#   derived; ONE separately removable diagnostic module grants exactly
#   that row to the proven subject/target; the w5 build is rerun (the
#   original terminal must disappear; the next reached boundary is
#   recorded verbatim without granting anything further); the module
#   is removed and the original refusal is reproduced with the loaded
#   sha back at the p0 base.
# Phase s4 — closure: every diagnostic module verified unloaded, the
#   store reduced to the two product modules, the loaded-policy sha
#   byte-exactly equal to the p0 entry sha, and the composed verdict
#   table. R7-F12P2-VERDICT=PASS only when every arm's measured state
#   matches its recorded expectation; every mismatch line names the
#   arm, the expectation and the measurement.

set -Eeuo pipefail
trap 'printf "[release-2.4-f12p2] ERR rc=%d line=%d cmd=%s\n" "$?" "$LINENO" "${BASH_COMMAND:-?}" >&2' ERR

PREFIX='[release-2.4-f12p2]'
say()  { printf '%s %s\n' "$PREFIX" "$*"; }
fail() { printf '%s FAILED: %s\n' "$PREFIX" "$*" >&2; exit 1; }
ev()   { printf '%s\n' "$2" > "$EVIDENCE_DIR/$1"; }

: "${R7_ARTIFACT:?R7_ARTIFACT required}"
: "${R7_ARTIFACT_SHA256:?R7_ARTIFACT_SHA256 required}"
: "${F12P2_EXPECTED_PP_SHA256:?F12P2_EXPECTED_PP_SHA256 required (the accepted promoted .pp digest)}"
: "${R7_EVIDENCE_DIR:?R7_EVIDENCE_DIR required}"
RPM="$R7_ARTIFACT"
EVIDENCE_DIR="$R7_EVIDENCE_DIR"
STATE_DIR=/var/lib/docker-helper-f12p2-state
POLICYPATH=/sys/fs/selinux/policy
CONSTRAINT_MODULE=docker-helper-fifo-rw-constraint
MAIN_UNIT=docker-helper.service
WL_DOMAIN=docker_helper_builder_workload_t
PRINCIPAL="${SUDO_USER:-}"
PRINCIPAL_HOME="$(getent passwd "$PRINCIPAL" 2>/dev/null | cut -d: -f6)"
WS="$PRINCIPAL_HOME/r7-f12p2-ws"
SHIP_PP=/usr/share/selinux/docker_helper.pp
GATEMSG_CTX='the workload context validation refused the run'
GATEMSG_MISSING='the loaded policy does not carry the shipped fifo_file read/write isolation constraint'
WRAP=/usr/libexec/docker-helper/buildkit/buildkit-runc
PINNED_RUNTIME=/usr/libexec/docker-helper/buildkit/runtime/buildkit-runc
# the P1 decomposition module identity, reconstituted byte-identically
# (the w5 state is the accepted cap module + the carrier + the minimal
# variant)
M_CAP=docker_helper_diag_mnb41_cap
CARRIER=docker_helper_diag_f12p1_carrier
V_MIN=docker_helper_diag_f12p1_v_min
# this round's single-cause diagnostic module (one allow row, derived
# live from the s2 AVC row; separately removable)
M_KC=docker_helper_diag_f12p2_kc
KEYCREATE_TERMINAL='write fsmount:fscontext:proc/self/attr/keycreate'
BUILDER_UNIT=docker-helper-builder.service

mkdir -p "$EVIDENCE_DIR" "$STATE_DIR"
MISMATCH_FILE="$EVIDENCE_DIR/expectation-mismatches.txt"
: > "$MISMATCH_FILE"
PHASE_FILE="$STATE_DIR/phase-done"
mark() { mkdir -p "$STATE_DIR"; printf '%s\n' "$1" >> "$PHASE_FILE"; }
done_phase() { [ -f "$PHASE_FILE" ] && grep -qx "$1" "$PHASE_FILE"; }

diag_modules_present() {
  semodule -l 2>/dev/null | grep -aE 'diag|f12p1|f12p2|mnb4[01]|probe' || true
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
# the single-cause row: computed in s3 from the s2 AVC evidence
kc_cil() { printf '%s\n' "$KC_CIL"; }

capture_state() {
  local label="$1"
  ev "$label-loaded-sha" "$(policy_sha)"
  ev "$label-store-listing" "$(semodule -l 2>/dev/null || true)"
  sesearch --allow -t "$WL_DOMAIN" > "$EVIDENCE_DIR/$label-allow-t-workload.txt" 2>&1 || true
  sesearch --allow -s "$WL_DOMAIN" > "$EVIDENCE_DIR/$label-allow-s-workload.txt" 2>&1 || true
  sesearch --allow -c key > "$EVIDENCE_DIR/$label-allow-c-key.txt" 2>&1 || true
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
  # introspection attempt; the terminal before it is the measured
  # object of this round
  mkdir -p "$1"
  printf 'FROM alpine:3.24\nRUN echo f12p2-stamp-%s\nRUN echo f12p1-uid=$(id -u); echo f12p1-gid=$(id -g); echo f12p1-ctx=$(cat /proc/self/attr/current 2>/dev/null || echo cat-failed)\n' "$3" > "$1/Dockerfile"
  ev "$4-fixture" "kind=exec stamp=$3"
}

# one production BUILD arm through the real chain. $1 = arm name;
# $2 = strace target selector (both|none). A build refusal IS a
# legitimate measurement: the arm never tips set -e.
build_arm() {
  local ARM="$1" TRACE="$2"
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
  write_fixture "$ctx" exec "$STAMP" "$ARM"
  chown -R "$PRINCIPAL:$PRINCIPAL" "$WS"
  OUT="$(docker-helper build "$ctx" --dockerfile Dockerfile --image "f12p2-$ARM-$STAMP:1" 2>&1)"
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
    || { tail -4 "$EVIDENCE_DIR/p0-strace.log" 2>/dev/null; fail "strace is required for the live boundary evidence"; }
  getenforce 2>/dev/null | grep -qx 'Enforcing' \
    || fail "the F12P2 proof requires an enforcing SELinux host"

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
  [ "$(cat "$EVIDENCE_DIR/p0-pp-sha")" = "$F12P2_EXPECTED_PP_SHA256" ] \
    || fail "the installed docker_helper.pp is not the accepted promoted digest"

  ensure_services_active
  semodule -l | grep -q '^docker_helper' \
    || fail "the docker_helper product module must be loaded"
  semodule -l | grep -q "^$CONSTRAINT_MODULE" \
    || fail "the shipped fifo_file constraint module must be loaded"
  if [ -n "$(diag_modules_present)" ]; then
    diag_modules_present
    fail "the p0 store inventories a diagnostic module before the phase starts"
  fi
  ev p0-policy-sha "$(policy_sha)"
  printf '%s\n' "$(policy_sha)" > "$STATE_DIR/policy-sha-base"

  # ---- the P2 identity set ------------------------------------------------
  {
    uname -a
    printf 'kernel.release=%s\n' "$(uname -r)"
    printf 'selinux.policyvers=%s\n' "$(cat /sys/fs/selinux/policyvers 2>/dev/null || echo n/a)"
  } > "$EVIDENCE_DIR/p0-kernel-identity.txt"
  {
    sha256sum "$PINNED_RUNTIME" "$WRAP" /usr/bin/docker-helper 2>/dev/null
    stat -c 'name=%n size=%s mode=%a' "$PINNED_RUNTIME" "$WRAP" 2>/dev/null
  } > "$EVIDENCE_DIR/p0-runtime-digests.txt"
  # the Go buildinfo blob is plain text in the binary; the module set
  # names the SELinux library implementation and its version
  for b in "$PINNED_RUNTIME" "$WRAP"; do
    {
      echo "== $b =="
      echo '-- Go buildinfo module set (strings -a on the binary; grep -a fallback) --'
      if command -v strings >/dev/null 2>&1; then
        { strings -a "$b" 2>/dev/null | { grep -aE $'^(go|path|mod|dep|build)\t' || true; } | head -60; } || true
      else
        { grep -aoE '(go|path|mod|dep|build)\t[^\t\n]{1,80}' "$b" 2>/dev/null || true; } | head -60
      fi
      echo '-- the embedded runc version --'
      if command -v strings >/dev/null 2>&1; then
        { strings -a "$b" 2>/dev/null | { grep -am2 -aE 'runc version [0-9]' || true; }; } || true
      else
        { grep -am2 -aoE 'runc version [0-9.]+' "$b" 2>/dev/null || true; }
      fi
    } > "$EVIDENCE_DIR/p0-buildinfo-$(printf '%s' "$b" | tr '/' '_').txt"
  done
  cat "$EVIDENCE_DIR/p0-kernel-identity.txt"
  cat "$EVIDENCE_DIR/p0-runtime-digests.txt"
  for b in "$PINNED_RUNTIME" "$WRAP"; do
    cat "$EVIDENCE_DIR/p0-buildinfo-$(printf '%s' "$b" | tr '/' '_').txt"
  done
  capture_state p0-entry
  say 'P0: PASS'
}

phase_s1() {
  # ---------------------------------------------------------------
  # S1 — the w5 state, reproduced with live boundary evidence, no
  # policy change.
  # ---------------------------------------------------------------
  say 'S1: w5 reproduction + the live keycreate boundary trace'
  ensure_session
  write_cil_module "$M_CAP" "$(mcap_cil)"
  write_cil_module "$CARRIER" "$(carrier_cil)"
  write_cil_module "$V_MIN" "$(vmin_cil)"
  capture_state s1-w5-state
  # the composition invariant: in the w5 state record whether any
  # loaded allow row grants the key class toward the workload subject
  NKEYROWS="$( { grep -a '^allow' "$EVIDENCE_DIR/s1-w5-state-allow-c-key.txt" || true; } \
    | { grep -ac "$WL_DOMAIN" || true; })"
  [ "$NKEYROWS" != "0" ] \
    && ev s1-key-create-workload-note "loaded allow rows naming key toward the workload type: $NKEYROWS (rows kept in allow-c-key capture; the s2 AVC remains the attribution authority)" \
    || ev s1-key-create-workload-note "NO loaded allow row grants the key class toward the workload type (recorded)"
  ev s1-keycreate-terminal-substr "$KEYCREATE_TERMINAL"

  build_arm w5-repro both
  expect_match 'w5-repro.original-terminal-reproduced' "$(count_grep "$KEYCREATE_TERMINAL" "$EVIDENCE_DIR/w5-repro.log")"
  expect_eq 'w5-repro.build-refused-post-admission' 'nonzero' "$(arm_rc_zero w5-repro)"
  ev s1-avc-rows-dontaudit-on "$(count_grep keycreate "$EVIDENCE_DIR/w5-repro-avc.txt")"
  # the exact kernel-facing boundary questions, answered from the
  # captured syscall stream: the failing write, its payload (the
  # requested key creation context), and whether the final workload
  # exec happened after it
  WFAIL="$({ grep -a '= -1 ' "$EVIDENCE_DIR/w5-repro-strace-daemon.txt" "$EVIDENCE_DIR/w5-repro-strace-builder.txt" 2>/dev/null || true; } \
    | { grep -a keycreate || true; } | tail -2)"
  ev s1-strace-failing-write "${WFAIL:-none}"
  ev s1-requested-keycontext "$({ grep -a 'attr/keycreate' "$EVIDENCE_DIR/w5-repro-strace-daemon.txt" "$EVIDENCE_DIR/w5-repro-strace-builder.txt" 2>/dev/null || true; } | { grep -aoE '"system_u:[^"]*"' || true; } | tail -1)"
  ev s1-workload-exec-followed "$({ grep -a 'execve' "$EVIDENCE_DIR/w5-repro-strace-builder.txt" 2>/dev/null || true; } | { grep -a 'bin/sh\|apk\|alpine' || true; } | tail -2)"
  {
    echo '== strace daemon: the key/exec/write surface with fd paths =='
    { grep -aE 'execve|keycreate|keyctl|add_key|request_key' "$EVIDENCE_DIR/w5-repro-strace-daemon.txt" 2>/dev/null || true; } | tail -120
    echo '== strace builder: the same surface =='
    { grep -aE 'execve|keycreate|keyctl|add_key|request_key' "$EVIDENCE_DIR/w5-repro-strace-builder.txt" 2>/dev/null || true; } | tail -120
    echo '== failed syscalls naming keycreate =='
    { grep -a '= -1 ' "$EVIDENCE_DIR/w5-repro-strace-daemon.txt" "$EVIDENCE_DIR/w5-repro-strace-builder.txt" 2>/dev/null || true; } \
      | { grep -a keycreate || true; }
    echo '== subject sampler rows =='
    cat "$EVIDENCE_DIR/w5-repro-subject-sampler.txt"
  } > "$EVIDENCE_DIR/s1-live-boundary.txt"

  for m in "$V_MIN" "$CARRIER" "$M_CAP"; do unload_verified "$m"; done
  if [ -n "$(diag_modules_present)" ]; then
    diag_modules_present
    fail "S1: a diagnostic module survived the reproduction"
  fi
  ev s1-restored-sha "$(policy_sha)"
  expect_eq 's1-policy-sha-restored' "$(cat "$STATE_DIR/policy-sha-base")" "$(cat "$EVIDENCE_DIR/s1-restored-sha")"
  say 'S1: PASS'
}

phase_s2() {
  # ---------------------------------------------------------------
  # S2 — the audit recovery: dontaudit suppressed (enforcing
  # preserved), the exact denying check recorded from the kernel,
  # dontaudit restored byte-exact, deny-again measured.
  # ---------------------------------------------------------------
  say 'S2: dontaudit-off audit recovery + restore + deny-again'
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
    ev s2-dontaudit-note "the -DB recomposition left the binary policy identical (no dontaudit rules take effect in the loaded composition)"
  else
    ev s2-dontaudit-note "the -DB recomposition changed the binary policy (dontaudit rules suppressed; sha recorded)"
  fi
  write_cil_module "$M_CAP" "$(mcap_cil)"
  write_cil_module "$CARRIER" "$(carrier_cil)"
  write_cil_module "$V_MIN" "$(vmin_cil)"

  # the audit transport state: the kernel-side consumers and their
  # rules, captured BEFORE the denial window so a later absence is
  # attributable to the record's existence, not to a broken transport
  {
    echo '== auditctl rules =='
    { auditctl -l 2>&1 || true; }
    echo '== auditctl status =='
    { auditctl -s 2>&1 || true; }
    echo '== ausearch over the whole boot: every avc row count =='
    { ausearch -m avc -ts boot 2>/dev/null || true; } | { grep -ac denied || true; }
    echo '== the latest audit.log avc rows (raw file, not the query tool) =='
    { tail -c 200000 /var/log/audit/audit.log 2>/dev/null || true; } | { grep -a 'avc: *denied' || true; } | tail -5
    echo '== dmesg kernel ring avc rows =='
    { dmesg 2>/dev/null || true; } | { grep -a 'avc:' || true; } | tail -5
    echo '== the kernel audit parameter =='
    { cat /proc/cmdline 2>/dev/null || true; }
    { cat /proc/sys/kernel/auditd_runinterval 2>/dev/null || true; }
  } > "$EVIDENCE_DIR/s2-audit-transport-state.txt"
  TRCOUNT="$( { ausearch -m avc -ts boot 2>/dev/null || true; } | { grep -ac denied || true; })"
  ev s2-audit-transport-alive "$TRCOUNT (denied AVC rows retrievable over the whole boot)"
  sed -n '1,12p' "$EVIDENCE_DIR/s2-audit-transport-state.txt"

  build_arm w5-noDA none
  {
    echo '== ausearch window (anchored + recent fallback) =='
    cat "$EVIDENCE_DIR/w5-noDA-avc.txt"
    echo '== journal kernel avc rows =='
    { journalctl -kq --since '-5min' 2>/dev/null || true; } | { grep -a 'avc' || true; } | tail -20
    echo '== raw audit.log tail within this window =='
    { tail -c 50000 /var/log/audit/audit.log 2>/dev/null || true; } | { grep -a 'avc: *denied' || true; } | tail -10
  } > "$EVIDENCE_DIR/s2-audit-capture.txt"
  KCROW="$(grep -ahE 'avc: +denied' "$EVIDENCE_DIR/s2-audit-capture.txt" 2>/dev/null \
    | grep -aE 'tclass=key|keycreate' | tail -1 || true)"
  ev s2-avc-keycreate-row "${KCROW:-none}"
  if [ -n "$KCROW" ]; then
    SCT="$(sed -n 's/.* scontext=\([^ ]*\) .*/\1/p' <<<"$KCROW")"
    TCT="$(sed -n 's/.* tcontext=\([^ ]*\) .*/\1/p' <<<"$KCROW")"
    TCLASS="$(sed -n 's/.* tclass=\([^ ]*\).*/\1/p' <<<"$KCROW")"
    STYPE="$( { printf '%s\n' "$SCT"; } | awk -F: '{print $3}')"
    TTYP="$( { printf '%s\n' "$TCT"; } | awk -F: '{print $3}')"
    { echo "scontext=$SCT tcontext=$TCT tclass=$TCLASS";
      echo "subject-type=$STYPE target-type=$TTYP";
      echo "avc-row=$KCROW"; } > "$EVIDENCE_DIR/s2-avc-parsed.txt"
    ev s2-avc-subject-type "$STYPE"
    ev s2-avc-target-type "$TTYP"
    ev s2-audit-outcome "the kernel audited the denial: the row names the exact subject, target, class and permission"
    cat "$EVIDENCE_DIR/s2-avc-parsed.txt"
  else
    # the kernel produced no AVC for the strace-observed EACCES even
    # with module dontaudit rules suppressed; the audit transport is
    # proven independently (the boot-time avc rows); the round proceeds
    # to the named investigation hypotheses under the single-cause
    # discipline, and the subject/context questions are answered from
    # the strace window and the loaded sesearch evidence
    ev s2-audit-outcome "no AVC record exists for the strace-observed EACCES even with module dontaudit rules suppressed; the transport state capture above decides whether the absence is a suppression, a transport property or a non-SELinux refusal"
    ev s2-avc-subject-type "not-provided-by-the-kernel (no AVC record exists)"
    ev s2-avc-target-type "not-provided-by-the-kernel (no AVC record exists)"
  fi

  # dontaudit back; the sha must be byte-exact again
  for m in "$V_MIN" "$CARRIER" "$M_CAP"; do unload_verified "$m"; done
  semodule -B > "$EVIDENCE_DIR/s2-semodule-B.log" 2>&1 \
    || { tail -4 "$EVIDENCE_DIR/s2-semodule-B.log"; fail "semodule -B failed"; }
  ev s2-restored-sha "$(policy_sha)"
  expect_eq 's2-policy-sha-restored' "$SHA_BASE" "$(cat "$EVIDENCE_DIR/s2-restored-sha")"
  [ "$(getenforce 2>/dev/null || true)" = "Enforcing" ] \
    || fail "enforcing mode must hold through the dontaudit cycle"

  # deny-again with dontaudit restored: the terminal is present, the
  # AVC is absent — the suppression was the transport loss
  write_cil_module "$M_CAP" "$(mcap_cil)"
  write_cil_module "$CARRIER" "$(carrier_cil)"
  write_cil_module "$V_MIN" "$(vmin_cil)"
  build_arm w5-deny-again none
  expect_match 'w5-deny-again.original-terminal-present' "$(count_grep "$KEYCREATE_TERMINAL" "$EVIDENCE_DIR/w5-deny-again.log")"
  expect_eq 'w5-deny-again.avc-absent-with-dontaudit' '0' "$(count_grep keycreate "$EVIDENCE_DIR/w5-deny-again-avc.txt")"
  for m in "$V_MIN" "$CARRIER" "$M_CAP"; do unload_verified "$m"; done
  ev s2-restored-sha-post-deny-again "$(policy_sha)"
  expect_eq 's2-policy-sha-restored-post-deny-again' "$SHA_BASE" "$(cat "$EVIDENCE_DIR/s2-restored-sha-post-deny-again")"
  say 'S2: PASS'
}

phase_s3() {
  # ---------------------------------------------------------------
  # S3 — the single-cause diagnostic validation over the two named
  # SELinux hypotheses. When the kernel audited the denial (s2), the
  # exact row is derived from the recorded AVC. When no AVC exists,
  # the process:setkeycreate hypothesis is exonerated from the loaded
  # sesearch evidence (the self row IS present in the failing state),
  # and the key-create hypothesis is probed with exactly one row named
  # by the accepted scaffold's own proven rows, narrowed to the single
  # permission the failing write's payload needs: the subject is the
  # evidence-supported build-side domain, the target is the requested
  # key context. Each grant is one separately removable module; the
  # removal restores the refusal; nothing is granted beyond the row.
  # ---------------------------------------------------------------
  say 'S3: single-cause diagnostic validation (A: grant -> record; B: remove -> refusal back)'
  ensure_session
  local STYPE TCLASS= DERIVED=direct
  STYPE="$(cat "$EVIDENCE_DIR/s2-avc-subject-type")"
  if [ -f "$EVIDENCE_DIR/s2-avc-parsed.txt" ]; then
    TCLASS="$(sed -n 's/^tclass=//p' "$EVIDENCE_DIR/s2-avc-parsed.txt")"
  fi
  if [ -n "$TCLASS" ]; then
    case "$TCLASS" in
      process)
        # the refusing check is setkeycreate on the current subject
        KC_CIL="(allow $STYPE self (process (setkeycreate)))"
        ;;
      key)
        # the refusing check is key create toward the requested key context
        KC_CIL="(allow $STYPE $WL_DOMAIN (key (create)))"
        ;;
      *)
        ev s3-non-selinux-cause "tclass=$TCLASS is not process/key; publish the actual cause (see the strace and s2 captures)"
        fail "the refusing check is not an SELinux process/key check (tclass=$TCLASS)"
        ;;
    esac
  else
    DERIVED=hypothesis-B
    # hypothesis A (process:setkeycreate on the current subject) is
    # exonerated by the loaded policy itself: the row exists in the
    # FAILING state, so the write cannot be refused for its absence
    {
      echo '== the failing state process:setkeycreate rows =='
      grep -a 'buildkitd' "$EVIDENCE_DIR/s1-w5-state-allow-c-process-setkeycreate.txt" 2>/dev/null
    } > "$EVIDENCE_DIR/s3-hypothesis-A-exoneration.txt"
    if ! grep -aq 'setkeycreate' "$EVIDENCE_DIR/s3-hypothesis-A-exoneration.txt"; then
      fail "hypothesis A is not exonerable: the self setkeycreate row is absent in the failing state"
    fi
    # hypothesis B (key create toward the requested key security
    # context): exactly the row the accepted scaffold names for this
    # subject/target pair, narrowed to the single permission
    KC_CIL="(allow docker_helper_buildkitd_t $WL_DOMAIN (key (create)))"
  fi
  { printf 'derived=%s\n' "$DERIVED";
    printf 'scontext-type=%s tclass=%s\n' "$STYPE" "${TCLASS:-key (no audit record; hypothesis-B probe)}";
    printf 'rule=%s\n' "$KC_CIL"; } > "$EVIDENCE_DIR/s3-derived-rule.txt"
  write_cil_module "$M_CAP" "$(mcap_cil)"
  write_cil_module "$CARRIER" "$(carrier_cil)"
  write_cil_module "$V_MIN" "$(vmin_cil)"
  # the w5 state WITHOUT the single-cause row: the sha the B arm must
  # return to after the module removal (the p0 base is the closure
  # gate, checked after the full unload)
  ev s3-w5-state-sha "$(policy_sha)"
  write_cil_module "$M_KC" "$(kc_cil)"
  capture_state s3-with-kc

  # A — with the exact refusal granted: the original terminal must
  # disappear; the next reached boundary is recorded verbatim without
  # granting anything further
  build_arm w5-grant both
  expect_eq 'w5-grant.original-terminal-gone' '0' "$(count_grep "$KEYCREATE_TERMINAL" "$EVIDENCE_DIR/w5-grant.log")"
  ev w5-grant-next-boundary "$({ grep -aE 'ERROR|error during|failed to solve|f12p1-ctx=' "$EVIDENCE_DIR/w5-grant.log" 2>/dev/null || true; } | tail -3)"

  # B — the module removed: the original refusal must come back, with
  # the loaded sha back at the p0 base
  unload_verified "$M_KC"
  ev s3-removed-sha "$(policy_sha)"
  expect_eq 's3-removed-policy-sha' "$(cat "$EVIDENCE_DIR/s3-w5-state-sha")" "$(cat "$EVIDENCE_DIR/s3-removed-sha")"
  build_arm w5-grant-removed none
  expect_match 'w5-grant-removed.original-refusal-reproduced' "$(count_grep "$KEYCREATE_TERMINAL" "$EVIDENCE_DIR/w5-grant-removed.log")"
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
  # S4 — closure + verdict.
  # ---------------------------------------------------------------
  say 'S4: closure (store, sha, verdict)'
  ensure_session
  ev s4-store-listing "$(semodule -l 2>/dev/null | sort)"
  if [ -n "$(diag_modules_present)" ]; then
    diag_modules_present
    fail "S4: a diagnostic module is still listed in the store"
  fi
  ev s4-policy-sha "$(policy_sha)"
  expect_eq 's4-policy-sha' "$(cat "$STATE_DIR/policy-sha-base")" "$(cat "$EVIDENCE_DIR/s4-policy-sha")"

  {
    echo '== R7-F12-P2 measured arms =='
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
  } > "$EVIDENCE_DIR/f12p2-verdict.txt"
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
  echo 'R7-F12P2-VERDICT=FAILED (the expectation ledger mismatched; every raw log, strace capture and AVC row is in the evidence set)'
else
  echo 'R7-F12P2-VERDICT=PASS (the exact refusal is localized, single-cause validated A/B/restore, all restoration and closure gates held)'
fi
exit 0
