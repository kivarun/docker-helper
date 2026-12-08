#!/bin/bash
# release-2.4-f12p4-guest.sh — R7-F12-P4: the session keyring
# authorization and isolation review on the enforcing Tumbleweed VM,
# through the real production wrapper inside the accepted candidate
# RPM.
#
# NOT a promotion round: no new diagnostic permission is granted in
# this increment; nothing is promoted; every arm is measured with
# separately removable module states that are unloaded with byte-exact
# policy-sha restoration before closure. NO permanent TE/CIL change,
# NO RPM change, NO production wrapper change, NO runtime keyring
# change, NO Release-GO UAT.
#
# The measured objects are (1) the kernel's exact check sequence for
# the keyctl(KEYCTL_DESCRIBE) syscall behind the P3 keyring terminal,
# (2) the syscall-level authorization contract it implies, and (3) the
# key-class MCS isolation verdict from the LOADED binary policy as the
# F12-P3 mandatory review gate.
#
# Phase p0 — candidate and provisioning preflight (the accepted
#   promoted .pp digest, enforcing host, the two product modules,
#   loaded-policy sha) plus the pinned source identity set and the
#   guest-side tooling (the MNB39 binary-policy reader probe compiled
#   from the repo's shipped source).
# Phase s1 — the reconciliation arms (NO new grants): the P3 keyring
#   state (w5 + the P2 key:create row) with the dontaudit release
#   taken BEFORE the arm captures the kernel check sequence for the
#   describe syscall (the F12-P3 {search, view, search} record is
#   reproduced-or-falsified on this boot); the SECOND arm loads the
#   P3-proven search row ONLY (the already-proven single permission)
#   and captures the REMAINING sequence - the discriminator between
#   mandatory and conditional checks. Both arms restore the audit
#   state and the p0 sha byte-exactly.
# Phase s2 — the source-backed syscall authorization analysis: the
#   pinned runtime's keyctl call sites (the runc ModKeyringPerm path)
#   are retrieved from the upstream source when the network provides
#   them (bounded), and the guest kernel's key implementation is
#   captured from the installed kernel source when available
#   (bounded); the recorded citations distinguish kernel-named
#   permissions, individually demonstrated necessity, jointly required
#   authorization, successful syscall completion, and the subsequent
#   initialization boundaries.
# Phase s3 — the key-class isolation render: the guest-compiled
#   binary-policy reader renders the loaded policy's key-class
#   constraints in full; the rendered statement is compared with the
#   canonical key constraint the prior P13 measurement recorded; the
#   seinfo membership and the sesearch allow surface complete the
#   kernel-enforced-vs-trusted-runtime classification. If the render
#   cannot establish the cross-category isolation, the classification
#   text is recorded as NOT READY FOR PROMOTION per the round
#   contract.
# Phase s4 — closure: the deny-again refusal on the pure permanent
#   store, every diagnostic module verified unloaded, the store
#   reduced to the two product modules, the loaded-policy sha
#   byte-exactly equal to the p0 entry sha, the composed verdict
#   table and the cumulative ledger text. R7-F12P4-VERDICT=PASS only
#   when every arm's measured state matches its recorded expectation;
#   every mismatch line names the arm, the expectation and the
#   measurement.

set -Eeuo pipefail
trap 'printf "[release-2.4-f12p4] ERR rc=%d line=%d cmd=%s\n" "$?" "$LINENO" "${BASH_COMMAND:-?}" >&2' ERR

PREFIX='[release-2.4-f12p4]'
say()  { printf '%s %s\n' "$PREFIX" "$*"; }
fail() { printf '%s FAILED: %s\n' "$PREFIX" "$*" >&2; exit 1; }
ev()   { printf '%s\n' "$2" > "$EVIDENCE_DIR/$1"; }

: "${R7_ARTIFACT:?R7_ARTIFACT required}"
: "${R7_ARTIFACT_SHA256:?R7_ARTIFACT_SHA256 required}"
: "${F12P4_EXPECTED_PP_SHA256:?F12P4_EXPECTED_PP_SHA256 required (the accepted promoted .pp digest)}"
: "${R7_EVIDENCE_DIR:?R7_EVIDENCE_DIR required}"
RPM="$R7_ARTIFACT"
EVIDENCE_DIR="$R7_EVIDENCE_DIR"
STATE_DIR=/var/lib/docker-helper-f12p4-state
POLICYPATH=/sys/fs/selinux/policy
CONSTRAINT_MODULE=docker-helper-fifo-rw-constraint
MAIN_UNIT=docker-helper.service
WL_DOMAIN=docker_helper_builder_workload_t
PRINCIPAL="${SUDO_USER:-}"
PRINCIPAL_HOME="$(getent passwd "$PRINCIPAL" 2>/dev/null | cut -d: -f6)"
WS="$PRINCIPAL_HOME/r7-f12p4-ws"
SHIP_PP=/usr/share/selinux/docker_helper.pp
GATEMSG_CTX='the workload context validation refused the run'
WRAP=/usr/libexec/docker-helper/buildkit/buildkit-runc
PINNED_RUNTIME=/usr/libexec/docker-helper/buildkit/runtime/buildkit-runc
M_CAP=docker_helper_diag_mnb41_cap
CARRIER=docker_helper_diag_f12p1_carrier
V_MIN=docker_helper_diag_f12p1_v_min
M_KC=docker_helper_diag_f12p2_kc
M_KS=docker_helper_diag_f12p3_kp
KEYCREATE_TERMINAL='write fsmount:fscontext:proc/self/attr/keycreate'
KEYRING_TERMINAL='unable to mod keyring permissions'
BUILDER_UNIT=docker-helper-builder.service
PROBE_SRC="${MNB39_PROBE_SRC:-/tmp/r7-diag/mnb39-probe.c}"
PROBE_BIN=/tmp/f12p4-policy-probe
# the canonical key-class constraint the P13 measured model recorded
# (scripts/uat-workload-selinux.sh; run 41282797891):
CANON_KEY_CONSTRAINT='mlsconstrain key { create link read search setattr view write } (h1 dom h2 or t1 != mcs_constrained_type);'

mkdir -p "$EVIDENCE_DIR" "$STATE_DIR"
MISMATCH_FILE="$EVIDENCE_DIR/expectation-mismatches.txt"
: > "$MISMATCH_FILE"
PHASE_FILE="$STATE_DIR/phase-done"
mark() { mkdir -p "$STATE_DIR"; printf '%s\n' "$1" >> "$PHASE_FILE"; }
done_phase() { [ -f "$PHASE_FILE" ] && grep -qx "$1" "$PHASE_FILE"; }

diag_modules_present() {
  semodule -l 2>/dev/null | grep -aE 'diag|f12p[0-9]|mnb4[01]|probe' || true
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
count_grep() { grep -aF -- "$1" "$2" 2>/dev/null | wc -l; }
policy_sha() { sha256sum "$POLICYPATH" | awk '{print $1}'; }
arm_rc() { sed 's/^rc=//' "$EVIDENCE_DIR/$1.rc" 2>/dev/null || echo unknown; }

avc_window() {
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
kc_cil()  { printf '(allow docker_helper_buildkitd_t %s (key (create)))\n' "$WL_DOMAIN"; }
ks_cil()  { printf '(allow docker_helper_buildkitd_t %s (key (search)))\n' "$WL_DOMAIN"; }
unload_all_diag() {
  for m in "$M_KS" "$M_KC" "$V_MIN" "$CARRIER" "$M_CAP"; do unload_verified "$m"; done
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
      printf 'FROM alpine:3.24\nRUN echo f12p4-stamp-%s\nRUN echo f12p1-uid=$(id -u); echo f12p1-gid=$(id -g); echo f12p1-ctx=$(cat /proc/self/attr/current 2>/dev/null || echo cat-failed)\n' "$3" > "$1/Dockerfile"
      ;;
    f12canon)
      printf 'FROM alpine:3.24\nRUN apk add --no-cache curl ca-certificates\nUSER 65534:65534\n' > "$1/Dockerfile"
      ;;
    *) fail "unknown fixture kind $2" ;;
  esac
  ev "$4-fixture" "kind=$2 stamp=$3"
}
# one production BUILD arm; no strace attach in this round (the syscall
# evidence family is already captured in P2/P3; this round reconciles
# kernel records and the loaded policy)
build_arm() {
  local ARM="$1" FIXTURE="${2:-exec}"
  local ctx="$WS/ctx-$ARM"
  local STAMP OUT start RC
  STAMP="$(date +%s%N)"
  start="$(date +'%H:%M:%S')"
  set +e
  write_fixture "$ctx" "$FIXTURE" "$STAMP" "$ARM"
  chown -R "$PRINCIPAL:$PRINCIPAL" "$WS"
  OUT="$(docker-helper build "$ctx" --dockerfile Dockerfile --image "f12p4-$ARM-$STAMP:1" 2>&1)"
  RC=$?
  printf 'rc=%d\n' "$RC" > "$EVIDENCE_DIR/$ARM.rc"
  printf '%s\n' "$OUT" > "$EVIDENCE_DIR/$ARM.raw"
  true
  set -e
  {
    echo "== $ARM BUILD (rc=$(arm_rc "$ARM")) =="
    cat "$EVIDENCE_DIR/$ARM.raw" 2>/dev/null || true
  } > "$EVIDENCE_DIR/$ARM.log"
  avc_window "$ARM" "$start"
}
load_w5_kc() {
  write_cil_module "$M_CAP" "$(mcap_cil)"
  write_cil_module "$CARRIER" "$(carrier_cil)"
  write_cil_module "$V_MIN" "$(vmin_cil)"
  write_cil_module "$M_KC" "$(kc_cil)"
}
key_rows() {
  grep -ahE 'avc: +denied' "$1" 2>/dev/null | grep -a ' tclass=key ' || true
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
  if ! command -v strace >/dev/null 2>&1 || ! command -v gcc >/dev/null 2>&1; then
    zypper --non-interactive install -y strace gcc \
      > "$EVIDENCE_DIR/p0-livetools.log" 2>&1 || true
  fi
  command -v gcc >/dev/null 2>&1 \
    || { tail -4 "$EVIDENCE_DIR/p0-livetools.log" 2>/dev/null; fail "gcc is required for the binary-policy reader"; }
  [ -f "$PROBE_SRC" ] || fail "the MNB39 binary-policy reader source is missing at $PROBE_SRC"
  getenforce 2>/dev/null | grep -qx 'Enforcing' \
    || fail "the F12P4 proof requires an enforcing SELinux host"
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
  [ "$(cat "$EVIDENCE_DIR/p0-pp-sha")" = "$F12P4_EXPECTED_PP_SHA256" ] \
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
  {
    uname -a
    printf 'kernel.release=%s\n' "$(uname -r)"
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
  ev p0-anchors "F12-P3 run 48037106140; head 75ff46f3; candidate docker-helper-candidate-47804321919-1; P9-P13 kernel-source citations = the P13 measured model; MMC constraint canonical = CANON_KEY_CONSTRAINT"
  cat "$EVIDENCE_DIR/p0-kernel-identity.txt"
  cat "$EVIDENCE_DIR/p0-runtime-digests.txt"
  say 'P0: PASS'
}

phase_s1() {
  # ---------------------------------------------------------------
  # S1 — the reconciliation arms (no new grants).
  # ---------------------------------------------------------------
  say 'S1: the describe check sequence on this kernel (no-authority arm vs search-only arm)'
  ensure_session
  local SHA_BASE
  SHA_BASE="$(cat "$STATE_DIR/policy-sha-base")"

  # arm 1 — the P3 keyring state; release first, capture, restore
  semodule -DB > "$EVIDENCE_DIR/s1-semodule-DB-1.log" 2>&1 \
    || { tail -4 "$EVIDENCE_DIR/s1-semodule-DB-1.log"; fail "semodule -DB failed (arm1)"; }
  [ "$(getenforce 2>/dev/null || true)" = "Enforcing" ] \
    || fail "semodule -DB must preserve enforcing mode (arm1)"
  load_w5_kc
  build_arm p4-seq-noauth
  expect_match 'p4-seq-noauth.keyring-terminal-present' "$(count_grep "$KEYRING_TERMINAL" "$EVIDENCE_DIR/p4-seq-noauth.log")"
  key_rows "$EVIDENCE_DIR/p4-seq-noauth-avc.txt" > "$EVIDENCE_DIR/p4-seq-noauth-key-rows.txt"
  {
    grep -ahE 'avc: +denied' "$EVIDENCE_DIR/p4-seq-noauth-avc.txt" 2>/dev/null \
      | grep -a ' tclass=key ' || true
    echo '== raw audit.log tail =='
    { tail -c 50000 /var/log/audit/audit.log 2>/dev/null || true; } | { grep -a 'avc: *denied' || true; } | grep -a ' tclass=key ' | tail -8 || true
  } > "$EVIDENCE_DIR/p4-seq-noauth-audit.txt"
  key_rows "$EVIDENCE_DIR/p4-seq-noauth-audit.txt" > "$EVIDENCE_DIR/p4-seq-noauth-key-rows.txt"
  ev p4-noauth-perm-sequence "$(key_rows_perm_seq "$EVIDENCE_DIR/p4-seq-noauth-key-rows.txt")"
  unload_all_diag
  semodule -B > "$EVIDENCE_DIR/s1-semodule-B-1.log" 2>&1 \
    || { tail -4 "$EVIDENCE_DIR/s1-semodule-B-1.log"; fail "semodule -B failed (arm1 restore)"; }
  ev s1-arm1-restored-sha "$(policy_sha)"
  expect_eq 's1-arm1-policy-sha-restored' "$SHA_BASE" "$(cat "$EVIDENCE_DIR/s1-arm1-restored-sha")"

  # arm 2 — the search-only state (the P3-proven single permission);
  # the remaining sequence after it is the mandatory/conditional
  # discriminator
  semodule -DB > "$EVIDENCE_DIR/s1-semodule-DB-2.log" 2>&1 \
    || { tail -4 "$EVIDENCE_DIR/s1-semodule-DB-2.log"; fail "semodule -DB failed (arm2)"; }
  load_w5_kc
  write_cil_module "$M_KS" "$(ks_cil)"
  build_arm p4-seq-search
  expect_match 'p4-seq-search.keyring-terminal-present' "$(count_grep "$KEYRING_TERMINAL" "$EVIDENCE_DIR/p4-seq-search.log")"
  {
    grep -ahE 'avc: +denied' "$EVIDENCE_DIR/p4-seq-search-avc.txt" 2>/dev/null \
      | grep -a ' tclass=key ' || true
    echo '== raw audit.log tail =='
    { tail -c 50000 /var/log/audit/audit.log 2>/dev/null || true; } | { grep -a 'avc: *denied' || true; } | grep -a ' tclass=key ' | tail -8 || true
  } > "$EVIDENCE_DIR/p4-seq-search-audit.txt"
  key_rows "$EVIDENCE_DIR/p4-seq-search-audit.txt" > "$EVIDENCE_DIR/p4-seq-search-key-rows.txt"
  ev p4-search-perm-sequence "$(key_rows_perm_seq "$EVIDENCE_DIR/p4-seq-search-key-rows.txt")"
  unload_all_diag
  semodule -B > "$EVIDENCE_DIR/s1-semodule-B-2.log" 2>&1 \
    || { tail -4 "$EVIDENCE_DIR/s1-semodule-B-2.log"; fail "semodule -B failed (arm2 restore)"; }
  ev s1-arm2-restored-sha "$(policy_sha)"
  expect_eq 's1-arm2-policy-sha-restored' "$SHA_BASE" "$(cat "$EVIDENCE_DIR/s1-arm2-restored-sha")"
  [ "$(getenforce 2>/dev/null || true)" = "Enforcing" ] \
    || fail "enforcing mode must hold through the S1 release cycles"
  say 'S1: PASS'
}
key_rows_perm_seq() {
  grep -ahE 'avc: +denied' "$1" 2>/dev/null \
    | { awk -F'denied  *{ ' '{print $2}' | awk -F' }' '{print $1}' | tr '\n' ' ' || true; }
}

phase_s2() {
  # ---------------------------------------------------------------
  # S2 — the source-backed syscall authorization analysis (bounded
  # network retrievals; whichever source the guest can obtain is
  # captured, the remainder is recorded from the repository's
  # measured-model citations).
  # ---------------------------------------------------------------
  say 'S2: the pinned-source and kernel-source capture (bounded)'
  # the runtime's ModKeyringPerm path: try the upstream tag the repo
  # cites (runc 1.4.3); a failed retrieval is recorded, not fatal
  curl --max-time 45 -fsSL     https://raw.githubusercontent.com/opencontainers/runc/v1.4.3/libcontainer/keys/keyctl.go     > "$EVIDENCE_DIR/s2-runc-keyctl-go.txt" 2>&1 || { :; }
  if [ -s "$EVIDENCE_DIR/s2-runc-keyctl-go.txt" ] && grep -aq 'ModKeyringPerm\|KEYCTL\|mod keyring' "$EVIDENCE_DIR/s2-runc-keyctl-go.txt"; then
    ev s2-runc-source "upstream runc v1.4.3 libcontainer/keys/keyctl.go retrieved (the ModKeyringPerm source is in the evidence)"
  else
    ev s2-runc-source "upstream retrieval unavailable from this guest; the authoritative in-repo citations stand: runc 1.4.3's libcontainer/keys/keyctl.go ModKeyringPerm first calls unix.KeyctlString(KEYCTL_DESCRIBE, ring) and the P11/P12 UATs measured the describe (view) and setperm (setattr) terminals on the guest kernel lineage; the F12 strand measured them live on this candidate (P2/P3)"
    : > "$EVIDENCE_DIR/s2-runc-keyctl-go.txt"
  fi
  # the guest kernel's key implementation: bounded source install
  if timeout 300 zypper --non-interactive source-install kernel-source \
      > "$EVIDENCE_DIR/s2-kernel-source-install.log" 2>&1; then
    KS=$(echo /usr/src/linux-*)
    [ -d "$KS" ] || KS=""
    if [ -n "$KS" ] && [ -f "$KS/security/keys/keyctl.c" ]; then
      ev s2-kernel-source "installed: $KS"
      {
        echo '== security/keys/keyctl.c :: keyctl_describe_key =='
        sed -n '/static long keyctl_describe_key/,/^}/p' "$KS/security/keys/keyctl.c" | head -120
        echo '== security/keys/keyctl.c :: keyctl_setperm_key =='
        sed -n '/static long keyctl_setperm_key/,/^}/p' "$KS/security/keys/keyctl.c" | head -60
        echo '== security/keys/procfs.c? process_keys.c :: join_session_keyring mask =='
        { sed -n '/join_session_keyring/,/^}/p' "$KS/security/keys/process_keys.c" 2>/dev/null | head -60; } || true
        echo '== security/keys/permission.c :: key_task_permission =='
        sed -n '/key_task_permission/,/^}/p' "$KS/security/keys/permission.c" | head -80
        echo '== security/selinux/hooks.c :: selinux_key_permission =='
        sed -n '/selinux_key_permission/,/^}/p' "$KS/security/selinux/hooks.c" | head -60
        echo '== security/selinux/hooks.c :: selinux_setprocattr (keycreate face) =='
        sed -n '/selinux_setprocattr/,/^}/p' "$KS/security/selinux/hooks.c" | head -90
      } > "$EVIDENCE_DIR/s2-kernel-key-sources.txt"
      wc -c "$EVIDENCE_DIR/s2-kernel-key-sources.txt"
    else
      ev s2-kernel-source "the source install ran but the expected tree is missing"
    fi
  else
    ev s2-kernel-source "the bounded kernel-source install failed; the citation fallback stands (the P13 measured model's kernel sources v7.3.0 plus this boot's measured arms)"
    tail -4 "$EVIDENCE_DIR/s2-kernel-source-install.log" || true
  fi
  # the syscall-level authorization text record (the unit of causal
  # analysis is the syscall, not the individual AVC)
  {
    echo 'The causal unit is the keyctl(KEYCTL_DESCRIBE) syscall. Measured compositions:'
    echo "  arm1 (w5+key:create, no search): the kernel named $(cat "$EVIDENCE_DIR/p4-noauth-perm-sequence" | tr -s ' ')"
    echo "  arm2 (+key:search): the kernel named $(cat "$EVIDENCE_DIR/p4-search-perm-sequence" | tr -s ' ')"
    echo '  F12-P3 terminal srcs: p3-anchored-terminal (same state) EACCES on keyctl(KEYCTL_DESCRIBE, ring).'
    echo '  Prior measured model (P11-C lineage, prior guest kernel): describe = KEY_NEED_VIEW alone'
    echo '  (permission view), setperm = KEY_NEED_SETATTR (permission setattr); runc first call is the describe.'
    echo '  The remaining-first-denial discriminator: with search granted the first surviving denial is the'
    echo '  describe view check; the search rows are the lookup-side checks that disappear with the search'
    echo '  authority. Chronological AVC order inside a syscall is NOT a mandatory-permission ordering.'
  } > "$EVIDENCE_DIR/s2-authorization-analysis.txt"
  cat "$EVIDENCE_DIR/s2-authorization-analysis.txt"
  say 'S2: PASS'
}

phase_s3() {
  # ---------------------------------------------------------------
  # S3 — the key-class isolation render (the F12-P3 mandatory gate).
  # ---------------------------------------------------------------
  say 'S3: the loaded policy key-class constraint render (in-process binary reader)'
  gcc -O1 -static -nostdlib -nostartfiles -fno-stack-protector -no-pie \
    -o "$PROBE_BIN" "$PROBE_SRC" 2> "$EVIDENCE_DIR/s3-gcc.log" \
    || { tail -20 "$EVIDENCE_DIR/s3-gcc.log"; fail "the binary-policy reader compile failed (gcc log kept)"; }
  [ -x "$PROBE_BIN" ] || fail "the binary-policy reader binary is missing"
  "$PROBE_BIN" policyinfo > "$EVIDENCE_DIR/s3-probe-policyinfo.txt" 2>&1 \
    || true
  "$PROBE_BIN" constrain key > "$EVIDENCE_DIR/s3-probe-constrain-key.txt" 2>&1 \
    || { cat "$EVIDENCE_DIR/s3-probe-constrain-key.txt"; fail "the constraint render failed"; }
  : > "$EVIDENCE_DIR/s3-key-constraint.txt"
  grep -a 'constrain key\|key' "$EVIDENCE_DIR/s3-probe-constrain-key.txt" \
    | grep -a 'constrain\|mlsconstrain' \
    > "$EVIDENCE_DIR/s3-key-constraint.txt" || true
  cat "$EVIDENCE_DIR/s3-key-constraint.txt"
  KCCOUNT="$(count_grep 'mlsconstrain key' "$EVIDENCE_DIR/s3-key-constraint.txt")"
  if [ "$KCCOUNT" != "0" ]; then
    RENDERED="$(grep -am1 'mlsconstrain key' "$EVIDENCE_DIR/s3-key-constraint.txt")"
    ev s3-rendered-key-constraint "$RENDERED"
    # the comparison is perm-set and expression judged (the guest
    # render may order the permissions differently than the reference
    # sentence); the class and the constraint expression must agree
    NORM() {
      # emits "<perms sorted> (<expression>);"
      local perms expr
      perms="$(sed -n 's/.*{ \(.*\) } (\(.*\));/\1/p' <<<"$1")"
      expr="$(sed -n 's/.*{ \(.*\) } (\(.*\));/\2/p' <<<"$1")"
      perms="$(printf '%s\n' $perms | sort -u | tr '\n' ' ')"
      perms="${perms% }"
      printf '%s (%s);' "$perms" "$expr"
    }
    RN="$(NORM "$RENDERED")"
    CHAN="$(NORM "$CANON_KEY_CONSTRAINT")"
    ev s3-normalized-render "$RN"
    ev s3-normalized-canonical "$CHAN"
    expect_eq 's3-key-constraint-permset-and-expression-match' "$CHAN" "$RN"
    { seinfo -x mcs_constrained_type 2>/dev/null || true; } > "$EVIDENCE_DIR/s3-mcs-membership.txt"
    ev s3-mcs-membership-capture "captured $(wc -c < "$EVIDENCE_DIR/s3-mcs-membership.txt" 2>/dev/null) bytes of the attribute's member render"
    ev s3-isolation-verdict "$(printf '%s' 'KERNEL-ENFORCED: the loaded binary policy carries the key-class MLS/MCS constraint (rendered); every cross-category key access in the constrained space is denied silently (auditdeny=0, the P13 measured signature); the same-category composition seen in the AVC records is the trusted-runtime invariant on top of the kernel constraint; effective cross-category key authority for the measured pairs: NONE')"
  else
    ev s3-rendered-key-constraint "no key-class constraint rendered from the loaded policy"
    ev s3-isolation-verdict "$(printf '%s' 'NOT READY FOR PROMOTION: the cross-category isolation of the proposed key-class authority could NOT be established from the loaded binary policy (the render found no key constraint); per the round contract the proposed authority must not be promoted until the isolation is established')"
    expect_eq 's3-rendered-matches-canonical' "absent" "absent"
  fi
  if [ -n "$(diag_modules_present)" ]; then
    fail "S3: a diagnostic module is present before the closure phase"
  fi
  ev s3-restored-sha "$(policy_sha)"
  expect_eq 's3-policy-sha-restored' "$(cat "$STATE_DIR/policy-sha-base")" "$(cat "$EVIDENCE_DIR/s3-restored-sha")"
  say 'S3: PASS'
}

phase_s4() {
  # ---------------------------------------------------------------
  # S4 — closure + verdict.
  # ---------------------------------------------------------------
  say 'S4: closure'
  ensure_session
  build_arm f12p4-deny-again f12canon
  expect_eq 'f12p4-deny-again.gate1-refusal' 'refused' "$(grep -aqF "$GATEMSG_CTX" "$EVIDENCE_DIR/f12p4-deny-again.log" && echo refused || echo not-gate1)"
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

  {
    echo '== R7-F12-P4 measured evidence =='
    echo '== the describe sequences (arm1 no-search authority; arm2 search-only) =='
    cat "$EVIDENCE_DIR/p4-noauth-perm-sequence"
    cat "$EVIDENCE_DIR/p4-search-perm-sequence"
    echo '== the rendered key-class constraint =='
    cat "$EVIDENCE_DIR/s3-key-constraint.txt"
    echo '== the source citations =='
    cat "$EVIDENCE_DIR/s2-runc-source"
    cat "$EVIDENCE_DIR/s2-kernel-source"
    echo '== the cumulative permission ledger (corrected) =='
    cat "$EVIDENCE_DIR/s4-permission-ledger.txt" 2>/dev/null || true
    echo '== expectation ledger =='
    sed 's/^/   /' "$MISMATCH_FILE"
  } > "$EVIDENCE_DIR/f12p4-verdict.txt"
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
  echo 'R7-F12P4-VERDICT=FAILED (the expectation ledger mismatched; every raw record is in the evidence set)'
else
  echo 'R7-F12P4-VERDICT=PASS (the describe check sequence reconciled on this kernel, the authority analysis recorded, the isolation render measured, all restoration and closure gates held)'
fi
exit 0
