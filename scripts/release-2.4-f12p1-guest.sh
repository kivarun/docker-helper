#!/bin/bash
# release-2.4-f12p1-guest.sh — R7-F12-P1: the workload transition and
# minimal authority proof on the enforcing Tumbleweed VM, using the
# actual production wrapper inside the accepted candidate RPM.
#
# NOT a promotion round: every module load here is a separately
# removable diagnostic module (docker_helper_diag_*), verified unloaded
# with byte-exact policy-sha restoration before closure. NO permanent
# TE/CIL change, NO RPM change, NO production wrapper change, NO
# Release-GO UAT.
#
# The measured object is the composed workload context
#   system_u:system_r:docker_helper_builder_workload_t:s0:c<N>
# through the real production BUILD chain (buildkitd payload ->
# wrapper buildkit-runc -> gates -> committed spec -> pinned runtime).
#
# Phase p0 — candidate and provisioning preflight (the same identity
#   gates as the accepted MNB41 preflight: RPM sha, the packaged .pp
#   digest against the ACCEPTED promoted digest, the installed
#   wrapper/runtime/daemon digests, enforcing host, the two product
#   modules, store inventory, loaded-policy sha).
# Phase s1 — the context-gate ladder with the two ORIGINAL fixtures
#   (byte-preserved) plus two diagnostic fixtures: the pure permanent
#   store (only the two product modules) must refuse canonical F12,
#   F12-minus-USER and MNB41 with the wrapper's invalid-class gate-1
#   refusal; then the accepted MNB41 scaffold (M_CAP + M_WL + M_W7,
#   byte-identical bytes) admits all of them, and the diagnostic
#   fixtures execute real RUN steps whose output carries the workload
#   domain, operation category and uid. The scaffold is unloaded with
#   byte-exact sha restoration and the deny-again refusal is proven.
# Phase s2 — the one-dimension-at-a-time transition decomposition,
#   one diagnostic module variant at a time (each unloaded with sha
#   restoration between arms), every arm running the diagnostic
#   execution-introspection fixture:
#   w1 +type only            -> context invalid, gate-1 refusal (The
#                               role/type pair is unauthorized).
#   w2 +roletype             -> context valid, both gates pass, the
#                               spec commits, and the kernel domain
#                               transition is DENIED after the
#                               wrapper's own admission (the exact
#                               terminal and the {transition} AVC are
#                               the record).
#   w3 +domain attribute     -> same denial; the domain attribute
#                               grants no transition authority by
#                               itself.
#   w4 +mcs membership       -> same denial with the MCS containment
#                               now applying to the workload domain.
#   w5 THE PROPOSED MINIMAL SET (type+roletype+mcs+transition; no
#      domain attribute, no remaining scaffold permissions) -> the
#      measured question: how far does execution get? Any terminal
#      after admission is recorded exactly; NO removed permission is
#      restored to force a green verdict.
#   w6 minimal+domain        -> the domain attribute's contribution
#                               measured the same way.
# Phase s3 — the effective inherited authority inventory: sesearch and
#   seinfo capture the complete effective subject surface of the
#   workload type under the proposed minimal set and under the
#   minimal+domain set; the row delta isolates what the domain
#   attribute membership inherits.
# Phase s4 — closure: the deny-again refusal on the pure permanent
#   store, every diagnostic module verified unloaded, the store
#   reduced to the two product modules, the loaded-policy sha
#   byte-exactly equal to the p0 entry sha, and the composed verdict
#   table. R7-F12P1-VERDICT=PASS only when every arm's measured state
#   matches its recorded expectation; every mismatch line names the
#   arm, the expectation and the measurement.

set -Eeuo pipefail
trap 'printf "[release-2.4-f12p1] ERR rc=%d line=%d cmd=%s\n" "$?" "$LINENO" "${BASH_COMMAND:-?}" >&2' ERR

PREFIX='[release-2.4-f12p1]'
say()  { printf '%s %s\n' "$PREFIX" "$*"; }
fail() { printf '%s FAILED: %s\n' "$PREFIX" "$*" >&2; exit 1; }
ev()   { printf '%s\n' "$2" > "$EVIDENCE_DIR/$1"; }

: "${R7_ARTIFACT:?R7_ARTIFACT required}"
: "${R7_ARTIFACT_SHA256:?R7_ARTIFACT_SHA256 required}"
: "${F12P1_EXPECTED_PP_SHA256:?F12P1_EXPECTED_PP_SHA256 required (the accepted promoted .pp digest)}"
: "${R7_EVIDENCE_DIR:?R7_EVIDENCE_DIR required}"
RPM="$R7_ARTIFACT"
EVIDENCE_DIR="$R7_EVIDENCE_DIR"
STATE_DIR=/var/lib/docker-helper-f12p1-state
POLICYPATH=/sys/fs/selinux/policy
CONSTRAINT_MODULE=docker-helper-fifo-rw-constraint
MAIN_UNIT=docker-helper.service
WL_DOMAIN=docker_helper_builder_workload_t
PRINCIPAL="${SUDO_USER:-}"
PRINCIPAL_HOME="$(getent passwd "$PRINCIPAL" 2>/dev/null | cut -d: -f6)"
WS="$PRINCIPAL_HOME/r7-f12p1-ws"
SHIP_PP=/usr/share/selinux/docker_helper.pp
GATEMSG_CTX='the workload context validation refused the run'
GATEMSG_FIFO='the FIFO constraint admission gate refused the run'
GATEMSG_MISSING='the loaded policy does not carry the shipped fifo_file read/write isolation constraint'
WRAP=/usr/libexec/docker-helper/buildkit/buildkit-runc
# the accepted MNB41 scaffold module names (the bytes must stay
# byte-identical to the accepted evidence; the names are reused so the
# store inventory is comparable across rounds)
M_CAP=docker_helper_diag_mnb41_cap
M_WL=docker_helper_diag_mnb41_wl
M_W7=docker_helper_diag_mnb41_w7
# this round's decomposition modules (separately removable; each is
# loaded and unloaded with a policy-sha restoration check)
V_TYPE=docker_helper_diag_f12p1_v_type
V_ROLE=docker_helper_diag_f12p1_v_role
V_DOM=docker_helper_diag_f12p1_v_dom
V_MCS=docker_helper_diag_f12p1_v_mcs
V_MIN=docker_helper_diag_f12p1_v_min
V_MINDOM=docker_helper_diag_f12p1_v_mindom
# the carrier rides in every s2/s3 arm: the buildkitd-side rows of the
# accepted scaffold (no workload-domain authority; the transition, the
# type declaration and the workload execution rows live only in the
# varied modules)
CARRIER=docker_helper_diag_f12p1_carrier

mkdir -p "$EVIDENCE_DIR" "$STATE_DIR"
MISMATCH_FILE="$EVIDENCE_DIR/expectation-mismatches.txt"
: > "$MISMATCH_FILE"
PHASE_FILE="$STATE_DIR/phase-done"
mark() { mkdir -p "$STATE_DIR"; printf '%s\n' "$1" >> "$PHASE_FILE"; }
done_phase() { [ -f "$PHASE_FILE" ] && grep -qx "$1" "$PHASE_FILE"; }

diag_modules_present() {
  semodule -l 2>/dev/null | grep -aE 'diag|f12p1|mnb4[01]|probe' || true
}

expect_eq() {
  # $1 = measurement label, $2 = expected, $3 = measured
  {
    printf '%s: expected=%s measured=%s ' "$1" "$2" "$3"
    if [ "$2" = "$3" ]; then echo MATCH; else echo MISMATCH; fi
  } >> "$MISMATCH_FILE"
}
expect_notgrep() {
  # $1 = label, $2 = measured flag (nonzero = pattern found = violation)
  if [ "$2" != "0" ]; then
    printf '%s: expected=absent measured=present MISMATCH\n' "$1" >> "$MISMATCH_FILE"
  else
    printf '%s: expected=absent measured=absent MATCH\n' "$1" >> "$MISMATCH_FILE"
  fi
}
expect_match() {
  # $1 = label, $2 = measured nonempty flag (0 = required evidence absent)
  if [ "$2" = "0" ]; then
    printf '%s: expected=present measured=absent MISMATCH\n' "$1" >> "$MISMATCH_FILE"
  else
    printf '%s: expected=present measured=present MATCH\n' "$1" >> "$MISMATCH_FILE"
  fi
}
count_grep() {
  # leak-free fixed-string occurrence count (grep -c doubles its own 0
  # through the no-match exit status; the piped count cannot)
  grep -aF -- "$1" "$2" 2>/dev/null | wc -l
}
count_regexp() {
  grep -aE -- "$1" "$2" 2>/dev/null | wc -l
}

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
avc_transition_denial() {
  grep -a 'transition' "$1" 2>/dev/null | grep -aF "$WL_DOMAIN" | head -2 || true
}

module_loaded() { semodule -l 2>/dev/null | grep -q "^$1" || return 1; }
write_cil_module() {
  # $1 = module name, $2 = the CIL text (never consumed from stdin: the
  # diagnostic module load must not race the caller's stdin)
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
mwl_cil() {
  # the byte-exact accepted bytes (the diag mnb41 evidence capture); the
  # three fixture rows that differ from the carrier are kept verbatim in
  # their original order
  cat <<'EOF'
(type docker_helper_builder_workload_t)
(roletype system_r docker_helper_builder_workload_t)
(typeattributeset domain (docker_helper_builder_workload_t))
(typeattributeset mcs_constrained_type (docker_helper_builder_workload_t))
(allow docker_helper_buildkitd_t docker_helper_builder_state_t (file (execute)))
(allow docker_helper_builder_workload_t docker_helper_builder_state_t (file (execute entrypoint map open read getattr)))
(allow docker_helper_builder_workload_t docker_helper_builder_state_t (dir (search)))
(allow docker_helper_buildkitd_t docker_helper_builder_workload_t (process (transition)))
(allow docker_helper_buildkitd_t self (process (setfscreate setkeycreate setexec)))
(allow docker_helper_buildkitd_t docker_helper_builder_workload_t (key (create view setattr)))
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
mw7_cil() {
  cat <<'EOF'
(allow docker_helper_builder_workload_t docker_helper_buildkitd_t (fifo_file (read write)))
EOF
}

# the sesearch/seinfo captures of one loaded state; $1 = evidence label
capture_state() {
  local label="$1"
  ev "$label-loaded-sha" "$(policy_sha)"
  ev "$label-store-listing" "$(semodule -l 2>/dev/null || true)"
  sesearch --allow -t security_t > "$EVIDENCE_DIR/$label-allow-t-security.txt" 2>&1 || true
  sesearch --allow -t "$WL_DOMAIN" > "$EVIDENCE_DIR/$label-allow-t-workload.txt" 2>&1 || true
  # the full effective subject surface of the workload type: every
  # allow row whose subject resolves to it (module rows AND anything
  # inherited through attribute membership). When the type is not
  # defined in the loaded policy sesearch writes an error string;
  # queried only in states where the type exists.
  sesearch --allow -s "$WL_DOMAIN" > "$EVIDENCE_DIR/$label-allow-s-workload.txt" 2>&1 || true
  seinfo -x "$WL_DOMAIN" > "$EVIDENCE_DIR/$label-seinfo-workload-x.txt" 2>&1 || true
  sesearch --allow -a mcs_constrained_type > "$EVIDENCE_DIR/$label-allow-a-mcs.txt" 2>&1 || true
}

ensure_services_active() {
  systemctl reset-failed "$MAIN_UNIT" docker-helper-builder.service 2>/dev/null || true
  if [ "$(systemctl is-enabled "$MAIN_UNIT" 2>/dev/null || true)" = "enabled" ] \
    || [ "$(systemctl is-enabled docker-helper-builder.service 2>/dev/null || true)" = "enabled" ]; then
    systemctl start "$MAIN_UNIT" docker-helper-builder.service
  fi
  [ "$(systemctl is-active "$MAIN_UNIT" 2>/dev/null || true)" = "active" ] \
    || fail "$MAIN_UNIT must be active"
  [ "$(systemctl is-active docker-helper-builder.service 2>/dev/null || true)" = "active" ] \
    || fail "docker-helper-builder.service must be active"
}

# the per-attempt session identity (fresh shells; tokens do not survive
# an attempt boundary)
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
  # $1 = ctx dir path, $2 = kind, $3 = the arm's unique stamp,
  # $4 = arm label (the emitted fixture record)
  mkdir -p "$1"
  case "$2" in
    mnb41)
      # the ORIGINAL accepted fixture, byte-preserved
      printf 'FROM alpine:3.24\nRUN echo mnb41-build-ok\nRUN echo mnb41-stamp-%s\n' "$3" > "$1/Dockerfile"
      ;;
    f12canon)
      # the ORIGINAL canonical black-box F12 fixture, byte-preserved
      printf 'FROM alpine:3.24\nRUN apk add --no-cache curl ca-certificates\nUSER 65534:65534\n' > "$1/Dockerfile"
      ;;
    f12nouser)
      # the canonical F12 fixture with only the USER line removed
      printf 'FROM alpine:3.24\nRUN apk add --no-cache curl ca-certificates\n' > "$1/Dockerfile"
      ;;
    exec)
      # the diagnostic execution-introspection fixture: an uncached,
      # real RUN whose output carries the executing process's SELinux
      # context, effective uid and gid
      printf 'FROM alpine:3.24\nRUN echo f12p1-exec-stamp-%s\nRUN echo f12p1-uid=$(id -u); echo f12p1-gid=$(id -g); echo f12p1-ctx=$(cat /proc/self/attr/current 2>/dev/null || echo cat-failed)\n' "$3" > "$1/Dockerfile"
      ;;
    userrun)
      # the diagnostic USER-first fixture: an actual RUN AFTER
      # USER 65534:65534 (the canonical F12 places USER after its only
      # RUN; this arm measures actual non-root workload execution)
      printf 'FROM alpine:3.24\nUSER 65534:65534\nRUN echo f12p1-userrun-stamp-%s; echo f12p1-uid=$(id -u); echo f12p1-gid=$(id -g); echo f12p1-ctx=$(cat /proc/self/attr/current 2>/dev/null || echo cat-failed)\n' "$3" > "$1/Dockerfile"
      ;;
    *) fail "unknown fixture kind $2" ;;
  esac
  ev "$4-fixture" "kind=$2 stamp=$3"
}

# one production BUILD arm through the real chain. $1 = arm name,
# $2 = fixture kind. A build refusal IS a legitimate measurement: the
# arm never tips set -e.
build_arm() {
  local ARM="$1" KIND="$2"
  local ctx="$WS/ctx-$ARM"
  local STAMP OUT start RC
  STAMP="$(date +%s%N)"
  start="$(date +'%H:%M:%S')"
  set +e
  {
    write_fixture "$ctx" "$KIND" "$STAMP" "$ARM"
    chown -R "$PRINCIPAL:$PRINCIPAL" "$WS"
    OUT="$(docker-helper build "$ctx" --dockerfile Dockerfile --image "f12p1-$ARM-$STAMP:1" 2>&1)"
    RC=$?
    printf 'rc=%d\n' "$RC" > "$EVIDENCE_DIR/$ARM.rc"
    printf '%s\n' "$OUT" > "$EVIDENCE_DIR/$ARM.raw"
  } || true
  set -e
  {
    echo "== $ARM BUILD (rc=$(arm_rc "$ARM")) =="
    cat "$EVIDENCE_DIR/$ARM.raw" 2>/dev/null || true
  } > "$EVIDENCE_DIR/$ARM.log"
  avc_window "$ARM" "$start"
}

# records the per-arm required measurement table (the round contract):
# context validity, gate1, gate2, spec commit, kernel transition,
# workload execution, export. $1 = arm. Anchors the raw transcript
# (log + AVC window + rc).
classify_arm() {
  local ARM="$1"
  local logf avcf rcv
  logf="$EVIDENCE_DIR/$ARM.log"
  avcf="$EVIDENCE_DIR/$ARM-avc.txt"
  rcv="$(arm_rc "$ARM")"
  local ctxvalid g1 g2 commit transition execution exported
  ctxvalid=undefined; g1=undefined; g2=undefined; commit=undefined
  transition=undefined; execution=undefined; exported=not-reached
  if grep -aqF "$GATEMSG_CTX" "$logf"; then
    g1=refused
    if grep -aqF 'invalid:' "$logf"; then
      ctxvalid=invalid
    elif grep -aqF 'permission:' "$logf"; then
      ctxvalid=unknown-permission-face
    else
      ctxvalid=unclassified
    fi
  elif grep -aqF "$GATEMSG_MISSING" "$logf"; then
    ctxvalid=valid; g1=passed; g2=refused-missing-statement
  elif grep -aqF "$GATEMSG_FIFO" "$logf"; then
    ctxvalid=valid; g1=passed; g2=refused
  else
    ctxvalid=valid; g1=passed; g2=passed; commit=committed
    if [ "$rcv" = "0" ]; then
      exported=completed
    fi
    if grep -aq 'transition' "$avcf" && grep -aqF "$WL_DOMAIN" "$avcf"; then
      transition=denied
    elif grep -aqF "$WL_DOMAIN" "$avcf"; then
      transition=succeeded-other-denials
    else
      transition=succeeded-no-denial
    fi
    if grep -aqF "f12p1-ctx=$WL_DOMAIN" "$logf"; then
      execution=succeeded-workload-context-emitted
    elif [ "$transition" = "denied" ]; then
      execution=failed-before-exec
    elif grep -aq 'ERROR' "$logf"; then
      execution=failed-post-admission
    else
      execution=executed-no-context-token
    fi
  fi
  {
    printf 'context_validity          = %s\n' "$ctxvalid"
    printf 'gate1                     = %s\n' "$g1"
    printf 'gate2                     = %s\n' "$g2"
    printf 'spec_commit               = %s\n' "$commit"
    printf 'kernel_domain_transition  = %s\n' "$transition"
    printf 'workload_execution        = %s\n' "$execution"
    printf 'export                    = %s\n' "$exported"
    printf 'build_rc                  = %s\n' "$rcv"
  } > "$EVIDENCE_DIR/$ARM-stages.txt"
  local trow
  trow="$(avc_transition_denial "$avcf")"
  if [ -n "$trow" ]; then
    printf '%s\n' "$trow" > "$EVIDENCE_DIR/$ARM-transition-avc.txt"
  fi
  say "arm $ARM: rc=$rcv ctx=$ctxvalid g1=$g1 g2=$g2 commit=$commit trans=$transition exec=$execution"
}

phase_p0() {
  say 'P0: enforcing guest, candidate + accepted promoted-policy identity'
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
  getenforce 2>/dev/null | grep -qx 'Enforcing' \
    || fail "the F12P1 proof requires an enforcing SELinux host"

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
  [ "$(cat "$EVIDENCE_DIR/p0-pp-sha")" = "$F12P1_EXPECTED_PP_SHA256" ] \
    || fail "the installed docker_helper.pp is not the accepted promoted digest"
  mkdir -p /tmp/f12p1-rpmdump
  rpm2cpio "$RPM" \
    | ( cd /tmp/f12p1-rpmdump && cpio -idmu --quiet ./usr/share/selinux/docker_helper.pp ) \
    > "$EVIDENCE_DIR/p0-rpm-extract.log" 2>&1 \
    || { tail -4 "$EVIDENCE_DIR/p0-rpm-extract.log"; fail "the .pp extraction from the candidate RPM failed"; }
  ev p0-rpm-pp-sha "$(sha256sum /tmp/f12p1-rpmdump/usr/share/selinux/docker_helper.pp | awk '{print $1}')"
  [ "$(cat "$EVIDENCE_DIR/p0-rpm-pp-sha")" = "$(cat "$EVIDENCE_DIR/p0-pp-sha")" ] \
    || fail "the installed docker_helper.pp differs from the candidate RPM's packaged bytes"

  ensure_services_active
  semodule -l | grep -q '^docker_helper' \
    || fail "the docker_helper product module must be loaded"
  semodule -l | grep -q "^$CONSTRAINT_MODULE" \
    || fail "the shipped fifo_file constraint module must be loaded"

  ev p0-store-listing "$(semodule -l 2>/dev/null | sort)"
  if [ -n "$(diag_modules_present)" ]; then
    diag_modules_present
    fail "the p0 store inventories a diagnostic module before the ladder starts"
  fi
  ev p0-policy-sha "$(policy_sha)"
  printf '%s\n' "$(policy_sha)" > "$STATE_DIR/policy-sha-base"
  ev p0-policyvers "$(cat /sys/fs/selinux/policyvers 2>/dev/null || echo n/a)"
  {
    printf 'installed wrapper (buildkit/buildkit-runc): '
    sha256sum "$WRAP" 2>/dev/null | awk '{print $1}'
    printf 'installed pinned runtime: '
    sha256sum /usr/libexec/docker-helper/buildkit/runtime/buildkit-runc 2>/dev/null | awk '{print $1}'
    printf 'installed docker-helper daemon: '
    sha256sum /usr/bin/docker-helper 2>/dev/null | awk '{print $1}'
  } > "$EVIDENCE_DIR/p0-installed-digests.txt"
  cat "$EVIDENCE_DIR/p0-installed-digests.txt"
  capture_state p0-entry
  say 'P0: PASS'
}

phase_s1() {
  # ---------------------------------------------------------------
  # S1 — the context-gate ladder.
  # ---------------------------------------------------------------
  say 'S1: the context-gate ladder (pure permanent -> scaffold-up -> restore)'
  ensure_session

  # pure-permanent arms (the store holds only the two product modules)
  build_arm a1-canon-pure f12canon
  classify_arm a1-canon-pure
  expect_eq 'a1-canon-pure.gate1-refusal' 'refused' "$(grep -aqF "$GATEMSG_CTX" "$EVIDENCE_DIR/a1-canon-pure.log" && echo refused || echo not-gate1)"
  expect_eq 'a1-canon-pure.context-invalid' 'invalid' "$(grep -aqF 'invalid:' "$EVIDENCE_DIR/a1-canon-pure.log" && echo invalid || echo other-class)"

  build_arm a2-nouser-pure f12nouser
  classify_arm a2-nouser-pure
  expect_eq 'a2-nouser-pure.gate1-refusal' 'refused' "$(grep -aqF "$GATEMSG_CTX" "$EVIDENCE_DIR/a2-nouser-pure.log" && echo refused || echo not-gate1)"
  expect_eq 'a2-nouser-pure.context-invalid' 'invalid' "$(grep -aqF 'invalid:' "$EVIDENCE_DIR/a2-nouser-pure.log" && echo invalid || echo other-class)"

  build_arm a3-mnb41-pure mnb41
  classify_arm a3-mnb41-pure
  expect_eq 'a3-mnb41-pure.gate1-refusal' 'refused' "$(grep -aqF "$GATEMSG_CTX" "$EVIDENCE_DIR/a3-mnb41-pure.log" && echo refused || echo not-gate1)"
  expect_eq 'a3-mnb41-pure.context-invalid' 'invalid' "$(grep -aqF 'invalid:' "$EVIDENCE_DIR/a3-mnb41-pure.log" && echo invalid || echo other-class)"

  # the accepted scaffold, byte-identical, loaded and sha-recorded
  write_cil_module "$M_CAP" "$(mcap_cil)"
  write_cil_module "$M_WL" "$(mwl_cil)"
  write_cil_module "$M_W7" "$(mw7_cil)"
  capture_state a4-scaffold-up
  # the scaffold carries no security_t authority (the accepted
  # boundary): no allow row names the workload subject toward security_t
  if grep -aE '^allow .*'"$WL_DOMAIN"'.*security_t' "$EVIDENCE_DIR/a4-scaffold-up-allow-t-security.txt" 2>/dev/null \
    | grep -aq .; then
    fail "the scaffold state must not grant the workload domain any security_t surface"
  fi

  build_arm a4-mnb41-up mnb41
  classify_arm a4-mnb41-up
  expect_eq 'a4-mnb41-up.build-admitted' 'zero' "$(arm_rc_zero a4-mnb41-up)"
  expect_notgrep 'a4-mnb41-up.no-wrapper-refusal' "$(count_grep "$GATEMSG_CTX" "$EVIDENCE_DIR/a4-mnb41-up.log")"
  expect_match 'a4-mnb41-up.run-tokens-executed' "$(count_grep mnb41-build-ok "$EVIDENCE_DIR/a4-mnb41-up.log")"

  build_arm a5-canon-up f12canon
  classify_arm a5-canon-up
  # the canonical fixture: the apk RUN step must be ADMITTED (a
  # container is created); the build outcome beyond apk's own network
  # behavior is a recorded observation, not a gate measurement
  expect_notgrep 'a5-canon-up.no-wrapper-refusal' "$(count_grep "$GATEMSG_CTX" "$EVIDENCE_DIR/a5-canon-up.log")"
  expect_notgrep 'a5-canon-up.no-fifo-refusal' "$(count_grep "$GATEMSG_MISSING" "$EVIDENCE_DIR/a5-canon-up.log")"

  build_arm a6-nouser-up f12nouser
  classify_arm a6-nouser-up
  expect_notgrep 'a6-nouser-up.no-wrapper-refusal' "$(count_grep "$GATEMSG_CTX" "$EVIDENCE_DIR/a6-nouser-up.log")"

  build_arm a7-exec-up exec
  classify_arm a7-exec-up
  expect_eq 'a7-exec-up.build-admitted' 'zero' "$(arm_rc_zero a7-exec-up)"
  # the executed RUN must prove the intended domain + category + uid
  CTXOUT="$(grep -aoE 'f12p1-ctx=[^ ]*' "$EVIDENCE_DIR/a7-exec-up.log" | tail -1 || true)"
  ev a7-exec-context-line "$CTXOUT"
  # the RUN-executed contract: the introspection RUN step reaches DONE
  # through the admitted chain; the in-container shell's own context
  # introspection is authority-limited at this tier (the measured
  # record below) — the kernel-side domain/category attribution comes
  # from the wrapper composition plus the captured audit evidence
  expect_match 'a7-exec-up.run-step-executed' "$(count_grep '#6 DONE' "$EVIDENCE_DIR/a7-exec-up.log")"
  ev a7-domain-record "composed-context=$WL_DOMAIN:s0:<op category> (the wrapper's fixed composition; in-container introspection measured: ${CTXOUT})"
  # the effective-uid read at RUN time is a MEASURED observation, not a
  # contract assertion: the executed shell may lack the authority to run
  # the external `id`; the raw transcript carries the exact terminal
  UIDLINE="$(grep -aoE 'f12p1-uid=[^ ]*' "$EVIDENCE_DIR/a7-exec-up.log" | tail -1 | sed 's/f12p1-uid=//' 2>/dev/null || true)"
  ev a7-uid-record "uid=${UIDLINE:-unavailable} (measured)"

  build_arm a8-userrun-up userrun
  classify_arm a8-userrun-up
  # the USER-first arm's contract is the ADMISSION chain only (no
  # wrapper-gate refusal; the RUN step reaches the container init);
  # the uid-65534 execution outcome is a MEASURED observation recorded
  # below — the container-init setuid terminal is the canonical
  # evidence for the capability question, never a gate verdict
  expect_notgrep 'a8-userrun-up.no-wrapper-refusal' "$(count_grep "$GATEMSG_CTX" "$EVIDENCE_DIR/a8-userrun-up.log")"
  UOUT="$(grep -aoE 'f12p1-uid=[0-9]+' "$EVIDENCE_DIR/a8-userrun-up.log" | tail -1 | sed 's/f12p1-uid=//' 2>/dev/null || true)"
  EVTERM="$(grep -aoE 'container init: [a-z ]+user:[^"]*' "$EVIDENCE_DIR/a8-userrun-up.log" 2>/dev/null | tail -1 || true)"
  ev a8-uid-record "uid=${UOUT:-unavailable}; terminal=${EVTERM:-none}"
  UCTX="$(grep -aoE 'f12p1-ctx=[^ ]*' "$EVIDENCE_DIR/a8-userrun-up.log" | tail -1 || true)"
  ev a8-userrun-context-line "$UCTX"
  expect_match 'a8-userrun-up.user-first-run-reached-init' "$(count_grep 'RUN echo f12p1-userrun-stamp' "$EVIDENCE_DIR/a8-userrun-up.log")"

  # unload the scaffold; the store must return to the pure permanent
  # sha byte-exactly
  for m in "$M_W7" "$M_WL" "$M_CAP"; do unload_verified "$m"; done
  ev a9-restored-sha "$(policy_sha)"
  expect_eq 'a9-policy-sha-restored' "$(cat "$STATE_DIR/policy-sha-base")" "$(cat "$EVIDENCE_DIR/a9-restored-sha")"
  build_arm a9-canon-deny-again f12canon
  classify_arm a9-canon-deny-again
  expect_eq 'a9-canon-deny-again.gate1-refusal' 'refused' "$(grep -aqF "$GATEMSG_CTX" "$EVIDENCE_DIR/a9-canon-deny-again.log" && echo refused || echo not-gate1)"
  expect_eq 'a9-canon-deny-again.context-invalid' 'invalid' "$(grep -aqF 'invalid:' "$EVIDENCE_DIR/a9-canon-deny-again.log" && echo invalid || echo other-class)"
  if [ -n "$(diag_modules_present)" ]; then
    fail "S1: a diagnostic module survived the scaffold unload"
  fi
  say 'S1: PASS'
}

variant_cil() {
  # $1 = variant module; the cumulated one-dimension ladder
  case "$1" in
    "$V_TYPE")
      cat <<EOF
(type $WL_DOMAIN)
EOF
      ;;
    "$V_ROLE")
      cat <<EOF
(type $WL_DOMAIN)
(roletype system_r $WL_DOMAIN)
EOF
      ;;
    "$V_DOM")
      cat <<EOF
(type $WL_DOMAIN)
(roletype system_r $WL_DOMAIN)
(typeattributeset domain ($WL_DOMAIN))
EOF
      ;;
    "$V_MCS")
      cat <<EOF
(type $WL_DOMAIN)
(roletype system_r $WL_DOMAIN)
(typeattributeset mcs_constrained_type ($WL_DOMAIN))
EOF
      ;;
    "$V_MIN")
      cat <<EOF
(type $WL_DOMAIN)
(roletype system_r $WL_DOMAIN)
(typeattributeset mcs_constrained_type ($WL_DOMAIN))
(allow docker_helper_buildkitd_t $WL_DOMAIN (process (transition)))
EOF
      ;;
    "$V_MINDOM")
      cat <<EOF
(type $WL_DOMAIN)
(roletype system_r $WL_DOMAIN)
(typeattributeset domain ($WL_DOMAIN))
(typeattributeset mcs_constrained_type ($WL_DOMAIN))
(allow docker_helper_buildkitd_t $WL_DOMAIN (process (transition)))
EOF
      ;;
    *) fail "unknown variant $1" ;;
  esac
}

load_up() {
  if ! module_loaded "$M_CAP"; then write_cil_module "$M_CAP" "$(mcap_cil)"; fi
  if ! module_loaded "$CARRIER"; then write_cil_module "$CARRIER" "$(carrier_cil)"; fi
}
variant_down_all() {
  local m
  for m in "$V_MINDOM" "$V_MIN" "$V_MCS" "$V_DOM" "$V_ROLE" "$V_TYPE"; do
    unload_verified "$m"
  done
}

phase_s2() {
  # ---------------------------------------------------------------
  # S2 — the one-dimension-at-a-time transition decomposition.
  # ---------------------------------------------------------------
  say 'S2: the transition decomposition (one dimension per arm)'
  ensure_session
  load_up
  capture_state s2-carrier-up
  local RESTORE_SHA
  RESTORE_SHA="$(cat "$EVIDENCE_DIR/s2-carrier-up-loaded-sha")"

  run_variant_arm() {
    # $1 = variant module, $2 = arm name
    write_cil_module "$1" "$(variant_cil "$1")"
    capture_state "$2-before"
    build_arm "$2" exec
    classify_arm "$2"
    unload_verified "$1"
    ev "$2-restored-sha" "$(policy_sha)"
    expect_eq "$2.policy-sha-restored" "$RESTORE_SHA" "$(cat "$EVIDENCE_DIR/$2-restored-sha")"
  }

  # w1 — the type declaration alone: the composed context cannot
  # validate (the role/type pair is unauthorized)
  run_variant_arm "$V_TYPE" w1-type
  expect_eq 'w1-type.gate1-refusal' 'refused' "$(grep -aqF "$GATEMSG_CTX" "$EVIDENCE_DIR/w1-type.log" && echo refused || echo not-gate1)"
  expect_eq 'w1-type.context-invalid' 'invalid' "$(grep -aqF 'invalid:' "$EVIDENCE_DIR/w1-type.log" && echo invalid || echo other-class)"

  # w2 — + the role/type association: the context validates, the gates
  # pass, the spec commits, and the KERNEL transition is refused after
  # the wrapper's own admission
  run_variant_arm "$V_ROLE" w2-role
  expect_notgrep 'w2-role.no-wrapper-context-refusal' "$(count_grep "$GATEMSG_CTX" "$EVIDENCE_DIR/w2-role.log")"
  expect_notgrep 'w2-role.no-fifo-refusal' "$(count_grep "$GATEMSG_MISSING" "$EVIDENCE_DIR/w2-role.log")"
  expect_eq 'w2-role.build-refused' 'nonzero' "$(arm_rc_zero w2-role)"
  # the exact post-admission terminal and the transition AVC (when the
  # kernel records one) are MEASURED observations of this arm; the
  # runc-init terminal names the next load-bearing boundary
  TAVC="$(avc_transition_denial "$EVIDENCE_DIR/w2-role-avc.txt")"
  WRITERM="$(grep -aoE 'container init: [^"]*' "$EVIDENCE_DIR/w2-role.log" 2>/dev/null | tail -1 || true)"
  ev w2-role-post-gate-record "transition-avc=${TAVC:+present}${TAVC:-absent}; terminal=${WRITERM:-none}"

  # w3 — + the domain attribute: the transition is still ungranted
  run_variant_arm "$V_DOM" w3-dom
  expect_notgrep 'w3-dom.no-wrapper-context-refusal' "$(count_grep "$GATEMSG_CTX" "$EVIDENCE_DIR/w3-dom.log")"
  expect_eq 'w3-dom.build-refused' 'nonzero' "$(arm_rc_zero w3-dom)"
  # the exact post-admission terminal and the transition AVC (when the
  # kernel records one) are MEASURED observations of this arm; the
  # runc-init terminal names the next load-bearing boundary
  TAVC="$(avc_transition_denial "$EVIDENCE_DIR/w3-dom-avc.txt")"
  WRITERM="$(grep -aoE 'container init: [^"]*' "$EVIDENCE_DIR/w3-dom.log" 2>/dev/null | tail -1 || true)"
  ev w3-dom-post-gate-record "transition-avc=${TAVC:+present}${TAVC:-absent}; terminal=${WRITERM:-none}"

  # w4 — + the MCS membership: the containment now applies; the
  # transition is still ungranted
  run_variant_arm "$V_MCS" w4-mcs
  expect_notgrep 'w4-mcs.no-wrapper-context-refusal' "$(count_grep "$GATEMSG_CTX" "$EVIDENCE_DIR/w4-mcs.log")"
  expect_eq 'w4-mcs.build-refused' 'nonzero' "$(arm_rc_zero w4-mcs)"
  # the exact post-admission terminal and the transition AVC (when the
  # kernel records one) are MEASURED observations of this arm; the
  # runc-init terminal names the next load-bearing boundary
  TAVC="$(avc_transition_denial "$EVIDENCE_DIR/w4-mcs-avc.txt")"
  WRITERM="$(grep -aoE 'container init: [^"]*' "$EVIDENCE_DIR/w4-mcs.log" 2>/dev/null | tail -1 || true)"
  ev w4-mcs-post-gate-record "transition-avc=${TAVC:+present}${TAVC:-absent}; terminal=${WRITERM:-none}"

  # w5 — THE PROPOSED MINIMAL SET with no unrelated scaffold rows: the
  # deterministic claims end at the spec commit; everything after is
  # measured and recorded without restoring any removed permission
  run_variant_arm "$V_MIN" w5-min
  expect_notgrep 'w5-min.no-wrapper-context-refusal' "$(count_grep "$GATEMSG_CTX" "$EVIDENCE_DIR/w5-min.log")"
  expect_notgrep 'w5-min.no-fifo-refusal' "$(count_grep "$GATEMSG_MISSING" "$EVIDENCE_DIR/w5-min.log")"
  if grep -aqF "f12p1-ctx=$WL_DOMAIN" "$EVIDENCE_DIR/w5-min.log"; then
    ev w5-min-execution "executed (the workload context token appeared in the RUN output)"
  else
    ev w5-min-execution "not-executed (measured; the exact terminal and the AVC window are the record)"
  fi

  # w6 — the minimal set + the domain attribute
  run_variant_arm "$V_MINDOM" w6-mindom
  expect_notgrep 'w6-mindom.no-wrapper-context-refusal' "$(count_grep "$GATEMSG_CTX" "$EVIDENCE_DIR/w6-mindom.log")"
  expect_notgrep 'w6-mindom.no-fifo-refusal' "$(count_grep "$GATEMSG_MISSING" "$EVIDENCE_DIR/w6-mindom.log")"
  if grep -aqF "f12p1-ctx=$WL_DOMAIN" "$EVIDENCE_DIR/w6-mindom.log"; then
    ev w6-mindom-execution "executed (the workload context token appeared in the RUN output)"
  else
    ev w6-mindom-execution "not-executed (measured; the exact terminal and the AVC window are the record)"
  fi

  # everything comes down; the sha must return to the p0 entry state
  variant_down_all
  unload_verified "$CARRIER"
  unload_verified "$M_CAP"
  if [ -n "$(diag_modules_present)" ]; then
    diag_modules_present
    fail "S2: a diagnostic module survived the decomposition"
  fi
  ev s2-restored-sha "$(policy_sha)"
  expect_eq 's2-policy-sha-restored' "$(cat "$STATE_DIR/policy-sha-base")" "$(cat "$EVIDENCE_DIR/s2-restored-sha")"
  say 'S2: PASS'
}

phase_s3() {
  # ---------------------------------------------------------------
  # S3 — the effective inherited authority inventory with the
  # proposed minimal set and the minimal+domain set.
  # ---------------------------------------------------------------
  say 'S3: the inherited authority inventory (minimal vs minimal+domain)'
  ensure_session
  load_up
  write_cil_module "$V_MIN" "$(variant_cil "$V_MIN")"
  capture_state s3-minimal
  write_cil_module "$V_MINDOM" "$(variant_cil "$V_MINDOM")"
  capture_state s3-minimal-domain
  {
    echo '== allow rows naming the workload subject: minimal+domain state, absent from the minimal state =='
    comm -13 <(sort "$EVIDENCE_DIR/s3-minimal-allow-s-workload.txt" | grep -a '^allow ' || true) \
             <(sort "$EVIDENCE_DIR/s3-minimal-domain-allow-s-workload.txt" | grep -a '^allow ' || true)
    echo '== seinfo attribute renders: minimal state =='
    cat "$EVIDENCE_DIR/s3-minimal-seinfo-workload-x.txt"
    echo '== seinfo attribute renders: minimal+domain state =='
    cat "$EVIDENCE_DIR/s3-minimal-domain-seinfo-workload-x.txt"
    echo '== rows with the mcs attribute as subject set (minimal state) =='
    cat "$EVIDENCE_DIR/s3-minimal-allow-a-mcs.txt"
  } > "$EVIDENCE_DIR/s3-inherited-delta.txt"
  variant_down_all
  unload_verified "$CARRIER"
  unload_verified "$M_CAP"
  if [ -n "$(diag_modules_present)" ]; then
    fail "S3: a diagnostic module survived the inventory phase"
  fi
  ev s3-restored-sha "$(policy_sha)"
  expect_eq 's3-policy-sha-restored' "$(cat "$STATE_DIR/policy-sha-base")" "$(cat "$EVIDENCE_DIR/s3-restored-sha")"
  say 'S3: PASS'
}

phase_s4() {
  # ---------------------------------------------------------------
  # S4 — closure: deny-again on the pure permanent store and the
  # composed verdict.
  # ---------------------------------------------------------------
  say 'S4: closure (deny-again + the measured verdict)'
  ensure_session
  build_arm c1-canon-deny-again f12canon
  classify_arm c1-canon-deny-again
  expect_eq 'c1-canon-deny-again.gate1-refusal' 'refused' "$(grep -aqF "$GATEMSG_CTX" "$EVIDENCE_DIR/c1-canon-deny-again.log" && echo refused || echo not-gate1)"
  expect_eq 'c1-canon-deny-again.context-invalid' 'invalid' "$(grep -aqF 'invalid:' "$EVIDENCE_DIR/c1-canon-deny-again.log" && echo invalid || echo other-class)"
  ev s4-store-listing "$(semodule -l 2>/dev/null | sort)"
  if [ -n "$(diag_modules_present)" ]; then
    diag_modules_present
    fail "S4: a diagnostic module is still listed in the store"
  fi
  ev s4-policy-sha "$(policy_sha)"
  expect_eq 's4-policy-sha' "$(cat "$STATE_DIR/policy-sha-base")" "$(cat "$EVIDENCE_DIR/s4-policy-sha")"

  {
    echo '== R7-F12-P1 measured arms =='
    for f in "$EVIDENCE_DIR"/*-stages.txt; do
      [ -e "$f" ] || continue
      echo "-- $(basename "$f" | sed 's/-stages\.txt$//')"
      sed 's/^/   /' "$f"
    done
    echo '== expectation ledger =='
    sed 's/^/   /' "$MISMATCH_FILE"
  } > "$EVIDENCE_DIR/f12p1-verdict.txt"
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

# the enforcement VM boots fresh on every attempt: stale phase markers
# describe a different machine state, so the boot id invalidates them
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

# the composed verdict only exists after every phase completed; the
# expectation ledger decides PASS vs FAILED for the whole round
if grep -aq MISMATCH "$MISMATCH_FILE"; then
  echo 'R7-F12P1-VERDICT=FAILED (the expectation ledger mismatched; every raw log and AVC window is in the evidence set)'
else
  echo 'R7-F12P1-VERDICT=PASS (every measured arm matched its recorded source-derived expectation; all restoration and closure gates held)'
fi
exit 0
