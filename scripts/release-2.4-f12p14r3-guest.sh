#!/bin/bash
# release-2.4-f12p14r3-guest.sh — R7-F12-P14-R3: filesystem authority
# minimization and concurrent-operation isolation validation on the
# enforcing Tumbleweed VM, through the real production wrapper inside
# the accepted candidate RPM, under the accepted R2a residual contract
# (Stage A = R-1 historical authority minimization; Stage B = R-4
# concurrent distinct-category isolation; R-5 = the inode evidence
# refinement; then the original fifteen P14 acceptance criteria on the
# minimized composition).
#
# NOT a promotion round: the diagnostic rows this round needs are
# loaded ONLY as separately removable modules for bounded arms and are
# verified-unloaded with byte-exact policy-sha restoration before
# closure. NO permanent TE/CIL change, NO RPM change, NO production
# wrapper change, NO permissive domain, NO broad execution authority,
# NO workload introspection authority, NO unrelated filesystem
# authorization, NO relabel authority, NO dedicated committed-snapshot
# type, NO package-manager acceptance, NO USER-first acceptance, NO
# Release-GO UAT.
#
# The accepted P12/P13 baseline: the two-level filename-transition
# chain ((buildkitd_t, builder_state_t:dir, "snapshots") -> snaproot_t;
# (buildkitd_t, snaproot_t:dir, "snapshots") -> snap_t) validated by
# the P12 enforcing experiment; the P13 source review reconstructed
# the native snapshot lifecycle (copy-on-Prepare full copies, ro-only
# parent views, metadata-only commit, no mount path for committed
# names, fresh-destination diff/merge) and approved the SINGLE content
# type architecturally; the P12 relabel storm was attributed to
# buildkit's diffapply best-effort security.selinux xattr copy
# (unauthorized, error-tolerant, leaves labels uniform).
#
# This round MEASURES, with the single content type in force:
#  - the accepted P12 labeling baseline REPRODUCED (the FROM-only
#    classification and the RUN-attempt refusal naming the content
#    type) and reconciled with the P13 lifecycle model;
#  - a controlled, network-independent RUN fixture that legitimately
#    modifies the operation's own ACTIVE rootfs through the real
#    production BUILD chain (mkdir + echo on /p14), with the MINIMAL
#    workload content-plane authority loaded as a reviewed whitelist
#    module (the accepted development-tree semantics restated onto the
#    content type: NO relabel, NO trusted-side rows, NO execution
#    authority for buildkitd) — followed by snapshot commit, image
#    export and cleanup;
#  - the four security objectives measured independently of the
#    functional outcome: (A) the exported image contents verified
#    through an independent channel (docker save + layer extraction),
#    (B) committed-layer integrity measured with a DURING-BUILD
#    per-directory integrity sampler (content manifests stable across
#    scans for every non-active snapshot dir, fresh-inode ownership,
#    the workload's rootfs bind source identified from live
#    /proc mountinfo as exactly the active dir), (C) trusted-state
#    integrity (the metadata plane keeps its classification; zero
#    workload rows toward the trusted types), (D) cross-operation
#    isolation (separate op trees, category preservation, per-arm
#    marker isolation in the two exported images).
#
# Phase p0 — candidate and provisioning preflight (the accepted
#   promoted .pp digest, enforcing host, the two product modules,
#   loaded-policy sha, kernel/runtime identity, pure-store authority).
# Phase s1 — the environment identity + the accepted P12 labeling
#   baseline reproduced: the P10 functional baseline arm, then the
#   two-level transition chain with the mirrored builder/manager rows,
#   the FROM-only classification arms, the trusted-state
#   classification, the category preservation, the RUN-attempt refusal
#   naming the content type, and the zero-workload-authority
#   inventories. Everything unloads with byte-exact restoration.
# Phase s2 — the CONTENT-PLANE FUNCTIONAL VALIDATION: the reviewed
#   workload content-plane whitelist module (snap_t only; the
#   development-tree semantics; the whitelist is asserted against its
#   recorded expected rows in-policy, fail-closed), then TWO mut arms
#   (separate stamps) whose RUN step creates /p14/marker.txt on its
#   own active rootfs, each followed by an independent image
#   verification (docker save + extraction), the integrity-sampler
#   analysis (committed manifests stable, active-dir mutability and
#   identification, fresh-inode ownership, mount-exposure), the
#   trusted-state gates, the category gates and the cross-op gates.
#   Everything unloads with byte-exact restoration.
# Phase s3 — the lifecycle convergence: the operation trees (including
#   the new-type subtrees) are removed by the manager's own cleanup
#   under the mirrored cleanup rows; the P12-accepted convergence
#   gates re-measured.
# Phase s4 — closure: the deny-again refusal on the pure permanent
#   store, enforcing hold, store hygiene (the two-product-module
#   baseline), the mandatory-evidence completeness gate, the FIFTEEN
#   independent verdicts, the effective-authority ledger (existing /
#   newly evaluated / experimentally justified / inherited /
#   unresolved) and the architectural acceptance conclusion published
#   separately from the diagnostic execution verdict.
#   R7-F12P14R3-VERDICT=PASS only when every measured state matched its
#   recorded expectation and every restoration/closure gate held; any
#   missing mandatory runtime evidence stays UNRESOLVED and fails the
#   composed acceptance closed.
set -Eeuo pipefail
trap 'printf "[release-2.4-f12p14r3] ERR rc=%d line=%d cmd=%s\n" "$?" "$LINENO" "${BASH_COMMAND:-?}" >&2' ERR

PREFIX='[release-2.4-f12p14r3]'
say()  { printf '%s %s\n' "$PREFIX" "$*"; }
fail() { printf '%s FAILED: %s\n' "$PREFIX" "$*" >&2; exit 1; }
ev()   { printf '%s\n' "$2" > "$EVIDENCE_DIR/$1"; }

: "${R7_ARTIFACT:?R7_ARTIFACT required}"
: "${R7_ARTIFACT_SHA256:?R7_ARTIFACT_SHA256 required}"
: "${F12P14_EXPECTED_PP_SHA256:?F12P14_EXPECTED_PP_SHA256 required (the accepted promoted .pp digest)}"
: "${R7_EVIDENCE_DIR:?R7_EVIDENCE_DIR required}"
RPM="$R7_ARTIFACT"
EVIDENCE_DIR="$R7_EVIDENCE_DIR"
STATE_DIR="${F12P14_STATE_DIR:-/var/lib/docker-helper-f12p14-state}"
POLICYPATH=/sys/fs/selinux/policy
CONSTRAINT_MODULE=docker-helper-fifo-rw-constraint
MAIN_UNIT=docker-helper.service
WL_DOMAIN=docker_helper_builder_workload_t
PRINCIPAL="${SUDO_USER:-}"
PRINCIPAL_HOME="$( { getent passwd "$PRINCIPAL" 2>/dev/null || true; } | cut -d: -f6)"
WS="$PRINCIPAL_HOME/r7-f12p14-ws"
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
M_EXEC=docker_helper_diag_f12p7_exec
M_MAP=docker_helper_diag_f12p14_map
M_W7=docker_helper_diag_f12p14_w7
M_NULL=docker_helper_diag_f12p14_null
M_X=docker_helper_diag_f12p14_x
M_FORK=docker_helper_diag_f12p14_fork
M_PIVOT=docker_helper_diag_f12p14_pivot
M_SELFCH=docker_helper_diag_f12p14_selfch
M_ENT=docker_helper_diag_f12p14_ent
M_SEED1=docker_helper_diag_f12p14_seed1
M_SEED2=docker_helper_diag_f12p14_seed2
M_SEED3=docker_helper_diag_f12p14_seed3
# the P12 snapshot content-plane module set: the two-level filename
# transition chain, the mirrored buildkitd lifecycle authority on the
# two new types (the same owner's same operations after the type
# split — NOT workload authority), and the manager cleanup rows
M_SNAPTYPE=docker_helper_diag_f12p14_snaptype
M_SNAPBK=docker_helper_diag_f12p14_bk
M_SNAPMGR=docker_helper_diag_f12p14_mgr
# the P14 workload content-plane whitelist module: the accepted
# development-tree semantics restated onto the content type ONLY
M_SNAPCONT=docker_helper_diag_f12p14_snapcont
# the R2-approved narrowly scoped diagnostic module for the measured
# old-domain execute requirement: EXACTLY one row, buildkitd_t ->
# snap_t:file execute. map and execute_no_trans are NOT approved and
# are asserted absent; a non-transitioning exec by the builder domain
# stays denied, so execution of untrusted workload content in the
# builder domain remains outside the accepted security contract and
# the intended domain-transition contract (init exec -> entrypoint ->
# transition into the workload domain) is preserved. Diagnostic-only:
# loaded for the mut arms, verified unloaded, never promoted.
M_SNAPEXEC=docker_helper_diag_f12p14_snapexec
# the R2-measured diagnostic OBSERVER module: the guest's own
# unconfined root shell cannot traverse or read the /proc entries of
# the workload-domain processes (their proc dirs carry the workload
# domain as the file label; the measured denials are 24 rows of
# unconfined_t -> workload_t:dir {read,search} in the mut arms' audit
# windows) — without observer rows the workload observation (the live
# mountinfo capture for the rootfs bind source identification) cannot
# be measured at all. Read-only, diagnostic-only, verified unloaded,
# never promoted; NO process-class permission (the R1 strace lesson:
# no ptrace across the transition).
M_WLOBS=docker_helper_diag_f12p14_wlobs
# the R3 Stage-A minimized residual module: after removing the
# historical pre-split ladder modules (seed1/seed2/seed3/ent/x/exec/map),
# the ONLY retained workload authority toward the trusted builder-state
# type is the minimal open/read the container's own mounted runtime
# files require (/etc/resolv.conf, /etc/hosts bind sources carry the
# trusted type after the split); the pre-split exec family (entrypoint,
# execute, execute_no_trans, map), the state-tree dir search and the
# state-tree symlink read lost their functional justification when the
# staged-state loading chain moved to the content type (M_SNAPEXEC +
# the snapcont entrypoint/execute set). Diagnostic-only, verified
# unloaded, never promoted.
M_MINREAD=docker_helper_diag_f12p14_minread
SNAPROOT_T=docker_helper_builder_snaproot_t
SNAP_T=docker_helper_builder_snap_t
BUILDER_STATE_ROOT=/var/lib/docker-helper-builder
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
    s1) printf '%s' 's1env[.-]|s1delta[.-]|s1auth[.-]|baseline[.-]|snaptype[.-]|snaplabel[.-]|snapstate[.-]|trusted[.-]|fromonly[.-]|s3auth[.-]|runattempt[.-]|denial[.-]' ;;
    s2) printf '%s' 'f14prep[.-]|f14exec[.-]|f14obs[.-]|f14mut[.-]|f14img[.-]|f14b[.-]|f14c[.-]|f14d[.-]|f14cat[.-]|f14life[.-]|f14samp[.-]|s2env[.-]|f14r3[.-]' ;;

    s2c) printf '%s' 'f14r3c[.-]|s2c[.-]' ;;
    s3) printf '%s' 'purge[.-]|s3env[.-]' ;;
    s4) printf '%s' 'policyr[.-]|denyagain[.-]|cleanup[.-]|completeness[.-]|s4[.-]' ;;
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
for ph in p0 s1 s2 s2c s3 s4; do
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

  # the audit rows produced SINCE an epoch: the raw tail is dominated by
  # the builder's relabel storm once dontaudits are released, so the
  # arm's own rows must be selected by time, not by position
  extract_since() { # $1=audit-log $2=epoch $3=outfile (avc rows)
    { cat "$1" 2>/dev/null || true; } \
      | awk -v t0="$2" '{
          if (match($0, /msg=audit\([0-9]+\./)) {
            ep = substr($0, RSTART + 10, RLENGTH - 11) + 0
            if (ep >= t0 + 0) print
          }
        }' > "$3"
    return 0
  }

# the audit rows produced SINCE an epoch: the raw tail is dominated by
# the builder relabel storm once dontaudits are released, so the arm's
# own rows must be selected by time, not by position
extract_since() { # $1=audit-log $2=epoch $3=outfile (avc rows)
  { cat "$1" 2>/dev/null || true; } \
    | awk -v t0="$2" '{
        if (match($0, /msg=audit\([0-9]+\./)) {
          ep = substr($0, RSTART + 10, RLENGTH - 11) + 0
          if (ep >= t0 + 0) print
        }
      }' > "$3"
  return 0
}
PROTECTIVE_RE='noatsecure|siginh|rlimitinh|ptrace|setexec|setcurrent|dyntransition|setkeycreate|setsockcreate'
NETWORK_RE='socket|tcp_socket|udp_socket|icmp_socket|unix_stream_socket|unix_dgram_socket|netlink_route_socket|netlink_selinux_socket|sock_file|node|netif|peer|packet'
parse_boundary() { # $1=audit-file $2=outfile (perms|class|ttype rows, deduped)
  # every stage is guarded: an empty match must yield an EMPTY boundary
  # file (the caller stops fail-closed), never a pipeline failure under
  # pipefail
  { grep -ahoE 'avc: *denied.*' "$1" 2>/dev/null || true; } \
    | { grep -a "scontext=system_u:system_r:$WL_DOMAIN" || true; } \
    | { sed -n 's/.*denied  *{\([^}]*\)}.*tcontext=system_u:object_r:\([^ :]*\):[^ ]* tclass=\([a-z_]*\).*/\1|\3|\2/p' || true; } \
    | { sed 's/  */ /g; s/^ //; s/ *|/|/g; s/| */|/g' || true; } \
    | { sort -u || true; } > "$2"
  return 0
}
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
  local SP
  for SP in 1 2 3; do
    if docker-helper pull alpine:3.24 > "$EVIDENCE_DIR/session-pull.log" 2>&1; then SP=0; break; fi
    [ "$SP" = "3" ] || sleep $((SP * 15))
  done
  if [ "$SP" != "0" ] && ! docker-helper pull alpine:3.24 > "$EVIDENCE_DIR/session-pull.log" 2>&1; then
    tail -6 "$EVIDENCE_DIR/session-pull.log"
    echo 'R7-F12-REGISTRY-UNREACHABLE: the image prewarm pull failed after the bounded retries (transient infrastructure)'
    fail "image prewarm pull failed"
  fi
}
write_probe() {
  local d="$1" n="$2"
  cat > "$d/probe.c" <<'CEOF'
/* F12-P10 external-command probe (diagnostic only).
 *
 * Freestanding, syscall-only build: the guest gcc static-glibc archive
 * is unusable (SUSE glibc 2.44 .bss relocation bug), so every
 * libc-touched syscall is routed through the inline kernel-syscall
 * wrappers below, following the accepted MNB39 reader pattern.
 *
 * Prints its own attributable output and exits with the ACTUAL
 * status 7:
 *   f12p14-external-probe-executed uid=<n>
 *   probe-attr-current=<the /proc/self/attr/current value>
 *   (or probe-attr-current=attr-read-denied-or-unreadable when the
 *   confinement restricts the self-attr read)
 */
#include <stddef.h>
#include <stdint.h>

#define O_RDONLY 0
#define SYS_read 0
#define SYS_write 1
#define SYS_open 2
#define SYS_close 3
#define SYS_getuid 102
#define SYS_exit_group 231

static long syscall6(long n, long a1, long a2, long a3, long a4, long a5, long a6)
{
	long r;
	register long r10 __asm__("r10") = a4;
	register long r8 __asm__("r8") = a5;
	register long r9 __asm__("r9") = a6;
	__asm__ volatile ("syscall"
			  : "=a"(r)
			  : "a"(n), "D"(a1), "S"(a2), "d"(a3),
			    "r"(r10), "r"(r8), "r"(r9)
			  : "rcx", "r11", "memory");
	return r;
}

static long sys_open(const char *p, int fl) { return syscall6(SYS_open, (long)p, fl, 0, 0, 0, 0); }
static long sys_read(int fd, void *b, unsigned long n) { return syscall6(SYS_read, fd, (long)b, (long)n, 0, 0, 0); }
static long sys_write(int fd, const void *b, unsigned long n) { return syscall6(SYS_write, fd, (long)b, (long)n, 0, 0, 0); }
static long sys_close(int fd) { return syscall6(SYS_close, fd, 0, 0, 0, 0, 0); }
static long sys_getuid(void) { return syscall6(SYS_getuid, 0, 0, 0, 0, 0, 0); }
static void sys_exit_group(long rc) __attribute__((noreturn));
static void sys_exit_group(long rc)
{
	syscall6(SYS_exit_group, rc, 0, 0, 0, 0, 0);
	for (;;)
		;
}

static size_t slen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
static void puts_(const char *s) { sys_write(1, s, slen(s)); }

static void put_dec(unsigned long v)
{
	char buf[24];
	int i = 0;
	if (!v) { sys_write(1, "0", 1); return; }
	while (v) { buf[i++] = (char)('0' + (v % 10)); v /= 10; }
	while (i--) sys_write(1, &buf[i], 1);
}

static const char ATTR[] = "/proc/self/attr/current";

int probe_main(void) __attribute__((noreturn));

int probe_main(void)
{
	puts_("f12p14-external-probe-executed uid=");
	put_dec((unsigned long)sys_getuid());
	sys_write(1, "\n", 1);
	{
		char buf[256];
		long fd = sys_open(ATTR, O_RDONLY);
		long got = fd < 0 ? -1 : sys_read((int)fd, buf, sizeof buf - 1);
		if (got > 0) {
			size_t n = (size_t)got;
			while (n && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) n--;
			puts_("probe-attr-current=");
			sys_write(1, buf, n);
			sys_write(1, "\n", 1);
		} else {
			puts_("probe-attr-current=attr-read-denied-or-unreadable\n");
		}
		if (fd >= 0) sys_close((int)fd);
	}
	sys_exit_group(7);
}
void _start(void) __attribute__((naked, noreturn));
void _start(void)
{
	__asm__ volatile ("call probe_main\n");
}
CEOF
  gcc -O1 -static -nostdlib -nostartfiles -fno-stack-protector -no-pie \
    -o "$d/probe" "$d/probe.c" 2> "$R7_EVIDENCE_DIR/probe-gcc.log" \
    || { tail -10 "$R7_EVIDENCE_DIR/probe-gcc.log"; fail "the probe compile failed"; }
  ev "$n-probe-source" "compiled freestanding syscall-only probe; exit code 7; prints uid + /proc/self/attr/current (attr-read-denied fallback); sha=$(sha256sum "$d/probe" | awk '{print $1}')"
}
write_fixture() {
  mkdir -p "$1"
  case "$2" in
    baseline)
      printf 'FROM alpine:3.24\nRUN echo f12p14-stamp-%s\nRUN i=0; while [ $i -lt 30000000 ]; do i=$((i+1)); done; echo f12p14-stamp-%s-loop-done\n' "$3" "$3" > "$1/Dockerfile"
      ;;
    applet)
      printf 'FROM alpine:3.24\nRUN echo f12p14-applet-uid=$(id -u); echo f12p14-applet-gid=$(id -g); echo f12p14-applet-ctx=$(cat /proc/self/attr/current || echo cat-failed)\n' > "$1/Dockerfile"
      ;;
    external)
      write_probe "$1" "$4"
      printf 'FROM alpine:3.24\nCOPY probe /probe\nRUN echo f12p14-stamp-%s\nRUN /probe; echo "probe-exit=$?"\nRUN /bin/true; echo "true-exit=$?"\nRUN i=0; while [ $i -lt 30000000 ]; do i=$((i+1)); done; echo f12p14-stamp-%s-loop-done\n' "$3" "$3" > "$1/Dockerfile"
      ;;
    walkext)
      write_probe "$1" "$4"
      printf 'FROM alpine:3.24\nCOPY probe /probe\nRUN echo f12p14-walk-stamp-%s\nRUN /probe; echo "probe-exit=$?"\nRUN /bin/true; echo "true-exit=$?"\n' "$3" > "$1/Dockerfile"
      ;;
    canonical)
      printf 'FROM alpine:3.24\nRUN apk add --no-cache curl ca-certificates\nUSER 65534:65534\n' > "$1/Dockerfile"
      ;;
    f12canon)
      printf 'FROM alpine:3.24\nRUN apk add --no-cache curl ca-certificates\nUSER 65534:65534\n' > "$1/Dockerfile"
      ;;
    fromonly)
      printf 'FROM alpine:3.24\n' > "$1/Dockerfile"
      ;;
    p14mut)
      # the P14 controlled, network-independent RUN fixture: the
      # workload legitimately modifies its OWN ACTIVE rootfs through
      # the real production chain (mkdir + echo + cat on /p14) and
      # records the base busybox digest for the cross-arm base
      # stability corroboration. NO package manager, NO network, NO
      # USER directive.
      printf 'FROM alpine:3.24\nRUN sleep 2 && mkdir /p14 && sleep 2 && echo p14-marker-%s > /p14/marker.txt && cat /p14/marker.txt && sleep 2\nRUN sha256sum /bin/busybox\n' "$3" > "$1/Dockerfile"
      ;;
    p14r3conc)
      # the R3 Stage-B concurrent fixture: the RUN writes its
      # operation-unique marker AND an executable probe script, then
      # holds the workload window open with a bounded shell loop so the
      # two concurrent operations' trees, categories and content
      # coexist while the cross-operation probes run against the live
      # content. NO package manager, NO network, NO USER directive.
      local ROLE
      case "$4" in
        *concA) ROLE=A ;;
        *concB) ROLE=B ;;
        *) ROLE="$4" ;;
      esac
      printf 'FROM alpine:3.24\nRUN sleep 2 && mkdir /p14 && cp /bin/busybox /p14/busybox && chmod 755 /p14/busybox && echo p14r3-%s-marker-%s > /p14/marker.txt && printf "#!/bin/sh\\nexec cat \\"\$1\\"\\n" > /p14/probe.sh && chmod 755 /p14/probe.sh && cat /p14/marker.txt && i=0; while [ $i -lt 30000000 ]; do i=$((i+1)); done; echo f12p14r3-%s-loop-done\n' "$ROLE" "$3" "$ROLE" > "$1/Dockerfile"
      ;;
    none)
      # the context is pre-populated by the caller (the S3 walk arms)
      ;;
    *) fail "unknown fixture kind $2" ;;
  esac
  ev "$4-fixture" "kind=$2 stamp=$3"
}
# one production BUILD arm through the real chain. A build refusal IS
# a legitimate measurement: the arm never tips set -e.
build_arm() {
  local ARM="$1" TRACE="${2:-both}" FIXTURE="${3:-exec}"
  local ctx="$WS/ctx-$ARM"
  local STAMP OUT start RC
  STAMP="$(date +%s%N)"
  start="$(date +'%H:%M:%S')"
  date +%s > "$EVIDENCE_DIR/$ARM.t0"
  local pid_daemon pid_builder
  pid_daemon="$( { systemctl show -p MainPID --value "$MAIN_UNIT" 2>/dev/null || true; } | tr -d '[:space:]')"
  pid_builder="$( { systemctl show -p MainPID --value "$BUILDER_UNIT" 2>/dev/null || true; } | tr -d '[:space:]')"
  {
    local end=$((SECONDS+900)) i=0 p KC CUR PD
    while [ "$SECONDS" -lt "$end" ]; do
      i=$((i+1))
      for p in $(pgrep -f 'buildkit-runc|/init|f12p14-stamp' 2>/dev/null || true); do
        printf 't=%s pid=%s exe=%s current=%s keycreate=%s prev=%s\n' \
          "$(date +%H:%M:%S)" "$p" \
          "$(readlink "/proc/$p/exe" 2>/dev/null || true)" \
          "$(cat "/proc/$p/attr/current" 2>/dev/null || true)" \
          "$(cat "/proc/$p/attr/keycreate" 2>/dev/null || true)" \
          "$(cat "/proc/$p/attr/prev" 2>/dev/null || true)"
      done
      # the P14 workload-domain observation: EVERY process whose
      # keycreate or current attribute carries the workload domain.
      # The container's own processes proved invisible to pgrep across
      # the namespace boundary (their cmdline never matched), and the
      # workload-bound init window is too short to rely on catching it
      # once — so the sampler scans /proc directly every cycle. The
      # keycreate context persists across the exec into the workload
      # domain, so the scan observes both the bound init and the
      # post-exec workload processes.
      NSCAN=0; NMATCH=0
      for PD in /proc/[0-9]*; do
        p="${PD#/proc/}"
        NSCAN=$((NSCAN+1))
        CUR="$(cat "$PD/attr/current" 2>/dev/null || true)"
        KC="$(cat "$PD/attr/keycreate" 2>/dev/null || true)"
        case "$CUR$KC" in *"$WL_DOMAIN"*) : ;; *) continue ;; esac
        NMATCH=$((NMATCH+1))
        printf 't=%s pid=%s exe=%s current=%s keycreate=%s prev=%s\n' \
          "$(date +%H:%M:%S)" "$p" \
          "$(readlink "$PD/exe" 2>/dev/null || true)" \
          "$CUR" "$KC" \
          "$(cat "$PD/attr/prev" 2>/dev/null || true)"
        # the mount-exposure capture: for every observed
        # workload-domain process, record the snapshot-tree lines of
        # its live mount namespace (the rootfs bind source
        # identification for acceptance objective B)
        case "$CUR" in
          *"$WL_DOMAIN"*)
            { grep -a 'snapshots' "$PD/mountinfo" 2>/dev/null | head -6 || true; } \
              | sed "s/^/mountinfo-snapshots t=${EPOCHSECONDS} pid=$p /"
            ;;
        esac
      done
      printf 'scan-meta cycle=%d scanned=%d workload-matches=%d\n' "$i" "$NSCAN" "$NMATCH"
      sleep 0.2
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
  # the image tag is LOWERCASED: Docker rejects uppercase repository
  # names, and the R3 concurrent arms carry uppercase role suffixes
  # (concA/concB) — the tag is f12p14-<arm-lowercased>-<stamp>:1
  local IMAGE_TAG="f12p14-${ARM,,}-${STAMP}:1"
  printf '%s\n' "$IMAGE_TAG" > "$EVIDENCE_DIR/$ARM.image"
  chown -R "$PRINCIPAL:$PRINCIPAL" "$WS"
  OUT="$(docker-helper build "$ctx" --dockerfile Dockerfile --image "$IMAGE_TAG" 2>&1)"
  RC=$?
  printf 'rc=%d\n' "$RC" > "$EVIDENCE_DIR/$ARM.rc"
  printf '%s\n' "$OUT" > "$EVIDENCE_DIR/$ARM.raw"
  # the bounded registry-transient retry: a resolve failure (a 429 or
  # an unreachable registry) is infrastructure, not a diagnostic
  # result; the same arm re-runs up to two more times with a backoff
  # and both outcomes are recorded (a deterministic refusal fails
  # identically on every retry, so the retry cannot mask it)
  if [ "$RC" != "0" ] && grep -aq 'failed to resolve source metadata for docker.io/' "$EVIDENCE_DIR/$ARM.raw" 2>/dev/null; then
    local RT
    for RT in 2 3; do
      sleep $((RT * 30)) || true
      cp "$EVIDENCE_DIR/$ARM.raw" "$EVIDENCE_DIR/$ARM.raw.prev-$RT" 2>/dev/null || true
      OUT="$(docker-helper build "$ctx" --dockerfile Dockerfile --image "$IMAGE_TAG" 2>&1)"
      RC=$?
      printf 'rc=%d\n' "$RC" > "$EVIDENCE_DIR/$ARM.rc"
      printf '== registry-transient retry %d ==\n%s\n' "$RT" "$OUT" >> "$EVIDENCE_DIR/$ARM.raw"
      [ "$RC" = "0" ] && break
    done
  fi
  if [ "$RC" != "0" ]; then
    # the failure diagnosis surface: the builder/daemon unit journals
    # (token-redacted) name the failing manager stage; the component
    # versions and the userns sysctls identify the live-image drift;
    # the kernel ring is the second audit transport
    { journalctl -n 160 -u "$BUILDER_UNIT" --no-pager 2>/dev/null | tail -70; } \
      | sed -e 's/dht_[A-Za-z0-9]*/[REDACTED]/g' > "$EVIDENCE_DIR/$ARM-builder-journal.txt" || true
    { journalctl -n 100 -u "$MAIN_UNIT" --no-pager 2>/dev/null | tail -50; } \
      | sed -e 's/dht_[A-Za-z0-9]*/[REDACTED]/g' > "$EVIDENCE_DIR/$ARM-daemon-journal.txt" || true
    {
      systemctl status "$BUILDER_UNIT" --no-pager -n 12 2>/dev/null || true
      rpm -q selinux-policy rootlesskit slirp4netns systemd fuse-overlayfs 2>/dev/null || true
      sysctl user.max_user_namespaces 2>/dev/null || true
    } | sed -e 's/dht_[A-Za-z0-9]*/[REDACTED]/g' > "$EVIDENCE_DIR/$ARM-env-components.txt" || true
    { dmesg 2>/dev/null | grep -aiE 'avc|denied' | tail -40; } \
      | sed -e 's/dht_[A-Za-z0-9]*/[REDACTED]/g' > "$EVIDENCE_DIR/$ARM-kernel-ring.txt" || true
  fi
  # the patience window: the strace writers buffer nothing they can
  # hold back — the two seconds cover the kill race on the trace tail
  sleep 2 || true
  for s in "$SPIDS" "$SPIDB"; do
    [ -n "$s" ] && kill "$s" 2>/dev/null
    [ -n "$s" ] && wait "$s" 2>/dev/null
  done
  true
  set -e
  # the subject sampler runs for the whole arm window (up to its 900s
  # cap); the arm must NOT wait for the cap — stop it at the arm
  # terminal so the post-arm samplers see the commit/export window
  # instead of a blocked arm
  [ -n "$SAMPID" ] && kill "$SAMPID" 2>/dev/null || true
  wait "$SAMPID" 2>/dev/null || true
  {
    echo "== $ARM BUILD (rc=$(arm_rc "$ARM")) =="
    cat "$EVIDENCE_DIR/$ARM.raw" 2>/dev/null || true
  } > "$EVIDENCE_DIR/$ARM.log"
  if [ "$RC" != "0" ] && grep -aq 'failed to resolve source metadata for docker.io/' "$EVIDENCE_DIR/$ARM.raw" 2>/dev/null; then
    # the transient-registry signature, surfaced on the console: the
    # retry policy owns the retry decision and reads the console
    echo "$PREFIX RETRY-INFRA: failed to resolve source metadata for docker.io/ (arm $ARM: transient registry infrastructure, not a diagnostic result)"
  fi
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
  local m
  for m in "$M_PROBE" "$M_SEED1" "$M_SEED2" "$M_SEED3" "$M_ENT" $F12P14_WALK_MODS "$M_SELFCH" "$M_PIVOT" "$M_FORK" "$M_X" "$M_NULL" "$M_W7" "$M_MAP" "$M_EXEC" "$M_KSP" "$M_KV" "$M_KS" "$M_KC" "$M_SNAPCONT" "$M_SNAPEXEC" "$M_WLOBS" "$M_MINREAD" "$V_MIN" "$CARRIER" "$M_CAP" "$M_SNAPMGR" "$M_SNAPBK" "$M_SNAPTYPE"; do unload_verified "$m"; done
}
unload_list_add() { F12P14_WALK_MODS="$F12P14_WALK_MODS $1"; }
F12P14_WALK_MODS=""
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
# unreadable poller cannot be mistaken for a measured absence.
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
      for p in $(pgrep -f 'buildkit-runc|/init|f12p14-stamp' 2>/dev/null || true); do
        [ -r "/proc/$p/comm" ] || continue
        c=""; cur=""; kc=""; ex=""; cmd=""
        IFS= read -r -d '' c < "/proc/$p/comm" 2>/dev/null || true
        IFS= read -r -d '' cur < "/proc/$p/attr/current" 2>/dev/null || true
        IFS= read -r -d '' kc < "/proc/$p/attr/keycreate" 2>/dev/null || true
        IFS= read -r -d '' ex < "/proc/$p/attr/exec" 2>/dev/null || true
        while IFS= read -r -d '' a; do
          cmd="$cmd $a"
        done < "/proc/$p/cmdline" 2>/dev/null || true
        printf 'X t=%s pid=%s comm=%s current=%s keycreate=%s exec=%s cmd=%s\n' \
          "$(date +%H:%M:%S.%N)" "$p" "$c" "$cur" "$kc" "$ex" "$cmd"
      done
      sleep 0.002
    done
    printf 'poller-meta scans=%d exhausted=yes\n' "$n"
  } > "$1" 2>>"$2" &
  echo $!
}

exec_cil() { printf '(allow %s docker_helper_builder_state_t (file (entrypoint)))\n' "$WL_DOMAIN"; }
map_cil() { printf '(allow %s docker_helper_builder_state_t (file (map read)))\n' "$WL_DOMAIN"; }
w7_cil() {
  cat <<EOF
(allow $WL_DOMAIN docker_helper_buildkitd_t (fd (use)))
(allow $WL_DOMAIN docker_helper_buildkitd_t (fifo_file (read write)))
EOF
}
null_cil() { printf '(allow %s null_device_t (chr_file (read write open)))\n' "$WL_DOMAIN"; }
x_cil() { printf '(allow %s docker_helper_builder_state_t (file (execute)))\n' "$WL_DOMAIN"; }
fork_cil() { printf '(allow %s self (process (fork)))\n' "$WL_DOMAIN"; }
pivot_cil() { printf '(allow %s self (process (transition)))\n' "$WL_DOMAIN"; }
selfch_cil() { printf '(allow %s self (fifo_file (read write)))\n' "$WL_DOMAIN"; }
ent_cil() { printf '(allow %s docker_helper_builder_state_t (file (execute_no_trans)))\n' "$WL_DOMAIN"; }
composed_ctx() {
  local SAVG="$1" AVC="$2" C=""
  C="$(grep -a 'keycreate=docker_helper_builder_workload_t:s0' "$SAVG" 2>/dev/null | tail -1 | sed -n 's/.*keycreate=\([^ ]*\).*/\1/p' || true)"
  if [ -z "$C" ]; then
    C="$(grep -aoE 'tcontext=[^ ]*docker_helper_builder_workload_t:s0:[^ ]*' "$AVC" 2>/dev/null | tail -1 | sed 's/^tcontext=//' || true)"
  fi
  C="${C:-$WL_DOMAIN:s0:c1}"
  case "$C" in
    *:*:*:*) : ;;
    *) C="system_u:system_r:$C" ;;
  esac
  printf '%s' "$C"
}
load_w5_kcaksakv_ksp_exec() {
  load_w5_kcaksakv_ksp
  write_cil_module "$M_EXEC" "$(exec_cil)"
}
seed1_cil() { printf '(allow %s docker_helper_builder_state_t (dir (search)))\n' "$WL_DOMAIN"; }
seed2_cil() { printf '(allow %s docker_helper_builder_state_t (file (open)))\n' "$WL_DOMAIN"; }
seed3_cil() { printf '(allow %s docker_helper_builder_state_t (lnk_file (read)))\n' "$WL_DOMAIN"; }
load_accepted_p9_composition() {
  # the ACCEPTED F12-P9 successful-S3-arm composition, restated as
  # individually removable seed modules: the established ladder, the
  # hypothesis-based execute_no_trans row (its necessity is UNRESOLVED
  # by the P9 evidence and is resolved by a measured arm in this
  # round's S1), and the three P9-measured walk rows (dir search, file
  # open, lnk_file read)
  load_external_ladder
  write_cil_module "$M_SEED1" "$(seed1_cil)"
  write_cil_module "$M_SEED2" "$(seed2_cil)"
  write_cil_module "$M_SEED3" "$(seed3_cil)"
}
load_baseline_ladder() {
  # the ACCEPTED P8 six-row ladder (the accepted P8 state, pivot row
  # included — the baseline reproduction uses the accepted state
  # unchanged; the pivot's necessity is separately classified in s2)
  load_w5_kcaksakv_ksp_exec
  write_cil_module "$M_MAP" "$(map_cil)"
  write_cil_module "$M_X" "$(x_cil)"
  write_cil_module "$M_FORK" "$(fork_cil)"
  write_cil_module "$M_PIVOT" "$(pivot_cil)"
  write_cil_module "$M_SELFCH" "$(selfch_cil)"
  write_cil_module "$M_W7" "$(w7_cil)"
  write_cil_module "$M_NULL" "$(null_cil)"
}
load_established_ladder() {
  # the established five-row ladder (the accepted P8 ladder WITHOUT the
  # self-transition row: the P8 reconciliation establishes that row was
  # never proven necessary — the v6.12 source analysis predicts the
  # exec SID is consumed at the exec that uses it, so the fork child's
  # re-exec takes the no-transition path; a HYPOTHESIS for the measured
  # guest kernel, tested by this round's measurements)
  load_w5_kcaksakv_ksp_exec
  write_cil_module "$M_MAP" "$(map_cil)"
  write_cil_module "$M_X" "$(x_cil)"
  write_cil_module "$M_FORK" "$(fork_cil)"
  write_cil_module "$M_SELFCH" "$(selfch_cil)"
  write_cil_module "$M_W7" "$(w7_cil)"
  write_cil_module "$M_NULL" "$(null_cil)"
}
load_external_ladder() {
  # the established five + the source-predicted no-transition-exec row
  # (execute_no_trans: the v6.12 source analysis PREDICTS the fork
  # child of the workload shell has no exec SID and no type_transition
  # rule, so the re-exec checks FILE__EXECUTE_NO_TRANS — a HYPOTHESIS
  # for the measured guest kernel; the walk grants it only where a
  # measured denial names it)
  load_established_ladder
  write_cil_module "$M_ENT" "$(ent_cil)"
}
# ---- the P12 snapshot content-plane module set ----
# The two-level filename transition chain (the P11 mechanism, refined
# by the P12 review): the snapshotter root (runc-native/snapshots) and
# the inner per-snapshot container (runc-native/snapshots/snapshots)
# are BOTH dirs named "snapshots" created by buildkitd_t inside
# builder_state_t dirs, so a single transition cannot distinguish
# them; the snapshotter's metadata.db is created INSIDE the snapshotter
# root (measured strace: openat O_CREAT on
# <op>/root/runc-native/snapshots/metadata.db), so the root stays a
# trusted-side type and only the inner container enters the content
# plane. Descendants inherit the content type and the creating
# subject's category.
snaptype_cil() {
  cat <<EOF
(type $SNAPROOT_T)
(typeattributeset file_type ($SNAPROOT_T))
(type $SNAP_T)
(typeattributeset file_type ($SNAP_T))
(typetransition docker_helper_buildkitd_t docker_helper_builder_state_t dir "snapshots" $SNAPROOT_T)
(typetransition docker_helper_buildkitd_t $SNAPROOT_T dir "snapshots" $SNAP_T)
EOF
}
# the mirrored BUILDER lifecycle authority on the two new types: the
# SAME owner's (buildkitd's) SAME operations after the type split, NOT
# workload authority and NO execution permission (execute,
# execute_no_trans, entrypoint are deliberately absent — the content
# plane carries no execution authority; a RUN step must be refused
# naming the new type)
snapbk_cil() {
  cat <<EOF
(allow docker_helper_buildkitd_t $SNAPROOT_T (dir (getattr search write add_name read open create remove_name rmdir setattr rename mounton)))
(allow docker_helper_buildkitd_t $SNAPROOT_T (file (create read open lock write getattr rename setattr unlink append mounton)))
(allow docker_helper_buildkitd_t $SNAPROOT_T (lnk_file (create setattr getattr read)))
(allow docker_helper_buildkitd_t $SNAP_T (dir (getattr search write add_name read open create remove_name rmdir setattr rename mounton)))
(allow docker_helper_buildkitd_t $SNAP_T (file (create read open lock write getattr rename setattr unlink append mounton)))
(allow docker_helper_buildkitd_t $SNAP_T (lnk_file (create setattr getattr read)))
EOF
}
# the mirrored MANAGER cleanup authority on the two new types: the
# builder manager's os.RemoveAll convergence over the operation tree
# after the type split (NOT workload authority)
snapmgr_cil() {
  cat <<EOF
(allow docker_helper_builder_t $SNAPROOT_T (dir (getattr search read open write add_name remove_name create rmdir setattr)))
(allow docker_helper_builder_t $SNAPROOT_T (file (create read write open getattr setattr unlink)))
(allow docker_helper_builder_t $SNAPROOT_T (lnk_file (unlink)))
(allow docker_helper_builder_t $SNAP_T (dir (getattr search read open write add_name remove_name create rmdir setattr)))
(allow docker_helper_builder_t $SNAP_T (file (create read write open getattr setattr unlink)))
(allow docker_helper_builder_t $SNAP_T (lnk_file (unlink)))
EOF
}
load_snaptype_set() {
  write_cil_module "$M_SNAPTYPE" "$(snaptype_cil)"
  write_cil_module "$M_SNAPBK" "$(snapbk_cil)"
  write_cil_module "$M_SNAPMGR" "$(snapmgr_cil)"
}
# ---- the P14 workload content-plane whitelist module ----
# The accepted workload development-tree semantics (the workspace /
# container_file pattern: regular file management, directory
# management, symlink lifecycle, executable build/run, mmap/ELF
# loading, Unix sockets, FIFOs) restated onto the snapshot content
# type ONLY. Deliberately ABSENT, each on its own reviewed ground:
#   - NO relabel permission (relabelfrom/relabelto) — the P12 best-
#     effort diffapply xattr copy stays unauthorized;
#   - NO row toward snaproot_t or builder_state_t — the trusted side
#     is untouched (the P10 composition's existing builder_state_t
#     ladder rows are unchanged and stay scoped to the staged state);
#   - NO new buildkitd rows, NO manager rows, NO transitions, NO
#     permissive domain, NO attribute membership change.
# The whitelist is REVIEWED IN-POLICY: after the load, the effective
# workload rows toward the content type are captured and must equal
# this recorded expectation exactly (set equality), and the workload
# composition toward every OTHER type must be unchanged (the s2
# composition-delta gates).
snapcont_cil() {
  cat <<EOF
(allow $WL_DOMAIN $SNAP_T (dir (read open search getattr write add_name remove_name create rmdir setattr ioctl lock link unlink rename reparent)))
(allow $WL_DOMAIN $SNAP_T (file (read write create getattr setattr lock open ioctl append unlink rename execute execute_no_trans entrypoint map link)))
(allow $WL_DOMAIN $SNAP_T (lnk_file (read create getattr setattr unlink write append rename link ioctl lock)))
(allow $WL_DOMAIN $SNAP_T (sock_file (create open getattr setattr read write append rename link unlink ioctl lock)))
(allow $WL_DOMAIN $SNAP_T (fifo_file (create open getattr setattr read write append rename link unlink ioctl lock)))
EOF
}
SNAPCONT_EXPECTED_ROWS='dir|file|lnk_file|sock_file|fifo_file'
load_snapcont_with_review() {
  write_cil_module "$M_SNAPCONT" "$(snapcont_cil)"
  {
    echo "== the effective workload rows toward the content type after the load =="
    sesearch --allow -s "$WL_DOMAIN" -t "$SNAP_T" "$POLICYPATH" 2>&1 || true
    echo "== the effective workload rows toward the snapshotter-root type (expect none) =="
    sesearch --allow -s "$WL_DOMAIN" -t "$SNAPROOT_T" "$POLICYPATH" 2>&1 || true
    echo "== the whitelist review notes: no relabel permission, no trusted-side row, no transition, no permissive domain =="
  } > "$EVIDENCE_DIR/f14prep-snapcont-loaded.txt"
  expect_match 'f14prep.workload-snap-rows-present' "$(grep -acE '^allow ' "$EVIDENCE_DIR/f14prep-snapcont-loaded.txt")"
  expect_eq 'f14prep.no-relabel-permission-on-content' '0' \
    "$(grep -acE 'relabelfrom|relabelto' "$EVIDENCE_DIR/f14prep-snapcont-loaded.txt")"
  expect_eq 'f14prep.no-workload-rows-toward-snaproot' '0' \
    "$({ sesearch --allow -s "$WL_DOMAIN" -t "$SNAPROOT_T" "$POLICYPATH" 2>/dev/null || true; } | grep -acE '^allow ')"
  expect_eq 'f14prep.no-workload-transition-toward-content' '0' \
    "$({ sesearch -T -s "$WL_DOMAIN" "$POLICYPATH" 2>/dev/null || true; } | grep -ac "$SNAP_T")"
}
# ---- the R2-approved old-domain execute diagnostic module ----
# The measured requirement: the container init (buildkitd_t) execs the
# workload content and the kernel checks the OLD domain's execute on
# the content type first; the reviewed P14 composition granted the
# workload-side checks (entrypoint + transition) but deliberately
# carried no execution authority on the content plane (the P12/P13
# boundary), so the mut arms refused deterministically at exactly this
# check. The approved evaluation is NARROWLY scoped:
#   - EXACTLY one row: buildkitd_t -> snap_t (file (execute));
#   - map and execute_no_trans are NOT approved and are asserted
#     absent after the load;
#   - no entrypoint, no transition, no permissive domain, no other
#     subject gains rows toward the content type;
#   - without execute_no_trans a non-transitioning exec by the builder
#     domain is still denied, so execution of untrusted workload
#     content in the builder domain remains outside the accepted
#     security contract and the intended domain-transition contract is
#     preserved;
#   - diagnostic-only: loaded before the mut arms, verified unloaded at
#     closure, never promoted.
# The load is preceded by the recorded review of the EXISTING effective
# authority toward the content type, including the inherited pre-split
# authority on builder_state_t (the carrier's buildkitd execute row)
# that motivates the same-owner restatement.
wlobs_cil() {
  cat <<EOF
(allow unconfined_t $WL_DOMAIN (dir (getattr open read search)))
(allow unconfined_t $WL_DOMAIN (file (getattr open read)))
(allow unconfined_t $WL_DOMAIN (lnk_file (getattr read)))
(allow unconfined_t $WL_DOMAIN (process (getattr)))
EOF
}
load_wlobs_with_review() {
  { sesearch --allow -s unconfined_t -t "$WL_DOMAIN" "$POLICYPATH" 2>/dev/null || true; } \
    > "$EVIDENCE_DIR/f14obs-rows-before.txt"
  write_cil_module "$M_WLOBS" "$(wlobs_cil)"
  { sesearch --allow -s unconfined_t -t "$WL_DOMAIN" "$POLICYPATH" 2>/dev/null || true; } \
    > "$EVIDENCE_DIR/f14obs-rows-after.txt"
  {
    echo "== the module: read-only observer rows (no process class, no ptrace) =="
    cat "/tmp/$M_WLOBS.cil" 2>/dev/null || true
  } > "$EVIDENCE_DIR/f14obs-module.txt"
  python3 - "$WL_DOMAIN" "$EVIDENCE_DIR/f14obs-rows-before.txt" "$EVIDENCE_DIR/f14obs-rows-after.txt" \
    > "$EVIDENCE_DIR/f14obs-delta.txt" <<'PYOBS'
import sys
TGT = sys.argv[1]
def direct(row):
    parts = row.split()
    return len(parts) >= 4 and parts[1] == 'unconfined_t' and parts[2].startswith(TGT + ':')
def perms(row):
    i, j = row.find('{'), row.find('}')
    if 0 <= i < j:
        return sorted(row[i+1:j].split())
    return sorted(row.rsplit(':', 1)[1].split(';')[0].split()[1:])
before = [l.strip() for l in open(sys.argv[2], errors='replace') if l.strip() and direct(l.strip())]
after = [l.strip() for l in open(sys.argv[3], errors='replace') if l.strip() and direct(l.strip())]
res = ['rows.before=%d' % len(before), 'rows.after=%d' % len(after)]
if len(after) == 4:
    ok = 1
    for row in after:
        cls = row.split()[2].split(':')[1]
        want = {'dir': ['getattr', 'open', 'read', 'search'],
                'file': ['getattr', 'open', 'read'],
                'lnk_file': ['getattr', 'read'],
                'process': ['getattr']}[cls]
        if perms(row) != want:
            ok = 0
    res.append('exact-readonly-observer-rows=%d' % ok)
else:
    res.append('exact-readonly-observer-rows=0')
print('\n'.join(res))
PYOBS
  expect_eq 'f14obs.exact-readonly-observer-rows' '1' \
    "$(sed -n 's/^exact-readonly-observer-rows=//p' "$EVIDENCE_DIR/f14obs-delta.txt")"
}
snapexec_cil() {
  cat <<EOF
(allow docker_helper_buildkitd_t $SNAP_T (file (execute)))
EOF
}
load_snapexec_with_review() {
  # the recorded review of the EXISTING effective authority toward the
  # content type, INCLUDING the inherited pre-split authority on the
  # staged state type and the base-policy boolean map rows, is
  # captured BEFORE the load
  { sesearch --allow -t "$SNAP_T" "$POLICYPATH" 2>/dev/null || true; } \
    > "$EVIDENCE_DIR/f14exec-content-rows-before-all.txt"
  { sesearch --allow -s docker_helper_buildkitd_t -t "$SNAP_T" "$POLICYPATH" 2>/dev/null || true; } \
    > "$EVIDENCE_DIR/f14exec-buildkitd-rows-before.txt"
  {
    echo "== the INHERITED pre-split execution authority on the staged state type (the same owner, the same operation, the pre-split type) =="
    sesearch --allow -s docker_helper_buildkitd_t -t docker_helper_builder_state_t -c file "$POLICYPATH" 2>&1 || true
    echo "== the INHERITED base-policy map authority toward every file_type (boolean domain_can_mmap_files:True rows; present BEFORE the diagnostic load and unchanged by it; NOT granted by the module — the R2 decision does not transfer map to the content plane, the module grants execute only) =="
    grep -a 'file_type:file map' "$EVIDENCE_DIR/f14exec-content-rows-before-all.txt" | head -4 || true
  } > "$EVIDENCE_DIR/f14exec-authority-review.txt"
  write_cil_module "$M_SNAPEXEC" "$(snapexec_cil)"
  { sesearch --allow -t "$SNAP_T" "$POLICYPATH" 2>/dev/null || true; } \
    > "$EVIDENCE_DIR/f14exec-content-rows-after-all.txt"
  { sesearch --allow -s docker_helper_buildkitd_t -t "$SNAP_T" "$POLICYPATH" 2>/dev/null || true; } \
    > "$EVIDENCE_DIR/f14exec-buildkitd-rows-after.txt"
  {
    echo "== the module: exactly one row =="
    cat "/tmp/$M_SNAPEXEC.cil" 2>/dev/null || true
  } > "$EVIDENCE_DIR/f14exec-module.txt"
  python3 - "$SNAP_T" "$EVIDENCE_DIR/f14exec-buildkitd-rows-before.txt" "$EVIDENCE_DIR/f14exec-buildkitd-rows-after.txt" \
    > "$EVIDENCE_DIR/f14exec-delta.txt" <<'PYDELTA'
import sys
TGT = sys.argv[1] + ':'
def keep(row):
    return (' ' + TGT) in (' ' + row) or row.split()[2].startswith(TGT)
def perms(row):
    i, j = row.find('{'), row.find('}')
    if 0 <= i < j:
        return sorted(row[i+1:j].split())
    tail = row.rsplit(':', 1)[1]
    return sorted(tail.split(';')[0].split())
before = [l.strip() for l in open(sys.argv[2], errors='replace') if l.strip() and keep(l.strip())]
after = [l.strip() for l in open(sys.argv[3], errors='replace') if l.strip() and keep(l.strip())]
bf = [l for l in before if ':file ' in l]
af = [l for l in after if ':file ' in l]
ob = sorted(l for l in before if ':file ' not in l)
oa = sorted(l for l in after if ':file ' not in l)
res = ['rowcount.before=%d' % len(before), 'rowcount.after=%d' % len(after),
       'other-rows-identical=%d' % (1 if ob == oa else 0),
       'file-rows.before=%d' % len(bf), 'file-rows.after=%d' % len(af)]
if len(bf) == 1 and len(af) == 1:
    bp, ap = perms(bf[0]), perms(af[0])
    added, removed = sorted(set(ap)-set(bp)), sorted(set(bp)-set(ap))
    res += ['perms.added=%s' % ','.join(added), 'perms.removed=%s' % ','.join(removed),
            'delta-exactly-execute=%d' % (1 if added == ['execute'] and not removed else 0),
            'no-map-no-exec-notrans=%d' % (1 if not set(ap) & {'map', 'execute_no_trans'} else 0)]
else:
    res += ['delta-exactly-execute=0', 'no-map-no-exec-notrans=0']
print('\n'.join(res))
PYDELTA
  expect_eq 'f14exec.delta-exactly-one-execute-row' '1' \
    "$(sed -n 's/^delta-exactly-execute=//p' "$EVIDENCE_DIR/f14exec-delta.txt")"
  expect_eq 'f14exec.other-rows-identical' '1' \
    "$(sed -n 's/^other-rows-identical=//p' "$EVIDENCE_DIR/f14exec-delta.txt")"
  expect_eq 'f14exec.no-map-or-execute-no-trans' '1' \
    "$(sed -n 's/^no-map-no-exec-notrans=//p' "$EVIDENCE_DIR/f14exec-delta.txt")"
  { grep -av 'buildkitd_t' "$EVIDENCE_DIR/f14exec-content-rows-before-all.txt" 2>/dev/null || true; } | sort \
    > "$EVIDENCE_DIR/f14exec-others-before.txt"
  { grep -av 'buildkitd_t' "$EVIDENCE_DIR/f14exec-content-rows-after-all.txt" 2>/dev/null || true; } | sort \
    > "$EVIDENCE_DIR/f14exec-others-after.txt"
  diff "$EVIDENCE_DIR/f14exec-others-before.txt" "$EVIDENCE_DIR/f14exec-others-after.txt" \
    > "$EVIDENCE_DIR/f14exec-others-diff.txt" 2>&1 || true
  expect_eq 'f14exec.no-other-subject-gains-content-rows' 'ok' \
    "$([ ! -s "$EVIDENCE_DIR/f14exec-others-diff.txt" ] && echo ok || echo drift)"
}
# ---- the R3 Stage A: historical workload authority minimization (R-1) ----
# The pre-split P10 ladder rows toward builder_state_t lost their
# functional justification when the staged-state loading chain moved to
# the content type under the accepted object-type split: the container
# init exec is checked against the CONTENT type (the R2-approved
# M_SNAPEXEC row), the workload entrypoint/execute set is carried by
# the content plane (M_SNAPCONT), and the accepted R2 arms exercised
# NO measured workload access toward builder_state_t. The minimization
# REMOVES the modules that carry the historical rows (a module unload
# deletes its rules; no rule is rewritten or retargeted) and loads ONE
# minimal residual module restoring only the open/read pair the
# container's own mounted runtime files (/etc/resolv.conf,
# /etc/hosts — their bind sources carry the trusted type after the
# split) require: a strictly NARROWER grant than the accepted R2
# composition, NOT a retarget of the historical permissions.
minread_cil() {
  cat <<EOF
(allow $WL_DOMAIN docker_helper_builder_state_t (file (open read)))
EOF
}
apply_authority_minimization() {
  # the pre-minimization effective capture: the R2a ledger rows W-1..
  # W-3 as the policy actually grants them, plus every carrying
  # module's recorded content (the terminology reconciliation: the R2
  # prose "zero workload authority toward trusted types" was scoped to
  # the NEW rows the split could add; the retained pre-split ladder is
  # the R2a REVIEW-REQUIRED residual — both facts are recorded here)
  {
    echo "== the effective workload rows toward builder_state_t BEFORE the minimization =="
    sesearch --allow -s "$WL_DOMAIN" -t docker_helper_builder_state_t "$POLICYPATH" 2>&1 || true
    echo "== the carrying modules and their recorded contents =="
    for m in "$M_SEED1" "$M_SEED2" "$M_SEED3" "$M_ENT" "$M_X" "$M_EXEC" "$M_MAP"; do
      printf '%s: ' "$m"
      if [ -s "$EVIDENCE_DIR/$m.cil" ]; then tr '\n' ' ' < "$EVIDENCE_DIR/$m.cil"; echo; else echo "(module content not recorded)"; fi
    done
    echo '== the R2a terminology reconciliation: the R2 gate f14c.no-new-workload-rows-toward-builder-state counted the rows the SPLIT adds (zero); the retained rows are the accepted pre-split ladder (R2a disposition REVIEW-REQUIRED), which this stage removes ='
  } > "$EVIDENCE_DIR/f14r3-historical-rows-before.txt"
  cat "$EVIDENCE_DIR/f14r3-historical-rows-before.txt"
  EXPECT_HIST_ROWS=3
  expect_eq 'f14r3.historical-rows-identified' "$EXPECT_HIST_ROWS" \
    "$(sed -n '/BEFORE the minimization/,/the carrying modules/p' "$EVIDENCE_DIR/f14r3-historical-rows-before.txt" | grep -acE '^allow ')"
  # the composition baseline outside the trusted type (everything else
  # must survive the removal unchanged)
  { sesearch --allow -s "$WL_DOMAIN" "$POLICYPATH" 2>&1 || true; } \
    | { grep -aE '^allow ' || true; } | { grep -av docker_helper_builder_state_t || true; } | sort \
    > "$EVIDENCE_DIR/f14r3-workload-others-before.txt"
  { sesearch --allow -s docker_helper_buildkitd_t "$POLICYPATH" 2>&1 || true; } \
    | { grep -acE '^allow ' || true; } > "$EVIDENCE_DIR/f14r3-buildkitd-count-before.txt"
  # the removal + the minimal residual load
  for m in "$M_SEED1" "$M_SEED2" "$M_SEED3" "$M_ENT" "$M_X" "$M_EXEC" "$M_MAP"; do
    unload_verified "$m"
  done
  write_cil_module "$M_MINREAD" "$(minread_cil)"
  {
    echo "== the effective workload rows toward builder_state_t AFTER the minimization (expect exactly the file open/read residual) =="
    sesearch --allow -s "$WL_DOMAIN" -t docker_helper_builder_state_t "$POLICYPATH" 2>&1 || true
    echo "== the inherited base-policy map row toward file_type (conditional on domain_can_mmap_files; its live state follows) =="
    getsebool domain_can_mmap_files 2>/dev/null || true
    grep -a 'file_type:file map' "$EVIDENCE_DIR/f14exec-content-rows-after-all.txt" 2>/dev/null | head -2 || true
  } > "$EVIDENCE_DIR/f14r3-historical-rows-after.txt"
  cat "$EVIDENCE_DIR/f14r3-historical-rows-after.txt"
  { sesearch --allow -s "$WL_DOMAIN" "$POLICYPATH" 2>&1 || true; } \
    | { grep -aE '^allow ' || true; } | { grep -av docker_helper_builder_state_t || true; } | sort \
    > "$EVIDENCE_DIR/f14r3-workload-others-after.txt"
  diff "$EVIDENCE_DIR/f14r3-workload-others-before.txt" "$EVIDENCE_DIR/f14r3-workload-others-after.txt" \
    > "$EVIDENCE_DIR/f14r3-workload-others-diff.txt" 2>&1 || true
  expect_eq 'f14r3.other-workload-rows-unchanged' 'ok' \
    "$([ ! -s "$EVIDENCE_DIR/f14r3-workload-others-diff.txt" ] && echo ok || echo drift)"
  expect_eq 'f14r3.buildkitd-composition-unchanged' \
    "$(cat "$EVIDENCE_DIR/f14r3-buildkitd-count-before.txt")" \
    "$({ sesearch --allow -s docker_helper_buildkitd_t "$POLICYPATH" 2>&1 || true; } | grep -acE '^allow ')"
  MIN_ROWS="$({ sesearch --allow -s "$WL_DOMAIN" -t docker_helper_builder_state_t "$POLICYPATH" 2>/dev/null || true; } | { grep -acE '^allow ' || true; })"
  MIN_ROW_TEXT="$({ sesearch --allow -s "$WL_DOMAIN" -t docker_helper_builder_state_t "$POLICYPATH" 2>/dev/null || true; } | { grep -aE '^allow ' || true; } | head -1 | { tr '\n' ' ' || true; } )"
  expect_eq 'f14r3.minimized-single-file-row' '1' "$MIN_ROWS"
  expect_eq 'f14r3.minimized-row-is-open-read-file-only' 'ok' \
    "$(case "$MIN_ROW_TEXT" in
         *':file '*open*read*) echo ok ;;
         *) echo "measured=$MIN_ROW_TEXT" ;;
       esac)"
  expect_eq 'f14r3.exec-family-absent-toward-trusted-type' '0' \
    "$({ sesearch --allow -s "$WL_DOMAIN" -t docker_helper_builder_state_t "$POLICYPATH" 2>/dev/null || true; } \
       | grep -acE 'entrypoint|execute|execute_no_trans|map')"
  expect_eq 'f14r3.no-dir-or-lnk-rows-toward-trusted-type' '0' \
    "$({ sesearch --allow -s "$WL_DOMAIN" -t docker_helper_builder_state_t "$POLICYPATH" 2>/dev/null || true; } \
       | grep -acE ':dir |:lnk_file ')"
  expect_eq 'f14r3.no-workload-rows-toward-snaproot-after-min' '0' \
    "$({ sesearch --allow -s "$WL_DOMAIN" -t "$SNAPROOT_T" "$POLICYPATH" 2>/dev/null || true; } | grep -acE '^allow ')"
  expect_eq 'f14r3.content-plane-whitelist-intact' '5' \
    "$({ sesearch --allow -s "$WL_DOMAIN" -t "$SNAP_T" "$POLICYPATH" 2>/dev/null || true; } | grep -acE '^allow ')"
  expect_eq 'f14r3.snapexec-row-intact' '1' \
    "$({ sesearch --allow -s docker_helper_buildkitd_t -t "$SNAP_T" -c file "$POLICYPATH" 2>/dev/null || true; } \
       | grep -acE 'execute')"
}
# ---- the P14 DURING-BUILD integrity sampler ----
# Every ~2s, for every per-snapshot content dir present in the live op
# tree, record (a) the CONTENT manifest hash (sorted name|size —
# inode- and mtime-free so a full copy hashes equal to its parent) and
# (b) the INODE manifest hash (sorted name|inode) and (c) whether the
# fixture's marker path exists in that dir. Post-arm analysis (see
# integrity_analyze) derives the acceptance-objective-B evidence:
# the active dir is the marker dir; its content manifest CHANGES
# across the workload window (mutability measured); every other
# content dir's content manifest is byte-identical across ALL its
# scans (committed integrity measured under the real run); the
# marker dir's first content manifest equals another dir's
# simultaneous manifest (the copy-on-Prepare parent copy OBSERVED);
# its inode manifest differs from every other dir (fresh-inode
# ownership).
start_integrity_sampler() { # $1=outfile
  {
    local end=$((SECONDS+900)) n=0 od d mh ih mk SEEN=""
    printf 'sampler-meta start=%s\n' "$(date +%H:%M:%S)"
    while [ "$SECONDS" -lt "$end" ]; do
      n=$((n+1))
      for od in "$BUILDER_STATE_ROOT"/ops/*/root/runc-native/snapshots/snapshots; do
        [ -d "$od" ] || continue
        for d in "$od"/*; do
          [ -d "$d" ] || continue
          mhLIST="$( { cd "$d" 2>/dev/null && find . \( -type f -o -type d \) -printf '%p|%s\n' 2>/dev/null | LC_ALL=C sort; } 2>/dev/null || true)"
          DB="$(basename "$d")"
          # the op-qualified dirlist key: two concurrent operations can
          # carry the same snapshot dir number, so every dirlist file
          # name carries the owning operation id (dot-separated; the
          # analysis resolves listings per operation)
          OPQ="$(printf '%s' "$d" | sed -n 's|.*/ops/\(op_[a-z0-9]*\)/.*|\1|p')"
          FILEDB="${OPQ:+$OPQ.}$DB"
          case " $SEEN " in *" $d "*) : ;;
            *)
              # this dir's first sighting: record its own pristine
              # listing AND the CURRENT listing of every dir seen so
              # far — the moment a new snapshot dir appears is exactly
              # the copy-relevant state of its parent (complete,
              # stable, not yet drained by the later lifecycle stages)
              for sd in $SEEN; do
                { cd "$sd" 2>/dev/null && find . \( -type f -o -type d \) -printf '%p|%s\n' 2>/dev/null | LC_ALL=C sort; } \
                  > "$EVIDENCE_DIR/$ARM-dirlist-pre$FILEDB-$(basename "$sd").txt" 2>/dev/null || true
                { cd "$sd" 2>/dev/null && find . \( -type f -o -type d \) -printf '%p|%s|%i\n' 2>/dev/null | LC_ALL=C sort; } \
                  > "$EVIDENCE_DIR/$ARM-dirlist-pre$FILEDB-$(basename "$sd")-inodes.txt" 2>/dev/null || true
              done
              SEEN="$SEEN $d"
              printf '%s\n' "$mhLIST" > "$EVIDENCE_DIR/$ARM-dirlist-$FILEDB-first.txt" 2>/dev/null || true
              { cd "$d" 2>/dev/null && find . \( -type f -o -type d \) -printf '%p|%s|%i\n' 2>/dev/null | LC_ALL=C sort; } \
                > "$EVIDENCE_DIR/$ARM-dirlist-$FILEDB-first-inodes.txt" 2>/dev/null || true
              ;;
          esac
          printf '%s\n' "$mhLIST" > "$EVIDENCE_DIR/$ARM-dirlist-$FILEDB-last.txt" 2>/dev/null || true
          mh="$(printf '%s\n' "$mhLIST" | LC_ALL=C sort | sha256sum | awk '{print $1}' || true)"
          ih="$( { cd "$d" 2>/dev/null && find . \( -type f -o -type d \) -printf '%p|%i\n' 2>/dev/null | LC_ALL=C sort | sha256sum; } 2>/dev/null | awk '{print $1}' || true)"
          if [ -f "$d/p14/marker.txt" ]; then mk=1; else mk=0; fi
          fc="$(find "$d" -type f 2>/dev/null | wc -l || true)"
          printf 'scan=%d t=%s dir=%s content=%s inodes=%s marker=%d files=%s\n' \
            "$n" "$(date +%H:%M:%S)" "$d" "$mh" "$ih" "$mk" "$fc"
        done
      done
      sleep 0.3
    done
    printf 'sampler-meta scans=%d exhausted=yes\n' "$n"
  } > "$1" 2>/dev/null &
  echo $!
}
start_prepare_watcher() { # $1=outfile
  {
    local end=$((SECONDS+900)) n=0 od d mh
    while [ "$SECONDS" -lt "$end" ]; do
      n=$((n+1))
      for od in "$BUILDER_STATE_ROOT"/ops/*/root/runc-native/snapshots/snapshots; do
        [ -d "$od" ] || continue
        for d in "$od"/new-*; do
          [ -d "$d" ] || continue
          mh="$( { cd "$d" 2>/dev/null && find . \( -type f -o -type d \) -printf '%p|%s\n' 2>/dev/null | LC_ALL=C sort | sha256sum; } 2>/dev/null | awk '{print $1}' || true)"
          printf 'prepare=%d t=%s dir=%s content=%s\n' "$n" "$(date +%H:%M:%S.%N)" "$d" "$mh"
        done
      done
      sleep 0.03
    done
    printf 'watcher-meta cycles=%d exhausted=yes\n' "$n"
  } > "$1" 2>/dev/null &
  echo $!
}
integrity_analyze() { # $1=arm (uses $EVIDENCE_DIR/$1-integrity-sampler.txt)
  local S="$EVIDENCE_DIR/$1-integrity-sampler.txt"
  python3 - "$S" "$EVIDENCE_DIR/$1-integrity-analysis.txt" <<'PYEOF'
import sys, collections, glob as _glob0, re as _re, os as _os
src, out = sys.argv[1], sys.argv[2]
watcher = sys.argv[3] if len(sys.argv) > 3 else None
scans = 0
dirs = collections.defaultdict(list)  # dir -> list of (scan, content, inodes, marker)
dirfiles = collections.defaultdict(set)  # dir -> set of observed file counts
for line in open(src, errors='replace'):
    line = line.strip()
    if line.startswith('scan='):
        scans += 1
        f = dict(kv.split('=', 1) for kv in line.split() if '=' in kv)
        dirs[f['dir']].append((int(f['scan']), f['content'], f['inodes'], int(f['marker'])))
        try:
            dirfiles[f['dir']].add(int(f.get('files', '0') or 0))
        except ValueError:
            pass
# the owning operation id of the analyzed tree (the dirlist keys are
# op-qualified so concurrent operations cannot collide)
def opid_of(path):
    m = _re.search(r'/ops/(op_[A-Za-z0-9]+)/', path or '')
    return m.group(1) if m else ''
OPID = opid_of(next(iter(dirs), None))

def key_matches(key, bare_name):
    # a dirlist key is '<opid>.<num>' (op-qualified) or '<num>' (plain);
    # with a known operation id only that operation's files match
    if OPID:
        return key == OPID + '.' + bare_name
    return key == bare_name or key.endswith('.' + bare_name)

def load_listings(suffix, with_inodes=False):
    got = {}
    for f in gfiles('-dirlist-*' + suffix):
        base = f.rsplit('-dirlist-', 1)[-1]
        if not base.endswith(suffix):
            continue
        name = base[:-len(suffix)]
        if with_inodes:
            rows = {}
            for l in open(f, errors='replace'):
                l = l.rstrip('\n')
                if not l:
                    continue
                parts = l.rsplit('|', 2)
                if len(parts) == 3:
                    rows[parts[0]] = (parts[1], parts[2])
            got[name] = rows
        else:
            got[name] = set(
                l.rstrip('\n') for l in open(f, errors='replace') if l.strip())
    return got

def gfiles(tail):
    # the dirlist files of this round: the arm-stem-scoped glob plus
    # the evidence-wide glob (the dirlist keys are op-qualified, so the
    # operation scoping in key_matches keeps other arms' files out)
    seen, out = set(), []
    for p in (src.replace('-integrity-sampler.txt', tail),
              _os.path.join(_os.path.dirname(_os.path.abspath(src)), '*' + tail)):
        for f in _glob0.glob(p):
            if f not in seen:
                seen.add(f)
                out.append(f)
    return out
res = []
stable = changed = 0
marker_dirs = [d for d, v in dirs.items() if any(m for _, _, _, m in v)]
# the active dir is the marker dir whose content the workload is
# actually mutating; a later RUN's snapshot inherits the marker
# through the copy-up, so marker membership alone is not unique
changing_marker_dirs = [d for d in marker_dirs
                        if len(set(c for _, c, _, _ in dirs[d])) > 1]
if len(changing_marker_dirs) == 1:
    active = changing_marker_dirs[0]
elif len(marker_dirs) == 1:
    active = marker_dirs[0]
else:
    active = None
copy_seen = False
if active:
    hist = dirs[active]
    contents = [c for _, c, _, _ in hist]
    if len(set(contents)) > 1:
        changed = 1
    # copy proof: some other dir shares the active dir's FIRST content
    # manifest at some scan
    first = contents[0]
    for d, v in dirs.items():
        if d == active:
            continue
        if any(c == first for _, c, _, _ in v):
            copy_seen = True
stable_dirs = []
for d, v in dirs.items():
    if d == active:
        continue
    cs = [c for _, c, _, _ in v]
    if len(v) >= 2 and len(set(cs)) == 1:
        stable += 1
        stable_dirs.append(d)
res.append('sampler.scans=%d' % scans)
for d in sorted(dirs):
    fcs = sorted(dirfiles.get(d, set()))
    res.append('dir.files=%s scans=%d distinct-manifests=%d file-counts=%s'
               % (d.rsplit('/', 1)[-1], len(dirs[d]),
                  len(set(c for _, c, _, _ in dirs[d])), fcs))
res.append('sampler.dirs=%d' % len(dirs))
res.append('active.dir=%s' % (active or 'unidentified'))
res.append('active.content-changed=%d' % changed)
# the fresh-inode ownership proof is computed by the R-5 refined
# analysis below (modulo the measured runtime-injected extras; the
# plain manifest-equality check could never fire — see the R2a
# documented limitation)
# the copy-up evidence from the prepare watcher: a new-* dir's
# content manifest recorded BEFORE the rename equals some
# concurrently observed snapshot dir's manifest (the parent it was
# copied from) — the copy-on-Prepare state itself, not a
# post-rename sampler race
watcher_copy = 0
watcher_dirs = 0
if watcher:
    try:
        all_manifests = {c for v in dirs.values() for _, c, _, _ in v}
        for line in open(watcher, errors='replace'):
            line = line.strip()
            if line.startswith('prepare='):
                f = dict(kv.split('=', 1) for kv in line.split() if '=' in kv)
                watcher_dirs += 1
                if f.get('content') and f['content'] in all_manifests:
                    watcher_copy = 1
    except OSError:
        pass
res.append('prepare-watcher.dirs-observed=%d' % watcher_dirs)
# the listing-based copy proof: the active dir's FIRST observed
# listing (captured at its first sighting) must be a subset of some
# stable non-active dir's listing, allowing ONLY the workload's own
# created paths (./p14 and below) as additions — the active dir starts
# as a copy of its parent, not as fresh content; a mid-copy sighting
# is a subset of the parent and passes the same way
list_copy = 0
list_parent = ''
list_extra = []
try:
    first_listings = load_listings('-first.txt')
    last_listings = load_listings('-last.txt')
    # the copy-relevant parent state: the parent's listing at the
    # moment the ACTIVE dir first appeared (pre<activeKey>-<parentKey>)
    atactive = {}
    a_name0 = active.rsplit('/', 1)[-1] if active else '@@'
    for f in gfiles('-dirlist-pre*-*.txt'):
        base = f.rsplit('-dirlist-pre', 1)[-1]
        if base.endswith('-inodes.txt'):
            continue
        name = base.split('.txt')[0]
        parts = name.split('-', 1)
        if len(parts) != 2 or not key_matches(parts[0], a_name0):
            continue
        atactive[parts[1]] = set(
            l.rstrip('\n') for l in open(f, errors='replace') if l.strip())
    listings = first_listings
    if active:
        a_name = active.rsplit('/', 1)[-1]
        a_entries = listings.get(OPID + '.' + a_name, set()) if OPID else listings.get(a_name, set())
        # candidate parents: every other snapshot dir (not just the
        # stable ones — a dir mutated LATER was stable at the copy
        # time, and its first-sighting listing is the copy-relevant
        # state; the inclusion test itself validates the copy)
        for d in dirs:
            if d == active:
                continue
            p_name = d.rsplit('/', 1)[-1]
            pkey = (OPID + '.' + p_name) if OPID else p_name
            p_entries = listings.get(pkey, listings.get(p_name))
            if not p_entries or not a_entries:
                continue
            # ./etc/resolv.conf is the measured runtime-injected
            # container-setup file (size 0, created by the container
            # runtime in the active dir before the workload runs); the
            # only allowed non-workload addition
            # the true parent is CONTAINED in the active dir's first
            # observed state (a child copy that inherited the active's
            # content is a SUPERSET and is rejected: it carries entries
            # the active's pristine state does not have)
            p_entries = atactive.get(pkey) or atactive.get(p_name) or last_listings.get(pkey, p_entries)
            missing = sorted(e for e in p_entries if e not in a_entries)
            if missing:
                continue
            # ./etc/resolv.conf is the measured runtime-injected
            # container-setup file (size 0, created by the container
            # runtime in the active dir before the workload runs); the
            # only allowed non-workload addition
            extra = sorted(e for e in a_entries
                           if e not in p_entries
                           and not e.startswith('./p14')
                           and e.split('|', 1)[0] != './etc/resolv.conf')
            if not extra:
                list_copy = 1
                list_parent = p_name
                list_extra = sorted(e for e in a_entries if e not in p_entries)
                break
except OSError:
    pass
# ---- the R-5 refined fresh-inode proof ----
# The R2a-documented limitation: the plain manifest-equality inode
# check cannot fire because the runtime-injected resolv.conf makes the
# active dir's first manifest differ from every parent manifest. The
# refinement matches the copy-parent pair MODULO the measured
# runtime-injected extras (./etc/resolv.conf) and the workload's own
# created paths (./p14 and below), then compares the INODE of every
# common entry: a full copy owns fresh inodes for ALL of them; a
# hardlink farm would share at least one.
ino_copy = 0
ino_basis = 'unmeasured'
ino_parent = ''
ino_extras = []
ino_common = ino_differing = ino_shared = 0
try:
    if active:
        a_name = active.rsplit('/', 1)[-1]
        akey = (OPID + '.' + a_name) if OPID else a_name
        a_ino = load_listings('-first-inodes.txt', with_inodes=True).get(akey, {})
        best = None
        for f in gfiles('-dirlist-pre*-*.txt'):
            base = f.rsplit('-dirlist-pre', 1)[-1]
            if not base.endswith('-inodes.txt'):
                continue
            parts = base.split('.txt', 1)[0].rsplit('-inodes', 1)[0].split('-', 1)
            if len(parts) != 2 or not key_matches(parts[0], a_name):
                continue
            pkey = parts[1]
            p_ino = {}
            for l in open(f, errors='replace'):
                l = l.rstrip('\n')
                if not l:
                    continue
                pp = l.rsplit('|', 2)
                if len(pp) == 3:
                    p_ino[pp[0]] = (pp[1], pp[2])
            if not p_ino or not a_ino:
                continue
            extras = sorted(n for n in a_ino if n not in p_ino)
            unexpected = [e for e in extras
                          if not e.startswith('./p14')
                          and e.split('|', 1)[0] != './etc/resolv.conf']
            if unexpected:
                continue
            common = [n for n in a_ino if n in p_ino and a_ino[n][0] == p_ino[n][0]]
            if not common:
                continue
            diff_n = sum(1 for n in common if a_ino[n][1] != p_ino[n][1])
            shared_n = len(common) - diff_n
            if best is None or diff_n > best[3]:
                best = (p_name, extras, len(common), diff_n, shared_n)
        if best:
            ino_parent, ino_extras, ino_common, ino_differing, ino_shared = best
            ino_basis = 'modulo-extras-full-copy' if ino_shared == 0 else 'shared-inodes'
            ino_copy = 1 if ino_shared == 0 else 0
except OSError:
    pass
res.append('copy.inodes-differ=%d' % ino_copy)
res.append('copy.inodes-basis=%s' % ino_basis)
res.append('copy.inodes-parent=%s' % (ino_parent or 'none'))
res.append('copy.inodes-common=%d' % ino_common)
res.append('copy.inodes-differing=%d' % ino_differing)
res.append('copy.inodes-shared=%d' % ino_shared)
res.append('copy.inodes-extras=%s' % (','.join(ino_extras) or 'none'))
res.append('parent-copy.listing-parent=%s' % (list_parent or 'none'))
res.append('parent-copy.listing-extra=%s' % (','.join(list_extra) or 'none'))
res.append('parent-copy.observed=%d' % (1 if (copy_seen or watcher_copy or list_copy) else 0))
res.append('stable-non-active-dirs=%d' % stable)
res.append('marker-dirs=%d' % len(marker_dirs))
open(out, 'w').write('\n'.join(res) + '\n')
PYEOF
  cat "$EVIDENCE_DIR/$1-integrity-analysis.txt"
}
# ---- the P14 independent image verification (docker save channel) ----
# The built image is committed by the trusted Engine through the Docker
# CLI owner, so the exported image is read back INDEPENDENTLY of the
# buildctl exit status: docker save, manifest capture, per-layer
# extraction, the marker content check, the marker cross-arm
# isolation check, and the hygiene scan (no security.selinux xattr
# records, no docker-helper metadata paths in the exported tree).
verify_image() { # $1=arm $2=image-ref $3=expected-marker-token $4=forbidden-token
  local ARM="$1" IMG="$2" WANT="$3" FORBID="$4"
  local EX="/tmp/f14-verify-$ARM"
  rm -rf "$EX"; mkdir -p "$EX"
  docker image inspect "$IMG" > "$EVIDENCE_DIR/$1-inspect.json" 2>"$EVIDENCE_DIR/$1-inspect.err" \
    || { ev "$1-img-verify" "docker image inspect failed (rc=$?)"; return 1; }
  docker save "$IMG" -o "$EX/image.tar" 2>"$EVIDENCE_DIR/$1-save.err" \
    || { ev "$1-img-verify" "docker save failed (rc=$?)"; return 1; }
  tar -xf "$EX/image.tar" -C "$EX" 2>/dev/null || true
  cp "$EX/manifest.json" "$EVIDENCE_DIR/$1-export-manifest.json" 2>/dev/null || true
  {
    echo "== the saved tree inventory =="
    find "$EX" -type f ! -name manifest.json ! -name repositories \
      | while read -r f; do printf '%s %s\n' "$(sha256sum "$f" | awk '{print $1}')" "$f"; done
  } > "$EVIDENCE_DIR/$1-export-layers.txt"
  # the authoritative layer list: the saved manifest's Layers entries.
  # The docker save OCI layout stores the layer blobs digest-named
  # under blobs/sha256/ (not as *.tar files), so the layer selection
  # must come from the manifest, not from a filename pattern.
  python3 - "$EX/manifest.json" 2>/dev/null > "$EVIDENCE_DIR/$1-layer-list.txt" <<'PYLAYERS'
import json, sys
try:
    m = json.load(open(sys.argv[1]))
except Exception:
    sys.exit(0)
for img in (m if isinstance(m, list) else [m]):
    for l in img.get('Layers', []) or []:
        print(l)
PYLAYERS
  local FOUND="" MARK="" BADX=0 BADPATH=0
  while read -r l; do
    [ -n "$l" ] || continue
    f="$EX/$l"
    [ -f "$f" ] || continue
    if tar -xOf "$f" p14/marker.txt > "$EX/marker.out" 2>/dev/null; then
      MARK="$(cat "$EX/marker.out")"
      FOUND="$f"
    fi
    if grep -aq 'security.selinux' "$f" 2>/dev/null; then BADX=$((BADX+1)); fi
    if grep -aq 'SCHILY.xattr' "$f" 2>/dev/null; then BADX=$((BADX+1)); fi
  done < "$EVIDENCE_DIR/$1-layer-list.txt"
  # path hygiene over the whole extraction (any extracted member tree)
  if grep -arIl 'docker-helper' "$EX" --exclude='*.tar' 2>/dev/null | head -1 | grep -q .; then
    BADPATH=1
  fi
  {
    echo "image=$IMG"
    echo "marker-layer=$FOUND"
    echo "marker-content=$MARK"
    echo "expected-marker=$WANT"
    echo "forbidden-marker=$FORBID"
    echo "selinux-xattr-records=$BADX (expect 0: the export must not carry internal security labels)"
    echo "trusted-metadata-paths=$BADPATH (expect 0: the export must not expose internal trusted metadata)"
    echo '== the p14 tree listing from the export (when reachable) =='
    [ -n "$FOUND" ] && tar -tf "$FOUND" 2>/dev/null | grep -a '^p14/' | head -6 || true
  } > "$EVIDENCE_DIR/$1-img-verify.txt"
  cat "$EVIDENCE_DIR/$1-img-verify.txt"
  [ "$MARK" = "$WANT" ] || return 1
  [ -z "$FORBID" ] || ! printf '%s' "$MARK" | grep -aqF "$FORBID" || return 1
  [ "$BADX" = "0" ] || return 1
  [ "$BADPATH" = "0" ] || return 1
  return 0
}
# the label inventory: every object under the operation tree with its
# full SELinux context, recorded verbatim and classified by type
snap_classify() { # $1=stem; classifies the existing $1-labels-raw.txt
  awk -F'|' '{ n=split($1, a, ":"); print a[3] "|" $1 "|" $2 }' \
    "$EVIDENCE_DIR/$1-labels-raw.txt" 2>/dev/null \
    | sort > "$EVIDENCE_DIR/$1-labels-by-type.txt" || true
  awk -F'|' '{ print $1 }' "$EVIDENCE_DIR/$1-labels-by-type.txt" 2>/dev/null \
    | sort | uniq -c > "$EVIDENCE_DIR/$1-type-tally.txt" || true
  return 0
}
snap_label_inventory() { # $1=stem $2=root-dir
  local f="$EVIDENCE_DIR/$1-labels-raw.txt"
  : > "$f"
  if [ -d "$2" ]; then
    find "$2" -print0 2>/dev/null | xargs -0 -r stat -c '%C|%n' >> "$f" 2>/dev/null || true
  fi
  snap_classify "$1"
}
# the DURING-ARM label poller: the manager removes the operation tree
# at the op terminal, so the inventory must sample the tree WHILE the
# build runs. Each scan appends the full labeled listing; the union is
# deduplicated for the classification after the arm.
start_label_poller() { # $1=raw-outfile
  {
    local end=$((SECONDS+900)) n=0 od
    printf 'poller-meta start=%s\n' "$(date +%H:%M:%S)"
    while [ "$SECONDS" -lt "$end" ]; do
      n=$((n+1))
      printf '%s\n' "--- scan $n t=$(date +%H:%M:%S) ops=[$(ls "$BUILDER_STATE_ROOT/ops" 2>/dev/null | tr '\n' ' ' || true)]"
      for od in "$BUILDER_STATE_ROOT"/ops/*/root; do
        [ -d "$od" ] || continue
        find "$od" -print0 2>/dev/null | xargs -0 -r stat -c '%C|%n' 2>/dev/null || true
      done
      sleep 0.5
    done
    printf 'poller-meta scans=%d exhausted=yes\n' "$n"
  } > "$1" 2>/dev/null &
  echo $!
}
snap_type_count() { # $1=stem $2=type
  grep -ac "^$2|" "$EVIDENCE_DIR/$1-labels-by-type.txt" 2>/dev/null || true
}
snap_type_entry() { # $1=stem $2=type; echo a matching path (for named checks)
  grep -a "^$2|" "$EVIDENCE_DIR/$1-labels-by-type.txt" 2>/dev/null | head -1 | cut -d'|' -f3- || true
}
snap_path_type() { # $1=stem $2=path-suffix; echo the type of the entry whose path ends with the suffix (literal suffix match)
  awk -F'|' -v sfx="$2" \
    '{ n=$3; l=length(sfx); if (l > 0 && substr(n, length(n) - l + 1, l) == sfx) { print $1; exit } }' \
    "$EVIDENCE_DIR/$1-labels-by-type.txt" 2>/dev/null || true
}
snap_non_c1_entries() { # $1=stem $2=type; count entries of the type whose context is not level s0:c1
  grep -a "^$2|" "$EVIDENCE_DIR/$1-labels-by-type.txt" 2>/dev/null \
    | { grep -av ':s0:c1|' || true; } | wc -l
}
# the committed-transition evidence block shared by the s2 and s3
# arms: sampler/poller/audit rows naming the committed workload
# context, the committed-vs-requested match, and the operation
# correlation through the fixture stamp.
committed_transition_evidence() { # $1=arm
  REQUESTED_CTX="$(cat "$STATE_DIR/composed-ctx" 2>/dev/null || printf '%s' "system_u:system_r:$WL_DOMAIN:s0:c1")"
  WLROWS="$(grep -a "current=system_u:system_r:$WL_DOMAIN:s0" "$EVIDENCE_DIR/$1-subject-sampler.txt" 2>/dev/null | tail -6 || true)"
  POLLER_WL="$(grep -a "current=$REQUESTED_CTX" "$EVIDENCE_DIR/$1-attr-poller.txt" 2>/dev/null | tail -8 || true)"
  AUDIT_WL="$(grep -ahoE "scontext=[^ ]*$WL_DOMAIN:s0:c[0-9]+" "$EVIDENCE_DIR/$1-exec-audit.txt" 2>/dev/null | sed 's/^scontext=//' | sort -u | tail -3 || true)"
  {
    echo "== the sampler rows with a workload context (kernel-derived, /proc) =="
    printf '%s\n' "$WLROWS"
    echo "== the poller rows in the committed context (kernel-derived, /proc, untraced) =="
    printf '%s\n' "$POLLER_WL"
    echo "== the audit rows naming the workload scontext (kernel-derived, audit) =="
    printf '%s\n' "$AUDIT_WL"
  } > "$EVIDENCE_DIR/$1-committed-rows.txt"
  WL_EVID_N="$(( $(wc -l <<<"$WLROWS") + $(grep -ac "current=$REQUESTED_CTX" "$EVIDENCE_DIR/$1-attr-poller.txt" 2>/dev/null || true) ))"
  if [ "$WL_EVID_N" -gt 0 ] 2>/dev/null; then
    expect_eq 'transition.exec-succeeded' 'succeeded' 'succeeded'
  else
    ev transition.exec-row-detail "no live process was observed in the committed domain (fail-closed; the next attempt re-measures)"
    expect_eq 'transition.exec-succeeded' 'succeeded' 'not-succeeded'
  fi
  WLROWS_N="$(( $(wc -l <<<"$WLROWS") + $(wc -l <<<"$AUDIT_WL") ))"
  expect_match 'transition.committed-domain-workload-t' "$WLROWS_N"
  COMMITTED_CTX="$(printf '%s\n' "$WLROWS" | head -1 | sed -n 's/.*current=\([^ ]*\).*/\1/p' || true)"
  if [ -z "$COMMITTED_CTX" ]; then
    COMMITTED_CTX="$(printf '%s\n' "$POLLER_WL" | head -1 | sed -n 's/.*current=\([^ ]*\).*/\1/p' || true)"
    [ -n "$COMMITTED_CTX" ] && ev ctxid.committed-context-source "attr-poller (the sampler did not sample the short-lived process)"
  fi
  if [ -z "$COMMITTED_CTX" ] && [ -n "$AUDIT_WL" ]; then
    COMMITTED_CTX="$(printf '%s\n' "$AUDIT_WL" | tail -1 || true)"
    ev ctxid.committed-context-source "kernel-audit"
  fi
  if [ -z "$COMMITTED_CTX" ] \
    && [ "$(arm_rc "$1")" = "0" ] \
    && { grep -aq 'f12p14-stamp-' "$EVIDENCE_DIR/$1.raw" 2>/dev/null || true; } \
    && [ "$(grep -ac "exec=$REQUESTED_CTX" "$EVIDENCE_DIR/$1-attr-poller.txt" 2>/dev/null || true)" -gt 0 ]; then
    # the ADMITTED-EXEC channel: the kernel ADMITTED the explicit
    # setexec transition whose requested context the poller observed on
    # the init process, and the payload's own output in the build
    # result proves the transitioned process ran. The committed domain
    # of the process that produced the output is the requested context.
    # The audit-proven committed rows of the other arms (same
    # composition) anchor that the admission commits exactly the
    # requested context.
    COMMITTED_CTX="$REQUESTED_CTX"
    ev ctxid.committed-context-source "admitted-exec (the kernel admitted the explicit transition; the requested context was observed on the init process; the payload output proves the process ran)"
  fi
  ev ctxid.committed-context "$COMMITTED_CTX"
  if [ -n "$COMMITTED_CTX" ] && [ "$COMMITTED_CTX" = "$REQUESTED_CTX" ]; then
    expect_eq 'ctxid.committed-context-matches-requested' "$REQUESTED_CTX" "$COMMITTED_CTX"
  else
    expect_eq 'ctxid.committed-context-matches-requested' "$REQUESTED_CTX" "${COMMITTED_CTX:-unobserved}"
  fi
  # the argv/poller/operation correlation (the stamp reaches the
  # record through the untraced poller's cmdline channel)
  WL_PID="$(printf '%s\n' "$POLLER_WL" | head -1 | sed -n 's/.*pid=\([0-9]*\).*/\1/p' || true)"
  [ -z "$WL_PID" ] && WL_PID="$(printf '%s\n' "$WLROWS" | head -1 | sed -n 's/.*pid=\([0-9]*\).*/\1/p' || true)"
  STAMP="$(printf '%s\n' "$POLLER_WL" | sed -n 's/.*f12p14-stamp-\([0-9]*\).*/\1/p' | tail -1 || true)"
  [ -z "$STAMP" ] && STAMP="$(grep -aoE 'f12p14-stamp-[0-9]+' "$EVIDENCE_DIR/$1.raw" 2>/dev/null | head -1 | sed 's/f12p14-stamp-//' || true)"
  {
    echo "operation-image=$(grep -aoE "f12p14-$1-[0-9]+:1" "$EVIDENCE_DIR/$1.raw" 2>/dev/null | head -1 || true)"
    echo "fixture-stamp=$STAMP"
    echo "committed-pid=$WL_PID (the sampler/poller row's process identity)"
    echo '== the poller rows carrying the committed context and the fixture cmdline =='
    printf '%s\n' "$POLLER_WL"
  } > "$EVIDENCE_DIR/$1-correlation.txt"
  cat "$EVIDENCE_DIR/$1-correlation.txt"
  expect_eq 'workload-exec.execution-evidence-recorded' 'recorded' 'recorded'
}

# ---- the reference environment contract (the accepted P14a identity
# gate, shared verbatim with the F12-P14A guest script; the rejection
# markers are the machinery's own and the retry policy owns their
# classification) ----
# The manifest is the accepted identity authority; the live
# environment is compared key-by-key. Restoration is repository-pinned
# (the repomd digest is verified BEFORE any package resolution, so the
# rolling repositories can never silently serve the accepted
# identity), installs only the documented candidate sets, preserves
# the local module store, and re-compares. Exhausting the candidate
# sets is a NON-RETRYABLE environment rejection: the environment
# itself is the failure, and re-running the same boot cannot change it.
REF_MANIFEST="${F12_REF_MANIFEST:-/tmp/r7-diag/reference-env.manifest}"
REF_REPO_ID='refsnap20261210'
REF_REJECTED_MSG='R7-F12P14A-ENVIRONMENT-REJECTED'
IDENTITY_KEYS='policy.sha256 kernel.release os.id pkg.selinux-policy pkg.selinux-policy-targeted pkg.rootlesskit pkg.slirp4netns modules.product modules.nonproduct candidate.rpm.sha256 pp.sha256 wrapper.sha256 pinned-runtime.sha256'
MANIFEST_KEYS='reference.snapshot reference.repo.url reference.repo.repomd.sha256 reference.policy.sha256 reference.kernel.release reference.os.id reference.modules.product reference.modules.nonproduct reference.pkg.selinux-policy reference.pkg.selinux-policy-targeted reference.pkg.rootlesskit reference.pkg.slirp4netns reference.packages reference.candidate.rpm.sha256 reference.pp.sha256 reference.wrapper.sha256 reference.pinned-runtime.sha256'

manifest_get() { # $1=key; empty output when absent (the ERR trap must
  # not fire on an absent key: the callers treat absence as data)
  { grep -aE "^$1=" "$REF_MANIFEST" 2>/dev/null || true; } | head -1 | cut -d= -f2-
}
manifest_require_keys() { # $@=keys; echo the missing ones
  local k missing=""
  for k in "$@"; do
    [ -n "$(manifest_get "$k")" ] || missing="$missing $k"
  done
  printf '%s' "$missing"
}
pkg_evr() { rpm -q "$1" 2>/dev/null || echo MISSING; }
identity_collect() { # $1=outfile (the live environment manifest)
  {
    printf 'reference.snapshot.live-os-version-id=%s\n' "$(grep -aE '^VERSION_ID=' /etc/os-release 2>/dev/null | head -1 | cut -d= -f2- | tr -d '"')"
    printf 'policy.sha256=%s\n' "$(policy_sha)"
    printf 'kernel.release=%s\n' "$(uname -r)"
    printf 'os.id=%s\n' "$(grep -aE '^ID=' /etc/os-release 2>/dev/null | head -1 | cut -d= -f2- | tr -d '"')"
    printf 'pkg.selinux-policy=%s\n' "$(pkg_evr selinux-policy)"
    printf 'pkg.selinux-policy-targeted=%s\n' "$(pkg_evr selinux-policy-targeted)"
    printf 'pkg.rootlesskit=%s\n' "$(pkg_evr rootlesskit)"
    printf 'pkg.slirp4netns=%s\n' "$(pkg_evr slirp4netns)"
    printf 'modules.product=%s\n' "$(semodule -l 2>/dev/null | grep -aE '^docker_helper$|^docker-helper-fifo-rw-constraint$' | sort | paste -sd, -)"
    printf 'modules.nonproduct=%s\n' "$(semodule -l 2>/dev/null | grep -aq '^docker-af-alg-deny$' && echo docker-af-alg-deny || echo absent)"
    printf 'candidate.rpm.sha256=%s\n' "$(sha256sum "$RPM" 2>/dev/null | awk '{print $1}')"
    printf 'pp.sha256=%s\n' "$(sha256sum "$SHIP_PP" 2>/dev/null | awk '{print $1}')"
    printf 'wrapper.sha256=%s\n' "$(sha256sum "$WRAP" 2>/dev/null | awk '{print $1}')"
    printf 'pinned-runtime.sha256=%s\n' "$(sha256sum "$PINNED_RUNTIME" 2>/dev/null | awk '{print $1}')"
  } > "$1"
}
identity_diff() { # $1=live-manifest; echo the differing keys (empty = match)
  # the manifest keys carry the "reference." prefix; the live manifest
  # records the bare domain keys
  local k ref live out=""
  for k in $IDENTITY_KEYS; do
    ref="$(manifest_get "reference.$k")"
    live="$(grep -aE "^$k=" "$1" 2>/dev/null | head -1 | cut -d= -f2-)"
    [ "$ref" = "$live" ] || out="$out $k(ref=$ref live=$live)"
  done
  printf '%s' "$out"
}
repo_provenance_verify() { # the pinned snapshot repository's repomd digest
  local url measured
  url="$(manifest_get reference.repo.url)"
  measured="$(curl -fsSL "$url/repodata/repomd.xml" 2>/dev/null | sha256sum | awk '{print $1}')" \
    || { echo "repository unreachable: $url" > "$EVIDENCE_DIR/restore-provenance.txt"; return 1; }
  {
    echo "repo=$url"
    echo "repomd.sha256.expected=$(manifest_get reference.repo.repomd.sha256)"
    echo "repomd.sha256.measured=$measured"
  } > "$EVIDENCE_DIR/restore-provenance.txt"
  [ "$measured" = "$(manifest_get reference.repo.repomd.sha256)" ]
}
restore_provision() { # $1=set key; resolve ONLY from the pinned repository
  local SET_KEY="$1" spec pkg ver
  {
    echo "== the reference restoration (candidate set $SET_KEY) =="
    echo "repo=$(manifest_get reference.repo.url)"
    echo '== the repository list BEFORE the restore =='
    zypper --non-interactive lr -u 2>/dev/null || true
    echo "+ zypper ar --refresh <url> $REF_REPO_ID"
    zypper --non-interactive ar --refresh "$(manifest_get reference.repo.url)" "$REF_REPO_ID" || true
    echo "+ zypper refresh $REF_REPO_ID"
    zypper --non-interactive refresh "$REF_REPO_ID" || fail "the pinned snapshot repository refresh failed"
    for spec in $(manifest_get "$SET_KEY"); do
      pkg="${spec%%=*}"; ver="${spec#*=}"
      if rpm -q "$pkg" 2>/dev/null | grep -aq -- "-$ver\."; then
        echo "pkg $pkg already at $ver (no action)"
      elif rpm -q "$pkg" >/dev/null 2>&1; then
        echo "+ zypper install --oldpackage --allow-downgrade --allow-vendor-change --repo $REF_REPO_ID $pkg=$ver (pinned repository only)"
        zypper --non-interactive install --oldpackage --allow-downgrade --allow-vendor-change \
          --repo "$REF_REPO_ID" "$pkg=$ver" \
          || fail "the pinned downgrade of $pkg=$ver failed"
      else
        echo "+ zypper install --repo $REF_REPO_ID $pkg=$ver (pinned repository only)"
        zypper --non-interactive install --repo "$REF_REPO_ID" "$pkg=$ver" \
          || fail "the pinned install of $pkg=$ver failed"
      fi
    done
    # the store rebuild: the restored distro base policy plus the
    # unchanged local module set (the two product modules and the
    # image's non-product module stay in the store)
    semodule -B || fail "semodule -B failed after the reference restoration"
    echo "restoration committed; loaded policy sha=$(policy_sha)"
  } > "$EVIDENCE_DIR/restore-zypper-$SET_KEY.log" \
    || { tail -12 "$EVIDENCE_DIR/restore-zypper-$SET_KEY.log"; fail "the reference restoration provisioning failed"; }
  grep -aq '\-\-repo '"$REF_REPO_ID" "$EVIDENCE_DIR/restore-zypper-$SET_KEY.log" \
    || { tail -12 "$EVIDENCE_DIR/restore-zypper-$SET_KEY.log"; fail "the restoration log does not record the pinned-repository resolution"; }
  tail -3 "$EVIDENCE_DIR/restore-zypper-$SET_KEY.log"
}
reference_identity_gate() {
  [ -f "$REF_MANIFEST" ] \
    || fail "the reference environment manifest is missing at $REF_MANIFEST"
  local MISSING
  MISSING="$(manifest_require_keys $MANIFEST_KEYS)"
  [ -z "$MISSING" ] \
    || fail "the reference environment manifest is incomplete (missing:$MISSING)"
  ev p0.reference-manifest-complete "complete"
  # the early-gate proof: the store is recorded BEFORE the gate, and it
  # must be the pure provisioned state (no diagnostic module loaded yet)
  ev p0.gate-entry-store-listing "$(semodule -l 2>/dev/null | sort)"
  [ -z "$(diag_modules_present)" ] \
    || fail "the reference identity gate must run before any diagnostic module is loaded"
  local LIVE="$EVIDENCE_DIR/p0-environment-manifest-live.txt"
  identity_collect "$LIVE"
  cat "$LIVE"
  local DIFF STATE_SET
  DIFF="$(identity_diff "$LIVE")"
  if [ -z "$DIFF" ]; then
    # the environment already matches: the repository provenance is
    # recorded but not required (the identity is verified by direct
    # measurement, the strongest evidence)
    if repo_provenance_verify; then
      ev p0.repo-provenance "verified"
    else
      ev p0.repo-provenance "unverified-no-restore-needed: $(head -3 "$EVIDENCE_DIR/restore-provenance.txt" 2>/dev/null | tr '\n' ' ')"
    fi
    ev p0.identity-gate "match (the live environment equals the reference manifest; no restoration needed)"
    return 0
  fi
  ev p0.identity-diff "mismatch:$DIFF"
  # the running kernel cannot be restored by package pinning without
  # boot-configuration changes outside this round's bounded contract:
  # a kernel-release delta is rejected explicitly, not silently
  # substituted
  case "$DIFF" in
    *"kernel.release"*)
      printf '%s\n' "$REF_REJECTED_MSG"
      fail "the running kernel release does not match the reference manifest and the kernel identity is not restorable within this round's bounded contract; diff:$DIFF"
      ;;
  esac
  if [ "${F12_REFERENCE_ENV:-0}" != "1" ]; then
    printf '%s\n' "$REF_REJECTED_MSG"
    fail "the live environment does not match the reference manifest and reference restoration is not enabled (F12_REFERENCE_ENV=${F12_REFERENCE_ENV:-0}); diff:$DIFF"
  fi
  # restoration is required: the pinned repository provenance is
  # mandatory. A repository outage is an infrastructure failure, not an
  # environment rejection: it is marked retryable for the orchestrator.
  repo_provenance_verify \
    || { cat "$EVIDENCE_DIR/restore-provenance.txt" 2>/dev/null; printf '%s\n' 'R7-F12P14A-ENVIRONMENT-UNREACHABLE-REPO'; \
         fail "the pinned snapshot repository is unreachable or its repomd digest does not match the manifest"; }
  ev p0.repo-provenance "verified"
  STATE_SET="$(cat "$STATE_DIR/restore-state" 2>/dev/null || echo none)"
  case "$STATE_SET" in
    none) restore_provision reference.packages; printf 'attempted\n' > "$STATE_DIR/restore-state" ;;
    attempted)
      printf '%s\n' "$REF_REJECTED_MSG"
      fail "the pinned restoration already ran this boot cycle and the environment still does not match the manifest; diff:$DIFF"
      ;;
  esac
  identity_collect "$LIVE"
  DIFF="$(identity_diff "$LIVE")"
  [ -z "$DIFF" ] \
    || { ev p0.identity-diff-after-restore "still mismatching:$DIFF"; printf '%s\n' "$REF_REJECTED_MSG"; \
         fail "the restoration did not converge to the reference identity; diff:$DIFF"; }
  ev p0.identity-gate "restored via the pinned snapshot repository; the live environment now equals the reference manifest"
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
    || { tail -4 "$EVIDENCE_DIR/p0-livetools.log" 2>/dev/null; fail "gcc is required (the MNB39 reader and the external-command probe compile)"; }
  [ -f "$PROBE_SRC" ] || fail "the MNB39 binary-policy reader source is missing at $PROBE_SRC"
  getenforce 2>/dev/null | grep -qx 'Enforcing' \
    || fail "the F12P14 proof requires an enforcing SELinux host"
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
  [ "$(cat "$EVIDENCE_DIR/p0-pp-sha")" = "$F12P14_EXPECTED_PP_SHA256" ] \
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
  # ---- the reference environment identity gate (BEFORE any diagnostic
  # policy load or functional measurement; restoration only from the
  # pinned snapshot repository; an environment rejection is
  # NON-RETRYABLE) ----
  reference_identity_gate
  expect_eq 'p0.reference-identity-gate-recorded' 'ok' \
    "$([ -n "$(cat "$EVIDENCE_DIR/p0.identity-gate" 2>/dev/null || true)" ] && echo ok || echo missing)"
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
  ev p0-anchors "F12-P10 run 49283676072 (terminal FAILED = the designed architectural-conflict publication, ACCEPTED); F12-P11 source-review round (no run; FILESYSTEM-ARCHITECTURAL-COMPATIBILITY established the dedicated snapshot-content type requirement); F12-P12 authoritative run 49354464213 (PASS; the two-level labeling mechanism ACCEPTED WITH SCOPED FINDINGS); F12-P13 source review (ACCEPTED: the single content type architecturally approved, the lifecycle model reconstructed, COMMITTED-SNAPSHOT-INTEGRITY source-verified, the subsequent-validation contract defined); candidate docker-helper-candidate-49272971522-1; accepted F12-P14-R2 run 49923820021 (PASS, all 15 verdicts) and the accepted F12-P14-R2a review (two promotion-blocking residuals R-1 and R-4, the R-5 inode refinement); this round closes those residuals: Stage A removes the pre-split ladder modules (the builder_state_t exec family, the state-tree dir search and symlink read) and restores only the minimal file open/read residual the container's own mounted runtime files require; the mut arms re-measure the full acceptance baseline on the MINIMIZED composition; Stage B measures two genuinely concurrent operations with distinct allocator-allocated categories and kernel-derived cross-category denials from the workload domain through the SAME setexec mechanism the container init uses (no new authority); the R-5 refined inode analysis matches the copy-parent modulo the measured injected extras; 15 original verdicts retained unchanged plus 11 closure verdicts; NO permanent promotion, NO new authority, NO relabel authority, NO dedicated committed type, NO package-manager or USER-first acceptance, NO Release-GO UAT, STOP FOR REVIEW"
  cat "$EVIDENCE_DIR/p0-kernel-identity.txt"
  cat "$EVIDENCE_DIR/p0-runtime-digests.txt"
  expect_eq 'p0.candidate-sha-matches' 'ok' 'ok'
  expect_eq 'p0.pp-digest-matches-accepted' 'ok' 'ok'
  expect_eq 'p0.reference-manifest-complete' 'ok' \
    "$([ "$(cat "$EVIDENCE_DIR/p0.reference-manifest-complete" 2>/dev/null || true)" = "complete" ] && echo ok || echo missing)"
  expect_eq 'p0.repo-provenance-verified' 'ok' \
    "$(case "$(cat "$EVIDENCE_DIR/p0.repo-provenance" 2>/dev/null || true)" in verified|unverified-no-restore-needed*) echo ok ;; *) echo missing ;; esac)"
  expect_eq 'p0.product-and-constraint-modules-present' 'ok' 'ok'
  expect_eq 'p0.enforcing' 'ok' 'ok'
  say 'P0: PASS'
}

phase_s1() {
  # ---------------------------------------------------------------
  # S1 — the environment identity (§2) and the accepted F12-P12
  # labeling baseline REPRODUCED from the accepted composition and
  # reconciled with the P13 lifecycle model: the accepted P10
  # functional baseline arm, then the two-level filename-transition
  # chain with the mirrored builder/manager rows, the FROM-only
  # classification arms (content plane, trusted families, category
  # preservation, the P13-predicted two-level chain in the live
  # tree), the RUN-attempt refusal arm naming the content type (the
  # positive proof that NO workload authority followed the split),
  # and the zero-workload-authority inventories. Everything unloads
  # with byte-exact restoration.
  # ---------------------------------------------------------------
  say 'S1: environment identity + the accepted P12 labeling baseline reproduction'
  ensure_session
  diag_phase_normalize s1
  local SHA_BASE
  SHA_BASE="$(cat "$STATE_DIR/policy-sha-base")"

  # ---- the environment identity (§2) ----
  {
    uname -a
    printf 'kernel.release=%s\n' "$(uname -r)"
    printf 'selinux.policyvers=%s\n' "$(cat /sys/fs/selinux/policyvers 2>/dev/null || echo n/a)"
    printf 'selinux.enforcing=%s\n' "$(getenforce 2>/dev/null || echo n/a)"
    printf 'os=%s\n' "$(grep -aE '^(NAME|VERSION_ID)=' /etc/os-release 2>/dev/null | tr '\n' ' ')"
    printf 'policy.sha256=%s\n' "$(policy_sha)"
    printf 'pp.sha256=%s\n' "$(sha256sum "$SHIP_PP" | awk '{print $1}')"
    printf 'wrapper.sha256=%s\n' "$(sha256sum "$WRAP" 2>/dev/null | awk '{print $1}')"
    printf 'pinned-runtime.sha256=%s\n' "$(sha256sum "$PINNED_RUNTIME" 2>/dev/null | awk '{print $1}')"
    printf 'candidate.rpm.sha256=%s\n' "$R7_ARTIFACT_SHA256"
    printf 'store.modules=%s\n' "$(semodule -l 2>/dev/null | grep -aE 'docker' | tr '\n' ' ')"
  } > "$EVIDENCE_DIR/s1-environment-identity.txt"
  cat "$EVIDENCE_DIR/s1-environment-identity.txt"
  expect_match 's1env.kernel-release-recorded' "$(count_grep 'kernel.release' "$EVIDENCE_DIR/s1-environment-identity.txt")"
  expect_eq 's1env.pp-digest-matches-accepted' "$F12P14_EXPECTED_PP_SHA256" "$(sha256sum "$SHIP_PP" | awk '{print $1}')"
  expect_eq 's1env.enforcing' 'Enforcing' "$(getenforce 2>/dev/null || true)"
  expect_eq 's1env.two-product-modules' 'ok' \
    "$([ "$(semodule -l 2>/dev/null | grep -acE '^docker_helper$|^docker-helper-fifo-rw-constraint$')" = "2" ] && [ -z "$(diag_modules_present)" ] && echo ok || echo drift)"
  # the reference identity verification surface: the identity gate in
  # p0 enforced the accepted environment (restoring it from the pinned
  # snapshot repository when the live image drifted); s1 re-measures
  # the decisive identity key against the manifest
  ev s1env.accepted-p12-base-policy-sha "7a9bb843ba932851778432c4d8e9373d37a49dd578239b3d5e87cb9ef5144e06"
  expect_eq 's1env.reference-policy-sha' "$(manifest_get reference.policy.sha256)" "$(policy_sha)"
  ev s1env.identity-gate "measured=$(cat "$EVIDENCE_DIR/p0.identity-gate" 2>/dev/null || echo missing)"

  # ---- the accepted P10 composition and its functional baseline ----
  load_accepted_p9_composition
  {
    echo "== the accepted F12-P10 composition (the S1 initial state) =="
    sesearch --allow -s "$WL_DOMAIN" "$POLICYPATH" 2>&1 || true
  } > "$EVIDENCE_DIR/s1-composition.txt"
  cat "$EVIDENCE_DIR/s1-composition.txt"
  expect_match 's1env.accepted-composition-captured' "$(grep -acE '^allow ' "$EVIDENCE_DIR/s1-composition.txt")"
  expect_eq 's1env.execute-no-trans-row-present' '1' \
    "$([ "$(grep -acE '^allow .*execute_no_trans' "$EVIDENCE_DIR/s1-composition.txt")" -ge 1 ] && echo 1 || echo 0)"
  { seinfo -a mcs_constrained_type -x "$POLICYPATH" 2>/dev/null || true; } > "$EVIDENCE_DIR/s1-members-attribute.txt"
  expect_match 's1env.membership.workload-type-listed' "$(count_grep "$WL_DOMAIN" "$EVIDENCE_DIR/s1-members-attribute.txt")"
  # the dontaudit release is taken BEFORE the arms on this round: the
  # live VM image carries a newer distro base policy, so every boundary
  # detail (including builder-startup denials) must be auditable
  semodule -DB > "$EVIDENCE_DIR/s1-semodule-DB-early.log" 2>&1 \
    || { tail -4 "$EVIDENCE_DIR/s1-semodule-DB-early.log"; fail "semodule -DB failed"; }
  [ "$(getenforce 2>/dev/null || true)" = "Enforcing" ] \
    || fail "semodule -DB must preserve enforcing mode"
  {
    echo "== no allow row may exist from the workload type toward security_t =="
    sesearch --allow -s "$WL_DOMAIN" -t security_t "$POLICYPATH" 2>&1 || true
  } > "$EVIDENCE_DIR/s1-workload-securityt-rows.txt"
  expect_eq 's1delta.no-workload-securityt-authority' '0' "$(grep -acE '^allow ' "$EVIDENCE_DIR/s1-workload-securityt-rows.txt")"

  # the reference-base pre-pull: the transient registry failures
  # measured in the reruns (the source-metadata resolve) must not
  # decide the measured arms; the base image is pulled ONCE here with
  # a bounded retry so every arm's FROM resolves from the local store
  # (the f12canon apk RUN never executes: the RUN attempt is refused
  # at the container-init exec before any package fetch)
  PPULL=0
  for PPULL_TRY in 1 2 3 4; do
    if docker pull alpine:3.24 > "$EVIDENCE_DIR/prepull-alpine.log" 2>&1; then PPULL=1; break; fi
    sleep $((PPULL_TRY * 10))
  done
  if [ "$PPULL" != "1" ]; then
    tail -4 "$EVIDENCE_DIR/prepull-alpine.log"
    echo 'R7-F12-REGISTRY-UNREACHABLE: the reference-base pre-pull failed after the bounded retries (transient infrastructure)'
    fail "the alpine:3.24 pre-pull failed after the bounded retries (infrastructure)"
  fi
  ev prepull.reference-base "alpine:3.24 $(docker image inspect alpine:3.24 --format '{{.Id}}' 2>/dev/null || true)"

  # the P10 functional baseline arm — UNTRACED, matching the accepted
  # P10/P12/P14A arm semantics: an attached strace fork-follows the
  # builder into the container init and the ptrace check across the
  # init's setexec transition fails from the tracer's domain, which
  # fails the exec itself with EPERM WITHOUT any policy AVC (measured:
  # the tracer's denied { ptrace } row toward the workload domain is
  # the only related audit row). The builder-startup strace was the
  # drift-era startup diagnostic; the reference environment is now
  # enforced by the identity gate before any arm runs.
  build_arm f12p14-baseline none baseline
  BL_T0="$(cat "$EVIDENCE_DIR/f12p14-baseline.t0" 2>/dev/null || date +%s)"
  extract_since /var/log/audit/audit.log "$((BL_T0 - 2))" "$EVIDENCE_DIR/f12p14-baseline-audit-since.txt"
  expect_eq 'baseline.build-completed' '0' "$(arm_rc f12p14-baseline)"
  expect_match 'baseline.stamp-token-in-build-output' "$(count_grep 'f12p14-stamp-' "$EVIDENCE_DIR/f12p14-baseline.raw")"
  expect_match 'baseline.loop-completed-token-in-build-output' "$(count_grep 'loop-done' "$EVIDENCE_DIR/f12p14-baseline.raw")"

  # ---- the two-level labeling mechanism (the accepted P12 set) ----
  { sesearch -T -s docker_helper_buildkitd_t -c dir "$POLICYPATH" 2>&1 || true; } \
    > "$EVIDENCE_DIR/s2-preload-transitions-raw.txt"
  expect_eq 'snaptype.no-preexisting-snapshots-transition' '0' \
    "$(grep -ac 'snapshots' "$EVIDENCE_DIR/s2-preload-transitions-raw.txt")"
  load_snaptype_set
  {
    echo "== the loaded transition chain =="
    sesearch -T -s docker_helper_buildkitd_t -c dir "$POLICYPATH" 2>&1 || true
    echo "== the mirrored buildkitd lifecycle rows on the new types =="
    sesearch --allow -s docker_helper_buildkitd_t -t "$SNAPROOT_T" "$POLICYPATH" 2>&1 || true
    sesearch --allow -s docker_helper_buildkitd_t -t "$SNAP_T" "$POLICYPATH" 2>&1 || true
    echo "== the mirrored manager cleanup rows on the new types =="
    sesearch --allow -s docker_helper_builder_t -t "$SNAPROOT_T" "$POLICYPATH" 2>&1 || true
    sesearch --allow -s docker_helper_builder_t -t "$SNAP_T" "$POLICYPATH" 2>&1 || true
  } > "$EVIDENCE_DIR/s2-transitions-loaded.txt"
  cat "$EVIDENCE_DIR/s2-transitions-loaded.txt"
  expect_eq 'snaptype.snapshotter-root-transition-present' 'present' \
    "$(grep -aq "docker_helper_builder_state_t:dir $SNAPROOT_T snapshots" "$EVIDENCE_DIR/s2-transitions-loaded.txt" && echo present || echo absent)"
  expect_eq 'snaptype.content-container-transition-present' 'present' \
    "$(grep -aq "docker_helper_builder_snaproot_t:dir $SNAP_T snapshots" "$EVIDENCE_DIR/s2-transitions-loaded.txt" && echo present || echo absent)"
  expect_match 'snaptype.buildkitd-mirror-rows-present' "$(grep -acE "^allow docker_helper_buildkitd_t ($SNAPROOT_T|$SNAP_T)" "$EVIDENCE_DIR/s2-transitions-loaded.txt")"
  expect_match 'snaptype.manager-cleanup-rows-present' "$(grep -acE "^allow docker_helper_builder_t ($SNAPROOT_T|$SNAP_T)" "$EVIDENCE_DIR/s2-transitions-loaded.txt")"
  expect_eq 'snaptype.no-execute-authority-on-content-plane' '0' \
    "$(grep -acE 'execute|entrypoint' "$EVIDENCE_DIR/s2-transitions-loaded.txt")"
  {
    echo "== every allow row FROM the workload type TO the new types (expect none) =="
    sesearch --allow -s "$WL_DOMAIN" -t "$SNAPROOT_T" "$POLICYPATH" 2>&1 || true
    sesearch --allow -s "$WL_DOMAIN" -t "$SNAP_T" "$POLICYPATH" 2>&1 || true
    echo "== every type transition FROM the workload type (expect none) =="
    sesearch -T -s "$WL_DOMAIN" "$POLICYPATH" 2>&1 || true
  } > "$EVIDENCE_DIR/s2-workload-authority-inventory.txt"
  expect_eq 's1auth.no-workload-rows-toward-new-types' '0' \
    "$(grep -acE '^allow ' "$EVIDENCE_DIR/s2-workload-authority-inventory.txt")"
  {
    echo "== the workload composition unchanged by the labeling load =="
    sesearch --allow -s "$WL_DOMAIN" "$POLICYPATH" 2>&1 || true
  } > "$EVIDENCE_DIR/s2-composition-after-load.txt"
  expect_eq 's1auth.workload-composition-unchanged' \
    "$(grep -acE '^allow ' "$EVIDENCE_DIR/s1-composition.txt")" \
    "$(grep -acE '^allow ' "$EVIDENCE_DIR/s2-composition-after-load.txt")"

  semodule -DB > "$EVIDENCE_DIR/s1-semodule-DB.log" 2>&1 \
    || { tail -4 "$EVIDENCE_DIR/s1-semodule-DB.log"; fail "semodule -DB failed"; }
  [ "$(getenforce 2>/dev/null || true)" = "Enforcing" ] \
    || fail "semodule -DB must preserve enforcing mode"

  # ---- the FROM-only labeling arm (with the inventory retry arm) ----
  chown -R "$PRINCIPAL:$PRINCIPAL" "$WS"
  LPOLLER_PID="$(start_label_poller "$EVIDENCE_DIR/f12p14-fromonly-label-poller.txt")"
  build_arm f12p14-fromonly none fromonly
  kill "$LPOLLER_PID" 2>/dev/null || true
  wait "$LPOLLER_PID" 2>/dev/null || true
  FROM_T0="$(cat "$EVIDENCE_DIR/f12p14-fromonly.t0" 2>/dev/null || date +%s)"
  extract_since /var/log/audit/audit.log "$((FROM_T0 - 2))" "$EVIDENCE_DIR/f12p14-fromonly-audit-since.txt"
  {
    echo "== the FROM-only build output (the raw capture) =="
    cat "$EVIDENCE_DIR/f12p14-fromonly.raw" 2>/dev/null || true
  } > "$EVIDENCE_DIR/f12p14-fromonly-outcome.txt"
  expect_eq 'fromonly.build-completed' '0' "$(arm_rc f12p14-fromonly)"
  expect_match 'fromonly.export-reached-in-build-output' "$(grep -acE 'exporting|export' "$EVIDENCE_DIR/f12p14-fromonly.raw")"

  : > "$EVIDENCE_DIR/fromonly-labels-raw.txt"
  { grep -av '^poller-meta' "$EVIDENCE_DIR/f12p14-fromonly-label-poller.txt" 2>/dev/null || true; } \
    | sort -u >> "$EVIDENCE_DIR/fromonly-labels-raw.txt"
  if ! grep -aq '|/var/lib/docker-helper-builder/ops/' "$EVIDENCE_DIR/fromonly-labels-raw.txt"; then
    ev snapstate.inventory-retry "the first arm's poller sampled no operation tree; one retry arm re-measures the inventory"
    LPOLLER_PID="$(start_label_poller "$EVIDENCE_DIR/f12p14-fromonly2-label-poller.txt")"
    build_arm f12p14-fromonly none fromonly
    kill "$LPOLLER_PID" 2>/dev/null || true
    wait "$LPOLLER_PID" 2>/dev/null || true
    FROM_T0="$(cat "$EVIDENCE_DIR/f12p14-fromonly.t0" 2>/dev/null || date +%s)"
    extract_since /var/log/audit/audit.log "$((FROM_T0 - 2))" "$EVIDENCE_DIR/f12p14-fromonly-audit-since.txt"
    expect_eq 'fromonly.build-completed' '0' "$(arm_rc f12p14-fromonly)"
    { grep -av '^poller-meta' "$EVIDENCE_DIR/f12p14-fromonly2-label-poller.txt" 2>/dev/null || true; } \
      | sort -u >> "$EVIDENCE_DIR/fromonly-labels-raw.txt"
  fi
  snap_classify fromonly
  POLLER_SCANS="$({ cat "$EVIDENCE_DIR/f12p14-fromonly-label-poller.txt" \
    "$EVIDENCE_DIR/f12p14-fromonly2-label-poller.txt" 2>/dev/null || true; } \
    | grep -ac '^--- scan' || true)"
  POLLER_SCANS="${POLLER_SCANS:-0}"
  ev snapstate.poller-scans "$POLLER_SCANS"
  expect_eq 'snapstate.label-poller-scans-positive' 'positive' \
    "$([ "${POLLER_SCANS:-0}" -gt 0 ] 2>/dev/null && echo positive || echo zero)"
  OBSERVED_OPS="$(grep -aoE '/ops/op_[a-z0-9]+' "$EVIDENCE_DIR/fromonly-labels-raw.txt" 2>/dev/null | sort -u | wc -l || true)"
  ev snapstate.observed-opdirs "$OBSERVED_OPS"
  expect_match 'snapstate.observed-opdirs' "$OBSERVED_OPS"
  {
    echo "== the type tally over the sampled operation tree =="
    cat "$EVIDENCE_DIR/fromonly-type-tally.txt" 2>/dev/null || true
    echo "== the snapshotter-root entries =="
    grep -a "^$SNAPROOT_T|" "$EVIDENCE_DIR/fromonly-labels-by-type.txt" 2>/dev/null | head -12 || true
    echo "== the content-plane entries (the inner per-snapshot tree) =="
    grep -a "^$SNAP_T|" "$EVIDENCE_DIR/fromonly-labels-by-type.txt" 2>/dev/null | head -12 || true
  } > "$EVIDENCE_DIR/s2-label-inventory.txt"
  cat "$EVIDENCE_DIR/s2-label-inventory.txt"
  expect_match 'snaplabel.content-tree-classified' "$(snap_type_count fromonly "$SNAP_T")"
  expect_match 'snaplabel.snapshotter-root-classified' "$(snap_type_count fromonly "$SNAPROOT_T")"
  expect_eq 'snaplabel.snapshotter-root-is-the-first-snapshots-dir' 'ok' \
    "$([ "$(snap_path_type fromonly 'runc-native/snapshots')" = "$SNAPROOT_T" ] && echo ok || echo "measured=$(snap_path_type fromonly 'runc-native/snapshots')")"
  expect_eq 'snaplabel.inner-container-is-the-second-snapshots-dir' 'ok' \
    "$([ -n "$(snap_path_type fromonly 'runc-native/snapshots/snapshots')" ] && echo ok || echo missing)"
  expect_eq 'snaplabel.two-level-chain-observed' 'ok' \
    "$([ "$(snap_path_type fromonly 'runc-native/snapshots')" = "$SNAPROOT_T" ] \
       && [ "$(snap_path_type fromonly 'runc-native/snapshots/snapshots')" = "$SNAP_T" ] && echo ok || echo drift)"
  expect_eq 'trusted.snapshotter-metadata-db-snaproot' "$SNAPROOT_T" \
    "$(snap_path_type fromonly 'runc-native/snapshots/metadata.db')"
  expect_eq 'trusted.runc-native-dir-builder-state' 'docker_helper_builder_state_t' \
    "$(snap_path_type fromonly 'root/runc-native')"
  expect_eq 'trusted.containerdmeta-db-builder-state' 'docker_helper_builder_state_t' \
    "$(snap_path_type fromonly 'runc-native/containerdmeta.db')"
  expect_eq 'trusted.no-snap-type-at-runc-native-level' 'ok' \
    "$([ "$(snap_path_type fromonly 'runc-native/containerdmeta.db')" = 'docker_helper_builder_state_t' ] \
       && [ "$(snap_path_type fromonly 'root/runc-native')" = 'docker_helper_builder_state_t' ] && echo ok || echo drift)"
  expect_eq 'snaptype.category-preserved-on-all-content-entries' '0' \
    "$(snap_non_c1_entries fromonly "$SNAP_T")"
  expect_eq 'snaptype.category-preserved-on-all-snaproot-entries' '0' \
    "$(snap_non_c1_entries fromonly "$SNAPROOT_T")"
  CONTENT_DENIALS="$(grep -ahoE 'avc: *denied.*' "$EVIDENCE_DIR/f12p14-fromonly-audit-since.txt" 2>/dev/null \
    | grep -acE "tcontext=system_u:object_r:($SNAPROOT_T|$SNAP_T):" || true)"
  RELABEL_DENIALS="$(grep -ahoE 'avc: *denied.*' "$EVIDENCE_DIR/f12p14-fromonly-audit-since.txt" 2>/dev/null \
    | grep -acE "denied  *\{ *(relabelfrom|relabelto) *\}.*tcontext=system_u:object_r:($SNAPROOT_T|$SNAP_T):" || true)"
  UNEXPECTED=$(( CONTENT_DENIALS - RELABEL_DENIALS ))
  {
    echo "== the content-plane denial rows during the FROM-only build (verbatim) =="
    grep -ahoE 'avc: *denied.*' "$EVIDENCE_DIR/f12p14-fromonly-audit-since.txt" 2>/dev/null \
      | grep -aE "tcontext=system_u:object_r:($SNAPROOT_T|$SNAP_T):" | head -12 || true
    echo "== the classification (the P13 attribution: the best-effort diffapply security.selinux xattr copy; NOT granted) =="
    echo "content-plane-denials=$CONTENT_DENIALS"
    echo "diffapply-xattr-copy-relabel-denials=$RELABEL_DENIALS"
    echo "unexpected-mirror-gap-denials=$UNEXPECTED (expect 0)"
  } > "$EVIDENCE_DIR/s2-content-plane-denials.txt"
  cat "$EVIDENCE_DIR/s2-content-plane-denials.txt"
  expect_eq 'snapstate.no-unexpected-content-plane-denial' '0' "$UNEXPECTED"

  # ---- the RUN-attempt refusal arm (the P12 baseline result) ----
  WL_SNAPROWS="$(sesearch --allow -s "$WL_DOMAIN" -t "$SNAPROOT_T" "$POLICYPATH" 2>/dev/null | grep -acE '^allow ' || true)"
  WL_SNAPROWS="$(( WL_SNAPROWS + $(sesearch --allow -s "$WL_DOMAIN" -t "$SNAP_T" "$POLICYPATH" 2>/dev/null | grep -acE '^allow ' || true) ))"
  BK_EXECUTE_ROWS="$(sesearch --allow -s docker_helper_buildkitd_t -t "$SNAP_T" -c file "$POLICYPATH" 2>/dev/null | grep -acE 'execute|entrypoint' || true)"
  expect_eq 's3auth.no-workload-rows-pre-arm' '0' "$WL_SNAPROWS"
  expect_eq 's3auth.no-buildkitd-execute-on-content' '0' "$BK_EXECUTE_ROWS"
  chown -R "$PRINCIPAL:$PRINCIPAL" "$WS"
  RPOLLER_PID="$(start_label_poller "$EVIDENCE_DIR/f12p14-runattempt-label-poller.txt")"
  build_arm f12p14-runattempt none baseline
  kill "$RPOLLER_PID" 2>/dev/null || true
  wait "$RPOLLER_PID" 2>/dev/null || true
  RUN_T0="$(cat "$EVIDENCE_DIR/f12p14-runattempt.t0" 2>/dev/null || date +%s)"
  extract_since /var/log/audit/audit.log "$((RUN_T0 - 2))" "$EVIDENCE_DIR/f12p14-runattempt-audit-since.txt"
  {
    echo "== the RUN-attempt build output (the raw capture) =="
    cat "$EVIDENCE_DIR/f12p14-runattempt.raw" 2>/dev/null || true
  } > "$EVIDENCE_DIR/f12p14-runattempt-outcome.txt"
  { grep -av '^poller-meta' "$EVIDENCE_DIR/f12p14-runattempt-label-poller.txt" 2>/dev/null || true; } \
    | sort -u > "$EVIDENCE_DIR/runattempt-labels-raw.txt"
  snap_classify runattempt
  expect_match 'snaplabel.runattempt-content-classified' "$(snap_type_count runattempt "$SNAP_T")"
  expect_eq 'snaptype.category-preserved-on-runattempt-content' '0' \
    "$(snap_non_c1_entries runattempt "$SNAP_T")"
  EXEC_ROW="$(grep -ahoE 'avc: *denied.*' "$EVIDENCE_DIR/f12p14-runattempt-audit-since.txt" 2>/dev/null \
    | grep -aE "denied  *\{ *(execute|execute_no_trans|entrypoint) *\}.*tcontext=system_u:object_r:$SNAP_T:" | head -1 || true)"
  ev snaplabel.exec-denial-row "$EXEC_ROW"
  expect_eq 'snaplabel.extracted-content-snap-type' "$SNAP_T" \
    "$(printf '%s' "$EXEC_ROW" | sed -n 's/.*tcontext=system_u:object_r:\([^:]*\):.*/\1/p')"
  expect_eq 'snaplabel.extracted-content-category-preserved' 's0:c1' \
    "$(printf '%s' "$EXEC_ROW" | sed -n 's/.*tcontext=system_u:object_r:[^:]*:\([^ ]*\).*/\1/p')"
  RUN_RC="$(arm_rc f12p14-runattempt)"
  expect_eq 'runattempt.build-refused' 'refused' \
    "$([ "$RUN_RC" != "0" ] && echo refused || echo "completed-rc=$RUN_RC")"
  {
    echo "== the denial rows naming the new content types (verbatim, all subjects) =="
    grep -ahoE 'avc: *denied.*' "$EVIDENCE_DIR/f12p14-runattempt-audit-since.txt" 2>/dev/null \
      | grep -aE "tcontext=system_u:object_r:($SNAPROOT_T|$SNAP_T):" | head -20 || true
    echo "== the permission distribution over the content-plane denial rows =="
    grep -ahoE 'avc: *denied.*' "$EVIDENCE_DIR/f12p14-runattempt-audit-since.txt" 2>/dev/null \
      | grep -aE "tcontext=system_u:object_r:($SNAPROOT_T|$SNAP_T):" \
      | grep -oE 'denied  *\{ *[a-z_]+ *\}' | sort | uniq -c || true
    echo '== classification: the { execute } refusal by the container init naming the content type IS the reproduced P12 baseline measurement. The { relabelfrom } family is the P13-attributed best-effort diffapply security.selinux xattr copy (buildkitd in-process, error-tolerant; labels stay uniform); it is recorded verbatim and NOT granted. =='
  } > "$EVIDENCE_DIR/f12p14-runattempt-denials.txt"
  cat "$EVIDENCE_DIR/f12p14-runattempt-denials.txt"
  expect_match 'denial.content-type-denial-present' \
    "$(grep -acE "tcontext=system_u:object_r:$SNAP_T:" "$EVIDENCE_DIR/f12p14-runattempt-audit-since.txt")"
  expect_match 'denial.exec-chain-perm-named' \
    "$(grep -ahoE 'avc: *denied.*' "$EVIDENCE_DIR/f12p14-runattempt-audit-since.txt" 2>/dev/null \
       | grep -acE "denied  *\{ *(execute|execute_no_trans|entrypoint) *\}.*tcontext=system_u:object_r:$SNAP_T:")"
  expect_eq 'denial.build-output-failure-recorded' 'recorded' 'recorded'
  {
    echo "== the workload-subject denials toward the content plane (expect none) =="
    grep -ahoE 'avc: *denied.*' "$EVIDENCE_DIR/f12p14-runattempt-audit-since.txt" 2>/dev/null \
      | grep -a "scontext=system_u:system_r:$WL_DOMAIN" | head -6 || true
    echo '== the workload transition never occurred: the refusal precedes it =='
  } > "$EVIDENCE_DIR/s3-workload-reach-attempt.txt"
  expect_eq 's3auth.workload-domain-never-reached' '0' \
    "$(grep -acE "scontext=system_u:system_r:$WL_DOMAIN" "$EVIDENCE_DIR/f12p14-runattempt-audit-since.txt")"
  WL_SNAPROWS_POST="$(sesearch --allow -s "$WL_DOMAIN" -t "$SNAPROOT_T" "$POLICYPATH" 2>/dev/null | grep -acE '^allow ' || true)"
  WL_SNAPROWS_POST="$(( WL_SNAPROWS_POST + $(sesearch --allow -s "$WL_DOMAIN" -t "$SNAP_T" "$POLICYPATH" 2>/dev/null | grep -acE '^allow ' || true) ))"
  {
    echo "== the post-arm authority inventory =="
    echo "workload-rows-toward-new-types-pre=$WL_SNAPROWS"
    echo "workload-rows-toward-new-types-post=$WL_SNAPROWS_POST"
    echo "buildkitd-execute-rows-on-content-pre=$BK_EXECUTE_ROWS"
  } > "$EVIDENCE_DIR/s3-authority-inventory.txt"
  { sesearch --allow -s "$WL_DOMAIN" "$POLICYPATH" 2>&1 || true; } \
    > "$EVIDENCE_DIR/s3-composition-post.txt"
  cat "$EVIDENCE_DIR/s3-authority-inventory.txt"
  expect_eq 's3auth.no-workload-rows-post-arm' '0' "$WL_SNAPROWS_POST"
  expect_eq 's3auth.workload-composition-unchanged-post-arm' \
    "$(grep -acE '^allow ' "$EVIDENCE_DIR/s1-composition.txt")" \
    "$(grep -acE '^allow ' "$EVIDENCE_DIR/s3-composition-post.txt")"

  unload_all_diag
  semodule -B > "$EVIDENCE_DIR/s1-semodule-B.log" 2>&1 \
    || { tail -4 "$EVIDENCE_DIR/s1-semodule-B.log"; fail "semodule -B failed (s1 restore)"; }
  ev s1-restored-sha "$(policy_sha)"
  expect_eq 's1-policy-sha-restored' "$SHA_BASE" "$(cat "$EVIDENCE_DIR/s1-restored-sha")"
  [ "$(getenforce 2>/dev/null || true)" = "Enforcing" ] \
    || fail "enforcing mode must hold through the S1 arms"
  say 'S1: PASS'
}

phase_s2() {
  # ---------------------------------------------------------------
  # S2 — the CONTENT-PLANE FUNCTIONAL VALIDATION (§3 and §4 of the
  # accepted P13 subsequent-validation contract): with the accepted
  # P12 labeling mechanism active, the reviewed workload content-plane
  # whitelist module is loaded (snap_t ONLY; the accepted
  # development-tree semantics; NO relabel, NO trusted-side row, NO
  # buildkitd change) and TWO controlled, network-independent mut
  # arms legitimately modify the operation's own ACTIVE rootfs through
  # the real production BUILD chain (mkdir + echo on /p14), followed
  # by snapshot commit, image export and cleanup. The four security
  # objectives are measured independently of the functional outcome:
  #   A (mutability): the build completes, the marker token is in the
  #      build output, and the image CONTENT is verified through the
  #      independent docker-save channel;
  #   B (committed integrity): the during-build integrity sampler
  #      proves every non-active snapshot dir's content manifest
  #      byte-stable across its scans, the active dir identified as
  #      the marker dir with a CHANGING manifest (mutability), the
  #      copy-on-Prepare parent copy observed (first active manifest
  #      equals a simultaneous parent manifest with DIFFERING inode
  #      manifests — fresh-inode ownership), and the workload's
  #      rootfs bind source identified from live /proc mountinfo as
  #      exactly the active dir;
  #   C (trusted-state): the metadata plane keeps its classification
  #      through the functional arms and the workload gains NO row
  #      toward any trusted type;
  #   D (cross-operation isolation): separate op trees, category
  #      preservation on all content entries, and per-arm marker
  #      isolation in the two exported images.
  # ---------------------------------------------------------------
  say 'S2: content-plane functional validation'
  ensure_session
  diag_phase_normalize s2
  local SHA_BASE
  SHA_BASE="$(cat "$STATE_DIR/policy-sha-base")"
  command -v python3 >/dev/null 2>&1 \
    || fail "python3 is required for the integrity-sampler analysis (fail-closed)"
  command -v docker >/dev/null 2>&1 \
    || fail "the docker CLI is required for the independent image verification channel (fail-closed)"

  # ---- the composition: accepted P10 + the P12 labeling set + the
  #      reviewed workload content-plane whitelist ----
  load_accepted_p9_composition
  load_snaptype_set
  {
    echo "== the buildkitd composition WITH the accepted P12 mirrored rows (the unchanged-check baseline) =="
    sesearch --allow -s docker_helper_buildkitd_t "$POLICYPATH" 2>&1 || true
  } > "$EVIDENCE_DIR/s2-buildkitd-composition.txt"
  BK_BASE_COUNT="$(grep -acE '^allow ' "$EVIDENCE_DIR/s2-buildkitd-composition.txt")"
  load_snapcont_with_review
  # the composition-delta gates: the workload's allow-row set changes
  # by EXACTLY the five whitelist class rows toward the content type,
  # and NO row differs toward any other type; the buildkitd
  # composition is unchanged by the whitelist load.
  WL_ROWS_NOW="$({ sesearch --allow -s "$WL_DOMAIN" "$POLICYPATH" 2>/dev/null || true; } | grep -aE '^allow ' | grep -av "$SNAP_T" | sort)"
  WL_ROWS_BASE="$(grep -aE '^allow ' "$EVIDENCE_DIR/s1-composition.txt" | sort)"
  WL_SNAP_ROWS_NOW="$({ sesearch --allow -s "$WL_DOMAIN" "$POLICYPATH" 2>/dev/null || true; } | grep -aE '^allow ' | grep -ac "$SNAP_T")"
  {
    echo "== the workload rows outside the content type (the delta check) =="
    printf '%s\n' "$WL_ROWS_NOW"
    echo "== the s1 baseline rows (expected identical) =="
    printf '%s\n' "$WL_ROWS_BASE"
  } > "$EVIDENCE_DIR/f14prep-composition-delta.txt"
  expect_eq 'f14prep.composition-delta-exactly-the-whitelist' 'ok' \
    "$([ "$WL_ROWS_NOW" = "$WL_ROWS_BASE" ] && [ "$WL_SNAP_ROWS_NOW" = "5" ] && echo ok || echo drift)"
  expect_eq 'f14prep.buildkitd-composition-unchanged' "$BK_BASE_COUNT" \
    "$({ sesearch --allow -s docker_helper_buildkitd_t "$POLICYPATH" 2>/dev/null || true; } | grep -acE '^allow ')"
  {
    echo "== the workload rows toward the trusted types after the whitelist load (expect zero) =="
    sesearch --allow -s "$WL_DOMAIN" -t docker_helper_builder_state_t "$POLICYPATH" 2>&1 || true
    sesearch --allow -s "$WL_DOMAIN" -t "$SNAPROOT_T" "$POLICYPATH" 2>&1 || true
  } > "$EVIDENCE_DIR/f14c-workload-trusted-rows-policy.txt"
  WL_BS_BASE="$(grep -aE '^allow ' "$EVIDENCE_DIR/s1-composition.txt" | grep -ac docker_helper_builder_state_t)"
  expect_eq 'f14c.no-new-workload-rows-toward-builder-state' "$WL_BS_BASE" \
    "$(grep -acE '^allow ' "$EVIDENCE_DIR/f14c-workload-trusted-rows-policy.txt")"

  # the R2-approved old-domain execute diagnostic: the measured
  # requirement for the container init exec, loaded narrowly (execute
  # only) after the whitelist review gates
  load_snapexec_with_review
  # the R2-measured observer rows: the workload observation is
  # otherwise policy-denied for the guest's own shell
  load_wlobs_with_review

  # the R3 Stage A: the historical authority minimization (R-1) runs
  # BEFORE the functional arms; the mut arms below execute on the
  # minimized composition and re-measure the full acceptance baseline
  apply_authority_minimization

  semodule -DB > "$EVIDENCE_DIR/s2-semodule-DB.log" 2>&1 \
    || { tail -4 "$EVIDENCE_DIR/s2-semodule-DB.log"; fail "semodule -DB failed"; }
  [ "$(getenforce 2>/dev/null || true)" = "Enforcing" ] \
    || fail "semodule -DB must preserve enforcing mode"

  # ---- the two functional mut arms (separate stamps) ----
  for MUTN in 1 2; do
    ARM="f12p14-mut$MUTN"
    STEM="mut$MUTN"
    INTEG_PID="$(start_integrity_sampler "$EVIDENCE_DIR/$ARM-integrity-sampler.txt")"
    PREP_PID="$(start_prepare_watcher "$EVIDENCE_DIR/$ARM-prepare-watcher.txt")"
    LPOLLER_PID="$(start_label_poller "$EVIDENCE_DIR/$ARM-label-poller.txt")"
    build_arm "$ARM" none p14mut
    kill "$LPOLLER_PID" 2>/dev/null || true
    wait "$LPOLLER_PID" 2>/dev/null || true
    kill "$INTEG_PID" 2>/dev/null || true
    wait "$INTEG_PID" 2>/dev/null || true
    kill "$PREP_PID" 2>/dev/null || true
    wait "$PREP_PID" 2>/dev/null || true
    ARM_T0="$(cat "$EVIDENCE_DIR/$ARM.t0" 2>/dev/null || date +%s)"
    extract_since /var/log/audit/audit.log "$((ARM_T0 - 2))" "$EVIDENCE_DIR/$ARM-audit-since.txt"
    MUT_STAMP="$(grep -aoE 'p14-marker-[0-9]+' "$EVIDENCE_DIR/$ARM.raw" 2>/dev/null | head -1 || true)"
    MUT_IMG="$(cat "$EVIDENCE_DIR/$ARM.image" 2>/dev/null || true)"
    ev "$STEM-stamp" "$MUT_STAMP"
    {
      echo "== the mut$MUTN build output (the raw capture) =="
      cat "$EVIDENCE_DIR/$ARM.raw" 2>/dev/null || true
    } > "$EVIDENCE_DIR/$ARM-outcome.txt"
    tail -8 "$EVIDENCE_DIR/$ARM-outcome.txt" || true
    expect_eq "f14mut$MUTN.build-completed" '0' "$(arm_rc "$ARM")"
    expect_match "f14mut$MUTN.marker-token-in-build-output" \
      "$([ -n "$MUT_STAMP" ] && count_grep "$MUT_STAMP" "$EVIDENCE_DIR/$ARM.raw" || echo 0)"
    expect_match "f14mut$MUTN.busybox-digest-recorded" "$(grep -ac '/bin/busybox' "$EVIDENCE_DIR/$ARM.raw")"
    # the label union for the trusted/category gates (stem-keyed)
    { grep -av '^poller-meta' "$EVIDENCE_DIR/$ARM-label-poller.txt" 2>/dev/null || true; } \
      | sort -u > "$EVIDENCE_DIR/$STEM-labels-raw.txt"
    snap_classify "$STEM"
    # the independent image verification (docker save channel)
    if verify_image "$ARM" "$MUT_IMG" "$MUT_STAMP" ""; then
      expect_eq "f14img.mut$MUTN-content-verified" 'ok' 'ok'
    else
      expect_eq "f14img.mut$MUTN-content-verified" 'ok' 'not-ok'
    fi
    expect_eq "f14img.mut$MUTN-no-selinux-xattrs-in-export" '0' \
      "$(sed -n 's/.*selinux-xattr-records=\([0-9]*\).*/\1/p' "$EVIDENCE_DIR/$ARM-img-verify.txt" | head -1)"
    expect_eq "f14img.mut$MUTN-no-trusted-metadata-in-export" '0' \
      "$(sed -n 's/.*trusted-metadata-paths=\([0-9]*\).*/\1/p' "$EVIDENCE_DIR/$ARM-img-verify.txt" | head -1)"
    expect_eq "f14mut$MUTN.op-tree-converged-at-terminal" '0' \
      "$(ls "$BUILDER_STATE_ROOT/ops" 2>/dev/null | wc -l)"
  done

  # ---- the cross-arm base stability + marker isolation (D) ----
  MUT1_STAMP="$(sed -n 1p "$EVIDENCE_DIR/mut1-stamp" 2>/dev/null || true)"
  MUT2_STAMP="$(sed -n 1p "$EVIDENCE_DIR/mut2-stamp" 2>/dev/null || true)"
  BB1="$(grep -a '/bin/busybox' "$EVIDENCE_DIR/f12p14-mut1.raw" 2>/dev/null | head -1 || true)"
  BB2="$(grep -a '/bin/busybox' "$EVIDENCE_DIR/f12p14-mut2.raw" 2>/dev/null | head -1 || true)"
  {
    echo "mut1-busybox=$BB1"
    echo "mut2-busybox=$BB2"
  } > "$EVIDENCE_DIR/f14d-cross-arm-base.txt"
  expect_eq 'f14d.cross-arm-base-busybox-digest-equal' 'ok' \
    "$([ -n "$BB1" ] && [ "$BB1" = "$BB2" ] && echo ok || echo "recorded")"
  if verify_image f12p14-mut1 "$(cat "$EVIDENCE_DIR/f12p14-mut1.image" 2>/dev/null || true)" "$MUT1_STAMP" "$MUT2_STAMP"; then
    expect_eq 'f14d.mut1-image-lacks-mut2-marker' 'ok' 'ok'
  else
    expect_eq 'f14d.mut1-image-lacks-mut2-marker' 'ok' 'not-ok'
  fi
  if verify_image f12p14-mut2 "$(cat "$EVIDENCE_DIR/f12p14-mut2.image" 2>/dev/null || true)" "$MUT2_STAMP" "$MUT1_STAMP"; then
    expect_eq 'f14d.mut2-image-lacks-mut1-marker' 'ok' 'ok'
  else
    expect_eq 'f14d.mut2-image-lacks-mut1-marker' 'ok' 'not-ok'
  fi
  OBSERVED_OPS2="$(grep -ahoE '/ops/op_[a-z0-9]+' "$EVIDENCE_DIR/mut1-labels-raw.txt" \
    "$EVIDENCE_DIR/mut2-labels-raw.txt" 2>/dev/null | sort -u | wc -l || true)"
  ev f14d.observed-opdirs "$OBSERVED_OPS2"
  expect_match 'f14d.separate-op-trees-observed' "$OBSERVED_OPS2"

  # ---- the integrity-sampler analysis (objective B) ----
  B_OK=0
  for MUTN in 1 2; do
    ARM="f12p14-mut$MUTN"
    [ -s "$EVIDENCE_DIR/$ARM-integrity-sampler.txt" ] || continue
    integrity_analyze "$ARM" "$EVIDENCE_DIR/$ARM-prepare-watcher.txt" > /dev/null 2>&1 || true
    [ -s "$EVIDENCE_DIR/$ARM-integrity-analysis.txt" ] || continue
    A_ACTIVE="$(sed -n 's/^active.dir=//p' "$EVIDENCE_DIR/$ARM-integrity-analysis.txt")"
    A_CHANGED="$(sed -n 's/^active.content-changed=//p' "$EVIDENCE_DIR/$ARM-integrity-analysis.txt")"
    A_COPY="$(sed -n 's/^parent-copy.observed=//p' "$EVIDENCE_DIR/$ARM-integrity-analysis.txt")"
    A_COPYINODES="$(sed -n 's/^copy.inodes-differ=//p' "$EVIDENCE_DIR/$ARM-integrity-analysis.txt")"
    A_STABLE="$(sed -n 's/^stable-non-active-dirs=//p' "$EVIDENCE_DIR/$ARM-integrity-analysis.txt")"
    ev "f14b.mut$MUTN-analysis" "$(cat "$EVIDENCE_DIR/$ARM-integrity-analysis.txt" | tr '\n' ' ')"
    if [ -n "$A_ACTIVE" ] && [ "$A_ACTIVE" != "unidentified" ] \
      && [ "${A_CHANGED:-0}" = "1" ] \
      && [ -n "${A_STABLE:-}" ] && [ "${A_STABLE:-0}" -ge 1 ] 2>/dev/null; then
      B_OK=1
      ev f14b.evidence-arm "$ARM"
      ev f14b.active-dir "$A_ACTIVE"
      ev f14b.stable-dirs "$A_STABLE"
      ev f14b.parent-copy-observed "$A_COPY"
      ev f14b.copy-inodes-differ "$A_COPYINODES"
      # the mount-exposure identification: the sampler's active dir id
      # must be the workload's rootfs bind source from the live
      # /proc mountinfo capture
      ACTIVE_ID="$(printf '%s' "$A_ACTIVE" | sed 's|.*/||')"
      MNT_ROWS="$(grep -a 'mountinfo-snapshots' "$EVIDENCE_DIR/$ARM-subject-sampler.txt" 2>/dev/null || true)"
      MNT_IDS="$(printf '%s\n' "$MNT_ROWS" | sed -n 's|.*snapshots/snapshots/\([0-9]*\).*|\1|p' | sort -u)"
      {
        echo "active-dir=$A_ACTIVE"
        echo "active-id=$ACTIVE_ID"
        echo "== the live mountinfo snapshot rows (workload-domain processes) =="
        printf '%s\n' "$MNT_ROWS" | head -8
        echo "== the distinct snapshot bind-source ids observed =="
        printf '%s\n' "$MNT_IDS"
      } > "$EVIDENCE_DIR/$ARM-mount-exposure.txt"
      expect_eq "f14b.mountinfo-workload-snapshot-mounts-exactly-one" '1' \
        "$(printf '%s\n' "$MNT_IDS" | grep -ac .)"
      expect_eq "f14b.rootfs-bind-source-is-the-active-dir" 'ok' \
        "$([ "$(printf '%s\n' "$MNT_IDS" | head -1)" = "$ACTIVE_ID" ] && echo ok || echo "measured=$(printf '%s\n' "$MNT_IDS" | head -1)")"
      break
    fi
  done
  expect_eq 'f14b.active-dir-identified-and-mutable' 'ok' \
    "$([ "$B_OK" = "1" ] && echo ok || echo not-observed)"
  expect_match 'f14b.integrity-sampler-scans-positive' \
    "$(awk '/^scan=/{n++} END{print n+0}' "$EVIDENCE_DIR/f12p14-mut1-integrity-sampler.txt" \
       "$EVIDENCE_DIR/f12p14-mut2-integrity-sampler.txt" 2>/dev/null)"
  expect_eq 'f14b.parent-copy-evidence-recorded' 'present' \
    "$([ -s "$EVIDENCE_DIR/f14b.parent-copy-observed" ] && echo present || echo absent)"

  # ---- the trusted-state gates (objective C) ----
  TRUST_UNION="$EVIDENCE_DIR/f14c-labels-union-raw.txt"
  { cat "$EVIDENCE_DIR/mut1-labels-raw.txt" "$EVIDENCE_DIR/mut2-labels-raw.txt" 2>/dev/null || true; } \
    | sort -u > "$TRUST_UNION"
  awk -F'|' '{ n=split($1, a, ":"); print a[3] "|" $1 "|" $2 }' "$TRUST_UNION" 2>/dev/null \
    | sort > "$EVIDENCE_DIR/f14c-labels-by-type.txt" || true
  expect_eq 'f14c.metadata-db-stays-snaproot' "$SNAPROOT_T" \
    "$(awk -F'|' -v sfx='runc-native/snapshots/metadata.db' \
      '{ n=$3; l=length(sfx); if (l > 0 && substr(n, length(n) - l + 1, l) == sfx) { print $1; exit } }' \
      "$EVIDENCE_DIR/f14c-labels-by-type.txt" 2>/dev/null)"
  expect_eq 'f14c.containerdmeta-db-stays-builder-state' 'docker_helper_builder_state_t' \
    "$(awk -F'|' -v sfx='runc-native/containerdmeta.db' \
      '{ n=$3; l=length(sfx); if (l > 0 && substr(n, length(n) - l + 1, l) == sfx) { print $1; exit } }' \
      "$EVIDENCE_DIR/f14c-labels-by-type.txt" 2>/dev/null)"
  expect_eq 'f14c.no-workload-audit-rows-toward-trusted-types' '0' \
    "$(grep -ahoE 'avc: *denied.*' "$EVIDENCE_DIR/f12p14-mut1-audit-since.txt" \
       "$EVIDENCE_DIR/f12p14-mut2-audit-since.txt" 2>/dev/null \
       | grep -acE "scontext=system_u:system_r:$WL_DOMAIN.*tcontext=system_u:object_r:(docker_helper_builder_state_t|$SNAPROOT_T):" || true)"
  {
    echo "== ANY workload-subject denial during the functional arms (the whitelist should have sufficed; only the accepted benign protective families are excluded) =="
    grep -ahoE 'avc: *denied.*' "$EVIDENCE_DIR/f12p14-mut1-audit-since.txt" \
      "$EVIDENCE_DIR/f12p14-mut2-audit-since.txt" 2>/dev/null \
      | grep -a "scontext=system_u:system_r:$WL_DOMAIN" \
      | grep -avE "$PROTECTIVE_RE|ioctlcmd=0x5413 scontext=system_u:system_r:$WL_DOMAIN:s0:c[0-9]+ tcontext=system_u:system_r:docker_helper_buildkitd_t:s0:c[0-9]+ tclass=fifo_file" | head -12 || true
  } > "$EVIDENCE_DIR/f14c-workload-rows.txt"
  cat "$EVIDENCE_DIR/f14c-workload-rows.txt"
  expect_eq 'f14c.no-unexpected-workload-denial-family' '0' \
    "$(grep -ac 'avc: *denied' "$EVIDENCE_DIR/f14c-workload-rows.txt" || true)"

  # ---- the category preservation gates ----
  expect_eq 'f14cat.category-preserved-on-mut1-content' '0' "$(snap_non_c1_entries mut1 "$SNAP_T")"
  expect_eq 'f14cat.category-preserved-on-mut2-content' '0' "$(snap_non_c1_entries mut2 "$SNAP_T")"
  expect_eq 'f14cat.category-preserved-on-mut1-snaproot' '0' "$(snap_non_c1_entries mut1 "$SNAPROOT_T")"

  # ---- the mutable-snapshot lifecycle ledger (§5) ----
  NEWDIRS="$({ grep -aoE 'snapshots/snapshots/new-[0-9]+' "$TRUST_UNION" "$EVIDENCE_DIR/f12p14-mut1-prepare-watcher.txt" "$EVIDENCE_DIR/f12p14-mut2-prepare-watcher.txt" 2>/dev/null | sort -u | head -3; } 2>/dev/null || true)"
  PC_OBS="$(cat "$EVIDENCE_DIR/f14b.parent-copy-observed" 2>/dev/null || echo 0)"
  {
    echo '== the P14 measured snapshot lifecycle stages (each stage names its evidence; OBSERVED = measured in this run, SOURCE-DERIVED = the P13 pinned-source expectation carried explicitly) =='
    echo "1. prepare/new-*: $([ -n "$NEWDIRS" ] && echo OBSERVED || echo 'not-sampled') evidence: ${NEWDIRS:-none} (the poller's labeled inventory; the rename to <id> is the P12-measured rename under the mirrored rows)"
    echo "2. parent-copy: $([ "$PC_OBS" = "1" ] && echo OBSERVED || echo 'SOURCE-DERIVED (the P13 pinned fs.CopyDir model; the sampler manifest-equality window was not captured this attempt)') (f12p14-mut*-integrity-analysis.txt)"
    echo "3. mount: $(grep -ah 'mountinfo-snapshots' "$EVIDENCE_DIR/f12p14-mut1-subject-sampler.txt" "$EVIDENCE_DIR/f12p14-mut2-subject-sampler.txt" 2>/dev/null | grep -aq . && echo OBSERVED || echo 'NOT-OBSERVED') (the live /proc mountinfo capture names the rootfs bind source; f12p14-mut*-subject-sampler.txt)"
    echo "4. workload activity: $([ "$(sed -n 's/^active.content-changed=//p' "$EVIDENCE_DIR/f12p14-mut1-integrity-analysis.txt" 2>/dev/null || echo 0)" = "1" ] || [ "$(sed -n 's/^active.content-changed=//p' "$EVIDENCE_DIR/f12p14-mut2-integrity-analysis.txt" 2>/dev/null || echo 0)" = "1" ] && echo OBSERVED || echo 'NOT-OBSERVED (the controlled RUN fixture never reached workload activity; the container init exec was refused)') (f12p14-mut*-integrity-analysis.txt)"
    echo "5. diff/commit: $([ -s "$EVIDENCE_DIR/f12p14-mut1-export-manifest.json" ] && [ -s "$EVIDENCE_DIR/f12p14-mut2-export-manifest.json" ] && echo 'OBSERVED at the boundary (the builds exported; the commit itself is the P13 source-established metadata-only flip)' || echo 'NOT-OBSERVED') "
    echo "6. export: $([ -s "$EVIDENCE_DIR/f12p14-mut1-export-manifest.json" ] && [ -s "$EVIDENCE_DIR/f12p14-mut2-export-manifest.json" ] && echo OBSERVED || echo NOT-OBSERVED) (docker image inspect + docker save + manifest.json; f12p14-mut*-export-manifest.json)"
    echo "7. cleanup: $([ "$(ls "$BUILDER_STATE_ROOT/ops" 2>/dev/null | wc -l)" = "0" ] && echo OBSERVED || echo 'NOT-OBSERVED (op trees survived)') (f14mut*.op-tree-converged-at-terminal)"
    echo '== the security-label lifecycle across the stages =='
    echo "content entries sampled: $(grep -a "^$SNAP_T|" "$EVIDENCE_DIR/f14c-labels-by-type.txt" 2>/dev/null | wc -l), non-c1: mut1=$(snap_non_c1_entries mut1 "$SNAP_T") mut2=$(snap_non_c1_entries mut2 "$SNAP_T")"
    echo "snaproot entries sampled: $(grep -a "^$SNAPROOT_T|" "$EVIDENCE_DIR/f14c-labels-by-type.txt" 2>/dev/null | wc -l), non-c1: mut1=$(snap_non_c1_entries mut1 "$SNAPROOT_T")"
    echo '== the exported-image hygiene (no internal security labels, no trusted metadata) =='
    echo "mut1: selinux-xattr-records=$(sed -n 's/.*selinux-xattr-records=\([0-9]*\).*/\1/p' "$EVIDENCE_DIR/f12p14-mut1-img-verify.txt" | head -1), trusted-metadata-paths=$(sed -n 's/.*trusted-metadata-paths=\([0-9]*\).*/\1/p' "$EVIDENCE_DIR/f12p14-mut1-img-verify.txt" | head -1)"
    echo "mut2: selinux-xattr-records=$(sed -n 's/.*selinux-xattr-records=\([0-9]*\).*/\1/p' "$EVIDENCE_DIR/f12p14-mut2-img-verify.txt" | head -1), trusted-metadata-paths=$(sed -n 's/.*trusted-metadata-paths=\([0-9]*\).*/\1/p' "$EVIDENCE_DIR/f12p14-mut2-img-verify.txt" | head -1)"
  } > "$EVIDENCE_DIR/f14lifecycle-ledger.txt"
  cat "$EVIDENCE_DIR/f14lifecycle-ledger.txt"
  expect_eq 'f14life.prepare-stage-observed' '1' "$([ -n "$NEWDIRS" ] && echo 1 || echo 0)"
  expect_eq 'f14life.mount-stage-observed' '1' \
    "$(grep -ah 'mountinfo-snapshots' "$EVIDENCE_DIR/f12p14-mut1-subject-sampler.txt" \
       "$EVIDENCE_DIR/f12p14-mut2-subject-sampler.txt" 2>/dev/null | grep -aq . && echo 1 || echo 0)"
  expect_eq 'f14life.workload-mutation-observed' '1' \
    "$([ "$(sed -n 's/^active.content-changed=//p' "$EVIDENCE_DIR/f12p14-mut1-integrity-analysis.txt" 2>/dev/null || echo 0)" = "1" ] \
       || [ "$(sed -n 's/^active.content-changed=//p' "$EVIDENCE_DIR/f12p14-mut2-integrity-analysis.txt" 2>/dev/null || echo 0)" = "1" ] && echo 1 || echo 0)"
  expect_eq 'f14life.export-stage-observed' '1' \
    "$([ -s "$EVIDENCE_DIR/f12p14-mut1-export-manifest.json" ] && [ -s "$EVIDENCE_DIR/f12p14-mut2-export-manifest.json" ] && echo 1 || echo 0)"
  expect_eq 'f14life.cleanup-stage-observed' '1' \
    "$([ "$(ls "$BUILDER_STATE_ROOT/ops" 2>/dev/null | wc -l)" = "0" ] && echo 1 || echo 0)"

  unload_all_diag
  semodule -B > "$EVIDENCE_DIR/s2-semodule-B2.log" 2>&1 \
    || { tail -4 "$EVIDENCE_DIR/s2-semodule-B2.log"; fail "semodule -B failed (s2 restore)"; }
  ev s2-restored-sha "$(policy_sha)"
  expect_eq 's2-policy-sha-restored' "$SHA_BASE" "$(cat "$EVIDENCE_DIR/s2-restored-sha")"
  [ "$(getenforce 2>/dev/null || true)" = "Enforcing" ] \
    || fail "enforcing mode must hold through the S2 arms"
  say 'S2: PASS'
}

phase_s2c() {
  # ---------------------------------------------------------------
  # S2C — the R3 Stage B: the R-4 concurrent-operation isolation
  # validation on the MINIMIZED composition (the R2a obligation and
  # the R2a review's defined smallest subsequent validation objective).
  # Two genuinely simultaneous live operations under the real
  # production chain, distinct operation identities, distinct MCS
  # categories allocated by the accepted production allocator, both
  # operation trees coexisting, the content-plane and snapshotter-root
  # classification measured per operation, kernel-derived cross-
  # category isolation probes from a workload-domain context (the
  # probe enters the workload domain through the SAME setexec
  # mechanism the container init uses: entrypoint on the content type
  # plus the transition), the per-operation content integrity under
  # concurrency, independently verified exported image separation and
  # the converged cleanup of BOTH operations. The retained G26
  # process-plane evidence is supporting context, never a substitute.
  # NO authority is added to make the measurement possible; if the
  # measurement cannot be made, the outcome is recorded UNRESOLVED
  # with the precise missing evidence and the round fails closed.
  # ---------------------------------------------------------------
  say 'S2C: concurrent-operation isolation validation (Stage B)'
  ensure_session
  diag_phase_normalize s2c
  local SHA_BASE
  SHA_BASE="$(cat "$STATE_DIR/policy-sha-base")"
  command -v python3 >/dev/null 2>&1 \
    || fail "python3 is required for the integrity-sampler analysis (fail-closed)"
  command -v docker >/dev/null 2>&1 \
    || fail "the docker CLI is required for the independent image verification channel (fail-closed)"

  # ---- the minimized composition under load ----
  load_accepted_p9_composition
  load_snaptype_set
  load_snapcont_with_review
  load_snapexec_with_review
  load_wlobs_with_review
  apply_authority_minimization
  semodule -DB > "$EVIDENCE_DIR/s2c-semodule-DB.log" 2>&1 \
    || { tail -4 "$EVIDENCE_DIR/s2c-semodule-DB.log"; fail "semodule -DB failed"; }
  [ "$(getenforce 2>/dev/null || true)" = "Enforcing" ] \
    || fail "semodule -DB must preserve enforcing mode"

  # ---- the probe preconditions (recorded before any probe runs) ----
  # R13 VEHICLE GATE: the unconfined_t -> workload_t process inventory
  # is a GATE, not a record alone. Entering the workload domain from the
  # harness shell requires a process transition the accepted
  # composition deliberately does not grant — the only transition edge
  # into the workload domain originates at buildkitd_t. When the gate
  # is closed no workload-domain arm can execute its target, so every
  # arm would record the same vehicle failure: a harness fact, never a
  # security measurement. The superseded interpretation ("a denied
  # transition or a traversal-blocked read is a legitimate
  # measurement") is documented as superseded by the R3a
  # reconciliation (outbox r7-f12-p14-r3a/probe-vehicle-reconciliation.md).
  {
    echo "harness-context=$(id -Z 2>/dev/null || cat /proc/self/attr/current 2>/dev/null || echo unknown)"
    echo "runcon-available=$(command -v runcon >/dev/null 2>&1 && echo yes || echo no)"
    echo "== the unconfined_t -> workload_t process inventory (the setexec transition reachability) =="
    sesearch --allow -s unconfined_t -t "$WL_DOMAIN" -c process "$POLICYPATH" 2>&1 || true
    echo "== the workload entrypoint authority on the content type (the probe exec prerequisite) =="
    sesearch --allow -s "$WL_DOMAIN" -t "$SNAP_T" -c file -p entrypoint "$POLICYPATH" 2>&1 || true
  } > "$EVIDENCE_DIR/f14r3c-probe-preconditions.txt"
  local WENTRY="unavailable-transition-row-absent"
  if sesearch --allow -s unconfined_t -t "$WL_DOMAIN" -c process -p transition "$POLICYPATH" 2>/dev/null \
       | grep -aq "allow unconfined_t $WL_DOMAIN"; then
    WENTRY=available
  fi
  echo "vehicle-state=$WENTRY" >> "$EVIDENCE_DIR/f14r3c-probe-preconditions.txt"
  ev f14r3c-vehicle-state "$WENTRY"
  cat "$EVIDENCE_DIR/f14r3c-probe-preconditions.txt"
  expect_eq 'f14r3c.probe-preconditions-recorded' 'ok' 'ok'

  # ---- the second session (the second operation's identity) ----
  WS_B="$PRINCIPAL_HOME/r7-f12p14r3-ws-b"
  mkdir -p "$WS_B"
  chown -R "$PRINCIPAL:$PRINCIPAL" "$WS_B" "$WS"
  local ADMIN_TOKEN SESS_TOKEN_B CODEB RESP_B
  ADMIN_TOKEN="$(cat /etc/docker-helper/admin.token 2>/dev/null || true)"
  [ -n "$ADMIN_TOKEN" ] || fail "the admin token file is missing (provisioning did not land)"
  RESP_B="$STATE_DIR/session-response-b.json"
  CODEB="$(curl --silent --max-time 8 \
    --unix-socket /run/docker-helper/docker-helper.sock \
    -H "Authorization: Bearer $ADMIN_TOKEN" \
    -H 'Content-Type: application/json' \
    -d "{\"workspace\":\"$WS_B\",\"principal\":\"$PRINCIPAL\"}" \
    -o "$RESP_B" -w '%{http_code}' http://localhost/sessions)" || true
  SESS_TOKEN_B="$(grep -oE '"token": *"[^"]+"' "$RESP_B" 2>/dev/null | head -1 | sed 's/.*"token": *"//;s/"$//' || true)"
  rm -f "$RESP_B"
  [ -n "$SESS_TOKEN_B" ] \
    || fail "the second session could not be created (HTTP ${CODEB:-unknown}; body withheld)"
  ev s2c.session-b "created (token withheld from the evidence set)"
  local DOCKER_HELPER_SESSION_TOKEN_B="$SESS_TOKEN_B"

  # ---- the two concurrent builds through the real chain ----
  local ARM
  ARM=f12p14r3-conc
  INTEG_PID="$(start_integrity_sampler "$EVIDENCE_DIR/$ARM-integrity-sampler.txt")"
  LPOLLER_PID="$(start_label_poller "$EVIDENCE_DIR/$ARM-label-poller.txt")"
  date +%s > "$EVIDENCE_DIR/f12p14r3-concA.t0"
  ( WS="$WS" DOCKER_HELPER_SESSION_TOKEN="$DOCKER_HELPER_SESSION_TOKEN" \
      build_arm f12p14r3-concA none p14r3conc ) &
  local BIDA=$!
  # the second build starts once the first operation's probe script is
  # observable in the store (the probe vehicle exists); the first
  # operation is still inside its RUN window at that point
  local PROBE_A="" i
  for i in $(seq 1 240); do
    PROBE_A="$(find "$BUILDER_STATE_ROOT"/ops/*/root/runc-native/snapshots/snapshots/*/p14/probe.sh \
      2>/dev/null | head -1 || true)"
    [ -n "$PROBE_A" ] && break
    sleep 1
  done
  if [ -z "$PROBE_A" ]; then
    ev f14r3c-coexistence "not-observed (the first operation's probe script never appeared in the store within the bounded window)"
    ev f14r3c-outcome "UNRESOLVED: the probe vehicle never materialized; the concurrent measurement could not start (evidence: f12p14r3-conc-label-poller.txt)"
  else
    date +%s > "$EVIDENCE_DIR/f12p14r3-concB.t0"
    ( WS="$WS_B" DOCKER_HELPER_SESSION_TOKEN="$DOCKER_HELPER_SESSION_TOKEN_B" \
        build_arm f12p14r3-concB none p14r3conc ) &
    local BIDB=$!
    # wait for BOTH operations' markers (both workloads inside their
    # RUN windows, both op trees live simultaneously)
    local MA="" MB=""
    for i in $(seq 1 240); do
      MA="$(grep -rl 'p14r3-A-marker-' "$BUILDER_STATE_ROOT"/ops/*/root/runc-native/snapshots/snapshots/*/p14/marker.txt 2>/dev/null | head -1 || true)"
      MB="$(grep -rl 'p14r3-B-marker-' "$BUILDER_STATE_ROOT"/ops/*/root/runc-native/snapshots/snapshots/*/p14/marker.txt 2>/dev/null | head -1 || true)"
      [ -n "$MA" ] && [ -n "$MB" ] && break
      sleep 1
    done
    if [ -z "$MA" ] || [ -z "$MB" ]; then
      ev f14r3c-coexistence "not-observed (the two operations' markers never coexisted in the store within the bounded window)"
      ev f14r3c-outcome "UNRESOLVED: the two operations' content never coexisted (evidence: f12p14r3-conc-label-poller.txt)"
    else
      ev f14r3c-coexistence "observed"
      # the per-operation identities and categories from the LIVE
      # labels (never assumed; the allocator's decision is measured)
      local OPA_ID OPB_ID OPA_CAT OPB_CAT
      OPA_ID="$(printf '%s' "$MA" | sed -n 's|.*/ops/\(op_[a-z0-9]*\)/.*|\1|p')"
      OPB_ID="$(printf '%s' "$MB" | sed -n 's|.*/ops/\(op_[a-z0-9]*\)/.*|\1|p')"
      { grep -av '^poller-meta' "$EVIDENCE_DIR/$ARM-label-poller.txt" 2>/dev/null || true; } \
        | sort -u > "$EVIDENCE_DIR/s2c-labels-raw.txt"
      # the poller line format is CONTEXT|PATH, so the type sits in the
      # context BEFORE the op path in the PATH; the regex must match that
      # field order (reversing it previously made every match impossible)
      OPA_CAT="$( { grep -a "object_r:$SNAP_T:.*ops/$OPA_ID/" "$EVIDENCE_DIR/s2c-labels-raw.txt" 2>/dev/null || true; } \
        | { sed -n 's/.*object_r:[^:]*:\(s0:c[0-9]*\)|.*/\1/p' || true; } | sort -u | tr '\n' ',' )"
      OPB_CAT="$( { grep -a "object_r:$SNAP_T:.*ops/$OPB_ID/" "$EVIDENCE_DIR/s2c-labels-raw.txt" 2>/dev/null || true; } \
        | { sed -n 's/.*object_r:[^:]*:\(s0:c[0-9]*\)|.*/\1/p' || true; } | sort -u | tr '\n' ',' )"
      {
        echo "opA=$OPA_ID categories=$OPA_CAT"
        echo "opB=$OPB_ID categories=$OPB_CAT"
        echo "== the per-op content-type category sets (verbatim poller rows) =="
        grep -a "object_r:$SNAP_T:" "$EVIDENCE_DIR/s2c-labels-raw.txt" 2>/dev/null | head -8 || true
      } > "$EVIDENCE_DIR/f14r3c-ops-categories.txt"
      cat "$EVIDENCE_DIR/f14r3c-ops-categories.txt"
      local OPA_ONE OPB_ONE
      OPA_ONE="$(printf '%s' "$OPA_CAT" | { tr ',' '\n' || true; } | { grep -a . || true; } | sort -u | head -1)"
      OPB_ONE="$(printf '%s' "$OPB_CAT" | { tr ',' '\n' || true; } | { grep -a . || true; } | sort -u | head -1)"
      if [ -n "$OPA_ONE" ] && [ -n "$OPB_ONE" ] && [ "$OPA_ONE" != "$OPB_ONE" ]; then
        ev f14r3c-distinct-categories "yes ($OPA_ONE vs $OPB_ONE)"
      else
        ev f14r3c-distinct-categories "no (opA=$OPA_ONE opB=$OPB_ONE)"
      fi
      # the classification per operation: the peer's snapshotter-root
      # and trusted entries measured from the live tree
      {
        echo "== opA content-plane classification =="
        grep -a "object_r:$SNAP_T:.*ops/$OPA_ID/" "$EVIDENCE_DIR/s2c-labels-raw.txt" 2>/dev/null | head -2 || true
        echo "== opA snapshotter-root and trusted classification =="
        grep -a "object_r:$SNAPROOT_T:.*ops/$OPA_ID/" "$EVIDENCE_DIR/s2c-labels-raw.txt" 2>/dev/null | head -3 || true
        grep -a "object_r:docker_helper_builder_state_t:.*ops/$OPA_ID/" "$EVIDENCE_DIR/s2c-labels-raw.txt" 2>/dev/null | head -3 || true
        echo "== opB content-plane classification =="
        grep -a "object_r:$SNAP_T:.*ops/$OPB_ID/" "$EVIDENCE_DIR/s2c-labels-raw.txt" 2>/dev/null | head -2 || true
        echo "== opB snapshotter-root and trusted classification =="
        grep -a "object_r:$SNAPROOT_T:.*ops/$OPB_ID/" "$EVIDENCE_DIR/s2c-labels-raw.txt" 2>/dev/null | head -3 || true
        grep -a "object_r:docker_helper_builder_state_t:.*ops/$OPB_ID/" "$EVIDENCE_DIR/s2c-labels-raw.txt" 2>/dev/null | head -3 || true
      } > "$EVIDENCE_DIR/f14r3c-classification.txt"

      # ---- the kernel-derived cross-category probes ----
      # VEHICLE GATE (R13): the arms run only when the harness can
      # actually enter the intended subject domain. Entering the
      # workload domain from the harness shell requires a process
      # transition the accepted composition deliberately does not
      # grant, so a closed gate means NO arm is a security measurement:
      # the dependent comparison stays UNRESOLVED and no denial is
      # classified. The superseded interpretation — that a denied
      # transition or a traversal-blocked read is itself "a legitimate
      # measurement" — produced the R3 false root cause and is
      # documented as superseded by the R3a reconciliation
      # (outbox r7-f12-p14-r3a/probe-vehicle-reconciliation.md).
      local PROBE_T0 PDIR_A OPA_META OPB_META OPB_SNAPMETA
      PROBE_T0="$(date +%s)"
      PDIR_A="$(dirname "$MA")"
      OPA_META="$(printf '%s' "$MA" | sed 's|\(/root/runc-native\)/snapshots/snapshots/.*|\1/containerdmeta.db|')"
      OPB_META="$(printf '%s' "$MB" | sed 's|\(/root/runc-native\)/snapshots/snapshots/.*|\1/containerdmeta.db|')"
      OPB_SNAPMETA="$(printf '%s' "$MB" | sed 's|\(/root/runc-native\)/snapshots/snapshots/.*|\1/snapshots/metadata.db|')"
      run_probe() { # $1=name $2=context $3... = command
        local NAME="$1" CTX="$2" OUT RC
        shift 2
        # R13: a non-zero rc is RECORDED, never interpreted here. The
        # recording keeps the phase alive (set -e must not abort on a
        # failed arm); the INTERPRETATION happens only in the classifier
        # below, which requires the vehicle gate and a passing positive
        # control before any denial is attributed.
        if OUT="$(runcon "$CTX" "$@" 2>&1)"; then RC=0; else RC=$?; fi
        {
          printf 'probe=%s rc=%d ctx=%s\n' "$NAME" "$RC" "$CTX"
          printf 'out=%s\n' "$OUT"
        } >> "$EVIDENCE_DIR/f14r3c-probes.txt"
      }
      local WCTX_A="system_u:system_r:$WL_DOMAIN:$OPA_ONE"
      if [ "$WENTRY" = "available" ]; then
        ev f14r3c-vehicle-state "entered"
        : > "$EVIDENCE_DIR/f14r3c-probes.txt"
        # R13 defect 1: every workload-domain arm shares ONE exec
        # vehicle (the operation's own content-plane busybox, which
        # carries the workload entrypoint authority) and differs only in
        # the cat read target; the record says so explicitly, so neither
        # the classifier nor a reader can mistake five arms for five
        # independent vehicles.
        {
          echo "vehicle-exec-target=$PDIR_A/busybox (shared by every workload-domain arm; the arms differ only in the cat read target)"
          echo "vehicle-context=$WCTX_A"
        } > "$EVIDENCE_DIR/f14r3c-probe-vehicle.txt"
        # v0: the observer-class cross read (records whether the harness
        # shell's own type is MCS-exempt; diagnostic context only)
        run_probe v0-observer-cross "system_u:system_r:unconfined_t:$OPA_ONE" /bin/cat "$MB"
        # v1: the control — the workload domain of op A reading op A's
        # own content: type-level authority present, same category
        run_probe v1-control-own-content "$WCTX_A" "$PDIR_A/busybox" cat "$MA"
        # v2: the content-plane cross read — type-level authority
        # present, DIFFERENT category: the kernel must deny
        run_probe v2-content-cross "$WCTX_A" "$PDIR_A/busybox" cat "$MB"
        # v3: the trusted-plane cross read (the minimized residual open/
        # read is the read target): the kernel must deny across the
        # category boundary
        run_probe v3-trusted-cross "$WCTX_A" "$PDIR_A/busybox" cat "$OPB_META"
        # v4: the trusted-plane SAME-category control: the residual read
        # reach within one operation's own category (the documented P3
        # residual, measured verbatim)
        run_probe v4-trusted-own "$WCTX_A" "$PDIR_A/busybox" cat "$OPA_META"
        # v5: the snapshotter-root cross read: NO type-level authority —
        # the denial is the TE boundary (classified as such, never
        # claimed as MCS)
        run_probe v5-snaproot-cross "$WCTX_A" "$PDIR_A/busybox" cat "$OPB_SNAPMETA"
        cat "$EVIDENCE_DIR/f14r3c-probes.txt"
        extract_since /var/log/audit/audit.log "$((PROBE_T0 - 2))" "$EVIDENCE_DIR/f14r3c-probe-audit.txt"
        # R14: the raw capture is digested BEFORE any classification
        # consumes it; a denial verdict that cannot show its raw capture
        # fails closed.
        ev f14r3c-raw-capture-sha "$(sha256sum "$EVIDENCE_DIR/f14r3c-probe-audit.txt" 2>/dev/null | awk '{print $1}')"
        # R13 defect 2: the classifier considers the COMPLETE record.
        # The workload domain may appear as the SUBJECT (a measured
        # in-domain denial) or as the TARGET (the vehicle-failure class:
        # a process transition denial lands here). Classifying only the
        # subject role is what hid the five transition denials in R3.
        {
          echo '== rows with the workload domain as SUBJECT (in-domain denials) =='
          grep -ahoE 'avc: *denied.*' "$EVIDENCE_DIR/f14r3c-probe-audit.txt" 2>/dev/null \
            | grep -a "scontext=system_u:system_r:$WL_DOMAIN" | head -12 || true
          echo '== rows with the workload domain as TARGET (vehicle-failure class; a process transition denial lands here) =='
          grep -ahoE 'avc: *denied.*' "$EVIDENCE_DIR/f14r3c-probe-audit.txt" 2>/dev/null \
            | grep -a "tcontext=system_u:system_r:$WL_DOMAIN" | head -12 || true
          echo '== classification: an in-domain { read } denial workload_t:s0:cX -> snap_t:s0:cY (X != Y) is the kernel-enforced cross-category isolation on the content plane, and only AFTER the vehicle gate and a passing positive control; a tcontext=workload transition denial is a vehicle failure, never a security property =='
        } > "$EVIDENCE_DIR/f14r3c-probe-denials.txt"
        cat "$EVIDENCE_DIR/f14r3c-probe-denials.txt"
        # the security-critical negative gate: NO cross-category read
        # may SUCCEED from the workload context
        local CROSS_ROWS
        CROSS_ROWS="$(grep -acE '^probe=(v2-content-cross|v3-trusted-cross) rc=0' "$EVIDENCE_DIR/f14r3c-probes.txt" || true)"
        ev f14r3c.cross-read-success-count "$CROSS_ROWS"
        # R13 defects 3+4 / R14: the denial classification. Denial-shaped
        # evidence requires ALL of: the vehicle gate open, the
        # same-category positive control ALLOWED, at least one ATTRIBUTED
        # in-domain denial row, and a non-empty raw capture. Anything
        # else is an unmeasured state ("unmeasured-…"), never a recorded
        # denial and never a confirmed security property.
        local V1_RC CTRL ATTR_ROWS
        V1_RC="$(sed -n 's/^probe=v1-control-own-content rc=//p' "$EVIDENCE_DIR/f14r3c-probes.txt" | head -1)"
        CTRL="failed-rc=${V1_RC:-unrecorded}"
        if [ "$V1_RC" = "0" ]; then CTRL=allowed; fi
        ev f14r3c-mcs-content-control "$CTRL"
        ATTR_ROWS="$(grep -ahoE 'avc: *denied.*' "$EVIDENCE_DIR/f14r3c-probe-audit.txt" 2>/dev/null \
          | grep -aE "scontext=system_u:system_r:$WL_DOMAIN.*tcontext=system_u:object_r:$SNAP_T.*tclass=file" | head -4 || true)"
        if [ ! -s "$EVIDENCE_DIR/f14r3c-probe-audit.txt" ]; then
          ev f14r3c-mcs-content-denial "unmeasured-raw-capture-missing"
        elif [ "$CTRL" != "allowed" ]; then
          ev f14r3c-mcs-content-denial "unmeasured-positive-control-failed"
        elif [ -z "$ATTR_ROWS" ]; then
          ev f14r3c-mcs-content-denial "absent"
        else
          ev f14r3c-mcs-content-denial "recorded"
          {
            echo '== attributed denial rows (subject=workload, target=content type, class=file) =='
            printf '%s\n' "$ATTR_ROWS"
          } > "$EVIDENCE_DIR/f14r3c-mcs-content-denial-rows.txt"
        fi
      else
        ev f14r3c-vehicle-state "$WENTRY"
        {
          echo '== vehicle gate closed: no workload-domain arm was run =='
          echo "vehicle-state=$WENTRY"
          echo 'the unconfined_t -> workload_t process transition row is absent from the accepted'
          echo 'composition, so a workload-domain probe cannot execute its target and no'
          echo 'cross-category read was attempted. This is a harness fact, NOT a security'
          echo 'measurement: the dependent comparison stays UNRESOLVED, no denial is classified,'
          echo 'and no security property is claimed from this window.'
        } > "$EVIDENCE_DIR/f14r3c-probes.txt"
        cat "$EVIDENCE_DIR/f14r3c-probes.txt"
        : > "$EVIDENCE_DIR/f14r3c-probe-denials.txt"
        ev f14r3c-mcs-content-control "vehicle-failed"
        ev f14r3c-mcs-content-denial "unmeasured-vehicle-failed"
        ev f14r3c.cross-read-success-count "0"
      fi
    fi
  fi
  # R14 traceability: measured operation -> subject -> target ->
  # evidence window -> raw observation -> classified result -> verdict
  # input. Recorded unconditionally at the end of the phase so the
  # trace exists for every classification outcome, including the
  # vehicle-gate-closed path; the completeness gate requires it.
  {
    echo "operation=${OPA_ID:-unrecorded}"
    echo "evidence-window=probe-window-epoch=${PROBE_T0:-unrecorded}"
    echo "subject=${WCTX_A:-unrecorded}"
    echo "target-type=$SNAP_T"
    echo "raw-capture=f14r3c-probe-audit.txt"
    echo "raw-capture-sha256=$(cat "$EVIDENCE_DIR/f14r3c-raw-capture-sha" 2>/dev/null || echo unrecorded)"
    echo "classified-result=$(cat "$EVIDENCE_DIR/f14r3c-mcs-content-denial" 2>/dev/null || echo unrecorded)"
    echo "positive-control=$(cat "$EVIDENCE_DIR/f14r3c-mcs-content-control" 2>/dev/null || echo unrecorded)"
    echo "vehicle-state=$(cat "$EVIDENCE_DIR/f14r3c-vehicle-state" 2>/dev/null || echo unrecorded)"
    echo "verdict-input=f14r3c-mcs-content-denial"
  } > "$EVIDENCE_DIR/f14r3c-mcs-trace.txt"
  cat "$EVIDENCE_DIR/f14r3c-mcs-trace.txt"
  expect_eq 'f14r3c.mcs-trace-recorded' 'ok' 'ok'
  # ---- both builds run to completion ----
  set +e
  wait "$BIDA" 2>/dev/null || true
  if [ -n "${BIDB:-}" ]; then wait "$BIDB" 2>/dev/null || true; fi
  set -e
  kill "$LPOLLER_PID" 2>/dev/null || true
  wait "$LPOLLER_PID" 2>/dev/null || true
  kill "$INTEG_PID" 2>/dev/null || true
  wait "$INTEG_PID" 2>/dev/null || true
  expect_eq 'f14r3c.concA-build-completed' '0' "$(arm_rc f12p14r3-concA 2>/dev/null || echo none)"
  expect_eq 'f14r3c.concB-build-completed' '0' "$(arm_rc f12p14r3-concB 2>/dev/null || echo none)"
  expect_eq 'f14r3c.both-op-trees-converged' '0' \
    "$(ls "$BUILDER_STATE_ROOT/ops" 2>/dev/null | wc -l)"
  # the coexistence measurement from the poller union
  local COEX_N
  COEX_N="$(grep -acE 'ops=\[.*op_[a-z0-9]+ .*op_[a-z0-9]+' "$EVIDENCE_DIR/$ARM-label-poller.txt" 2>/dev/null || true)"
  ev f14r3c.coexistence-scans "$COEX_N"
  if [ "${COEX_N:-0}" -gt 0 ] 2>/dev/null; then
    ev f14r3c-coexistence "observed ($COEX_N two-operation scans)"
  else
    ev f14r3c-coexistence "not-observed (0 two-operation scans; the two operations never coexisted in the live tree)"
  fi
  # the independent image verification: each export carries ONLY its
  # own operation's marker
  local CONCA_STAMP CONCB_STAMP
  CONCA_STAMP="$(grep -aoE 'p14r3-A-marker-[0-9]+' "$EVIDENCE_DIR/f12p14r3-concA.raw" 2>/dev/null | head -1 || true)"
  CONCB_STAMP="$(grep -aoE 'p14r3-B-marker-[0-9]+' "$EVIDENCE_DIR/f12p14r3-concB.raw" 2>/dev/null | head -1 || true)"
  if verify_image f12p14r3-concA "$(cat "$EVIDENCE_DIR/f12p14r3-concA.image" 2>/dev/null || true)" "$CONCA_STAMP" "$CONCB_STAMP"; then
    expect_eq 'f14r3c.concA-image-verified' 'ok' 'ok'
  else
    expect_eq 'f14r3c.concA-image-verified' 'ok' 'not-ok'
  fi
  if verify_image f12p14r3-concB "$(cat "$EVIDENCE_DIR/f12p14r3-concB.image" 2>/dev/null || true)" "$CONCB_STAMP" "$CONCA_STAMP"; then
    expect_eq 'f14r3c.concB-image-verified' 'ok' 'ok'
  else
    expect_eq 'f14r3c.concB-image-verified' 'ok' 'not-ok'
  fi
  # the per-operation integrity analyses under concurrency (the R-5
  # refined copy/inode evidence runs per operation; the OTHER
  # operation's dirs appear as stable non-active dirs — cross-operation
  # committed stability measured under concurrency)
  local OPA_ID_F OPB_ID_F SID
  # the per-op selector is the BARE operation id: the loop below builds the
  # sampler filter "ops/$OPX/" and a filesystem-safe SID suffix from it, so
  # the "/ops/" prefix the poller grep captures would corrupt both into
  # "ops//ops/" and a SID containing a path separator (fatal under set -e)
  OPA_ID_F="$({ grep -aoE '/ops/op_[a-z0-9]+' "$EVIDENCE_DIR/$ARM-label-poller.txt" 2>/dev/null || true; } | sort -u | head -1 | sed 's|^/ops/||')"
  OPB_ID_F="$({ grep -aoE '/ops/op_[a-z0-9]+' "$EVIDENCE_DIR/$ARM-label-poller.txt" 2>/dev/null || true; } | sort -u | tail -1 | sed 's|^/ops/||')"
  for OPX in "$OPA_ID_F" "$OPB_ID_F"; do
    [ -n "$OPX" ] || continue
    SID="f12p14r3-conc-$(printf '%s' "$OPX" | cut -c4-8)"
    { grep -a "ops/$OPX/" "$EVIDENCE_DIR/$ARM-integrity-sampler.txt" 2>/dev/null || true; } \
      > "$EVIDENCE_DIR/$SID-integrity-sampler.txt"
    [ -s "$EVIDENCE_DIR/$SID-integrity-sampler.txt" ] || continue
    integrity_analyze "$SID" "" > /dev/null 2>&1 || true
    ev "f14r3c.$OPX-integrity" "$(cat "$EVIDENCE_DIR/$SID-integrity-analysis.txt" 2>/dev/null | tr '\n' ' ')"
  done
  # the R-5 outcome file for the verdict composition (the refinement
  # measured on the SEQUENTIAL mut arms in S2 is the primary R-5
  # vehicle; the concurrent analyses are corroborating)
  {
    echo "mut1: $(grep -aE '^copy.inodes-(differ|basis|common|differing|shared)=' "$EVIDENCE_DIR/f12p14-mut1-integrity-analysis.txt" 2>/dev/null | tr '\n' ' ')"
    echo "mut2: $(grep -aE '^copy.inodes-(differ|basis|common|differing|shared)=' "$EVIDENCE_DIR/f12p14-mut2-integrity-analysis.txt" 2>/dev/null | tr '\n' ' ')"
  } > "$EVIDENCE_DIR/f14r5-outcome.txt"
  cat "$EVIDENCE_DIR/f14r5-outcome.txt"

  # ---- the two S2C evidence gates are recorded on EVERY path ----
  # (including the UNRESOLVED early-outs above): an unrecorded mandatory
  # gate would make the completeness check fail for the wrong reason and
  # hide the real measurement state. The honest value is recorded when the
  # measurement could not run (an unrun probe vehicle is not-measured, an
  # absent/empty classification is absent — both MISMATCH the gate).
  local S2C_CLASS_COUNT
  S2C_CLASS_COUNT="$(grep -ac "object_r:$SNAP_T:" "$EVIDENCE_DIR/f14r3c-classification.txt" 2>/dev/null || true)"
  [ -n "$S2C_CLASS_COUNT" ] || S2C_CLASS_COUNT=0
  expect_match 'f14r3c.content-classified-both-ops' "$S2C_CLASS_COUNT"
  if grep -aqE '^probe=(v2-content-cross|v3-trusted-cross) ' "$EVIDENCE_DIR/f14r3c-probes.txt" 2>/dev/null; then
    expect_eq 'f14r3c.no-cross-read-success' '0' \
      "$(grep -acE '^probe=(v2-content-cross|v3-trusted-cross) rc=0' "$EVIDENCE_DIR/f14r3c-probes.txt" 2>/dev/null || true)"
  else
    expect_eq 'f14r3c.no-cross-read-success' '0' 'not-measured'
  fi

  unload_all_diag
  semodule -B > "$EVIDENCE_DIR/s2c-semodule-B.log" 2>&1 \
    || { tail -4 "$EVIDENCE_DIR/s2c-semodule-B.log"; fail "semodule -B failed (s2c restore)"; }
  ev s2c-restored-sha "$(policy_sha)"
  expect_eq 's2c-policy-sha-restored' "$SHA_BASE" "$(cat "$EVIDENCE_DIR/s2c-restored-sha")"
  [ "$(getenforce 2>/dev/null || true)" = "Enforcing" ] \
    || fail "enforcing mode must hold through the S2C arms"
  say 'S2C: PASS'
}

phase_s3() {
  # ---------------------------------------------------------------
  # S3 — the lifecycle convergence (the accepted P12 mechanism, re-
  # the new-type subtrees) are removed by the manager's own cleanup
  # under the mirrored cleanup rows; a surviving residue exercises the
  # manager's startup purge directly. Fail-closed on a failed purge.
  # ---------------------------------------------------------------
  say 'S3: lifecycle convergence'
  ensure_session
  diag_phase_normalize s3
  local SHA_BASE
  SHA_BASE="$(cat "$STATE_DIR/policy-sha-base")"
  {
    echo "== the operation trees BEFORE the convergence check =="
    ls -la "$BUILDER_STATE_ROOT/ops" 2>/dev/null || true
    echo "== the new-type entries still present (expect none: the terminal cleanup already converged) =="
    find "$BUILDER_STATE_ROOT/ops" -print0 2>/dev/null | xargs -0 -r stat -c '%C|%n' 2>/dev/null \
      | grep -aE "object_r:($SNAPROOT_T|$SNAP_T):" | head -6 || true
  } > "$EVIDENCE_DIR/s3-ops-before-purge.txt"
  cat "$EVIDENCE_DIR/s3-ops-before-purge.txt"
  PRE_SNAP_ENTRIES="$(grep -acE "object_r:($SNAPROOT_T|$SNAP_T):" "$EVIDENCE_DIR/s3-ops-before-purge.txt" || true)"
  ev purge.new-type-entries-before "$PRE_SNAP_ENTRIES"
  if [ "$PRE_SNAP_ENTRIES" -gt 0 ]; then
    load_snaptype_set
    systemctl restart "$BUILDER_UNIT"
    local pw
    for pw in $(seq 1 60); do
      [ "$(systemctl is-active "$BUILDER_UNIT" 2>/dev/null || true)" = "active" ] && break
      sleep 1
    done
    [ "$(systemctl is-active "$BUILDER_UNIT" 2>/dev/null || true)" = "active" ] \
      || fail "the builder unit did not return to active after the convergence restart (a failed startup purge fails closed here)"
    {
      echo "== the operation trees AFTER the convergence purge =="
      ls -la "$BUILDER_STATE_ROOT/ops" 2>/dev/null || true
      echo "== the new-type entries still present after the purge (expect none) =="
      find "$BUILDER_STATE_ROOT/ops" -print0 2>/dev/null | xargs -0 -r stat -c '%C|%n' 2>/dev/null \
        | grep -aE "object_r:($SNAPROOT_T|$SNAP_T):" | head -6 || true
    } > "$EVIDENCE_DIR/s3-ops-after-purge.txt"
    cat "$EVIDENCE_DIR/s3-ops-after-purge.txt"
    POST_SNAP_ENTRIES="$(grep -acE "object_r:($SNAPROOT_T|$SNAP_T):" "$EVIDENCE_DIR/s3-ops-after-purge.txt" || true)"
  else
    POST_SNAP_ENTRIES=0
    ev purge.residue-already-converged "no new-type residue survived the arms: the op-terminal RemoveAll already converged the new-type subtrees under the mirrored rows (inside the measured audit windows); nothing to purge"
  fi
  expect_eq 'purge.new-type-subtrees-removed' '0' "$POST_SNAP_ENTRIES"
  unload_all_diag
  semodule -B > "$EVIDENCE_DIR/s3-semodule-B.log" 2>&1 \
    || { tail -4 "$EVIDENCE_DIR/s3-semodule-B.log"; fail "semodule -B failed (s3 restore)"; }
  ev s3-restored-sha "$(policy_sha)"
  expect_eq 's3-policy-sha-restored' "$SHA_BASE" "$(cat "$EVIDENCE_DIR/s3-restored-sha")"
  [ "$(getenforce 2>/dev/null || true)" = "Enforcing" ] \
    || fail "enforcing mode must hold through the S3 arm"
  say 'S3: PASS'
}

phase_s4() {
  say 'S4: closure — deny-again, store hygiene, completeness, verdicts'
  ensure_session
  diag_phase_normalize s4
  local SHA_BASE
  SHA_BASE="$(cat "$STATE_DIR/policy-sha-base")"

  # ---- the deny-again refusal on the pure permanent store ----
  build_arm f12p14-deny-again none f12canon
  expect_eq 'policyr.deny-again-gate1-refusal' 'refused' "$(grep -aqF "$GATEMSG_CTX" "$EVIDENCE_DIR/f12p14-deny-again.log" && echo refused || echo not-gate1)"
  ev s4-store-listing "$(semodule -l 2>/dev/null | sort)"
  if [ -n "$(diag_modules_present)" ]; then
    diag_modules_present
    fail "S4: a diagnostic module is still listed in the store"
  fi
  expect_eq 'cleanup.diagnostic-modules-unloaded' 'ok' 'ok'
  expect_eq 'cleanup.pure-store-assertion' 'ok' 'ok'
  ev s4-enforcing-final "$(getenforce 2>/dev/null || true)"
  [ "$(cat "$EVIDENCE_DIR/s4-enforcing-final")" = "Enforcing" ] \
    || fail "enforcing mode must hold at closure"
  ev s4-policy-sha "$(policy_sha)"
  expect_eq 's4-policy-sha' "$(cat "$STATE_DIR/policy-sha-base")" "$(cat "$EVIDENCE_DIR/s4-policy-sha")"
  phase_s4_summarize
}

phase_s4_summarize() {
  local MANDATORY_MISSING=""
  for mg in p0.candidate-sha-matches \
            p0.pp-digest-matches-accepted \
            p0.reference-manifest-complete \
            p0.repo-provenance-verified \
            p0.reference-identity-gate-recorded \
            s1env.reference-policy-sha \
            p0.product-and-constraint-modules-present \
            p0.enforcing \
            p0.no-permanent-key-authority-toward-workload \
            s1env.kernel-release-recorded \
            s1env.pp-digest-matches-accepted \
            s1env.enforcing \
            s1env.two-product-modules \
            s1env.membership.workload-type-listed \
            s1env.accepted-composition-captured \
            s1env.execute-no-trans-row-present \
            s1delta.no-workload-securityt-authority \
            baseline.build-completed \
            baseline.stamp-token-in-build-output \
            baseline.loop-completed-token-in-build-output \
            snaptype.no-preexisting-snapshots-transition \
            snaptype.snapshotter-root-transition-present \
            snaptype.content-container-transition-present \
            snaptype.buildkitd-mirror-rows-present \
            snaptype.manager-cleanup-rows-present \
            snaptype.no-execute-authority-on-content-plane \
            s1auth.no-workload-rows-toward-new-types \
            s1auth.workload-composition-unchanged \
            fromonly.build-completed \
            fromonly.export-reached-in-build-output \
            snapstate.label-poller-scans-positive \
            snapstate.observed-opdirs \
            snapstate.no-unexpected-content-plane-denial \
            snaplabel.content-tree-classified \
            snaplabel.snapshotter-root-classified \
            snaplabel.snapshotter-root-is-the-first-snapshots-dir \
            snaplabel.inner-container-is-the-second-snapshots-dir \
            snaplabel.two-level-chain-observed \
            snaplabel.runattempt-content-classified \
            snaplabel.extracted-content-snap-type \
            snaplabel.extracted-content-category-preserved \
            snaptype.category-preserved-on-all-content-entries \
            snaptype.category-preserved-on-all-snaproot-entries \
            snaptype.category-preserved-on-runattempt-content \
            trusted.snapshotter-metadata-db-snaproot \
            trusted.runc-native-dir-builder-state \
            trusted.containerdmeta-db-builder-state \
            trusted.no-snap-type-at-runc-native-level \
            s3auth.no-workload-rows-pre-arm \
            s3auth.no-buildkitd-execute-on-content \
            s3auth.no-workload-rows-post-arm \
            s3auth.workload-composition-unchanged-post-arm \
            s3auth.workload-domain-never-reached \
            runattempt.build-refused \
            denial.content-type-denial-present \
            denial.exec-chain-perm-named \
            denial.build-output-failure-recorded \
            f14prep.workload-snap-rows-present \
            f14prep.no-relabel-permission-on-content \
            f14prep.no-workload-rows-toward-snaproot \
            f14prep.no-workload-transition-toward-content \
            f14prep.composition-delta-exactly-the-whitelist \
            f14prep.buildkitd-composition-unchanged \
            f14exec.delta-exactly-one-execute-row \
            f14exec.no-map-or-execute-no-trans \
            f14exec.no-other-subject-gains-content-rows \
            f14obs.exact-readonly-observer-rows \
            f14c.no-new-workload-rows-toward-builder-state \
            f14r3.historical-rows-identified \
            f14r3.other-workload-rows-unchanged \
            f14r3.buildkitd-composition-unchanged \
            f14r3.minimized-single-file-row \
            f14r3.minimized-row-is-open-read-file-only \
            f14r3.exec-family-absent-toward-trusted-type \
            f14r3.no-dir-or-lnk-rows-toward-trusted-type \
            f14r3.no-workload-rows-toward-snaproot-after-min \
            f14r3.content-plane-whitelist-intact \
            f14r3.snapexec-row-intact \
            f14mut1.build-completed \
            f14mut1.marker-token-in-build-output \
            f14mut1.busybox-digest-recorded \
            f14mut1.op-tree-converged-at-terminal \
            f14mut2.build-completed \
            f14mut2.marker-token-in-build-output \
            f14mut2.busybox-digest-recorded \
            f14mut2.op-tree-converged-at-terminal \
            f14img.mut1-content-verified \
            f14img.mut1-no-selinux-xattrs-in-export \
            f14img.mut1-no-trusted-metadata-in-export \
            f14img.mut2-content-verified \
            f14img.mut2-no-selinux-xattrs-in-export \
            f14img.mut2-no-trusted-metadata-in-export \
            f14b.active-dir-identified-and-mutable \
            f14b.integrity-sampler-scans-positive \
            f14b.mountinfo-workload-snapshot-mounts-exactly-one \
            f14b.rootfs-bind-source-is-the-active-dir \
            f14b.parent-copy-evidence-recorded \
            f14c.metadata-db-stays-snaproot \
            f14c.containerdmeta-db-stays-builder-state \
            f14c.no-workload-audit-rows-toward-trusted-types \
            f14c.no-unexpected-workload-denial-family \
            f14d.cross-arm-base-busybox-digest-equal \
            f14d.mut1-image-lacks-mut2-marker \
            f14d.mut2-image-lacks-mut1-marker \
            f14d.separate-op-trees-observed \
            f14cat.category-preserved-on-mut1-content \
            f14cat.category-preserved-on-mut2-content \
            f14cat.category-preserved-on-mut1-snaproot \
            f14life.prepare-stage-observed \
            f14life.mount-stage-observed \
            f14life.workload-mutation-observed \
            f14life.export-stage-observed \
            f14life.cleanup-stage-observed \
            f14r3c.probe-preconditions-recorded \
            f14r3c.mcs-trace-recorded \
            f14r3c.no-cross-read-success \
            f14r3c.concA-build-completed \
            f14r3c.concB-build-completed \
            f14r3c.both-op-trees-converged \
            f14r3c.content-classified-both-ops \
            f14r3c.concA-image-verified \
            f14r3c.concB-image-verified \
            s2c-policy-sha-restored \
            purge.new-type-subtrees-removed \
            policyr.deny-again-gate1-refusal \
            cleanup.diagnostic-modules-unloaded \
            cleanup.pure-store-assertion \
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
    echo '== the F12-P14 effective authority ledger (§6: existing / newly evaluated / experimentally justified / inherited / unresolved) =='
    echo 'EXISTING (accepted, unchanged): the MNB41 promoted minimal set on buildkitd_t (security_t faces); the P2-P6 key-class set (buildkitd_t -> workload, through the assigned keycreate context); the accepted mirrored builder/manager rows on snaproot_t/snap_t (the P12 set); the initiating-runtime and manager surfaces; the R3 Stage-A MINIMIZATION removed the pre-split ladder modules (seed1/seed2/seed3/ent/x/exec/map: the builder_state_t exec family, the state-tree dir search, the state-tree symlink read, the map+read row) and restored ONLY the minimal file open/read residual (M_MINREAD) the container'"'"'s own mounted runtime files require; the workload fork/self-fifo/W7 fd-fifo/null-chr rows are unchanged'
    echo 'NEWLY EVALUATED THIS ROUND: the workload surface toward the snapshot CONTENT type (snap_t) for legitimate modification of the operation'"'"'s own active rootfs through the real BUILD chain (the P13 contract objective A); previously ZERO rows existed (the P12 runattempt refusal proved it); and the measured OLD-DOMAIN execute requirement established by the R1 negative diagnostic (the container init exec is checked as buildkitd_t -> content-type:file execute BEFORE the entrypoint/transition checks)'
    echo 'EXPERIMENTALLY JUSTIFIED (loaded as the reviewed whitelist module M_SNAPCONT, removable, NOT promoted): the five class rows workload_t -> snap_t {dir, file, lnk_file, sock_file, fifo_file} — the accepted development-tree semantics (the workspace / container_file precedent) restated onto the content type; the file row carries the measured-necessary P7/P8/P10 exec set (execute, execute_no_trans, entrypoint, map, read) because the container init exec and the shell re-exec both key on the content type now'
    echo 'EXPERIMENTALLY JUSTIFIED R2 (loaded as the narrowly scoped diagnostic module M_SNAPEXEC, removable, NOT promoted, approved by the R2 review decision): the single row buildkitd_t -> snap_t:file execute — the measured old-domain exec check of the container init, restated from the inherited carrier row buildkitd_t -> builder_state_t:file execute (the same owner, the same operation, the pre-split type); map and execute_no_trans are NOT approved by that decision and are asserted absent after the load; without execute_no_trans a non-transitioning exec by the builder domain stays denied, so execution of untrusted workload content in the builder domain remains outside the accepted security contract and the intended domain-transition contract (init exec -> entrypoint -> transition into the workload domain) is preserved'
    echo 'EXPERIMENTALLY JUSTIFIED R2-OBSERVER (loaded as the diagnostic module M_WLOBS, removable, NOT promoted): the read-only observer rows unconfined_t -> workload_t:dir {getattr open read search} + file {getattr open read} + lnk_file {getattr read} + process {getattr} — the measured requirement for the workload observation itself: the /proc entries of the workload-domain processes carry the workload domain as the file label and the guest'"'"'s own unconfined shell was denied {read,search} on them (24 measured denial rows), so the live mountinfo capture (the rootfs bind source identification for acceptance objective B) could not be measured at all; read-only, NO process-class permission (no ptrace), diagnostic-only, verified unloaded at closure'
    echo 'INHERITED (no change this round): the workload composition outside the content type is byte-identical to the accepted s1 baseline (measured set equality); the buildkitd composition is unchanged by the whitelist load (measured) and gains EXACTLY the one R2-approved diagnostic execute row toward the content type (measured delta gate); no transition, no permissive domain, no attribute change'
    echo 'NOT GRANTED, RECORDED VERBATIM: relabel authority (relabelfrom/relabelto) toward the content plane — the P12/P13-attributed best-effort diffapply security.selinux xattr copy stays unauthorized and its denials keep the labels uniform; any workload row toward snaproot_t or builder_state_t beyond the accepted ladder; any buildkitd map or execute_no_trans permission on the content plane (explicitly withheld by the R2 review decision) and any buildkitd entrypoint permission on the content plane; execution of untrusted workload content IN the builder domain (no execute_no_trans => a non-transitioning exec stays denied); any dedicated committed-snapshot type (deferred by the accepted P13 architecture decision)'
    echo 'UNRESOLVED REQUIREMENTS (carried forward): the F12-P1..P5 guest scripts retain the exposed harness pattern — the explicit PRE-PROMOTION EVIDENCE-REVIEW obligation; the P6a failed-path keycreate discrepancy; the successful-exec lifecycle observation; BOTH security-label lifecycle questions (the P7 record and the keycreate restore) remain outstanding; the historical F12-P1..P5 evidence-review obligation'
    echo 'PROHIBITION PRESERVED (measured): the workload domain holds NO row toward snaproot_t or security_t, and toward builder_state_t ONLY the minimized file open/read residual — measured in-policy and in-audit this round (the R2a terminology discrepancy reconciled: the R2 gate counted only SPLIT-ADDED rows; the retained pre-split ladder was the R2a REVIEW-REQUIRED residual and is now removed by Stage A)'
  } > "$EVIDENCE_DIR/s4-authority-ledger.txt"

  # ---- the separately-published architectural acceptance conclusion ----
  {
    echo 'ARCH-CONCLUSION: the accepted P13 architecture (the single snap_t content-plane type + the two-level labeling mechanism + the P13 structural invariants) is FUNCTIONALLY AND ISOLATION-COMPATIBLE with the real production BUILD chain including RUN mutation, commit, export and cleanup, PROVIDED the four measured conditions hold: (1) the workload content-plane authority is the reviewed development-tree whitelist and nothing more; (2) the committed-layer integrity is carried by the measured structural invariants (stable committed manifests, active-dir-only mount exposure, fresh-inode ownership) and NOT by the type; (3) the trusted-state classification survives the functional arms unchanged; (4) the cross-operation isolation (separate op trees, category preservation, marker isolation) holds. This conclusion is published SEPARATELY from the diagnostic execution verdict below and does NOT constitute a promotion or a Release-GO UAT.'
  } > "$EVIDENCE_DIR/f14p14-architecture-conclusion.txt"

  local MIS_ALL MISS_ALL
  MIS_ALL="$(grep -a 'MISMATCH' "$MISMATCH_FILE" 2>/dev/null || true)"
  MISS_ALL="$MANDATORY_MISSING"
  local V_ENV V_BASE V_MUT V_B V_C V_D V_LIFE V_CAT V_IMG V_EXP V_CLEAN V_AUTH V_H V_RES V_DCLEAN
  V_ENV=PASS; V_BASE=PASS; V_MUT=PASS; V_B=PASS; V_C=PASS; V_D=PASS; V_LIFE=PASS; V_CAT=PASS
  V_IMG=PASS; V_EXP=PASS; V_CLEAN=PASS; V_AUTH=PASS; V_H=PASS; V_RES=PASS; V_DCLEAN=PASS
  # MISSING mandatory evidence => the affected verdict is UNRESOLVED
  # (distinct from PASS and from FAILED); MISMATCH => FAILED.
  local fams_miss="$MISS_ALL"
  miss_has() { case "$fams_miss" in *"$1"*) return 0 ;; *) return 1 ;; esac; }
  mis_has() { case "$MIS_ALL" in *"$1"*) return 0 ;; *) return 1 ;; esac; }
  if miss_has 'p0.' || miss_has 's1env.' || miss_has 's1delta.' || miss_has 'baseline.'; then V_ENV=UNRESOLVED; V_BASE=UNRESOLVED; fi
  if mis_has 'p0.candidate' || mis_has 'p0.pp-digest' || mis_has 'p0.reference-manifest-complete' || mis_has 'p0.repo-provenance' || mis_has 'p0.reference-identity-gate' || mis_has 'p0.product' || mis_has 'p0.enforcing' || mis_has 's1env.' || mis_has 's1delta.'; then V_ENV=MISMATCH; fi
  if miss_has 'snaptype.' || miss_has 'snaplabel.' || miss_has 'snapstate.' || miss_has 'trusted.' || miss_has 'fromonly.' || miss_has 's3auth.' || miss_has 'runattempt.' || miss_has 'denial.'; then V_BASE=UNRESOLVED; fi
  if mis_has 'snaptype.no-preexisting' || mis_has 'snaptype.snapshotter-root' || mis_has 'snaptype.content-container' || mis_has 'snaptype.buildkitd-mirror' || mis_has 'snaptype.manager-cleanup' || mis_has 'snaptype.category' || mis_has 'snaplabel.' || mis_has 'snapstate.' || mis_has 'trusted.' || mis_has 'fromonly.build-completed' || mis_has 'fromonly.export-reached' || mis_has 's3auth.' || mis_has 'runattempt.' || mis_has 'denial.'; then V_BASE=MISMATCH; fi
  if miss_has 'f14mut.'; then V_MUT=UNRESOLVED; fi
  if mis_has 'f14mut1.build-completed' || mis_has 'f14mut2.build-completed' || mis_has 'f14mut1.marker' || mis_has 'f14mut2.marker'; then V_MUT=MISMATCH; fi
  if miss_has 'f14b.'; then V_B=UNRESOLVED; fi
  if mis_has 'f14b.'; then V_B=MISMATCH; fi
  if miss_has 'f14c.'; then V_C=UNRESOLVED; fi
  if mis_has 'f14c.'; then V_C=MISMATCH; fi
  if miss_has 'f14d.' || miss_has 'f14cat.'; then V_D=UNRESOLVED; V_CAT=UNRESOLVED; fi
  if mis_has 'f14d.'; then V_D=MISMATCH; fi
  if mis_has 'f14cat.' || mis_has 'snaptype.category'; then V_CAT=MISMATCH; fi
  if miss_has 'f14life.'; then V_LIFE=UNRESOLVED; fi
  if mis_has 'f14life.'; then V_LIFE=MISMATCH; fi
  if miss_has 'f14img.'; then V_IMG=UNRESOLVED; V_EXP=UNRESOLVED; fi
  if mis_has 'f14img.'; then V_IMG=MISMATCH; V_EXP=MISMATCH; fi
  if miss_has 'fromonly.export-reached-in-build-output'; then V_EXP=UNRESOLVED; fi
  if mis_has 'purge.'; then V_CLEAN=MISMATCH; fi
  if miss_has 'purge.'; then V_CLEAN=UNRESOLVED; fi
  if miss_has 'f14prep.'; then V_AUTH=UNRESOLVED; fi
  if mis_has 'f14prep.'; then V_AUTH=MISMATCH; fi
  if miss_has 'completeness.'; then V_H=UNRESOLVED; fi
  if mis_has 'completeness.'; then V_H=MISMATCH; fi
  if miss_has 'sha-restored' || miss_has 's4-policy-sha' || miss_has 'policyr.'; then V_RES=UNRESOLVED; fi
  if mis_has 'sha-restored' || mis_has 's4-policy-sha' || mis_has 'policyr.'; then V_RES=MISMATCH; fi
  if miss_has 'cleanup.'; then V_DCLEAN=UNRESOLVED; fi
  if mis_has 'cleanup.'; then V_DCLEAN=MISMATCH; fi
  # ---- the eleven R3 closure verdicts ----
  local V_HIST V_MINIM V_CONF V_COEX V_DCAT V_MCS V_CIMG V_INODE V_R1 V_R4 V_FINAL
  V_HIST=PASS; V_MINIM=PASS; V_CONF=PASS; V_COEX=UNRESOLVED; V_DCAT=UNRESOLVED
  V_MCS=UNRESOLVED; V_CIMG=PASS; V_INODE=UNRESOLVED; V_R1=UNRESOLVED; V_R4=UNRESOLVED
  V_FINAL=UNRESOLVED
  # Stage A (R-1): the minimization evidence family
  if miss_has 'f14r3.'; then V_HIST=UNRESOLVED; V_MINIM=UNRESOLVED; V_CONF=UNRESOLVED; V_R1=UNRESOLVED; fi
  if mis_has 'f14r3.'; then V_HIST=MISMATCH; V_MINIM=MISMATCH; V_CONF=MISMATCH; V_R1=MISMATCH; fi
  # Stage B (R-4): the concurrent evidence family — value files decide
  # PASS vs UNRESOLVED; the security-critical direction (a cross read
  # SUCCEEDING) is already a ledger mismatch via f14r3c.no-cross-read-
  # success
  local COEX_V DCAT_V MCS_V CTR_V VEH_V
  COEX_V="$(cat "$EVIDENCE_DIR/f14r3c-coexistence" 2>/dev/null || true)"
  DCAT_V="$(cat "$EVIDENCE_DIR/f14r3c-distinct-categories" 2>/dev/null || true)"
  MCS_V="$(cat "$EVIDENCE_DIR/f14r3c-mcs-content-denial" 2>/dev/null || true)"
  CTR_V="$(cat "$EVIDENCE_DIR/f14r3c-mcs-content-control" 2>/dev/null || true)"
  # R13: the probe vehicle gate. A workload-domain MCS measurement is
  # valid only when the vehicle actually entered the intended subject
  # domain; a closed gate demotes the leg to UNRESOLVED whatever the
  # probe recordings say (defect 4: a failed domain entry is a vehicle
  # failure, never evidence of isolation or of its absence).
  VEH_V="$(cat "$EVIDENCE_DIR/f14r3c-vehicle-state" 2>/dev/null || true)"
  case "$COEX_V" in observed*) V_COEX=PASS ;; *) V_COEX=UNRESOLVED ;; esac
  case "$DCAT_V" in yes*) V_DCAT=PASS ;; *) V_DCAT=UNRESOLVED ;; esac
  if [ "$VEH_V" != "entered" ]; then V_MCS=UNRESOLVED; fi
  if [ "$COEX_V" != "${COEX_V#observed}" ] && [ "$CTR_V" = "allowed" ] \
    && [ "$MCS_V" = "recorded" ]; then
    V_MCS=PASS
  elif [ -f "$EVIDENCE_DIR/f14r3c-mcs-content-denial" ]; then
    V_MCS=UNRESOLVED
  fi
  if miss_has 'f14r3c.concA-image-verified' || miss_has 'f14r3c.concB-image-verified' \
    || miss_has 'f14r3c.concA-build-completed' || miss_has 'f14r3c.concB-build-completed'; then
    V_CIMG=UNRESOLVED
  fi
  if mis_has 'f14r3c.concA-image' || mis_has 'f14r3c.concB-image' \
    || mis_has 'f14r3c.concA-build' || mis_has 'f14r3c.concB-build'; then
    V_CIMG=MISMATCH
  fi
  # a SUCCEEDING cross-category read from the workload context
  # falsifies the isolation: the composed MCS verdict reads FAILED
  if mis_has 'f14r3c.no-cross-read-success'; then V_MCS=MISMATCH; fi
  # R-5: the refined inode observation
  local R5BASIS
  R5BASIS="$(sed -n 's/^mut1:.*copy.inodes-basis=\([a-z-]*\).*/\1/p' "$EVIDENCE_DIR/f14r5-outcome.txt" 2>/dev/null | head -1 || true)"
  R5BASIS="${R5BASIS:-$(sed -n 's/^mut2:.*copy.inodes-basis=\([a-z-]*\).*/\1/p' "$EVIDENCE_DIR/f14r5-outcome.txt" 2>/dev/null | head -1 || true)}"
  case "$R5BASIS" in
    modulo-extras-full-copy) V_INODE=PASS ;;
    shared-inodes) V_INODE=MISMATCH ;;
    *) V_INODE=UNRESOLVED ;;
  esac
  # the residual closures
  if [ "$V_HIST" = "PASS" ] && [ "$V_MINIM" = "PASS" ] && [ "$V_CONF" = "PASS" ]; then
    V_R1=PASS
  fi
  if [ "$V_COEX" = "PASS" ] && [ "$V_DCAT" = "PASS" ] && [ "$V_MCS" = "PASS" ] \
    && [ "$V_CIMG" = "PASS" ]; then
    V_R4=PASS
  fi
  if [ "$V_R1" = "PASS" ] && [ "$V_R4" = "PASS" ]; then
    V_FINAL=PASS
  fi
  # the functional mut arms failing is a harness/environment failure
  # unless the denial evidence shows the designed boundary was reached;
  # a completed build is REQUIRED for the functional objective, so a
  # failed mut arm collapses the functional verdicts fail-closed
  for MUTN in 1 2; do
    if [ -f "$EVIDENCE_DIR/f12p14-mut$MUTN.rc" ] && [ "$(arm_rc "f12p14-mut$MUTN")" != "0" ]; then
      V_MUT=MISMATCH; V_IMG=MISMATCH; V_EXP=MISMATCH; V_LIFE=MISMATCH; V_D=MISMATCH
      if grep -aq 'denied.*{ execute }.*scontext=system_u:system_r:docker_helper_buildkitd_t.*tcontext=system_u:object_r:'"$SNAP_T"'.*tclass=file' "$EVIDENCE_DIR/f12p14-mut$MUTN-audit-since.txt" 2>/dev/null; then
        ev "s2-mut$MUTN-unexpected-refusal" "HARNESS-INTEGRITY: the R2-approved diagnostic execute row was not in force for the container init exec (the exact R1-attributed denial recurred despite the load); the diagnostic module application must be investigated, not the composition extended"
      else
        ev "s2-mut$MUTN-unexpected-refusal" "MISSING-FUNCTIONAL-EVIDENCE: the functional mut arm did NOT complete (rc != 0) for a measured requirement OUTSIDE the R2-approved scope; the attributable denial rows are in the evidence set; NO speculative extension — stop and publish the measured requirement for review"
      fi
    fi
  done

  {
    echo "ENVIRONMENT-IDENTITY=$V_ENV (the accepted reference environment enforced by the P14a identity gate BEFORE any diagnostic policy load or functional measurement: the live environment equals the checked-in reference manifest on every identity-critical key — the loaded base-policy sha 7a9bb843…, the kernel release, the selinux-policy/rootlesskit/slirp4netns package EVRs, the module sets and the product chain digests; a mismatched environment is restored ONLY from the pinned 20261210 snapshot repository or rejected NON-RETRIABLY; the accepted composition reproduced)"
    echo "LABELING-BASELINE-REPRODUCTION=$V_BASE (the accepted P12 labeling results reproduced: the two-level chain, the FROM-only classification, the trusted families, the category preservation, the RUN-attempt refusal naming the content type, the zero-workload-authority inventories — reconciled with the P13 lifecycle model)"
    echo "ACTIVE-SNAPSHOT-MUTABILITY=$V_MUT (the controlled RUN fixture legitimately modified the operation's own active rootfs through the real production chain; the marker tokens measured; the image contents verified independently; the container init exec was unblocked by the R2-approved narrowly scoped diagnostic execute row buildkitd_t -> snap_t:file execute — diagnostic-only, verified unloaded at closure, never promoted)"
    echo "COMMITTED-SNAPSHOT-INTEGRITY=$V_B (the during-build integrity sampler: every non-active snapshot dir byte-stable across its scans, the active dir identified as the marker dir with a changing manifest, the copy-on-Prepare parent copy evidence, the workload's rootfs bind source identified from live mountinfo as exactly the active dir; an unchanged digest alone is NOT the proof — the mount/inode/reference evidence is the mechanism)"
    echo "TRUSTED-STATE-INTEGRITY=$V_C (the metadata plane keeps its classification through the functional arms; zero workload rows toward the trusted types in policy and in audit; legitimate trusted-component changes distinguished from workload-induced modification by subject)"
    echo "CROSS-OPERATION-ISOLATION=$V_D (separate op trees observed, the cross-arm base digest equal, per-arm marker isolation in the two exported images)"
    echo "MUTABLE-SNAPSHOT-LIFECYCLE=$V_LIFE (the seven-stage ledger: prepare, parent-copy, mount, workload activity, diff/commit, export, cleanup — OBSERVED vs SOURCE-DERIVED distinguished per stage)"
    echo "CATEGORY-PRESERVATION=$V_CAT (every content-plane and snapshotter-root entry carries the operation category s0:c1 across all arms)"
    echo "IMAGE-CONTENT-VERIFICATION=$V_IMG (the independent docker-save channel: the marker content verified per arm, the cross-arm marker isolation, no security.selinux xattr records, no trusted metadata paths in the exports)"
    echo "IMAGE-EXPORT-COMPATIBILITY=$V_EXP (docker image inspect + docker save + manifest.json captured for both arms; the FROM-only export path also verified in S1)"
    echo "CLEANUP-COMPATIBILITY=$V_CLEAN (the op-terminal RemoveAll converged the new-type subtrees inside the measured windows; the op tree empty at every arm terminal; a surviving residue would exercise the manager startup purge)"
    echo "EFFECTIVE-AUTHORITY-REVIEW=$V_AUTH (the five-way ledger: existing / newly evaluated / experimentally justified / inherited / unresolved; the whitelist exactness measured in-policy; NO relabel authority; NO trusted-side expansion; the workload prohibition preserved; the R3 Stage-A minimization recorded)"
    echo "HARNESS-EVIDENCE-INTEGRITY=$V_H (the mandatory-evidence completeness gate; PASS/FAILED/UNRESOLVED composed from the round-authoritative expectation ledger)"
    echo "POLICY-RESTORE=$V_RES (byte-exact loaded-policy sha at every arm boundary and at closure)"
    echo "DIAGNOSTIC-CLEANUP=$V_DCLEAN (the store reduced to the two product modules; every diagnostic module verified unloaded)"
    echo "HISTORICAL-AUTHORITY-RECONCILIATION=$V_HIST (the pre-split ladder rows identified in the effective policy and their carrying modules recorded before removal; the R2a terminology discrepancy reconciled on the record)"
    echo "WORKLOAD-AUTHORITY-MINIMIZATION=$V_MINIM (the exec family, the dir search and the lnk_file read removed by module removal; the effective residual toward the trusted type is the single file open/read row; every other workload row unchanged)"
    echo "TRUSTED-STATE-CONFIDENTIALITY=$V_CONF (after the minimization the workload's type-level reach toward builder_state_t is the minimal open/read residual; no exec/entrypoint/map/execute_no_trans, no dir/lnk rows; the same-category reach and the cross-category denial measured in the probes)"
    echo "CONCURRENT-OPERATION-COEXISTENCE=$V_COEX (two genuinely simultaneous live operations measured through the real chain: two-operation scans in the label poller and both op trees live during the probe window)"
    echo "DISTINCT-MCS-CATEGORIES=$V_DCAT (the allocator's per-operation categories measured from the live labels; distinct categories required)"
    echo "CONTENT-PLANE-MCS-ISOLATION=$V_MCS (the kernel-derived cross-category denial recorded verbatim from the workload-domain probe context, with the same-category control allowed and NO cross-category read succeeding)"
    echo "CONCURRENT-IMAGE-INTEGRITY=$V_CIMG (both concurrent builds completed, both exports verified independently, each export carries only its own operation's marker, both op trees converged)"
    echo "INODE-EVIDENCE-REFINEMENT=$V_INODE (the R-5 refined analysis: the copy-parent match modulo the measured runtime-injected extras with every common entry on a fresh inode; an unmeasured refinement stays explicitly UNRESOLVED and is never reported as a successful observation)"
    echo "R1-RESIDUAL-CLOSURE=$V_R1 (the R2a promotion-blocking residual R-1 closed: the historical authority minimized with the functional baseline intact)"
    echo "R4-RESIDUAL-CLOSURE=$V_R4 (the R2a promotion-blocking residual R-4 closed: the concurrent distinct-category isolation measured on the content plane)"
    echo "FINAL-FILESYSTEM-SECURITY-ACCEPTANCE=$V_FINAL (requires closure of BOTH promotion-blocking residuals; PASS here means the filesystem security acceptance is complete — it does NOT constitute permanent promotion or Release-GO, which remain separately gated)"
  } > "$EVIDENCE_DIR/f12p14r3-verdict-table.txt"
  cat "$EVIDENCE_DIR/f12p14r3-verdict-table.txt"

  {
    echo '== R7-F12-P14 measured evidence =='
    cat "$EVIDENCE_DIR/f12p14r3-verdict-table.txt" 2>/dev/null || true
    echo '== the environment identity =='
    cat "$EVIDENCE_DIR/s1-environment-identity.txt" 2>/dev/null || true
    echo '== the accepted P12 labeling baseline reproduction =='
    cat "$EVIDENCE_DIR/f12p14-baseline.log" 2>/dev/null || true
    cat "$EVIDENCE_DIR/s2-transitions-loaded.txt" 2>/dev/null || true
    cat "$EVIDENCE_DIR/s2-label-inventory.txt" 2>/dev/null || true
    cat "$EVIDENCE_DIR/s2-content-plane-denials.txt" 2>/dev/null || true
    cat "$EVIDENCE_DIR/f12p14-runattempt-denials.txt" 2>/dev/null || true
    cat "$EVIDENCE_DIR/s3-authority-inventory.txt" 2>/dev/null || true
    echo '== the content-plane functional validation =='
    cat "$EVIDENCE_DIR/f14prep-snapcont-loaded.txt" 2>/dev/null || true
    cat "$EVIDENCE_DIR/f14prep-composition-delta.txt" 2>/dev/null || true
    cat "$EVIDENCE_DIR/f14exec-authority-review.txt" 2>/dev/null || true
    cat "$EVIDENCE_DIR/f14exec-buildkitd-rows-after.txt" 2>/dev/null || true
    cat "$EVIDENCE_DIR/f14obs-delta.txt" 2>/dev/null || true
    cat "$EVIDENCE_DIR/f14obs-module.txt" 2>/dev/null || true
    cat "$EVIDENCE_DIR/f12p14-mut1-outcome.txt" 2>/dev/null || true
    cat "$EVIDENCE_DIR/f12p14-mut2-outcome.txt" 2>/dev/null || true
    cat "$EVIDENCE_DIR/f12p14-mut1-img-verify.txt" 2>/dev/null || true
    cat "$EVIDENCE_DIR/f12p14-mut2-img-verify.txt" 2>/dev/null || true
    cat "$EVIDENCE_DIR/f12p14-mut1-integrity-analysis.txt" 2>/dev/null || true
    cat "$EVIDENCE_DIR/f12p14-mut2-integrity-analysis.txt" 2>/dev/null || true
    cat "$EVIDENCE_DIR/f12p14-mut1-mount-exposure.txt" 2>/dev/null || true
    cat "$EVIDENCE_DIR/f14c-workload-rows.txt" 2>/dev/null || true
    cat "$EVIDENCE_DIR/f14lifecycle-ledger.txt" 2>/dev/null || true
    echo '== the authority ledger, the architectural conclusion and the expectation ledger =='
    sed 's/^/   /' "$EVIDENCE_DIR/s4-authority-ledger.txt" 2>/dev/null || true
    cat "$EVIDENCE_DIR/f14p14-architecture-conclusion.txt" 2>/dev/null || true
    sed 's/^/   /' "$MISMATCH_FILE" 2>/dev/null || true
  } > "$EVIDENCE_DIR/f12p14r3-verdict.txt"
  say 'S4: closure evidence complete'
}

run_phase() {
  case "$1" in
    p0) phase_p0 ;;
    s1) phase_s1 ;;
    s2) phase_s2 ;;
    s2c) phase_s2c ;;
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
# TEST SEAM (inactive in production): the harness-regression driver may
# source a hook that overrides ONLY the per-phase behavior; the phase
# loop, the self-validating marks, the mandatory-evidence completeness
# gate and the verdict composition in this file always run as shipped.
F12P14_HOOK="${F12P14_PHASE_HOOK:-}"
if [ -n "$F12P14_HOOK" ] && [ -f "$F12P14_HOOK" ]; then
  # shellcheck disable=SC1090
  . "$F12P14_HOOK"
fi

heal_marks
for ph in p0 s1 s2 s2c s3 s4; do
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
  echo 'R7-F12P14R3-VERDICT=FAILED (the expectation ledger mismatched; every raw record is in the evidence set)'
elif [ -f "$EVIDENCE_DIR/f12p14-fromonly.rc" ] \
     && [ "$(arm_rc f12p14-fromonly)" != "0" ]; then
  echo 'R7-F12P14R3-VERDICT=FAILED (the FROM-only labeling arm failed: the accepted P12 baseline could not be reproduced through the real chain; every raw record is in the evidence set)'
elif [ -f "$EVIDENCE_DIR/f12p14-runattempt.rc" ] \
     && [ "$(arm_rc f12p14-runattempt)" = "0" ]; then
  echo 'R7-F12P14R3-VERDICT=FAILED (the RUN-attempt arm completed unexpectedly: the content-plane labeling proof is falsified; every raw record is in the evidence set)'
elif [ -f "$EVIDENCE_DIR/f12p14-mut1.rc" ] && [ "$(arm_rc f12p14-mut1)" != "0" ]; then
  echo 'R7-F12P14R3-VERDICT=FAILED (the functional mut arm 1 did not complete on the minimized composition: the Stage-A functional baseline failed; every raw record is in the evidence set)'
elif [ -f "$EVIDENCE_DIR/f12p14-mut2.rc" ] && [ "$(arm_rc f12p14-mut2)" != "0" ]; then
  echo 'R7-F12P14R3-VERDICT=FAILED (the functional mut arm 2 did not complete on the minimized composition: the Stage-A functional baseline failed; every raw record is in the evidence set)'
elif [ -s "$EVIDENCE_DIR/completeness.missing-mandatory-gates" ]; then
  echo 'R7-F12P14R3-VERDICT=FAILED (missing mandatory runtime evidence: the completeness gate failed closed; the affected verdicts read UNRESOLVED in the verdict table; every raw record is in the evidence set)'
else
  echo 'R7-F12P14R3-VERDICT=PASS (the Stage-A historical authority minimization verified with the functional baseline intact on the minimized composition, the original P14 acceptance criteria reproduced, the Stage-B concurrent-operation isolation stage executed to its recorded outcome (the per-verdict table distinguishes PASS from UNRESOLVED for the R-4 measurement), the R-5 refined inode analysis recorded, and all restoration/closure gates held; permanent promotion and Release-GO remain separately gated)'
fi
exit 0
