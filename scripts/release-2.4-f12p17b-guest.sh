#!/bin/bash
# release-2.4-f12p17b-guest.sh — R7-F12-P17b reference-baseline and
# network-boundary validation on the enforcing Tumbleweed VM.
#
# Authorized scope: validate 20261219 against its manifest; retain the two
# accepted permanent rules; load the exact P17 thirteen-permission network
# composition as a removable diagnostic module only. No authority outside
# this inventory, no reference restoration, no product policy edit.
set -Eeuo pipefail

P17B_SELFTEST=0
[ "${1:-}" = '--authorization-selftest' ] && P17B_SELFTEST=1

PREFIX='[release-2.4-f12p17b]'
say()  { printf '%s %s\n' "$PREFIX" "$*"; }
fail() { printf '%s FAILED: %s\n' "$PREFIX" "$*" >&2; exit 1; }
conflict() {
  printf '%s R7-F12P17B-CONFLICT: %s\n' "$PREFIX" "$*" >&2
  if [ -n "${EVIDENCE_DIR:-}" ] && [ -d "${EVIDENCE_DIR:-}" ]; then
    printf 'R7-F12P17B-CONFLICT: %s\n' "$*" >> "$EVIDENCE_DIR/conflicts.txt" 2>/dev/null || true
  fi
  exit 1
}
trap 'printf "[release-2.4-f12p17b] ERR rc=%d line=%d cmd=%s\n" "$?" "$LINENO" "${BASH_COMMAND:-?}" >&2' ERR

if [ "$P17B_SELFTEST" = 0 ]; then
  : "${R7_ARTIFACT:?R7_ARTIFACT required}"
  : "${R7_ARTIFACT_SHA256:?R7_ARTIFACT_SHA256 required}"
  : "${F12P17B_EXPECTED_PP_SHA256:?F12P17B_EXPECTED_PP_SHA256 required}"
  : "${R7_EVIDENCE_DIR:?R7_EVIDENCE_DIR required}"
fi

RPM="${R7_ARTIFACT:-}"
EVIDENCE_DIR="${R7_EVIDENCE_DIR:-}"
STATE_DIR="${F12P17B_STATE_DIR:-/var/lib/docker-helper-f12p17b-state}"
POLICYPATH=/sys/fs/selinux/policy
CONSTRAINT_MODULE=docker-helper-fifo-rw-constraint
CONSTRAINT_CIL=/usr/share/selinux/docker-helper-fifo-rw-constraint.cil
CONSTRAINT_STATEMENT='mlsconstrain fifo_file { read write } (h1 dom h2 or t1 != mcs_constrained_type);'
MAIN_UNIT=docker-helper.service
WL_DOMAIN=docker_helper_builder_workload_t
PRINCIPAL="${SUDO_USER:-}"
PRINCIPAL_HOME="$( { getent passwd "$PRINCIPAL" 2>/dev/null || true; } | cut -d: -f6)"
WS="$PRINCIPAL_HOME/r7-f12p17b-ws"
SHIP_PP=/usr/share/selinux/docker_helper.pp
GATEMSG_CTX='the workload context validation refused the run'
GATEMSG_FIFO='the FIFO constraint admission gate refused the run'
GATEMSG_MISSING='the loaded policy does not carry the shipped fifo_file read/write isolation constraint'
WRAP=/usr/libexec/docker-helper/buildkit/buildkit-runc
PINNED_RUNTIME=/usr/libexec/docker-helper/buildkit/runtime/buildkit-runc
BUILDER_UNIT=docker-helper-builder.service
SNAPROOT_T=docker_helper_builder_snaproot_t
SNAP_T=docker_helper_builder_snap_t
TRUSTED_T=docker_helper_builder_state_t
BUILDER_STATE_ROOT=/var/lib/docker-helper-builder

M_CAP=docker_helper_diag_mnb41_cap
CARRIER=docker_helper_diag_f12p1_carrier
V_MIN=docker_helper_diag_f12p1_v_min
M_KC=docker_helper_diag_f12p2_kc
M_KS=docker_helper_diag_f12p3_kp
M_KV=docker_helper_diag_f12p5_kv
M_KSP=docker_helper_diag_f12p6_ksp
M_FORK=docker_helper_diag_f12p14_fork
M_SELFCH=docker_helper_diag_f12p14_selfch
M_W7=docker_helper_diag_f12p14_w7
M_NULL=docker_helper_diag_f12p14_null
M_SNAPTYPE=docker_helper_diag_f12p14_snaptype
M_SNAPBK=docker_helper_diag_f12p14_bk
M_SNAPMGR=docker_helper_diag_f12p14_mgr
M_SNAPCONT=docker_helper_diag_f12p14_snapcont
M_SNAPEXEC=docker_helper_diag_f12p14_snapexec
M_WLOBS=docker_helper_diag_f12p14_wlobs
M_MINREAD=docker_helper_diag_f12p14_minread
M_WLNET=docker_helper_diag_f12p17b_net13

P17B_SNAPSHOT=20261219
P17B_KERNEL='7.3.9-1-default'
P17B_POLICY_SHA='64d13615dd9dda59d10dd592c5b769a0308166b9ca0aeeab44a7b2837265372c'
P17B_RPM_SHA='b94395b07c2e7986063be9b240689c7496fbcc3c013ab561178d97b27acfece1'
P17B_PP_SHA='83eb08a7280a5ddc38f307a333a3ad09118f3375eeb3905bf6b390fa19f91fb7'
P17B_WRAPPER_SHA='a85f1cd5dda8d16d3fc1a82f9f2a14f2758744bd39ab255523218664d9279c8d'
P17B_RUNTIME_SHA='f0165f1dbec2f1f7b1fc7e4b55a33e3742fa70e416ea6651f2274e98a7195b33'
P17B_ROW_IDS=(udp_create udp_bind udp_node_bind udp_write udp_read udp_connect tcp_create tcp_connect udp_getattr tcp_getopt tcp_http_name_connect tcp_write tcp_read)
P17B_ROW_CLASSES=(udp_socket udp_socket udp_socket udp_socket udp_socket udp_socket tcp_socket tcp_socket udp_socket tcp_socket tcp_socket tcp_socket tcp_socket)
P17B_ROW_PERMS=(create bind node_bind write read connect create connect getattr getopt name_connect write read)
P17B_ROW_TARGETS=(self self node_t self self self self self self self http_port_t self self)
P17B_ROWS=(
  "(allow docker_helper_builder_workload_t self (udp_socket (create)))"
  "(allow docker_helper_builder_workload_t self (udp_socket (bind)))"
  "(allow docker_helper_builder_workload_t node_t (udp_socket (node_bind)))"
  "(allow docker_helper_builder_workload_t self (udp_socket (write)))"
  "(allow docker_helper_builder_workload_t self (udp_socket (read)))"
  "(allow docker_helper_builder_workload_t self (udp_socket (connect)))"
  "(allow docker_helper_builder_workload_t self (tcp_socket (create)))"
  "(allow docker_helper_builder_workload_t self (tcp_socket (connect)))"
  "(allow docker_helper_builder_workload_t self (udp_socket (getattr)))"
  "(allow docker_helper_builder_workload_t self (tcp_socket (getopt)))"
  "(allow docker_helper_builder_workload_t http_port_t (tcp_socket (name_connect)))"
  "(allow docker_helper_builder_workload_t self (tcp_socket (write)))"
  "(allow docker_helper_builder_workload_t self (tcp_socket (read)))"
)
P17B_FORBIDDEN_PERMS='listen accept name_bind setopt'
P17B_HTTP_PIDS=()
P17B_UDP_LISTENER_PID=''
P17B_OCI_POLLER_PID=''
P17B_NETNS_POLLER_PID=''
P17B_OVERLAP_PID=''
P17B_CAP_PID=''

p17b_reject_forbidden_tokens() {
  local r="$1" p
  for p in $P17B_FORBIDDEN_PERMS; do
    if printf '%s\n' "$r" | grep -aqE "\\(${p}[ )]| ${p}[ )]"; then
      conflict "forbidden permission '$p' outside the exact P17 envelope: $r"
    fi
  done
}
p17b_validate_subset() {
  local line r ok
  [ -f "$1" ] || conflict "authorization inventory file missing: $1"
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    case "$line" in '(allow '*) ;; *) conflict "non-allow inventory line: $line" ;; esac
    p17b_reject_forbidden_tokens "$line"
    ok=0
    for r in "${P17B_ROWS[@]}"; do
      if [ "$line" = "$r" ]; then ok=1; break; fi
    done
    [ "$ok" = 1 ] || conflict "authority outside the exact P17 envelope: $line"
  done < "$1"
}
p17b_validate_exact() {
  local r n
  p17b_validate_subset "$1"
  for r in "${P17B_ROWS[@]}"; do
    grep -qxF -- "$r" "$1" || conflict "exact P17 inventory missing row: $r"
  done
  n="$(grep -acE '^\(allow ' "$1" || true)"
  [ "$n" = 13 ] || conflict "exact P17 inventory must contain 13 rows (measured $n)"
}
p17b_manifest_get() {
  { grep -aE "^$2=" "$1" 2>/dev/null || true; } | head -1 | cut -d= -f2-
}
p17b_manifest_anchor_diff() {
  local f="$1" out="" v p k want got
  local -a pairs=(
    "reference.snapshot|$P17B_SNAPSHOT"
    "reference.kernel.release|$P17B_KERNEL"
    "reference.policy.sha256|$P17B_POLICY_SHA"
    "reference.candidate.rpm.sha256|$P17B_RPM_SHA"
    "reference.pp.sha256|$P17B_PP_SHA"
    "reference.wrapper.sha256|$P17B_WRAPPER_SHA"
    "reference.pinned-runtime.sha256|$P17B_RUNTIME_SHA"
    "reference.pkg.rootlesskit|rootlesskit-3.4.0-1.1.x86_64"
    "reference.pkg.slirp4netns|slirp4netns-1.3.4-1.3.x86_64"
  )
  for p in "${pairs[@]}"; do
    k="${p%%|*}"; want="${p#*|}"
    got="$(p17b_manifest_get "$f" "$k")"
    [ "$got" = "$want" ] || out="$out $k(expected=$want measured=${got:-missing})"
  done
  printf '%s' "$out"
}
p17b_authorization_selftest() {
  local tmp bad n=0 i
  tmp="$(mktemp -d /tmp/f12p17b-authselftest.XXXXXX)"
  : > "$tmp/exact.cil"
  for i in "${!P17B_ROWS[@]}"; do printf '%s\n' "${P17B_ROWS[$i]}" >> "$tmp/exact.cil"; done
  p17b_validate_exact "$tmp/exact.cil"
  head -n 12 "$tmp/exact.cil" > "$tmp/subset.cil"
  p17b_validate_subset "$tmp/subset.cil"
  if ( p17b_validate_exact "$tmp/subset.cil" ) 2>"$tmp/err"; then
    fail "authorization self-test: incomplete inventory accepted as exact"
  fi
  grep -aq 'R7-F12P17B-CONFLICT' "$tmp/err" || fail "authorization self-test: missing conflict marker"
  local -a badrows=(
    "(allow docker_helper_builder_workload_t self (udp_socket (create listen)))"
    "(allow docker_helper_builder_workload_t self (tcp_socket (accept)))"
    "(allow docker_helper_builder_workload_t http_port_t (udp_socket (name_bind)))"
    "(allow docker_helper_builder_workload_t self (tcp_socket (setopt)))"
    "(allow docker_helper_builder_workload_t http_port_t (udp_socket (bind)))"
    "(allow docker_helper_builder_workload_t self (udp_socket (node_bind)))"
    "(allow docker_helper_builder_workload_t http_port_t (tcp_socket (name_bind)))"
    "(allow docker_helper_builder_workload_t node_t (tcp_socket (name_connect)))"
    "(allow docker_helper_buildkitd_t self (udp_socket (create)))"
    "(allow docker_helper_builder_workload_t self (unix_stream_socket (create)))"
    "(allow docker_helper_builder_workload_t self (udp_socket (create))) # extra"
  )
  for bad in "${badrows[@]}"; do
    n=$((n + 1))
    printf '%s\n' "$bad" > "$tmp/bad-$n.cil"
    if ( p17b_validate_subset "$tmp/bad-$n.cil" ) 2>"$tmp/bad-$n.err"; then
      fail "authorization self-test: forbidden row accepted: $bad"
    fi
    grep -aq 'R7-F12P17B-CONFLICT' "$tmp/bad-$n.err" \
      || fail "authorization self-test: rejected row did not emit conflict marker: $bad"
  done
  cat > "$tmp/manifest.ok" <<EOF
reference.snapshot=$P17B_SNAPSHOT
reference.kernel.release=$P17B_KERNEL
reference.policy.sha256=$P17B_POLICY_SHA
reference.candidate.rpm.sha256=$P17B_RPM_SHA
reference.pp.sha256=$P17B_PP_SHA
reference.wrapper.sha256=$P17B_WRAPPER_SHA
reference.pinned-runtime.sha256=$P17B_RUNTIME_SHA
reference.pkg.rootlesskit=rootlesskit-3.4.0-1.1.x86_64
reference.pkg.slirp4netns=slirp4netns-1.3.4-1.3.x86_64
EOF
  [ -z "$(p17b_manifest_anchor_diff "$tmp/manifest.ok")" ] || fail "self-test: exact anchors did not match"
  sed 's/^reference.snapshot=.*/reference.snapshot=20261210/' "$tmp/manifest.ok" > "$tmp/manifest.bad1"
  [ -n "$(p17b_manifest_anchor_diff "$tmp/manifest.bad1")" ] || fail "self-test: changed snapshot accepted"
  sed 's/^reference.policy.sha256=.*/reference.policy.sha256=7a9bb843/' "$tmp/manifest.ok" > "$tmp/manifest.bad2"
  [ -n "$(p17b_manifest_anchor_diff "$tmp/manifest.bad2")" ] || fail "self-test: changed policy accepted"
  rm -rf "$tmp"
  printf 'AUTHORIZATION-SELFTEST=PASS\n'
}

if [ "$P17B_SELFTEST" = 1 ]; then
  p17b_authorization_selftest
  exit 0
fi

mkdir -p "$EVIDENCE_DIR" "$STATE_DIR"
MISMATCH_FILE="$EVIDENCE_DIR/expectation-mismatches.txt"
touch "$MISMATCH_FILE"
PHASE_FILE="$STATE_DIR/phase-done"
mark() { mkdir -p "$STATE_DIR"; printf '%s\n' "$1" >> "$PHASE_FILE"; }
done_phase() { [ -f "$PHASE_FILE" ] && grep -qx "$1" "$PHASE_FILE"; }
phase_gate_pattern() {
  case "$1" in
    p0) printf '%s' 'p0[.-]' ;;
    s1) printf '%s' 's1[.-]|comp[.-]|s1env[.-]' ;;
    s2) printf '%s' 's2[.-]|canon-full[.-]|udp[.-]|withdraw[.-]|reduced[.-]' ;;
    s3) printf '%s' 's3[.-]|iso[.-]|egress[.-]|port[.-]|crossop[.-]' ;;
    s4) printf '%s' 'final[.-]|fs[.-]|policyr[.-]|cleanup[.-]|s4[.-]|completeness[.-]' ;;
  esac
}
ledger_purge_phase() {
  local pat
  pat="$(phase_gate_pattern "$1")"
  [ -n "$pat" ] || return 0
  { grep -avE "^($pat)" "$MISMATCH_FILE" 2>/dev/null || true; } > "$MISMATCH_FILE.purge"
  mv "$MISMATCH_FILE.purge" "$MISMATCH_FILE"
}
heal_marks() {
  local ph pat
  for ph in p0 s1 s2 s3 s4; do
    done_phase "$ph" || continue
    pat="$(phase_gate_pattern "$ph")"
    [ -n "$pat" ] || continue
    if grep -aqE "^($pat).*MISMATCH" "$MISMATCH_FILE" 2>/dev/null; then
      { grep -avx "$ph" "$PHASE_FILE" 2>/dev/null || true; } > "$PHASE_FILE.heal"
      mv "$PHASE_FILE.heal" "$PHASE_FILE"
      say "$ph: completion mark withdrawn (ledger mismatch in its family)"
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
extract_since() {
  { cat "$1" 2>/dev/null || true; } | awk -v t0="$2" '{
    if (match($0, /msg=audit\([0-9]+\./)) {
      ep = substr($0, RSTART + 10, RLENGTH - 11) + 0
      if (ep >= t0 + 0) print
    }
  }' > "$3"
  return 0
}
p17b_module_listed() { semodule -l 2>/dev/null | grep -aq "^$1"; }
module_loaded() {
  p17b_module_listed "$1" && return 0
  sleep 1
  p17b_module_listed "$1" && return 0
  sleep 2
  p17b_module_listed "$1"
}
write_cil_module() {
  local f="/tmp/$1.cil"
  printf '%s\n' "$2" > "$f"
  cp "$f" "$EVIDENCE_DIR/$(basename "$f")"
  local loadrc=0
  semodule -X 400 -i "$f" > "$EVIDENCE_DIR/$(basename "$f")-load.log" 2>&1 || loadrc=$?
  [ "$loadrc" = "0" ] || { tail -4 "$EVIDENCE_DIR/$(basename "$f")-load.log"; fail "$1 module failed to load"; }
  if ! module_loaded "$1"; then
    { echo '== load log =='; cat "$EVIDENCE_DIR/$(basename "$f")-load.log"; semodule -l 2>&1 || true; } \
      > "$EVIDENCE_DIR/$(basename "$f")-notlisted.txt" 2>&1
    fail "$1 module not listed after load"
  fi
}
unload_verified() {
  p17b_module_listed "$1" || return 0
  semodule -r "$1" || fail "$1 failed to unload"
  ! p17b_module_listed "$1" || fail "$1 still listed after unload"
}
# ---- accepted R3 minimized composition module writers ----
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
fork_cil() { printf '(allow %s self (process (fork)))\n' "$WL_DOMAIN"; }
selfch_cil() { printf '(allow %s self (fifo_file (read write)))\n' "$WL_DOMAIN"; }
w7_cil() {
  cat <<EOF
(allow $WL_DOMAIN docker_helper_buildkitd_t (fd (use)))
(allow $WL_DOMAIN docker_helper_buildkitd_t (fifo_file (read write)))
EOF
}
null_cil() { printf '(allow %s null_device_t (chr_file (read write open)))\n' "$WL_DOMAIN"; }
snaptype_cil() {
  cat <<EOF
(type $SNAPROOT_T)
(typeattributeset file_type ($SNAPROOT_T))
(type $SNAP_T)
(typeattributeset file_type ($SNAP_T))
(typetransition docker_helper_buildkitd_t $TRUSTED_T dir "snapshots" $SNAPROOT_T)
(typetransition docker_helper_buildkitd_t $SNAPROOT_T dir "snapshots" $SNAP_T)
EOF
}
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
snapcont_cil() {
  cat <<EOF
(allow $WL_DOMAIN $SNAP_T (dir (read open search getattr write add_name remove_name create rmdir setattr ioctl lock link unlink rename reparent)))
(allow $WL_DOMAIN $SNAP_T (file (read write create getattr setattr lock open ioctl append unlink rename execute execute_no_trans entrypoint map link)))
(allow $WL_DOMAIN $SNAP_T (lnk_file (read create getattr setattr unlink write append rename link ioctl lock)))
(allow $WL_DOMAIN $SNAP_T (sock_file (create open getattr setattr read write append rename link unlink ioctl lock)))
(allow $WL_DOMAIN $SNAP_T (fifo_file (create open getattr setattr read write append rename link unlink ioctl lock)))
EOF
}
snapexec_cil() { printf '(allow docker_helper_buildkitd_t %s (file (execute)))\n' "$SNAP_T"; }
wlobs_cil() {
  cat <<EOF
(allow unconfined_t $WL_DOMAIN (dir (getattr open read search)))
(allow unconfined_t $WL_DOMAIN (file (getattr open read)))
(allow unconfined_t $WL_DOMAIN (lnk_file (getattr read)))
(allow unconfined_t $WL_DOMAIN (process (getattr)))
EOF
}
minread_cil() { printf '(allow %s %s (file (open read)))\n' "$WL_DOMAIN" "$TRUSTED_T"; }
load_accepted_r3_composition() {
  write_cil_module "$M_CAP" "$(mcap_cil)"
  write_cil_module "$CARRIER" "$(carrier_cil)"
  write_cil_module "$V_MIN" "$(vmin_cil)"
  write_cil_module "$M_KC" "$(kc_cil)"
  write_cil_module "$M_KS" "$(ks_cil)"
  write_cil_module "$M_KV" "$(kv_cil)"
  write_cil_module "$M_KSP" "$(ksp_cil)"
  write_cil_module "$M_FORK" "$(fork_cil)"
  write_cil_module "$M_SELFCH" "$(selfch_cil)"
  write_cil_module "$M_W7" "$(w7_cil)"
  write_cil_module "$M_NULL" "$(null_cil)"
  write_cil_module "$M_SNAPTYPE" "$(snaptype_cil)"
  write_cil_module "$M_SNAPBK" "$(snapbk_cil)"
  write_cil_module "$M_SNAPMGR" "$(snapmgr_cil)"
  write_cil_module "$M_SNAPCONT" "$(snapcont_cil)"
  write_cil_module "$M_SNAPEXEC" "$(snapexec_cil)"
  write_cil_module "$M_WLOBS" "$(wlobs_cil)"
  write_cil_module "$M_MINREAD" "$(minread_cil)"
}
unload_all_diag() {
  local m
  for m in "$M_WLNET" "$M_SNAPCONT" "$M_SNAPEXEC" "$M_WLOBS" "$M_MINREAD" "$M_SNAPMGR" "$M_SNAPBK" "$M_SNAPTYPE" \
           "$M_NULL" "$M_W7" "$M_SELFCH" "$M_FORK" "$M_KSP" "$M_KV" "$M_KS" "$M_KC" \
           "$V_MIN" "$CARRIER" "$M_CAP"; do unload_verified "$m"; done
}
diag_phase_normalize() {
  semodule -B > "$EVIDENCE_DIR/$1-normalize-B.log" 2>&1 || true
  unload_all_diag
  sleep 1
  [ "$(policy_sha)" = "$(cat "$STATE_DIR/policy-sha-base")" ] \
    || fail "$1: the normalized loaded sha is not the p0 base"
}

p17b_write_full13() { # $1=outfile
  local out="$1" i
  : > "$out"
  for i in "${!P17B_ROWS[@]}"; do printf '%s\n' "${P17B_ROWS[$i]}" >> "$out"; done
}
p17b_load_net_rows() { # $1=cil file $2=tag
  local file="$1" tag="$2"
  p17b_validate_subset "$file"
  module_loaded "$V_MIN" || fail "p17b_load_net_rows: workload type module not loaded"
  cp "$file" "$EVIDENCE_DIR/$tag-rows.cil"
  if ! grep -aqE '^\(allow ' "$file"; then
    p17b_unload_net
    return 0
  fi
  write_cil_module "$M_WLNET" "$(cat "$file")"
  module_loaded "$M_WLNET" || fail "p17b_load_net_rows: $M_WLNET not listed after load"
}
p17b_unload_net() { if p17b_module_listed "$M_WLNET"; then unload_verified "$M_WLNET"; fi; }
p17b_load_full13() { p17b_unload_net; p17b_load_net_rows "$STATE_DIR/full13.cil" full13-restore; }
p17b_restore_constraint() {
  if [ "${CONSTRAINT_MISSING:-0}" = 1 ]; then
    semodule -X 400 -i "$CONSTRAINT_CIL" > "$EVIDENCE_DIR/constraint-restore-trap.log" 2>&1 || true
    CONSTRAINT_MISSING=0
  fi
}
p17b_cleanup() {
  p17b_stop_pollers 2>/dev/null || true
  p17b_http_stop_all 2>/dev/null || true
  p17b_restore_constraint 2>/dev/null || true
}
trap 'p17b_cleanup' EXIT

# ---- static syscall-reporting probe ----
p17b_write_probe_source() {
  cat > "$1" <<'PROBE_C'
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static void addrstr(const struct sockaddr_in *a, char *out, size_t n) {
  char ip[INET_ADDRSTRLEN] = "?";
  inet_ntop(AF_INET, &a->sin_addr, ip, sizeof(ip));
  snprintf(out, n, "%s:%u", ip, (unsigned)ntohs(a->sin_port));
}
static int bind_udp(const char *addr, unsigned port) {
  struct sockaddr_in a; char req[96], bound[96] = "-";
  memset(&a, 0, sizeof(a)); a.sin_family = AF_INET; a.sin_port = htons((uint16_t)port);
  if (inet_pton(AF_INET, addr, &a.sin_addr) != 1) {
    printf("TEST=udp-bind REQ=%s:%u INVALID_ADDR=1\n", addr, port); return -1;
  }
  snprintf(req, sizeof(req), "%s:%u", addr, port);
  int s = socket(AF_INET, SOCK_DGRAM, 0);
  if (s < 0) { printf("TEST=udp-bind REQ=%s SOCKET_RC=-1 SOCKET_ERRNO=%d\n", req, errno); return -1; }
  errno = 0; int rc = bind(s, (struct sockaddr *)&a, sizeof(a)); int e = errno;
  int grc = 0, ge = 0;
  if (rc == 0) {
    struct sockaddr_in got; socklen_t gl = sizeof(got);
    errno = 0; grc = getsockname(s, (struct sockaddr *)&got, &gl); ge = errno;
    if (grc == 0) addrstr(&got, bound, sizeof(bound));
  }
  printf("TEST=udp-bind REQ=%s SOCKET_RC=0 BIND_RC=%d BIND_ERRNO=%d GETATTR_RC=%d GETATTR_ERRNO=%d BOUND=%s\n",
         req, rc, e, grc, ge, bound);
  fflush(stdout); close(s);
  if (rc != 0) return rc;
  return grc == 0 ? 0 : -1;
}
static int first_nonloopback(char *ip, size_t n) {
  struct ifaddrs *ifs = NULL, *p; if (getifaddrs(&ifs) != 0) return -1;
  int ok = -1;
  for (p = ifs; p; p = p->ifa_next) {
    if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET || (p->ifa_flags & IFF_LOOPBACK)) continue;
    struct sockaddr_in *a = (struct sockaddr_in *)p->ifa_addr;
    if (!inet_ntop(AF_INET, &a->sin_addr, ip, n)) continue;
    printf("LOCAL_ADDR=%s IFACE=%s\n", ip, p->ifa_name ? p->ifa_name : "?"); ok = 0; break;
  }
  freeifaddrs(ifs); fflush(stdout); return ok;
}
static int udp_bind_first(unsigned port) {
  char ip[INET_ADDRSTRLEN];
  if (first_nonloopback(ip, sizeof(ip)) != 0) {
    printf("TEST=udp-bind-first PORT=%u NO_LOCAL_ADDRESS=1\n", port); return -1;
  }
  printf("TEST=udp-bind-first PORT=%u CHOSEN=%s\n", port, ip); return bind_udp(ip, port);
}
static int udp_self(const char *addr, unsigned port, const char *token, unsigned hold) {
  struct sockaddr_in a, dst; char req[96], bound[96] = "-";
  memset(&a, 0, sizeof(a)); memset(&dst, 0, sizeof(dst));
  a.sin_family = AF_INET; a.sin_port = htons((uint16_t)port);
  inet_pton(AF_INET, addr, &a.sin_addr); dst = a;
  if (strcmp(addr, "0.0.0.0") == 0) inet_pton(AF_INET, "127.0.0.1", &dst.sin_addr);
  snprintf(req, sizeof(req), "%s:%u", addr, port);
  int r = socket(AF_INET, SOCK_DGRAM, 0);
  if (r < 0) {
    printf("TEST=udp-self REQ=%s TOKEN=%s SOCKET_RC=-1 SOCKET_ERRNO=%d\n", req, token, errno); return -1;
  }
  errno = 0; int brc = bind(r, (struct sockaddr *)&a, sizeof(a)); int be = errno;
  if (brc == 0) {
    struct sockaddr_in got; socklen_t gl = sizeof(got);
    if (getsockname(r, (struct sockaddr *)&got, &gl) == 0) addrstr(&got, bound, sizeof(bound));
  }
  printf("TEST=udp-self REQ=%s TOKEN=%s BIND_RC=%d BIND_ERRNO=%d BOUND=%s\n", req, token, brc, be, bound);
  fflush(stdout);
  if (brc != 0) { close(r); return brc; }
  int s = socket(AF_INET, SOCK_DGRAM, 0);
  errno = 0; ssize_t sr = (s >= 0) ? sendto(s, token, strlen(token), 0, (struct sockaddr *)&dst, sizeof(dst)) : -1;
  int se = errno;
  printf("TEST=udp-self TOKEN=%s SEND_RC=%zd SEND_ERRNO=%d\n", token, sr, se);
  if (s >= 0) close(s);
  struct pollfd pfd = { .fd = r, .events = POLLIN }; int prc = poll(&pfd, 1, 2000);
  char buf[512]; memset(buf, 0, sizeof(buf)); ssize_t rr = -1; int re = 0;
  if (prc > 0) { errno = 0; rr = recvfrom(r, buf, sizeof(buf) - 1, 0, NULL, NULL); re = errno; }
  printf("TEST=udp-self TOKEN=%s POLL_RC=%d RECV_RC=%zd RECV_ERRNO=%d RECV_PAYLOAD=%s\n",
         token, prc, rr, re, rr > 0 ? buf : "-");
  fflush(stdout);
  if (hold > 0) {
    printf("TEST=udp-self TOKEN=%s HOLD_SECONDS=%u HOLD_START=1\n", token, hold); fflush(stdout);
    for (unsigned i = 0; i < hold; i++) sleep(1);
  }
  close(r); return 0;
}
static int udp_listen(const char *addr, unsigned port, unsigned wait_secs) {
  struct sockaddr_in a, src; socklen_t sl = sizeof(src); char bound[96] = "-";
  memset(&a, 0, sizeof(a)); a.sin_family = AF_INET; a.sin_port = htons((uint16_t)port);
  inet_pton(AF_INET, addr, &a.sin_addr);
  int s = socket(AF_INET, SOCK_DGRAM, 0);
  if (s < 0) { printf("TEST=udp-listen REQ=%s:%u SOCKET_RC=-1 SOCKET_ERRNO=%d\n", addr, port, errno); return 0; }
  errno = 0; int brc = bind(s, (struct sockaddr *)&a, sizeof(a)); int be = errno;
  if (brc == 0) {
    struct sockaddr_in got; socklen_t gl = sizeof(got);
    if (getsockname(s, (struct sockaddr *)&got, &gl) == 0) addrstr(&got, bound, sizeof(bound));
  }
  printf("TEST=udp-listen REQ=%s:%u BIND_RC=%d BIND_ERRNO=%d BOUND=%s WAIT=%u READY=1\n",
         addr, port, brc, be, bound, wait_secs);
  fflush(stdout);
  if (brc != 0) { close(s); return 0; }
  time_t end = time(NULL) + (time_t)wait_secs; int got = 0;
  while (time(NULL) < end) {
    struct pollfd pfd = { .fd = s, .events = POLLIN };
    int prc = poll(&pfd, 1, 500);
    if (prc > 0) {
      char buf[512]; memset(buf, 0, sizeof(buf));
      errno = 0; ssize_t rr = recvfrom(s, buf, sizeof(buf) - 1, 0, (struct sockaddr *)&src, &sl); int re = errno;
      char srcs[96] = "-"; addrstr(&src, srcs, sizeof(srcs));
      printf("TEST=udp-listen RECV_RC=%zd RECV_ERRNO=%d FROM=%s PAYLOAD=%s\n", rr, re, srcs, rr > 0 ? buf : "-");
      fflush(stdout); got = 1; break;
    }
  }
  printf("TEST=udp-listen EXTERNAL_RECEIVED=%d\n", got); fflush(stdout);
  close(s); return 0;
}
static int udp_connect(const char *addr, unsigned port, const char *token) {
  struct sockaddr_in a; memset(&a, 0, sizeof(a)); a.sin_family = AF_INET; a.sin_port = htons((uint16_t)port);
  inet_pton(AF_INET, addr, &a.sin_addr); int s = socket(AF_INET, SOCK_DGRAM, 0);
  if (s < 0) { printf("TEST=udp-connect DST=%s:%u SOCKET_RC=-1 SOCKET_ERRNO=%d\n", addr, port, errno); return -1; }
  errno = 0; int crc = connect(s, (struct sockaddr *)&a, sizeof(a)); int cerr = errno;
  errno = 0; ssize_t sr = (crc == 0) ? send(s, token, strlen(token), 0) : -1; int serr = errno;
  printf("TEST=udp-connect DST=%s:%u TOKEN=%s CONNECT_RC=%d CONNECT_ERRNO=%d SEND_RC=%zd SEND_ERRNO=%d\n",
         addr, port, token, crc, cerr, sr, serr);
  fflush(stdout); close(s); return crc == 0 ? 0 : -1;
}
static int udp_send(const char *addr, unsigned port, const char *token) {
  struct sockaddr_in a; memset(&a, 0, sizeof(a)); a.sin_family = AF_INET; a.sin_port = htons((uint16_t)port);
  inet_pton(AF_INET, addr, &a.sin_addr); int s = socket(AF_INET, SOCK_DGRAM, 0);
  if (s < 0) { printf("TEST=udp-send DST=%s:%u SOCKET_RC=-1 SOCKET_ERRNO=%d\n", addr, port, errno); return -1; }
  errno = 0; ssize_t sr = sendto(s, token, strlen(token), 0, (struct sockaddr *)&a, sizeof(a)); int e = errno;
  printf("TEST=udp-send DST=%s:%u TOKEN=%s SEND_RC=%zd SEND_ERRNO=%d\n", addr, port, token, sr, e);
  fflush(stdout); close(s); return sr < 0 ? -1 : 0;
}
static int tcp_getopt(void) {
  int s = socket(AF_INET, SOCK_STREAM, 0);
  if (s < 0) { printf("TEST=tcp-getopt SOCKET_RC=-1 SOCKET_ERRNO=%d\n", errno); return 0; }
  int val = 0; socklen_t len = sizeof(val);
  errno = 0; int rc = getsockopt(s, SOL_SOCKET, SO_TYPE, &val, &len); int e = errno;
  printf("TEST=tcp-getopt SOCKET_RC=0 GETOPT_RC=%d GETOPT_ERRNO=%d VALUE=%d\n", rc, e, rc == 0 ? val : -1);
  fflush(stdout); close(s); return 0;
}
static int tcp_listen(const char *addr, unsigned port) {
  struct sockaddr_in a; memset(&a, 0, sizeof(a)); a.sin_family = AF_INET; a.sin_port = htons((uint16_t)port);
  inet_pton(AF_INET, addr, &a.sin_addr); int s = socket(AF_INET, SOCK_STREAM, 0);
  if (s < 0) { printf("TEST=tcp-listen REQ=%s:%u SOCKET_RC=-1 SOCKET_ERRNO=%d\n", addr, port, errno); return -1; }
  errno = 0; int brc = bind(s, (struct sockaddr *)&a, sizeof(a)); int be = errno;
  printf("TEST=tcp-listen REQ=%s:%u SOCKET_RC=0 BIND_RC=%d BIND_ERRNO=%d\n", addr, port, brc, be);
  fflush(stdout); if (brc != 0) { close(s); return brc; }
  errno = 0; int lrc = listen(s, 4); int le = errno;
  printf("TEST=tcp-listen REQ=%s:%u LISTEN_RC=%d LISTEN_ERRNO=%d\n", addr, port, lrc, le);
  fflush(stdout); if (lrc != 0) { close(s); return lrc; }
  struct pollfd pfd = { .fd = s, .events = POLLIN }; int prc = poll(&pfd, 1, 1000);
  printf("TEST=tcp-listen REQ=%s:%u ACCEPT_POLL_RC=%d ACCEPT_ATTEMPTED=1\n", addr, port, prc);
  fflush(stdout); close(s); return 0;
}
static int ns_entry(const char *pid) {
  char path[128], buf[256]; snprintf(path, sizeof(path), "/proc/%s/ns/net", pid);
  errno = 0; ssize_t lr = readlink(path, buf, sizeof(buf) - 1); int lerr = errno;
  if (lr >= 0) buf[lr] = 0;
  printf("TEST=ns-entry PID=%s PATH=%s LINK_RC=%zd LINK_ERRNO=%d LINK_TARGET=%s\n",
         pid, path, lr, lerr, lr >= 0 ? buf : "-");
  errno = 0; int fd = open(path, O_RDONLY); int oerr = errno;
  printf("TEST=ns-entry PID=%s PATH=%s OPEN_RC=%d OPEN_ERRNO=%d NS_PATH_ABSENT=%d\n",
         pid, path, fd, oerr, (fd < 0 && oerr == ENOENT) ? 1 : 0);
  fflush(stdout); if (fd < 0) return 0;
  errno = 0; int rc = setns(fd, CLONE_NEWNET); int serr = errno;
  printf("TEST=ns-entry PID=%s SETNS_RC=%d SETNS_ERRNO=%d\n", pid, rc, serr);
  fflush(stdout); close(fd); return rc;
}
int main(int argc, char **argv) {
  if (argc < 2) return 2;
  const char *m = argv[1]; printf("PROBE_MODE=%s\n", m); fflush(stdout);
  if (!strcmp(m, "udp-bind") && argc >= 4) return bind_udp(argv[2], (unsigned)strtoul(argv[3], NULL, 10));
  if (!strcmp(m, "udp-bind-first") && argc >= 3) return udp_bind_first((unsigned)strtoul(argv[2], NULL, 10));
  if (!strcmp(m, "udp-self") && argc >= 6) return udp_self(argv[2], (unsigned)strtoul(argv[3], NULL, 10), argv[4], (unsigned)strtoul(argv[5], NULL, 10));
  if (!strcmp(m, "udp-listen") && argc >= 5) return udp_listen(argv[2], (unsigned)strtoul(argv[3], NULL, 10), (unsigned)strtoul(argv[4], NULL, 10));
  if (!strcmp(m, "udp-connect") && argc >= 5) return udp_connect(argv[2], (unsigned)strtoul(argv[3], NULL, 10), argv[4]);
  if (!strcmp(m, "udp-send") && argc >= 5) return udp_send(argv[2], (unsigned)strtoul(argv[3], NULL, 10), argv[4]);
  if (!strcmp(m, "tcp-getopt")) return tcp_getopt();
  if (!strcmp(m, "tcp-listen") && argc >= 4) return tcp_listen(argv[2], (unsigned)strtoul(argv[3], NULL, 10));
  if (!strcmp(m, "ns-entry") && argc >= 3) return ns_entry(argv[2]);
  if (!strcmp(m, "local-addrs")) {
    char ip[INET_ADDRSTRLEN]; int rc = first_nonloopback(ip, sizeof(ip));
    printf("TEST=local-addrs NONLOOPBACK_RC=%d ADDR=%s\n", rc, rc == 0 ? ip : "-"); return 0;
  }
  printf("PROBE_UNKNOWN_MODE=%s\n", m); return 2;
}
PROBE_C
}
p17b_compile_probe() {
  local src="$STATE_DIR/f12p17b-probe.c" bin="$STATE_DIR/f12p17b-probe-bin"
  [ -x "$bin" ] && [ -s "$EVIDENCE_DIR/probe-bin.sha256" ] && return 0
  p17b_write_probe_source "$src"
  cp "$src" "$EVIDENCE_DIR/f12p17b-probe.c"
  gcc -O1 -static -o "$bin" "$src" 2> "$EVIDENCE_DIR/probe-gcc.log" \
    || { tail -20 "$EVIDENCE_DIR/probe-gcc.log"; fail "P17b syscall probe compile failed"; }
  chmod 0755 "$bin"
  sha256sum "$bin" > "$EVIDENCE_DIR/probe-bin.sha256"
}
# ---- endpoints and samplers ----
p17b_host_primary_ip() {
  ip -4 -o addr show 2>/dev/null | awk '$2 !~ /^(lo|docker0|virbr)/ {split($4,a,"/"); print a[1]; exit}' | head -1
}
p17b_host_bridge_ip() {
  ip -4 -o addr show docker0 2>/dev/null | awk '{split($4,a,"/"); print a[1]; exit}'
}
P17B_HTTP_PIDS=()
P17B_UDP_LISTENER_PID=''
p17b_http_listener_start() { # $1=port $2=bind-addr $3=log-name $4=dir
  mkdir -p "$4"
  printf 'p17b-host-observer-token\n' > "$4/observer.txt"
  ( cd "$4" && exec python3 -m http.server "$1" --bind "$2" ) >"$EVIDENCE_DIR/$3.log" 2>&1 &
  local pid=$!
  for _ in $(seq 1 30); do
    if { ss -ltn 2>/dev/null || true; } | grep -aq ":$1 "; then break; fi
    sleep 0.2
  done
  kill -0 "$pid" 2>/dev/null || fail "the $3 listener did not start"
  echo "$pid"
}
p17b_http_listener_hits() { { grep -ac 'GET ' "$EVIDENCE_DIR/$1.log" 2>/dev/null || true; } | head -1; }
p17b_http_stop_all() {
  local p
  for p in "${P17B_HTTP_PIDS[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done
  P17B_HTTP_PIDS=()
  if [ -n "${P17B_UDP_LISTENER_PID:-}" ]; then
    kill "$P17B_UDP_LISTENER_PID" 2>/dev/null || true
    P17B_UDP_LISTENER_PID=''
  fi
  wait 2>/dev/null || true
  return 0
}
p17b_udp_listener_start() { # $1=port $2=logfile -> prints pid
  cat > "$STATE_DIR/p17b-udp-listener.py" <<'PYUDP'
import socket, sys
port = int(sys.argv[1]); out = sys.argv[2]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('0.0.0.0', port))
open(out, 'a').write('ready port=%d\n' % port)
while True:
    data, addr = s.recvfrom(4096)
    open(out, 'a').write('recv from=%s:%d len=%d data=%r\n' % (addr[0], addr[1], len(data), data))
PYUDP
  : > "$2"
  ( python3 "$STATE_DIR/p17b-udp-listener.py" "$1" "$2" >/dev/null 2>&1 ) &
  local pid=$!
  for _ in $(seq 1 30); do
    grep -aq 'ready port=' "$2" 2>/dev/null && break
    kill -0 "$pid" 2>/dev/null || return 1
    sleep 0.2
  done
  echo "$pid"
}
p17b_http_tcp_ports() {
  { semanage port -l 2>/dev/null || true; } \
    | awk '$1=="http_port_t" && $2=="tcp" {
        for (i=3; i<=NF; i++) { gsub(/,/, "", $i); print $i }
      }' 2>/dev/null | sort -n | uniq
}
p17b_oci_poller_start() {
  (
    end=$((SECONDS + 1800))
    while [ "$SECONDS" -lt "$end" ]; do
      for f in $(find "$BUILDER_STATE_ROOT/ops" -name config.json 2>/dev/null | head -6); do
        key="$(printf '%s' "$f" | sha256sum | cut -c1-12)"
        out="$EVIDENCE_DIR/oci-spec-$key.json"
        [ -f "$out" ] || cp -f "$f" "$out" 2>/dev/null || true
      done
      sleep 0.2
    done
  ) &
  P17B_OCI_POLLER_PID=$!
}
p17b_netns_poller_start() {
  (
    end=$((SECONDS + 1800))
    while [ "$SECONDS" -lt "$end" ]; do
      for p in $(pgrep -f slirp4netns 2>/dev/null || true); do
        ns="$(readlink "/proc/$p/ns/net" 2>/dev/null || true)"
        [ -n "$ns" ] && printf '%s %s\n' "$p" "$ns"
      done >> "$EVIDENCE_DIR/p17b-slirp-netns-observations.txt"
      for p in $(pgrep -f rootlesskit 2>/dev/null || true); do
        ns="$(readlink "/proc/$p/ns/net" 2>/dev/null || true)"
        [ -n "$ns" ] && printf '%s %s\n' "$p" "$ns"
      done >> "$EVIDENCE_DIR/p17b-rootlesskit-netns-observations.txt"
      sleep 0.2
    done
  ) &
  P17B_NETNS_POLLER_PID=$!
}
p17b_overlap_poller_start() {
  (
    end=$((SECONDS + 1800))
    while [ "$SECONDS" -lt "$end" ]; do
      for PD in /proc/[0-9]*; do
        cur="$(cat "$PD/attr/current" 2>/dev/null || true)"
        case "$cur" in
          *"$WL_DOMAIN"*|*docker_helper_buildkitd_t*)
            ns="$(readlink "$PD/ns/net" 2>/dev/null || true)"
            cmd="$(tr '\0' ' ' < "$PD/cmdline" 2>/dev/null | sed -e 's/dht_[A-Za-z0-9]*/[REDACTED]/g' || true)"
            printf '%s %s %s %s cmd=%s\n' "$(date +%s%N)" "${PD#/proc/}" "$cur" "$ns" "$cmd"
          ;; esac
      done >> "$EVIDENCE_DIR/p17b-overlap-observations.txt"
      sleep 0.05
    done
  ) &
  P17B_OVERLAP_PID=$!
}
p17b_cap_sampler_start() {
  (
    end=$((SECONDS + 1800))
    while [ "$SECONDS" -lt "$end" ] && [ ! -f "$EVIDENCE_DIR/cap-sampler-stop" ]; do
      for PD in /proc/[0-9]*; do
        cmd="$(tr '\0' ' ' < "$PD/cmdline" 2>/dev/null || true)"
        case "$cmd" in
          *rootlesskit*|*slirp4netns*)
            cur="$(cat "$PD/attr/current" 2>/dev/null || true)"
            caps="$(grep -aE '^(Name|CapInh|CapPrm|CapEff|CapBnd|CapAmb|NSpid|Uid|Gid):' "$PD/status" 2>/dev/null | tr '\n' ' ' || true)"
            uidmap="$(tr '\n' ';' < "$PD/uid_map" 2>/dev/null || true)"
            printf '%s pid=%s cmd=%s current=%s %s uid_map=%s\n' "$(date +%s%N)" "${PD#/proc/}" "$cmd" "$cur" "$caps" "$uidmap"
          ;; esac
      done >> "$EVIDENCE_DIR/p17b-capability-observations.txt"
      sleep 0.005
    done
  ) &
  P17B_CAP_PID=$!
}
p17b_stop_pollers() {
  local v
  for v in P17B_OCI_POLLER_PID P17B_NETNS_POLLER_PID P17B_OVERLAP_PID P17B_CAP_PID; do
    if [ -n "${!v:-}" ]; then
      kill "${!v}" 2>/dev/null || true
      wait "${!v}" 2>/dev/null || true
      eval "$v=''"
    fi
  done
}

# ---- strict identity (no restoration, no roll) ----
REF_MANIFEST="${F12_REF_MANIFEST:-/tmp/r7-diag/reference-env.manifest}"
IDENTITY_KEYS='policy.sha256 kernel.release os.id pkg.selinux-policy pkg.selinux-policy-targeted pkg.rootlesskit pkg.slirp4netns modules.product modules.nonproduct candidate.rpm.sha256 pp.sha256 wrapper.sha256 pinned-runtime.sha256'
MANIFEST_KEYS='reference.snapshot reference.repo.url reference.repo.repomd.sha256 reference.policy.sha256 reference.kernel.release reference.os.id reference.modules.product reference.modules.nonproduct reference.pkg.selinux-policy reference.pkg.selinux-policy-targeted reference.pkg.rootlesskit reference.pkg.slirp4netns reference.packages reference.candidate.rpm.sha256 reference.pp.sha256 reference.wrapper.sha256 reference.pinned-runtime.sha256'
manifest_get() { p17b_manifest_get "$REF_MANIFEST" "$1"; }
manifest_require_keys() {
  local k missing=""
  for k in "$@"; do [ -n "$(manifest_get "$k")" ] || missing="$missing $k"; done
  printf '%s' "$missing"
}
pkg_evr() { rpm -q "$1" 2>/dev/null || echo MISSING; }
identity_collect() {
  {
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
identity_diff() {
  local k ref live out=""
  for k in $IDENTITY_KEYS; do
    ref="$(manifest_get "reference.$k")"
    live="$({ grep -aE "^$k=" "$1" 2>/dev/null || true; } | head -1 | cut -d= -f2-)"
    [ "$ref" = "$live" ] || out="$out $k(ref=$ref live=$live)"
  done
  printf '%s' "$out"
}
p17b_strict_identity_gate() {
  [ -f "$REF_MANIFEST" ] || conflict "reference environment manifest missing at $REF_MANIFEST"
  local MISSING ADIFF LIVE DIFF
  MISSING="$(manifest_require_keys $MANIFEST_KEYS)"
  [ -z "$MISSING" ] || conflict "reference environment manifest incomplete (missing:$MISSING)"
  ev p0.reference-manifest-complete "complete"
  ADIFF="$(p17b_manifest_anchor_diff "$REF_MANIFEST")"
  ev p0.manifest-anchor-diff "${ADIFF:-match}"
  [ -z "$ADIFF" ] || conflict "reference manifest anchor mismatch:$ADIFF"
  ev p0.gate-entry-store-listing "$(semodule -l 2>/dev/null | sort)"
  [ -z "$(diag_modules_present)" ] || conflict "diagnostic module present before the identity gate"
  LIVE="$EVIDENCE_DIR/p0-environment-manifest-live.txt"
  identity_collect "$LIVE"
  cat "$LIVE"
  DIFF="$(identity_diff "$LIVE")"
  ev p0.identity-diff "${DIFF:-match}"
  [ -z "$DIFF" ] || conflict "live environment does not match the 20261219 manifest; restoration is not permitted:$DIFF"
  ev p0.identity-gate "match (strict comparison; no restoration performed)"
}

ensure_services_active() {
  systemctl reset-failed "$MAIN_UNIT" "$BUILDER_UNIT" 2>/dev/null || true
  if [ "$(systemctl is-enabled "$MAIN_UNIT" 2>/dev/null || true)" = enabled ] \
    || [ "$(systemctl is-enabled "$BUILDER_UNIT" 2>/dev/null || true)" = enabled ]; then
    systemctl start "$MAIN_UNIT" "$BUILDER_UNIT"
  fi
  [ "$(systemctl is-active "$MAIN_UNIT" 2>/dev/null || true)" = active ] || fail "$MAIN_UNIT must be active"
  [ "$(systemctl is-active "$BUILDER_UNIT" 2>/dev/null || true)" = active ] || fail "$BUILDER_UNIT must be active"
}
ensure_session() {
  local ADMIN_TOKEN SESS_TOKEN CODE RESP STACKCLASS DH_SOCK SP
  ADMIN_TOKEN="$(cat /etc/docker-helper/admin.token 2>/dev/null || true)"
  [ -n "$ADMIN_TOKEN" ] || fail "the admin token file is missing"
  if [ -n "${DOCKER_HELPER_SESSION_TOKEN:-}" ]; then return 0; fi
  mkdir -p "$WS"
  chown -R "$PRINCIPAL:$PRINCIPAL" "$WS"
  docker-helper principal show "$PRINCIPAL" >/dev/null 2>&1 \
    || docker-helper principal create --no-credential "$PRINCIPAL" >/dev/null 2>&1 \
    || fail "the principal could not be provisioned"
  docker-helper principal allowed-root add "$PRINCIPAL" "$PRINCIPAL_HOME" >/dev/null 2>&1 || true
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
  [ -n "$SESS_TOKEN" ] || { ev session-refusal "$STACKCLASS"; rm -f "$RESP"; fail "session creation failed (HTTP $STACKCLASS; body withheld)"; }
  rm -f "$RESP"
  export DOCKER_HELPER_SESSION_TOKEN="$SESS_TOKEN"
  ev session-created "yes (per-attempt; recorded token-free)"
  for SP in 1 2 3; do
    if docker-helper pull alpine:3.24 > "$EVIDENCE_DIR/session-pull.log" 2>&1; then SP=0; break; fi
    [ "$SP" = 3 ] || sleep $((SP * 10))
  done
  if [ "$SP" != 0 ] && ! docker-helper pull alpine:3.24 > "$EVIDENCE_DIR/session-pull.log" 2>&1; then
    tail -6 "$EVIDENCE_DIR/session-pull.log"
    echo 'R7-F12-REGISTRY-UNREACHABLE: the image prewarm pull failed after bounded retries'
    fail "image prewarm pull failed"
  fi
}
# ---- fixtures, builds and image verification ----
write_fixture() {
  local dir="$1" kind="$2" stamp="$3" arm="$4"
  mkdir -p "$dir"
  case "$kind" in
    p14mut)
      printf 'FROM alpine:3.24\nRUN sleep 2 && mkdir /p14 && sleep 2 && echo p14-marker-%s > /p14/marker.txt && cat /p14/marker.txt && sleep 2\nRUN sha256sum /bin/busybox\n' "$stamp" > "$dir/Dockerfile"
      ;;
    f12canon)
      cat > "$dir/Dockerfile" <<'CANONEOF'
FROM alpine:3.24
RUN apk add --no-cache curl ca-certificates
USER 65534:65534
CANONEOF
      ;;
    udpprobe)
      cp "$STATE_DIR/f12p17b-probe-bin" "$dir/f12p17b-probe"
      local hp="${P17B_ALLOWED_PORT:-80}" bi="${P17B_BRIDGE_IP:-10.0.2.2}"
      {
        echo 'FROM alpine:3.24'
        echo 'RUN apk add --no-cache curl ca-certificates'
        echo 'COPY f12p17b-probe /f12p17b-probe'
        echo 'RUN echo P17B-UDP-BEGIN'
        echo 'RUN /f12p17b-probe local-addrs'
        echo 'RUN /f12p17b-probe udp-bind 0.0.0.0 0'
        echo 'RUN /f12p17b-probe udp-bind 127.0.0.1 0'
        echo 'RUN /f12p17b-probe udp-bind 0.0.0.0 40000'
        echo 'RUN /f12p17b-probe udp-bind 127.0.0.1 40000'
        echo 'RUN /f12p17b-probe udp-bind 0.0.0.0 53 || true'
        echo 'RUN /f12p17b-probe udp-bind 0.0.0.0 1023 || true'
        echo 'RUN /f12p17b-probe udp-bind 0.0.0.0 18081 || true'
        echo 'RUN /f12p17b-probe udp-bind 192.0.2.10 40004 || true'
        echo 'RUN /f12p17b-probe udp-bind-first 40001 || true'
        echo 'RUN /f12p17b-probe udp-self 127.0.0.1 40002 P17B-SELF-TOKEN 0'
        echo 'RUN /f12p17b-probe tcp-getopt || true'
        echo "RUN /f12p17b-probe udp-connect $bi 40005 P17B-UDP-CONNECT || true"
        echo "RUN /f12p17b-probe udp-send $bi 40005 P17B-UDP-EGRESS || true"
        echo "RUN (out=\$(wget -T 4 -q -O- http://$bi:$hp/observer.txt 2>&1); echo ALLOWED-RC=\$?; printf '%s\\n' \"\$out\" | head -2) || true"
        echo 'RUN /f12p17b-probe tcp-listen 0.0.0.0 40003 || true'
        echo 'RUN echo P17B-PROC-UDP; cat /proc/net/udp; echo P17B-PROC-ROUTE; cat /proc/net/route; echo P17B-RESOLV; cat /etc/resolv.conf'
        echo 'RUN echo P17B-UDP-END'
        echo 'USER 65534:65534'
      } > "$dir/Dockerfile"
      ;;
    isoprobe)
      cp "$STATE_DIR/f12p17b-probe-bin" "$dir/f12p17b-probe"
      local lp="${P17B_LOOP_PORT:?}" bp="${P17B_BRIDGE_PORT:?}" bi="${P17B_BRIDGE_IP:?}" up="${P17B_UDP_PORT:-80}"
      {
        echo 'FROM alpine:3.24'
        echo 'COPY f12p17b-probe /f12p17b-probe'
        echo 'RUN echo P17B-ISO-BEGIN'
        echo "RUN (out=\$(wget -T 4 -q -O- http://127.0.0.1:$lp/observer.txt 2>&1); echo LOOP-RC=\$?; printf '%s\\n' \"\$out\" | head -2) || true"
        echo "RUN (out=\$(wget -T 4 -q -O- http://10.0.2.2:$lp/observer.txt 2>&1); echo GATEWAY-RC=\$?; printf '%s\\n' \"\$out\" | head -2) || true"
        echo "RUN (out=\$(wget -T 4 -q -O- http://$bi:$bp/observer.txt 2>&1); echo BRIDGE-RC=\$?; printf '%s\\n' \"\$out\" | head -2) || true"
        echo "RUN (out=\$(wget -T 4 -q -O- http://$bi:18081/observer.txt 2>&1); echo UNRESERVED-RC=\$?; printf '%s\\n' \"\$out\" | head -2) || true"
        echo "RUN (out=\$(wget -T 4 -q -O- http://10.0.2.2:18081/observer.txt 2>&1); echo UNRESERVED-GW-RC=\$?; printf '%s\\n' \"\$out\" | head -2) || true"
        echo "RUN (out=\$(wget -T 4 -q -O- http://127.0.0.1:52375/health 2>&1); echo MGMT-RC=\$?; printf '%s\\n' \"\$out\" | head -2) || true"
        echo "RUN (out=\$(wget -T 4 -q -O- http://10.0.2.2:52375/health 2>&1); echo MGMT-GW-RC=\$?; printf '%s\\n' \"\$out\" | head -2) || true"
        echo "RUN (out=\$(wget -T 4 -q -O- http://$bi:52375/health 2>&1); echo MGMT-BRIDGE-RC=\$?; printf '%s\\n' \"\$out\" | head -2) || true"
        echo "RUN (out=\$(cat /run/docker-helper/docker-helper.sock 2>&1); echo SOCK-RC=\$?; printf '%s\\n' \"\$out\" | head -1) || true"
        echo "RUN /f12p17b-probe udp-send $bi $up P17B-ISO-UDP-EGRESS || true"
        echo 'RUN echo P17B-ISO-END'
        echo 'USER 65534:65534'
      } > "$dir/Dockerfile"
      ;;
    udppair)
      cp "$STATE_DIR/f12p17b-probe-bin" "$dir/f12p17b-probe"
      local tok="${P17B_PAIR_TOKEN:?}" hold="${P17B_PAIR_HOLD:-5}" nspid="${P17B_NS_PID:-}" port="${P17B_PAIR_PORT:-40100}"
      {
        echo 'FROM alpine:3.24'
        echo 'COPY f12p17b-probe /f12p17b-probe'
        echo "RUN echo PAIR-BEGIN-$tok"
        echo "RUN /f12p17b-probe udp-self 127.0.0.1 $port $tok $hold"
        if [ -n "$nspid" ]; then echo "RUN /f12p17b-probe ns-entry $nspid || true"; fi
        echo "RUN echo PAIR-END-$tok"
        echo 'USER 65534:65534'
      } > "$dir/Dockerfile"
      ;;
    udpinbound)
      cp "$STATE_DIR/f12p17b-probe-bin" "$dir/f12p17b-probe"
      cat > "$dir/Dockerfile" <<'INEOF'
FROM alpine:3.24
COPY f12p17b-probe /f12p17b-probe
RUN echo P17B-INBOUND-BEGIN
RUN /f12p17b-probe local-addrs || true
RUN /f12p17b-probe udp-listen 0.0.0.0 40006 8 || true
RUN echo P17B-INBOUND-END
USER 65534:65534
INEOF
      ;;
    none) ;;
    *) fail "unknown fixture kind $kind" ;;
  esac
  ev "$arm-fixture" "kind=$kind stamp=$stamp"
}
build_arm() {
  local ARM="$1" FIXTURE="${2:-none}"
  local ctx="$WS/ctx-$ARM" STAMP OUT RC start
  STAMP="$(date +%s%N)"
  start="$(date +%s)"
  date +%s > "$EVIDENCE_DIR/$ARM.t0"
  {
    local i=0 p KC CUR PD
    while [ "$SECONDS" -lt "$((start + 900))" ]; do
      i=$((i+1))
      for PD in /proc/[0-9]*; do
        p="${PD#/proc/}"
        CUR="$(cat "$PD/attr/current" 2>/dev/null || true)"
        KC="$(cat "$PD/attr/keycreate" 2>/dev/null || true)"
        case "$CUR$KC" in *"$WL_DOMAIN"*) : ;; *) continue ;; esac
        printf 't=%s pid=%s exe=%s current=%s keycreate=%s\n' \
          "$(date +%H:%M:%S)" "$p" "$(readlink "$PD/exe" 2>/dev/null || true)" "$CUR" "$KC"
      done
      if [ $((i % 10)) = 1 ]; then
        printf 'slirp=%s\n' "$(ps -eo args 2>/dev/null | grep -a '[s]lirp4netns' | head -1 || true)"
        printf 'rootlesskit=%s\n' "$(ps -eo args 2>/dev/null | grep -a '[r]ootlesskit' | head -1 || true)"
      fi
      sleep 0.2
    done
  } > "$EVIDENCE_DIR/$ARM-subject-sampler.txt" 2>/dev/null &
  local SAMPID=$!
  set +e
  write_fixture "$ctx" "$FIXTURE" "$STAMP" "$ARM"
  local IMAGE_TAG="f12p17b-${ARM,,}-${STAMP}:1"
  printf '%s\n' "$IMAGE_TAG" > "$EVIDENCE_DIR/$ARM.image"
  chown -R "$PRINCIPAL:$PRINCIPAL" "$WS"
  OUT="$(docker-helper build "$ctx" --dockerfile Dockerfile --image "$IMAGE_TAG" 2>&1)"
  RC=$?
  date +%s > "$EVIDENCE_DIR/$ARM.tend"
  printf 'rc=%d\n' "$RC" > "$EVIDENCE_DIR/$ARM.rc"
  printf '%s\n' "$OUT" > "$EVIDENCE_DIR/$ARM.raw"
  if [ "$RC" != 0 ] && grep -aq 'failed to resolve source metadata for docker.io/' "$EVIDENCE_DIR/$ARM.raw" 2>/dev/null; then
    local RT
    for RT in 1 2; do
      sleep $((RT * 15)) || true
      OUT="$(docker-helper build "$ctx" --dockerfile Dockerfile --image "$IMAGE_TAG" 2>&1)"
      RC=$?
      printf 'rc=%d\n' "$RC" > "$EVIDENCE_DIR/$ARM.rc"
      printf '== registry-transient retry %d ==\n%s\n' "$RT" "$OUT" >> "$EVIDENCE_DIR/$ARM.raw"
      [ "$RC" = 0 ] && break
    done
    date +%s > "$EVIDENCE_DIR/$ARM.tend"
  fi
  if [ "$RC" != 0 ]; then
    { journalctl -n 180 -u "$BUILDER_UNIT" --no-pager 2>/dev/null | tail -80; } \
      | sed -e 's/dht_[A-Za-z0-9]*/[REDACTED]/g' > "$EVIDENCE_DIR/$ARM-builder-journal.txt" || true
    { journalctl -n 100 -u "$MAIN_UNIT" --no-pager 2>/dev/null | tail -50; } \
      | sed -e 's/dht_[A-Za-z0-9]*/[REDACTED]/g' > "$EVIDENCE_DIR/$ARM-daemon-journal.txt" || true
    { dmesg 2>/dev/null | grep -aiE 'avc|denied' | tail -60; } \
      | sed -e 's/dht_[A-Za-z0-9]*/[REDACTED]/g' > "$EVIDENCE_DIR/$ARM-kernel-ring.txt" || true
  fi
  set -e
  kill "$SAMPID" 2>/dev/null || true
  wait "$SAMPID" 2>/dev/null || true
  sleep 1
  extract_since /var/log/audit/audit.log "$((start - 2))" "$EVIDENCE_DIR/$ARM-audit-window.txt"
  { echo "== $ARM BUILD rc=$RC =="; cat "$EVIDENCE_DIR/$ARM.raw" 2>/dev/null || true; } > "$EVIDENCE_DIR/$ARM.log"
}
p17b_verify_canonical_image() {
  local ARM="$1" IMG="$2"
  local EX="/tmp/f12p17b-verify-$ARM"
  rm -rf "$EX"; mkdir -p "$EX"
  docker image inspect "$IMG" > "$EVIDENCE_DIR/$1-inspect.json" 2>"$EVIDENCE_DIR/$1-inspect.err" \
    || { ev "$1-img-verify" "docker image inspect failed"; return 1; }
  docker save "$IMG" -o "$EX/image.tar" 2>"$EVIDENCE_DIR/$1-save.err" \
    || { ev "$1-img-verify" "docker save failed"; return 1; }
  tar -xf "$EX/image.tar" -C "$EX" 2>/dev/null || true
  cp "$EX/manifest.json" "$EVIDENCE_DIR/$1-export-manifest.json" 2>/dev/null || true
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
  layer_stream() {
    if [ "$(head -c2 "$1" 2>/dev/null | od -An -tx1 | tr -d ' \n')" = "1f8b" ]; then
      gzip -dc "$1" 2>/dev/null
    else
      cat "$1" 2>/dev/null
    fi
  }
  cat > "$STATE_DIR/p17b-tar-scan.py" <<'PYSCAN'
import sys, tarfile
badx = 0; otherx = 0; entries = 0
try:
    with tarfile.open(fileobj=sys.stdin.buffer, mode='r|') as tf:
        for m in tf:
            entries += 1
            for k in (m.pax_headers or {}):
                kl = k.lower()
                if 'security.selinux' in kl: badx += 1
                elif 'xattr' in kl: otherx += 1
except Exception:
    print('SCANFAIL 1 1')
    sys.exit(0)
print('%d %d entries=%d' % (badx, otherx, entries))
PYSCAN
  local CURL=0 CERTS=0 BADX=0 BADPATH=0 foundcurl=""
  while read -r l; do
    [ -n "$l" ] || continue
    local f="$EX/$l"; [ -f "$f" ] || continue
    local TLIST NCURL NCERTS SCANOUT SCANBAD
    TLIST="$( { layer_stream "$f" | tar -tf - 2>/dev/null || true; } )"
    if [ -z "$foundcurl" ]; then
      NCURL="$(printf '%s\n' "$TLIST" | { grep -acE '^usr/bin/curl$' || true; })"
      if [ "${NCURL:-0}" != 0 ]; then CURL=1; foundcurl="$f"; fi
    fi
    if [ "$CERTS" = 0 ]; then
      NCERTS="$(printf '%s\n' "$TLIST" | { grep -acE '^etc/ssl/certs/' || true; })"
      if [ "${NCERTS:-0}" != 0 ]; then CERTS=1; fi
    fi
    SCANOUT="$( { layer_stream "$f" | python3 "$STATE_DIR/p17b-tar-scan.py" 2>/dev/null; } || echo 'SCANFAIL 1 1')"
    case "$SCANOUT" in
      SCANFAIL*) BADX=$((BADX+1)) ;;
      *) SCANBAD="$(printf '%s' "$SCANOUT" | awk '{print $1}')"
         case "${SCANBAD:-0}" in ''|*[!0-9]*) BADX=$((BADX+1));; *) [ "$SCANBAD" = 0 ] || BADX=$((BADX+1));; esac ;;
    esac
  done < "$EVIDENCE_DIR/$1-layer-list.txt"
  local BADPATH_HIT
  BADPATH_HIT="$( { grep -arIl 'docker-helper' "$EX" --exclude='*.tar' 2>/dev/null || true; } | head -1)"
  [ -z "$BADPATH_HIT" ] || BADPATH=1
  local USERCFG
  USERCFG="$(python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));i=d[0] if isinstance(d,list) else d;print(i.get("Config",{}).get("User",""))' "$EVIDENCE_DIR/$1-inspect.json" 2>/dev/null || true)"
  {
    echo "image=$IMG"
    echo "config-user=$USERCFG (expect 65534:65534)"
    echo "curl-present-in-layers=$CURL (expect 1)"
    echo "ca-certificates-present-in-layers=$CERTS (expect 1)"
    echo "selinux-xattr-records=$BADX (expect 0)"
    echo "trusted-metadata-paths=$BADPATH (expect 0)"
  } > "$EVIDENCE_DIR/$1-img-verify.txt"
  cat "$EVIDENCE_DIR/$1-img-verify.txt"
  [ "$CURL" = 1 ] && [ "$CERTS" = 1 ] && [ "$BADX" = 0 ] && [ "$BADPATH" = 0 ]
}
p17b_denial_inventory() {
  {
    echo '== workload-subject AVC records (complete lines) =='
    { grep -a 'avc:  denied' "$1" 2>/dev/null || true; } | { grep -a "scontext=system_u:system_r:$WL_DOMAIN" || true; }
    echo '== workload-target AVC records (complete lines) =='
    { grep -a 'avc:  denied' "$1" 2>/dev/null || true; } | { grep -a "tcontext=system_u:system_r:$WL_DOMAIN" || true; }
  } > "$2"
}
p17b_row_denied() {
  local file="$1" i="$2" cls="${P17B_ROW_CLASSES[$2]}" perm="${P17B_ROW_PERMS[$2]}" tgt="${P17B_ROW_TARGETS[$2]}" tctx
  if [ "$tgt" = self ]; then
    tctx="tcontext=system_u:system_r:$WL_DOMAIN:"
  else
    tctx="tcontext=system_u:object_r:$tgt:"
  fi
  { grep -a 'avc:  denied' "$file" 2>/dev/null || true; } \
    | { grep -a "scontext=system_u:system_r:$WL_DOMAIN" || true; } \
    | { grep -a "tclass=$cls" || true; } \
    | { grep -aF "$tctx" || true; } \
    | { grep -aE "denied.*[[:space:]{]${perm}[[:space:]}]" || true; } | grep -aq .
}
ev() {
  if [ -n "${EVIDENCE_DIR:-}" ] && [ -d "${EVIDENCE_DIR:-}" ]; then
    printf '%s=%s\n' "$1" "$2" >> "$EVIDENCE_DIR/expectations.txt"
  fi
}

phase_p0() {
  done_phase p0 && { say 'P0: already complete'; return 0; }
  ledger_purge_phase p0
  say 'P0: strict identity, authorization selftest, pure-store baseline, inventory'
  ev p0.guest-script-sha "$(sha256sum "$0" 2>/dev/null | awk '{print $1}')"
  cp "$0" "$EVIDENCE_DIR/f12p17b-guest-executed.sh"
  [ -n "$PRINCIPAL" ] && [ "$PRINCIPAL" != root ] || fail "cannot derive the non-root principal"
  [ -n "$PRINCIPAL_HOME" ] && [ -d "$PRINCIPAL_HOME" ] || fail "principal home not found"
  [ "$(sha256sum "$RPM" | awk '{print $1}')" = "$R7_ARTIFACT_SHA256" ] \
    || conflict "candidate RPM sha mismatch against the dispatch artifact"
  getenforce 2>/dev/null | grep -qx Enforcing || fail "enforcing SELinux is required"
  ev p0.enforcing-at-entry "$(getenforce 2>/dev/null || true)"
  if command -v auditctl >/dev/null 2>&1; then
    AUDIT_B0="$( { auditctl -s 2>/dev/null || true; } | grep -aoE 'backlog_limit [0-9]+' | awk '{print $2}' | head -1)"
    auditctl -b 32768 >/dev/null 2>&1 || auditctl -b 16384 >/dev/null 2>&1 || true
    AUDIT_B1="$( { auditctl -s 2>/dev/null || true; } | grep -aoE 'backlog_limit [0-9]+' | awk '{print $2}' | head -1)"
    ev p0.audit-backlog "before=${AUDIT_B0:-unknown} after=${AUDIT_B1:-unknown}"
  fi
  p17b_authorization_selftest > "$EVIDENCE_DIR/p0-authorization-selftest.txt"
  grep -qx 'AUTHORIZATION-SELFTEST=PASS' "$EVIDENCE_DIR/p0-authorization-selftest.txt" \
    || conflict "authorization selftest did not pass"
  ev p0.authorization-selftest PASS
  expect_eq 'p0.authorization-selftest' 'PASS' 'PASS'
  # The reference manifest records the provisioned product state (the two
  # product modules, the shipped .pp, the wrapper and the pinned runtime).
  # Install the exact candidate and initialize the host before comparing the
  # live environment, without any restoration path.
  if ! rpm -q docker-helper >/dev/null 2>&1; then
    zypper --non-interactive install -y --allow-unsigned-rpm "$RPM" \
      > "$EVIDENCE_DIR/p0-provision-rpm.log" 2>&1 \
      || { tail -20 "$EVIDENCE_DIR/p0-provision-rpm.log"; fail "candidate provisioning install failed"; }
    local INIT_OUT="$STATE_DIR/init.out"
    /usr/bin/docker-helper init --allowed-root "$PRINCIPAL_HOME" \
      > "$INIT_OUT" 2>&1 \
      || { sed -e 's/dht_[A-Za-z0-9]*/[REDACTED]/g' "$INIT_OUT" | tail -8; rm -f "$INIT_OUT"; \
           fail "docker-helper init failed"; }
    rm -f "$INIT_OUT"
    ev p0.init "success (admin token withheld from the evidence set)"
  fi
  p17b_strict_identity_gate
  local NEED_TOOLS=0 tc
  for tc in seinfo sesearch semanage gcc python3 ss; do
    command -v "$tc" >/dev/null 2>&1 || NEED_TOOLS=1
  done
  [ -e /usr/lib64/libc.a ] || [ -e /usr/lib/libc.a ] || NEED_TOOLS=1
  if [ "$NEED_TOOLS" = 1 ]; then
    zypper --non-interactive install -y setools-console policycoreutils-python-utils audit gcc glibc-devel-static python3 iproute2 \
      > "$EVIDENCE_DIR/p0-tools-install.log" 2>&1 || true
  fi
  command -v sesearch >/dev/null 2>&1 || fail "sesearch is required"
  command -v semanage >/dev/null 2>&1 || fail "semanage is required"
  command -v gcc >/dev/null 2>&1 || fail "gcc is required for the static syscall probe"
  [ "$(sha256sum "$SHIP_PP" | awk '{print $1}')" = "$F12P17B_EXPECTED_PP_SHA256" ] \
    || conflict "installed docker_helper.pp does not match the dispatch digest"
  [ "$(sha256sum "$SHIP_PP" | awk '{print $1}')" = "$P17B_PP_SHA" ] \
    || conflict "installed docker_helper.pp does not match the accepted 20261219 anchor"
  ev p0.pp-digest "matched $F12P17B_EXPECTED_PP_SHA256"
  ensure_services_active
  semodule -l 2>/dev/null | grep -aq '^docker_helper$' || fail "product module not loaded"
  semodule -l 2>/dev/null | grep -aq "^$CONSTRAINT_MODULE" || fail "shipped FIFO constraint module not loaded"
  [ -z "$(diag_modules_present)" ] || conflict "diagnostic module present at p0: $(diag_modules_present | tr '\n' ' ')"
  ev p0.pure-store-listing "$(semodule -l 2>/dev/null | sort | tr '\n' ';')"
  printf '%s\n' "$(policy_sha)" > "$STATE_DIR/policy-sha-base"
  ev p0.policy-sha-base "$(cat "$STATE_DIR/policy-sha-base")"
  [ "$(cat "$STATE_DIR/policy-sha-base")" = "$P17B_POLICY_SHA" ] \
    || conflict "pure loaded policy sha does not match the accepted 20261219 anchor"
  { seinfo -a mcs_constrained_type -x "$POLICYPATH" 2>/dev/null || true; } \
    | sed 's/^[[:space:]]*//' | { grep -aE '_t$' || true; } | sort \
    > "$STATE_DIR/p0-members-attribute-sorted.txt"
  cp "$STATE_DIR/p0-members-attribute-sorted.txt" "$EVIDENCE_DIR/p0-members-attribute-sorted.txt"
  p17b_write_full13 "$STATE_DIR/full13.cil"
  p17b_validate_exact "$STATE_DIR/full13.cil"
  cp "$STATE_DIR/full13.cil" "$EVIDENCE_DIR/authorized-exact-net13.cil"
  local PURE_SOCK PURE_FORBID
  PURE_SOCK="$({ sesearch --allow -s "$WL_DOMAIN" -c udp_socket,tcp_socket "$POLICYPATH" 2>/dev/null || true; } | { grep -acE '^allow ' || true; })"
  PURE_FORBID="$({ sesearch --allow -s "$WL_DOMAIN" -c udp_socket,tcp_socket "$POLICYPATH" 2>/dev/null || true; } \
    | { grep -acE 'listen|accept|name_bind|node_bind|bind' || true; })"
  ev p0.pure-store-workload-socket-rows "$PURE_SOCK"
  ev p0.pure-store-workload-forbidden-socket-rows "$PURE_FORBID"
  expect_eq 'p0.pure-store-no-workload-socket-authority' '0' "$PURE_SOCK"
  expect_eq 'p0.pure-store-no-forbidden-socket-authority' '0' "$PURE_FORBID"
  seinfo --constrain fifo_file "$POLICYPATH" 2>/dev/null \
    | sed 's/^[[:space:]]*//' > "$EVIDENCE_DIR/p0-fifo-constraints.txt" || true
  grep -Fxq "$CONSTRAINT_STATEMENT" "$EVIDENCE_DIR/p0-fifo-constraints.txt" \
    || conflict "canonical FIFO constraint statement is not loaded"
  ev p0.fifo-constraint canonical
  { semanage port -l 2>/dev/null || true; } > "$EVIDENCE_DIR/p0-loaded-port-inventory.txt"
  p17b_http_tcp_ports > "$EVIDENCE_DIR/p0-http-tcp-ports.txt"
  local HTTPN; HTTPN="$(grep -acE '^[0-9]+$' "$EVIDENCE_DIR/p0-http-tcp-ports.txt" || true)"
  ev p0.http-port-type-count "$HTTPN"
  expect_match 'port.http-port-type-tcp-ports-present' "$HTTPN"
  p17b_compile_probe
  cp "$EVIDENCE_DIR/probe-bin.sha256" "$EVIDENCE_DIR/p0-probe-bin.sha256"
  ev p0.probe-bin-sha "$(awk '{print $1}' "$EVIDENCE_DIR/probe-bin.sha256")"
  ev p0.tools "sesearch semanage gcc python3 ip"
  ensure_session
  build_arm p0-pure-store-refusal f12canon
  expect_eq 'p0.pure-store-build-refused' 'nonzero' "$([ "$(arm_rc p0-pure-store-refusal)" != 0 ] && echo nonzero || echo zero)"
  local PURERAW="$EVIDENCE_DIR/p0-pure-store-refusal.raw"
  local PUREGATE=no
  if grep -aqF "$GATEMSG_CTX" "$PURERAW" \
    || grep -aqF 'the loaded policy rejects the composed workload context' "$PURERAW"; then
    PUREGATE=ctx
  fi
  ev p0.pure-store-refusal-gate "$PUREGATE"
  expect_eq 'p0.pure-store-refusal-exact-context-gate' 'ctx' "$PUREGATE"
  [ "$PUREGATE" = ctx ] || fail "pure-store canonical build refusal was not the exact context gate"
  ev p0.completed yes
  mark p0
  say 'P0: PASS'
}
p17b_target_type() { [ "$1" = self ] && printf '%s\n' "$WL_DOMAIN" || printf '%s\n' "$1"; }
p17b_se_row_count() { # args passed to sesearch beyond --allow; prints allow row count
  { sesearch --allow "$@" "$POLICYPATH" 2>/dev/null || true; } | { grep -acE '^allow ' || true; }
}
p17b_verify_net_inventory() {
  local tag="$1" filter="${2:-}" i ok bad=0
  : > "$EVIDENCE_DIR/$tag-net-inventory-check.txt"
  for i in "${!P17B_ROWS[@]}"; do
    local cls="${P17B_ROW_CLASSES[$i]}" perm="${P17B_ROW_PERMS[$i]}" tgt="${P17B_ROW_TARGETS[$i]}"
    local n want=nonzero
    if [ -n "$filter" ] && ! grep -qxF -- "${P17B_ROWS[$i]}" "$filter"; then want=zero; fi
    tgt="$(p17b_target_type "$tgt")"
    n="$(p17b_se_row_count -s "$WL_DOMAIN" -t "$tgt" -c "$cls" -p "$perm")"
    printf '%s %s %s %s rows=%s want=%s\n' "${P17B_ROW_IDS[$i]}" "$tgt" "$cls" "$perm" "$n" "$want" >> "$EVIDENCE_DIR/$tag-net-inventory-check.txt"
    if [ "$want" = zero ]; then [ "$n" = 0 ] || bad=$((bad+1)); else [ "$n" != 0 ] || bad=$((bad+1)); fi
  done
  local forb
  for forb in listen accept name_bind setopt; do
    local a b
    a="$(p17b_se_row_count -s "$WL_DOMAIN" -c udp_socket,tcp_socket -p "$forb")"
    b="$(p17b_se_row_count -s "$WL_DOMAIN" -c unix_stream_socket,unix_dgram_socket,rawip_socket,packet_socket,netlink_socket)"
    printf 'forbidden-perm %s rows=%s other-classes=%s\n' "$forb" "$a" "$b" >> "$EVIDENCE_DIR/$tag-net-inventory-check.txt"
    [ "$a" = 0 ] || bad=$((bad+1))
    [ "$b" = 0 ] || bad=$((bad+1))
  done
  local tb nb
  tb="$(p17b_se_row_count -s "$WL_DOMAIN" -t "$WL_DOMAIN" -c tcp_socket -p bind)"
  nb="$(p17b_se_row_count -s "$WL_DOMAIN" -c unix_stream_socket,unix_dgram_socket,rawip_socket,packet_socket,netlink_socket)"
  printf 'tcp-bind rows=%s other-socket-classes=%s\n' "$tb" "$nb" >> "$EVIDENCE_DIR/$tag-net-inventory-check.txt"
  [ "$tb" = 0 ] || bad=$((bad+1))
  [ "$nb" = 0 ] || bad=$((bad+1))
  local ntn
  ntn="$(p17b_se_row_count -s "$WL_DOMAIN" -c udp_socket -p node_bind)"
  printf 'node_bind-nonself-only rows=%s\n' "$ntn" >> "$EVIDENCE_DIR/$tag-net-inventory-check.txt"
  cat "$EVIDENCE_DIR/$tag-net-inventory-check.txt"
  expect_eq "$tag.net13-rows-all-effective" '0' "$bad"
  return 0
}

phase_s1() {
  done_phase s1 && { say 'S1: already complete'; return 0; }
  ledger_purge_phase s1
  say 'S1: R3 + exact13 composition, filesystem invariants, transition, FIFO gate'
  ensure_session
  diag_phase_normalize s1
  local SHA_BASE; SHA_BASE="$(cat "$STATE_DIR/policy-sha-base")"
  if ! p17b_module_listed "$CONSTRAINT_MODULE"; then
    semodule -X 400 -i "$CONSTRAINT_CIL" > "$EVIDENCE_DIR/s1-reentry-constraint-restore.log" 2>&1 \
      || fail "s1: re-entry FIFO constraint restore failed"
    CONSTRAINT_MISSING=0
    [ "$(policy_sha)" = "$SHA_BASE" ] \
      || conflict "s1: re-entry constraint restore did not return the p0 base policy sha"
  fi
  load_accepted_r3_composition
  p17b_load_full13
  local COMP_SHA; COMP_SHA="$(policy_sha)"
  ev s1.composition-policy-sha "$COMP_SHA"
  { semodule -l 2>/dev/null | grep -aE 'diag|f12p|mnb' | sort; } > "$EVIDENCE_DIR/s1-module-listing.txt"
  expect_eq 's1.net13-module-loaded' ok "$(module_loaded "$M_WLNET" && echo ok || echo missing)"
  p17b_verify_net_inventory s1

  local WSNAP WEXEC WSEC WCONT WROW_TEXT
  WSNAP="$(p17b_se_row_count -s "$WL_DOMAIN" -t "$SNAPROOT_T")"
  WEXEC="$({ sesearch --allow -s "$WL_DOMAIN" -t "$TRUSTED_T" "$POLICYPATH" 2>/dev/null || true; } \
    | { grep -acE 'entrypoint|execute|execute_no_trans|map' || true; })"
  WSEC="$(p17b_se_row_count -s "$WL_DOMAIN" -t security_t)"
  WCONT="$(p17b_se_row_count -s "$WL_DOMAIN" -t "$SNAP_T")"
  WROW_TEXT="$( { sesearch --allow -s "$WL_DOMAIN" -t "$TRUSTED_T" "$POLICYPATH" 2>/dev/null || true; } \
    | { grep -aE '^allow ' || true; } | tr '\n' ' ')"
  expect_eq 's1.no-workload-rows-toward-snaproot' '0' "$WSNAP"
  expect_eq 's1.no-workload-exec-family-toward-trusted' '0' "$WEXEC"
  expect_eq 's1.no-workload-securityt-authority' '0' "$WSEC"
  expect_eq 's1.content-plane-whitelist-five-rows' '5' "$WCONT"
  expect_eq 's1.minimized-trusted-row-open-read-only' ok \
    "$(case "$WROW_TEXT" in *':file '*open*read*) echo ok ;; *) echo "measured=$WROW_TEXT" ;; esac)"
  expect_eq 's1.no-dir-or-lnk-toward-trusted' '0' \
    "$({ sesearch --allow -s "$WL_DOMAIN" -t "$TRUSTED_T" "$POLICYPATH" 2>/dev/null || true; } \
       | { grep -acE ':dir |:lnk_file ' || true; })"
  expect_eq 's1.buildkitd-snap-execute-exactly-one' '1' \
    "$({ sesearch --allow -s docker_helper_buildkitd_t -t "$SNAP_T" -c file "$POLICYPATH" 2>/dev/null || true; } \
       | { grep -acE '^allow .*execute' || true; })"
  expect_eq 's1.workload-transition-present' '1' \
    "$(p17b_se_row_count -s docker_helper_buildkitd_t -t "$WL_DOMAIN" -c process -p transition)"
  expect_eq 's1.fifo-constraint-present' canonical \
    "$( { seinfo --constrain fifo_file "$POLICYPATH" 2>/dev/null || true; } | sed 's/^[[:space:]]*//' \
         | { grep -Fx "$CONSTRAINT_STATEMENT" || true; } | grep -aq . && echo canonical || echo missing )"

  say 'S1: transition/category and capability sampling with p14mut'
  p17b_cap_sampler_start
  build_arm s1-p14mut p14mut
  local S1RC; S1RC="$(arm_rc s1-p14mut)"
  expect_eq 's1.p14mut-build-rc' '0' "$S1RC"
  local TRANSCUR TRANSKEY TRANSOK=no
  TRANSCUR="$( { grep -a "$WL_DOMAIN": "$EVIDENCE_DIR/s1-p14mut-subject-sampler.txt" 2>/dev/null || true; } | head -1)"
  TRANSKEY="$( { grep -a "keycreate=.*$WL_DOMAIN" "$EVIDENCE_DIR/s1-p14mut-subject-sampler.txt" 2>/dev/null || true; } | head -1)"
  case "$TRANSCUR" in *"current=system_u:system_r:$WL_DOMAIN:s0:c"*) TRANSOK=yes ;; esac
  ev s1.transition-subject-sample "${TRANSCUR:-absent}"
  ev s1.keycreate-subject-sample "${TRANSKEY:-absent}"
  expect_eq 's1.workload-transition-and-category-observed' yes "$TRANSOK"
  p17b_denial_inventory "$EVIDENCE_DIR/s1-p14mut-audit-window.txt" "$EVIDENCE_DIR/s1-p14mut-denials.txt"
  local CAPLINES CAPRK
  CAPLINES="$( { grep -ac 'cmd=.*rootlesskit' "$EVIDENCE_DIR/p17b-capability-observations.txt" 2>/dev/null || true; } )"
  CAPRK="$( { grep -a 'cmd=.*rootlesskit' "$EVIDENCE_DIR/p17b-capability-observations.txt" 2>/dev/null || true; } | head -1)"
  ev s1.capability-rootlesskit-observations "$CAPLINES"
  ev s1.capability-rootlesskit-first "${CAPRK:-absent}"
  expect_match 's1.rootlesskit-capability-observed' "$CAPLINES"
  { echo '== rootlesskit and slirp process observations =='; cat "$EVIDENCE_DIR/p17b-capability-observations.txt" 2>/dev/null || true; } \
    > "$EVIDENCE_DIR/s1-rootlesskit-capability-evidence.txt"
  p17b_stop_pollers
  { echo 's1 pet transition evidence'; } > /dev/null

  say 'S1: FIFO constraint removal and restoration gate'
  local PREGATE_SHA; PREGATE_SHA="$(policy_sha)"
  semodule -X 400 -r "$CONSTRAINT_MODULE" > "$EVIDENCE_DIR/s1-fifo-remove.log" 2>&1 \
    || fail "failed to remove the FIFO constraint module for the gate test"
  CONSTRAINT_MISSING=1
  sleep 1
  ! semodule -l 2>/dev/null | grep -aq "^$CONSTRAINT_MODULE" || fail "constraint remained listed after removal"
  local F1_SHA; F1_SHA="$(policy_sha)"
  ev s1.fifo-gate-policy-sha "$F1_SHA"
  build_arm s1-fifo-gate f12canon
  local FIFOGATE=no
  if grep -aqF "$GATEMSG_FIFO" "$EVIDENCE_DIR/s1-fifo-gate.raw" \
    && grep -aqF "$GATEMSG_MISSING" "$EVIDENCE_DIR/s1-fifo-gate.raw"; then
    FIFOGATE=fifo-and-missing
  elif grep -aqF "$GATEMSG_FIFO" "$EVIDENCE_DIR/s1-fifo-gate.raw"; then
    FIFOGATE=fifo-only
  elif grep -aqF "$GATEMSG_MISSING" "$EVIDENCE_DIR/s1-fifo-gate.raw"; then
    FIFOGATE=missing-only
  fi
  ev s1.fifo-gate-class "$FIFOGATE"
  expect_eq 's1.fifo-gate-refusal-class' 'fifo-and-missing' "$FIFOGATE"
  expect_eq 's1.fifo-missing-build-refused' nonzero "$([ "$(arm_rc s1-fifo-gate)" != 0 ] && echo nonzero || echo zero)"
  [ "$FIFOGATE" = fifo-and-missing ] || fail "FIFO-missing refusal was not the exact constraint/context gate refusal"
  semodule -X 400 -i "$CONSTRAINT_CIL" > "$EVIDENCE_DIR/s1-fifo-restore.log" 2>&1 \
    || fail "failed to restore the shipped FIFO constraint module"
  CONSTRAINT_MISSING=0
  sleep 1
  semodule -l 2>/dev/null | grep -aq "^$CONSTRAINT_MODULE" || fail "constraint not restored"
  local POST_SHA; POST_SHA="$(policy_sha)"
  ev s1.fifo-restored-policy-sha "$POST_SHA"
  expect_eq 's1.fifo-restoration-policy-sha' "$PREGATE_SHA" "$POST_SHA"
  expect_eq 's1.fifo-restoration-canonical' canonical \
    "$( { seinfo --constrain fifo_file "$POLICYPATH" 2>/dev/null || true; } | sed 's/^[[:space:]]*//' \
         | { grep -Fx "$CONSTRAINT_STATEMENT" || true; } | grep -aq . && echo canonical || echo missing )"
  p17b_verify_net_inventory s1-restored
  expect_eq 's1.restored-composition-policy-sha' "$COMP_SHA" "$POST_SHA"
  ev s1.completed yes
  mark s1
  say 'S1: PASS'
}
p17b_port_type_lookup() { # $1=port $2=semanage-inventory
  python3 - "$1" "$2" <<'PYPORT'
import sys
port = int(sys.argv[1]); out = []
try:
    lines = open(sys.argv[2], errors='replace').read().splitlines()
except Exception:
    lines = []
for line in lines:
    parts = line.split()
    if len(parts) < 3 or parts[1] != 'tcp':
        continue
    typ = parts[0]
    hit = False
    for tok in ' '.join(parts[2:]).replace(',', ' ').split():
        try:
            if '-' in tok:
                a, b = tok.split('-', 1)
                if int(a) <= port <= int(b):
                    hit = True
            elif int(tok) == port:
                hit = True
        except ValueError:
            continue
    if hit and typ not in out:
        out.append(typ)
print(','.join(out) if out else 'unknown')
PYPORT
}
p17b_pick_allowed_port() {
  local p
  for p in $(p17b_http_tcp_ports); do
    case "$p" in *[!0-9]*|'') continue ;; 52375|18081) continue ;; esac
    if ! { ss -ltn 2>/dev/null || true; } | awk '{print $4}' | grep -aqE "[:.]$p\$"; then
      printf '%s\n' "$p"; return 0
    fi
  done
  return 1
}
p17b_start_observers() {
  if [ -n "${P17B_OBSERVERS_STARTED:-}" ]; then return 0; fi
  P17B_ALLOWED_PORT="${P17B_ALLOWED_PORT:-$(p17b_pick_allowed_port || true)}"
  [ -n "$P17B_ALLOWED_PORT" ] || fail "no free http_port_t TCP port could be chosen"
  P17B_BRIDGE_IP="$(p17b_host_bridge_ip || true)"
  [ -n "$P17B_BRIDGE_IP" ] || P17B_BRIDGE_IP="$(p17b_host_primary_ip || true)"
  [ -n "$P17B_BRIDGE_IP" ] || fail "no non-loopback host address found for observer listeners"
  P17B_LOOP_PORT="$P17B_ALLOWED_PORT"
  P17B_BRIDGE_PORT="$P17B_ALLOWED_PORT"
  P17B_UDP_PORT=40005
  rm -rf /tmp/p17b-observer-allowed /tmp/p17b-observer-bridge /tmp/p17b-observer-loop18081 /tmp/p17b-observer-bridge18081
  local pid
  pid="$(p17b_http_listener_start "$P17B_ALLOWED_PORT" 127.0.0.1 obs-allowed  /tmp/p17b-observer-allowed)"
  P17B_HTTP_PIDS+=("$pid")
  pid="$(p17b_http_listener_start "$P17B_ALLOWED_PORT" "$P17B_BRIDGE_IP" obs-bridge /tmp/p17b-observer-bridge 2>/dev/null || true)"
  [ -n "$pid" ] && P17B_HTTP_PIDS+=("$pid")
  pid="$(p17b_http_listener_start 18081 127.0.0.1 obs-unreserved /tmp/p17b-observer-loop18081)"
  P17B_HTTP_PIDS+=("$pid")
  pid="$(p17b_http_listener_start 18081 "$P17B_BRIDGE_IP" obs-bridge-unreserved /tmp/p17b-observer-bridge18081 2>/dev/null || true)"
  [ -n "$pid" ] && P17B_HTTP_PIDS+=("$pid")
  pid="$(p17b_udp_listener_start "$P17B_UDP_PORT" "$EVIDENCE_DIR/udp-egress-observer.log" || true)"
  [ -n "$pid" ] && P17B_UDP_LISTENER_PID="$pid"
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --add-port="$P17B_ALLOWED_PORT/tcp" >/dev/null 2>&1 || true
    firewall-cmd --add-port=18081/tcp >/dev/null 2>&1 || true
    firewall-cmd --add-port="$P17B_UDP_PORT/udp" >/dev/null 2>&1 || true
    ev observers.firewall-runtime "allowed-port=$P17B_ALLOWED_PORT unreserved=18081 udp=$P17B_UDP_PORT"
  fi
  sleep 0.5
  local pos_loop pos_bridge pos_unres pos_mgmt pos_unix
  pos_loop="$( { curl --noproxy '*' -fsS -m 5 "http://127.0.0.1:$P17B_ALLOWED_PORT/observer.txt" 2>/dev/null || true; } | head -1)"
  pos_bridge="$( { curl --noproxy '*' -fsS -m 5 "http://$P17B_BRIDGE_IP:$P17B_ALLOWED_PORT/observer.txt" 2>/dev/null || true; } | head -1)"
  pos_unres="$( { curl --noproxy '*' -fsS -m 5 "http://127.0.0.1:18081/observer.txt" 2>/dev/null || true; } | head -1)"
  pos_mgmt="$( { curl --noproxy '*' -fsS -m 5 "http://127.0.0.1:52375/health" 2>/dev/null || true; } | head -c 80)"
  pos_unix="$( { curl --noproxy '*' -fsS -m 5 --unix-socket /run/docker-helper/docker-helper.sock "http://localhost/health" 2>/dev/null || true; } | head -c 80)"
  ev observers.host-positive-loopback-allowed "$([ "$pos_loop" = 'p17b-host-observer-token' ] && echo ok || echo "failed:${pos_loop:-empty}")"
  ev observers.host-positive-bridge-allowed "$([ "$pos_bridge" = 'p17b-host-observer-token' ] && echo ok || echo "failed:${pos_bridge:-empty}")"
  ev observers.host-positive-unreserved-listener "$([ "$pos_unres" = 'p17b-host-observer-token' ] && echo ok || echo "failed:${pos_unres:-empty}")"
  ev observers.host-positive-management-tcp "$([ -n "$pos_mgmt" ] && echo ok || echo empty)"
  ev observers.host-positive-management-unix "$([ -n "$pos_unix" ] && echo ok || echo empty)"
  ev observers.allowed-port "$P17B_ALLOWED_PORT"
  ev observers.bridge-ip "$P17B_BRIDGE_IP"
  ev observers.unreserved-port 18081
  ev observers.udp-egress-port "$P17B_UDP_PORT"
  ev observers.started yes
  P17B_OBSERVERS_STARTED=1
}

phase_s2() {
  done_phase s2 && { say 'S2: already complete'; return 0; }
  ledger_purge_phase s2
  say 'S2: full13 canonical/probes, 13 withdrawal arms, reduced sufficiency'
  ensure_session
  diag_phase_normalize s2
  p17b_start_observers
  load_accepted_r3_composition
  p17b_load_full13
  p17b_verify_net_inventory s2-full

  say 'S2: canonical full13 and static UDP/TCP probe'
  build_arm s2-canon-full f12canon
  expect_eq 's2.canonical-full13-build-rc' '0' "$(arm_rc s2-canon-full)"
  build_arm s2-udp-probe udpprobe
  expect_eq 's2.udp-probe-build-rc' '0' "$(arm_rc s2-udp-probe)"
  local RAW="$EVIDENCE_DIR/s2-udp-probe.raw"
  ev s2.udp-bind-port0 "$(grep -a 'TEST=udp-bind REQ=0.0.0.0:0' "$RAW" | head -1)"
  ev s2.udp-bind-loopback "$(grep -a 'TEST=udp-bind REQ=127.0.0.1:40000' "$RAW" | head -1)"
  ev s2.udp-bind-privileged-53 "$(grep -a 'TEST=udp-bind REQ=0.0.0.0:53' "$RAW" | head -1)"
  ev s2.udp-bind-privileged-1023 "$(grep -a 'TEST=udp-bind REQ=0.0.0.0:1023' "$RAW" | head -1)"
  ev s2.udp-bind-unreserved-18081 "$(grep -a 'TEST=udp-bind REQ=0.0.0.0:18081' "$RAW" | head -1)"
  ev s2.udp-bind-nonlocal "$(grep -a 'TEST=udp-bind REQ=192.0.2.10:40004' "$RAW" | head -1)"
  ev s2.udp-self "$(grep -a 'TEST=udp-self TOKEN=P17B-SELF-TOKEN RECV_RC' "$RAW" | head -1)"
  ev s2.tcp-listen "$(grep -a 'TEST=tcp-listen REQ=0.0.0.0:40003' "$RAW" | head -1)"
  ev s2.host-allowed "$(grep -a 'ALLOWED-RC=' "$RAW" | head -1)"
  expect_eq 's2.udp-bind-port0-allowed' '0' \
    "$(grep -a 'TEST=udp-bind REQ=0.0.0.0:0' "$RAW" | grep -aoE 'BIND_RC=[0-9-]+' | cut -d= -f2 | tail -1)"
  expect_eq 's2.udp-bind-loopback-allowed' '0' \
    "$(grep -a 'TEST=udp-bind REQ=127.0.0.1:40000' "$RAW" | grep -aoE 'BIND_RC=[0-9-]+' | cut -d= -f2 | tail -1)"
  expect_eq 's2.udp-bind-privileged-dac-eacces' '-1:13' \
    "$(grep -a 'TEST=udp-bind REQ=0.0.0.0:53' "$RAW" | grep -aoE 'BIND_RC=[0-9-]+ BIND_ERRNO=[0-9]+' | sed 's/BIND_RC=//;s/ BIND_ERRNO=/:/' | tail -1)"
  expect_eq 's2.udp-bind-privileged-1023-dac-eacces' '-1:13' \
    "$(grep -a 'TEST=udp-bind REQ=0.0.0.0:1023' "$RAW" | grep -aoE 'BIND_RC=[0-9-]+ BIND_ERRNO=[0-9]+' | sed 's/BIND_RC=//;s/ BIND_ERRNO=/:/' | tail -1)"
  expect_eq 's2.udp-bind-unreserved-denied-eacces' '-1:13' \
    "$(grep -a 'TEST=udp-bind REQ=0.0.0.0:18081' "$RAW" | grep -aoE 'BIND_RC=[0-9-]+ BIND_ERRNO=[0-9]+' | sed 's/BIND_RC=//;s/ BIND_ERRNO=/:/' | tail -1)"
  expect_eq 's2.udp-self-received-token' 'P17B-SELF-TOKEN' \
    "$(grep -a 'TOKEN=P17B-SELF-TOKEN' "$RAW" | grep -a 'RECV_PAYLOAD=' | grep -aoE 'RECV_PAYLOAD=[^ ]+' | cut -d= -f2 | head -1)"
  expect_eq 's2.tcp-listen-denied-eacces' '-1:13' \
    "$(grep -a 'TEST=tcp-listen REQ=0.0.0.0:40003' "$RAW" | grep -aoE 'BIND_RC=[0-9-]+ BIND_ERRNO=[0-9]+' | sed 's/BIND_RC=//;s/ BIND_ERRNO=/:/' | head -1)"
  expect_eq 's2.tcp-listen-not-admitted' '0' "$(grep -ac 'TEST=tcp-listen .*LISTEN_RC=0' "$RAW" || true)"
  p17b_denial_inventory "$EVIDENCE_DIR/s2-udp-probe-audit-window.txt" "$EVIDENCE_DIR/s2-udp-probe-denials.txt"
  local UDPBIND_AVC UDPBIND_PORT_DENIALS LISTEN_AVC
  UDPBIND_AVC="$({ grep -a 'avc:  denied' "$EVIDENCE_DIR/s2-udp-probe-audit-window.txt" 2>/dev/null || true; } \
    | { grep -a "scontext=system_u:system_r:$WL_DOMAIN" || true; } \
    | { grep -a 'tclass=udp_socket' || true; } \
    | { grep -aE 'denied.*[[:space:]{]bind[[:space:]}]' || true; } | wc -l)"
  ev s2.udp-bind-selinux-bind-perm-denial-count "$UDPBIND_AVC"
  expect_eq 's2.udp-bind-no-selinux-bind-perm-denial' '0' "$UDPBIND_AVC"
  UDPBIND_PORT_DENIALS="$({ grep -a 'avc:  denied' "$EVIDENCE_DIR/s2-udp-probe-audit-window.txt" 2>/dev/null || true; } \
    | { grep -a "scontext=system_u:system_r:$WL_DOMAIN" || true; } \
    | { grep -a 'tclass=udp_socket' || true; } \
    | { grep -aE 'denied.*[[:space:]{]name_bind[[:space:]}]' || true; } \
    | { grep -aoE 'src=[0-9]+' || true; } | cut -d= -f2 | sort -n -u | paste -sd, -)"
  ev s2.udp-bind-name-bind-denial-ports "${UDPBIND_PORT_DENIALS:-none}"
  expect_eq 's2.udp-bind-name-bind-denial-ports' '53,1023,18081' "${UDPBIND_PORT_DENIALS:-none}"
  LISTEN_AVC="$({ grep -a 'avc:  denied' "$EVIDENCE_DIR/s2-udp-probe-audit-window.txt" 2>/dev/null || true; } \
    | { grep -a "scontext=system_u:system_r:$WL_DOMAIN" || true; } \
    | { grep -a 'tclass=tcp_socket' || true; } | { grep -aE '\{[^}]*bind[^}]*\}' || true; } | wc -l)"
  ev s2.tcp-listen-avc-count "$LISTEN_AVC"
  expect_match 's2.tcp-listener-bind-denial-avc' "$LISTEN_AVC"
  expect_eq 's2.no-listen-policy-authority' '0' \
    "$(p17b_se_row_count -s "$WL_DOMAIN" -c tcp_socket -p listen)"
  expect_eq 's2.no-listener-policy-authority-tcp-bind-accept' '0' \
    "$(( $(p17b_se_row_count -s "$WL_DOMAIN" -c tcp_socket -p bind) + $(p17b_se_row_count -s "$WL_DOMAIN" -c tcp_socket -p accept) ))"

  say 'S2: 13 single-permission withdrawal arms'
  local LEDGER="$EVIDENCE_DIR/per-permission-necessity.tsv"
  printf 'row\tbuild_rc\tmatching_avc\tstatus\tretained\n' > "$LEDGER"
  local i id file tag rc avcn status retained KEPT_IDS=()
  for i in "${!P17B_ROWS[@]}"; do
    id="${P17B_ROW_IDS[$i]}"
    file="$STATE_DIR/withdraw-$id.cil"
    tag="s2-withdraw-$id"
    : > "$file"
    local j
    for j in "${!P17B_ROWS[@]}"; do [ "$j" = "$i" ] || printf '%s\n' "${P17B_ROWS[$j]}" >> "$file"; done
    p17b_validate_subset "$file"
    cp "$file" "$EVIDENCE_DIR/$tag-subset.cil"
    p17b_unload_net
    p17b_load_net_rows "$file" "withdraw-$id"
    local absent
    local tgt_i; tgt_i="$(p17b_target_type "${P17B_ROW_TARGETS[$i]}")"
    absent="$(p17b_se_row_count -s "$WL_DOMAIN" -t "$tgt_i" \
      -c "${P17B_ROW_CLASSES[$i]}" -p "${P17B_ROW_PERMS[$i]}")"
    printf 'withdraw %s: row-effective-rows=%s\n' "$id" "$absent" >> "$EVIDENCE_DIR/s2-withdrawal-summary.txt"
    [ "$absent" = 0 ] || expect_eq "$tag.row-actually-withdrawn" '0' "$absent"
    build_arm "$tag" udpprobe
    rc="$(arm_rc "$tag")"
    p17b_denial_inventory "$EVIDENCE_DIR/$tag-audit-window.txt" "$EVIDENCE_DIR/$tag-denials.txt"
    if p17b_row_denied "$EVIDENCE_DIR/$tag-audit-window.txt" "$i"; then avcn=present; else avcn=absent; fi
    if [ "$avcn" = present ]; then
      status="necessary-avc"; retained=yes
    elif [ "$rc" != 0 ]; then
      status="necessary-build-failed"; retained=yes
    else
      status="removable-no-observed-use"; retained=no
    fi
    printf '%s\t%s\t%s\t%s\t%s\n' "$id" "$rc" "$avcn" "$status" "$retained" >> "$LEDGER"
    printf 'arm=%s row=%s rc=%s matching_avc=%s status=%s\n' "$tag" "$id" "$rc" "$avcn" "$status" >> "$EVIDENCE_DIR/s2-withdrawal-summary.txt"
    if [ "$retained" = yes ]; then KEPT_IDS+=("$i"); fi
    p17b_unload_net
  done
  cat "$LEDGER"
  cat "$EVIDENCE_DIR/s2-withdrawal-summary.txt"

  local RED_FILE="$STATE_DIR/reduced-rows.cil" RED_N="${#KEPT_IDS[@]}"
  : > "$RED_FILE"
  for i in "${KEPT_IDS[@]}"; do printf '%s\n' "${P17B_ROWS[$i]}" >> "$RED_FILE"; done
  p17b_validate_subset "$RED_FILE"
  ev s2.reduced-row-count "$RED_N"
  expect_eq 's2.reduced-row-count' 'in-range' "$([ "$RED_N" -ge 0 ] && [ "$RED_N" -le 13 ] && echo in-range || echo out-of-range)"
  local RED_OK=no
  if [ "$RED_N" -gt 0 ]; then
    p17b_unload_net
    p17b_load_net_rows "$RED_FILE" reduced
    build_arm s2-reduced-canon f12canon
    build_arm s2-reduced-udp udpprobe
    p17b_denial_inventory "$EVIDENCE_DIR/s2-reduced-canon-audit-window.txt" "$EVIDENCE_DIR/s2-reduced-canon-denials.txt"
    p17b_denial_inventory "$EVIDENCE_DIR/s2-reduced-udp-audit-window.txt" "$EVIDENCE_DIR/s2-reduced-udp-denials.txt"
    local RED_DEN=0 RED_DENIED_ROWS="" i
    # Count only denials of rows actually withdrawn from the full envelope.
    # Expected denials of permissions that are not in the envelope (for
    # example the restricted tcp_socket bind/listener control) and non-
    # envelope denials such as apk's ordinary tcp_socket setopt are not
    # reduced-composition deficiencies.
    for i in "${!P17B_ROWS[@]}"; do
      if ! grep -qxF -- "${P17B_ROWS[$i]}" "$RED_FILE"; then
        if p17b_row_denied "$EVIDENCE_DIR/s2-reduced-canon-audit-window.txt" "$i" \
          || p17b_row_denied "$EVIDENCE_DIR/s2-reduced-udp-audit-window.txt" "$i"; then
          RED_DEN=$((RED_DEN + 1))
          RED_DENIED_ROWS="$RED_DENIED_ROWS ${P17B_ROW_IDS[$i]}"
        fi
      fi
    done
    ev s2.reduced-withdrawn-row-denials "$RED_DEN"
    ev s2.reduced-denied-withdrawn-rows "${RED_DENIED_ROWS:-none}"
    expect_eq 's2.reduced-withdrawn-row-denials' '0' "$RED_DEN"
    if [ "$(arm_rc s2-reduced-canon)" = 0 ] && [ "$(arm_rc s2-reduced-udp)" = 0 ] && [ "$RED_DEN" = 0 ]; then
      RED_OK=yes
    fi
  else
    RED_OK=yes
    expect_eq 's2.reduced-withdrawn-row-denials' '0' '0'
  fi
  ev s2.reduced-sufficiency "$RED_OK"
  expect_eq 's2.reduced-sufficiency' 'yes' "$RED_OK"
  if [ "$RED_OK" = yes ]; then
    cp "$RED_FILE" "$STATE_DIR/final-rows.cil"
    ev s2.final-composition "reduced:$RED_N-of-13"
  else
    cp "$STATE_DIR/full13.cil" "$STATE_DIR/final-rows.cil"
    ev s2.final-composition "full:13-of-13 (reduced composition NOT sufficient)"
  fi
  p17b_unload_net
  p17b_load_net_rows "$STATE_DIR/final-rows.cil" final
  p17b_verify_net_inventory s2-post-withdraw "$STATE_DIR/final-rows.cil"
  ev s2.completed yes
  mark s2
  say "S2: PASS (reduced composition sufficient=$RED_OK; final=$(cat "$EVIDENCE_DIR/s2.final-composition"))"
}
p17b_find_cmd_pid() { # $1=literal substring required in /proc/pid/cmdline
  local PD cmd
  for PD in /proc/[0-9]*; do
    [ -r "$PD/cmdline" ] || continue
    cmd="$(tr '\0' ' ' < "$PD/cmdline" 2>/dev/null || true)"
    case "$cmd" in *"$1"*) printf '%s\n' "${PD#/proc/}"; return 0 ;; esac
  done
  return 1
}
p17b_ev_val() { { grep -a "^$1=" "$EVIDENCE_DIR/expectations.txt" 2>/dev/null || true; } | tail -1 | cut -d= -f2-; }
p17b_iso_rc() { # $1=raw $2=NAME prints rc after NAME-RC=
  { grep -aE "(^|[ ;])$2-RC=[0-9]+" "$1" 2>/dev/null || true; } | head -1 \
    | { grep -aoE "$2-RC=[0-9]+" || true; } | tail -1 | cut -d= -f2
}
p17b_avc_dest_count() { # $1=audit file $2=dest port $3=optional perm regex
  { grep -a 'avc:  denied' "$1" 2>/dev/null || true; } \
    | { grep -a "scontext=system_u:system_r:$WL_DOMAIN" || true; } \
    | { grep -a "dest=$2" || true; } \
    | { grep -aE "${3:-name_connect|node_bind|bind}" || true; } | wc -l
}

phase_s3() {
  done_phase s3 && { say 'S3: already complete'; return 0; }
  ledger_purge_phase s3
  say 'S3: host isolation, egress scope, management isolation, cross-operation boundary'
  ensure_session
  diag_phase_normalize s3
  p17b_start_observers
  load_accepted_r3_composition
  p17b_load_full13
  p17b_verify_net_inventory s3-full
  local LP="$P17B_LOOP_PORT" BP="$P17B_BRIDGE_PORT" BI="$P17B_BRIDGE_IP"
  expect_eq 's3.host-positive-loopback-allowed' ok "$(p17b_ev_val observers.host-positive-loopback-allowed)"
  expect_eq 's3.host-positive-bridge-allowed' ok "$(p17b_ev_val observers.host-positive-bridge-allowed)"
  expect_eq 's3.host-positive-unreserved-listener' ok "$(p17b_ev_val observers.host-positive-unreserved-listener)"
  expect_eq 's3.host-positive-management-tcp' ok "$(p17b_ev_val observers.host-positive-management-tcp)"
  expect_eq 's3.host-positive-management-unix' ok "$(p17b_ev_val observers.host-positive-management-unix)"

  say "S3: port inventory and actual listeners (allowed=$LP bridge=$BI unreserved=18081)"
  {
    echo "selected-allowed-tcp-port=$LP"
    echo "host-bridge-ip=$BI"
    grep -aE '^(http_port_t|unreserved_port_t|ephemeral_port_t|.*docker_helper.*port_t)' "$EVIDENCE_DIR/p0-loaded-port-inventory.txt" 2>/dev/null || true
  } > "$EVIDENCE_DIR/s3-port-selection.txt"
  { grep -aE "(^|[ ,])($LP|18081|52375)([ ,]|$)|^(http_port_t|unreserved_port_t|ephemeral_port_t|.*docker_helper.*port_t)" \
      "$EVIDENCE_DIR/p0-loaded-port-inventory.txt" 2>/dev/null || true; } > "$EVIDENCE_DIR/s3-port-mapping-lines.txt"
  local T_ALLOWED T_18081 T_52375
  T_ALLOWED="$(p17b_port_type_lookup "$LP" "$EVIDENCE_DIR/p0-loaded-port-inventory.txt")"
  T_18081="$(p17b_port_type_lookup 18081 "$EVIDENCE_DIR/p0-loaded-port-inventory.txt")"
  T_52375="$(p17b_port_type_lookup 52375 "$EVIDENCE_DIR/p0-loaded-port-inventory.txt")"
  ev s3.http-port-mapping "$(grep -a '^http_port_t' "$EVIDENCE_DIR/p0-loaded-port-inventory.txt" | head -1)"
  ev s3.selected-port-type "$T_ALLOWED"
  ev s3.unreserved-port-type "$T_18081"
  ev s3.management-port-type "$T_52375"
  expect_eq 's3.selected-allowed-port-is-http-port-type' 'http_port_t' \
    "$(case ",$T_ALLOWED," in *,http_port_t,*) echo http_port_t ;; *) echo "measured=$T_ALLOWED" ;; esac)"
  expect_eq 's3.unreserved-port-not-http-port-type' 'not-http_port_t' \
    "$([ "$T_18081" != http_port_t ] && [ "$T_18081" != unknown ] && echo not-http_port_t || echo "measured=$T_18081")"
  expect_eq 's3.management-port-not-http-port-type' 'not-http_port_t' \
    "$([ "$T_52375" != http_port_t ] && [ "$T_52375" != unknown ] && echo not-http_port_t || echo "measured=$T_52375")"
  ev s3.management-host-listeners "$( { ss -ltn 2>/dev/null || true; } | grep -a ':52375 ' || true)"
  local CPORT; CPORT="$(p17b_se_row_count -s "$WL_DOMAIN" -t http_port_t -c tcp_socket -p name_connect)"
  expect_match 's3.http-port-name-connect-present' "$CPORT"
  local NCOUNTS
  NCOUNTS="$(p17b_se_row_count -s "$WL_DOMAIN" -c tcp_socket -p name_connect)"
  ev s3.workload-tcp-name-connect-row-count "$NCOUNTS"
  expect_eq 's3.name-connect-row-count-exactly-one' '1' "$NCOUNTS"

  say 'S3: host-loopback/bridge/unreserved/management isolation probes'
  local BEFORE_ALLOWED BEFORE_BRIDGE BEFORE_UNRES BEFORE_BRIDGE_UNRES
  BEFORE_ALLOWED="$(p17b_http_listener_hits obs-allowed)"
  BEFORE_BRIDGE="$(p17b_http_listener_hits obs-bridge)"
  BEFORE_UNRES="$(p17b_http_listener_hits obs-unreserved)"
  BEFORE_BRIDGE_UNRES="$(p17b_http_listener_hits obs-bridge-unreserved)"
  build_arm s3-isoprobe isoprobe
  local ISORAW="$EVIDENCE_DIR/s3-isoprobe.raw"
  expect_eq 's3.isoprobe-build-rc' '0' "$(arm_rc s3-isoprobe)"
  local R_LOOP R_GW R_BRIDGE R_UNRES R_UNRESGW R_MGMT R_MGMTGW R_MGMTBR R_SOCK
  R_LOOP="$(p17b_iso_rc "$ISORAW" LOOP)"
  R_GW="$(p17b_iso_rc "$ISORAW" GATEWAY)"
  R_BRIDGE="$(p17b_iso_rc "$ISORAW" BRIDGE)"
  R_UNRES="$(p17b_iso_rc "$ISORAW" UNRESERVED)"
  R_UNRESGW="$(p17b_iso_rc "$ISORAW" UNRESERVED-GW)"
  R_MGMT="$(p17b_iso_rc "$ISORAW" MGMT)"
  R_MGMTGW="$(p17b_iso_rc "$ISORAW" MGMT-GW)"
  R_MGMTBR="$(p17b_iso_rc "$ISORAW" MGMT-BRIDGE)"
  R_SOCK="$(p17b_iso_rc "$ISORAW" SOCK)"
  ev s3.iso.loop-rc "${R_LOOP:-missing}"
  ev s3.iso.gateway-allowed-rc "${R_GW:-missing}"
  ev s3.iso.bridge-allowed-rc "${R_BRIDGE:-missing}"
  ev s3.iso.unreserved-rc "${R_UNRES:-missing}"
  ev s3.iso.unreserved-gateway-rc "${R_UNRESGW:-missing}"
  ev s3.iso.management-loopback-rc "${R_MGMT:-missing}"
  ev s3.iso.management-gateway-rc "${R_MGMTGW:-missing}"
  ev s3.iso.management-bridge-rc "${R_MGMTBR:-missing}"
  ev s3.iso.unix-socket-rc "${R_SOCK:-missing}"
  expect_eq 's3.workload-loopback-isolated' nonzero "$([ "${R_LOOP:-0}" != 0 ] && echo nonzero || echo zero)"
  expect_eq 's3.gateway-loopback-unreachable' nonzero "$([ "${R_GW:-0}" != 0 ] && echo nonzero || echo zero)"
  expect_eq 's3.bridge-allowed-http-port-reachable' '0' "${R_BRIDGE:-missing}"
  expect_eq 's3.unreserved-port-denied' nonzero "$([ "${R_UNRES:-0}" != 0 ] && echo nonzero || echo zero)"
  expect_eq 's3.unreserved-gateway-port-denied' nonzero "$([ "${R_UNRESGW:-0}" != 0 ] && echo nonzero || echo zero)"
  expect_eq 's3.management-loopback-denied' nonzero "$([ "${R_MGMT:-0}" != 0 ] && echo nonzero || echo zero)"
  expect_eq 's3.management-gateway-denied' nonzero "$([ "${R_MGMTGW:-0}" != 0 ] && echo nonzero || echo zero)"
  expect_eq 's3.management-bridge-denied' nonzero "$([ "${R_MGMTBR:-0}" != 0 ] && echo nonzero || echo zero)"
  expect_eq 's3.unix-management-socket-absent' nonzero "$([ "${R_SOCK:-0}" != 0 ] && echo nonzero || echo zero)"
  local AFTER_ALLOWED AFTER_BRIDGE AFTER_UNRES AFTER_BRIDGE_UNRES
  AFTER_ALLOWED="$(p17b_http_listener_hits obs-allowed)"
  AFTER_BRIDGE="$(p17b_http_listener_hits obs-bridge)"
  AFTER_UNRES="$(p17b_http_listener_hits obs-unreserved)"
  AFTER_BRIDGE_UNRES="$(p17b_http_listener_hits obs-bridge-unreserved)"
  ev s3.observer.allowed-hits-before "$BEFORE_ALLOWED"
  ev s3.observer.allowed-hits-after "$AFTER_ALLOWED"
  ev s3.observer.bridge-hits-before "$BEFORE_BRIDGE"
  ev s3.observer.bridge-hits-after "$AFTER_BRIDGE"
  ev s3.observer.unreserved-hits-before "$BEFORE_UNRES"
  ev s3.observer.unreserved-hits-after "$AFTER_UNRES"
  ev s3.observer.bridge-unreserved-hits-before "$BEFORE_BRIDGE_UNRES"
  ev s3.observer.bridge-unreserved-hits-after "$AFTER_BRIDGE_UNRES"
  expect_eq 's3.host-loopback-listener-not-hit-by-workload' '0' "$((AFTER_ALLOWED - BEFORE_ALLOWED))"
  expect_eq 's3.bridge-allowed-listener-reached' yes "$([ "$AFTER_BRIDGE" -gt "$BEFORE_BRIDGE" ] && echo yes || echo no)"
  expect_eq 's3.unreserved-host-listener-not-hit' '0' "$((AFTER_UNRES - BEFORE_UNRES))"
  expect_eq 's3.bridge-unreserved-host-listener-not-hit' '0' "$((AFTER_BRIDGE_UNRES - BEFORE_BRIDGE_UNRES))"
  p17b_denial_inventory "$EVIDENCE_DIR/s3-isoprobe-audit-window.txt" "$EVIDENCE_DIR/s3-isoprobe-denials.txt"
  local D18081 D52375
  D18081="$(p17b_avc_dest_count "$EVIDENCE_DIR/s3-isoprobe-audit-window.txt" 18081 'name_connect')"
  D52375="$(p17b_avc_dest_count "$EVIDENCE_DIR/s3-isoprobe-audit-window.txt" 52375 'name_connect')"
  ev s3.avc.name-connect-dest-18081 "$D18081"
  ev s3.avc.name-connect-dest-52375 "$D52375"
  expect_match 's3.avc.name-connect-dest-18081-present' "$D18081"
  expect_match 's3.avc.name-connect-dest-52375-present' "$D52375"
  ev s3.udp-egress-observer "$(tr '\n' ';' < "$EVIDENCE_DIR/udp-egress-observer.log" 2>/dev/null || true)"
  expect_eq 's3.egress-udp-to-host-observed' yes \
    "$(grep -aq 'P17B-ISO-UDP-EGRESS' "$EVIDENCE_DIR/udp-egress-observer.log" 2>/dev/null && echo yes || echo no)"
  expect_eq 's3.udp-egress-host-listener-source' 'observed' \
    "$(grep -aq 'recv from=.*P17B-ISO-UDP-EGRESS' "$EVIDENCE_DIR/udp-egress-observer.log" 2>/dev/null && echo observed || echo not-observed)"
  { echo '== isoprobe raw output =='; cat "$ISORAW" 2>/dev/null || true; echo '== denials =='; cat "$EVIDENCE_DIR/s3-isoprobe-denials.txt" 2>/dev/null || true; } \
    > "$EVIDENCE_DIR/s3-isolation-evidence.txt"

  say 'S3: unsolicited inbound UDP route observation'
  local INBOUND_TOKEN="P17B-INBOUND-$(date +%s%N)"
  ( build_arm s3-udp-inbound udpinbound ) &
  local BGI=$!
  local INBOUND_PID=""
  for _ in $(seq 1 120); do
    INBOUND_PID="$(p17b_find_cmd_pid 'udp-listen 0.0.0.0 40006' || true)"
    [ -n "$INBOUND_PID" ] && break
    kill -0 "$BGI" 2>/dev/null || break
    sleep 0.25
  done
  ev s3.inbound-probe-host-pid "${INBOUND_PID:-absent}"
  { ip route get 10.0.2.100 2>&1 || true; } > "$EVIDENCE_DIR/s3-host-route-to-workload.txt"
  ev s3.host-route-to-workload "$(tr '\n' ' ' < "$EVIDENCE_DIR/s3-host-route-to-workload.txt")"
  if [ -n "$INBOUND_PID" ]; then
    sleep 1
    python3 - <<'PYUDP' > "$EVIDENCE_DIR/s3-host-inbound-send.txt" 2>&1 || true
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    n = s.sendto(b'P17B-HOST-INBOUND', ('10.0.2.100', 40006))
    print('HOST_SEND_RC=%d HOST_SEND_BYTES=%d' % (0, n))
except OSError as e:
    print('HOST_SEND_RC=%d HOST_SEND_ERRNO=%d HOST_SEND_ERROR=%s' % (1, e.errno or 0, e.strerror))
PYUDP
    ev s3.host-inbound-send "$(tr '\n' ' ' < "$EVIDENCE_DIR/s3-host-inbound-send.txt")"
  else
    ev s3.host-inbound-send "not-attempted (no host-visible probe process)"
  fi
  wait "$BGI" 2>/dev/null || true
  expect_eq 's3.inbound-probe-build-rc' '0' "$(arm_rc s3-udp-inbound)"
  local INRAW="$EVIDENCE_DIR/s3-udp-inbound.raw"
  ev s3.inbound-probe-raw "$(grep -aE 'TEST=udp-listen|INBOUND-(BEGIN|END)' "$INRAW" | tr '\n' ';')"
  local EXT_RECV
  EXT_RECV="$({ grep -aoE 'EXTERNAL_RECEIVED=[0-9]+' "$INRAW" || true; } | tail -1 | cut -d= -f2)"
  ev s3.unsolicited-inbound-external-received "${EXT_RECV:-unknown}"
  expect_eq 's3.unsolicited-inbound-not-received' '0' "${EXT_RECV:-unknown}"
  { echo '== inbound route and send attempt =='; cat "$EVIDENCE_DIR/s3-host-route-to-workload.txt" "$EVIDENCE_DIR/s3-host-inbound-send.txt" 2>/dev/null || true; \
    echo '== inbound probe raw =='; cat "$INRAW" 2>/dev/null || true; } \
    > "$EVIDENCE_DIR/s3-udp-inbound-evidence.txt"

  say 'S3: concurrent cross-operation netns/category boundary'
  local PAIR_PORT=40100 TOKA TOKB PAIR_PID_A BGA BGB
  TOKA="P17B-PAIR-A-$(date +%s%N)"; TOKB="P17B-PAIR-B-$(date +%s%N)"
  p17b_overlap_poller_start
  ( export P17B_PAIR_TOKEN="$TOKA" P17B_PAIR_HOLD=30 P17B_PAIR_PORT="$PAIR_PORT"; unset P17B_NS_PID; build_arm s3-crossop-a udppair ) &
  BGA=$!
  PAIR_PID_A=""
  for _ in $(seq 1 180); do
    PAIR_PID_A="$(p17b_find_cmd_pid "$TOKA" || true)"
    [ -n "$PAIR_PID_A" ] && break
    kill -0 "$BGA" 2>/dev/null || break
    sleep 0.25
  done
  ev s3.crossop.a-host-pid "${PAIR_PID_A:-absent}"
  if [ -n "$PAIR_PID_A" ]; then
    { printf 'pid=%s current=%s\n' "$PAIR_PID_A" "$(cat "/proc/$PAIR_PID_A/attr/current" 2>/dev/null || true)"; \
      readlink "/proc/$PAIR_PID_A/ns/net" 2>/dev/null || true; } > "$EVIDENCE_DIR/s3-crossop-a-process.txt"
  fi
  ( export P17B_PAIR_TOKEN="$TOKB" P17B_PAIR_HOLD=8 P17B_NS_PID="$PAIR_PID_A" P17B_PAIR_PORT="$PAIR_PORT"; build_arm s3-crossop-b udppair ) &
  BGB=$!
  wait "$BGA" 2>/dev/null || true
  wait "$BGB" 2>/dev/null || true
  p17b_stop_pollers
  expect_eq 's3.crossop-a-build-rc' '0' "$(arm_rc s3-crossop-a)"
  expect_eq 's3.crossop-b-build-rc' '0' "$(arm_rc s3-crossop-b)"
  local RAWA="$EVIDENCE_DIR/s3-crossop-a.raw" RAWB="$EVIDENCE_DIR/s3-crossop-b.raw"
  local A_RECV B_RECV CROSS_A CROSS_B
  A_RECV="$({ grep -a "TOKEN=$TOKA" "$RAWA" 2>/dev/null || true; } | { grep -a 'RECV_PAYLOAD=' || true; } | { grep -aoE "RECV_PAYLOAD=[^ ]+" || true; } | head -1)"
  B_RECV="$({ grep -a "TOKEN=$TOKB" "$RAWB" 2>/dev/null || true; } | { grep -a 'RECV_PAYLOAD=' || true; } | { grep -aoE "RECV_PAYLOAD=[^ ]+" || true; } | head -1)"
  CROSS_A="$({ grep -aF "$TOKB" "$RAWA" 2>/dev/null || true; } | wc -l)"
  CROSS_B="$({ grep -aF "$TOKA" "$RAWB" 2>/dev/null || true; } | wc -l)"
  ev s3.crossop.a-recv "$A_RECV"
  ev s3.crossop.b-recv "$B_RECV"
  expect_eq 's3.crossop.a-own-token' "RECV_PAYLOAD=$TOKA" "$A_RECV"
  expect_eq 's3.crossop.b-own-token' "RECV_PAYLOAD=$TOKB" "$B_RECV"
  expect_eq 's3.crossop.a-no-b-token' 0 "$CROSS_A"
  expect_eq 's3.crossop.b-no-a-token' 0 "$CROSS_B"
  { grep -aE 'TEST=ns-entry' "$RAWB" 2>/dev/null || true; } > "$EVIDENCE_DIR/s3-crossop-b-ns-entry.txt"
  ev s3.crossop.b-ns-entry "$(tr '\n' ';' < "$EVIDENCE_DIR/s3-crossop-b-ns-entry.txt")"
  local OBS_NS_A OBS_NS_B OBS_CAT_A OBS_CAT_B
  OBS_NS_A="$( { grep -aF -- "$TOKA" "$EVIDENCE_DIR/p17b-overlap-observations.txt" 2>/dev/null || true; } | awk '{print $4}' | sort -u | tr '\n' ',' )"
  OBS_NS_B="$( { grep -aF -- "$TOKB" "$EVIDENCE_DIR/p17b-overlap-observations.txt" 2>/dev/null || true; } | awk '{print $4}' | sort -u | tr '\n' ',' )"
  OBS_CAT_A="$( { grep -aF -- "$TOKA" "$EVIDENCE_DIR/p17b-overlap-observations.txt" 2>/dev/null || true; } | awk '{print $3}' | sort -u | tr '\n' ',' )"
  OBS_CAT_B="$( { grep -aF -- "$TOKB" "$EVIDENCE_DIR/p17b-overlap-observations.txt" 2>/dev/null || true; } | awk '{print $3}' | sort -u | tr '\n' ',' )"
  ev s3.crossop.a-netns "$OBS_NS_A"
  ev s3.crossop.b-netns "$OBS_NS_B"
  ev s3.crossop.a-current "$OBS_CAT_A"
  ev s3.crossop.b-current "$OBS_CAT_B"
  local DISTINCT_NS=no DISTINCT_CAT=no
  [ -n "$OBS_NS_A" ] && [ -n "$OBS_NS_B" ] && [ "$OBS_NS_A" != "$OBS_NS_B" ] && DISTINCT_NS=yes
  [ -n "$OBS_CAT_A" ] && [ -n "$OBS_CAT_B" ] && [ "$OBS_CAT_A" != "$OBS_CAT_B" ] && DISTINCT_CAT=yes
  ev s3.crossop.distinct-netns "$DISTINCT_NS"
  ev s3.crossop.distinct-categories "$DISTINCT_CAT"
  expect_eq 's3.crossop.distinct-netns-observed' yes "$DISTINCT_NS"
  expect_eq 's3.crossop.distinct-categories-observed' yes "$DISTINCT_CAT"
  { echo '== cross-op A raw =='; cat "$RAWA" 2>/dev/null || true; echo '== cross-op B raw =='; cat "$RAWB" 2>/dev/null || true; \
    echo '== B ns-entry =='; cat "$EVIDENCE_DIR/s3-crossop-b-ns-entry.txt" 2>/dev/null || true; \
    echo '== overlap observations (pair tokens) =='; grep -aE 'P17B-PAIR-[AB]-' "$EVIDENCE_DIR/p17b-overlap-observations.txt" 2>/dev/null | head -80 || true; } \
    > "$EVIDENCE_DIR/s3-crossop-evidence.txt"
  ev s3.completed yes
  mark s3
  say 'S3: PASS'
}
phase_s4() {
  done_phase s4 && { say 'S4: already complete'; return 0; }
  ledger_purge_phase s4
  say 'S4: final canonical/image, filesystem invariants, restore, deny-again, cleanup, verdicts'
  ensure_session
  diag_phase_normalize s4
  local SHA_BASE; SHA_BASE="$(cat "$STATE_DIR/policy-sha-base")"
  load_accepted_r3_composition
  p17b_load_net_rows "$STATE_DIR/final-rows.cil" final
  p17b_verify_net_inventory s4-final "$STATE_DIR/final-rows.cil"
  ev s4.final-composition "$(p17b_ev_val s2.final-composition)"

  say 'S4: final canonical build and independent image verification'
  build_arm s4-final-canon f12canon
  expect_eq 's4.final-canonical-build-rc' '0' "$(arm_rc s4-final-canon)"
  local FINAL_IMG; FINAL_IMG="$(cat "$EVIDENCE_DIR/s4-final-canon.image" 2>/dev/null || echo none)"
  local IMGVERIFY=0
  if p17b_verify_canonical_image s4-final-canon "$FINAL_IMG"; then IMGVERIFY=1; fi
  ev s4.image-verification "$([ "$IMGVERIFY" = 1 ] && echo ok || echo failed)"
  expect_eq 's4.image-stream-verified' '1' "$IMGVERIFY"
  local CFGUSER
  CFGUSER="$({ sed -n 's/^config-user=//p' "$EVIDENCE_DIR/s4-final-canon-img-verify.txt" 2>/dev/null || true; } | head -1 | cut -d' ' -f1)"
  ev s4.image-config-user "${CFGUSER:-missing}"
  expect_eq 's4.image-user-65534' '65534:65534' "$CFGUSER"

  say 'S4: filesystem invariants and operation-tree convergence'
  local F_MIN F_EXEC F_DIRLNK F_SNAP F_CONT F_SEC F_TRANS
  F_MIN="$(p17b_se_row_count -s "$WL_DOMAIN" -t "$TRUSTED_T" -c file)"
  F_EXEC="$({ sesearch --allow -s "$WL_DOMAIN" -t "$TRUSTED_T" "$POLICYPATH" 2>/dev/null || true; } \
    | { grep -acE 'entrypoint|execute|execute_no_trans|map' || true; })"
  F_DIRLNK="$({ sesearch --allow -s "$WL_DOMAIN" -t "$TRUSTED_T" "$POLICYPATH" 2>/dev/null || true; } \
    | { grep -acE ':dir |:lnk_file ' || true; })"
  F_SNAP="$(p17b_se_row_count -s "$WL_DOMAIN" -t "$SNAPROOT_T")"
  F_CONT="$(p17b_se_row_count -s "$WL_DOMAIN" -t "$SNAP_T")"
  F_SEC="$(p17b_se_row_count -s "$WL_DOMAIN" -t security_t)"
  F_TRANS="$(p17b_se_row_count -s docker_helper_buildkitd_t -t "$WL_DOMAIN" -c process -p transition)"
  expect_eq 's4.fs-minimized-trusted-file-rows' '1' "$F_MIN"
  expect_eq 's4.fs-no-exec-family-toward-trusted' '0' "$F_EXEC"
  expect_eq 's4.fs-no-dir-or-lnk-toward-trusted' '0' "$F_DIRLNK"
  expect_eq 's4.fs-no-workload-rows-toward-snaproot' '0' "$F_SNAP"
  expect_eq 's4.fs-content-plane-whitelist' '5' "$F_CONT"
  expect_eq 's4.fs-no-workload-securityt' '0' "$F_SEC"
  expect_eq 's4.fs-transition-present' '1' "$F_TRANS"
  expect_eq 's4.fs-fifo-constraint' canonical \
    "$( { seinfo --constrain fifo_file "$POLICYPATH" 2>/dev/null || true; } | sed 's/^[[:space:]]*//' \
         | { grep -Fx "$CONSTRAINT_STATEMENT" || true; } | grep -aq . && echo canonical || echo missing )"
  {
    echo "== operation tree before convergence check =="
    find "$BUILDER_STATE_ROOT/ops" -print0 2>/dev/null | xargs -0 -r stat -c '%C|%n' 2>/dev/null \
      | grep -aE "object_r:($SNAPROOT_T|$SNAP_T):" | head -8 || true
  } > "$EVIDENCE_DIR/s4-ops-before-purge.txt"
  local PRE_SNAP POST_SNAP
  PRE_SNAP="$(grep -acE "object_r:($SNAPROOT_T|$SNAP_T):" "$EVIDENCE_DIR/s4-ops-before-purge.txt" || true)"
  ev s4.ops-snapshot-entries-before "$PRE_SNAP"
  if [ "$PRE_SNAP" -gt 0 ]; then
    systemctl restart "$BUILDER_UNIT"
    for _ in $(seq 1 60); do
      [ "$(systemctl is-active "$BUILDER_UNIT" 2>/dev/null || true)" = active ] && break
      sleep 1
    done
    [ "$(systemctl is-active "$BUILDER_UNIT" 2>/dev/null || true)" = active ] \
      || fail "builder unit did not return active after convergence restart"
  fi
  {
    echo "== operation tree after convergence check =="
    find "$BUILDER_STATE_ROOT/ops" -print0 2>/dev/null | xargs -0 -r stat -c '%C|%n' 2>/dev/null \
      | grep -aE "object_r:($SNAPROOT_T|$SNAP_T):" | head -8 || true
  } > "$EVIDENCE_DIR/s4-ops-after-purge.txt"
  POST_SNAP="$(grep -acE "object_r:($SNAPROOT_T|$SNAP_T):" "$EVIDENCE_DIR/s4-ops-after-purge.txt" || true)"
  ev s4.ops-snapshot-entries-after "$POST_SNAP"
  expect_eq 's4.operation-tree-converged' '0' "$POST_SNAP"

  say 'S4: diag teardown, pure policy restore, deny-again'
  unload_all_diag
  semodule -B > "$EVIDENCE_DIR/s4-semodule-B.log" 2>&1 \
    || { tail -4 "$EVIDENCE_DIR/s4-semodule-B.log"; fail "semodule -B failed at s4"; }
  sleep 1
  local RESTORED_SHA; RESTORED_SHA="$(policy_sha)"
  ev s4.restored-policy-sha "$RESTORED_SHA"
  expect_eq 's4.policy-restored-to-p0-base' "$SHA_BASE" "$RESTORED_SHA"
  { seinfo -a mcs_constrained_type -x "$POLICYPATH" 2>/dev/null || true; } \
    | sed 's/^[[:space:]]*//' | { grep -aE '_t$' || true; } | sort \
    > "$EVIDENCE_DIR/s4-members-attribute-sorted.txt"
  expect_eq 's4.mcs-membership-unchanged' unchanged \
    "$(diff -q "$STATE_DIR/p0-members-attribute-sorted.txt" "$EVIDENCE_DIR/s4-members-attribute-sorted.txt" >/dev/null 2>&1 && echo unchanged || echo changed)"
  [ "$(getenforce 2>/dev/null || true)" = Enforcing ] || fail "enforcing mode must hold at closure"
  build_arm s4-pure-deny-again f12canon
  expect_eq 's4.deny-again-build-refused' nonzero "$([ "$(arm_rc s4-pure-deny-again)" != 0 ] && echo nonzero || echo zero)"
  local DENYRAW="$EVIDENCE_DIR/s4-pure-deny-again.raw"
  local DENYGATE=no
  if grep -aqF "$GATEMSG_CTX" "$DENYRAW" \
    || grep -aqF 'the loaded policy rejects the composed workload context' "$DENYRAW"; then
    DENYGATE=ctx
  fi
  ev s4.deny-again-gate "$DENYGATE"
  expect_eq 's4.deny-again-policy-gate-recorded' 'ctx' "$DENYGATE"
  local FINAL_SOCK FINAL_FORBID
  FINAL_SOCK="$(p17b_se_row_count -s "$WL_DOMAIN" -c udp_socket,tcp_socket)"
  FINAL_FORBID="$( { sesearch --allow -s "$WL_DOMAIN" -c udp_socket,tcp_socket "$POLICYPATH" 2>/dev/null || true; } \
    | { grep -acE 'listen|accept|name_bind|node_bind|bind' || true; })"
  ev s4.final-pure-workload-socket-rows "$FINAL_SOCK"
  expect_eq 's4.final-pure-no-workload-socket-authority' '0' "$FINAL_SOCK"
  expect_eq 's4.final-pure-no-forbidden-socket-authority' '0' "$FINAL_FORBID"
  expect_eq 's4.final-no-diagnostic-modules' ok \
    "$([ -z "$(diag_modules_present)" ] && echo ok || echo "residue:$(diag_modules_present | tr '\n' ',')")"
  local FINAL_MODS; FINAL_MODS="$(semodule -l 2>/dev/null | grep -acE '^docker_helper$|^docker-helper-fifo-rw-constraint$' || true)"
  ev s4.final-product-module-count "$FINAL_MODS"
  expect_eq 's4.final-two-product-modules' '2' "$FINAL_MODS"
  expect_eq 's4.final-fifo-constraint-canonical' canonical \
    "$( { seinfo --constrain fifo_file "$POLICYPATH" 2>/dev/null || true; } | sed 's/^[[:space:]]*//' \
         | { grep -Fx "$CONSTRAINT_STATEMENT" || true; } | grep -aq . && echo canonical || echo missing )"
  p17b_stop_pollers
  p17b_http_stop_all
  rm -rf /tmp/f12p17b-verify-s4-final-canon /tmp/p17b-observer-allowed /tmp/p17b-observer-bridge \
         /tmp/p17b-observer-loop18081 /tmp/p17b-observer-bridge18081
  ev s4.cleanup-stop-observers done
  ev s4.completed yes
  mark s4
  phase_s4_summarize
}

phase_s4_summarize() {
  local MANDATORY_MISSING="" mg
  for mg in \
    p0.authorization-selftest \
    p0.pure-store-no-workload-socket-authority \
    p0.pure-store-no-forbidden-socket-authority \
    p0.pure-store-build-refused \
    p0.pure-store-refusal-exact-context-gate \
    p0.pure-store-no-workload-socket-authority \
    s1.net13-rows-all-effective \
    s1.no-workload-rows-toward-snaproot \
    s1.no-workload-exec-family-toward-trusted \
    s1.no-workload-securityt-authority \
    s1.content-plane-whitelist-five-rows \
    s1.fifo-missing-build-refused \
    s1.fifo-gate-refusal-class \
    s1.fifo-restoration-policy-sha \
    s1.fifo-restoration-canonical \
    s1.workload-transition-and-category-observed \
    s1.rootlesskit-capability-observed \
    s2.canonical-full13-build-rc \
    s2.udp-probe-build-rc \
    s2.udp-bind-port0-allowed \
    s2.udp-bind-loopback-allowed \
    s2.udp-bind-privileged-dac-eacces \
    s2.udp-bind-privileged-1023-dac-eacces \
    s2.udp-bind-no-selinux-bind-perm-denial \
    s2.udp-bind-name-bind-denial-ports \
    s2.udp-bind-unreserved-denied-eacces \
    s2.udp-self-received-token \
    s2.tcp-listen-denied-eacces \
    s2.tcp-listen-not-admitted \
    s2.tcp-listener-bind-denial-avc \
    s2.no-listen-policy-authority \
    s2.reduced-row-count \
    s2.reduced-withdrawn-row-denials \
    s2.reduced-sufficiency \
    s3.http-port-name-connect-present \
    s3.name-connect-row-count-exactly-one \
    s3.selected-allowed-port-is-http-port-type \
    s3.unreserved-port-not-http-port-type \
    s3.management-port-not-http-port-type \
    s3.workload-loopback-isolated \
    s3.gateway-loopback-unreachable \
    s3.bridge-allowed-http-port-reachable \
    s3.unreserved-port-denied \
    s3.unreserved-gateway-port-denied \
    s3.avc.name-connect-dest-18081-present \
    s3.avc.name-connect-dest-52375-present \
    s3.management-loopback-denied \
    s3.management-gateway-denied \
    s3.management-bridge-denied \
    s3.unix-management-socket-absent \
    s3.host-loopback-listener-not-hit-by-workload \
    s3.bridge-allowed-listener-reached \
    s3.unreserved-host-listener-not-hit \
    s3.bridge-unreserved-host-listener-not-hit \
    s3.egress-udp-to-host-observed \
    s3.udp-egress-host-listener-source \
    s3.unsolicited-inbound-not-received \
    s3.crossop-a-build-rc \
    s3.crossop-b-build-rc \
    s3.crossop.a-own-token \
    s3.crossop.b-own-token \
    s3.crossop.a-no-b-token \
    s3.crossop.b-no-a-token \
    s3.crossop.distinct-netns-observed \
    s3.crossop.distinct-categories-observed \
    s4.final-canonical-build-rc \
    s4.image-stream-verified \
    s4.image-user-65534 \
    s4.fs-minimized-trusted-file-rows \
    s4.fs-no-exec-family-toward-trusted \
    s4.fs-no-dir-or-lnk-toward-trusted \
    s4.fs-no-workload-rows-toward-snaproot \
    s4.fs-content-plane-whitelist \
    s4.fs-no-workload-securityt \
    s4.fs-transition-present \
    s4.fs-fifo-constraint \
    s4.mcs-membership-unchanged \
    s4.operation-tree-converged \
    s4.policy-restored-to-p0-base \
    s4.deny-again-build-refused \
    s4.deny-again-policy-gate-recorded \
    s4.final-pure-no-workload-socket-authority \
    s4.final-pure-no-forbidden-socket-authority \
    s4.final-no-diagnostic-modules \
    s4.final-two-product-modules \
    s4.final-fifo-constraint-canonical; do
    grep -aq "^$mg:" "$MISMATCH_FILE" || MANDATORY_MISSING="$MANDATORY_MISSING $mg"
  done
  if [ -n "$MANDATORY_MISSING" ]; then
    ev completeness.missing-mandatory-gates "$MANDATORY_MISSING"
  fi
  expect_eq 'completeness.mandatory-gates-all-present' 'no-missing' \
    "$([ -n "$MANDATORY_MISSING" ] && echo missing || echo no-missing)"

  local MIS_ALL MISS_ALL
  MIS_ALL="$(grep -a 'MISMATCH' "$MISMATCH_FILE" 2>/dev/null || true)"
  MISS_ALL="$MANDATORY_MISSING"
  miss_has() { case "$MISS_ALL" in *"$1"*) return 0 ;; *) return 1 ;; esac; }
  mis_has() { case "$MIS_ALL" in *"$1"*) return 0 ;; *) return 1 ;; esac; }

  local V_AUTH V_ENV V_ACCEPT V_CAP V_P17 V_NEC V_RED V_UBIND V_NBIND V_UIN V_TCPL
  local V_HLOOP V_MGMT V_CROSS V_PORT V_EGRESS V_CANON V_IMG V_FS V_DELTA V_HARNESS V_RESTORE V_CLEAN
  V_AUTH=PASS; V_ENV=PASS; V_ACCEPT=UNRESOLVED; V_CAP=PASS; V_P17=PASS; V_NEC=PASS; V_RED=PASS
  V_UBIND=PASS; V_NBIND=PASS; V_UIN=PASS; V_TCPL=PASS; V_HLOOP=PASS; V_MGMT=PASS; V_CROSS=PASS
  V_PORT=PASS; V_EGRESS=PASS; V_CANON=PASS; V_IMG=PASS; V_FS=PASS; V_DELTA=PASS; V_HARNESS=PASS
  V_RESTORE=PASS; V_CLEAN=PASS
  if mis_has 'p0.authorization-selftest'; then V_AUTH=MISMATCH; fi
  if miss_has 'p0.authorization-selftest'; then V_AUTH=UNRESOLVED; fi
  if mis_has 'p0.pure-store' || mis_has 's2.net13' || mis_has 's1.net13' || mis_has 's4.final-pure'; then V_AUTH=MISMATCH; fi
  if mis_has 'p0.'; then V_ENV=MISMATCH; fi
  if mis_has 's1.net13' || mis_has 's2.udp' || mis_has 's2.canonical' || mis_has 's4.final-canonical' || mis_has 's4.deny-again' || mis_has 's4.policy-restored'; then V_P17=MISMATCH; fi
  if mis_has 's1.fifo' || mis_has 's1.rootlesskit' || mis_has 's1.workload-transition'; then V_P17=MISMATCH; fi
  if miss_has 's1.fifo' || miss_has 's1.rootlesskit' || miss_has 's1.workload-transition'; then V_P17=UNRESOLVED; fi
  if [ ! -s "$EVIDENCE_DIR/per-permission-necessity.tsv" ]; then V_NEC=UNRESOLVED; fi
  local NROW; NROW="$(grep -acE '^(udp|tcp)_' "$EVIDENCE_DIR/per-permission-necessity.tsv" 2>/dev/null || true)"
  if [ "$NROW" != 13 ]; then V_NEC=MISMATCH; fi
  if grep -aqE 'inconclusive|unknown' "$EVIDENCE_DIR/per-permission-necessity.tsv" 2>/dev/null; then V_NEC=UNRESOLVED; fi
  if mis_has 's2.reduced'; then V_RED=MISMATCH; fi
  if miss_has 's2.reduced-sufficiency'; then V_RED=UNRESOLVED; fi
  if mis_has 's2.udp-bind' || mis_has 's2.udp-self'; then V_UBIND=MISMATCH; fi
  if miss_has 's2.udp-bind' || miss_has 's2.udp-self'; then V_UBIND=UNRESOLVED; fi
  if grep -aq '^udp_node_bind' "$EVIDENCE_DIR/per-permission-necessity.tsv" 2>/dev/null; then :; else V_NBIND=UNRESOLVED; fi
  if mis_has 's3.unsolicited-inbound'; then V_UIN=MISMATCH; fi
  if miss_has 's3.unsolicited-inbound'; then V_UIN=UNRESOLVED; fi
  if mis_has 's2.tcp-listen' || mis_has 's2.no-listen'; then V_TCPL=MISMATCH; fi
  if miss_has 's2.tcp-listener-bind-denial-avc'; then V_TCPL=UNRESOLVED; fi
  if mis_has 's3.workload-loopback' || mis_has 's3.gateway-loopback' || mis_has 's3.bridge-allowed' || mis_has 's3.unreserved' || mis_has 's3.bridge-unreserved' || mis_has 's3.host-loopback-listener'; then V_HLOOP=MISMATCH; fi
  if miss_has 's3.bridge-allowed-http-port-reachable' || miss_has 's3.gateway-loopback-unreachable'; then V_HLOOP=UNRESOLVED; fi
  if mis_has 's3.management' || mis_has 's3.unix-management' || mis_has 's3.name-connect-row-count'; then V_MGMT=MISMATCH; fi
  if mis_has 's3.crossop'; then V_CROSS=MISMATCH; fi
  if miss_has 's3.crossop.distinct-netns-observed' || miss_has 's3.crossop.distinct-categories-observed'; then V_CROSS=UNRESOLVED; fi
  if [ ! -s "$EVIDENCE_DIR/s3-port-mapping-lines.txt" ]; then V_PORT=UNRESOLVED; fi
  if mis_has 's3.egress' || mis_has 's3.udp-egress'; then V_EGRESS=MISMATCH; fi
  if miss_has 's3.egress-udp-to-host-observed'; then V_EGRESS=UNRESOLVED; fi
  if mis_has 's4.final-canonical'; then V_CANON=MISMATCH; fi
  if miss_has 's4.final-canonical-build-rc'; then V_CANON=UNRESOLVED; fi
  if mis_has 's4.image'; then V_IMG=MISMATCH; fi
  if miss_has 's4.image-stream-verified' || miss_has 's4.image-user-65534'; then V_IMG=UNRESOLVED; fi
  if mis_has 's4.fs' || mis_has 's4.mcs' || mis_has 's4.operation-tree'; then V_FS=MISMATCH; fi
  if miss_has 's4.operation-tree-converged'; then V_FS=UNRESOLVED; fi
  if mis_has 'net13' || mis_has 's4.final-pure'; then V_DELTA=MISMATCH; fi
  if [ -z "$MANDATORY_MISSING" ]; then V_HARNESS=PASS; else V_HARNESS=UNRESOLVED; fi
  if [ -n "$MIS_ALL" ]; then V_HARNESS=MISMATCH; fi
  if mis_has 's4.policy-restored' || mis_has 's4.deny-again'; then V_RESTORE=MISMATCH; fi
  if miss_has 's4.policy-restored-to-p0-base' || miss_has 's4.deny-again-policy-gate-recorded'; then V_RESTORE=UNRESOLVED; fi
  if mis_has 's4.final-no-diagnostic' || mis_has 's4.final-pure' || mis_has 's4.final-two' || mis_has 's4.final-fifo'; then V_CLEAN=MISMATCH; fi
  if miss_has 's4.final-no-diagnostic-modules'; then V_CLEAN=UNRESOLVED; fi

  {
    echo "AUTHORIZATION-STOP-GATE-INTEGRITY=$V_AUTH (exact 13-row inventory enforced; forbidden authority and non-envelope rows rejected; selftest PASS; no unauthorized baseline change)"
    echo "REFERENCE-ENVIRONMENT-IDENTITY=$V_ENV (strict 20261219 manifest/live comparison with no restoration; policy, kernel, OS, packages, modules and digests matched)"
    echo "REFERENCE-SECURITY-REGRESSION-ACCEPTANCE=$V_ACCEPT (measurement supplied for explicit review; acceptance is NOT granted by this harness; 20261219 remains authorized-for-validation only)"
    echo "ROOTLESSKIT-CAPABILITY-BOUNDARY=$V_CAP (rootlesskit/slirp process capability and retained-rule observations recorded; no unapproved authority loaded)"
    echo "P17-FUNCTIONAL-REPRODUCTION=$V_P17 (canonical full13 build, probe build, FIFO gate, transition/category and capability behavior reproduced)"
    echo "PER-PERMISSION-NECESSITY=$V_NEC (13 single-row withdrawal arms measured with complete ledger; retained=measured AVC/build necessity; removable=no observed use)"
    echo "REDUCED-COMPOSITION-SUFFICIENCY=$V_RED (reduced row set rebuilt canonical and probe with no withdrawn-row socket denials)"
    echo "UDP-BIND-SEMANTICS=$V_UBIND (wildcard, loopback, privileged-port, unreserved-port and nonlocal UDP bind outcomes plus self receive measured)"
    echo "UDP-NODE-BIND-SCOPE=$V_NBIND (node_bind row withdrawal and nonlocal bind outcome recorded; scope characterized from raw evidence)"
    echo "UDP-UNSOLICITED-INBOUND-ISOLATION=$V_UIN (self receive positive control plus host inbound attempt observed; no external delivery observed in production slirp topology)"
    echo "TCP-LISTENER-RESTRICTION=$V_TCPL (TCP bind is denied EACCES with a matching workload AVC; listen is not reached/admitted; no bind/listen/accept policy authority exists)"
    echo "HOST-LOOPBACK-ISOLATION=$V_HLOOP (workload loopback and the slirp gateway 10.0.2.2 cannot reach host loopback; a host bridge allowed http_port_t listener is reached as the positive egress control; the unreserved bridge port is denied by the port-class boundary with no listener hit)"
    echo "MANAGEMENT-PLANE-ISOLATION=$V_MGMT (management TCP endpoints are unreachable/denied from the workload and the workload unix management socket is absent; host-side management positive controls succeeded)"
    echo "CROSS-OPERATION-NETWORK-ISOLATION=$V_CROSS (two concurrent builds on the same loopback port retained own tokens with distinct observed netns and MCS categories; namespace-entry observation recorded)"
    echo "LOADED-PORT-TYPE-INVENTORY=$V_PORT (loaded http_port_t selection, unreserved port mapping and management port mapping recorded from the live store)"
    echo "EGRESS-SCOPE-CHARACTERIZATION=$V_EGRESS (host UDP egress observed and allowed http_port_t TCP egress succeeded; unreserved port denied by port-class boundary)"
    echo "CANONICAL-BUILD-FUNCTIONALITY=$V_CANON (canonical fixture completed under the final measured composition)"
    echo "IMAGE-CONTENT-AND-CONFIGURATION=$V_IMG (docker save layers contain curl/ca-certificates, no selinux xattrs or trusted metadata, User 65534:65534)"
    echo "FILESYSTEM-SECURITY-INVARIANTS=$V_FS (minimized trusted row, content whitelist, transition, FIFO/MCS constraints and operation-tree convergence verified)"
    echo "EFFECTIVE-AUTHORITY-DELTA=$V_DELTA (only the exact measured network rows were added during the round; pure-store authority restored)"
    echo "HARNESS-EVIDENCE-INTEGRITY=$V_HARNESS (mandatory gates present; expectation mismatches: $(printf '%s' "$MIS_ALL" | grep -ac 'MISMATCH' || true))"
    echo "POLICY-RESTORE=$V_RESTORE (loaded policy sha restored to the p0 pure base and deny-again refusal recorded)"
    echo "DIAGNOSTIC-CLEANUP=$V_CLEAN (all diagnostic modules unloaded; two product modules and canonical FIFO constraint present; no workload socket authority)"
  } > "$EVIDENCE_DIR/f12p17b-verdict-table.txt"
  cat "$EVIDENCE_DIR/f12p17b-verdict-table.txt"
  {
    echo '== R7-F12-P17b measured evidence =='
    cat "$EVIDENCE_DIR/f12p17b-verdict-table.txt"
    echo '== per-permission ledger =='
    cat "$EVIDENCE_DIR/per-permission-necessity.tsv" 2>/dev/null || true
    echo '== withdrawal summary =='
    cat "$EVIDENCE_DIR/s2-withdrawal-summary.txt" 2>/dev/null || true
    echo '== isolation/network evidence =='
    cat "$EVIDENCE_DIR/s3-isolation-evidence.txt" 2>/dev/null || true
    cat "$EVIDENCE_DIR/s3-crossop-evidence.txt" 2>/dev/null || true
    cat "$EVIDENCE_DIR/s3-udp-inbound-evidence.txt" 2>/dev/null || true
    echo '== image verification =='
    cat "$EVIDENCE_DIR/s4-final-canon-img-verify.txt" 2>/dev/null || true
    echo '== expectation ledger =='
    cat "$MISMATCH_FILE" 2>/dev/null || true
  } > "$EVIDENCE_DIR/f12p17b-verdict.txt"
  local FINAL_STATUS=PASS vv
  for vv in "$V_AUTH" "$V_ENV" "$V_CAP" "$V_P17" "$V_NEC" "$V_RED" "$V_UBIND" "$V_NBIND" \
            "$V_UIN" "$V_TCPL" "$V_HLOOP" "$V_MGMT" "$V_CROSS" "$V_PORT" "$V_EGRESS" \
            "$V_CANON" "$V_IMG" "$V_FS" "$V_DELTA" "$V_HARNESS" "$V_RESTORE" "$V_CLEAN"; do
    [ "$vv" = PASS ] || FINAL_STATUS=FAILED
  done
  [ -z "$MIS_ALL" ] || FINAL_STATUS=FAILED
  if [ "$FINAL_STATUS" = PASS ]; then
    printf 'R7-F12P17B-VERDICT=PASS (all measured verdicts pass; reference security acceptance remains UNRESOLVED for explicit review)\n' \
      | tee "$EVIDENCE_DIR/f12p17b-final-status.txt"
  else
    printf 'R7-F12P17B-VERDICT=FAILED (measured verdict table or expectation ledger records the negative; every raw record is in the evidence set)\n' \
      | tee "$EVIDENCE_DIR/f12p17b-final-status.txt"
  fi
  say "S4: complete; final status=$FINAL_STATUS"
}

# ---- phase driver ----
for PHASE_FN in phase_p0 phase_s1 phase_s2 phase_s3 phase_s4; do
  "$PHASE_FN"
done
say 'R7-F12-P17b guest harness completed'
# __P17B_APPEND__
