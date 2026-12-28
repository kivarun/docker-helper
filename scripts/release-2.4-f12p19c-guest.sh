#!/bin/bash
# release-2.4-f12p19c-guest.sh — R7-F12-P19c BuildKit history configuration
# validation on the enforcing Tumbleweed VM.
#
# Authorized scope: validate the narrow per-operation BuildKit history-disable
# configuration against the exact 21-candidate prospective permanent policy:
# State A accepted P18 positive control, historical-candidate C-11 negative
# control, corrected-candidate full canonical BUILD/image/lifecycle, residual
# procfs classification, individual withdrawal controls, omitted-row
# re-evaluation, and byte-exact policy/config restoration. No new SELinux
# grant, no C-11/C-12 authority, no carrier/M_CAP/WLOBS aggregate, no runtime
# or reference pin change, no permanent policy edit.
set -Eeuo pipefail

P18_SELFTEST=0
P19C_SELFTEST=0
P19C_QUERY_SELFTEST=0
P19C_EMIT_COMPOSITION=0
P19C_BATCH_SELFTEST=0
P19C_STAGE_CONTROL_SELFTEST=0
[ "${1:-}" = '--authorization-selftest' ] && P18_SELFTEST=1
[ "${1:-}" = '--p19c-authorization-selftest' ] && P19C_SELFTEST=1
[ "${1:-}" = '--p19c-query-selftest' ] && P19C_QUERY_SELFTEST=1
[ "${1:-}" = '--emit-p19c-composition' ] && P19C_EMIT_COMPOSITION=1
[ "${1:-}" = '--p19c-batch-selftest' ] && P19C_BATCH_SELFTEST=1
[ "${1:-}" = '--p19c-stage-control-selftest' ] && P19C_STAGE_CONTROL_SELFTEST=1

PREFIX='[release-2.4-f12p19c]'
say()  { printf '%s %s\n' "$PREFIX" "$*"; }
fail() { printf '%s FAILED: %s\n' "$PREFIX" "$*" >&2; exit 1; }
conflict() {
  printf '%s R7-F12P19C-CONFLICT: %s\n' "$PREFIX" "$*" >&2
  if [ -n "${EVIDENCE_DIR:-}" ] && [ -d "${EVIDENCE_DIR:-}" ]; then
    printf 'R7-F12P19C-CONFLICT: %s\n' "$*" >> "$EVIDENCE_DIR/conflicts.txt" 2>/dev/null || true
  fi
  exit 1
}
trap 'printf "[release-2.4-f12p19c] ERR rc=%d line=%d cmd=%s\n" "$?" "$LINENO" "${BASH_COMMAND:-?}" >&2' ERR

if [ "$P18_SELFTEST" = 0 ] && [ "$P19C_SELFTEST" = 0 ] && [ "$P19C_QUERY_SELFTEST" = 0 ] && [ "$P19C_EMIT_COMPOSITION" = 0 ] && [ "$P19C_BATCH_SELFTEST" = 0 ] && [ "$P19C_STAGE_CONTROL_SELFTEST" = 0 ] && [ "${R7_POLLER_SELFTEST:-0}" = 0 ] && [ "${R7_POLLER_INTERRUPT_SELFTEST:-0}" = 0 ] && [ "${R7_POLLER_TERMINATION_SELFTEST:-0}" = 0 ]; then
  : "${R7_ARTIFACT:?R7_ARTIFACT required}"
  : "${R7_ARTIFACT_SHA256:?R7_ARTIFACT_SHA256 required}"
  : "${F12P19C_EXPECTED_PP_SHA256:?F12P19C_EXPECTED_PP_SHA256 required}"
  : "${F12P19C_BASELINE_RPM:?F12P19C_BASELINE_RPM required}"
  : "${F12P19C_BASELINE_RPM_SHA256:?F12P19C_BASELINE_RPM_SHA256 required}"
  F12P18_EXPECTED_PP_SHA256="$F12P19C_EXPECTED_PP_SHA256"
  : "${R7_EVIDENCE_DIR:?R7_EVIDENCE_DIR required}"
fi

RPM="${R7_ARTIFACT:-}"
EVIDENCE_DIR="${R7_EVIDENCE_DIR:-}"
STATE_DIR="${F12P19C_STATE_DIR:-/var/lib/docker-helper-f12p19c-state}"
if [ "$P19C_SELFTEST" = 1 ] || [ "$P19C_QUERY_SELFTEST" = 1 ] || [ "$P19C_BATCH_SELFTEST" = 1 ] || [ "$P19C_STAGE_CONTROL_SELFTEST" = 1 ]; then
  EVIDENCE_DIR="${R7_EVIDENCE_DIR:-$(mktemp -d /tmp/f12p19c-selftest-evidence.XXXXXX)}"
  STATE_DIR="${F12P19C_STATE_DIR:-$(mktemp -d /tmp/f12p19c-selftest-state.XXXXXX)}"
fi
P19C_CONTRACT_ID='r7-f12p19c-staged-v1'
P19C_STAGE="${R7_F12P19C_STAGE:-}"
P19C_QUALIFY="${R7_F12P19C_QUALIFY:-0}"
P19C_QUALIFY_BASELINE_RPM_SHA="${R7_F12P19C_QUALIFY_BASELINE_RPM_SHA256:-}"
P19C_SOURCE_COMMIT="${R7_SOURCE_COMMIT:-}"
P19C_STAGE_START_EPOCH="${R7_F12P19C_ATTEMPT_START_EPOCH:-$(date +%s)}"
P19C_OUTER_TIMEOUT="${R7_F12P19C_OUTER_TIMEOUT_SECONDS:-660}"
P19C_RESTORATION_RESERVE="${R7_F12P19C_RESTORATION_RESERVE_SECONDS:-120}"
P19C_STAGE_SAFETY="${R7_F12P19C_STAGE_SAFETY_SECONDS:-20}"
P19C_EXPERIMENT_DEADLINE_EPOCH=$((P19C_STAGE_START_EPOCH + P19C_OUTER_TIMEOUT - P19C_RESTORATION_RESERVE - P19C_STAGE_SAFETY))
P19C_RESTORATION_DEADLINE_EPOCH=$((P19C_STAGE_START_EPOCH + P19C_OUTER_TIMEOUT - P19C_STAGE_SAFETY))
P19C_STAGE_ACTIVE=0
P19C_STAGE_FINALIZED=0
P19C_RESTORING=0
P19C_STAGE_START_VERIFIED=0
P19C_INPUT_CHECKPOINT_PATH=''
P19C_INPUT_EVIDENCE_DIR=''
P19C_INPUT_CHECKPOINT_SHA=''
P19C_INPUT_STAGE=0
P19C_REF_REPO_ID='refsnap20261219'
P19C_REF_RESTORE_STATE="$STATE_DIR/ref-kernel-restore-attempted"
P19C_REF_EVIDENCE_STATE="$STATE_DIR/ref-evidence"
P19C_DONTAUDIT_FLAG="$STATE_DIR/p19c-dontaudit-released"
POLICYPATH=/sys/fs/selinux/policy
CONSTRAINT_MODULE=docker-helper-fifo-rw-constraint
CONSTRAINT_CIL=/usr/share/selinux/docker-helper-fifo-rw-constraint.cil
CONSTRAINT_STATEMENT='mlsconstrain fifo_file { read write } (h1 dom h2 or t1 != mcs_constrained_type);'
MAIN_UNIT=docker-helper.service
WL_DOMAIN=docker_helper_builder_workload_t
PRINCIPAL="${SUDO_USER:-}"
PRINCIPAL_HOME="$( { getent passwd "$PRINCIPAL" 2>/dev/null || true; } | cut -d: -f6)"
WS="$PRINCIPAL_HOME/r7-f12p19c-ws"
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
M_WLNET=docker_helper_diag_f12p18_net12
M19A_BASE=docker_helper_diag_f12p19c_prospective
M19A_ROW_PREFIX=docker_helper_diag_f12p19c_row

P18_SNAPSHOT=20261219
P18_KERNEL='7.3.9-1-default'
P18_POLICY_SHA='64d13615dd9dda59d10dd592c5b769a0308166b9ca0aeeab44a7b2837265372c'
P18_RPM_SHA='0df06f49225e2ba25402b7adbdd6926fe404e66ea8ff511a2a2ad26b8516ebc9'
P18_PP_SHA='83eb08a7280a5ddc38f307a333a3ad09118f3375eeb3905bf6b390fa19f91fb7'
P18_WRAPPER_SHA='a85f1cd5dda8d16d3fc1a82f9f2a14f2758744bd39ab255523218664d9279c8d'
P18_RUNTIME_SHA='f0165f1dbec2f1f7b1fc7e4b55a33e3742fa70e416ea6651f2274e98a7195b33'
P18_ROW_IDS=(udp_create udp_bind udp_node_bind udp_write udp_read udp_connect tcp_create tcp_connect tcp_getopt tcp_http_name_connect tcp_write tcp_read)
P18_ROW_CLASSES=(udp_socket udp_socket udp_socket udp_socket udp_socket udp_socket tcp_socket tcp_socket tcp_socket tcp_socket tcp_socket tcp_socket)
P18_ROW_PERMS=(create bind node_bind write read connect create connect getopt name_connect write read)
P18_ROW_TARGETS=(self self node_t self self self self self self http_port_t self self)
P18_ROWS=(
  "(allow docker_helper_builder_workload_t self (udp_socket (create)))"
  "(allow docker_helper_builder_workload_t self (udp_socket (bind)))"
  "(allow docker_helper_builder_workload_t node_t (udp_socket (node_bind)))"
  "(allow docker_helper_builder_workload_t self (udp_socket (write)))"
  "(allow docker_helper_builder_workload_t self (udp_socket (read)))"
  "(allow docker_helper_builder_workload_t self (udp_socket (connect)))"
  "(allow docker_helper_builder_workload_t self (tcp_socket (create)))"
  "(allow docker_helper_builder_workload_t self (tcp_socket (connect)))"
  "(allow docker_helper_builder_workload_t self (tcp_socket (getopt)))"
  "(allow docker_helper_builder_workload_t http_port_t (tcp_socket (name_connect)))"
  "(allow docker_helper_builder_workload_t self (tcp_socket (write)))"
  "(allow docker_helper_builder_workload_t self (tcp_socket (read)))"
)
P18_FORBIDDEN_PERMS='listen accept name_bind setopt'
P18_HTTP_PIDS=()
P18_UDP_LISTENER_PID=''
P18_OCI_POLLER_PID=''
P18_NETNS_POLLER_PID=''
P18_OVERLAP_PID=''
P18_CAP_PID=''
P18_ATTR_PID=''
P18_LABEL_PID=''
P18_INTEGRITY_PID=''
P18_MOUNTINFO_PID=''
P18_META_PID=''
P19C_CONFIG_PID=''
P18_STRACE_DAEMON_PID=''
P18_STRACE_BUILDER_PID=''

p18_reject_forbidden_tokens() {
  local r="$1" p
  for p in $P18_FORBIDDEN_PERMS; do
    if printf '%s\n' "$r" | grep -aqE "\\(${p}[ )]| ${p}[ )]"; then
      conflict "forbidden permission '$p' outside the exact P18 envelope: $r"
    fi
  done
}
p18_validate_subset() {
  local line r ok
  [ -f "$1" ] || conflict "authorization inventory file missing: $1"
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    case "$line" in '(allow '*) ;; *) conflict "non-allow inventory line: $line" ;; esac
    p18_reject_forbidden_tokens "$line"
    ok=0
    for r in "${P18_ROWS[@]}"; do
      if [ "$line" = "$r" ]; then ok=1; break; fi
    done
    [ "$ok" = 1 ] || conflict "authority outside the exact P18 envelope: $line"
  done < "$1"
}
p18_validate_exact() {
  local r n
  p18_validate_subset "$1"
  for r in "${P18_ROWS[@]}"; do
    grep -qxF -- "$r" "$1" || conflict "exact P18 inventory missing row: $r"
  done
  n="$(grep -acE '^\(allow ' "$1" || true)"
  [ "$n" = 12 ] || conflict "exact P18 inventory must contain 12 rows (measured $n)"
}
p18_manifest_get() {
  { grep -aE "^$2=" "$1" 2>/dev/null || true; } | head -1 | cut -d= -f2-
}
p18_manifest_anchor_diff() {
  local f="$1" out="" v p k want got
  local -a pairs=(
    "reference.snapshot|$P18_SNAPSHOT"
    "reference.kernel.release|$P18_KERNEL"
    "reference.policy.sha256|$P18_POLICY_SHA"
    "reference.candidate.rpm.sha256|$P18_RPM_SHA"
    "reference.pp.sha256|$P18_PP_SHA"
    "reference.wrapper.sha256|$P18_WRAPPER_SHA"
    "reference.pinned-runtime.sha256|$P18_RUNTIME_SHA"
    "reference.pkg.rootlesskit|rootlesskit-3.4.0-1.1.x86_64"
    "reference.pkg.slirp4netns|slirp4netns-1.3.4-1.3.x86_64"
  )
  for p in "${pairs[@]}"; do
    k="${p%%|*}"; want="${p#*|}"
    got="$(p18_manifest_get "$f" "$k")"
    [ "$got" = "$want" ] || out="$out $k(expected=$want measured=${got:-missing})"
  done
  printf '%s' "$out"
}
p18_authorization_selftest() {
  local tmp bad n=0 i saved_evidence="${EVIDENCE_DIR:-}"
  tmp="$(mktemp -d /tmp/f12p18-authselftest.XXXXXX)"
  EVIDENCE_DIR="$tmp"
  : > "$tmp/exact.cil"
  for i in "${!P18_ROWS[@]}"; do printf '%s\n' "${P18_ROWS[$i]}" >> "$tmp/exact.cil"; done
  p18_validate_exact "$tmp/exact.cil"
  head -n 11 "$tmp/exact.cil" > "$tmp/subset.cil"
  p18_validate_subset "$tmp/subset.cil"
  if ( p18_validate_exact "$tmp/subset.cil" ) 2>"$tmp/err"; then
    fail "authorization self-test: incomplete inventory accepted as exact"
  fi
  grep -aq 'R7-F12P19C-CONFLICT' "$tmp/err" || fail "authorization self-test: missing conflict marker"
  local -a badrows=(
    "(allow docker_helper_builder_workload_t self (udp_socket (create listen)))"
    "(allow docker_helper_builder_workload_t self (tcp_socket (accept)))"
    "(allow docker_helper_builder_workload_t http_port_t (udp_socket (name_bind)))"
    "(allow docker_helper_builder_workload_t self (tcp_socket (setopt)))"
    "(allow docker_helper_builder_workload_t http_port_t (udp_socket (bind)))"
    "(allow docker_helper_builder_workload_t self (udp_socket (node_bind)))"
    "(allow docker_helper_builder_workload_t self (udp_socket (getattr)))"
    "(allow docker_helper_builder_workload_t http_port_t (tcp_socket (name_bind)))"
    "(allow docker_helper_builder_workload_t node_t (tcp_socket (name_connect)))"
    "(allow docker_helper_buildkitd_t self (udp_socket (create)))"
    "(allow docker_helper_builder_workload_t self (unix_stream_socket (create)))"
    "(allow docker_helper_builder_workload_t self (udp_socket (create))) # extra"
  )
  for bad in "${badrows[@]}"; do
    n=$((n + 1))
    printf '%s\n' "$bad" > "$tmp/bad-$n.cil"
    if ( p18_validate_subset "$tmp/bad-$n.cil" ) 2>"$tmp/bad-$n.err"; then
      fail "authorization self-test: forbidden row accepted: $bad"
    fi
    grep -aq 'R7-F12P19C-CONFLICT' "$tmp/bad-$n.err" \
      || fail "authorization self-test: rejected row did not emit conflict marker: $bad"
  done
  cat > "$tmp/manifest.ok" <<EOF
reference.snapshot=$P18_SNAPSHOT
reference.kernel.release=$P18_KERNEL
reference.policy.sha256=$P18_POLICY_SHA
reference.candidate.rpm.sha256=$P18_RPM_SHA
reference.pp.sha256=$P18_PP_SHA
reference.wrapper.sha256=$P18_WRAPPER_SHA
reference.pinned-runtime.sha256=$P18_RUNTIME_SHA
reference.pkg.rootlesskit=rootlesskit-3.4.0-1.1.x86_64
reference.pkg.slirp4netns=slirp4netns-1.3.4-1.3.x86_64
EOF
  [ -z "$(p18_manifest_anchor_diff "$tmp/manifest.ok")" ] || fail "self-test: exact anchors did not match"
  sed 's/^reference.snapshot=.*/reference.snapshot=20261210/' "$tmp/manifest.ok" > "$tmp/manifest.bad1"
  [ -n "$(p18_manifest_anchor_diff "$tmp/manifest.bad1")" ] || fail "self-test: changed snapshot accepted"
  sed 's/^reference.policy.sha256=.*/reference.policy.sha256=7a9bb843/' "$tmp/manifest.ok" > "$tmp/manifest.bad2"
  [ -n "$(p18_manifest_anchor_diff "$tmp/manifest.bad2")" ] || fail "self-test: changed policy accepted"
  rm -rf "$tmp"
  EVIDENCE_DIR="$saved_evidence"
  printf 'AUTHORIZATION-SELFTEST=PASS\n'
}

if [ "$P18_SELFTEST" = 1 ]; then
  p18_authorization_selftest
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
    r1) printf '%s' 'r1[.-]|base-policy[.-]|capability[.-]|execprobe[.-]|key[.-]' ;;
    r2) printf '%s' 'r2[.-]|fromonly[.-]|integrity[.-]|mountinfo[.-]' ;;
    s2) printf '%s' 's2[.-]|canon-full[.-]|canon12[.-]|udp[.-]|withdraw[.-]|reduced[.-]' ;;
    s3) printf '%s' 's3[.-]|iso[.-]|egress[.-]|port[.-]|crossop[.-]' ;;
    s4) printf '%s' 'final[.-]|fs[.-]|policyr[.-]|cleanup[.-]|s4[.-]|completeness[.-]' ;;
    a) printf '%s' 'a[.-]|statea[.-]' ;;
    b) printf '%s' 'b[.-]|stateb[.-]' ;;
    c) printf '%s' 'c[.-]|statec[.-]' ;;
    w) printf '%s' 'w[.-]|statew[.-]' ;;
    v) printf '%s' 'v[.-]|obs[.-]' ;;
    z) printf '%s' 'z[.-]|statez[.-]' ;;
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
  for ph in p0 a b c w v z; do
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
  local v="${2:-}"
  case "$v" in
    ''|*[!0-9]*|0)
      printf '%s: expected=present measured=%s MISMATCH\n' "$1" "${v:-absent}" >> "$MISMATCH_FILE"
      ;;
    *)
      printf '%s: expected=present measured=%s MATCH\n' "$1" "$v" >> "$MISMATCH_FILE"
      ;;
  esac
}
count_grep() { { grep -aF -- "$1" "$2" 2>/dev/null || true; } | wc -l; }
policy_sha() { sha256sum "$POLICYPATH" | awk '{print $1}'; }
arm_rc() { sed 's/^rc=//' "$EVIDENCE_DIR/$1.rc" 2>/dev/null || echo unknown; }
extract_since() {
  local file="$1" t0="$2" out="$3" f
  {
    for f in "$file" "$file".1 "$file".2 "$file".3 "$file".4; do
      if [ -r "$f" ]; then cat "$f" 2>/dev/null || true; fi
      if [ -r "$f.gz" ]; then gzip -dc "$f.gz" 2>/dev/null || true; fi
    done
  } | awk -v t0="$t0" '{
    if (match($0, /msg=audit\([0-9]+\./)) {
      ep = substr($0, RSTART + 10, RLENGTH - 11) + 0
      if (ep >= t0 + 0) print
    }
  }' > "$out"
  return 0
}
p18_module_listed() { semodule -l 2>/dev/null | grep -aq "^$1"; }
module_loaded() {
  p18_module_listed "$1" && return 0
  sleep 1
  p18_module_listed "$1" && return 0
  sleep 2
  p18_module_listed "$1"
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
write_cil_file_only() { # module cil -> writes and prints /tmp/<module>.cil
  local m="$1" cil="$2" f
  f="/tmp/$m.cil"
  printf '%s\n' "$cil" > "$f"
  cp "$f" "$EVIDENCE_DIR/$(basename "$f")"
  printf '%s\n' "$f"
}
p19c_batch_load_files() { # label files... -> one priority-400 semodule transaction
  local label="$1"; shift
  local files=("$@") f m rc=0
  [ "${#files[@]}" -gt 0 ] || fail "$label: no CIL files to load"
  semodule -X 400 -i "${files[@]}" > "$EVIDENCE_DIR/$label-load.log" 2>&1 || rc=$?
  if [ "$rc" != 0 ]; then
    { echo '== batch load log =='; cat "$EVIDENCE_DIR/$label-load.log"; semodule -l 2>&1 || true; } \
      > "$EVIDENCE_DIR/$label-notlisted.txt" 2>&1
    tail -4 "$EVIDENCE_DIR/$label-load.log"
    fail "$label batch module load failed rc=$rc"
  fi
  for f in "${files[@]}"; do
    m="$(basename "$f" .cil)"
    if ! module_loaded "$m"; then
      { echo '== batch load log =='; cat "$EVIDENCE_DIR/$label-load.log"; semodule -l 2>&1 || true; } \
        > "$EVIDENCE_DIR/$label-notlisted.txt" 2>&1
      fail "$label module not listed after batch load: $m"
    fi
  done
}
p19c_batch_remove_modules() { # label modules...
  local label="$1"; shift
  local mods=("$@") m rc=0
  [ "${#mods[@]}" -gt 0 ] || return 0
  semodule -r "${mods[@]}" > "$EVIDENCE_DIR/$label-remove.log" 2>&1 || rc=$?
  if [ "$rc" != 0 ]; then
    for m in "${mods[@]}"; do
      if p18_module_listed "$m"; then
        semodule -r "$m" >> "$EVIDENCE_DIR/$label-remove.log" 2>&1 || true
      fi
    done
  fi
}
unload_verified() {
  p18_module_listed "$1" || return 0
  semodule -r "$1" || fail "$1 failed to unload"
  ! p18_module_listed "$1" || fail "$1 still listed after unload"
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
  local files=()
  files+=("$(write_cil_file_only "$M_CAP" "$(mcap_cil)")")
  files+=("$(write_cil_file_only "$CARRIER" "$(carrier_cil)")")
  files+=("$(write_cil_file_only "$V_MIN" "$(vmin_cil)")")
  files+=("$(write_cil_file_only "$M_KC" "$(kc_cil)")")
  files+=("$(write_cil_file_only "$M_KS" "$(ks_cil)")")
  files+=("$(write_cil_file_only "$M_KV" "$(kv_cil)")")
  files+=("$(write_cil_file_only "$M_KSP" "$(ksp_cil)")")
  files+=("$(write_cil_file_only "$M_FORK" "$(fork_cil)")")
  files+=("$(write_cil_file_only "$M_SELFCH" "$(selfch_cil)")")
  files+=("$(write_cil_file_only "$M_W7" "$(w7_cil)")")
  files+=("$(write_cil_file_only "$M_NULL" "$(null_cil)")")
  files+=("$(write_cil_file_only "$M_SNAPTYPE" "$(snaptype_cil)")")
  files+=("$(write_cil_file_only "$M_SNAPBK" "$(snapbk_cil)")")
  files+=("$(write_cil_file_only "$M_SNAPMGR" "$(snapmgr_cil)")")
  files+=("$(write_cil_file_only "$M_SNAPCONT" "$(snapcont_cil)")")
  files+=("$(write_cil_file_only "$M_SNAPEXEC" "$(snapexec_cil)")")
  files+=("$(write_cil_file_only "$M_WLOBS" "$(wlobs_cil)")")
  files+=("$(write_cil_file_only "$M_MINREAD" "$(minread_cil)")")
  p19c_batch_load_files "accepted-r3-composition-batch-load" "${files[@]}"
}

unload_all_diag() {
  local m mods=()
  for m in "$M_WLNET" "$M_SNAPCONT" "$M_SNAPEXEC" "$M_WLOBS" "$M_MINREAD" "$M_SNAPMGR" "$M_SNAPBK" "$M_SNAPTYPE" \
           "$M_NULL" "$M_W7" "$M_SELFCH" "$M_FORK" "$M_KSP" "$M_KV" "$M_KS" "$M_KC" \
           "$V_MIN" "$CARRIER" "$M_CAP"; do
    if p18_module_listed "$m"; then mods+=("$m"); fi
  done
  p19c_batch_remove_modules "all-diag-batch-remove" "${mods[@]}"
  for m in "${mods[@]}"; do
    ! p18_module_listed "$m" || fail "$m still listed after unload"
  done
}

diag_phase_normalize() {
  semodule -B > "$EVIDENCE_DIR/$1-normalize-B.log" 2>&1 || true
  unload_all_diag
  sleep 1
  [ "$(policy_sha)" = "$(cat "$STATE_DIR/policy-sha-base")" ] \
    || fail "$1: the normalized loaded sha is not the p0 base"
}

p18_write_full12() { # $1=outfile
  local out="$1" i
  : > "$out"
  for i in "${!P18_ROWS[@]}"; do printf '%s\n' "${P18_ROWS[$i]}" >> "$out"; done
}
p18_load_net_rows() { # $1=cil file $2=tag
  local file="$1" tag="$2"
  p18_validate_subset "$file"
  module_loaded "$V_MIN" || fail "p18_load_net_rows: workload type module not loaded"
  cp "$file" "$EVIDENCE_DIR/$tag-rows.cil"
  if ! grep -aqE '^\(allow ' "$file"; then
    p18_unload_net
    return 0
  fi
  write_cil_module "$M_WLNET" "$(cat "$file")"
  module_loaded "$M_WLNET" || fail "p18_load_net_rows: $M_WLNET not listed after load"
}
p18_unload_net() { if p18_module_listed "$M_WLNET"; then unload_verified "$M_WLNET"; fi; }
p18_load_full12() { p18_unload_net; p18_load_net_rows "$STATE_DIR/full12.cil" full12-restore; }
p18_restore_constraint() {
  if [ "${CONSTRAINT_MISSING:-0}" = 1 ]; then
    semodule -X 400 -i "$CONSTRAINT_CIL" > "$EVIDENCE_DIR/constraint-restore-trap.log" 2>&1 || true
    CONSTRAINT_MISSING=0
  fi
}
p18_cleanup() {
  r7_boundary cleanup-start
  p18_stop_pollers 2>/dev/null || true
  p18_http_stop_all 2>/dev/null || true
  p18_restore_constraint 2>/dev/null || true
  r7_boundary cleanup-end
}
trap 'p18_cleanup' EXIT

# ---- static syscall-reporting probe ----
p18_write_probe_source() {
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
  if (rc == 0) snprintf(bound, sizeof(bound), "%s", req);
  printf("TEST=udp-bind REQ=%s SOCKET_RC=0 BIND_RC=%d BIND_ERRNO=%d BOUND=%s\n",
         req, rc, e, bound);
  fflush(stdout); close(s);
  return rc;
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
  if (brc == 0) snprintf(bound, sizeof(bound), "%s", req);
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
  if (brc == 0) snprintf(bound, sizeof(bound), "%s:%u", addr, port);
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
p18_compile_probe() {
  local src="$STATE_DIR/f12p18-probe.c" bin="$STATE_DIR/f12p18-probe-bin"
  [ -x "$bin" ] && [ -s "$EVIDENCE_DIR/probe-bin.sha256" ] && return 0
  p18_write_probe_source "$src"
  cp "$src" "$EVIDENCE_DIR/f12p18-probe.c"
  gcc -O1 -static -o "$bin" "$src" 2> "$EVIDENCE_DIR/probe-gcc.log" \
    || { tail -20 "$EVIDENCE_DIR/probe-gcc.log"; fail "P18 syscall probe compile failed"; }
  chmod 0755 "$bin"
  sha256sum "$bin" > "$EVIDENCE_DIR/probe-bin.sha256"
}
# ---- endpoints and samplers ----
p18_host_primary_ip() {
  ip -4 -o addr show 2>/dev/null | awk '$2 !~ /^(lo|docker0|virbr)/ {split($4,a,"/"); print a[1]; exit}' | head -1
}
p18_host_bridge_ip() {
  ip -4 -o addr show docker0 2>/dev/null | awk '{split($4,a,"/"); print a[1]; exit}'
}
P18_HTTP_PIDS=()
P18_UDP_LISTENER_PID=''
p18_http_listener_start() { # $1=port $2=bind-addr $3=log-name $4=dir
  mkdir -p "$4"
  printf 'p18-host-observer-token\n' > "$4/observer.txt"
  ( cd "$4" && exec python3 -m http.server "$1" --bind "$2" ) >"$EVIDENCE_DIR/$3.log" 2>&1 &
  local pid=$!
  for _ in $(seq 1 30); do
    if { ss -ltn 2>/dev/null || true; } | grep -aq ":$1 "; then break; fi
    sleep 0.2
  done
  kill -0 "$pid" 2>/dev/null || fail "the $3 listener did not start"
  echo "$pid"
}
p18_http_listener_hits() { { grep -ac 'GET ' "$EVIDENCE_DIR/$1.log" 2>/dev/null || true; } | head -1; }
p18_http_stop_all() {
  local p
  for p in "${P18_HTTP_PIDS[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done
  P18_HTTP_PIDS=()
  if [ -n "${P18_UDP_LISTENER_PID:-}" ]; then
    kill "$P18_UDP_LISTENER_PID" 2>/dev/null || true
    P18_UDP_LISTENER_PID=''
  fi
  wait 2>/dev/null || true
  return 0
}
p18_udp_listener_start() { # $1=port $2=logfile -> prints pid
  cat > "$STATE_DIR/p18-udp-listener.py" <<'PYUDP'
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
  ( python3 "$STATE_DIR/p18-udp-listener.py" "$1" "$2" >/dev/null 2>&1 ) &
  local pid=$!
  for _ in $(seq 1 30); do
    grep -aq 'ready port=' "$2" 2>/dev/null && break
    kill -0 "$pid" 2>/dev/null || return 1
    sleep 0.2
  done
  echo "$pid"
}
p18_http_tcp_ports() {
  { semanage port -l 2>/dev/null || true; } \
    | awk '$1=="http_port_t" && $2=="tcp" {
        for (i=3; i<=NF; i++) { gsub(/,/, "", $i); print $i }
      }' 2>/dev/null | sort -n | uniq
}
P18_PROC_ROOT="${P18_PROC_ROOT:-/proc}"
P18_BUILDER_CGROUP_ROOT="${P18_BUILDER_CGROUP_ROOT:-/sys/fs/cgroup/system.slice/docker-helper-builder.service}"

p18_now_hms() {
  local __var="$1" __e="${EPOCHREALTIME:-}"
  if [ -n "$__e" ]; then
    printf -v "$__var" '%(%H:%M:%S)T.%s' -1 "${__e#*.}"
  else
    printf -v "$__var" '%(%H:%M:%S)T' -1
  fi
}

p18_now_ns() {
  local __var="$1" __e="${EPOCHREALTIME:-}" __sec __frac
  if [[ "$__e" =~ ^([0-9]+)\.([0-9]+)$ ]]; then
    __sec="${BASH_REMATCH[1]}"
    __frac="${BASH_REMATCH[2]}"
    while [ "${#__frac}" -lt 9 ]; do __frac="${__frac}0"; done
    printf -v "$__var" '%s' "${__sec}${__frac:0:9}"
  else
    printf -v "$__var" '%s' "$(date +%s%N)"
  fi
}

p18_redact_string() {
  local -n __ref="$1"
  while [[ "$__ref" =~ dht_[A-Za-z0-9]+ ]]; do
    __ref="${__ref/"${BASH_REMATCH[0]}"/[REDACTED]}"
  done
}

p18_read_proc_attr() {
  local __path="$1" __var="$2" __v=""
  IFS= read -r -d '' __v 2>/dev/null < "$__path" || true
  __v="${__v%$'\n'}"
  printf -v "$__var" '%s' "$__v"
}

p18_read_proc_line() {
  local __path="$1" __var="$2" __v=""
  IFS= read -r __v 2>/dev/null < "$__path" || true
  __v="${__v%$'\n'}"
  printf -v "$__var" '%s' "$__v"
}

p18_read_proc_cmdline() {
  local __path="$1" __var="$2" __redact="${3:-1}" __out="" __arg
  if [ -r "$__path" ]; then
    while IFS= read -r -d '' __arg 2>/dev/null; do
      if [ "$__redact" = 1 ]; then p18_redact_string __arg; fi
      __out+="${__out:+ }$__arg"
    done < "$__path" || true
  fi
  printf -v "$__var" '%s' "$__out"
}

p18_proc_starttime_var() {
  local __pid="$1" __var="$2" __line="" __rest="" __out
  local -a __f=()
  [ -r "$P18_PROC_ROOT/$__pid/stat" ] || return 1
  { IFS= read -r __line < "$P18_PROC_ROOT/$__pid/stat"; } 2>/dev/null || return 1
  __rest="${__line##*) }"
  [ "$__rest" != "$__line" ] || return 1
  IFS=' ' read -r -a __f <<< "$__rest" || true
  [ "${#__f[@]}" -ge 20 ] || return 1
  __out="${__f[19]}"
  printf -v "$__var" '%s' "$__out"
}

p18_collect_candidate_pids() {
  local -n __out="$1"
  __out=()
  local __pid __f __cgroup_seen=0 __gs=0 __ng=0
  local -A __seen=()
  shopt -q globstar && __gs=1
  shopt -q nullglob && __ng=1
  shopt -s globstar nullglob
  if [ -d "$P18_BUILDER_CGROUP_ROOT" ]; then
    for __f in "$P18_BUILDER_CGROUP_ROOT/cgroup.procs" "$P18_BUILDER_CGROUP_ROOT"/**/cgroup.procs; do
      [ -r "$__f" ] || continue
      __cgroup_seen=1
      while IFS= read -r __pid; do
        [[ "$__pid" =~ ^[0-9]+$ ]] || continue
        [ -z "${__seen[$__pid]:-}" ] || continue
        __seen[$__pid]=1
        __out+=("$__pid")
      done < "$__f"
    done
    if [ "$__cgroup_seen" = 1 ]; then
      [ "$__gs" = 1 ] || shopt -u globstar
      [ "$__ng" = 1 ] || shopt -u nullglob
      return 0
    fi
  fi
  for __f in "$P18_PROC_ROOT"/[0-9]*; do
    __pid="${__f##*/}"
    [[ "$__pid" =~ ^[0-9]+$ ]] || continue
    __out+=("$__pid")
  done
  [ "$__gs" = 1 ] || shopt -u globstar
  [ "$__ng" = 1 ] || shopt -u nullglob
}

r7_boundary() { # $1=type $2=detail
  local __ts
  printf -v __ts '%(%Y-%m-%dT%H:%M:%SZ)T' -1
  printf '%s R7-BOUNDARY t=%s type=%s %s\n' "$PREFIX" "$__ts" "$1" "${2:-}"
}

p18_bounded_now_ms() { # $1=var
  local __var="$1" __e="${EPOCHREALTIME:-}" __sec __frac
  if [[ "$__e" =~ ^([0-9]+)\.([0-9]+)$ ]]; then
    __sec="${BASH_REMATCH[1]}"
    __frac="${BASH_REMATCH[2]}"
    while [ "${#__frac}" -lt 3 ]; do __frac="${__frac}0"; done
    printf -v "$__var" '%s' "${__sec}${__frac:0:3}"
  else
    printf -v "$__var" '%s' "$(date +%s%3N)"
  fi
}

p18_proc_state_var() { # pid var
  local __pid="$1" __var="$2" __line="" __rest=""
  [ -r "$P18_PROC_ROOT/$__pid/stat" ] || return 1
  { IFS= read -r __line < "$P18_PROC_ROOT/$__pid/stat"; } 2>/dev/null || return 1
  __rest="${__line##*) }"
  [ "$__rest" != "$__line" ] || return 1
  printf -v "$__var" '%s' "${__rest:0:1}"
}

p18_proc_ppid_var() { # pid var
  local __pid="$1" __var="$2" __line="" __rest="" __out
  local -a __f=()
  [ -r "$P18_PROC_ROOT/$__pid/stat" ] || return 1
  { IFS= read -r __line < "$P18_PROC_ROOT/$__pid/stat"; } 2>/dev/null || return 1
  __rest="${__line##*) }"
  [ "$__rest" != "$__line" ] || return 1
  IFS=' ' read -r -a __f <<< "$__rest" || true
  [ "${#__f[@]}" -ge 2 ] || return 1
  __out="${__f[1]}"
  printf -v "$__var" '%s' "$__out"
}

p18_collect_tree_identities() { # root assoc-array-name
  local __root="$1"
  local -n __idmap="$2"
  local -a __queue=("$__root")
  local -A __seen=()
  local __cur __child_file __kids __kid __st __ppid
  local -A __children=()
  local __saw_children=0
  __idmap=()
  while [ "${#__queue[@]}" -gt 0 ]; do
    __cur="${__queue[0]}"
    __queue=("${__queue[@]:1}")
    [ -z "${__seen[$__cur]:-}" ] || continue
    __seen["$__cur"]=1
    if p18_proc_starttime_var "$__cur" __st; then
      __idmap["$__cur"]="$__st"
    elif [ "$__cur" = "$__root" ]; then
      __idmap["$__root"]=""
    fi
    for __child_file in "$P18_PROC_ROOT/$__cur/task"/*/children; do
      [ -r "$__child_file" ] || continue
      __saw_children=1
      __kids=""
      IFS= read -r __kids < "$__child_file" 2>/dev/null || true
      [ -n "$__kids" ] || continue
      for __kid in $__kids; do
        [[ "$__kid" =~ ^[0-9]+$ ]] || continue
        [ -z "${__seen[$__kid]:-}" ] || continue
        __queue+=("$__kid")
      done
    done
  done
  if [ "$__saw_children" = 0 ] && [ -d "$P18_PROC_ROOT" ]; then
    local __pf
    for __pf in "$P18_PROC_ROOT"/[0-9]*; do
      __kid="${__pf##*/}"
      [[ "$__kid" =~ ^[0-9]+$ ]] || continue
      __ppid=""
      p18_proc_ppid_var "$__kid" __ppid || continue
      __children["$__kid"]="$__ppid"
    done
    local __changed=1
    while [ "$__changed" = 1 ]; do
      __changed=0
      for __kid in "${!__children[@]}"; do
        __ppid="${__children[$__kid]}"
        if [ -n "${__seen[$__ppid]:-}" ] && [ -z "${__seen[$__kid]:-}" ]; then
          __seen["$__kid"]=1
          __st=""
          if p18_proc_starttime_var "$__kid" __st; then __idmap["$__kid"]="$__st"; fi
          __changed=1
        fi
      done
    done
  fi
}

p18_poller_identity_matches() { # pid expected-starttime
  local __pid="$1" __want="$2" __cur=""
  if [ -n "$__want" ]; then
    p18_proc_starttime_var "$__pid" __cur && [ "$__cur" = "$__want" ]
  else
    kill -0 "$__pid" 2>/dev/null
  fi
}

p18_poller_registry_add() {
  local __pid="$1" __dir="$STATE_DIR/r7-poller-pids" __st=""
  [ -n "$__pid" ] || return 0
  mkdir -p "$__dir"
  p18_proc_starttime_var "$__pid" __st || __st=""
  printf '%s\n' "$__st" > "$__dir/$__pid.start"
  r7_boundary observer-start "pid=$__pid"
}

p18_poller_stop_pid() {
  local __pid="$1" __dir="$STATE_DIR/r7-poller-pids" __want="" __cur="" __state="" __i
  local __grace_ms="${R7_POLLER_STOP_GRACE_MS:-1000}" __kill_grace_ms="${R7_POLLER_KILL_GRACE_MS:-500}"
  local __t0 __now __deadline __timed_out=0 __p __duration
  local -A __tree=() __extra=()
  [ -n "$__pid" ] || return 0
  if [ -r "$__dir/$__pid.start" ]; then
    IFS= read -r __want < "$__dir/$__pid.start" || true
  fi
  if [ -n "$__want" ]; then
    if ! p18_proc_starttime_var "$__pid" __cur; then
      rm -f "$__dir/$__pid.start"
      r7_boundary observer-stop "pid=$__pid outcome=already-gone"
      return 0
    fi
    if [ "$__cur" != "$__want" ]; then
      rm -f "$__dir/$__pid.start"
      r7_boundary observer-stop "pid=$__pid outcome=stale-identity"
      return 0
    fi
  fi
  r7_boundary observer-stop-request "pid=$__pid"
  p18_collect_tree_identities "$__pid" __tree
  p18_bounded_now_ms __t0
  for __p in "${!__tree[@]}"; do
    if p18_poller_identity_matches "$__p" "${__tree[$__p]}"; then
      kill -TERM "$__p" 2>/dev/null || true
    fi
  done
  __deadline=$((__t0 + __grace_ms))
  while :; do
    local __alive=0
    for __p in "${!__tree[@]}"; do
      if p18_poller_identity_matches "$__p" "${__tree[$__p]}"; then __alive=1; break; fi
    done
    [ "$__alive" = 0 ] && break
    p18_bounded_now_ms __now
    [ "$__now" -ge "$__deadline" ] && break
    sleep 0.02
  done
  p18_collect_tree_identities "$__pid" __extra
  for __p in "${!__extra[@]}"; do
    [ -n "${__tree[$__p]+x}" ] || __tree["$__p"]="${__extra[$__p]}"
  done
  for __p in "${!__tree[@]}"; do
    if p18_poller_identity_matches "$__p" "${__tree[$__p]}"; then
      kill -KILL "$__p" 2>/dev/null || true
    fi
  done
  p18_bounded_now_ms __now
  __deadline=$((__now + __kill_grace_ms))
  while :; do
    local __alive=0
    for __p in "${!__tree[@]}"; do
      if p18_poller_identity_matches "$__p" "${__tree[$__p]}"; then __alive=1; break; fi
    done
    [ "$__alive" = 0 ] && break
    p18_bounded_now_ms __now
    [ "$__now" -ge "$__deadline" ] && break
    sleep 0.02
  done
  for __p in "${!__tree[@]}"; do
    if p18_proc_state_var "$__p" __state && [ "$__state" = Z ]; then
      wait "$__p" 2>/dev/null || true
    elif ! p18_proc_starttime_var "$__p" __cur; then
      wait "$__p" 2>/dev/null || true
    fi
  done
  for __p in "${!__tree[@]}"; do
    if p18_poller_identity_matches "$__p" "${__tree[$__p]}"; then __timed_out=1; break; fi
  done
  rm -f "$__dir/$__pid.start"
  [ ! -e "$__dir/$__pid.start" ] || __timed_out=1
  p18_bounded_now_ms __now
  __duration=$((__now - __t0))
  if [ "$__timed_out" = 1 ]; then
    printf '%s R7-OBSERVER-TIMEOUT pid=%s duration_ms=%s\n' "$PREFIX" "$__pid" "$__duration" >&2
    { printf 'pid=%s duration_ms=%s\n' "$__pid" "$__duration"; } >> "$EVIDENCE_DIR/observer-timeouts.txt" 2>/dev/null || true
    r7_boundary observer-stop "pid=$__pid outcome=timeout duration_ms=$__duration"
    return 1
  fi
  r7_boundary observer-stop "pid=$__pid outcome=terminated duration_ms=$__duration"
  return 0
}

p18_poller_alive() {
  [ -n "${1:-}" ] && kill -0 "$1" 2>/dev/null
}

p18_oci_poller_start() {
  if p18_poller_alive "${P18_OCI_POLLER_PID:-}"; then return 0; fi
  (
    local end=$((SECONDS + 1800)) f key out
    while [ "$SECONDS" -lt "$end" ]; do
      for f in $(find "$BUILDER_STATE_ROOT/ops" -name config.json 2>/dev/null | head -6); do
        key="$(printf '%s' "$f" | sha256sum | cut -c1-12)"
        out="$EVIDENCE_DIR/oci-spec-$key.json"
        [ -f "$out" ] || cp -f "$f" "$out" 2>/dev/null || true
      done
      sleep 0.2
    done
  ) &
  P18_OCI_POLLER_PID=$!
  p18_poller_registry_add "$P18_OCI_POLLER_PID"
}

p18_netns_poller_start() {
  if p18_poller_alive "${P18_NETNS_POLLER_PID:-}"; then return 0; fi
  (
    local end=$((SECONDS + 1800)) pids=() pid ns cmd st st2
    while [ "$SECONDS" -lt "$end" ]; do
      p18_collect_candidate_pids pids
      for pid in "${pids[@]}"; do
        p18_proc_starttime_var "$pid" st || continue
        p18_read_proc_cmdline "$P18_PROC_ROOT/$pid/cmdline" cmd 1
        case "$cmd" in
          *slirp4netns*)
            ns="$(readlink "$P18_PROC_ROOT/$pid/ns/net" 2>/dev/null || true)"
            if [ -n "$ns" ] && p18_proc_starttime_var "$pid" st2 && [ "$st" = "$st2" ]; then printf '%s %s\n' "$pid" "$ns"; fi >> "$EVIDENCE_DIR/p18-slirp-netns-observations.txt"
            ;;
          *rootlesskit*)
            ns="$(readlink "$P18_PROC_ROOT/$pid/ns/net" 2>/dev/null || true)"
            if [ -n "$ns" ] && p18_proc_starttime_var "$pid" st2 && [ "$st" = "$st2" ]; then printf '%s %s\n' "$pid" "$ns"; fi >> "$EVIDENCE_DIR/p18-rootlesskit-netns-observations.txt"
            ;;
        esac
      done
      sleep 0.2
    done
  ) &
  P18_NETNS_POLLER_PID=$!
  p18_poller_registry_add "$P18_NETNS_POLLER_PID"
}

p18_overlap_poller_start() {
  if p18_poller_alive "${P18_OVERLAP_PID:-}"; then return 0; fi
  (
    local end=$((SECONDS + 1800)) pids=() pid st st2 cur ns cmd ts
    local -A seen=()
    while [ "$SECONDS" -lt "$end" ]; do
      p18_collect_candidate_pids pids
      for pid in "${pids[@]}"; do
        p18_proc_starttime_var "$pid" st || continue
        p18_read_proc_attr "$P18_PROC_ROOT/$pid/attr/current" cur
        [ -n "$cur" ] || continue
        case "$cur" in
          *"$WL_DOMAIN"*|*docker_helper_buildkitd_t*) ;;
          *) continue ;;
        esac
        ns="$(readlink "$P18_PROC_ROOT/$pid/ns/net" 2>/dev/null || true)"
        p18_read_proc_cmdline "$P18_PROC_ROOT/$pid/cmdline" cmd 1
        p18_proc_starttime_var "$pid" st2 || continue
        [ "$st" = "$st2" ] || continue
        local key="${pid}:${st}:${cur}:${ns}:${cmd}"
        [ -z "${seen[$key]:-}" ] || continue
        seen[$key]=1
        p18_now_ns ts
        printf '%s %s %s %s cmd=%s starttime=%s\n' "$ts" "$pid" "$cur" "$ns" "$cmd" "$st"
      done >> "$EVIDENCE_DIR/p18-overlap-observations.txt"
      sleep 0.05
    done
  ) &
  P18_OVERLAP_PID=$!
  p18_poller_registry_add "$P18_OVERLAP_PID"
}

p18_cap_sampler_start() {
  if p18_poller_alive "${P18_CAP_PID:-}"; then return 0; fi
  (
    local end=$((SECONDS + 1800)) pids=() pid st st2 cmd cur caps uidmap ts line
    local -A seen=()
    while [ "$SECONDS" -lt "$end" ] && [ ! -f "$EVIDENCE_DIR/cap-sampler-stop" ]; do
      p18_collect_candidate_pids pids
      for pid in "${pids[@]}"; do
        p18_proc_starttime_var "$pid" st || continue
        p18_read_proc_cmdline "$P18_PROC_ROOT/$pid/cmdline" cmd 1
        case "$cmd" in
          *rootlesskit*|*slirp4netns*) ;;
          *) continue ;;
        esac
        p18_read_proc_attr "$P18_PROC_ROOT/$pid/attr/current" cur
        caps=""
        while IFS= read -r line; do
          case "$line" in
            Name:*|CapInh:*|CapPrm:*|CapEff:*|CapBnd:*|CapAmb:*|NSpid:*|Uid:*|Gid:*) caps+="$line " ;;
          esac
        done < "$P18_PROC_ROOT/$pid/status" 2>/dev/null || true
        uidmap=""
        while IFS= read -r line; do uidmap+="${line};"; done < "$P18_PROC_ROOT/$pid/uid_map" 2>/dev/null || true
        p18_proc_starttime_var "$pid" st2 || continue
        [ "$st" = "$st2" ] || continue
        local key="${pid}:${st}:${cmd}:${cur}:${caps}:${uidmap}"
        [ -z "${seen[$key]:-}" ] || continue
        seen[$key]=1
        p18_now_ns ts
        printf '%s pid=%s cmd=%s current=%s %s uid_map=%s starttime=%s\n' "$ts" "$pid" "$cmd" "$cur" "$caps" "$uidmap" "$st"
      done >> "$EVIDENCE_DIR/p18-capability-observations.txt"
      sleep 0.005
    done
  ) &
  P18_CAP_PID=$!
  p18_poller_registry_add "$P18_CAP_PID"
}

p18_attr_poller_start() { # $1=outfile $2=diag-file
  if p18_poller_alive "${P18_ATTR_PID:-}"; then return 0; fi
  {
    local end=$((SECONDS+900)) pids=() pd c n=0 cur kc ex cmd st st2 ts
    local -A seen=()
    p18_now_hms ts
    printf 'poller-meta start=%s\n' "$ts"
    while [ "$SECONDS" -lt "$end" ]; do
      n=$((n+1))
      p18_collect_candidate_pids pids
      for pd in "${pids[@]}"; do
        p18_proc_starttime_var "$pd" st || continue
        p18_read_proc_line "$P18_PROC_ROOT/$pd/comm" c
        [ -n "$c" ] || continue
        case "$c" in
          runc:*)
            p18_read_proc_attr "$P18_PROC_ROOT/$pd/attr/current" cur
            p18_read_proc_attr "$P18_PROC_ROOT/$pd/attr/keycreate" kc
            p18_read_proc_attr "$P18_PROC_ROOT/$pd/attr/exec" ex
            p18_proc_starttime_var "$pd" st2 || continue
            [ "$st" = "$st2" ] || continue
            local key="${pd}:${st}:${c}:${cur}:${kc}:${ex}:"
            [ -z "${seen[$key]:-}" ] || continue
            seen[$key]=1
            p18_now_hms ts
            printf 't=%s pid=%s comm=%s current=%s keycreate=%s exec=%s starttime=%s\n' \
              "$ts" "$pd" "$c" "$cur" "$kc" "$ex" "$st"
            ;;
          buildkit-runc|sh|busybox|init|*init*|f12p18-probe)
            p18_read_proc_attr "$P18_PROC_ROOT/$pd/attr/current" cur
            p18_read_proc_attr "$P18_PROC_ROOT/$pd/attr/keycreate" kc
            p18_read_proc_attr "$P18_PROC_ROOT/$pd/attr/exec" ex
            p18_read_proc_cmdline "$P18_PROC_ROOT/$pd/cmdline" cmd 1
            p18_proc_starttime_var "$pd" st2 || continue
            [ "$st" = "$st2" ] || continue
            local keyx="${pd}:${st}:${c}:${cur}:${kc}:${ex}:${cmd}"
            [ -z "${seen[$keyx]:-}" ] || continue
            seen[$keyx]=1
            p18_now_hms ts
            printf 'X t=%s pid=%s comm=%s current=%s keycreate=%s exec=%s cmd=%s starttime=%s\n' \
              "$ts" "$pd" "$c" "$cur" "$kc" "$ex" "$cmd" "$st"
            ;;
        esac
      done
      sleep 0.001
    done
    printf 'poller-meta scans=%d exhausted=yes\n' "$n"
  } > "$1" 2>>"$2" &
  P18_ATTR_PID=$!
  p18_poller_registry_add "$P18_ATTR_PID"
}

p18_strace_start() { # $1=arm
  local arm="$1" pd pb
  : > "$EVIDENCE_DIR/$arm-strace-errors.txt"
  pd="$( { systemctl show -p MainPID --value "$MAIN_UNIT" 2>/dev/null || true; } | tr -d '[:space:]')"
  pb="$( { systemctl show -p MainPID --value "$BUILDER_UNIT" 2>/dev/null || true; } | tr -d '[:space:]')"
  if [ -n "$pd" ] && [ "$pd" != 0 ]; then
    strace -f -qq -y -s 400 -e trace=execve,write,keyctl,add_key,request_key,capget,capset \
      -p "$pd" -o "$EVIDENCE_DIR/$arm-strace-daemon.txt" \
      2>>"$EVIDENCE_DIR/$arm-strace-errors.txt" &
    P18_STRACE_DAEMON_PID=$!
    p18_poller_registry_add "$P18_STRACE_DAEMON_PID"
  else
    ev "$arm.strace-daemon-attach" "skipped (no MainPID for $MAIN_UNIT)"
  fi
  if [ -n "$pb" ] && [ "$pb" != 0 ]; then
    strace -f -qq -y -s 400 -e trace=execve,write,keyctl,add_key,request_key,capget,capset \
      -p "$pb" -o "$EVIDENCE_DIR/$arm-strace-builder.txt" \
      2>>"$EVIDENCE_DIR/$arm-strace-errors.txt" &
    P18_STRACE_BUILDER_PID=$!
    p18_poller_registry_add "$P18_STRACE_BUILDER_PID"
  else
    ev "$arm.strace-builder-attach" "skipped (no MainPID for $BUILDER_UNIT)"
  fi
  sleep 0.5
}
p18_stop_pollers() {
  local v pid file dir="$STATE_DIR/r7-poller-pids" found=0 rc=0
  for v in P18_OCI_POLLER_PID P18_NETNS_POLLER_PID P18_OVERLAP_PID P18_CAP_PID P18_ATTR_PID P18_LABEL_PID P18_INTEGRITY_PID P18_MOUNTINFO_PID P18_META_PID P19C_CONFIG_PID P18_STRACE_DAEMON_PID P18_STRACE_BUILDER_PID; do
    if [ -n "${!v:-}" ]; then
      p18_poller_stop_pid "${!v}" || rc=1
      eval "$v=''"
    fi
  done
  while [ -d "$dir" ]; do
    found=0
    for file in "$dir"/*.start; do
      [ -e "$file" ] || continue
      found=1
      pid="${file##*/}"
      pid="${pid%.start}"
      p18_poller_stop_pid "$pid" || rc=1
    done
    [ "$found" = 1 ] || break
  done
  rmdir "$dir" 2>/dev/null || true
  return "$rc"
}

p18_poller_termination_selftest() {
  local tmp saved_proc_root="${P18_PROC_ROOT:-}" saved_state="$STATE_DIR" saved_ev="$EVIDENCE_DIR"
  local saved_grace="${R7_POLLER_STOP_GRACE_MS:-}" pid child_pid victim t0 t1 dur_normal dur_term dur_desc
  local i raw
  tmp="$(mktemp -d /tmp/r7-poller-termination-selftest.XXXXXX)"
  mkdir -p "$tmp/state" "$tmp/ev"
  STATE_DIR="$tmp/state"
  EVIDENCE_DIR="$tmp/ev"
  P18_PROC_ROOT=/proc
  R7_POLLER_STOP_GRACE_MS="${R7_POLLER_STOP_GRACE_MS:-200}"
  # normal observer
  sleep 30 &
  pid=$!
  p18_poller_registry_add "$pid"
  p18_bounded_now_ms t0
  if ! p18_poller_stop_pid "$pid"; then echo "TERMINATION-SELFTEST normal stop failed" >&2; return 1; fi
  p18_bounded_now_ms t1
  dur_normal=$((t1 - t0))
  if kill -0 "$pid" 2>/dev/null; then echo "TERMINATION-SELFTEST normal pid survived" >&2; return 1; fi
  printf 'P18-TERM-CASE normal=PASS duration_ms=%s\n' "$dur_normal"
  # SIGTERM-resistant observer
  bash -c 'trap "" TERM; while :; do sleep 0.2; done' &
  pid=$!
  p18_poller_registry_add "$pid"
  p18_bounded_now_ms t0
  if ! p18_poller_stop_pid "$pid"; then echo "TERMINATION-SELFTEST TERM-resistant stop failed" >&2; return 1; fi
  p18_bounded_now_ms t1
  dur_term=$((t1 - t0))
  if kill -0 "$pid" 2>/dev/null; then echo "TERMINATION-SELFTEST TERM-resistant pid survived" >&2; return 1; fi
  printf 'P18-TERM-CASE term_resistant=PASS duration_ms=%s\n' "$dur_term"
  # observer with a SIGTERM-resistant descendant
  bash -c 'trap "" TERM; (trap "" TERM; exec sleep 30) & echo $! > "$1"; wait' _ "$tmp/child.pid" &
  pid=$!
  for i in $(seq 1 100); do
    [ -s "$tmp/child.pid" ] && break
    sleep 0.02
  done
  if [ ! -s "$tmp/child.pid" ]; then echo "TERMINATION-SELFTEST descendant pid missing" >&2; return 1; fi
  IFS= read -r child_pid < "$tmp/child.pid"
  p18_poller_registry_add "$pid"
  p18_bounded_now_ms t0
  if ! p18_poller_stop_pid "$pid"; then echo "TERMINATION-SELFTEST descendant stop failed" >&2; return 1; fi
  p18_bounded_now_ms t1
  dur_desc=$((t1 - t0))
  if kill -0 "$pid" 2>/dev/null || kill -0 "$child_pid" 2>/dev/null; then
    echo "TERMINATION-SELFTEST descendant survived" >&2; return 1
  fi
  printf 'P18-TERM-CASE descendant=PASS duration_ms=%s\n' "$dur_desc"
  # stale/reused pid identity must not signal the live unrelated process
  sleep 30 &
  victim=$!
  printf '999999999\n' > "$STATE_DIR/r7-poller-pids/$victim.start"
  if ! p18_poller_stop_pid "$victim"; then echo "TERMINATION-SELFTEST stale identity stop failed" >&2; return 1; fi
  if ! kill -0 "$victim" 2>/dev/null; then echo "TERMINATION-SELFTEST stale identity killed unrelated pid" >&2; return 1; fi
  if [ -e "$STATE_DIR/r7-poller-pids/$victim.start" ]; then echo "TERMINATION-SELFTEST stale registry survived" >&2; return 1; fi
  printf 'P18-TERM-CASE stale_identity=PASS\n'
  kill -KILL "$victim" 2>/dev/null || true
  wait "$victim" 2>/dev/null || true
  STATE_DIR="$saved_state"
  EVIDENCE_DIR="$saved_ev"
  P18_PROC_ROOT="$saved_proc_root"
  if [ -n "$saved_grace" ]; then R7_POLLER_STOP_GRACE_MS="$saved_grace"; else unset R7_POLLER_STOP_GRACE_MS; fi
  rm -rf "$tmp"
  printf 'P18-POLLER-TERMINATION-SELFTEST=PASS normal_ms=%s term_resistant_ms=%s descendant_ms=%s\n' \
    "$dur_normal" "$dur_term" "$dur_desc"
}

p18_poller_interrupt_selftest() {
  p18_overlap_poller_start
  printf '%s\n' "$P18_OVERLAP_PID" > "${R7_POLLER_PIDFILE:?}"
  if [ "${R7_POLLER_EXIT_NOW:-0}" = 1 ]; then exit 0; fi
  trap 'p18_cleanup; exit 143' TERM INT
  while :; do sleep 1; done
}

p18_poller_selftest() {
  local tmp victim fake pid1 i got cmd rc=0 line st old_cg
  local -a pids=()
  tmp="$(mktemp -d /tmp/r7-poller-selftest.XXXXXX)"
  mkdir -p "$tmp/proc" "$tmp/cgroup" "$tmp/ev" "$tmp/st"
  sleep 30 &
  victim=$!
  mkdir -p "$tmp/proc/$victim/attr" "$tmp/proc/$victim/ns"
  IFS= read -r line < "/proc/$victim/stat" || true
  printf '%s\n' "$line" > "$tmp/proc/$victim/stat"
  printf 'system_u:system_r:docker_helper_builder_workload_t:s0:c1\0' > "$tmp/proc/$victim/attr/current"
  printf 'system_u:system_r:docker_helper_builder_workload_t:s0:c2\0' > "$tmp/proc/$victim/attr/keycreate"
  printf 'system_u:system_r:docker_helper_builder_workload_t:s0:c3\0' > "$tmp/proc/$victim/attr/exec"
  printf 'runc:[2:INIT]\n' > "$tmp/proc/$victim/comm"
  printf 'rootlesskit\0--net=slirp4netns\0P18-PAIR-A-TOKEN\0dht_secret\0' > "$tmp/proc/$victim/cmdline"
  printf 'Name:\trootlesskit\nCapInh:\t0000000000000000\nUid:\t0\t0\t0\t0\n' > "$tmp/proc/$victim/status"
  printf '0 65536 65536\n' > "$tmp/proc/$victim/uid_map"
  printf '1 2 3 4 5 6 snapshots/snapshots/42 /x\n' > "$tmp/proc/$victim/mountinfo"
  ln -s 'net:[4026532000]' "$tmp/proc/$victim/ns/net"
  fake=200001
  mkdir -p "$tmp/proc/$fake/attr" "$tmp/proc/$fake/ns" "$tmp/cgroup/op.scope"
  printf 'system_u:system_r:docker_helper_buildkitd_t:s0:c1\0' > "$tmp/proc/$fake/attr/current"
  printf 'system_u:system_r:docker_helper_builder_workload_t:s0:c2\0' > "$tmp/proc/$fake/attr/keycreate"
  printf 'system_u:system_r:docker_helper_builder_workload_t:s0:c3\0' > "$tmp/proc/$fake/attr/exec"
  printf 'buildkitd\n' > "$tmp/proc/$fake/comm"
  printf 'buildkitd\0--config=/tmp/x\0P18-PAIR-B-TOKEN\0' > "$tmp/proc/$fake/cmdline"
  printf 'Name:\tbuildkitd\nCapInh:\t0000000000000000\nUid:\t0\t0\t0\t0\n' > "$tmp/proc/$fake/status"
  printf '0 65536 65536\n' > "$tmp/proc/$fake/uid_map"
  printf '1 2 3 4 5 6 snapshots/snapshots/77 /y\n' > "$tmp/proc/$fake/mountinfo"
  printf '%s (buildkitd) S 1 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 %s 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n' "$fake" 200002 > "$tmp/proc/$fake/stat"
  ln -s 'net:[4026532001]' "$tmp/proc/$fake/ns/net"
  printf '%s\n' "$victim" > "$tmp/cgroup/cgroup.procs"
  printf '%s\n' "$fake" > "$tmp/cgroup/op.scope/cgroup.procs"
  P18_PROC_ROOT="$tmp/proc"
  P18_BUILDER_CGROUP_ROOT="$tmp/cgroup"
  EVIDENCE_DIR="$tmp/ev"
  STATE_DIR="$tmp/st"
  WL_DOMAIN=docker_helper_builder_workload_t

  p18_read_proc_attr "$P18_PROC_ROOT/$victim/attr/current" got
  [ "$got" = 'system_u:system_r:docker_helper_builder_workload_t:s0:c1' ] || rc=1
  p18_read_proc_cmdline "$P18_PROC_ROOT/$victim/cmdline" cmd 1
  [[ "$cmd" == *'[REDACTED]'* && "$cmd" != *dht_* ]] || rc=1
  p18_collect_candidate_pids pids
  [ "${#pids[@]}" = 2 ] || rc=1
  case " ${pids[*]} " in *" $victim "*) ;; *) rc=1 ;; esac
  case " ${pids[*]} " in *" $fake "*) ;; *) rc=1 ;; esac
  old_cg="$P18_BUILDER_CGROUP_ROOT"
  P18_BUILDER_CGROUP_ROOT="$tmp/no-cgroup"
  p18_collect_candidate_pids pids
  [ "${#pids[@]}" = 2 ] || rc=1
  case " ${pids[*]} " in *" $victim "*) ;; *) rc=1 ;; esac
  case " ${pids[*]} " in *" $fake "*) ;; *) rc=1 ;; esac
  P18_BUILDER_CGROUP_ROOT="$old_cg"
  p18_proc_starttime_var "$victim" st || rc=1
  mkdir -p "$STATE_DIR/r7-poller-pids"
  printf '1\n' > "$STATE_DIR/r7-poller-pids/$victim.start"
  p18_poller_stop_pid "$victim"
  kill -0 "$victim" 2>/dev/null || rc=1

  p18_attr_poller_start "$tmp/ev/attr.txt" "$tmp/ev/attr.err"
  pid1="$P18_ATTR_PID"
  p18_attr_poller_start "$tmp/ev/attr2.txt" "$tmp/ev/attr2.err"
  [ "$P18_ATTR_PID" = "$pid1" ] || rc=1
  for ((i=0; i<100; i++)); do
    grep -q 'current=system_u:system_r:docker_helper_builder_workload_t:s0:c1' "$tmp/ev/attr.txt" 2>/dev/null && break
    sleep 0.05
  done
  grep -q 'current=system_u:system_r:docker_helper_builder_workload_t:s0:c1' "$tmp/ev/attr.txt" 2>/dev/null || rc=1
  grep -q 'keycreate=system_u:system_r:docker_helper_builder_workload_t:s0:c2' "$tmp/ev/attr.txt" 2>/dev/null || rc=1
  grep -q 'starttime=' "$tmp/ev/attr.txt" 2>/dev/null || rc=1
  ! grep -aq 'ignored null byte' "$tmp/ev/attr.err" 2>/dev/null || rc=1
  p18_poller_stop_pid "$pid1"
  P18_ATTR_PID=''
  ! kill -0 "$pid1" 2>/dev/null || rc=1

  p18_overlap_poller_start
  pid1="$P18_OVERLAP_PID"
  for ((i=0; i<100; i++)); do
    grep -q 'system_u:system_r:docker_helper_builder_workload_t:s0:c1' "$tmp/ev/p18-overlap-observations.txt" 2>/dev/null && break
    sleep 0.05
  done
  grep -q 'system_u:system_r:docker_helper_builder_workload_t:s0:c1' "$tmp/ev/p18-overlap-observations.txt" 2>/dev/null || rc=1
  grep -q 'system_u:system_r:docker_helper_buildkitd_t:s0:c1' "$tmp/ev/p18-overlap-observations.txt" 2>/dev/null || rc=1
  grep -q 'P18-PAIR-B-TOKEN' "$tmp/ev/p18-overlap-observations.txt" 2>/dev/null || rc=1
  grep -q 'cmd=.*\[REDACTED\]' "$tmp/ev/p18-overlap-observations.txt" 2>/dev/null || rc=1
  grep -q 'starttime=' "$tmp/ev/p18-overlap-observations.txt" 2>/dev/null || rc=1
  awk -v p="$victim" '$2==p && $3 ~ /workload_t:s0:c1/ && $4=="net:[4026532000]" {ok=1} END{exit !ok}' "$tmp/ev/p18-overlap-observations.txt" || rc=1
  awk -v p="$fake" '$2==p && $3 ~ /buildkitd_t:s0:c1/ && $4=="net:[4026532001]" {ok=1} END{exit !ok}' "$tmp/ev/p18-overlap-observations.txt" || rc=1
  printf 'rootlesskit\0--net=slirp4netns\0P18-PAIR-A2-TOKEN\0dht_secret\0' > "$tmp/proc/$victim/cmdline"
  for ((i=0; i<100; i++)); do
    grep -q 'P18-PAIR-A2-TOKEN' "$tmp/ev/p18-overlap-observations.txt" 2>/dev/null && break
    sleep 0.05
  done
  grep -q 'P18-PAIR-A-TOKEN' "$tmp/ev/p18-overlap-observations.txt" 2>/dev/null || rc=1
  grep -q 'P18-PAIR-A2-TOKEN' "$tmp/ev/p18-overlap-observations.txt" 2>/dev/null || rc=1
  [ "$(grep -c 'P18-PAIR-A-TOKEN' "$tmp/ev/p18-overlap-observations.txt" 2>/dev/null || true)" = 1 ] || rc=1
  [ "$(grep -c 'P18-PAIR-A2-TOKEN' "$tmp/ev/p18-overlap-observations.txt" 2>/dev/null || true)" = 1 ] || rc=1
  p18_poller_stop_pid "$pid1"
  P18_OVERLAP_PID=''

  p18_cap_sampler_start
  pid1="$P18_CAP_PID"
  for ((i=0; i<100; i++)); do
    grep -q 'current=system_u:system_r:docker_helper_builder_workload_t:s0:c1' "$tmp/ev/p18-capability-observations.txt" 2>/dev/null && break
    sleep 0.05
  done
  grep -q 'cmd=.*rootlesskit' "$tmp/ev/p18-capability-observations.txt" 2>/dev/null || rc=1
  grep -q 'uid_map=0 65536 65536;' "$tmp/ev/p18-capability-observations.txt" 2>/dev/null || rc=1
  p18_poller_stop_pid "$pid1"
  P18_CAP_PID=''

  p18_mountinfo_poller_start "$tmp/ev/mountinfo.txt"
  pid1="$P18_MOUNTINFO_PID"
  for ((i=0; i<100; i++)); do
    grep -q 'mountinfo-snapshots' "$tmp/ev/mountinfo.txt" 2>/dev/null && break
    sleep 0.05
  done
  grep -q 'mountinfo-snapshots pid='"$victim"' current=.*snapshots/snapshots/42' "$tmp/ev/mountinfo.txt" 2>/dev/null || rc=1
  p18_poller_stop_pid "$pid1"
  P18_MOUNTINFO_PID=''
  p18_stop_pollers
  kill "$victim" 2>/dev/null || true
  wait "$victim" 2>/dev/null || true
  rm -rf "$tmp"
  if [ "$rc" = 0 ]; then
    printf 'P18-POLLER-SELFTEST=PASS\n'
  else
    printf 'P18-POLLER-SELFTEST=FAIL\n' >&2
    exit 1
  fi
}

# ---- pre-diagnostic reference restoration (pinned snapshot only) and strict final identity gate ----
REF_MANIFEST="${F12_REF_MANIFEST:-/tmp/r7-diag/reference-env.manifest}"
IDENTITY_KEYS='policy.sha256 kernel.release os.id pkg.selinux-policy pkg.selinux-policy-targeted pkg.rootlesskit pkg.slirp4netns modules.product modules.nonproduct candidate.rpm.sha256 pp.sha256 wrapper.sha256 pinned-runtime.sha256'
MANIFEST_KEYS='reference.snapshot reference.repo.url reference.repo.repomd.sha256 reference.policy.sha256 reference.kernel.release reference.os.id reference.modules.product reference.modules.nonproduct reference.pkg.selinux-policy reference.pkg.selinux-policy-targeted reference.pkg.rootlesskit reference.pkg.slirp4netns reference.packages reference.candidate.rpm.sha256 reference.pp.sha256 reference.wrapper.sha256 reference.pinned-runtime.sha256'
manifest_get() { p18_manifest_get "$REF_MANIFEST" "$1"; }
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
    printf 'candidate.rpm.sha256=%s\n' "$(sha256sum "${F12P19C_BASELINE_RPM:-$RPM}" 2>/dev/null | awk '{print $1}')"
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
p19c_ref_copy_back_evidence() {
  if [ -d "$P19C_REF_EVIDENCE_STATE" ] && [ -z "$(ls -A "$EVIDENCE_DIR" 2>/dev/null || true)" ]; then
    mkdir -p "$EVIDENCE_DIR"
    cp -a "$P19C_REF_EVIDENCE_STATE"/. "$EVIDENCE_DIR"/
  fi
  if [ ! -f "$REF_MANIFEST" ] && [ -f "$STATE_DIR/reference-env.manifest" ]; then
    REF_MANIFEST="$STATE_DIR/reference-env.manifest"
  fi
}
p19c_ref_core_identity() {
  {
    printf 'kernel.release=%s\n' "$(uname -r)"
    printf 'os.id=%s\n' "$(grep -aE '^ID=' /etc/os-release 2>/dev/null | head -1 | cut -d= -f2- | tr -d '"')"
    printf 'pkg.selinux-policy=%s\n' "$(pkg_evr selinux-policy)"
    printf 'pkg.selinux-policy-targeted=%s\n' "$(pkg_evr selinux-policy-targeted)"
    printf 'pkg.rootlesskit=%s\n' "$(pkg_evr rootlesskit)"
    printf 'pkg.slirp4netns=%s\n' "$(pkg_evr slirp4netns)"
  } > "$1"
}
p19c_ref_core_diff() {
  local k ref live out="" f="$1"
  for k in kernel.release os.id pkg.selinux-policy pkg.selinux-policy-targeted pkg.rootlesskit pkg.slirp4netns; do
    ref="$(manifest_get "reference.$k")"
    live="$(grep -aE "^$k=" "$f" 2>/dev/null | head -1 | cut -d= -f2-)"
    [ "$ref" = "$live" ] || out="$out $k(ref=$ref live=$live)"
  done
  printf '%s' "$out"
}
p19c_ref_repo_verify() {
  local url expected measured
  url="$(manifest_get reference.repo.url)"
  expected="$(manifest_get reference.repo.repomd.sha256)"
  curl -fsSL --max-time 60 "$url/repodata/repomd.xml" -o "$EVIDENCE_DIR/ref-repomd.xml" \
    || conflict "pinned snapshot repository unreachable: $url"
  measured="$(sha256sum "$EVIDENCE_DIR/ref-repomd.xml" | awk '{print $1}')"
  {
    echo "repo=$url"
    echo "repomd.sha256.expected=$expected"
    echo "repomd.sha256.measured=$measured"
  } > "$EVIDENCE_DIR/ref-repo-provenance.txt"
  [ "$measured" = "$expected" ] || conflict "pinned snapshot repomd digest mismatch"
  say "reference snapshot provenance verified: $url"
}
p19c_ref_repo_add() {
  zypper --non-interactive lr 2>/dev/null | grep -q "$P19C_REF_REPO_ID" || \
    zypper --non-interactive --gpg-auto-import-keys ar --refresh "$(manifest_get reference.repo.url)" "$P19C_REF_REPO_ID" \
      > "$EVIDENCE_DIR/ref-repo-add.log" 2>&1 || conflict "could not add pinned snapshot repository"
  zypper --non-interactive --gpg-auto-import-keys refresh "$P19C_REF_REPO_ID" \
    > "$EVIDENCE_DIR/ref-repo-refresh.log" 2>&1 || conflict "could not refresh pinned snapshot repository"
}
p19c_ref_persist_and_reboot() {
  local ref_kernel="$1"
  cp "$0" "$STATE_DIR/persisted-guest.sh"
  cp "$REF_MANIFEST" "$STATE_DIR/reference-env.manifest"
  mkdir -p "$P19C_REF_EVIDENCE_STATE"
  cp -a "$EVIDENCE_DIR"/. "$P19C_REF_EVIDENCE_STATE"/
  printf 'attempted\n' > "$P19C_REF_RESTORE_STATE"
  printf '%s\n' "$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || true)" > "$STATE_DIR/ref-boot-id-before"
  say 'R7-REF-RESTORE-REBOOT=requested'
  sync
  say "rebooting into reference kernel $ref_kernel"
  systemctl reboot || true
  for _ in $(seq 1 120); do sleep 1; done
  conflict "reference reboot did not occur within the bounded wait"
}
p19c_ref_verify_pre_diagnostic() {
  local ref_kernel diff boot_before boot_after missing
  p19c_ref_copy_back_evidence
  ref_kernel="$(manifest_get reference.kernel.release)"
  [ -f "$REF_MANIFEST" ] || conflict "reference manifest missing at $REF_MANIFEST"
  missing="$(manifest_require_keys $MANIFEST_KEYS)"
  [ -z "$missing" ] || conflict "reference manifest incomplete:$missing"
  p19c_ref_core_identity "$EVIDENCE_DIR/ref-core-live.txt"
  diff="$(p19c_ref_core_diff "$EVIDENCE_DIR/ref-core-live.txt")"
  [ -z "$diff" ] || conflict "reference pre-diagnostic identity mismatch:$diff"
  [ "$(uname -r)" = "$ref_kernel" ] || conflict "reference kernel mismatch: expected=$ref_kernel live=$(uname -r)"
  getenforce 2>/dev/null | grep -qx Enforcing || conflict "reference preflight requires Enforcing SELinux"
  if [ -f "$STATE_DIR/ref-boot-id-before" ]; then
    boot_before="$(cat "$STATE_DIR/ref-boot-id-before" 2>/dev/null || true)"
    boot_after="$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || true)"
    [ -n "$boot_before" ] && [ -n "$boot_after" ] && [ "$boot_before" != "$boot_after" ] \
      || conflict "reference restoration reboot not proven: boot_id before=$boot_before after=$boot_after"
    printf 'boot_id_before=%s\nboot_id_after=%s\n' "$boot_before" "$boot_after" > "$EVIDENCE_DIR/ref-reboot-proof.txt"
  fi
  if zypper --non-interactive lr 2>/dev/null | grep -q "$P19C_REF_REPO_ID"; then
    zypper --non-interactive rr "$P19C_REF_REPO_ID" > "$EVIDENCE_DIR/ref-repo-remove.log" 2>&1 || true
  fi
  {
    cat "$EVIDENCE_DIR/ref-core-live.txt"
    echo "enforcing=$(getenforce 2>/dev/null || true)"
    echo "repo_removed_at_closure=$(zypper --non-interactive lr 2>/dev/null | grep -q "$P19C_REF_REPO_ID" && echo no || echo yes)"
  } > "$EVIDENCE_DIR/refpreflight-summary.txt"
  ev p0.refpreflight-kernel "$(uname -r)"
  ev p0.refpreflight-enforcing "$(getenforce 2>/dev/null || true)"
  ev p0.refpreflight-summary "$EVIDENCE_DIR/refpreflight-summary.txt"
  if [ -f "$P19C_REF_RESTORE_STATE" ]; then
    say 'R7-REF-RESTORE-REBOOT=completed'
  fi
  say "reference pre-diagnostic environment verified: kernel=$ref_kernel enforcing=Enforcing (full identity gate follows in P0)"
}
p19c_ref_restore_environment() {
  p19c_ref_copy_back_evidence
  [ -f "$REF_MANIFEST" ] || conflict "reference manifest missing at $REF_MANIFEST"
  local ref_kernel diff specs kernel_specs="" kernel_changed=0
  ref_kernel="$(manifest_get reference.kernel.release)"
  p19c_ref_core_identity "$EVIDENCE_DIR/ref-core-before.txt"
  diff="$(p19c_ref_core_diff "$EVIDENCE_DIR/ref-core-before.txt")"
  say "reference preflight before diagnostic: kernel=$(uname -r) expected=$ref_kernel diff=${diff:-match}"
  if [ -z "$diff" ] && getenforce 2>/dev/null | grep -qx Enforcing; then
    printf 'already_reference_environment=yes\n' > "$EVIDENCE_DIR/ref-restore.txt"
    p19c_ref_verify_pre_diagnostic
    return 0
  fi
  if [ -f "$P19C_REF_RESTORE_STATE" ] && [ "$(uname -r)" != "$ref_kernel" ]; then
    conflict "reference kernel $ref_kernel not active after restoration attempt (live $(uname -r))"
  fi
  p19c_ref_repo_verify
  p19c_ref_repo_add
  specs="$(manifest_get reference.packages)"
  if [ "$(uname -r)" != "$ref_kernel" ]; then
    kernel_changed=1
    if rpm -q kernel-default >/dev/null 2>&1; then
      kernel_specs="kernel-default=7.3.9-1.1"
    elif rpm -q kernel-default-base >/dev/null 2>&1; then
      kernel_specs="kernel-default-base=7.3.9-1.1.37.6"
    else
      conflict "no installed kernel-default flavor selected for reference restore"
    fi
    specs="$specs $kernel_specs"
  fi
  rpm -qa --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n' 'kernel-default*' | sort > "$EVIDENCE_DIR/ref-kernel-packages-before.txt" || true
  say "restoring reference packages from pinned snapshot (kernel_changed=$kernel_changed)"
  zypper --non-interactive --gpg-auto-import-keys install -y \
    --oldpackage --allow-downgrade --allow-vendor-change --repo "$P19C_REF_REPO_ID" $specs \
    > "$EVIDENCE_DIR/ref-restore-install.log" 2>&1 || {
      tail -30 "$EVIDENCE_DIR/ref-restore-install.log" >&2
      conflict "pinned snapshot reference restoration install failed"
    }
  if [ "$kernel_changed" = 1 ]; then
    rpm -qa --qf '%{NAME} %{VERSION} %{RELEASE} %{ARCH}\n' 'kernel-default*' | while read -r name ver rel arch; do
      [ "$ver" = "7.3.9" ] && continue
      echo "+ zypper rm $name-$ver-$rel.$arch" >> "$EVIDENCE_DIR/ref-remove-old-kernels.log"
      zypper --non-interactive rm -y "$name-$ver-$rel.$arch" >> "$EVIDENCE_DIR/ref-remove-old-kernels.log" 2>&1 || true
    done
    rpm -qa --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n' 'kernel-default*' | sort > "$EVIDENCE_DIR/ref-kernel-packages-after.txt" || true
    update-bootloader --config > "$EVIDENCE_DIR/ref-update-bootloader.log" 2>&1 || true
    grub2-mkconfig -o /boot/grub2/grub.cfg > "$EVIDENCE_DIR/ref-grub2-mkconfig.log" 2>&1 || true
    [ -f /boot/grub2/grub.cfg ] || conflict "reference restore: /boot/grub2/grub.cfg missing"
    grep -aoE '/boot/vmlinuz-[0-9][^ ]*' /boot/grub2/grub.cfg | sort -u > "$EVIDENCE_DIR/ref-grub-config-kernels.txt" || true
    grep -aq "vmlinuz-$ref_kernel" "$EVIDENCE_DIR/ref-grub-config-kernels.txt" \
      || conflict "reference restore: GRUB2 config lacks $ref_kernel"
    if [ "$(grep -ac . "$EVIDENCE_DIR/ref-grub-config-kernels.txt" || true)" != 1 ]; then
      conflict "reference restore: GRUB2 config has multiple kernel entries: $(tr '\n' ' ' < "$EVIDENCE_DIR/ref-grub-config-kernels.txt")"
    fi
    printf 'restore_attempted=yes\nkernel_changed=yes\n' > "$EVIDENCE_DIR/ref-restore.txt"
    p19c_ref_persist_and_reboot "$ref_kernel"
    return 0
  fi
  semodule -B > "$EVIDENCE_DIR/ref-semodule-B.log" 2>&1 || true
  p19c_ref_verify_pre_diagnostic
}

p19c_verify_wrapper_identity() {
  local label="$1" wrap_sha bin_sha ref_sha
  wrap_sha="$(sha256sum "$WRAP" 2>/dev/null | awk '{print $1}')"
  bin_sha="$(sha256sum /usr/bin/docker-helper 2>/dev/null | awk '{print $1}')"
  [ -n "$wrap_sha" ] && [ -n "$bin_sha" ] || conflict "$label wrapper or product binary missing"
  [ "$wrap_sha" = "$bin_sha" ] || conflict "$label wrapper is not a byte-copy of the installed product binary"
  ref_sha="$(manifest_get reference.wrapper.sha256)"
  ev "$label.wrapper-sha256" "$wrap_sha"
  ev "$label.product-binary-sha256" "$bin_sha"
  ev "$label.reference-wrapper-anchor" "$ref_sha"
  ev "$label.wrapper-equals-product-binary" yes
}

p18_strict_identity_gate() {
  [ -f "$REF_MANIFEST" ] || conflict "reference environment manifest missing at $REF_MANIFEST"
  local MISSING ADIFF LIVE DIFF
  MISSING="$(manifest_require_keys $MANIFEST_KEYS)"
  [ -z "$MISSING" ] || conflict "reference environment manifest incomplete (missing:$MISSING)"
  ev p0.reference-manifest-complete "complete"
  ADIFF="$(p18_manifest_anchor_diff "$REF_MANIFEST")"
  ev p0.manifest-anchor-diff "${ADIFF:-match}"
  [ -z "$ADIFF" ] || conflict "reference manifest anchor mismatch:$ADIFF"
  ev p0.gate-entry-store-listing "$(semodule -l 2>/dev/null | sort)"
  [ -z "$(diag_modules_present)" ] || conflict "diagnostic module present before the identity gate"
  LIVE="$EVIDENCE_DIR/p0-environment-manifest-live.txt"
  identity_collect "$LIVE"
  cat "$LIVE"
  DIFF="$(identity_diff "$LIVE")"
  if [ "$P19C_QUALIFY" = 1 ]; then
    local allowed=" candidate.rpm.sha256(ref=$P18_RPM_SHA live=$F12P19C_BASELINE_RPM_SHA256)"
    if [ "$DIFF" != "$allowed" ]; then
      conflict "qualification identity gate rejected unexpected live-environment delta${DIFF:- (none)}"
    fi
    ev p0.identity-diff "qualification-expected candidate-RPM-container-only delta:${DIFF}"
    ev p0.identity-gate "match on all reference/compiled-policy/runtime keys; reconstructed candidate RPM package digest differs (expected)"
  else
    ev p0.identity-diff "${DIFF:-match}"
    [ -z "$DIFF" ] || conflict "live environment does not match the 20261219 manifest; restoration is not permitted:$DIFF"
    ev p0.identity-gate "match (strict comparison; no restoration performed)"
  fi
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
  local pull_timeout="${R7_F12P19C_PULL_TIMEOUT_SECONDS:-90}"
  for SP in 1 2 3; do
    if timeout --signal=TERM --kill-after=5 "${pull_timeout}s" docker-helper pull alpine:3.24 > "$EVIDENCE_DIR/session-pull.log" 2>&1; then SP=0; break; fi
    [ "$SP" = 3 ] || sleep $((SP * 5))
  done
  if [ "$SP" != 0 ] && ! timeout --signal=TERM --kill-after=5 "${pull_timeout}s" docker-helper pull alpine:3.24 > "$EVIDENCE_DIR/session-pull.log" 2>&1; then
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
      cp "$STATE_DIR/f12p18-probe-bin" "$dir/f12p18-probe"
      local hp="${P18_ALLOWED_PORT:-80}" bi="${P18_BRIDGE_IP:-10.0.2.2}"
      {
        echo 'FROM alpine:3.24'
        echo 'RUN apk add --no-cache curl ca-certificates'
        echo 'COPY f12p18-probe /f12p18-probe'
        echo 'RUN echo P18-UDP-BEGIN'
        echo 'RUN /f12p18-probe local-addrs'
        echo 'RUN /f12p18-probe udp-bind 0.0.0.0 0'
        echo 'RUN /f12p18-probe udp-bind 127.0.0.1 0'
        echo 'RUN /f12p18-probe udp-bind 0.0.0.0 40000'
        echo 'RUN /f12p18-probe udp-bind 127.0.0.1 40000'
        echo 'RUN /f12p18-probe udp-bind 0.0.0.0 53 || true'
        echo 'RUN /f12p18-probe udp-bind 0.0.0.0 1023 || true'
        echo 'RUN /f12p18-probe udp-bind 0.0.0.0 18081 || true'
        echo 'RUN /f12p18-probe udp-bind 192.0.2.10 40004 || true'
        echo 'RUN /f12p18-probe udp-bind-first 40001 || true'
        echo 'RUN /f12p18-probe udp-self 127.0.0.1 40002 P18-SELF-TOKEN 0'
        echo 'RUN /f12p18-probe tcp-getopt || true'
        echo "RUN /f12p18-probe udp-connect $bi 40005 P18-UDP-CONNECT || true"
        echo "RUN /f12p18-probe udp-send $bi 40005 P18-UDP-EGRESS || true"
        echo "RUN (out=\$(wget -T 4 -q -O- http://$bi:$hp/observer.txt 2>&1); echo ALLOWED-RC=\$?; printf '%s\\n' \"\$out\" | head -2) || true"
        echo 'RUN /f12p18-probe tcp-listen 0.0.0.0 40003 || true'
        echo 'RUN echo P18-PROC-UDP; cat /proc/net/udp; echo P18-PROC-ROUTE; cat /proc/net/route; echo P18-RESOLV; cat /etc/resolv.conf'
        echo 'RUN echo P18-UDP-END'
        echo 'USER 65534:65534'
      } > "$dir/Dockerfile"
      ;;
    isoprobe)
      cp "$STATE_DIR/f12p18-probe-bin" "$dir/f12p18-probe"
      local lp="${P18_LOOP_PORT:?}" bp="${P18_BRIDGE_PORT:?}" bi="${P18_BRIDGE_IP:?}" up="${P18_UDP_PORT:-80}"
      {
        echo 'FROM alpine:3.24'
        echo 'COPY f12p18-probe /f12p18-probe'
        echo 'RUN echo P18-ISO-BEGIN'
        echo "RUN (out=\$(wget -T 4 -q -O- http://127.0.0.1:$lp/observer.txt 2>&1); echo LOOP-RC=\$?; printf '%s\\n' \"\$out\" | head -2) || true"
        echo "RUN (out=\$(wget -T 4 -q -O- http://10.0.2.2:$lp/observer.txt 2>&1); echo GATEWAY-RC=\$?; printf '%s\\n' \"\$out\" | head -2) || true"
        echo "RUN (out=\$(wget -T 4 -q -O- http://$bi:$bp/observer.txt 2>&1); echo BRIDGE-RC=\$?; printf '%s\\n' \"\$out\" | head -2) || true"
        echo "RUN (out=\$(wget -T 4 -q -O- http://$bi:18081/observer.txt 2>&1); echo UNRESERVED-RC=\$?; printf '%s\\n' \"\$out\" | head -2) || true"
        echo "RUN (out=\$(wget -T 4 -q -O- http://10.0.2.2:18081/observer.txt 2>&1); echo UNRESERVED-GW-RC=\$?; printf '%s\\n' \"\$out\" | head -2) || true"
        echo "RUN (out=\$(wget -T 4 -q -O- http://127.0.0.1:52375/health 2>&1); echo MGMT-RC=\$?; printf '%s\\n' \"\$out\" | head -2) || true"
        echo "RUN (out=\$(wget -T 4 -q -O- http://10.0.2.2:52375/health 2>&1); echo MGMT-GW-RC=\$?; printf '%s\\n' \"\$out\" | head -2) || true"
        echo "RUN (out=\$(wget -T 4 -q -O- http://$bi:52375/health 2>&1); echo MGMT-BRIDGE-RC=\$?; printf '%s\\n' \"\$out\" | head -2) || true"
        echo "RUN (out=\$(cat /run/docker-helper/docker-helper.sock 2>&1); echo SOCK-RC=\$?; printf '%s\\n' \"\$out\" | head -1) || true"
        echo "RUN /f12p18-probe udp-send $bi $up P18-ISO-UDP-EGRESS || true"
        echo 'RUN echo P18-ISO-END'
        echo 'USER 65534:65534'
      } > "$dir/Dockerfile"
      ;;
    udppair)
      cp "$STATE_DIR/f12p18-probe-bin" "$dir/f12p18-probe"
      local tok="${P18_PAIR_TOKEN:?}" hold="${P18_PAIR_HOLD:-5}" nspid="${P18_NS_PID:-}" port="${P18_PAIR_PORT:-40100}"
      {
        echo 'FROM alpine:3.24'
        echo 'COPY f12p18-probe /f12p18-probe'
        echo "RUN echo PAIR-BEGIN-$tok"
        echo "RUN /f12p18-probe udp-self 127.0.0.1 $port $tok $hold"
        if [ -n "$nspid" ]; then echo "RUN /f12p18-probe ns-entry $nspid || true"; fi
        echo "RUN echo PAIR-END-$tok"
        echo 'USER 65534:65534'
      } > "$dir/Dockerfile"
      ;;
    udpinbound)
      cp "$STATE_DIR/f12p18-probe-bin" "$dir/f12p18-probe"
      cat > "$dir/Dockerfile" <<'INEOF'
FROM alpine:3.24
COPY f12p18-probe /f12p18-probe
RUN echo P18-INBOUND-BEGIN
RUN /f12p18-probe local-addrs || true
RUN /f12p18-probe udp-listen 0.0.0.0 40006 8 || true
RUN echo P18-INBOUND-END
USER 65534:65534
INEOF
      ;;
    fromonly)
      printf 'FROM alpine:3.24\n' > "$dir/Dockerfile"
      ;;
    f12fail)
      cat > "$dir/Dockerfile" <<'FAILFIXEOF'
FROM alpine:3.24
RUN echo F12P19C-FAIL-BEGIN && sleep 2 && exit 7
FAILFIXEOF
      ;;
    execprobe)
      cp "$STATE_DIR/f12p18-probe-bin" "$dir/f12p18-probe"
      cat > "$dir/Dockerfile" <<'EXECEOF'
FROM alpine:3.24
COPY f12p18-probe /f12p18-probe
RUN echo P18-BUILTIN-OK
RUN sleep 4 && /bin/busybox echo P18-EXTERNAL-BUSYBOX-OK && /f12p18-probe tcp-getopt && echo P18-EXTERNAL-PROBE-DONE
EXECEOF
      ;;
    none) ;;
    *) fail "unknown fixture kind $kind" ;;
  esac
  ev "$arm-fixture" "kind=$kind stamp=$stamp"
}
build_arm() {
  r7_boundary build-arm-start "arm=$1 fixture=${2:-none}"
  local ARM="$1" FIXTURE="${2:-none}"
  local ctx="$WS/ctx-$ARM" STAMP OUT RC start
  STAMP="$(date +%s%N)"
  start="$(date +%s)"
  date +%s > "$EVIDENCE_DIR/$ARM.t0"
  {
    local i=0 pids=() p CUR KC exe st st2 ts slirp rootlesskit cmd key
    local -A seen=()
    while [ "$SECONDS" -lt "$((start + 900))" ]; do
      i=$((i+1))
      p18_collect_candidate_pids pids
      for p in "${pids[@]}"; do
        p18_proc_starttime_var "$p" st || continue
        p18_read_proc_attr "$P18_PROC_ROOT/$p/attr/current" CUR
        p18_read_proc_attr "$P18_PROC_ROOT/$p/attr/keycreate" KC
        case "$CUR$KC" in *"$WL_DOMAIN"*) ;; *) continue ;; esac
        exe="$(readlink "$P18_PROC_ROOT/$p/exe" 2>/dev/null || true)"
        p18_proc_starttime_var "$p" st2 || continue
        [ "$st" = "$st2" ] || continue
        key="${p}:${st}:${exe}:${CUR}:${KC}"
        [ -z "${seen[$key]:-}" ] || continue
        seen[$key]=1
        printf -v ts '%(%H:%M:%S)T' -1
        printf 't=%s pid=%s exe=%s current=%s keycreate=%s starttime=%s\n' \
          "$ts" "$p" "$exe" "$CUR" "$KC" "$st"
      done
      if [ $((i % 10)) = 1 ]; then
        slirp=""; rootlesskit=""
        for p in "${pids[@]}"; do
          p18_read_proc_cmdline "$P18_PROC_ROOT/$p/cmdline" cmd 1
          case "$cmd" in
            *slirp4netns*) [ -n "$slirp" ] || slirp="$cmd" ;;
            *rootlesskit*) [ -n "$rootlesskit" ] || rootlesskit="$cmd" ;;
          esac
        done
        printf 'slirp=%s\n' "$slirp"
        printf 'rootlesskit=%s\n' "$rootlesskit"
      fi
      sleep 0.2
    done
  } > "$EVIDENCE_DIR/$ARM-subject-sampler.txt" 2>/dev/null &
  local SAMPID=$!
  p18_poller_registry_add "$SAMPID"
  set +e
  write_fixture "$ctx" "$FIXTURE" "$STAMP" "$ARM"
  local IMAGE_TAG="f12p18-${ARM,,}-${STAMP}:1"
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
      OUT="$(timeout --signal=TERM --kill-after=10 "${build_timeout}s" \
        docker-helper build "$ctx" --dockerfile Dockerfile --image "$IMAGE_TAG" 2>&1)"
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
  p18_poller_stop_pid "$SAMPID"
  sleep 1
  extract_since /var/log/audit/audit.log "$((start - 2))" "$EVIDENCE_DIR/$ARM-audit-window.txt"
  { echo "== $ARM BUILD rc=$RC =="; cat "$EVIDENCE_DIR/$ARM.raw" 2>/dev/null || true; } > "$EVIDENCE_DIR/$ARM.log"
  r7_boundary build-arm-end "arm=$1 rc=${RC:-unknown}"
}
p18_verify_canonical_image() {
  local ARM="$1" IMG="$2"
  local EX="/tmp/f12p18-verify-$ARM"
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
  cat > "$STATE_DIR/p18-tar-scan.py" <<'PYSCAN'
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
    SCANOUT="$( { layer_stream "$f" | python3 "$STATE_DIR/p18-tar-scan.py" 2>/dev/null; } || echo 'SCANFAIL 1 1')"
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
p18_denial_inventory() {
  {
    echo '== workload-subject AVC records (complete lines) =='
    { grep -a 'avc:  denied' "$1" 2>/dev/null || true; } | { grep -a "scontext=system_u:system_r:$WL_DOMAIN" || true; }
    echo '== workload-target AVC records (complete lines) =='
    { grep -a 'avc:  denied' "$1" 2>/dev/null || true; } | { grep -a "tcontext=system_u:system_r:$WL_DOMAIN" || true; }
  } > "$2"
}
p18_row_denied() {
  local file="$1" i="$2" cls="${P18_ROW_CLASSES[$2]}" perm="${P18_ROW_PERMS[$2]}" tgt="${P18_ROW_TARGETS[$2]}" tctx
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
  cp "$0" "$EVIDENCE_DIR/f12p19c-guest-executed.sh"
  [ -n "$PRINCIPAL" ] && [ "$PRINCIPAL" != root ] || fail "cannot derive the non-root principal"
  [ -n "$PRINCIPAL_HOME" ] && [ -d "$PRINCIPAL_HOME" ] || fail "principal home not found"
  [ "$(sha256sum "$RPM" | awk '{print $1}')" = "$R7_ARTIFACT_SHA256" ] \
    || conflict "candidate RPM sha mismatch against the dispatch artifact"
  [ -f "$F12P19C_BASELINE_RPM" ] || conflict "historical baseline candidate RPM is missing"
  [ "$(sha256sum "$F12P19C_BASELINE_RPM" | awk '{print $1}')" = "$F12P19C_BASELINE_RPM_SHA256" ] \
    || conflict "historical baseline RPM sha mismatch against the dispatch identity"
  if [ "$P19C_QUALIFY" = 1 ]; then
    [ -n "$P19C_QUALIFY_BASELINE_RPM_SHA" ] && [ "$F12P19C_BASELINE_RPM_SHA256" = "$P19C_QUALIFY_BASELINE_RPM_SHA" ] \
      || conflict "qualification baseline RPM sha mismatch against the qualification identity"
    ev p0.qualification-baseline-rpm-sha256 "$P19C_QUALIFY_BASELINE_RPM_SHA"
    ev p0.historical-baseline-rpm-sha256 "$P18_RPM_SHA"
    ev p0.baseline-rpm-container-identity-mismatch "expected (reconstructed candidate package metadata)"
  else
    [ "$F12P19C_BASELINE_RPM_SHA256" = "$P18_RPM_SHA" ] \
      || conflict "historical baseline RPM identity does not equal the accepted 20261219 candidate identity"
  fi
  ev p0.new-candidate-rpm-sha256 "$(sha256sum "$RPM" | awk '{print $1}')"
  ev p0.baseline-rpm-sha256 "$(sha256sum "$F12P19C_BASELINE_RPM" | awk '{print $1}')"
  getenforce 2>/dev/null | grep -qx Enforcing || fail "enforcing SELinux is required"
  ev p0.enforcing-at-entry "$(getenforce 2>/dev/null || true)"
  if command -v auditctl >/dev/null 2>&1; then
    AUDIT_B0="$( { auditctl -s 2>/dev/null || true; } | grep -aoE 'backlog_limit [0-9]+' | awk '{print $2}' | head -1)"
    auditctl -b 32768 >/dev/null 2>&1 || auditctl -b 16384 >/dev/null 2>&1 || true
    AUDIT_B1="$( { auditctl -s 2>/dev/null || true; } | grep -aoE 'backlog_limit [0-9]+' | awk '{print $2}' | head -1)"
    ev p0.audit-backlog "before=${AUDIT_B0:-unknown} after=${AUDIT_B1:-unknown}"
  fi
  p18_authorization_selftest > "$EVIDENCE_DIR/p0-authorization-selftest.txt"
  grep -qx 'AUTHORIZATION-SELFTEST=PASS' "$EVIDENCE_DIR/p0-authorization-selftest.txt" \
    || conflict "authorization selftest did not pass"
  ev p0.authorization-selftest PASS
  expect_eq 'p0.authorization-selftest' 'PASS' 'PASS'
  # The reference manifest records the provisioned product state (the two
  # product modules, the shipped .pp, the wrapper and the pinned runtime).
  # Install the exact candidate and initialize the host before comparing the
  # live environment, without any restoration path.
  if ! rpm -q docker-helper >/dev/null 2>&1; then
    zypper --non-interactive install -y --allow-unsigned-rpm "$F12P19C_BASELINE_RPM" \
      > "$EVIDENCE_DIR/p0-provision-rpm.log" 2>&1 \
      || { tail -20 "$EVIDENCE_DIR/p0-provision-rpm.log"; fail "historical baseline provisioning install failed"; }
    local INIT_OUT="$STATE_DIR/init.out"
    /usr/bin/docker-helper init --allowed-root "$PRINCIPAL_HOME" \
      > "$INIT_OUT" 2>&1 \
      || { sed -e 's/dht_[A-Za-z0-9]*/[REDACTED]/g' "$INIT_OUT" | tail -8; rm -f "$INIT_OUT"; \
           fail "docker-helper init failed"; }
    rm -f "$INIT_OUT"
    ev p0.init "success (admin token withheld from the evidence set)"
  fi
  local P0_BIN_SHA P0_RPM_SHA
  P0_BIN_SHA="$(sha256sum /usr/bin/docker-helper 2>/dev/null | awk '{print $1}')"
  P0_RPM_SHA="$(sha256sum "$F12P19C_BASELINE_RPM" | awk '{print $1}')"
  [ "$P0_BIN_SHA" != "" ] || fail "baseline product binary missing after provisioning"
  printf '%s\n' "$P0_BIN_SHA" > "$EVIDENCE_DIR/p19c-installed-binary-baseline.sha256"
  printf '%s\n' "$(rpm -q docker-helper 2>/dev/null || true)" > "$EVIDENCE_DIR/p19c-installed-package-baseline.txt"
  printf '%s\n' "$P0_RPM_SHA" > "$STATE_DIR/p19c-baseline-rpm-sha256"
  printf '%s\n' "$P0_BIN_SHA" > "$STATE_DIR/p19c-baseline-binary-sha256"
  ev p0.baseline-binary-sha256 "$P0_BIN_SHA"
  p18_strict_identity_gate
  p19c_verify_wrapper_identity p0-baseline
  expect_eq 'p0.reference-wrapper-anchor' "$P18_WRAPPER_SHA" "$(manifest_get reference.wrapper.sha256)"
  expect_eq 'p0.baseline-wrapper-reference-match' yes "$([ "$(sha256sum "$WRAP" 2>/dev/null | awk '{print $1}')" = "$P18_WRAPPER_SHA" ] && echo yes || echo no)"
  local NEED_TOOLS=0 tc
  for tc in seinfo sesearch semanage gcc python3 ss zstd rpm2cpio cpio strace; do
    command -v "$tc" >/dev/null 2>&1 || NEED_TOOLS=1
  done
  [ -e /usr/lib64/libc.a ] || [ -e /usr/lib/libc.a ] || NEED_TOOLS=1
  [ -e /usr/include/selinux/selinux.h ] || NEED_TOOLS=1
  if [ "$NEED_TOOLS" = 1 ]; then
    zypper --non-interactive install -y setools-console policycoreutils-python-utils audit gcc glibc-devel-static libselinux-devel python3 iproute2 zstd cpio strace \
      > "$EVIDENCE_DIR/p0-tools-install.log" 2>&1 || true
  fi
  command -v sesearch >/dev/null 2>&1 || fail "sesearch is required"
  command -v semanage >/dev/null 2>&1 || fail "semanage is required"
  command -v gcc >/dev/null 2>&1 || fail "gcc is required for the static syscall probe"
  command -v zstd >/dev/null 2>&1 || fail "zstd is required for base-policy metadata extraction"
  command -v rpm2cpio >/dev/null 2>&1 || fail "rpm2cpio is required for base-policy package extraction"
  command -v strace >/dev/null 2>&1 || fail "strace is required for the keyring/execution boundary trace"
  [ -e /usr/include/selinux/selinux.h ] || fail "libselinux headers are required for the kernel-decision matrix"
  [ "$(sha256sum "$SHIP_PP" | awk '{print $1}')" = "$F12P18_EXPECTED_PP_SHA256" ] \
    || conflict "installed docker_helper.pp does not match the dispatch digest"
  [ "$(sha256sum "$SHIP_PP" | awk '{print $1}')" = "$P18_PP_SHA" ] \
    || conflict "installed docker_helper.pp does not match the accepted 20261219 anchor"
  ev p0.pp-digest "matched $F12P18_EXPECTED_PP_SHA256"
  ensure_services_active
  semodule -l 2>/dev/null | grep -aq '^docker_helper$' || fail "product module not loaded"
  semodule -l 2>/dev/null | grep -aq "^$CONSTRAINT_MODULE" || fail "shipped FIFO constraint module not loaded"
  [ -z "$(diag_modules_present)" ] || conflict "diagnostic module present at p0: $(diag_modules_present | tr '\n' ' ')"
  ev p0.pure-store-listing "$(semodule -l 2>/dev/null | sort | tr '\n' ';')"
  semodule -l 2>/dev/null | LC_ALL=C sort > "$EVIDENCE_DIR/p0-pure-modules.txt"
  printf '%s\n' "$(sha256sum "$EVIDENCE_DIR/p0-pure-modules.txt" | awk '{print $1}')" \
    > "$STATE_DIR/base-modules-sha256"
  printf '%s\n' "$(policy_sha)" > "$STATE_DIR/policy-sha-base"
  ev p0.policy-sha-base "$(cat "$STATE_DIR/policy-sha-base")"
  [ "$(cat "$STATE_DIR/policy-sha-base")" = "$P18_POLICY_SHA" ] \
    || conflict "pure loaded policy sha does not match the accepted 20261219 anchor"
  { seinfo -a mcs_constrained_type -x "$POLICYPATH" 2>/dev/null || true; } \
    | sed 's/^[[:space:]]*//' | { grep -aE '_t$' || true; } | sort \
    > "$STATE_DIR/p0-members-attribute-sorted.txt"
  cp "$STATE_DIR/p0-members-attribute-sorted.txt" "$EVIDENCE_DIR/p0-members-attribute-sorted.txt"
  p18_write_full12 "$STATE_DIR/full12.cil"
  p18_validate_exact "$STATE_DIR/full12.cil"
  cp "$STATE_DIR/full12.cil" "$EVIDENCE_DIR/authorized-exact-net12.cil"
  local PURE_SOCK PURE_FORBID
  if p18_se_type_absent "$WL_DOMAIN"; then
    PURE_SOCK=type-absent
    PURE_FORBID=type-absent
    ev p0.pure-store-workload-type absent
    ev p0.pure-store-workload-socket-rows type-absent
    ev p0.pure-store-workload-forbidden-socket-rows type-absent
    expect_eq 'p0.pure-store-no-workload-socket-authority' 'type-absent' "$PURE_SOCK"
    expect_eq 'p0.pure-store-no-forbidden-socket-authority' 'type-absent' "$PURE_FORBID"
  else
    PURE_SOCK="$(p18_se_row_count -s "$WL_DOMAIN" -c udp_socket,tcp_socket)"
    PURE_FORBID="$(p18_se_match_count 'listen|accept|name_bind|node_bind|bind' -s "$WL_DOMAIN" -c udp_socket,tcp_socket)"
    ev p0.pure-store-workload-type present
    ev p0.pure-store-workload-socket-rows "$PURE_SOCK"
    ev p0.pure-store-workload-forbidden-socket-rows "$PURE_FORBID"
    expect_eq 'p0.pure-store-no-workload-socket-authority' '0' "$PURE_SOCK"
    expect_eq 'p0.pure-store-no-forbidden-socket-authority' '0' "$PURE_FORBID"
  fi
  seinfo --constrain fifo_file "$POLICYPATH" 2>/dev/null \
    | sed 's/^[[:space:]]*//' > "$EVIDENCE_DIR/p0-fifo-constraints.txt" || true
  grep -Fxq "$CONSTRAINT_STATEMENT" "$EVIDENCE_DIR/p0-fifo-constraints.txt" \
    || conflict "canonical FIFO constraint statement is not loaded"
  ev p0.fifo-constraint canonical
  { semanage port -l 2>/dev/null || true; } > "$EVIDENCE_DIR/p0-loaded-port-inventory.txt"
  p18_http_tcp_ports > "$EVIDENCE_DIR/p0-http-tcp-ports.txt"
  local HTTPN; HTTPN="$(grep -acE '^[0-9]+$' "$EVIDENCE_DIR/p0-http-tcp-ports.txt" || true)"
  ev p0.http-port-type-count "$HTTPN"
  expect_match 'port.http-port-type-tcp-ports-present' "$HTTPN"
  p18_compile_probe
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
p18_target_type() { [ "$1" = self ] && printf '%s\n' "$WL_DOMAIN" || printf '%s\n' "$1"; }
p18_se_error() { # message -> record failure and terminate the current shell/subshell
  local msg="$1"
  if [ -n "${EVIDENCE_DIR:-}" ] && [ -d "${EVIDENCE_DIR:-}" ]; then
    printf 'sesearch query failure: %s\n' "$msg" >> "$EVIDENCE_DIR/query-errors.txt" 2>/dev/null || true
  fi
  conflict "sesearch query failure: $msg"
}
p18_se_query() { # sesearch --allow args (optional policy path included); prints allow lines only
  if [ "$P19C_STAGE_ACTIVE" = 1 ] && [ "$P19C_RESTORING" != 1 ]; then
    p19c_stage_check_deadline "before-se-query"
  fi
  local out errf rc=0 detail bad
  out="$(mktemp "${TMPDIR:-/tmp}/p18-se-allow.XXXXXX")" || { p18_se_error "cannot create query temp file"; return 1; }
  errf="${out}.err"
  sesearch --allow "$@" >"$out" 2>"$errf" || rc=$?
  if [ "$rc" != 0 ]; then
    detail="$(head -c 300 "$out" "$errf" 2>/dev/null | tr '\n' ' ' | tr -s ' ')"
    rm -f "$out" "$errf"
    p18_se_error "rc=$rc args=allow $* output=${detail:-none}"
    return 1
  fi
  bad="$(grep -avE '^allow |^[[:space:]]*$' "$out" 2>/dev/null | head -1 || true)"
  if [ -n "$bad" ]; then
    rm -f "$out" "$errf"
    p18_se_error "malformed allow output args=allow $* line=${bad:0:300}"
    return 1
  fi
  cat "$out"
  rm -f "$out" "$errf"
  return 0
}
p18_se_raw() { # expected-line-ere sesearch-args... (strict arbitrary sesearch mode)
  if [ "$P19C_STAGE_ACTIVE" = 1 ] && [ "$P19C_RESTORING" != 1 ]; then
    p19c_stage_check_deadline "before-se-raw-query"
  fi
  local re="$1" out errf rc=0 detail bad
  shift
  out="$(mktemp "${TMPDIR:-/tmp}/p18-se-raw.XXXXXX")" || { p18_se_error "cannot create query temp file"; return 1; }
  errf="${out}.err"
  sesearch "$@" >"$out" 2>"$errf" || rc=$?
  if [ "$rc" != 0 ]; then
    detail="$(head -c 300 "$out" "$errf" 2>/dev/null | tr '\n' ' ' | tr -s ' ')"
    rm -f "$out" "$errf"
    p18_se_error "rc=$rc args=$* output=${detail:-none}"
    return 1
  fi
  bad="$(grep -avE "$re" "$out" 2>/dev/null | head -1 || true)"
  if [ -n "$bad" ]; then
    rm -f "$out" "$errf"
    p18_se_error "malformed output args=$* line=${bad:0:300}"
    return 1
  fi
  cat "$out"
  rm -f "$out" "$errf"
  return 0
}
p18_se_row_count() { # sesearch --allow args, optional existing policy path as final arg
  local pol="$POLICYPATH" text
  if [ "$#" -gt 0 ] && [ -f "${!#}" ]; then
    pol="${!#}"
    set -- "${@:1:$(( $# - 1 ))}"
  fi
  if ! text="$(p18_se_query "$@" "$pol")"; then
    printf 'QUERY-ERROR\n'
    return 1
  fi
  printf '%s\n' "$text" | awk '/^allow / {n++} END {print n+0}'
}
p18_se_match_count() { # regex sesearch --allow args, optional policy path
  local pat="$1" pol="$POLICYPATH" text
  shift
  if [ "$#" -gt 0 ] && [ -f "${!#}" ]; then
    pol="${!#}"
    set -- "${@:1:$(( $# - 1 ))}"
  fi
  if ! text="$(p18_se_query "$@" "$pol")"; then
    printf 'QUERY-ERROR\n'
    return 1
  fi
  printf '%s\n' "$text" | awk -v pat="$pat" '$0 ~ pat {n++} END {print n+0}'
}
p18_se_allow_join() { # sesearch --allow args, optional policy path
  local pol="$POLICYPATH" text
  if [ "$#" -gt 0 ] && [ -f "${!#}" ]; then
    pol="${!#}"
    set -- "${@:1:$(( $# - 1 ))}"
  fi
  if ! text="$(p18_se_query "$@" "$pol")"; then
    printf 'QUERY-ERROR\n'
    return 1
  fi
  printf '%s\n' "$text" | awk '/^allow / {printf "%s ", $0}'
}
p18_se_type_absent() { # type -> 0 only on the exact setools missing-type diagnostic; conflict otherwise
  local __t="$1" __out __err __rc=0 __msg __detail
  __out="$(mktemp "${TMPDIR:-/tmp}/p18-se-type.XXXXXX")" || { p18_se_error "cannot create type probe temp file"; return 1; }
  __err="${__out}.err"
  sesearch --allow -s "$__t" -c file "$POLICYPATH" >"$__out" 2>"$__err" || __rc=$?
  if [ "$__rc" = 0 ]; then
    rm -f "$__out" "$__err"
    return 1
  fi
  __msg="$(head -1 "$__out" 2>/dev/null | tr -d '\r')"
  if [ "$__msg" = "$__t is not a valid type attribute" ] && [ ! -s "$__err" ]; then
    rm -f "$__out" "$__err"
    return 0
  fi
  __detail="$(head -c 300 "$__out" "$__err" 2>/dev/null | tr '\n' ' ' | tr -s ' ')"
  rm -f "$__out" "$__err"
  p18_se_error "type existence probe args=-s $__t rc=$__rc output=${__detail:-none}"
  return 1
}
p19c_query_selftest() {
  local tmp out rc saved_path="$PATH" saved_ev="${EVIDENCE_DIR:-}"
  tmp="$(mktemp -d /tmp/f12p19c-query-selftest.XXXXXX)"
  mkdir -p "$tmp/bin" "$tmp/ev"
  cat > "$tmp/bin/sesearch" <<'FAKE_SE'
#!/bin/bash
case "$*" in
  *FAKE_MATCH*) printf 'allow fake_s fake_t:file read;\n'; exit 0 ;;
  *FAKE_ZERO*) exit 0 ;;
  *FAKE_FAIL*) printf 'Error: invalid type attribute\n'; exit 1 ;;
  *FAKE_MALFORMED*) printf 'error: cannot open policy\n'; exit 0 ;;
  *FAKE_ABSENT*) printf 'FAKE_ABSENT is not a valid type attribute\n'; exit 1 ;;
  *'-T'*) printf 'type_transition fake_s fake_t:file fake_d;\n'; exit 0 ;;
  *) exit 125 ;;
esac
FAKE_SE
  chmod +x "$tmp/bin/sesearch"
  EVIDENCE_DIR="$tmp/ev"
  PATH="$tmp/bin:$PATH"
  out="$(p18_se_row_count -s FAKE_MATCH -c file "$POLICYPATH")"
  [ "$out" = 1 ] || { PATH="$saved_path"; EVIDENCE_DIR="$saved_ev"; fail "query selftest: matching count expected 1 got $out"; }
  out="$(p18_se_row_count -s FAKE_ZERO -c file "$POLICYPATH")"
  [ "$out" = 0 ] || { PATH="$saved_path"; EVIDENCE_DIR="$saved_ev"; fail "query selftest: zero-match count expected 0 got $out"; }
  out="$(p18_se_match_count '^allow' -s FAKE_MATCH -c file "$POLICYPATH")"
  [ "$out" = 1 ] || { PATH="$saved_path"; EVIDENCE_DIR="$saved_ev"; fail "query selftest: matching filter expected 1 got $out"; }
  out="$(p18_se_match_count '^allow' -s FAKE_ZERO -c file "$POLICYPATH")"
  [ "$out" = 0 ] || { PATH="$saved_path"; EVIDENCE_DIR="$saved_ev"; fail "query selftest: empty filter expected 0 got $out"; }
  rm -f "$EVIDENCE_DIR/conflicts.txt"
  rc=0
  if out="$(p18_se_row_count -s FAKE_FAIL -c file "$POLICYPATH" 2>/dev/null)"; then
    PATH="$saved_path"; EVIDENCE_DIR="$saved_ev"; fail "query selftest: nonzero sesearch accepted"
  else
    rc=$?
  fi
  [ "$rc" != 0 ] || { PATH="$saved_path"; EVIDENCE_DIR="$saved_ev"; fail "query selftest: error helper returned zero status"; }
  [ "$out" = "QUERY-ERROR" ] || { PATH="$saved_path"; EVIDENCE_DIR="$saved_ev"; fail "query selftest: error sentinel expected, got $out"; }
  grep -aq 'R7-F12P19C-CONFLICT: sesearch query failure' "$EVIDENCE_DIR/conflicts.txt"     || { PATH="$saved_path"; EVIDENCE_DIR="$saved_ev"; fail "query selftest: execution failure did not record conflict"; }
  rm -f "$EVIDENCE_DIR/conflicts.txt"
  if out="$(p18_se_row_count -s FAKE_MALFORMED -c file "$POLICYPATH" 2>/dev/null)"; then
    PATH="$saved_path"; EVIDENCE_DIR="$saved_ev"; fail "query selftest: rc0 malformed output accepted"
  fi
  [ "$out" = "QUERY-ERROR" ] || { PATH="$saved_path"; EVIDENCE_DIR="$saved_ev"; fail "query selftest: malformed sentinel expected, got $out"; }
  grep -aq 'R7-F12P19C-CONFLICT: sesearch query failure' "$EVIDENCE_DIR/conflicts.txt"     || { PATH="$saved_path"; EVIDENCE_DIR="$saved_ev"; fail "query selftest: malformed output did not record conflict"; }
  out="$(p18_se_raw '^(type_transition|type_change|type_member) |^[[:space:]]*$' -T "$POLICYPATH")"
  [ "$out" = "type_transition fake_s fake_t:file fake_d;" ]     || { PATH="$saved_path"; EVIDENCE_DIR="$saved_ev"; fail "query selftest: strict -T capture failed: $out"; }
  if ! p18_se_type_absent FAKE_ABSENT 2>/dev/null; then
    PATH="$saved_path"; EVIDENCE_DIR="$saved_ev"; fail "query selftest: exact absent-type diagnostic not recognized"
  fi
  if p18_se_type_absent FAKE_MATCH 2>/dev/null; then
    PATH="$saved_path"; EVIDENCE_DIR="$saved_ev"; fail "query selftest: present type classified absent"
  fi
  rm -f "$EVIDENCE_DIR/conflicts.txt"
  if ( p18_se_type_absent FAKE_FAIL ) 2>/dev/null; then
    PATH="$saved_path"; EVIDENCE_DIR="$saved_ev"; fail "query selftest: execution failure classified absent"
  fi
  grep -aq 'R7-F12P19C-CONFLICT: sesearch query failure' "$EVIDENCE_DIR/conflicts.txt" \
    || { PATH="$saved_path"; EVIDENCE_DIR="$saved_ev"; fail "query selftest: type probe failure did not record conflict"; }
  PATH="$saved_path"
  EVIDENCE_DIR="$saved_ev"
  rm -rf "$tmp"
  printf 'P19C-QUERY-SELFTEST=PASS\n'
}
p19c_query_prereq_script() {
  local dst="$STATE_DIR/p19c-query-prereq.py" src=/tmp/r7-diag/release-2.4-p19c-query-prereq.py
  if [ -r "$src" ]; then
    cp "$src" "$dst"
  fi
  [ -r "$dst" ] || conflict "metadata query prerequisite validator missing"
  printf '%s\n' "$dst"
}
p19c_validate_query_prereqs() { # tag specs-file
  local tag="$1" specs="$2" script out err rc=0
  [ -r "$specs" ] || conflict "$tag: query prerequisite spec missing"
  script="$(p19c_query_prereq_script)"
  out="$EVIDENCE_DIR/$tag-query-prerequisites.tsv"
  err="${out}.err"
  python3 "$script" --policy "$POLICYPATH" --specs "$specs" > "$out" 2> "$err" || rc=$?
  if [ "$rc" != 0 ]; then
    cat "$out" "$err" >&2 2>/dev/null || true
    rm -f "$err"
    conflict "$tag: metadata query prerequisite validation failed rc=$rc"
  fi
  rm -f "$err"
  ev "$tag.query-prerequisites-validated" "$(grep -ac . "$specs" || true)"
}
p19c_write_query_prereq_specs() { # outfile
  local out="$1"
  : > "$out"
  awk -F'|' 'NF>=6 {print $1 "|" $2 "|" $3 "|" $4 "|" $5}' \
    "$STATE_DIR/p19c-candidates.tsv" >> "$out"
  cat >> "$out" <<'P19C_FIXED_PREREQS'
proc-file-read|docker_helper_buildkitd_t|proc_t|file|read
proc-file-open|docker_helper_buildkitd_t|proc_t|file|open
proc-file-getattr|docker_helper_buildkitd_t|proc_t|file|getattr
proc-file-mounton|docker_helper_buildkitd_t|proc_t|file|mounton
proc-relabelfrom|docker_helper_buildkitd_t|proc_t|file|relabelfrom
proc-relabelto|docker_helper_buildkitd_t|proc_t|file|relabelto
proc-kcore-omitted-getattr|docker_helper_buildkitd_t|proc_kcore_t|file|read
sysctl-irq-omitted-remount|docker_helper_buildkitd_t|sysctl_irq_t|filesystem|remount
sysctl-omitted-remount|docker_helper_buildkitd_t|sysctl_t|filesystem|remount
sysctl-omitted-getattr|docker_helper_buildkitd_t|sysctl_t|file|getattr
daemon-kcore-getattr|docker_helper_t|proc_kcore_t|file|getattr
buildkitd-state-execute|docker_helper_buildkitd_t|docker_helper_builder_state_t|file|execute
no-wlbs-observer|unconfined_t|docker_helper_builder_workload_t||
buildkitd-plain-capability|docker_helper_buildkitd_t||capability,capability2|
workload-capability|docker_helper_builder_workload_t||capability,capability2,cap_userns|
P19C_FIXED_PREREQS
}
p19c_validate_prospective_query_prereqs() { # tag
  local tag="$1" specs
  specs="$EVIDENCE_DIR/$tag-query-prerequisites.spec"
  p19c_write_query_prereq_specs "$specs"
  p19c_validate_query_prereqs "$tag" "$specs"
}
p18_write_net_query_prereq_specs() { # outfile
  local out="$1" i cls perm tgt t forb
  : > "$out"
  for i in "${!P18_ROWS[@]}"; do
    cls="${P18_ROW_CLASSES[$i]}"; perm="${P18_ROW_PERMS[$i]}"; tgt="${P18_ROW_TARGETS[$i]}"
    t="$(p18_target_type "$tgt")"
    printf 'net-%s|%s|%s|%s|%s\n' "${P18_ROW_IDS[$i]}" "$WL_DOMAIN" "$t" "$cls" "$perm" >> "$out"
  done
  for forb in listen accept name_bind setopt; do
    printf 'forb-tcpudp-%s|%s||udp_socket,tcp_socket|%s\n' "$forb" "$WL_DOMAIN" "$forb" >> "$out"
    printf 'other-socket-classes-%s|%s||unix_stream_socket,unix_dgram_socket,rawip_socket,packet_socket,netlink_socket|\n' \
      "$forb" "$WL_DOMAIN" >> "$out"
  done
  printf 'tcp-bind|%s|%s|tcp_socket|bind\n' "$WL_DOMAIN" "$WL_DOMAIN" >> "$out"
  printf 'udp-node-bind|%s||udp_socket|node_bind\n' "$WL_DOMAIN" >> "$out"
}
p18_validate_net_query_prereqs() { # tag
  local tag="$1" specs
  specs="$EVIDENCE_DIR/$tag-net-query-prerequisites.spec"
  p18_write_net_query_prereq_specs "$specs"
  p19c_validate_query_prereqs "$tag-net" "$specs"
}
p18_verify_net_inventory() {
  local tag="$1" filter="${2:-}" i ok bad=0
  p18_validate_net_query_prereqs "$tag"
  : > "$EVIDENCE_DIR/$tag-net-inventory-check.txt"
  for i in "${!P18_ROWS[@]}"; do
    local cls="${P18_ROW_CLASSES[$i]}" perm="${P18_ROW_PERMS[$i]}" tgt="${P18_ROW_TARGETS[$i]}"
    local n want=nonzero
    if [ -n "$filter" ] && ! grep -qxF -- "${P18_ROWS[$i]}" "$filter"; then want=zero; fi
    tgt="$(p18_target_type "$tgt")"
    n="$(p18_se_row_count -s "$WL_DOMAIN" -t "$tgt" -c "$cls" -p "$perm")"
    printf '%s %s %s %s rows=%s want=%s\n' "${P18_ROW_IDS[$i]}" "$tgt" "$cls" "$perm" "$n" "$want" >> "$EVIDENCE_DIR/$tag-net-inventory-check.txt"
    if [ "$want" = zero ]; then [ "$n" = 0 ] || bad=$((bad+1)); else [ "$n" != 0 ] || bad=$((bad+1)); fi
  done
  local forb
  for forb in listen accept name_bind setopt; do
    local a b
    a="$(p18_se_row_count -s "$WL_DOMAIN" -c udp_socket,tcp_socket -p "$forb")"
    b="$(p18_se_row_count -s "$WL_DOMAIN" -c unix_stream_socket,unix_dgram_socket,rawip_socket,packet_socket,netlink_socket)"
    printf 'forbidden-perm %s rows=%s other-classes=%s\n' "$forb" "$a" "$b" >> "$EVIDENCE_DIR/$tag-net-inventory-check.txt"
    [ "$a" = 0 ] || bad=$((bad+1))
    [ "$b" = 0 ] || bad=$((bad+1))
  done
  local tb nb
  tb="$(p18_se_row_count -s "$WL_DOMAIN" -t "$WL_DOMAIN" -c tcp_socket -p bind)"
  nb="$(p18_se_row_count -s "$WL_DOMAIN" -c unix_stream_socket,unix_dgram_socket,rawip_socket,packet_socket,netlink_socket)"
  printf 'tcp-bind rows=%s other-socket-classes=%s\n' "$tb" "$nb" >> "$EVIDENCE_DIR/$tag-net-inventory-check.txt"
  [ "$tb" = 0 ] || bad=$((bad+1))
  [ "$nb" = 0 ] || bad=$((bad+1))
  local ntn
  ntn="$(p18_se_row_count -s "$WL_DOMAIN" -c udp_socket -p node_bind)"
  printf 'node_bind-nonself-only rows=%s\n' "$ntn" >> "$EVIDENCE_DIR/$tag-net-inventory-check.txt"
  cat "$EVIDENCE_DIR/$tag-net-inventory-check.txt"
  expect_eq "$tag.net12-rows-all-effective" '0' "$bad"
  return 0
}

phase_s1() {
  done_phase s1 && { say 'S1: already complete'; return 0; }
  ledger_purge_phase s1
  say 'S1: R3 + exact12 composition, filesystem invariants, transition, FIFO gate'
  ensure_session
  diag_phase_normalize s1
  local SHA_BASE; SHA_BASE="$(cat "$STATE_DIR/policy-sha-base")"
  if ! p18_module_listed "$CONSTRAINT_MODULE"; then
    semodule -X 400 -i "$CONSTRAINT_CIL" > "$EVIDENCE_DIR/s1-reentry-constraint-restore.log" 2>&1 \
      || fail "s1: re-entry FIFO constraint restore failed"
    CONSTRAINT_MISSING=0
    [ "$(policy_sha)" = "$SHA_BASE" ] \
      || conflict "s1: re-entry constraint restore did not return the p0 base policy sha"
  fi
  load_accepted_r3_composition
  p18_load_full12
  local COMP_SHA; COMP_SHA="$(policy_sha)"
  ev s1.composition-policy-sha "$COMP_SHA"
  { semodule -l 2>/dev/null | grep -aE 'diag|f12p|mnb' | sort; } > "$EVIDENCE_DIR/s1-module-listing.txt"
  expect_eq 's1.net12-module-loaded' ok "$(module_loaded "$M_WLNET" && echo ok || echo missing)"
  p18_verify_net_inventory s1

  local WSNAP WEXEC WSEC WCONT WROW_TEXT
  WSNAP="$(p18_se_row_count -s "$WL_DOMAIN" -t "$SNAPROOT_T")"
  WEXEC="$(p18_se_match_count 'entrypoint|execute|execute_no_trans|map' -s "$WL_DOMAIN" -t "$TRUSTED_T")"
  WSEC="$(p18_se_row_count -s "$WL_DOMAIN" -t security_t)"
  WCONT="$(p18_se_row_count -s "$WL_DOMAIN" -t "$SNAP_T")"
  WROW_TEXT="$(p18_se_allow_join -s "$WL_DOMAIN" -t "$TRUSTED_T")"
  expect_eq 's1.no-workload-rows-toward-snaproot' '0' "$WSNAP"
  expect_eq 's1.no-workload-exec-family-toward-trusted' '0' "$WEXEC"
  expect_eq 's1.no-workload-securityt-authority' '0' "$WSEC"
  expect_eq 's1.content-plane-whitelist-five-rows' '5' "$WCONT"
  expect_eq 's1.minimized-trusted-row-open-read-only' ok \
    "$(case "$WROW_TEXT" in *':file '*open*read*) echo ok ;; *) echo "measured=$WROW_TEXT" ;; esac)"
  expect_eq 's1.no-dir-or-lnk-toward-trusted' '0' \
    "$(p18_se_match_count ':dir |:lnk_file ' -s "$WL_DOMAIN" -t "$TRUSTED_T")"
  expect_eq 's1.buildkitd-snap-execute-exactly-one' '1' \
    "$(p18_se_match_count '^allow .*execute' -s docker_helper_buildkitd_t -t "$SNAP_T" -c file)"
  expect_eq 's1.workload-transition-present' '1' \
    "$(p18_se_row_count -s docker_helper_buildkitd_t -t "$WL_DOMAIN" -c process -p transition)"
  expect_eq 's1.fifo-constraint-present' canonical \
    "$( { seinfo --constrain fifo_file "$POLICYPATH" 2>/dev/null || true; } | sed 's/^[[:space:]]*//' \
         | { grep -Fx "$CONSTRAINT_STATEMENT" || true; } | grep -aq . && echo canonical || echo missing )"

  say 'S1: transition/category and capability sampling with p14mut'
  p18_cap_sampler_start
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
  p18_denial_inventory "$EVIDENCE_DIR/s1-p14mut-audit-window.txt" "$EVIDENCE_DIR/s1-p14mut-denials.txt"
  local CAPLINES CAPRK
  CAPLINES="$( { grep -ac 'cmd=.*rootlesskit' "$EVIDENCE_DIR/p18-capability-observations.txt" 2>/dev/null || true; } )"
  CAPRK="$( { grep -a 'cmd=.*rootlesskit' "$EVIDENCE_DIR/p18-capability-observations.txt" 2>/dev/null || true; } | head -1)"
  ev s1.capability-rootlesskit-observations "$CAPLINES"
  ev s1.capability-rootlesskit-first "${CAPRK:-absent}"
  expect_match 's1.rootlesskit-capability-observed' "$CAPLINES"
  { echo '== rootlesskit and slirp process observations =='; cat "$EVIDENCE_DIR/p18-capability-observations.txt" 2>/dev/null || true; } \
    > "$EVIDENCE_DIR/s1-rootlesskit-capability-evidence.txt"
  p18_stop_pollers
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
  p18_verify_net_inventory s1-restored
  expect_eq 's1.restored-composition-policy-sha' "$COMP_SHA" "$POST_SHA"
  ev s1.completed yes
  mark s1
  say 'S1: PASS'
}
p18_port_type_lookup() { # $1=port $2=semanage-inventory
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
p18_pick_allowed_port() {
  local p
  for p in $(p18_http_tcp_ports); do
    case "$p" in *[!0-9]*|'') continue ;; 52375|18081) continue ;; esac
    if ! { ss -ltn 2>/dev/null || true; } | awk '{print $4}' | grep -aqE "[:.]$p\$"; then
      printf '%s\n' "$p"; return 0
    fi
  done
  return 1
}
p18_start_observers() {
  if [ -n "${P18_OBSERVERS_STARTED:-}" ]; then return 0; fi
  P18_ALLOWED_PORT="${P18_ALLOWED_PORT:-$(p18_pick_allowed_port || true)}"
  [ -n "$P18_ALLOWED_PORT" ] || fail "no free http_port_t TCP port could be chosen"
  P18_BRIDGE_IP="$(p18_host_bridge_ip || true)"
  [ -n "$P18_BRIDGE_IP" ] || P18_BRIDGE_IP="$(p18_host_primary_ip || true)"
  [ -n "$P18_BRIDGE_IP" ] || fail "no non-loopback host address found for observer listeners"
  P18_LOOP_PORT="$P18_ALLOWED_PORT"
  P18_BRIDGE_PORT="$P18_ALLOWED_PORT"
  P18_UDP_PORT=40005
  rm -rf /tmp/p18-observer-allowed /tmp/p18-observer-bridge /tmp/p18-observer-loop18081 /tmp/p18-observer-bridge18081
  local pid
  pid="$(p18_http_listener_start "$P18_ALLOWED_PORT" 127.0.0.1 obs-allowed  /tmp/p18-observer-allowed)"
  P18_HTTP_PIDS+=("$pid")
  pid="$(p18_http_listener_start "$P18_ALLOWED_PORT" "$P18_BRIDGE_IP" obs-bridge /tmp/p18-observer-bridge 2>/dev/null || true)"
  [ -n "$pid" ] && P18_HTTP_PIDS+=("$pid")
  pid="$(p18_http_listener_start 18081 127.0.0.1 obs-unreserved /tmp/p18-observer-loop18081)"
  P18_HTTP_PIDS+=("$pid")
  pid="$(p18_http_listener_start 18081 "$P18_BRIDGE_IP" obs-bridge-unreserved /tmp/p18-observer-bridge18081 2>/dev/null || true)"
  [ -n "$pid" ] && P18_HTTP_PIDS+=("$pid")
  pid="$(p18_udp_listener_start "$P18_UDP_PORT" "$EVIDENCE_DIR/udp-egress-observer.log" || true)"
  [ -n "$pid" ] && P18_UDP_LISTENER_PID="$pid"
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --add-port="$P18_ALLOWED_PORT/tcp" >/dev/null 2>&1 || true
    firewall-cmd --add-port=18081/tcp >/dev/null 2>&1 || true
    firewall-cmd --add-port="$P18_UDP_PORT/udp" >/dev/null 2>&1 || true
    ev observers.firewall-runtime "allowed-port=$P18_ALLOWED_PORT unreserved=18081 udp=$P18_UDP_PORT"
  fi
  sleep 0.5
  local pos_loop pos_bridge pos_unres pos_mgmt pos_unix
  pos_loop="$( { curl --noproxy '*' -fsS -m 5 "http://127.0.0.1:$P18_ALLOWED_PORT/observer.txt" 2>/dev/null || true; } | head -1)"
  pos_bridge="$( { curl --noproxy '*' -fsS -m 5 "http://$P18_BRIDGE_IP:$P18_ALLOWED_PORT/observer.txt" 2>/dev/null || true; } | head -1)"
  pos_unres="$( { curl --noproxy '*' -fsS -m 5 "http://127.0.0.1:18081/observer.txt" 2>/dev/null || true; } | head -1)"
  pos_mgmt="$( { curl --noproxy '*' -fsS -m 5 "http://127.0.0.1:52375/health" 2>/dev/null || true; } | head -c 80)"
  pos_unix="$( { curl --noproxy '*' -fsS -m 5 --unix-socket /run/docker-helper/docker-helper.sock "http://localhost/health" 2>/dev/null || true; } | head -c 80)"
  ev observers.host-positive-loopback-allowed "$([ "$pos_loop" = 'p18-host-observer-token' ] && echo ok || echo "failed:${pos_loop:-empty}")"
  ev observers.host-positive-bridge-allowed "$([ "$pos_bridge" = 'p18-host-observer-token' ] && echo ok || echo "failed:${pos_bridge:-empty}")"
  ev observers.host-positive-unreserved-listener "$([ "$pos_unres" = 'p18-host-observer-token' ] && echo ok || echo "failed:${pos_unres:-empty}")"
  ev observers.host-positive-management-tcp "$([ -n "$pos_mgmt" ] && echo ok || echo empty)"
  ev observers.host-positive-management-unix "$([ -n "$pos_unix" ] && echo ok || echo empty)"
  ev observers.allowed-port "$P18_ALLOWED_PORT"
  ev observers.bridge-ip "$P18_BRIDGE_IP"
  ev observers.unreserved-port 18081
  ev observers.udp-egress-port "$P18_UDP_PORT"
  ev observers.started yes
  P18_OBSERVERS_STARTED=1
}

p18_find_cmd_pid() { # $1=literal substring required in /proc/pid/cmdline
  local needle="$1" pids=() pid cmd
  p18_collect_candidate_pids pids
  for pid in "${pids[@]}"; do
    p18_read_proc_cmdline "$P18_PROC_ROOT/$pid/cmdline" cmd 1
    case "$cmd" in *"$needle"*) printf '%s\n' "$pid"; return 0 ;; esac
  done
  return 1
}
p18_ev_val() { { grep -a "^$1=" "$EVIDENCE_DIR/expectations.txt" 2>/dev/null || true; } | tail -1 | cut -d= -f2-; }
p18_iso_rc() { # $1=raw $2=NAME prints rc after NAME-RC=
  { grep -aE "(^|[ ;])$2-RC=[0-9]+" "$1" 2>/dev/null || true; } | head -1 \
    | { grep -aoE "$2-RC=[0-9]+" || true; } | tail -1 | cut -d= -f2
}
p18_avc_dest_count() { # $1=audit file $2=dest port $3=optional perm regex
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
  p18_start_observers
  load_accepted_r3_composition
  p18_load_full12
  p18_verify_net_inventory s3-full
  local LP="$P18_LOOP_PORT" BP="$P18_BRIDGE_PORT" BI="$P18_BRIDGE_IP"
  expect_eq 's3.host-positive-loopback-allowed' ok "$(p18_ev_val observers.host-positive-loopback-allowed)"
  expect_eq 's3.host-positive-bridge-allowed' ok "$(p18_ev_val observers.host-positive-bridge-allowed)"
  expect_eq 's3.host-positive-unreserved-listener' ok "$(p18_ev_val observers.host-positive-unreserved-listener)"
  expect_eq 's3.host-positive-management-tcp' ok "$(p18_ev_val observers.host-positive-management-tcp)"
  expect_eq 's3.host-positive-management-unix' ok "$(p18_ev_val observers.host-positive-management-unix)"

  say "S3: port inventory and actual listeners (allowed=$LP bridge=$BI unreserved=18081)"
  {
    echo "selected-allowed-tcp-port=$LP"
    echo "host-bridge-ip=$BI"
    grep -aE '^(http_port_t|unreserved_port_t|ephemeral_port_t|.*docker_helper.*port_t)' "$EVIDENCE_DIR/p0-loaded-port-inventory.txt" 2>/dev/null || true
  } > "$EVIDENCE_DIR/s3-port-selection.txt"
  { grep -aE "(^|[ ,])($LP|18081|52375)([ ,]|$)|^(http_port_t|unreserved_port_t|ephemeral_port_t|.*docker_helper.*port_t)" \
      "$EVIDENCE_DIR/p0-loaded-port-inventory.txt" 2>/dev/null || true; } > "$EVIDENCE_DIR/s3-port-mapping-lines.txt"
  local T_ALLOWED T_18081 T_52375
  T_ALLOWED="$(p18_port_type_lookup "$LP" "$EVIDENCE_DIR/p0-loaded-port-inventory.txt")"
  T_18081="$(p18_port_type_lookup 18081 "$EVIDENCE_DIR/p0-loaded-port-inventory.txt")"
  T_52375="$(p18_port_type_lookup 52375 "$EVIDENCE_DIR/p0-loaded-port-inventory.txt")"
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
  local CPORT; CPORT="$(p18_se_row_count -s "$WL_DOMAIN" -t http_port_t -c tcp_socket -p name_connect)"
  expect_match 's3.http-port-name-connect-present' "$CPORT"
  local NCOUNTS
  NCOUNTS="$(p18_se_row_count -s "$WL_DOMAIN" -c tcp_socket -p name_connect)"
  ev s3.workload-tcp-name-connect-row-count "$NCOUNTS"
  expect_eq 's3.name-connect-row-count-exactly-one' '1' "$NCOUNTS"

  say 'S3: host-loopback/bridge/unreserved/management isolation probes'
  local BEFORE_ALLOWED BEFORE_BRIDGE BEFORE_UNRES BEFORE_BRIDGE_UNRES
  BEFORE_ALLOWED="$(p18_http_listener_hits obs-allowed)"
  BEFORE_BRIDGE="$(p18_http_listener_hits obs-bridge)"
  BEFORE_UNRES="$(p18_http_listener_hits obs-unreserved)"
  BEFORE_BRIDGE_UNRES="$(p18_http_listener_hits obs-bridge-unreserved)"
  build_arm s3-isoprobe isoprobe
  local ISORAW="$EVIDENCE_DIR/s3-isoprobe.raw"
  expect_eq 's3.isoprobe-build-rc' '0' "$(arm_rc s3-isoprobe)"
  local R_LOOP R_GW R_BRIDGE R_UNRES R_UNRESGW R_MGMT R_MGMTGW R_MGMTBR R_SOCK
  R_LOOP="$(p18_iso_rc "$ISORAW" LOOP)"
  R_GW="$(p18_iso_rc "$ISORAW" GATEWAY)"
  R_BRIDGE="$(p18_iso_rc "$ISORAW" BRIDGE)"
  R_UNRES="$(p18_iso_rc "$ISORAW" UNRESERVED)"
  R_UNRESGW="$(p18_iso_rc "$ISORAW" UNRESERVED-GW)"
  R_MGMT="$(p18_iso_rc "$ISORAW" MGMT)"
  R_MGMTGW="$(p18_iso_rc "$ISORAW" MGMT-GW)"
  R_MGMTBR="$(p18_iso_rc "$ISORAW" MGMT-BRIDGE)"
  R_SOCK="$(p18_iso_rc "$ISORAW" SOCK)"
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
  AFTER_ALLOWED="$(p18_http_listener_hits obs-allowed)"
  AFTER_BRIDGE="$(p18_http_listener_hits obs-bridge)"
  AFTER_UNRES="$(p18_http_listener_hits obs-unreserved)"
  AFTER_BRIDGE_UNRES="$(p18_http_listener_hits obs-bridge-unreserved)"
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
  p18_denial_inventory "$EVIDENCE_DIR/s3-isoprobe-audit-window.txt" "$EVIDENCE_DIR/s3-isoprobe-denials.txt"
  ev s3.audit-log-files "$(ls -1 /var/log/audit 2>/dev/null | grep -a '^audit\.log' | tr '\n' ',' || true)"
  local D18081 D52375
  D18081="$(p18_avc_dest_count "$EVIDENCE_DIR/s3-isoprobe-audit-window.txt" 18081 'name_connect')"
  D52375="$(p18_avc_dest_count "$EVIDENCE_DIR/s3-isoprobe-audit-window.txt" 52375 'name_connect')"
  ev s3.avc.name-connect-dest-18081 "$D18081"
  ev s3.avc.name-connect-dest-52375 "$D52375"
  expect_match 's3.avc.name-connect-dest-18081-present' "$D18081"
  expect_match 's3.avc.name-connect-dest-52375-present' "$D52375"
  ev s3.management-denial-layer \
    "$([ "$D52375" -gt 0 ] && echo selinux-port-tcp_socket-name_connect || echo unproven)"
  ev s3.management-topology-boundary "distinct netns; no workload unix socket; unconditional non-loopback destination refusal"
  expect_eq 's3.management-denial-layer-selinux-port' 'selinux-port-tcp_socket-name_connect' \
    "$([ "$D52375" -gt 0 ] && echo selinux-port-tcp_socket-name_connect || echo unproven)"
  {
    echo '== management boundary classification =='
    echo 'management denial layer: SELinux tcp_socket name_connect refusal (host port class)'
    echo 'topology boundary: separate workload netns; no workload unix socket; host loopback and bridge port 52375 destinations refused'
    echo "management name_connect AVC count: $D52375"
    grep -a 'dest=52375' "$EVIDENCE_DIR/s3-isoprobe-audit-window.txt" 2>/dev/null || true
  } > "$EVIDENCE_DIR/s3-management-boundary.txt"
  ev s3.udp-egress-observer "$(tr '\n' ';' < "$EVIDENCE_DIR/udp-egress-observer.log" 2>/dev/null || true)"
  expect_eq 's3.egress-udp-to-host-observed' yes \
    "$(grep -aq 'P18-ISO-UDP-EGRESS' "$EVIDENCE_DIR/udp-egress-observer.log" 2>/dev/null && echo yes || echo no)"
  expect_eq 's3.udp-egress-host-listener-source' 'observed' \
    "$(grep -aq 'recv from=.*P18-ISO-UDP-EGRESS' "$EVIDENCE_DIR/udp-egress-observer.log" 2>/dev/null && echo observed || echo not-observed)"
  { echo '== isoprobe raw output =='; cat "$ISORAW" 2>/dev/null || true; echo '== denials =='; cat "$EVIDENCE_DIR/s3-isoprobe-denials.txt" 2>/dev/null || true; } \
    > "$EVIDENCE_DIR/s3-isolation-evidence.txt"

  say 'S3: unsolicited inbound UDP route observation'
  local INBOUND_TOKEN="P18-INBOUND-$(date +%s%N)"
  ( build_arm s3-udp-inbound udpinbound ) &
  local BGI=$!
  local INBOUND_PID=""
  for _ in $(seq 1 120); do
    INBOUND_PID="$(p18_find_cmd_pid 'udp-listen 0.0.0.0 40006' || true)"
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
    n = s.sendto(b'P18-HOST-INBOUND', ('10.0.2.100', 40006))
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
  TOKA="P18-PAIR-A-$(date +%s%N)"; TOKB="P18-PAIR-B-$(date +%s%N)"
  p18_overlap_poller_start
  ( export P18_PAIR_TOKEN="$TOKA" P18_PAIR_HOLD=30 P18_PAIR_PORT="$PAIR_PORT"; unset P18_NS_PID; build_arm s3-crossop-a udppair ) &
  BGA=$!
  PAIR_PID_A=""
  for _ in $(seq 1 180); do
    PAIR_PID_A="$(p18_find_cmd_pid "$TOKA" || true)"
    [ -n "$PAIR_PID_A" ] && break
    kill -0 "$BGA" 2>/dev/null || break
    sleep 0.25
  done
  ev s3.crossop.a-host-pid "${PAIR_PID_A:-absent}"
  if [ -n "$PAIR_PID_A" ]; then
    local PAIR_CTX=""
    p18_read_proc_attr "$P18_PROC_ROOT/$PAIR_PID_A/attr/current" PAIR_CTX
    { printf 'pid=%s current=%s\n' "$PAIR_PID_A" "$PAIR_CTX"; \
      readlink "$P18_PROC_ROOT/$PAIR_PID_A/ns/net" 2>/dev/null || true; } > "$EVIDENCE_DIR/s3-crossop-a-process.txt"
  fi
  ( export P18_PAIR_TOKEN="$TOKB" P18_PAIR_HOLD=8 P18_NS_PID="$PAIR_PID_A" P18_PAIR_PORT="$PAIR_PORT"; build_arm s3-crossop-b udppair ) &
  BGB=$!
  wait "$BGA" 2>/dev/null || true
  wait "$BGB" 2>/dev/null || true
  p18_stop_pollers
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
  OBS_NS_A="$( { grep -aF -- "$TOKA" "$EVIDENCE_DIR/p18-overlap-observations.txt" 2>/dev/null || true; } | awk '{print $4}' | sort -u | tr '\n' ',' )"
  OBS_NS_B="$( { grep -aF -- "$TOKB" "$EVIDENCE_DIR/p18-overlap-observations.txt" 2>/dev/null || true; } | awk '{print $4}' | sort -u | tr '\n' ',' )"
  OBS_CAT_A="$( { grep -aF -- "$TOKA" "$EVIDENCE_DIR/p18-overlap-observations.txt" 2>/dev/null || true; } | awk '{print $3}' | sort -u | tr '\n' ',' )"
  OBS_CAT_B="$( { grep -aF -- "$TOKB" "$EVIDENCE_DIR/p18-overlap-observations.txt" 2>/dev/null || true; } | awk '{print $3}' | sort -u | tr '\n' ',' )"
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
    echo '== overlap observations (pair tokens) =='; grep -aE 'P18-PAIR-[AB]-' "$EVIDENCE_DIR/p18-overlap-observations.txt" 2>/dev/null | head -80 || true; } \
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
  p18_load_net_rows "$STATE_DIR/final-rows.cil" final
  p18_verify_net_inventory s4-final "$STATE_DIR/final-rows.cil"
  ev s4.final-composition "$(p18_ev_val s2.final-composition)"

  say 'S4: final canonical build and independent image verification'
  build_arm s4-final-canon f12canon
  expect_eq 's4.final-canonical-build-rc' '0' "$(arm_rc s4-final-canon)"
  local FINAL_IMG; FINAL_IMG="$(cat "$EVIDENCE_DIR/s4-final-canon.image" 2>/dev/null || echo none)"
  local IMGVERIFY=0
  if p18_verify_canonical_image s4-final-canon "$FINAL_IMG"; then IMGVERIFY=1; fi
  ev s4.image-verification "$([ "$IMGVERIFY" = 1 ] && echo ok || echo failed)"
  expect_eq 's4.image-stream-verified' '1' "$IMGVERIFY"
  local CFGUSER
  CFGUSER="$({ sed -n 's/^config-user=//p' "$EVIDENCE_DIR/s4-final-canon-img-verify.txt" 2>/dev/null || true; } | head -1 | cut -d' ' -f1)"
  ev s4.image-config-user "${CFGUSER:-missing}"
  expect_eq 's4.image-user-65534' '65534:65534' "$CFGUSER"

  say 'S4: filesystem invariants and operation-tree convergence'
  local F_MIN F_EXEC F_DIRLNK F_SNAP F_CONT F_SEC F_TRANS
  F_MIN="$(p18_se_row_count -s "$WL_DOMAIN" -t "$TRUSTED_T" -c file)"
  F_EXEC="$(p18_se_match_count 'entrypoint|execute|execute_no_trans|map' -s "$WL_DOMAIN" -t "$TRUSTED_T")"
  F_DIRLNK="$(p18_se_match_count ':dir |:lnk_file ' -s "$WL_DOMAIN" -t "$TRUSTED_T")"
  F_SNAP="$(p18_se_row_count -s "$WL_DOMAIN" -t "$SNAPROOT_T")"
  F_CONT="$(p18_se_row_count -s "$WL_DOMAIN" -t "$SNAP_T")"
  F_SEC="$(p18_se_row_count -s "$WL_DOMAIN" -t security_t)"
  F_TRANS="$(p18_se_row_count -s docker_helper_buildkitd_t -t "$WL_DOMAIN" -c process -p transition)"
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
  FINAL_SOCK="$(p18_se_row_count -s "$WL_DOMAIN" -c udp_socket,tcp_socket)"
  FINAL_FORBID="$(p18_se_match_count 'listen|accept|name_bind|node_bind|bind' -s "$WL_DOMAIN" -c udp_socket,tcp_socket)"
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
  p18_stop_pollers
  p18_http_stop_all
  rm -rf /tmp/f12p18-verify-s4-final-canon /tmp/p18-observer-allowed /tmp/p18-observer-bridge \
         /tmp/p18-observer-loop18081 /tmp/p18-observer-bridge18081
  ev s4.cleanup-stop-observers done
  ev s4.completed yes
  mark s4
  p18_phase_s4_summarize
}

# ---- P18 reference-security measurement helpers ----
p18_diag_module_names() {
  diag_modules_present | awk '{print $1}' | sort -u
}
p18_check_expected_modules() { # writes check file, returns 0 only when exact
  local tag="$1" expected="$STATE_DIR/p18-expected-mods.txt" actual="$STATE_DIR/p18-actual-mods.txt"
  local -a want=(
    "$M_CAP" "$CARRIER" "$V_MIN" "$M_KC" "$M_KS" "$M_KV" "$M_KSP"
    "$M_FORK" "$M_SELFCH" "$M_W7" "$M_NULL" "$M_SNAPTYPE" "$M_SNAPBK"
    "$M_SNAPMGR" "$M_SNAPCONT" "$M_SNAPEXEC" "$M_WLOBS" "$M_MINREAD"
    "$M_WLNET"
  )
  printf '%s\n' "${want[@]}" | sort > "$expected"
  p18_diag_module_names > "$actual"
  { echo '== expected diagnostic modules =='; cat "$expected";
    echo '== actual diagnostic modules =='; cat "$actual"; } > "$EVIDENCE_DIR/$tag-module-exact.txt"
  if diff -q "$expected" "$actual" >/dev/null 2>&1; then
    echo exact >> "$EVIDENCE_DIR/$tag-module-exact.txt"
    return 0
  fi
  echo drift >> "$EVIDENCE_DIR/$tag-module-exact.txt"
  return 1
}

p18_fetch_targeted_policy() { # tag snapshot repomd-sha version-release
  local tag="$1" snap="$2" repsha="$3" verrel="$4"
  local dir="/tmp/p18-policy-$tag" url="https://download.opensuse.org/history/$snap/tumbleweed/repo/oss"
  rm -rf "$dir"; mkdir -p "$dir"
  if ! curl -fsSL --max-time 90 "$url/repodata/repomd.xml" -o "$dir/repomd.xml"; then
    ev "r1.base-policy-$tag" "repomd-fetch-failed"
    return 1
  fi
  local got; got="$(sha256sum "$dir/repomd.xml" | awk '{print $1}')"
  ev "r1.base-policy-$tag-repomd-sha" "$got"
  if [ "$got" != "$repsha" ]; then
    ev "r1.base-policy-$tag" "repomd-sha-mismatch"
    return 1
  fi
  python3 - "$dir/repomd.xml" > "$dir/primary-location" <<'P18PY'
import sys
import xml.etree.ElementTree as ET
root = ET.parse(sys.argv[1]).getroot()
for n in root:
    if n.tag.endswith('data') and n.attrib.get('type') == 'primary':
        loc = n.find('{*}location')
        if loc is not None and loc.attrib.get('href'):
            print(loc.attrib['href'])
            break
P18PY
  local loc; loc="$(head -1 "$dir/primary-location")"
  if [ -z "$loc" ]; then ev "r1.base-policy-$tag" "primary-location-missing"; return 1; fi
  if ! curl -fsSL --max-time 120 "$url/$loc" -o "$dir/primary.data"; then
    ev "r1.base-policy-$tag" "primary-fetch-failed"; return 1
  fi
  case "$loc" in
    *.zst) zstd -d -q -f "$dir/primary.data" -o "$dir/primary.xml" ;;
    *.gz) gzip -dc "$dir/primary.data" > "$dir/primary.xml" ;;
    *) cp "$dir/primary.data" "$dir/primary.xml" ;;
  esac
  python3 - "$dir/primary.xml" "$verrel" > "$dir/pkg-info" <<'P18PY'
import sys
import xml.etree.ElementTree as ET
root = ET.parse(sys.argv[1]).getroot()
want = sys.argv[2]
for p in root.findall('{*}package'):
    name = p.findtext('{*}name') or ''
    arch = p.findtext('{*}arch') or ''
    ver = p.find('{*}version')
    if name != 'selinux-policy-targeted' or arch != 'noarch' or ver is None:
        continue
    evr = (ver.attrib.get('ver') or '') + '-' + (ver.attrib.get('rel') or '')
    if evr != want:
        continue
    loc = p.find('{*}location')
    chk = p.find('{*}checksum')
    if loc is None or chk is None:
        continue
    print((loc.attrib.get('href') or '') + '\t' +
          (chk.attrib.get('type') or '') + '\t' + (chk.text or '').strip())
    break
P18PY
  local href chtype sha
  IFS=$'\t' read -r href chtype sha < "$dir/pkg-info" || true
  if [ -z "${href:-}" ] || [ -z "${chtype:-}" ] || [ -z "${sha:-}" ]; then
    ev "r1.base-policy-$tag" "package-metadata-missing"
    return 1
  fi
  case "$chtype" in
    sha256|sha512) : ;;
    *) ev "r1.base-policy-$tag" "unsupported-checksum-type:$chtype"; return 1 ;;
  esac
  if ! curl -fsSL --max-time 180 "$url/$href" -o "$dir/package.rpm"; then
    ev "r1.base-policy-$tag" "package-fetch-failed"; return 1
  fi
  case "$chtype" in
    sha256) got="$(sha256sum "$dir/package.rpm" | awk '{print $1}')" ;;
    sha512) got="$(sha512sum "$dir/package.rpm" | awk '{print $1}')" ;;
  esac
  ev "r1.base-policy-$tag-rpm-checksum-type" "$chtype"
  ev "r1.base-policy-$tag-rpm-checksum-expected" "$sha"
  ev "r1.base-policy-$tag-rpm-sha" "$got"
  if [ "$got" != "$sha" ]; then ev "r1.base-policy-$tag" "package-sha-mismatch"; return 1; fi
  local extract_rc=0
  ( cd "$dir" && rpm2cpio package.rpm | cpio -id --quiet ) || extract_rc=$?
  if [ "$extract_rc" != 0 ]; then
    ev "r1.base-policy-$tag" "package-extract-failed"
    return 1
  fi
  local pol
  pol="$(find "$dir/etc/selinux/targeted/policy" -maxdepth 1 -type f -name 'policy.*' 2>/dev/null | head -1)"
  if [ -z "$pol" ]; then ev "r1.base-policy-$tag" "compiled-policy-missing"; return 1; fi
  echo "== package=$href version=$verrel checksum-type=$chtype sha=$sha ==" > "$EVIDENCE_DIR/r1-base-policy-$tag-extract.txt"
  echo "compiled-policy=$pol" >> "$EVIDENCE_DIR/r1-base-policy-$tag-extract.txt"
  echo "compiled-policy-sha=$(sha256sum "$pol" | awk '{print $1}')" >> "$EVIDENCE_DIR/r1-base-policy-$tag-extract.txt"
  echo "$pol" > "$STATE_DIR/p18-policy-$tag.path"
  ev "r1.base-policy-$tag" present
  printf '%s\n' "$pol"
}
p18_policy_surface_dump() { # policy outdir
  local pol="$1" out="$2" t c
  rm -rf "$out"; mkdir -p "$out"
  echo "$(sha256sum "$pol" | awk '{print $1}')" > "$out/sha256.txt"
  {
    for c in process file dir lnk_file chr_file blk_file sock_file fifo_file \
             key capability cap_userns cap2_userns tcp_socket udp_socket node \
             filesystem security; do
      echo "== class $c =="
      seinfo --constrain "$c" "$pol" 2>/dev/null || true
    done
  } | sed '/^[[:space:]]*$/d' > "$out/constraints.txt"
  { p18_se_query "$pol"; } | sort > "$out/allow.txt"
  { p18_se_raw '^(type_transition|type_change|type_member) |^[[:space:]]*$' -T "$pol"; } | sort > "$out/type-transitions.txt"
  { seinfo -a mcs_constrained_type -x "$pol" 2>/dev/null || true; } \
    | sed 's/^[[:space:]]*//' | { grep -aE '_t$' || true; } | sort > "$out/mcs-members.txt"
  for t in rootlesskit_t slirp4netns_t docker_helper_rootlesskit_t \
           docker_helper_slirp4netns_t docker_helper_buildkitd_t \
           docker_helper_t docker_helper_builder_t docker_helper_builder_workload_t; do
    { p18_se_query -s "$t" "$pol"; } | sort > "$out/allow-$t.txt"
    { seinfo -x -t "$t" "$pol" 2>/dev/null || true; } | sort > "$out/attrs-$t.txt"
  done
}
p18_package_portcon_dump() { # package-root outfile
  python3 - "$1" "$2" <<'P18PY'
import bz2, glob, os, sys
root, out = sys.argv[1], sys.argv[2]
seen = set()
for path in glob.iglob(os.path.join(root, 'etc/selinux/targeted/active/modules/*/*/cil')):
    try:
        raw = open(path, 'rb').read()
        data = bz2.decompress(raw) if raw.startswith(b'BZh') else raw
        text = data.decode('utf-8', 'replace')
    except Exception:
        continue
    for line in text.splitlines():
        if line.startswith('(portcon '):
            seen.add(line.strip())
with open(out, 'w') as fh:
    for line in sorted(seen):
        fh.write(line + '\n')
P18PY
}
p18_base_policy_reconcile() {
  local ol cl olddir curdir t
  ol="$(p18_fetch_targeted_policy old 20261210 23e9afca8267cc8352c3464f7f7fce2f2c0c08310e4e5f01bec70f75450a1258 20261208-1.1 || true)"
  cl="$(p18_fetch_targeted_policy current 20261219 997bfd492b7563eaad9de6db18b5bf7f875231cc700e2666b01ad601f68b99af 20261215-1.1 || true)"
  [ -n "$ol" ] || { expect_eq 'r1.old-base-policy-extracted' ok failed; return 0; }
  [ -n "$cl" ] || { expect_eq 'r1.current-base-policy-extracted' ok failed; return 0; }
  expect_eq 'r1.old-base-policy-extracted' ok ok
  expect_eq 'r1.current-base-policy-extracted' ok ok
  ev r1.old-base-policy-sha "$(sha256sum "$ol" | awk '{print $1}')"
  ev r1.current-base-policy-sha "$(sha256sum "$cl" | awk '{print $1}')"
  olddir=/tmp/p18-surface-old; curdir=/tmp/p18-surface-current
  p18_policy_surface_dump "$ol" "$olddir"
  p18_policy_surface_dump "$cl" "$curdir"
  local allok=ok f
  for f in constraints.txt allow.txt type-transitions.txt mcs-members.txt; do
    [ -s "$olddir/$f" ] && [ -s "$curdir/$f" ] || allok=missing
  done
  expect_eq 'r1.base-policy-dumps-nonempty' ok "$allok"
  for f in constraints.txt allow.txt type-transitions.txt mcs-members.txt; do
    cp "$olddir/$f" "$EVIDENCE_DIR/r1-base-old-$f"
    cp "$curdir/$f" "$EVIDENCE_DIR/r1-base-current-$f"
    diff -u "$olddir/$f" "$curdir/$f" > "$EVIDENCE_DIR/r1-base-delta-$f.diff" 2>&1 || true
  done
  for t in rootlesskit_t slirp4netns_t docker_helper_rootlesskit_t \
           docker_helper_slirp4netns_t docker_helper_buildkitd_t \
           docker_helper_t docker_helper_builder_t docker_helper_builder_workload_t; do
    cp "$olddir/allow-$t.txt" "$EVIDENCE_DIR/r1-base-old-allow-$t.txt"
    cp "$curdir/allow-$t.txt" "$EVIDENCE_DIR/r1-base-current-allow-$t.txt"
    cp "$olddir/attrs-$t.txt" "$EVIDENCE_DIR/r1-base-old-attrs-$t.txt"
    cp "$curdir/attrs-$t.txt" "$EVIDENCE_DIR/r1-base-current-attrs-$t.txt"
    diff -u "$olddir/allow-$t.txt" "$curdir/allow-$t.txt" \
      > "$EVIDENCE_DIR/r1-base-delta-allow-$t.diff" 2>&1 || true
    diff -u "$olddir/attrs-$t.txt" "$curdir/attrs-$t.txt" \
      > "$EVIDENCE_DIR/r1-base-delta-attrs-$t.diff" 2>&1 || true
  done
  p18_package_portcon_dump "/tmp/p18-policy-old" "$STATE_DIR/p18-old-portcons.txt"
  p18_package_portcon_dump "/tmp/p18-policy-current" "$STATE_DIR/p18-current-portcons.txt"
  cp "$STATE_DIR/p18-old-portcons.txt" "$EVIDENCE_DIR/r1-base-old-portcons.txt"
  cp "$STATE_DIR/p18-current-portcons.txt" "$EVIDENCE_DIR/r1-base-current-portcons.txt"
  diff -u "$STATE_DIR/p18-old-portcons.txt" "$STATE_DIR/p18-current-portcons.txt" \
    > "$EVIDENCE_DIR/r1-base-delta-portcons.txt.diff" 2>&1 || true
  local OLDPC CURPC
  OLDPC="$(grep -ac . "$STATE_DIR/p18-old-portcons.txt" || true)"
  CURPC="$(grep -ac . "$STATE_DIR/p18-current-portcons.txt" || true)"
  ev r1.old-base-portcon-lines "$OLDPC"
  ev r1.current-base-portcon-lines "$CURPC"
  expect_match 'r1.old-base-portcons-nonempty' "$OLDPC"
  expect_match 'r1.current-base-portcons-nonempty' "$CURPC"
  p18_policy_surface_dump "$POLICYPATH" /tmp/p18-surface-loaded
  cp /tmp/p18-surface-loaded/constraints.txt "$EVIDENCE_DIR/r1-loaded-constraints.txt"
  cp /tmp/p18-surface-loaded/mcs-members.txt "$EVIDENCE_DIR/r1-loaded-mcs-members.txt"
  cp /tmp/p18-surface-loaded/allow.txt "$EVIDENCE_DIR/r1-loaded-allow.txt"
  diff -u "$curdir/constraints.txt" /tmp/p18-surface-loaded/constraints.txt \
    > "$EVIDENCE_DIR/r1-loaded-vs-current-base-constraints.diff" 2>&1 || true
  diff -u "$curdir/mcs-members.txt" /tmp/p18-surface-loaded/mcs-members.txt \
    > "$EVIDENCE_DIR/r1-loaded-vs-current-base-mcs-members.diff" 2>&1 || true
  for t in rootlesskit_t slirp4netns_t docker_helper_rootlesskit_t \
           docker_helper_slirp4netns_t docker_helper_buildkitd_t \
           docker_helper_t docker_helper_builder_t docker_helper_builder_workload_t; do
    cp "/tmp/p18-surface-loaded/allow-$t.txt" "$EVIDENCE_DIR/r1-loaded-allow-$t.txt"
    cp "/tmp/p18-surface-loaded/attrs-$t.txt" "$EVIDENCE_DIR/r1-loaded-attrs-$t.txt"
    diff -u "$curdir/allow-$t.txt" "/tmp/p18-surface-loaded/allow-$t.txt" \
      > "$EVIDENCE_DIR/r1-loaded-vs-current-base-allow-$t.diff" 2>&1 || true
    diff -u "$curdir/attrs-$t.txt" "/tmp/p18-surface-loaded/attrs-$t.txt" \
      > "$EVIDENCE_DIR/r1-loaded-vs-current-base-attrs-$t.diff" 2>&1 || true
  done
  local RLK=docker_helper_rootlesskit_t SLIRP=docker_helper_slirp4netns_t
  local L_SETCAP L_SETCAP_ALL L_SLIRP B_SETCAP B_SLIRP O_SETCAP O_SLIRP
  L_SETCAP="$(p18_se_row_count -s "$RLK" -t "$RLK" -c process -p setcap)"
  L_SETCAP_ALL="$(p18_se_row_count -s "$RLK" -c process -p setcap)"
  L_SLIRP="$(p18_se_row_count -s "$SLIRP" -t net_conf_t -c file -p getattr)"
  B_SETCAP="$(p18_se_row_count -s "$RLK" -t "$RLK" -c process -p setcap "$cl")"
  B_SLIRP="$(p18_se_row_count -s "$SLIRP" -t net_conf_t -c file -p getattr "$cl")"
  O_SETCAP="$(p18_se_row_count -s "$RLK" -t "$RLK" -c process -p setcap "$ol")"
  O_SLIRP="$(p18_se_row_count -s "$SLIRP" -t net_conf_t -c file -p getattr "$ol")"
  local B_DISTRO_SETCAP B_DISTRO_SLIRP O_DISTRO_SETCAP O_DISTRO_SLIRP
  B_DISTRO_SETCAP="$(p18_se_row_count -s rootlesskit_t -t rootlesskit_t -c process -p setcap "$cl")"
  B_DISTRO_SLIRP="$(p18_se_row_count -s slirp4netns_t -t net_conf_t -c file -p getattr "$cl")"
  O_DISTRO_SETCAP="$(p18_se_row_count -s rootlesskit_t -t rootlesskit_t -c process -p setcap "$ol")"
  O_DISTRO_SLIRP="$(p18_se_row_count -s slirp4netns_t -t net_conf_t -c file -p getattr "$ol")"
  {
    echo "loaded product setcap=$L_SETCAP all-target-setcap=$L_SETCAP_ALL slirp-net_conf-getattr=$L_SLIRP"
    echo "current base product-domain setcap=$B_SETCAP slirp-net_conf-getattr=$B_SLIRP"
    echo "old base product-domain setcap=$O_SETCAP slirp-net_conf-getattr=$O_SLIRP"
    echo "current base distro-domain setcap=$B_DISTRO_SETCAP slirp-net_conf-getattr=$B_DISTRO_SLIRP"
    echo "old base distro-domain setcap=$O_DISTRO_SETCAP slirp-net_conf-getattr=$O_DISTRO_SLIRP"
    echo "loaded docker_helper.pp sha=$(sha256sum "$SHIP_PP" | awk '{print $1}')"
    echo "loaded policy sha=$(policy_sha)"
    echo "kernel=$(uname -r)"
    echo "rootlesskit=$(rpm -q rootlesskit 2>/dev/null || echo missing)"
    echo "slirp4netns=$(rpm -q slirp4netns 2>/dev/null || echo missing)"
    echo "selinux-policy=$(rpm -q selinux-policy 2>/dev/null || echo missing)"
  } > "$EVIDENCE_DIR/r1-product-policy-corrections.txt"
  {
    echo '== loaded rootlesskit setcap rows =='
    p18_se_query -s "$RLK" -c process -p setcap "$POLICYPATH"
    echo '== loaded slirp net_conf getattr rows =='
    p18_se_query -s "$SLIRP" -t net_conf_t -c file -p getattr "$POLICYPATH"
    echo '== current base distro rootlesskit setcap rows =='
    p18_se_query -s rootlesskit_t -t rootlesskit_t -c process -p setcap "$cl"
    echo '== current base distro slirp net_conf getattr rows =='
    p18_se_query -s slirp4netns_t -t net_conf_t -c file -p getattr "$cl"
  } > "$EVIDENCE_DIR/r1-product-policy-rule-render.txt"
  expect_match 'r1.product-row-rootlesskit-setcap' "$L_SETCAP"
  expect_match 'r1.product-row-slirp-netconf-getattr' "$L_SLIRP"
  expect_eq 'r1.rootlesskit-setcap-self-only' yes \
    "$([ "$L_SETCAP" = "$L_SETCAP_ALL" ] && [ "$L_SETCAP" != 0 ] && echo yes || echo no)"
  local ccdiff lcdiff
  ccdiff="$(grep -acE '^[+-][^+-]' "$EVIDENCE_DIR/r1-loaded-vs-current-base-constraints.diff" 2>/dev/null || true)"
  lcdiff="$(grep -acE '^[+-][^+-]' "$EVIDENCE_DIR/r1-base-delta-constraints.txt.diff" 2>/dev/null || true)"
  ev r1.base-constraint-diff-lines "$lcdiff"
  ev r1.product-constraint-diff-lines "$ccdiff"
}
p18_policy_permset() { # source target class
  local text
  if ! text="$(p18_se_query -s "$1" -c "$3" "$POLICYPATH")"; then
    printf 'QUERY-ERROR\n'; return 1
  fi
  printf '%s\n' "$text" | { grep -a '^allow ' || true; } | python3 -c 'import re, sys
src, tgt = sys.argv[1], sys.argv[2]
out = set()
for line in sys.stdin:
    m = re.match(r"allow\s+(\S+)\s+([^:]+):([^ ]+)\s+(.*)", line.strip())
    if not m:
        continue
    s, t, c, rest = m.groups()
    if s != src or t not in (src, tgt, "self"):
        continue
    rest = rest.rstrip(";")
    b = re.search(r"\{([^}]*)\}", rest)
    if b:
        out.update(b.group(1).split())
    else:
        out.update(rest.split())
print(" ".join(sorted(out)))' "$1" "$2"
}
p18_capability_inventory() {
  local t out="$EVIDENCE_DIR/r1-capability-inventory.txt" capcount
  local RLK=docker_helper_rootlesskit_t SLIRP=docker_helper_slirp4netns_t
  {
    echo "kernel=$(uname -r)"
    echo "rootlesskit=$(rpm -q rootlesskit 2>/dev/null || echo missing)"
    echo "slirp4netns=$(rpm -q slirp4netns 2>/dev/null || echo missing)"
    for t in rootlesskit_t docker_helper_rootlesskit_t slirp4netns_t \
             docker_helper_slirp4netns_t docker_helper_buildkitd_t \
             docker_helper_builder_t docker_helper_builder_workload_t; do
      echo "== subject $t =="
      { p18_se_query -s "$t" -c capability,capability2,cap_userns,cap2_userns "$POLICYPATH"; } \
        | { grep -aE '^allow ' || true; } | sort
      echo "== process $t =="
      { p18_se_query -s "$t" -t "$t" -c process "$POLICYPATH"; } \
        | { grep -aE '^allow ' || true; } | sort
      echo "== attributes $t =="
      { seinfo -x -t "$t" "$POLICYPATH" 2>/dev/null || true; } | sort
    done
  } > "$out"
  ev r1.capability-inventory-lines "$(grep -ac . "$out" || true)"
  expect_match 'r1.capability-inventory-recorded' "$(grep -ac '^== subject ' "$out" || true)"
  capcount="$(p18_se_row_count -s "$WL_DOMAIN" -c capability,capability2,cap_userns,cap2_userns)"
  ev r1.workload-capability-rules "$capcount"
  expect_eq 'r1.workload-capability-rules-zero' '0' "$capcount"
  local rlk_plain rlk_userns slirp_plain slirp_userns
  rlk_plain="$(p18_se_row_count -s "$RLK" -c capability,capability2,cap2_userns)"
  rlk_userns="$(p18_policy_permset "$RLK" "$RLK" cap_userns)"
  slirp_plain="$(p18_se_row_count -s "$SLIRP" -c capability,capability2,cap2_userns)"
  slirp_userns="$(p18_policy_permset "$SLIRP" "$SLIRP" cap_userns)"
  ev r1.rootlesskit-plain-capability-rules "$rlk_plain"
  ev r1.rootlesskit-cap-userns-perms "$rlk_userns"
  ev r1.slirp-plain-capability-rules "$slirp_plain"
  ev r1.slirp-cap-userns-perms "$slirp_userns"
  expect_eq 'r1.rootlesskit-plain-capability-rules-zero' '0' "$rlk_plain"
  expect_eq 'r1.rootlesskit-cap-userns-exact' 'net_admin sys_admin sys_chroot sys_ptrace' "$rlk_userns"
  expect_eq 'r1.slirp-plain-capability-rules-zero' '0' "$slirp_plain"
  expect_eq 'r1.slirp-cap-userns-exact' 'net_admin sys_admin sys_ptrace' "$slirp_userns"
}

p18_write_av_probe_source() {
  cat > "$1" <<'AVC'
#include <selinux/selinux.h>
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) {
  int i;
  if (argc < 5 || ((argc - 1) % 4) != 0) return 2;
  for (i = 1; i + 3 < argc; i += 4) {
    const char *s = argv[i], *t = argv[i+1], *c = argv[i+2], *p = argv[i+3];
    security_class_t cls = string_to_security_class(c);
    if (!cls) { printf("ERR\t%s\t%s\t%s\t%s\tclass-unknown\n", s, t, c, p); continue; }
    access_vector_t bit = string_to_av_perm(cls, p);
    if (!bit) { printf("ERR\t%s\t%s\t%s\t%s\tperm-unknown\n", s, t, c, p); continue; }
    struct av_decision avd;
    memset(&avd, 0, sizeof(avd));
    if (security_compute_av_raw(s, t, cls, bit, &avd) < 0) {
      printf("ERR\t%s\t%s\t%s\t%s\tcompute-failed\n", s, t, c, p); continue;
    }
    printf("%u\t%u\t%u\t%s\t%s\t%s\t%s\n",
           (avd.allowed & bit) ? 1u : 0u,
           (avd.decided & bit) ? 1u : 0u,
           (avd.flags & SELINUX_AVD_FLAGS_PERMISSIVE) ? 1u : 0u,
           s, t, c, p);
  }
  return 0;
}
AVC
}
p18_compile_av_probe() {
  local bin="$STATE_DIR/f12p18-avprobe" src="$STATE_DIR/f12p18-avprobe.c"
  [ -x "$bin" ] && [ -s "$EVIDENCE_DIR/avprobe-bin.sha256" ] && return 0
  p18_write_av_probe_source "$src"
  cp "$src" "$EVIDENCE_DIR/f12p18-avprobe.c"
  gcc -O2 -o "$bin" "$src" -lselinux > "$EVIDENCE_DIR/avprobe-gcc.log" 2>&1 \
    || { tail -20 "$EVIDENCE_DIR/avprobe-gcc.log"; fail "P18 AV probe compile failed"; }
  sha256sum "$bin" > "$EVIDENCE_DIR/avprobe-bin.sha256"
}
p18_av_build_fs_args() {
  P18_AV_ARGS=()
  local sc tc subj tgt scat tcat cls perm
  for scat in c1 c2; do
    for tcat in c1 c2; do
      for tgt in docker_helper_builder_state_t docker_helper_builder_snaproot_t docker_helper_builder_snap_t; do
        for cls_perm in 'file read' 'file write' 'dir search' 'lnk_file read'; do
          cls="${cls_perm%% *}"; perm="${cls_perm#* }"
          P18_AV_ARGS+=("system_u:system_r:docker_helper_buildkitd_t:s0:$scat"
                        "system_u:object_r:$tgt:s0:$tcat" "$cls" "$perm")
          P18_AV_ARGS+=("system_u:system_r:$WL_DOMAIN:s0:$scat"
                        "system_u:object_r:$tgt:s0:$tcat" "$cls" "$perm")
        done
      done
    done
  done
}
p18_av_build_key_args() {
  P18_AV_ARGS=()
  local scat tcat perm
  for scat in c1 c2; do
    for tcat in c1 c2; do
      for perm in create search view setattr read write; do
        P18_AV_ARGS+=("system_u:system_r:docker_helper_buildkitd_t:s0:$scat"
                      "system_u:object_r:$WL_DOMAIN:s0:$tcat" key "$perm")
      done
    done
  done
}
p18_av_check_rows() { # prefix outfile
  local prefix="$1" out="$2" n
  n="$(grep -ac '^[01]	' "$out" || true)"
  expect_match "$prefix.decided-rows" "$n"
  expect_eq "$prefix.decided-all-one" '0' \
    "$(awk -F'\t' '!/^[01]\t/ {next} $2 != 1 {n++} END{print n+0}' "$out")"
  expect_eq "$prefix.permissive-all-zero" '0' \
    "$(awk -F'\t' '!/^[01]\t/ {next} $3 != 0 {n++} END{print n+0}' "$out")"
  expect_eq "$prefix.errors" '0' "$(grep -ac '^ERR' "$out" || true)"
}
p18_av_allowed() { # outfile scon tcon class perm
  awk -F'\t' -v s="$2" -v t="$3" -v c="$4" -v p="$5" \
    '$1 ~ /^[01]$/ && $4==s && $5==t && $6==c && $7==p {print $1; exit}' "$1"
}
p18_av_assert_pairs() { # prefix outfile expect scon tcon class perm ...
  local prefix="$1" out="$2" want="$3"; shift 3
  local ok=ok s t c p got
  while [ $# -ge 4 ]; do
    s="$1"; t="$2"; c="$3"; p="$4"; shift 4
    got="$(p18_av_allowed "$out" "$s" "$t" "$c" "$p")"
    if [ "$got" != "$want" ]; then ok="bad:$want:$got:$c:$p"; break; fi
  done
  expect_eq "$prefix" ok "$ok"
}

p18_label_poller_start() { # outfile
  if p18_poller_alive "${P18_LABEL_PID:-}"; then return 0; fi
  {
    local end=$((SECONDS+900)) n=0 od ts ops
    p18_now_hms ts
    printf 'poller-meta start=%s\n' "$ts"
    while [ "$SECONDS" -lt "$end" ]; do
      n=$((n+1))
      p18_now_hms ts
      ops=""
      for od in "$BUILDER_STATE_ROOT"/ops/*; do
        [ -e "$od" ] || continue
        ops="${ops:+$ops }${od##*/}"
      done
      printf '%s\n' "--- scan $n t=$ts ops=[$ops]"
      for od in "$BUILDER_STATE_ROOT"/ops/*/root; do
        [ -d "$od" ] || continue
        find "$od" -print0 2>/dev/null | xargs -0 -r stat -c '%C|%n' 2>/dev/null || true
      done
      sleep 0.4
    done
    printf 'poller-meta scans=%d exhausted=yes\n' "$n"
  } > "$1" 2>/dev/null &
  P18_LABEL_PID=$!
  p18_poller_registry_add "$P18_LABEL_PID"
}
p18_label_collect() { # poller outfile
  grep -aE '^[a-z_]+:' "$1" 2>/dev/null | sort -u > "$2" || true
}
p18_label_classify() { # stem
  local stem="$1"
  awk -F'|' '/^[a-z_]+:/ { n=split($1,a,":"); print a[3] "|" $1 "|" $2 }' \
    "$EVIDENCE_DIR/$1-labels-raw.txt" 2>/dev/null | sort > "$EVIDENCE_DIR/$1-labels-by-type.txt" || true
  awk -F'|' '{print $1}' "$EVIDENCE_DIR/$1-labels-by-type.txt" 2>/dev/null \
    | sort | uniq -c > "$EVIDENCE_DIR/$1-type-tally.txt" || true
}
p18_label_wait_observed() { # stem poller
  local stem="$1" poller="$2" i
  for i in $(seq 1 60); do
    local c1 c2
    p18_label_collect "$poller" "$EVIDENCE_DIR/$stem-labels-raw.txt"
    p18_label_classify "$stem"
    c1="$(p18_label_count "$stem" "$SNAP_T")"; c2="$(p18_label_count "$stem" "$SNAPROOT_T")"
    if [ "${c1:-0}" -gt 0 ] && [ "${c2:-0}" -gt 0 ]; then
      return 0
    fi
    sleep 0.5
  done
  return 1
}
p18_content_denial_classify() { # audit outfile
  python3 - "$1" "$2" "$SNAP_T" <<'P18PY'
import collections, re, sys
audit, out, tgt = sys.argv[1], sys.argv[2], sys.argv[3]
counts = collections.Counter()
for line in open(audit, errors='replace'):
    if 'avc:  denied' not in line or ('tcontext=system_u:object_r:' + tgt + ':') not in line:
        continue
    tc = re.search(r'\btclass=([^ ]+)', line)
    cls = tc.group(1) if tc else 'unknown'
    dm = re.search(r'denied\s+\{([^}]*)\}', line)
    perms = ' '.join(sorted((dm.group(1) if dm else 'unknown').split())) or 'unknown'
    counts[(cls, perms)] += 1
with open(out, 'w') as fh:
    for (cls, perms), n in sorted(counts.items()):
        fh.write('%s|%s|%d\n' % (cls, perms, n))
    if not counts:
        fh.write('none|none|0\n')
P18PY
}
p18_label_count() { grep -ac "^$2|" "$EVIDENCE_DIR/$1-labels-by-type.txt" 2>/dev/null || true; }
p18_label_path_type() { # stem suffix
  awk -F'|' -v sfx="$2" '{ n=$3; l=length(sfx); if (l > 0 && substr(n,length(n)-l+1,l)==sfx) { print $1; exit } }' \
    "$EVIDENCE_DIR/$1-labels-by-type.txt" 2>/dev/null || true
}
p18_label_distinct_levels() { # stem type
  { grep -a "^$2|" "$EVIDENCE_DIR/$1-labels-by-type.txt" 2>/dev/null || true; } \
    | sed -n 's/.*object_r:[^:]*:\(s0:c[0-9]*\)|.*/\1/p' | sort -u | tr '\n' ',' | sed 's/,$//'
}
p18_integrity_sampler_start() { # outfile
  if p18_poller_alive "${P18_INTEGRITY_PID:-}"; then return 0; fi
  {
    local end=$((SECONDS+900)) n=0 od d ta mh opid mk
    while [ "$SECONDS" -lt "$end" ]; do
      n=$((n+1))
      p18_now_hms ta
      for od in "$BUILDER_STATE_ROOT"/ops/*/root/runc-native/snapshots/snapshots; do
        [ -d "$od" ] || continue
        for d in "$od"/*; do
          [ -d "$d" ] || continue
          mh="$( { cd "$d" 2>/dev/null && find . \( -type f -o -type d \) -printf '%p|%s\n' 2>/dev/null | LC_ALL=C sort | sha256sum; } 2>/dev/null | awk '{print $1}' || true)"
          opid="${d#*/ops/}"
          opid="${opid%%/*}"
          if [ -f "$d/p14/marker.txt" ]; then mk=1; else mk=0; fi
          printf 'scan=%d t=%s op=%s dir=%s content=%s marker=%d\n' \
            "$n" "$ta" "$opid" "$d" "$mh" "$mk"
        done
      done
      sleep 0.3
    done
  } > "$1" 2>/dev/null &
  P18_INTEGRITY_PID=$!
  p18_poller_registry_add "$P18_INTEGRITY_PID"
}
p18_integrity_analyze() { # sampler-file outfile
  python3 - "$1" "$2" <<'P18PY'
import sys, collections
src, out = sys.argv[1], sys.argv[2]
dirs = collections.defaultdict(list)
scans = 0
for line in open(src, errors='replace'):
    line = line.strip()
    if not line.startswith('scan='):
        continue
    scans += 1
    f = dict(kv.split('=', 1) for kv in line.split() if '=' in kv)
    dirs[(f.get('op', ''), f.get('dir', ''))].append((int(f['scan']), f.get('content', ''), int(f.get('marker', '0'))))
marker_dirs = [k for k, v in dirs.items() if any(m for _, _, m in v)]
changing_marker = [k for k in marker_dirs if len(set(c for _, c, _ in dirs[k])) > 1]
if len(changing_marker) == 1:
    active = changing_marker[0]
elif len(marker_dirs) == 1:
    active = marker_dirs[0]
else:
    active = None
stable = 0
for k, v in dirs.items():
    if k == active:
        continue
    if len(v) >= 2 and len(set(c for _, c, _ in v)) == 1:
        stable += 1
changed = 0; active_marker = 0
if active:
    changed = 1 if len(set(c for _, c, _ in dirs[active])) > 1 else 0
    active_marker = 1 if any(m for _, _, m in dirs[active]) else 0
lines = [
    'sampler.scans=%d' % scans,
    'sampler.dirs=%d' % len(dirs),
    'active.dir=%s' % (active[1] if active else 'unidentified'),
    'active.content-changed=%d' % changed,
    'active.marker=%d' % active_marker,
    'stable-non-active-dirs=%d' % stable,
]
for k in sorted(dirs):
    lines.append('dir=%s scans=%d distinct-manifests=%d marker=%d' % (
        k[1].rsplit('/', 1)[-1], len(dirs[k]), len(set(c for _, c, _ in dirs[k])),
        1 if any(m for _, _, m in dirs[k]) else 0))
open(out, 'w').write('\n'.join(lines) + '\n')
P18PY
}
p18_mountinfo_poller_start() { # outfile
  if p18_poller_alive "${P18_MOUNTINFO_PID:-}"; then return 0; fi
  {
    local end=$((SECONDS+900)) pids=() pd st st2 cur line
    local -a hits=()
    while [ "$SECONDS" -lt "$end" ]; do
      p18_collect_candidate_pids pids
      for pd in "${pids[@]}"; do
        p18_proc_starttime_var "$pd" st || continue
        p18_read_proc_attr "$P18_PROC_ROOT/$pd/attr/current" cur
        case "$cur" in
          *"$WL_DOMAIN"*) ;;
          *) continue ;;
        esac
        hits=()
        while IFS= read -r line; do
          case "$line" in
            *snapshots*) hits+=("$line"); [ "${#hits[@]}" -ge 6 ] && break ;;
          esac
        done < "$P18_PROC_ROOT/$pd/mountinfo" 2>/dev/null || true
        [ "${#hits[@]}" -gt 0 ] || continue
        p18_proc_starttime_var "$pd" st2 || continue
        [ "$st" = "$st2" ] || continue
        for line in "${hits[@]}"; do
          printf 'mountinfo-snapshots pid=%s current=%s %s\n' "$pd" "$cur" "$line"
        done
      done
    done
  } > "$1" 2>/dev/null &
  P18_MOUNTINFO_PID=$!
  p18_poller_registry_add "$P18_MOUNTINFO_PID"
}
p18_verify_marker_image() { # arm image marker
  local ARM="$1" IMG="$2" WANT="$3" EX="/tmp/p18-verify-marker-$1"
  rm -rf "$EX"; mkdir -p "$EX"
  docker image inspect "$IMG" > "$EVIDENCE_DIR/$ARM-marker-inspect.json" 2>/dev/null || return 1
  docker save "$IMG" -o "$EX/image.tar" 2>/dev/null || return 1
  tar -xf "$EX/image.tar" -C "$EX" 2>/dev/null || true
  python3 - "$EX" "$WANT" > "$EVIDENCE_DIR/$ARM-marker-image.txt" <<'P18PY'
import sys, os, json, tarfile, gzip, io
ex, want = sys.argv[1], sys.argv[2].encode()
layers = []
try:
    m = json.load(open(os.path.join(ex, 'manifest.json')))
    img = m[0] if isinstance(m, list) else m
    layers = img.get('Layers', []) or []
except Exception:
    pass
found = 0
for l in layers:
    p = os.path.join(ex, l)
    if not os.path.isfile(p):
        continue
    try:
        with open(p, 'rb') as f:
            magic = f.read(2)
            f.seek(0)
            fh = gzip.GzipFile(fileobj=f) if magic == b'\x1f\x8b' else f
            with tarfile.open(fileobj=fh, mode='r|') as tf:
                for mem in tf:
                    if not mem.isfile() or mem.size > 8 * 1024 * 1024:
                        continue
                    fobj = tf.extractfile(mem)
                    if fobj and want in fobj.read():
                        found = 1
                        break
    except Exception:
        continue
    if found:
        break
print('layers=%d marker-present=%d' % (len(layers), found))
P18PY
  grep -aq 'marker-present=1' "$EVIDENCE_DIR/$ARM-marker-image.txt"
}
p18_wait_ops_converge() {
  local i
  for i in $(seq 1 60); do
    [ -z "$(ls -A "$BUILDER_STATE_ROOT/ops" 2>/dev/null || true)" ] && return 0
    sleep 0.5
  done
  return 1
}
p18_fs_policy_shape() { # tag
  local tag="$1"
  local wsnap wexec wsec wcont wtrust wdir wr wlne bkexec trans constraint
  wsnap="$(p18_se_row_count -s "$WL_DOMAIN" -t "$SNAPROOT_T")"
  wexec="$(p18_se_match_count 'entrypoint|execute|execute_no_trans|map' -s "$WL_DOMAIN" -t "$TRUSTED_T")"
  wsec="$(p18_se_row_count -s "$WL_DOMAIN" -t security_t)"
  wcont="$(p18_se_row_count -s "$WL_DOMAIN" -t "$SNAP_T")"
  wtrust="$(p18_se_row_count -s "$WL_DOMAIN" -t "$TRUSTED_T" -c file)"
  wdir="$(p18_se_match_count ':dir |:lnk_file ' -s "$WL_DOMAIN" -t "$TRUSTED_T")"
  wr="$(p18_se_allow_join -s "$WL_DOMAIN" -t "$TRUSTED_T")"
  wlne="$(p18_se_row_count -s "$WL_DOMAIN" -t "$SNAPROOT_T")"
  bkexec="$(p18_se_match_count '^allow .*execute' -s docker_helper_buildkitd_t -t "$SNAP_T" -c file)"
  trans="$(p18_se_row_count -s docker_helper_buildkitd_t -t "$WL_DOMAIN" -c process -p transition)"
  constraint="$( { seinfo --constrain fifo_file "$POLICYPATH" 2>/dev/null || true; } | sed 's/^[[:space:]]*//' | { grep -Fx "$CONSTRAINT_STATEMENT" || true; } | grep -aq . && echo canonical || echo missing)"
  {
    echo "workload-snaproot-rows=$wsnap"
    echo "workload-exec-toward-trusted=$wexec"
    echo "workload-securityt-rows=$wsec"
    echo "workload-content-whitelist=$wcont"
    echo "workload-trusted-file-rows=$wtrust"
    echo "workload-trusted-dir-lnk-rows=$wdir"
    echo "workload-trusted-rows=$wr"
    echo "workload-snaproot-rows-again=$wlne"
    echo "buildkitd-snap-execute=$bkexec"
    echo "transition=$trans"
    echo "fifo-constraint=$constraint"
  } > "$EVIDENCE_DIR/$tag-fs-policy-shape.txt"
  expect_eq "$tag.workload-snaproot-zero" '0' "$wsnap"
  expect_eq "$tag.workload-trusted-exec-zero" '0' "$wexec"
  expect_eq "$tag.workload-securityt-zero" '0' "$wsec"
  expect_eq "$tag.workload-content-whitelist" '5' "$wcont"
  expect_eq "$tag.workload-trusted-file-rows" '1' "$wtrust"
  expect_eq "$tag.workload-trusted-dir-lnk-zero" '0' "$wdir"
  expect_eq "$tag.workload-trusted-open-read" ok \
    "$(case "$wr" in *':file '*open*read*) echo ok ;; *) echo "measured=$wr" ;; esac)"
  expect_eq "$tag.buildkitd-snap-execute" '1' "$bkexec"
  expect_eq "$tag.transition" '1' "$trans"
  expect_eq "$tag.fifo-constraint" canonical "$constraint"
}

p18_phase_r1() {
  done_phase r1 && { say 'R1: already complete'; return 0; }
  ledger_purge_phase r1
  say 'R1: baseline policy, capability, execution, keyring reconciliation'
  ensure_session
  diag_phase_normalize r1
  load_accepted_r3_composition
  p18_load_full12
  p18_verify_net_inventory r1
  expect_eq 'r1.modules-exact' ok "$(p18_check_expected_modules r1 && echo ok || echo drift)"
  local IDDIFF; IDDIFF="$(p18_ev_val p0.identity-diff)"
  expect_eq 'r1.reference-identity-retained' match "${IDDIFF:-missing}"
  expect_eq 'r1.reference-identity-gate' recorded \
    "$([ -n "$(p18_ev_val p0.identity-gate)" ] && echo recorded || echo missing)"
  expect_eq 'r1.enforcing-mode' Enforcing "$(getenforce 2>/dev/null || true)"
  p18_base_policy_reconcile
  p18_capability_inventory
  p18_compile_av_probe

  say 'R1: builtin/external execution, workload transition and keyring initialization'
  p18_cap_sampler_start
  p18_attr_poller_start "$EVIDENCE_DIR/r1-attr-poller.txt" "$EVIDENCE_DIR/r1-attr-poller.err"
  build_arm r1-execprobe execprobe
  p18_stop_pollers
  local RAW="$EVIDENCE_DIR/r1-execprobe.raw"
  expect_eq 'r1.execprobe-build-rc' '0' "$(arm_rc r1-execprobe)"
  local BUILTIN EXTBB EXTPROBE
  BUILTIN="$(grep -ac 'P18-BUILTIN-OK' "$RAW" || true)"
  EXTBB="$(grep -ac 'P18-EXTERNAL-BUSYBOX-OK' "$RAW" || true)"
  EXTPROBE="$(grep -ac 'P18-EXTERNAL-PROBE-DONE' "$RAW" || true)"
  expect_match 'r1.builtin-marker-observed' "$BUILTIN"
  expect_match 'r1.external-busybox-marker-observed' "$EXTBB"
  expect_match 'r1.external-probe-marker-observed' "$EXTPROBE"
  expect_eq 'r1.external-probe-tcp-getopt-ok' '0' \
    "$(grep -a 'TEST=tcp-getopt' "$RAW" | grep -aoE 'GETOPT_RC=[0-9-]+' | tail -1 | cut -d= -f2)"
  local SAMPLER="$EVIDENCE_DIR/r1-execprobe-subject-sampler.txt"
  local TRANSLINE KEYLINE KEY_OBSERVED KEY_SOURCE TRANS_OK
  TRANSLINE="$( { grep -a "current=system_u:system_r:$WL_DOMAIN:s0:c" "$SAMPLER" 2>/dev/null || true; } | head -1)"
  KEYLINE="$( { grep -a "keycreate=system_u:system_r:$WL_DOMAIN:s0:c" "$SAMPLER" 2>/dev/null || true; } | head -1)"
  TRANS_OK="$([ -n "$TRANSLINE" ] && echo ok || echo missing)"
  local ATTRFILE="$EVIDENCE_DIR/r1-attr-poller.txt"
  local ATTR_TRANS ATTR_KEY STFILE
  ATTR_TRANS="$( { grep -a "current=system_u:system_r:$WL_DOMAIN:s0:c" "$ATTRFILE" 2>/dev/null || true; } | head -1)"
  ATTR_KEY="$( { grep -a "keycreate=system_u:system_r:$WL_DOMAIN:s0:c" "$ATTRFILE" 2>/dev/null || true; } | head -1)"
  KEY_OBSERVED="${KEYLINE:-$ATTR_KEY}"
  if [ -n "$KEYLINE" ]; then
    KEY_SOURCE=subject-sampler
  elif [ -n "$ATTR_KEY" ]; then
    KEY_SOURCE=attr-poller
  else
    KEY_SOURCE=absent
  fi
  ev r1.transition-sample "${TRANSLINE:-absent}"
  ev r1.keycreate-sample "${KEYLINE:-absent}"
  ev r1.keycreate-observation-source "$KEY_SOURCE"
  ev r1.attr-poller-transition-sample "${ATTR_TRANS:-absent}"
  ev r1.attr-poller-keycreate-sample "${ATTR_KEY:-absent}"
  expect_eq 'r1.workload-transition-observed' ok "$TRANS_OK"
  expect_eq 'r1.keycreate-assignment-observed' ok "$([ -n "$KEY_OBSERVED" ] && echo ok || echo missing)"
  expect_eq 'r1.attr-poller-transition-observed' ok "$([ -n "$ATTR_TRANS" ] && echo ok || echo missing)"
  expect_eq 'r1.attr-poller-keycreate-observed' ok "$([ -n "$ATTR_KEY" ] && echo ok || echo missing)"
  expect_match 'r1.execution-workload-context-observed' "$([ -n "$TRANSLINE" ] && echo 1 || echo 0)"

  say 'R1: traced keyring/capability syscall observation (separate arm; execution arm above is untraced)'
  p18_strace_start r1
  build_arm r1-traceprobe execprobe
  p18_stop_pollers
  local TRACERC TRACEPTRACE TRACECLASS
  TRACERC="$(arm_rc r1-traceprobe)"
  TRACEPTRACE="$({ grep -a 'avc:  denied' "$EVIDENCE_DIR/r1-traceprobe-audit-window.txt" 2>/dev/null || true; } \
    | { grep -a 'tclass=process' || true; } \
    | { grep -aE 'denied.*[[:space:]{]ptrace[[:space:]}]' || true; } \
    | { grep -a 'scontext=unconfined_u:unconfined_r:unconfined_t' || true; } \
    | { grep -a "tcontext=system_u:system_r:$WL_DOMAIN" || true; } | wc -l)"
  if [ "$TRACERC" = 0 ]; then
    TRACECLASS=completed
  elif [ "$TRACEPTRACE" -gt 0 ] && grep -aq 'exec /bin/sh: operation not permitted' "$EVIDENCE_DIR/r1-traceprobe.raw" 2>/dev/null; then
    TRACECLASS=strace-ptrace-observer-refusal
  else
    TRACECLASS=unexpected-failure
  fi
  {
    echo "build-rc=$TRACERC"
    echo "ptrace-observer-avc-count=$TRACEPTRACE"
    echo "classification=$TRACECLASS"
    echo '== ptrace observer AVC =='
    { grep -a 'avc:  denied' "$EVIDENCE_DIR/r1-traceprobe-audit-window.txt" 2>/dev/null || true; } \
      | { grep -a 'tclass=process' || true; } \
      | { grep -aE 'denied.*[[:space:]{]ptrace[[:space:]}]' || true; } || true
  } > "$EVIDENCE_DIR/r1-traceprobe-observer.txt"
  ev r1.traceprobe-build-rc "$TRACERC"
  ev r1.traceprobe-ptrace-observer-avc-count "$TRACEPTRACE"
  ev r1.traceprobe-classification "$TRACECLASS"
  expect_eq 'r1.traceprobe-observer-effect-classified' accepted \
    "$(case "$TRACECLASS" in completed|strace-ptrace-observer-refusal) echo accepted ;; *) echo "$TRACECLASS" ;; esac)"
  STFILE="$EVIDENCE_DIR/r1-strace-combined.txt"
  cat "$EVIDENCE_DIR/r1-strace-daemon.txt" "$EVIDENCE_DIR/r1-strace-builder.txt" 2>/dev/null > "$STFILE" || true
  local KCWRITE KCJOIN KCDESC KCSETPERM CAPGET CAPSET
  KCWRITE="$(grep -acE 'write\(.*attr/keycreate' "$STFILE" || true)"
  KCJOIN="$(grep -acE 'keyctl\((KEYCTL_JOIN_SESSION_KEYRING|KEYCTL_SESSION_TO_PARENT|0x[0-9a-fA-F]+)' "$STFILE" || true)"
  KCDESC="$(grep -acE 'keyctl\(KEYCTL_(DESCRIBE|READ)' "$STFILE" || true)"
  KCSETPERM="$(grep -acE 'keyctl\(KEYCTL_SETPERM' "$STFILE" || true)"
  CAPGET="$(grep -acE 'capget\(' "$STFILE" || true)"
  CAPSET="$(grep -acE 'capset\(' "$STFILE" || true)"
  ev r1.strace-keycreate-write-rows "$KCWRITE"
  ev r1.strace-keyctl-join-rows "$KCJOIN"
  ev r1.strace-keyctl-describe-rows "$KCDESC"
  ev r1.strace-keyctl-setperm-rows "$KCSETPERM"
  ev r1.strace-capget-rows "$CAPGET"
  ev r1.strace-capset-rows "$CAPSET"
  {
    echo '== strace attachment errors =='
    cat "$EVIDENCE_DIR/r1-strace-errors.txt" 2>/dev/null || true
    echo '== keycreate write lines (first 40) =='
    grep -aE 'write\(.*attr/keycreate' "$STFILE" 2>/dev/null | head -40 || true
    echo '== keyctl lines (first 80) =='
    grep -aE 'keyctl\(' "$STFILE" 2>/dev/null | head -80 || true
    echo '== capget/capset lines (first 80) =='
    grep -aE 'cap(get|set)\(' "$STFILE" 2>/dev/null | head -80 || true
  } > "$EVIDENCE_DIR/r1-strace-summary.txt"
  expect_match 'r1.strace-keycreate-write-observed' "$KCWRITE"
  expect_match 'r1.strace-keyctl-join-observed' "$KCJOIN"
  expect_match 'r1.strace-capget-observed' "$CAPGET"
  local CAPOBS="$EVIDENCE_DIR/p18-capability-observations.txt"
  local RKSLIRP RKLINE
  RKSLIRP="$(grep -acE 'cmd=.*(rootlesskit|slirp4netns)' "$CAPOBS" 2>/dev/null || true)"
  RKLINE="$(grep -aE 'cmd=.*rootlesskit' "$CAPOBS" 2>/dev/null | head -1 || true)"
  {
    echo '== rootlesskit/slirp capability observations (P18, fresh) =='
    grep -aE 'cmd=.*(rootlesskit|slirp4netns)' "$CAPOBS" 2>/dev/null | head -40 || true
  } > "$EVIDENCE_DIR/r1-capability-observations.txt"
  expect_match 'r1.rootlesskit-process-observed' "$RKSLIRP"
  ev r1.capability-first-observation "${RKLINE:-absent}"
  { echo '== key constraint =='; seinfo --constrain key "$POLICYPATH" 2>/dev/null || true; \
    echo '== key rules (buildkitd -> workload) =='; \
    p18_se_query -s docker_helper_buildkitd_t -t "$WL_DOMAIN" -c key "$POLICYPATH"; } \
    > "$EVIDENCE_DIR/r1-key-constraint-and-rules.txt"
  expect_match 'r1.key-constraint-rendered' "$(grep -acE 'mlsconstrain key|constrain key|key .*view|view.*read' "$EVIDENCE_DIR/r1-key-constraint-and-rules.txt" || true)"
  local KEYSAME KEYS
  p18_av_build_key_args
  "$STATE_DIR/f12p18-avprobe" "${P18_AV_ARGS[@]}" > "$EVIDENCE_DIR/r1-key-av-matrix.tsv" 2> "$EVIDENCE_DIR/r1-key-av-matrix.err" || true
  p18_av_check_rows r1.key-av "$EVIDENCE_DIR/r1-key-av-matrix.tsv"
  P18_AV_ARGS=()
  p18_av_assert_pairs 'r1.key-same-category-allowed' "$EVIDENCE_DIR/r1-key-av-matrix.tsv" 1 \
    "system_u:system_r:docker_helper_buildkitd_t:s0:c1" "system_u:object_r:$WL_DOMAIN:s0:c1" key create \
    "system_u:system_r:docker_helper_buildkitd_t:s0:c1" "system_u:object_r:$WL_DOMAIN:s0:c1" key search \
    "system_u:system_r:docker_helper_buildkitd_t:s0:c1" "system_u:object_r:$WL_DOMAIN:s0:c1" key view \
    "system_u:system_r:docker_helper_buildkitd_t:s0:c1" "system_u:object_r:$WL_DOMAIN:s0:c1" key setattr \
    "system_u:system_r:docker_helper_buildkitd_t:s0:c2" "system_u:object_r:$WL_DOMAIN:s0:c2" key create \
    "system_u:system_r:docker_helper_buildkitd_t:s0:c2" "system_u:object_r:$WL_DOMAIN:s0:c2" key search \
    "system_u:system_r:docker_helper_buildkitd_t:s0:c2" "system_u:object_r:$WL_DOMAIN:s0:c2" key view \
    "system_u:system_r:docker_helper_buildkitd_t:s0:c2" "system_u:object_r:$WL_DOMAIN:s0:c2" key setattr
  p18_av_assert_pairs 'r1.key-cross-category-denied' "$EVIDENCE_DIR/r1-key-av-matrix.tsv" 0 \
    "system_u:system_r:docker_helper_buildkitd_t:s0:c1" "system_u:object_r:$WL_DOMAIN:s0:c2" key create \
    "system_u:system_r:docker_helper_buildkitd_t:s0:c1" "system_u:object_r:$WL_DOMAIN:s0:c2" key search \
    "system_u:system_r:docker_helper_buildkitd_t:s0:c1" "system_u:object_r:$WL_DOMAIN:s0:c2" key view \
    "system_u:system_r:docker_helper_buildkitd_t:s0:c1" "system_u:object_r:$WL_DOMAIN:s0:c2" key setattr \
    "system_u:system_r:docker_helper_buildkitd_t:s0:c2" "system_u:object_r:$WL_DOMAIN:s0:c1" key create \
    "system_u:system_r:docker_helper_buildkitd_t:s0:c2" "system_u:object_r:$WL_DOMAIN:s0:c1" key search \
    "system_u:system_r:docker_helper_buildkitd_t:s0:c2" "system_u:object_r:$WL_DOMAIN:s0:c1" key view \
    "system_u:system_r:docker_helper_buildkitd_t:s0:c2" "system_u:object_r:$WL_DOMAIN:s0:c1" key setattr
  ev r1.completed yes
  mark r1
  say 'R1: PASS'
}

p18_phase_r2() {
  done_phase r2 && { say 'R2: already complete'; return 0; }
  ledger_purge_phase r2
  say 'R2: filesystem labeling, active/committed/trusted planes, cross-category matrix'
  ensure_session
  diag_phase_normalize r2
  load_accepted_r3_composition
  p18_load_full12
  p18_verify_net_inventory r2
  expect_eq 'r2.composition-modules-exact' ok "$(p18_check_expected_modules r2 && echo ok || echo drift)"
  p18_fs_policy_shape r2-policy
  p18_compile_av_probe
  p18_av_build_fs_args
  "$STATE_DIR/f12p18-avprobe" "${P18_AV_ARGS[@]}" > "$EVIDENCE_DIR/r2-fs-av-matrix.tsv" 2> "$EVIDENCE_DIR/r2-fs-av-matrix.err" || true
  p18_av_check_rows r2.fs-av "$EVIDENCE_DIR/r2-fs-av-matrix.tsv"
  p18_av_assert_pairs 'r2.av-fs-same-category-allowed' "$EVIDENCE_DIR/r2-fs-av-matrix.tsv" 1 \
    "system_u:system_r:docker_helper_buildkitd_t:s0:c1" "system_u:object_r:docker_helper_builder_state_t:s0:c1" file read \
    "system_u:system_r:docker_helper_buildkitd_t:s0:c2" "system_u:object_r:docker_helper_builder_state_t:s0:c2" file read \
    "system_u:system_r:docker_helper_buildkitd_t:s0:c1" "system_u:object_r:docker_helper_builder_snap_t:s0:c1" file read \
    "system_u:system_r:docker_helper_buildkitd_t:s0:c2" "system_u:object_r:docker_helper_builder_snap_t:s0:c2" file read \
    "system_u:system_r:$WL_DOMAIN:s0:c1" "system_u:object_r:docker_helper_builder_state_t:s0:c1" file read \
    "system_u:system_r:$WL_DOMAIN:s0:c2" "system_u:object_r:docker_helper_builder_state_t:s0:c2" file read \
    "system_u:system_r:$WL_DOMAIN:s0:c1" "system_u:object_r:docker_helper_builder_snap_t:s0:c1" file read \
    "system_u:system_r:$WL_DOMAIN:s0:c2" "system_u:object_r:docker_helper_builder_snap_t:s0:c2" file read \
    "system_u:system_r:docker_helper_buildkitd_t:s0:c1" "system_u:object_r:docker_helper_builder_state_t:s0:c1" dir search \
    "system_u:system_r:docker_helper_buildkitd_t:s0:c1" "system_u:object_r:docker_helper_builder_snap_t:s0:c1" dir search \
    "system_u:system_r:$WL_DOMAIN:s0:c1" "system_u:object_r:docker_helper_builder_snap_t:s0:c1" dir search
  p18_av_assert_pairs 'r2.av-fs-cross-category-denied' "$EVIDENCE_DIR/r2-fs-av-matrix.tsv" 0 \
    "system_u:system_r:docker_helper_buildkitd_t:s0:c1" "system_u:object_r:docker_helper_builder_state_t:s0:c2" file read \
    "system_u:system_r:docker_helper_buildkitd_t:s0:c2" "system_u:object_r:docker_helper_builder_state_t:s0:c1" file read \
    "system_u:system_r:docker_helper_buildkitd_t:s0:c1" "system_u:object_r:docker_helper_builder_snap_t:s0:c2" file read \
    "system_u:system_r:docker_helper_buildkitd_t:s0:c2" "system_u:object_r:docker_helper_builder_snap_t:s0:c1" file read \
    "system_u:system_r:$WL_DOMAIN:s0:c1" "system_u:object_r:docker_helper_builder_state_t:s0:c2" file read \
    "system_u:system_r:$WL_DOMAIN:s0:c2" "system_u:object_r:docker_helper_builder_state_t:s0:c1" file read \
    "system_u:system_r:$WL_DOMAIN:s0:c1" "system_u:object_r:docker_helper_builder_snap_t:s0:c2" file read \
    "system_u:system_r:$WL_DOMAIN:s0:c2" "system_u:object_r:docker_helper_builder_snap_t:s0:c1" file read \
    "system_u:system_r:docker_helper_buildkitd_t:s0:c1" "system_u:object_r:docker_helper_builder_state_t:s0:c2" dir search \
    "system_u:system_r:docker_helper_buildkitd_t:s0:c1" "system_u:object_r:docker_helper_builder_snap_t:s0:c2" dir search \
    "system_u:system_r:$WL_DOMAIN:s0:c1" "system_u:object_r:docker_helper_builder_snap_t:s0:c2" dir search

  semodule -DB > "$EVIDENCE_DIR/r2-semodule-DB.log" 2>&1 || fail "r2 semodule -DB failed"
  [ "$(getenforce 2>/dev/null || true)" = Enforcing ] || fail "r2 semodule -DB left non-enforcing"
  local FROM_T0 MUT_T0
  p18_label_poller_start "$EVIDENCE_DIR/r2-fromonly-label-poller.txt"
  build_arm r2-fromonly fromonly
  p18_label_wait_observed r2-fromonly "$EVIDENCE_DIR/r2-fromonly-label-poller.txt" || true
  p18_poller_stop_pid "$P18_LABEL_PID"; P18_LABEL_PID=''
  expect_eq 'r2.fromonly-build-rc' '0' "$(arm_rc r2-fromonly)"
  p18_label_collect "$EVIDENCE_DIR/r2-fromonly-label-poller.txt" "$EVIDENCE_DIR/r2-fromonly-labels-raw.txt"
  p18_label_classify r2-fromonly
  local FSC FSR
  FSC="$(p18_label_count r2-fromonly "$SNAP_T")"; FSR="$(p18_label_count r2-fromonly "$SNAPROOT_T")"
  ev r2.fromonly-content-entries "$FSC"; ev r2.fromonly-snaproot-entries "$FSR"
  expect_match 'r2.fromonly-content-classified' "$FSC"
  expect_match 'r2.fromonly-snaproot-classified' "$FSR"
  expect_eq 'r2.fromonly-two-level-chain' ok \
    "$([ "$(p18_label_path_type r2-fromonly 'runc-native/snapshots')" = "$SNAPROOT_T" ] \
       && [ "$(p18_label_path_type r2-fromonly 'runc-native/snapshots/snapshots')" = "$SNAP_T" ] && echo ok || echo drift)"
  expect_eq 'r2.fromonly-metadata-db-snaproot' "$SNAPROOT_T" \
    "$(p18_label_path_type r2-fromonly 'runc-native/snapshots/metadata.db')"
  expect_eq 'r2.fromonly-containerdmeta-builder-state' "$TRUSTED_T" \
    "$(p18_label_path_type r2-fromonly 'runc-native/containerdmeta.db')"
  p18_content_denial_classify "$EVIDENCE_DIR/r2-fromonly-audit-window.txt" "$EVIDENCE_DIR/r2-fromonly-content-denials.txt"
  local CDENY CLASSDENY
  CDENY="$(grep -ac '|' "$EVIDENCE_DIR/r2-fromonly-content-denials.txt" 2>/dev/null || true)"
  CLASSDENY="$(tr '\n' ';' < "$EVIDENCE_DIR/r2-fromonly-content-denials.txt" 2>/dev/null || true)"
  ev r2.fromonly-content-denial-classes "${CLASSDENY:-none}"
  expect_eq 'r2.fromonly-content-denials-classified' ok "$([ -s "$EVIDENCE_DIR/r2-fromonly-content-denials.txt" ] && echo ok || echo missing)"
  expect_eq 'r2.fromonly-no-content-execute-denial' '0' \
    "$( { awk -F'|' '$2 ~ /(^| )(execute|execute_no_trans|entrypoint)( |$)/ {n+=$3} END{print n+0}' "$EVIDENCE_DIR/r2-fromonly-content-denials.txt" 2>/dev/null || true; } )"
  local FLEVEL FSRLEVEL
  FLEVEL="$(p18_label_distinct_levels r2-fromonly "$SNAP_T")"
  FSRLEVEL="$(p18_label_distinct_levels r2-fromonly "$SNAPROOT_T")"
  ev r2.fromonly-content-levels "$FLEVEL"; ev r2.fromonly-snaproot-levels "$FSRLEVEL"
  expect_eq 'r2.fromonly-content-single-category' ok "$([ -n "$FLEVEL" ] && [ "${FLEVEL#*,}" = "$FLEVEL" ] && echo ok || echo "levels=$FLEVEL")"
  expect_eq 'r2.fromonly-snaproot-single-category' ok "$([ -n "$FSRLEVEL" ] && [ "${FSRLEVEL#*,}" = "$FSRLEVEL" ] && echo ok || echo "levels=$FSRLEVEL")"

  say 'R2: active-snapshot mutability and committed integrity'
  p18_label_poller_start "$EVIDENCE_DIR/r2-mut-label-poller.txt"
  p18_integrity_sampler_start "$EVIDENCE_DIR/r2-mut-integrity-sampler.txt"
  p18_mountinfo_poller_start "$EVIDENCE_DIR/r2-mut-mountinfo-sampler.txt"
  build_arm r2-mut p14mut
  p18_label_wait_observed r2-mut "$EVIDENCE_DIR/r2-mut-label-poller.txt" || true
  p18_poller_stop_pid "$P18_LABEL_PID"; P18_LABEL_PID=''
  p18_poller_stop_pid "$P18_INTEGRITY_PID"; P18_INTEGRITY_PID=''
  p18_poller_stop_pid "$P18_MOUNTINFO_PID"; P18_MOUNTINFO_PID=''
  expect_eq 'r2.mut-build-rc' '0' "$(arm_rc r2-mut)"
  local MUTSTAMP MUTIMG
  MUTSTAMP="$(grep -aoE 'p14-marker-[0-9]+' "$EVIDENCE_DIR/r2-mut.raw" 2>/dev/null | head -1 || true)"
  ev r2.mut-marker-token "$MUTSTAMP"
  expect_match 'r2.mut-marker-in-output' "$([ -n "$MUTSTAMP" ] && grep -ac "$MUTSTAMP" "$EVIDENCE_DIR/r2-mut.raw" || echo 0)"
  MUTIMG="$(cat "$EVIDENCE_DIR/r2-mut.image" 2>/dev/null || true)"
  if p18_verify_marker_image r2-mut "$MUTIMG" "$MUTSTAMP"; then
    expect_eq 'r2.mut-marker-in-image' ok ok
  else
    expect_eq 'r2.mut-marker-in-image' ok failed
  fi
  p18_integrity_analyze "$EVIDENCE_DIR/r2-mut-integrity-sampler.txt" "$EVIDENCE_DIR/r2-mut-integrity-analysis.txt"
  local ACTIVE ACTCH ACTMK STABLE ACTID
  ACTIVE="$(sed -n 's/^active.dir=//p' "$EVIDENCE_DIR/r2-mut-integrity-analysis.txt")"
  ACTCH="$(sed -n 's/^active.content-changed=//p' "$EVIDENCE_DIR/r2-mut-integrity-analysis.txt")"
  ACTMK="$(sed -n 's/^active.marker=//p' "$EVIDENCE_DIR/r2-mut-integrity-analysis.txt")"
  STABLE="$(sed -n 's/^stable-non-active-dirs=//p' "$EVIDENCE_DIR/r2-mut-integrity-analysis.txt")"
  expect_eq 'r2.active-dir-changed' '1' "$ACTCH"
  expect_eq 'r2.active-dir-marker' '1' "$ACTMK"
  ev r2.stable-committed-dirs-count "${STABLE:-0}"
  expect_match 'r2.stable-committed-dirs' "$STABLE"
  expect_eq 'r2.stable-committed-dirs-at-least-two' ok \
    "$([ "${STABLE:-0}" -ge 2 ] && echo ok || echo "count=$STABLE")"
  local MNT_IDS
  MNT_IDS="$( { grep -a 'mountinfo-snapshots' "$EVIDENCE_DIR/r2-mut-mountinfo-sampler.txt" 2>/dev/null || true; } \
    | sed -n 's|.*snapshots/snapshots/\([0-9]*\).*|\1|p' | sort -u | tr '\n' ',' | sed 's/,$//')"
  ACTID="$(printf '%s' "$ACTIVE" | sed 's|.*/||')"
  ev r2.mountinfo-snapshot-ids "${MNT_IDS:-none}"
  ev r2.active-dir-id "$ACTID"
  expect_eq 'r2.mountinfo-active-dir-match' ok \
    "$([ -n "$ACTID" ] && [ "$MNT_IDS" = "$ACTID" ] && echo ok || echo "active=$ACTID mountids=$MNT_IDS")"
  p18_label_collect "$EVIDENCE_DIR/r2-mut-label-poller.txt" "$EVIDENCE_DIR/r2-mut-labels-raw.txt"
  p18_label_classify r2-mut
  local MC LEVEL WLEVEL
  MC="$(p18_label_count r2-mut "$SNAP_T")"
  expect_match 'r2.mut-content-classified' "$MC"
  LEVEL="$(p18_label_distinct_levels r2-mut "$SNAP_T")"
  WLEVEL="$( { grep -a "current=system_u:system_r:$WL_DOMAIN:s0:c" "$EVIDENCE_DIR/r2-mut-subject-sampler.txt" 2>/dev/null || true; } \
    | sed -n 's/.*:\(s0:c[0-9]*\).*/\1/p' | sort -u | head -1)"
  ev r2.mut-content-levels "$LEVEL"; ev r2.mut-workload-level "${WLEVEL:-absent}"
  expect_eq 'r2.mut-content-single-category' ok "$([ -n "$LEVEL" ] && [ "${LEVEL#*,}" = "$LEVEL" ] && echo ok || echo "levels=$LEVEL")"
  expect_eq 'r2.mut-content-category-matches-workload' ok \
    "$([ -n "$LEVEL" ] && [ "$LEVEL" = "$WLEVEL" ] && echo ok || echo "labels=$LEVEL workload=$WLEVEL")"
  expect_eq 'r2.mut-trusted-labels' ok \
    "$([ "$(p18_label_path_type r2-mut 'runc-native/snapshots/metadata.db')" = "$SNAPROOT_T" ] \
       && [ "$(p18_label_path_type r2-mut 'runc-native/containerdmeta.db')" = "$TRUSTED_T" ] && echo ok || echo drift)"
  p18_fs_policy_shape r2-mut
  p18_wait_ops_converge || true
  local OPSLEFT; OPSLEFT="$(ls -A "$BUILDER_STATE_ROOT/ops" 2>/dev/null | wc -l || true)"
  ev r2.operations-left "$OPSLEFT"
  expect_eq 'r2.operations-converged' '0' "$OPSLEFT"
  ev r2.completed yes
  unload_all_diag
  semodule -B > "$EVIDENCE_DIR/r2-semodule-B.log" 2>&1 || fail "r2 semodule -B failed"
  expect_eq 'r2.policy-restored-to-p0-base' "$(cat "$STATE_DIR/policy-sha-base")" "$(policy_sha)"
  [ "$(getenforce 2>/dev/null || true)" = Enforcing ] || fail "enforcing mode lost at r2 closure"
  mark r2
  say 'R2: PASS'
}

p18_phase_s2() {
  done_phase s2 && { say 'S2: already complete'; return 0; }
  say 'S2: exact twelve-row composition sufficiency and functional control'
  ensure_session
  diag_phase_normalize s2
  load_accepted_r3_composition
  p18_load_full12
  p18_verify_net_inventory s2
  expect_eq 's2.composition-modules-exact' ok "$(p18_check_expected_modules s2 && echo ok || echo drift)"
  local GETROW; GETROW="$(p18_se_row_count -s "$WL_DOMAIN" -c udp_socket -p getattr)"
  ev s2.udp-getattr-rows "$GETROW"
  expect_eq 's2.udp-getattr-row-absent' '0' "$GETROW"
  local NROW; NROW="$(grep -acE '^\(allow ' "$STATE_DIR/full12.cil" || true)"
  expect_eq 's2.exact-row-count' '12' "$NROW"
  build_arm s2-canon12 f12canon
  expect_eq 's2.canonical-build-rc' '0' "$(arm_rc s2-canon12)"
  p18_start_observers
  build_arm s2-udp-probe udpprobe
  expect_eq 's2.udp-probe-build-rc' '0' "$(arm_rc s2-udp-probe)"
  local RAW="$EVIDENCE_DIR/s2-udp-probe.raw"
  local UDPBIND_AVC UDPBIND_PORT_DENIALS
  expect_eq 's2.udp-bind-port0-allowed' '0' \
    "$(grep -a 'TEST=udp-bind REQ=0.0.0.0:0' "$RAW" | grep -aoE 'BIND_RC=[0-9-]+' | tail -1 | cut -d= -f2)"
  expect_eq 's2.udp-bind-loopback-allowed' '0' \
    "$(grep -a 'TEST=udp-bind REQ=127.0.0.1:40000' "$RAW" | grep -aoE 'BIND_RC=[0-9-]+' | tail -1 | cut -d= -f2)"
  expect_eq 's2.udp-bind-privileged-dac-eacces' '-1:13' \
    "$(grep -a 'TEST=udp-bind REQ=0.0.0.0:53' "$RAW" | grep -aoE 'BIND_RC=[0-9-]+ BIND_ERRNO=[0-9]+' | sed 's/BIND_RC=//;s/ BIND_ERRNO=/:/' | tail -1)"
  expect_eq 's2.udp-bind-privileged-1023-dac-eacces' '-1:13' \
    "$(grep -a 'TEST=udp-bind REQ=0.0.0.0:1023' "$RAW" | grep -aoE 'BIND_RC=[0-9-]+ BIND_ERRNO=[0-9]+' | sed 's/BIND_RC=//;s/ BIND_ERRNO=/:/' | tail -1)"
  expect_eq 's2.udp-bind-unreserved-denied-eacces' '-1:13' \
    "$(grep -a 'TEST=udp-bind REQ=0.0.0.0:18081' "$RAW" | grep -aoE 'BIND_RC=[0-9-]+ BIND_ERRNO=[0-9]+' | sed 's/BIND_RC=//;s/ BIND_ERRNO=/:/' | tail -1)"
  expect_eq 's2.udp-self-received-token' 'P18-SELF-TOKEN' \
    "$(grep -a 'TOKEN=P18-SELF-TOKEN' "$RAW" | grep -a 'RECV_PAYLOAD=' | grep -aoE 'RECV_PAYLOAD=[^ ]+' | cut -d= -f2 | head -1)"
  expect_eq 's2.tcp-listen-denied-eacces' '-1:13' \
    "$(grep -a 'TEST=tcp-listen REQ=0.0.0.0:40003' "$RAW" | grep -aoE 'BIND_RC=[0-9-]+ BIND_ERRNO=[0-9]+' | sed 's/BIND_RC=//;s/ BIND_ERRNO=/:/' | head -1)"
  expect_eq 's2.tcp-listen-not-admitted' '0' "$(grep -ac 'TEST=tcp-listen .*LISTEN_RC=0' "$RAW" || true)"
  p18_denial_inventory "$EVIDENCE_DIR/s2-udp-probe-audit-window.txt" "$EVIDENCE_DIR/s2-udp-probe-denials.txt"
  UDPBIND_AVC="$({ grep -a 'avc:  denied' "$EVIDENCE_DIR/s2-udp-probe-audit-window.txt" 2>/dev/null || true; } \
    | { grep -a "scontext=system_u:system_r:$WL_DOMAIN" || true; } \
    | { grep -a 'tclass=udp_socket' || true; } \
    | { grep -aE 'denied.*[[:space:]{]bind[[:space:]}]' || true; } | wc -l)"
  ev s2.udp-bind-selinux-bind-perm-denial-count "$UDPBIND_AVC"
  expect_eq 's2.udp-bind-no-selinux-bind-perm-denial' '0' "$UDPBIND_AVC"
  local UDPGETATTR_AVC UDPGETATTR_COMMS UDPGETATTR_CLASS
  UDPGETATTR_AVC="$({ grep -a 'avc:  denied' "$EVIDENCE_DIR/s2-udp-probe-audit-window.txt" 2>/dev/null || true; } \
    | { grep -a "scontext=system_u:system_r:$WL_DOMAIN" || true; } \
    | { grep -a 'tclass=udp_socket' || true; } \
    | { grep -aE 'denied.*[[:space:]{]getattr[[:space:]}]' || true; } | wc -l)"
  UDPGETATTR_COMMS="$({ grep -a 'avc:  denied' "$EVIDENCE_DIR/s2-udp-probe-audit-window.txt" 2>/dev/null || true; } \
    | { grep -a "scontext=system_u:system_r:$WL_DOMAIN" || true; } \
    | { grep -a 'tclass=udp_socket' || true; } \
    | { grep -aE 'denied.*[[:space:]{]getattr[[:space:]}]' || true; } \
    | { grep -aoE 'comm="[^"]*"' || true; } | sort -u | paste -sd, -)"
  if [ "$UDPGETATTR_AVC" = 0 ]; then
    UDPGETATTR_CLASS=absent
  elif [ "$UDPGETATTR_COMMS" = 'comm="apk"' ]; then
    UDPGETATTR_CLASS=diagnostic-probe-only
  else
    UDPGETATTR_CLASS="unexpected:${UDPGETATTR_COMMS:-unknown}"
  fi
  ev s2.udp-getattr-avc-count "$UDPGETATTR_AVC"
  ev s2.udp-getattr-avc-comms "${UDPGETATTR_COMMS:-none}"
  ev s2.udp-getattr-avc-classification "$UDPGETATTR_CLASS"
  expect_eq 's2.udp-getattr-avc-classified' accepted \
    "$(case "$UDPGETATTR_CLASS" in absent|diagnostic-probe-only) echo accepted ;; *) echo "$UDPGETATTR_CLASS" ;; esac)"
  UDPBIND_PORT_DENIALS="$({ grep -a 'avc:  denied' "$EVIDENCE_DIR/s2-udp-probe-audit-window.txt" 2>/dev/null || true; } \
    | { grep -a "scontext=system_u:system_r:$WL_DOMAIN" || true; } \
    | { grep -a 'tclass=udp_socket' || true; } \
    | { grep -aE 'denied.*[[:space:]{]name_bind[[:space:]}]' || true; } \
    | { grep -aoE 'src=[0-9]+' || true; } | cut -d= -f2 | sort -n -u | paste -sd, -)"
  ev s2.udp-bind-name-bind-denial-ports "${UDPBIND_PORT_DENIALS:-none}"
  expect_eq 's2.udp-bind-name-bind-denial-ports' '53,1023,18081' "${UDPBIND_PORT_DENIALS:-none}"
  expect_eq 's2.http-port-name-connect-row' '1' "$(p18_se_row_count -s "$WL_DOMAIN" -t http_port_t -c tcp_socket -p name_connect)"
  local S2_TCP_LISTEN S2_TCP_BIND S2_TCP_ACCEPT
  S2_TCP_LISTEN="$(p18_se_row_count -s "$WL_DOMAIN" -c tcp_socket -p listen)"
  S2_TCP_BIND="$(p18_se_row_count -s "$WL_DOMAIN" -c tcp_socket -p bind)"
  S2_TCP_ACCEPT="$(p18_se_row_count -s "$WL_DOMAIN" -c tcp_socket -p accept)"
  expect_eq 's2.no-tcp-listener-authority' '0' "$((S2_TCP_LISTEN + S2_TCP_BIND + S2_TCP_ACCEPT))"
  expect_eq 's2.twelve-row-sufficiency' yes \
    "$([ "$(arm_rc s2-canon12)" = 0 ] && [ "$(arm_rc s2-udp-probe)" = 0 ] && echo yes || echo no)"
  cp "$STATE_DIR/full12.cil" "$STATE_DIR/final-rows.cil"
  ev s2.final-composition "exact-twelve"
  ev s2.completed yes
  mark s2
  say 'S2: PASS'
}

p18_phase_s4_summarize() {
  local MANDATORY_KEYS=(
    p0.authorization-selftest p0.pure-store-refusal-exact-context-gate
    r1.modules-exact s1.net12-module-loaded
    r1.old-base-policy-extracted r1.current-base-policy-extracted r1.base-policy-dumps-nonempty
    r1.old-base-portcons-nonempty r1.current-base-portcons-nonempty
    r1.product-row-rootlesskit-setcap r1.product-row-slirp-netconf-getattr
    r1.rootlesskit-cap-userns-exact r1.slirp-cap-userns-exact
    r1.capability-inventory-recorded r1.execprobe-build-rc r1.builtin-marker-observed
    r1.external-busybox-marker-observed r1.external-probe-marker-observed
    r1.workload-transition-observed r1.keycreate-assignment-observed
    r1.attr-poller-transition-observed r1.attr-poller-keycreate-observed
    r1.strace-keycreate-write-observed r1.strace-keyctl-join-observed r1.strace-capget-observed
    r1.traceprobe-observer-effect-classified
    r1.key-constraint-rendered r1.key-av.decided-rows
    r1.key-same-category-allowed r1.key-cross-category-denied
    s1.p14mut-build-rc s1.workload-transition-and-category-observed
    s1.fifo-gate-refusal-class s1.fifo-restoration-policy-sha
    r2.composition-modules-exact r2.fromonly-build-rc r2.fromonly-content-classified
    r2.fromonly-snaproot-classified r2.fromonly-two-level-chain
    r2.fromonly-content-denials-classified
    r2.mut-build-rc r2.mut-marker-in-output r2.mut-marker-in-image
    r2.active-dir-changed r2.active-dir-marker r2.stable-committed-dirs
    r2.stable-committed-dirs-at-least-two
    r2.mountinfo-active-dir-match r2.mut-content-category-matches-workload
    r2.operations-converged r2.fs-av.decided-rows r2.av-fs-same-category-allowed r2.av-fs-cross-category-denied
    s2.composition-modules-exact s2.udp-getattr-row-absent s2.udp-getattr-avc-classified
    s2.exact-row-count
    s2.canonical-build-rc s2.udp-probe-build-rc s2.udp-self-received-token
    s2.udp-bind-privileged-1023-dac-eacces
    s2.tcp-listen-not-admitted s2.twelve-row-sufficiency
    s3.gateway-loopback-unreachable s3.bridge-allowed-http-port-reachable
    s3.management-loopback-denied s3.unix-management-socket-absent
    s3.management-denial-layer-selinux-port
    s3.avc.name-connect-dest-52375-present s3.unsolicited-inbound-not-received
    s3.crossop.a-own-token s3.crossop.b-own-token
    s3.crossop.distinct-netns-observed s3.crossop.distinct-categories-observed
    s4.final-canonical-build-rc s4.image-stream-verified s4.image-user-65534
    s4.mcs-membership-unchanged s4.operation-tree-converged
    s4.policy-restored-to-p0-base s4.deny-again-build-refused
    s4.deny-again-policy-gate-recorded s4.final-no-diagnostic-modules
    s4.final-two-product-modules s4.final-fifo-constraint-canonical
  )
  local MANDATORY_MISSING="" mg
  for mg in "${MANDATORY_KEYS[@]}"; do
    grep -aq "^$mg:" "$MISMATCH_FILE" || MANDATORY_MISSING="$MANDATORY_MISSING $mg"
  done
  if [ -n "$MANDATORY_MISSING" ]; then
    ev completeness.missing-mandatory-gates "$MANDATORY_MISSING"
  fi
  expect_eq 'completeness.mandatory-gates-all-present' 'no-missing' \
    "$([ -n "$MANDATORY_MISSING" ] && echo missing || echo no-missing)"
  local MIS_ALL
  MIS_ALL="$(grep -a 'MISMATCH' "$MISMATCH_FILE" 2>/dev/null || true)"
  miss_has() { case "$MANDATORY_MISSING" in *"$1"*) return 0 ;; *) return 1 ;; esac; }
  mis_has() { case "$MIS_ALL" in *"$1"*) return 0 ;; *) return 1 ;; esac; }
  local V_ID V_AUTH V_BASE V_WRAP V_TRANS V_KEY V_EXEC V_FLAB V_ACT V_COMM V_TRUST V_CROSS
  local V_CAP V_NET V_SUFF V_CANON V_IMG V_DELTA V_HARNESS V_REST V_CLEAN V_ACCEPT V_OBL V_PROM
  V_ID=PASS; V_AUTH=PASS; V_BASE=PASS; V_WRAP=PASS; V_TRANS=PASS; V_KEY=PASS; V_EXEC=PASS
  V_FLAB=PASS; V_ACT=PASS; V_COMM=PASS; V_TRUST=PASS; V_CROSS=PASS; V_CAP=PASS; V_NET=PASS
  V_SUFF=PASS; V_CANON=PASS; V_IMG=PASS; V_DELTA=PASS; V_HARNESS=PASS; V_REST=PASS; V_CLEAN=PASS
  V_ACCEPT=PASS; V_OBL=PASS; V_PROM=PASS
  if mis_has 'r1.reference-identity' || mis_has 'p0.pure-store' || mis_has 'p0.authorization'; then V_ID=MISMATCH; fi
  if miss_has 'p0.authorization-selftest' || miss_has 's2.composition-modules-exact' || miss_has 'r1.modules-exact'; then V_AUTH=UNRESOLVED; fi
  if mis_has 'p0.authorization' || mis_has 's2.composition-modules' || mis_has 'r1.modules-exact'; then V_AUTH=MISMATCH; fi
  if mis_has 'r1.old-base' || mis_has 'r1.current-base' || mis_has 'r1.base-policy' || mis_has 'r1.product-row' || mis_has 'r1.rootlesskit-setcap'; then V_BASE=MISMATCH; fi
  if miss_has 'r1.base-policy-dumps-nonempty' || miss_has 'r1.old-base-portcons-nonempty' || miss_has 'r1.current-base-portcons-nonempty' || miss_has 'r1.product-row-rootlesskit-setcap' || miss_has 'r1.product-row-slirp-netconf-getattr'; then V_BASE=UNRESOLVED; fi
  if mis_has 's1.fifo' || mis_has 'p0.pure-store-refusal'; then V_WRAP=MISMATCH; fi
  if miss_has 's1.fifo-gate-refusal-class'; then V_WRAP=UNRESOLVED; fi
  if mis_has 's1.workload-transition' || mis_has 'r1.workload-transition'; then V_TRANS=MISMATCH; fi
  if miss_has 's1.workload-transition-and-category-observed' || miss_has 'r1.workload-transition-observed'; then V_TRANS=UNRESOLVED; fi
  if mis_has 'r1.key' || mis_has 'r1.key-av' || mis_has 'r1.keycreate' || mis_has 'r1.strace-keyctl'; then V_KEY=MISMATCH; fi
  if miss_has 'r1.keycreate-assignment-observed' || miss_has 'r1.attr-poller-keycreate-observed' || miss_has 'r1.strace-keyctl-join-observed'; then V_KEY=UNRESOLVED; fi
  if mis_has 'r1.exec' || mis_has 'r1.builtin' || mis_has 'r1.external' || mis_has 'r1.strace-cap' || mis_has 'r1.workload-transition' || mis_has 'r1.attr-poller-transition' || mis_has 'r1.traceprobe'; then V_EXEC=MISMATCH; fi
  if miss_has 'r1.execprobe-build-rc' || miss_has 'r1.attr-poller-transition-observed' || miss_has 'r1.strace-capget-observed' || miss_has 'r1.traceprobe-observer-effect-classified'; then V_EXEC=UNRESOLVED; fi
  if mis_has 'r2.fromonly' || mis_has 'r2.mut-content' || mis_has 'r2.mut-trusted' || mis_has 'r2.stable-committed'; then V_FLAB=MISMATCH; fi
  if miss_has 'r2.fromonly-content-classified' || miss_has 'r2.fromonly-content-denials-classified'; then V_FLAB=UNRESOLVED; fi
  if mis_has 'r2.active-dir' || mis_has 'r2.mut-marker' || mis_has 'r2.mountinfo'; then V_ACT=MISMATCH; fi
  if miss_has 'r2.active-dir-changed'; then V_ACT=UNRESOLVED; fi
  if mis_has 'r2.stable-committed' || mis_has 'r2.mut-marker-in-image' || mis_has 'r2.mountinfo'; then V_COMM=MISMATCH; fi
  if miss_has 'r2.stable-committed-dirs' || miss_has 'r2.stable-committed-dirs-at-least-two'; then V_COMM=UNRESOLVED; fi
  if mis_has 'r2.mut-trusted' || mis_has 'r2-policy' || mis_has 'r2-mut.'; then V_TRUST=MISMATCH; fi
  # policy-shape expectations are keyed r2-policy.* and r2-mut.*
  if grep -aq 'MISMATCH' "$MISMATCH_FILE" && grep -aE '^r2(-policy|-mut)?\.(workload|buildkitd|transition|fifo)' "$MISMATCH_FILE" | grep -aq MISMATCH; then V_TRUST=MISMATCH; fi
  if mis_has 'r2.av-fs' || mis_has 'r2.fs-av'; then V_CROSS=MISMATCH; fi
  if miss_has 'r2.av-fs-same-category-allowed' || miss_has 'r2.av-fs-cross-category-denied' || miss_has 'r2.fs-av.decided-rows'; then V_CROSS=UNRESOLVED; fi
  if mis_has 's1.rootlesskit' || mis_has 'r1.capability' || mis_has 'r1.workload-capability' || mis_has 'r1.rootlesskit' || mis_has 'r1.slirp'; then V_CAP=MISMATCH; fi
  if miss_has 'r1.capability-inventory-recorded' || miss_has 'r1.rootlesskit-cap-userns-exact' || miss_has 'r1.slirp-cap-userns-exact'; then V_CAP=UNRESOLVED; fi
  if mis_has 's3.host-loopback' || mis_has 's3.gateway-loopback' || mis_has 's3.management' || mis_has 's3.unix-management' || mis_has 's3.unsolicited-inbound' || mis_has 's3.avc.name-connect-dest-52375' || mis_has 's3.udp-egress'; then V_NET=MISMATCH; fi
  if miss_has 's3.gateway-loopback-unreachable' || miss_has 's3.unsolicited-inbound-not-received' || miss_has 's3.management-denial-layer-selinux-port'; then V_NET=UNRESOLVED; fi
  if mis_has 's2.udp' || mis_has 's2.tcp-listen' || mis_has 's2.exact-row' || mis_has 's2.udp-getattr' || mis_has 's2.no-tcp-listener'; then V_SUFF=MISMATCH; fi
  if miss_has 's2.twelve-row-sufficiency' || miss_has 's2.udp-getattr-avc-classified' || miss_has 's2.udp-bind-privileged-1023-dac-eacces'; then V_SUFF=UNRESOLVED; fi
  if mis_has 's2.canonical' || mis_has 's4.final-canonical'; then V_CANON=MISMATCH; fi
  if miss_has 's4.final-canonical-build-rc'; then V_CANON=UNRESOLVED; fi
  if mis_has 's4.image'; then V_IMG=MISMATCH; fi
  if miss_has 's4.image-stream-verified'; then V_IMG=UNRESOLVED; fi
  if mis_has 'r2.composition-modules' || mis_has 's2.composition-modules' || mis_has 's4.final-pure' || mis_has 'r2.net12' || mis_has 's2.net12'; then V_DELTA=MISMATCH; fi
  if miss_has 'r2.composition-modules-exact'; then V_DELTA=UNRESOLVED; fi
  if [ -n "$MIS_ALL" ] || [ -n "$MANDATORY_MISSING" ]; then V_HARNESS=UNRESOLVED; fi
  if mis_has 'p0.' || mis_has 'completeness.'; then V_HARNESS=MISMATCH; fi
  if mis_has 's4.policy-restored' || mis_has 's4.deny-again' || mis_has 'r2.policy-restored'; then V_REST=MISMATCH; fi
  if miss_has 's4.policy-restored-to-p0-base'; then V_REST=UNRESOLVED; fi
  if mis_has 's4.final-no-diagnostic' || mis_has 's4.final-two' || mis_has 's4.final-fifo' || mis_has 's4.operation-tree'; then V_CLEAN=MISMATCH; fi
  if miss_has 's4.final-no-diagnostic-modules'; then V_CLEAN=UNRESOLVED; fi
  local vv
  for vv in "$V_AUTH" "$V_BASE" "$V_WRAP" "$V_TRANS" "$V_KEY" "$V_EXEC" "$V_FLAB" "$V_ACT" "$V_COMM" "$V_TRUST" "$V_CROSS" "$V_CAP" "$V_NET" "$V_SUFF" "$V_CANON" "$V_IMG" "$V_DELTA" "$V_HARNESS" "$V_REST" "$V_CLEAN"; do
    [ "$vv" = PASS ] || V_ACCEPT=UNRESOLVED
  done
  if [ "$V_ACCEPT" = PASS ] && [ "$V_ID" = PASS ]; then :; else V_ACCEPT=UNRESOLVED; fi
  if [ -n "$MIS_ALL" ]; then V_OBL=UNRESOLVED; fi
  if [ "$V_ACCEPT" = PASS ] && [ "$V_OBL" = PASS ]; then V_PROM=PASS; else V_PROM=UNRESOLVED; fi
  {
    echo "REFERENCE-ENVIRONMENT-IDENTITY=$V_ID (fresh strict 20261219 identity gate plus retained P17b/P17c anchors)"
    echo "AUTHORIZATION-ENVELOPE-INTEGRITY=$V_AUTH (exact twelve-row network inventory, accepted R3/observation modules, selftest; fresh)"
    echo "BASE-POLICY-SECURITY-RECONCILIATION=$V_BASE (fresh old/current targeted-package policy surface diff plus current loaded/base split; retained P17a product-rule context)"
    echo "WRAPPER-ADMISSION-REGRESSION=$V_WRAP (fresh pure-store context refusal, FIFO constraint gate and restoration)"
    echo "WORKLOAD-TRANSITION-REGRESSION=$V_TRANS (fresh live transition/category sample under the composition)"
    echo "KEYRING-AUTHORITY-REGRESSION=$V_KEY (fresh keycreate assignment, key-class constraints and kernel-decision same/cross-category matrix)"
    echo "WORKLOAD-EXECUTION-REGRESSION=$V_EXEC (fresh builtin and external command markers with successful compiled probe execution)"
    echo "FILESYSTEM-LABELING-REGRESSION=$V_FLAB (fresh operation-tree label classification, two-level chain and category preservation)"
    echo "ACTIVE-SNAPSHOT-MUTABILITY=$V_ACT (fresh active-directory content change, marker and mountinfo identification)"
    echo "COMMITTED-SNAPSHOT-INTEGRITY=$V_COMM (fresh stable non-active snapshot manifests and marker image verification; R-5 inode evidence retained where applicable)"
    echo "TRUSTED-STATE-INTEGRITY=$V_TRUST (fresh trusted labels and minimized policy authority inventory)"
    echo "CROSS-CATEGORY-ISOLATION=$V_CROSS (fresh kernel-decision matrix on builder_state/root and content types plus concurrent operation evidence)"
    echo "ROOTLESSKIT-CAPABILITY-BOUNDARY=$V_CAP (fresh loaded capability inventory and live RootlessKit/slirp process capability samples; P17a source context retained)"
    echo "REMAINING-NETWORK-EVIDENCE-CLOSURE=$V_NET (fresh management-port class refusal, underlying host-loopback isolation, unix socket absence, UDP local receive and inbound non-delivery)"
    echo "TWELVE-ROW-COMPOSITION-SUFFICIENCY=$V_SUFF (fresh canonical and probe builds under the exact twelve-row module; excluded getattr absent)"
    echo "CANONICAL-BUILD-FUNCTIONALITY=$V_CANON (fresh canonical package-acquisition build under the consolidated composition)"
    echo "IMAGE-CONTENT-AND-CONFIGURATION=$V_IMG (fresh independent image export verification)"
    echo "EFFECTIVE-AUTHORITY-DELTA=$V_DELTA (fresh exact module inventory, base/product split, net rows and restoration)"
    echo "HARNESS-EVIDENCE-INTEGRITY=$V_HARNESS (fresh complete mandatory gates and raw evidence; expectation mismatches: $(printf '%s' "$MIS_ALL" | grep -ac 'MISMATCH' || true))"
    echo "POLICY-RESTORE=$V_REST (fresh byte-exact pure-product policy restoration and deny-again)"
    echo "DIAGNOSTIC-CLEANUP=$V_CLEAN (fresh full diagnostic unload, two product modules, FIFO constraint and converged operation tree)"
    echo "REFERENCE-SECURITY-REGRESSION-ACCEPTANCE=$V_ACCEPT (derived from the measured reference-security verdicts; no force-PASS)"
    echo "OUTSTANDING-OBLIGATIONS-RECONCILIATION=$V_OBL (publication ledger reconciliation over the measured evidence)"
    echo "PROMOTION-DESIGN-READINESS=$V_PROM (readiness is distinct from permanent promotion and Release-GO)"
  } > "$EVIDENCE_DIR/f12p18-verdict-table.txt"
  cat "$EVIDENCE_DIR/f12p18-verdict-table.txt"
  {
    echo '== R7-F12-P18 measured evidence =='
    cat "$EVIDENCE_DIR/f12p18-verdict-table.txt"
    echo '== expectation ledger =='
    cat "$MISMATCH_FILE" 2>/dev/null || true
  } > "$EVIDENCE_DIR/f12p18-verdict.txt"
  local FINAL_STATUS=PASS
  for vv in "$V_ID" "$V_AUTH" "$V_BASE" "$V_WRAP" "$V_TRANS" "$V_KEY" "$V_EXEC" "$V_FLAB" "$V_ACT" "$V_COMM" "$V_TRUST" "$V_CROSS" "$V_CAP" "$V_NET" "$V_SUFF" "$V_CANON" "$V_IMG" "$V_DELTA" "$V_HARNESS" "$V_REST" "$V_CLEAN" "$V_ACCEPT" "$V_OBL" "$V_PROM"; do
    [ "$vv" = PASS ] || FINAL_STATUS=FAILED
  done
  [ -z "$MIS_ALL" ] || FINAL_STATUS=FAILED
  if [ "$FINAL_STATUS" = PASS ]; then
    printf 'R7-F12P18-VERDICT=PASS (all measured reference-security verdicts pass)\n' \
      | tee "$EVIDENCE_DIR/f12p18-final-status.txt"
  else
    printf 'R7-F12P18-VERDICT=FAILED (one or more measured verdicts or the expectation ledger records a negative; raw evidence retained)\n' \
      | tee "$EVIDENCE_DIR/f12p18-final-status.txt"
  fi
  say "S4: complete; final status=$FINAL_STATUS"
}

# ---- R7-F12-P19c: carrier dependency elimination ----
P19C_INVENTORY_SHA='056a525fd6861ab099a5e915a7a6665e160f94d83e0d8dd1bc95a0e3338f9d07'
P19C_BASE_SHA='7889cb2d2a5df84eb28c57e7cf446f5848656d92ccc7a25e7905ab10ec63c929'
P19C_PREFIX_IDS=(C-07 C-25 C-30)

p19c_write_files() {
  mkdir -p "$STATE_DIR"
  cat > "$STATE_DIR/p19c-base.cil" <<'P19C_BASE'
(type docker_helper_builder_snaproot_t)
(typeattributeset file_type (docker_helper_builder_snaproot_t))
(type docker_helper_builder_snap_t)
(typeattributeset file_type (docker_helper_builder_snap_t))
(type docker_helper_builder_workload_t)
(roletype system_r docker_helper_builder_workload_t)
(typeattributeset mcs_constrained_type (docker_helper_builder_workload_t))
(typetransition docker_helper_buildkitd_t docker_helper_builder_snaproot_t dir "snapshots" docker_helper_builder_snap_t)
(typetransition docker_helper_buildkitd_t docker_helper_builder_state_t dir "snapshots" docker_helper_builder_snaproot_t)
(allow docker_helper_buildkitd_t docker_helper_builder_workload_t (process (transition)))
(allow docker_helper_buildkitd_t docker_helper_builder_workload_t (key (create search view setattr)))
(allow docker_helper_builder_workload_t self (process (fork)))
(allow docker_helper_builder_workload_t self (fifo_file (read write)))
(allow docker_helper_builder_workload_t docker_helper_buildkitd_t (fd (use)))
(allow docker_helper_builder_workload_t docker_helper_buildkitd_t (fifo_file (read write)))
(allow docker_helper_builder_workload_t null_device_t (chr_file (read open write)))
(allow docker_helper_builder_workload_t docker_helper_builder_state_t (file (open read)))
(allow docker_helper_buildkitd_t docker_helper_builder_snaproot_t (dir (add_name create getattr open read remove_name rmdir search setattr write mounton rename)))
(allow docker_helper_buildkitd_t docker_helper_builder_snaproot_t (file (append create getattr lock open read rename setattr unlink write mounton)))
(allow docker_helper_buildkitd_t docker_helper_builder_snaproot_t (lnk_file (create getattr read setattr)))
(allow docker_helper_buildkitd_t docker_helper_builder_snap_t (dir (add_name create getattr open read remove_name rmdir search setattr write mounton rename)))
(allow docker_helper_buildkitd_t docker_helper_builder_snap_t (file (append create getattr lock open read rename setattr unlink write mounton)))
(allow docker_helper_buildkitd_t docker_helper_builder_snap_t (lnk_file (create getattr read setattr)))
(allow docker_helper_buildkitd_t docker_helper_builder_snap_t (file (execute)))
(allow docker_helper_builder_workload_t docker_helper_builder_snap_t (dir (add_name create getattr ioctl open read remove_name rmdir search setattr write lock link unlink rename reparent)))
(allow docker_helper_builder_workload_t docker_helper_builder_snap_t (file (append create execute execute_no_trans getattr ioctl lock open read rename setattr unlink write entrypoint map link)))
(allow docker_helper_builder_workload_t docker_helper_builder_snap_t (lnk_file (create getattr read unlink write setattr append rename link ioctl lock)))
(allow docker_helper_builder_workload_t docker_helper_builder_snap_t (sock_file (append create getattr ioctl read setattr unlink write open rename link lock)))
(allow docker_helper_builder_workload_t docker_helper_builder_snap_t (fifo_file (append create getattr ioctl read write open setattr rename link unlink lock)))
(allow docker_helper_builder_t docker_helper_builder_snaproot_t (dir (add_name create getattr open read remove_name rmdir search setattr write)))
(allow docker_helper_builder_t docker_helper_builder_snaproot_t (file (create getattr open read setattr unlink write)))
(allow docker_helper_builder_t docker_helper_builder_snaproot_t (lnk_file (unlink)))
(allow docker_helper_builder_t docker_helper_builder_snap_t (dir (add_name create getattr open read remove_name rmdir search setattr write)))
(allow docker_helper_builder_t docker_helper_builder_snap_t (file (create getattr open read setattr unlink write)))
(allow docker_helper_builder_t docker_helper_builder_snap_t (lnk_file (unlink)))
(allow init_t docker_helper_builder_snaproot_t (dir (create remove_name rmdir setattr write)))
(allow init_t docker_helper_builder_snaproot_t (file (unlink)))
(allow init_t docker_helper_builder_snaproot_t (lnk_file (unlink)))
(allow init_t docker_helper_builder_snap_t (dir (create remove_name rmdir setattr write)))
(allow init_t docker_helper_builder_snap_t (file (unlink)))
(allow init_t docker_helper_builder_snap_t (lnk_file (unlink)))
(allow docker_helper_builder_workload_t self (udp_socket (create bind connect read write)))
(allow docker_helper_builder_workload_t node_t (udp_socket (node_bind)))
(allow docker_helper_builder_workload_t self (tcp_socket (create read write connect getopt)))
(allow docker_helper_builder_workload_t http_port_t (tcp_socket (name_connect)))
P19C_BASE
  cat > "$STATE_DIR/p19c-candidates.tsv" <<'P19C_CAND'
A-01|docker_helper_buildkitd_t|self|process|setfscreate|(allow docker_helper_buildkitd_t self (process (setfscreate)))
A-02|docker_helper_buildkitd_t|self|process|setkeycreate|(allow docker_helper_buildkitd_t self (process (setkeycreate)))
A-03|docker_helper_buildkitd_t|self|process|setexec|(allow docker_helper_buildkitd_t self (process (setexec)))
B-01|docker_helper_buildkitd_t|self|cap_userns|setpcap|(allow docker_helper_buildkitd_t self (cap_userns (setpcap)))
B-02|docker_helper_buildkitd_t|self|cap_userns|setgid|(allow docker_helper_buildkitd_t self (cap_userns (setgid)))
B-03|docker_helper_buildkitd_t|self|process|setcap|(allow docker_helper_buildkitd_t self (process (setcap)))
C-01|docker_helper_buildkitd_t|tmpfs_t|lnk_file|read|(allow docker_helper_buildkitd_t tmpfs_t (lnk_file (read)))
C-02|docker_helper_buildkitd_t|tmpfs_t|lnk_file|getattr|(allow docker_helper_buildkitd_t tmpfs_t (lnk_file (getattr)))
C-03|docker_helper_buildkitd_t|tmpfs_t|file|read|(allow docker_helper_buildkitd_t tmpfs_t (file (read)))
C-04|docker_helper_buildkitd_t|tmpfs_t|file|open|(allow docker_helper_buildkitd_t tmpfs_t (file (open)))
C-05|docker_helper_buildkitd_t|tmpfs_t|file|getattr|(allow docker_helper_buildkitd_t tmpfs_t (file (getattr)))
C-06|docker_helper_buildkitd_t|proc_t|dir|mounton|(allow docker_helper_buildkitd_t proc_t (dir (mounton)))
C-07|docker_helper_buildkitd_t|proc_t|dir|getattr|(allow docker_helper_buildkitd_t proc_t (dir (getattr)))
C-08|docker_helper_buildkitd_t|proc_t|filesystem|remount|(allow docker_helper_buildkitd_t proc_t (filesystem (remount)))
C-09|docker_helper_buildkitd_t|proc_t|file|mounton|(allow docker_helper_buildkitd_t proc_t (file (mounton)))
C-10|docker_helper_buildkitd_t|proc_t|file|getattr|(allow docker_helper_buildkitd_t proc_t (file (getattr)))
C-11|docker_helper_buildkitd_t|proc_t|file|read|(allow docker_helper_buildkitd_t proc_t (file (read)))
C-12|docker_helper_buildkitd_t|proc_t|file|open|(allow docker_helper_buildkitd_t proc_t (file (open)))
C-13|docker_helper_buildkitd_t|sysctl_irq_t|dir|mounton|(allow docker_helper_buildkitd_t sysctl_irq_t (dir (mounton)))
C-14|docker_helper_buildkitd_t|sysctl_irq_t|filesystem|remount|(allow docker_helper_buildkitd_t sysctl_irq_t (filesystem (remount)))
C-15|docker_helper_buildkitd_t|sysctl_t|dir|mounton|(allow docker_helper_buildkitd_t sysctl_t (dir (mounton)))
C-16|docker_helper_buildkitd_t|sysctl_t|filesystem|remount|(allow docker_helper_buildkitd_t sysctl_t (filesystem (remount)))
C-17|docker_helper_buildkitd_t|sysctl_t|file|mounton|(allow docker_helper_buildkitd_t sysctl_t (file (mounton)))
C-18|docker_helper_buildkitd_t|sysctl_t|file|getattr|(allow docker_helper_buildkitd_t sysctl_t (file (getattr)))
C-19|docker_helper_buildkitd_t|proc_kcore_t|file|getattr|(allow docker_helper_buildkitd_t proc_kcore_t (file (getattr)))
C-20|docker_helper_buildkitd_t|proc_kcore_t|file|mounton|(allow docker_helper_buildkitd_t proc_kcore_t (file (mounton)))
C-21|docker_helper_buildkitd_t|docker_helper_builder_runtime_t|fifo_file|read|(allow docker_helper_buildkitd_t docker_helper_builder_runtime_t (fifo_file (read)))
C-22|docker_helper_buildkitd_t|docker_helper_builder_runtime_t|fifo_file|write|(allow docker_helper_buildkitd_t docker_helper_builder_runtime_t (fifo_file (write)))
C-23|docker_helper_buildkitd_t|docker_helper_builder_runtime_t|fifo_file|open|(allow docker_helper_buildkitd_t docker_helper_builder_runtime_t (fifo_file (open)))
C-24|docker_helper_buildkitd_t|docker_helper_builder_runtime_t|fifo_file|unlink|(allow docker_helper_buildkitd_t docker_helper_builder_runtime_t (fifo_file (unlink)))
C-25|docker_helper_buildkitd_t|docker_helper_builder_runtime_t|dir|remove_name|(allow docker_helper_buildkitd_t docker_helper_builder_runtime_t (dir (remove_name)))
C-26|docker_helper_buildkitd_t|docker_helper_builder_runtime_t|dir|rmdir|(allow docker_helper_buildkitd_t docker_helper_builder_runtime_t (dir (rmdir)))
C-27|docker_helper_buildkitd_t|docker_helper_builder_runc_dir_t|dir|read|(allow docker_helper_buildkitd_t docker_helper_builder_runc_dir_t (dir (read)))
C-28|docker_helper_buildkitd_t|docker_helper_builder_runc_dir_t|dir|open|(allow docker_helper_buildkitd_t docker_helper_builder_runc_dir_t (dir (open)))
C-29|docker_helper_buildkitd_t|docker_helper_builder_runc_dir_t|dir|rmdir|(allow docker_helper_buildkitd_t docker_helper_builder_runc_dir_t (dir (rmdir)))
C-30|docker_helper_buildkitd_t|docker_helper_builder_runc_dir_t|dir|remove_name|(allow docker_helper_buildkitd_t docker_helper_builder_runc_dir_t (dir (remove_name)))
P19C_CAND
  : > "$STATE_DIR/p19c-prefix-ids.txt"
  local x
  for x in "${P19C_PREFIX_IDS[@]}"; do printf '%s\n' "$x" >> "$STATE_DIR/p19c-prefix-ids.txt"; done
}

p19c_verify_files() {
  p19c_write_files
  [ "$(sha256sum "$STATE_DIR/p19c-base.cil" | awk '{print $1}')" = "$P19C_BASE_SHA" ] \
    || fail "P19c base CIL identity drift (auth inventory)"
  [ "$(sha256sum "$STATE_DIR/p19c-candidates.tsv" | awk '{print $1}')" = "$P19C_INVENTORY_SHA" ] \
    || fail "P19c normalized candidate inventory identity drift (auth inventory)"
}

p19c_row_module() {
  printf '%s_%s\n' "$M19A_ROW_PREFIX" "$(printf '%s' "$1" | tr '[:upper:]-' '[:lower:]_')"
}
p19c_row_cil() {
  awk -F'|' -v id="$1" '$1==id{print $6}' "$STATE_DIR/p19c-candidates.tsv"
}
p19c_row_field() { # id n(2..5)
  awk -F'|' -v id="$1" -v n="$2" '$1==id{print $n}' "$STATE_DIR/p19c-candidates.tsv"
}
p19c_load_row() { # id (individual withdrawal reinstall transition)
  local id="$1" m cil
  m="$(p19c_row_module "$id")"
  cil="$(p19c_row_cil "$id")"
  [ -n "$cil" ] || conflict "candidate row not in normalized inventory: $id"
  if p18_module_listed "$m"; then unload_verified "$m"; fi
  write_cil_module "$m" "$cil"
}
p19c_unload_row() {
  local m; m="$(p19c_row_module "$1")"
  if p18_module_listed "$m"; then unload_verified "$m"; fi
}
p19c_unload_p19c() {
  local m mods=()
  while IFS= read -r m; do
    [ -n "$m" ] && mods+=("$m")
  done < <(semodule -l 2>/dev/null | awk '$1 ~ /^docker_helper_diag_f12p19c_/ {print $1}' | LC_ALL=C sort -u)
  p19c_batch_remove_modules "p19c-composition-batch-remove" "${mods[@]}"
}

p19c_release_dontaudit() {
  local tag="$1"
  semodule -DB > "$EVIDENCE_DIR/$tag-semodule-DB.log" 2>&1 \
    || { tail -4 "$EVIDENCE_DIR/$tag-semodule-DB.log"; fail "$tag: semodule -DB failed"; }
  [ "$(getenforce 2>/dev/null || true)" = Enforcing ] \
    || fail "$tag: semodule -DB did not preserve Enforcing"
  printf 'released\n' > "$P19C_DONTAUDIT_FLAG"
}
p19c_restore_dontaudit() {
  local tag="$1"
  if [ -f "$P19C_DONTAUDIT_FLAG" ]; then
    semodule -B > "$EVIDENCE_DIR/$tag-semodule-B.log" 2>&1 \
      || { tail -4 "$EVIDENCE_DIR/$tag-semodule-B.log"; fail "$tag: semodule -B failed"; }
    rm -f "$P19C_DONTAUDIT_FLAG"
  else
    printf 'skipped=no-dontaudit-release-pending\n' > "$EVIDENCE_DIR/$tag-semodule-B.log"
  fi
  [ "$(getenforce 2>/dev/null || true)" = Enforcing ] \
    || fail "$tag: semodule -B did not preserve Enforcing"
}
p19c_force_cleanup() {
  set +e
  if command -v zypper >/dev/null 2>&1 && zypper --non-interactive lr 2>/dev/null | grep -q "$P19C_REF_REPO_ID"; then
    zypper --non-interactive rr "$P19C_REF_REPO_ID" >/dev/null 2>&1 || true
  fi
  p18_stop_pollers 2>/dev/null || true
  p18_http_stop_all 2>/dev/null || true
  semodule -B >/dev/null 2>&1 || true
  rm -f "$P19C_DONTAUDIT_FLAG"
  p19c_unload_p19c
  unload_all_diag 2>/dev/null || true
  if ! semodule -l 2>/dev/null | grep -aq "^$CONSTRAINT_MODULE"; then
    semodule -X 400 -i "$CONSTRAINT_CIL" >/dev/null 2>&1 || true
  fi
  set -e
}
p19c_cleanup_trap() {
  r7_boundary cleanup-start
  if [ -n "${EVIDENCE_DIR:-}" ] && [ -d "${EVIDENCE_DIR:-}" ]; then
    { echo "trace-cleanup:"; semodule -l 2>/dev/null | sort; } > "$EVIDENCE_DIR/trace-cleanup-store.txt" 2>&1 || true
  fi
  p19c_force_cleanup
  r7_boundary cleanup-end
}
p19c_normalize() { # tag
  local tag="$1" base sha mods
  p18_stop_pollers 2>/dev/null || true
  p18_http_stop_all 2>/dev/null || true
  p19c_restore_dontaudit "$tag"
  p19c_unload_p19c
  unload_all_diag
  base="$(cat "$STATE_DIR/policy-sha-base" 2>/dev/null || true)"
  sha="$(policy_sha)"
  [ -n "$base" ] || fail "$tag: p0 base policy sha missing"
  [ "$sha" = "$base" ] || conflict "$tag: normalized loaded policy sha $sha != p0 base $base"
  [ -z "$(diag_modules_present)" ] || conflict "$tag: diagnostic residue after normalization: $(diag_modules_present | tr '\n' ' ')"
  semodule -l 2>/dev/null | grep -aq '^docker_helper$' || conflict "$tag: product module missing"
  semodule -l 2>/dev/null | grep -aq "^$CONSTRAINT_MODULE" || conflict "$tag: FIFO constraint module missing"
  mods="$(semodule -l 2>/dev/null | grep -acE '^docker_helper$|^docker-helper-fifo-rw-constraint$' || true)"
  [ "$mods" = 2 ] || conflict "$tag: expected two product modules, found $mods"
  { seinfo --constrain fifo_file "$POLICYPATH" 2>/dev/null || true; } | sed 's/^[[:space:]]*//' \
    | { grep -Fx "$CONSTRAINT_STATEMENT" || true; } | grep -aq . \
    || conflict "$tag: canonical FIFO constraint missing after normalization"
  [ "$(getenforce 2>/dev/null || true)" = Enforcing ] || conflict "$tag: not Enforcing after normalization"
}

p19c_build_arm() {
  if [ "$P19C_STAGE_ACTIVE" = 1 ] && [ "$P19C_RESTORING" != 1 ]; then
    p19c_stage_check_deadline "before-build-arm-$1"
  fi
  r7_boundary build-arm-start "arm=$1 fixture=${2:-none}"
  local ARM="$1" FIXTURE="${2:-none}"
  local ctx="$WS/ctx-$ARM" STAMP OUT RC start IMAGE_TAG RT
  STAMP="$(date +%s%N)"
  start="$(date +%s)"
  date +%s > "$EVIDENCE_DIR/$ARM.t0"
  write_fixture "$ctx" "$FIXTURE" "$STAMP" "$ARM"
  IMAGE_TAG="f12p19c-${ARM,,}-${STAMP}:1"
  printf '%s\n' "$IMAGE_TAG" > "$EVIDENCE_DIR/$ARM.image"
  chown -R "$PRINCIPAL:$PRINCIPAL" "$WS"
  p19c_config_poller_start "$EVIDENCE_DIR/$ARM-config-sampler.txt"
  local build_timeout="${R7_F12P19C_BUILD_TIMEOUT_SECONDS:-180}"
  set +e
  OUT="$(timeout --signal=TERM --kill-after=10 "${build_timeout}s" \
    docker-helper build "$ctx" --dockerfile Dockerfile --image "$IMAGE_TAG" 2>&1)"
  RC=$?
  if [ "$RC" != 0 ] && printf '%s\n' "$OUT" | grep -aq 'failed to resolve source metadata for docker.io/'; then
    for RT in 1 2; do
      sleep $((RT * 15)) || true
      OUT="$(docker-helper build "$ctx" --dockerfile Dockerfile --image "$IMAGE_TAG" 2>&1)"
      RC=$?
      [ "$RC" = 0 ] && break
    done
  fi
  set -e
  p19c_config_poller_stop
  date +%s > "$EVIDENCE_DIR/$ARM.tend"
  printf 'rc=%d\n' "$RC" > "$EVIDENCE_DIR/$ARM.rc"
  printf '%s\n' "$OUT" > "$EVIDENCE_DIR/$ARM.raw"
  if [ "$RC" != 0 ]; then
    { journalctl -n 180 -u "$BUILDER_UNIT" --no-pager 2>/dev/null | tail -80; } \
      | sed -e 's/dht_[A-Za-z0-9]*/[REDACTED]/g' > "$EVIDENCE_DIR/$ARM-builder-journal.txt" || true
    { journalctl -n 100 -u "$MAIN_UNIT" --no-pager 2>/dev/null | tail -50; } \
      | sed -e 's/dht_[A-Za-z0-9]*/[REDACTED]/g' > "$EVIDENCE_DIR/$ARM-daemon-journal.txt" || true
    { dmesg 2>/dev/null | grep -aiE 'avc|denied' | tail -80; } \
      | sed -e 's/dht_[A-Za-z0-9]*/[REDACTED]/g' > "$EVIDENCE_DIR/$ARM-kernel-ring.txt" || true
  fi
  extract_since /var/log/audit/audit.log "$((start - 2))" "$EVIDENCE_DIR/$ARM-audit-window.txt"
  if [ ! -s "$EVIDENCE_DIR/$ARM-audit-window.txt" ] && [ -s "$EVIDENCE_DIR/$ARM-kernel-ring.txt" ]; then
    cp "$EVIDENCE_DIR/$ARM-kernel-ring.txt" "$EVIDENCE_DIR/$ARM-audit-window.txt"
  fi
  { echo "== $ARM BUILD rc=$RC =="; cat "$EVIDENCE_DIR/$ARM.raw" 2>/dev/null || true; } > "$EVIDENCE_DIR/$ARM.log"
  r7_boundary build-arm-end "arm=$1 rc=${RC:-unknown}"
}

p19c_config_poller_start() {
  local out="$1"
  if p18_poller_alive "${P19C_CONFIG_PID:-}"; then return 0; fi
  {
    local end=$((SECONDS + 900)) n=0 pids=() pid st st2 cmd exe ts cfg cfg_seen key
    local -A seen_cfg=() seen_proc=()
    while [ "$SECONDS" -lt "$end" ]; do
      n=$((n+1))
      p18_now_hms ts
      for cfg in "$BUILDER_STATE_ROOT"/ops/*/buildkitd.toml; do
        [ -f "$cfg" ] || continue
        [ -z "${seen_cfg[$cfg]:-}" ] || continue
        local parent="${cfg%/*}"
        local pctx ctx mode uid gid puid pgid links sha bytes
        pctx="$(stat -c '%C' "$parent" 2>/dev/null || true)"
        ctx="$(stat -c '%C' "$cfg" 2>/dev/null || true)"
        mode="$(stat -c '%a' "$cfg" 2>/dev/null || true)"
        uid="$(stat -c '%u' "$cfg" 2>/dev/null || true)"
        gid="$(stat -c '%g' "$cfg" 2>/dev/null || true)"
        puid="$(stat -c '%u' "$parent" 2>/dev/null || true)"
        pgid="$(stat -c '%g' "$parent" 2>/dev/null || true)"
        links="$(stat -c '%h' "$cfg" 2>/dev/null || true)"
        sha="$(sha256sum "$cfg" 2>/dev/null | awk '{print $1}' || true)"
        bytes="$(od -An -tx1 "$cfg" 2>/dev/null | tr -d ' \n' || true)"
        printf 'scan=%s t=%s config=%s sha=%s bytes_hex=%s mode=%s uid=%s gid=%s parent_uid=%s parent_gid=%s links=%s context=%s parent_context=%s\n' \
          "$n" "$ts" "$cfg" "$sha" "$bytes" "$mode" "$uid" "$gid" "$puid" "$pgid" "$links" "$ctx" "$pctx"
        [ "$sha" = "${P19C_CONFIG_SHA:-}" ] && seen_cfg[$cfg]=1
      done
      p18_collect_candidate_pids pids
      for pid in "${pids[@]}"; do
        p18_proc_starttime_var "$pid" st || continue
        p18_read_proc_cmdline "$P18_PROC_ROOT/$pid/cmdline" cmd 1
        case "$cmd" in
          *rootlesskit*|*buildkitd*) ;;
          *) continue ;;
        esac
        exe="$(readlink "$P18_PROC_ROOT/$pid/exe" 2>/dev/null || true)"
        p18_proc_starttime_var "$pid" st2 || continue
        [ "$st" = "$st2" ] || continue
        key="${pid}:${st}:${exe}:${cmd}"
        [ -z "${seen_proc[$key]:-}" ] || continue
        seen_proc[$key]=1
        printf 'scan=%s t=%s pid=%s exe=%s cmd=%s starttime=%s\n' "$n" "$ts" "$pid" "$exe" "$cmd" "$st"
      done
      sleep 0.1
    done
  } > "$out" 2>/dev/null &
  P19C_CONFIG_PID=$!
  p18_poller_registry_add "$P19C_CONFIG_PID"
}

p19c_config_poller_stop() {
  if [ -n "${P19C_CONFIG_PID:-}" ]; then
    p18_poller_stop_pid "$P19C_CONFIG_PID"
    P19C_CONFIG_PID=''
  fi
}

p19c_config_poller_selftest() {
  local tmp i cfg line rc=0
  tmp="$(mktemp -d /tmp/r7-p19c-config-selftest.XXXXXX)"
  mkdir -p "$tmp/ev" "$tmp/st" "$tmp/builder/ops/op_selftest" "$tmp/proc" "$tmp/cgroup"
  : > "$tmp/cgroup/cgroup.procs"
  printf '[history]\nmaxEntries = 0\n' > "$tmp/builder/ops/op_selftest/buildkitd.toml"
  chmod 0600 "$tmp/builder/ops/op_selftest/buildkitd.toml"
  BUILDER_STATE_ROOT="$tmp/builder"
  EVIDENCE_DIR="$tmp/ev"
  STATE_DIR="$tmp/st"
  P18_PROC_ROOT="$tmp/proc"
  P18_BUILDER_CGROUP_ROOT="$tmp/cgroup"
  p19c_config_poller_start "$tmp/ev/config-sampler.txt"
  for ((i=0; i<100; i++)); do
    grep -q 'config=.*sha=ba70cbb1968fd0f825c3d4901958e79f4e82bbdfbed61e7d74c3909f3b0aaa89' "$tmp/ev/config-sampler.txt" 2>/dev/null && break
    sleep 0.05
  done
  grep -q 'mode=600' "$tmp/ev/config-sampler.txt" 2>/dev/null || rc=1
  grep -q 'context=docker_helper_builder_state_t:\|parent_context=' "$tmp/ev/config-sampler.txt" 2>/dev/null || true
  p18_poller_stop_pid "$P19C_CONFIG_PID"
  P19C_CONFIG_PID=''
  p18_stop_pollers
  rm -rf "$tmp"
  if [ "$rc" = 0 ]; then
    printf 'P19C-CONFIG-POLLER-SELFTEST=PASS\n'
  else
    printf 'P19C-CONFIG-POLLER-SELFTEST=FAIL\n' >&2
    exit 1
  fi
}

p19c_capture_allow() { # tag
  local tag="$1" t
  semodule -l 2>/dev/null | sort > "$EVIDENCE_DIR/$tag-modules.txt"
  { p18_se_query "$POLICYPATH"; } | LC_ALL=C sort > "$EVIDENCE_DIR/$tag-loaded-allow.txt"
  for t in docker_helper_buildkitd_t docker_helper_builder_workload_t docker_helper_builder_snaproot_t docker_helper_builder_snap_t docker_helper_builder_t init_t; do
    { seinfo -x -t "$t" "$POLICYPATH" 2>/dev/null || true; } | LC_ALL=C sort > "$EVIDENCE_DIR/$tag-attrs-$t.txt"
  done
  { seinfo -a mcs_constrained_type -x "$POLICYPATH" 2>/dev/null || true; } \
    | sed 's/^[[:space:]]*//' | { grep -aE '_t$' || true; } | sort > "$EVIDENCE_DIR/$tag-mcs-members.txt"
}

p19c_first_boundary() { # arm -> prints candidate id or nothing
  local arm="$1"
  local out="$EVIDENCE_DIR/$arm-candidate-matches.tsv"
  python3 - "$EVIDENCE_DIR/$arm-audit-window.txt" "$EVIDENCE_DIR/$arm.raw" "$STATE_DIR/p19c-candidates.tsv" "$STATE_DIR/p19c-prefix-ids.txt" "$EVIDENCE_DIR/p19c-loaded-rows.txt" "$out" <<'P19CPY'
import re, sys
audit, rawfile, candfile, prefixfile, loadedfile, out = sys.argv[1:7]
cand = {}
for line in open(candfile):
    parts = line.rstrip('\n').split('|', 5)
    if len(parts) != 6: continue
    cid, subj, tgt, cls, perm, cil = parts
    cand[(subj, tgt, cls, perm)] = (cid, cil)
prefix = set(x.strip() for x in open(prefixfile) if x.strip())
loaded = set(x.strip() for x in open(loadedfile) if x.strip()) if __import__('os').path.exists(loadedfile) and open(loadedfile).read().strip() else set()
rows = []
order = 0
try:
    fh = open(audit, errors='replace')
except Exception:
    fh = []
for line in fh:
    order += 1
    if 'avc:  denied' not in line: continue
    sm = re.search(r'scontext=([^ ]+)', line)
    tm = re.search(r'tcontext=([^ ]+)', line)
    cm = re.search(r'tclass=([^ ]+)', line)
    dm = re.search(r'denied\s+\{([^}]*)\}', line)
    if not (sm and tm and cm and dm): continue
    try:
        st = sm.group(1).split(':')[2]
        tt = tm.group(1).split(':')[2]
    except Exception:
        continue
    ts = 0.0
    am = re.search(r'msg=audit\(([0-9]+\.[0-9]+):', line)
    if am:
        try: ts = float(am.group(1))
        except Exception: ts = 0.0
    target = 'self' if st == tt else tt
    for perm in dm.group(1).split():
        hit = cand.get((st, target, cm.group(1), perm))
        if hit:
            cid, cil = hit
            if cid in prefix:
                rows.append((ts, order, cid, 'prefix-already-effective', line.rstrip('\n')))
            elif cid not in loaded:
                rows.append((ts, order, cid, 'unresolved-candidate', line.rstrip('\n')))
with open(out, 'w') as fh:
    for r in sorted(rows):
        fh.write('%s\t%s\t%s\t%s\n' % (r[2], r[3], r[0], r[4]))
available = [r for r in sorted(rows) if r[3] == 'unresolved-candidate']
if not available:
    sys.exit(0)
try:
    raw = open(rawfile, errors='replace').read().lower()
except Exception:
    raw = ''
order = []
if 'attr/keycreate' in raw or 'keycreate' in raw and 'permission denied' in raw:
    order = ['A-02']
elif 'attr/exec' in raw or 'exec /bin/sh' in raw or 'exec: "/bin/sh": permission denied' in raw:
    order = ['A-03']
elif 'attr/fscreate' in raw:
    order = ['A-01']
elif 'setgroups' in raw:
    order = ['B-02']
elif 'capset' in raw or 'apply caps' in raw or 'apply capabilit' in raw:
    order = ['B-03']
elif 'exec.fifo' in raw or 'exec fifo' in raw:
    order = ['C-22', 'C-21', 'C-23', 'C-24']
elif 'remove container state dir' in raw or 'unable to destroy container' in raw:
    order = ['C-27', 'C-29', 'C-28', 'C-26']
elif 'capbset' in raw or 'bounding' in raw:
    order = ['B-01']
elif ('ms_remount' in raw or 'remount' in raw) or ('read-only' in raw and 'mount' in raw):
    order = ['C-08']
elif 'ms_bind' in raw or 'mount src=' in raw:
    order = ['C-06']
for cid in order:
    for r in available:
        if r[2] == cid:
            print(cid); sys.exit(0)
for r in available:
    for tok in re.findall(r'path="([^"]+)"', r[4]):
        if tok.startswith('/') and len(tok) > 1 and tok.lower() in raw:
            print(r[2]); sys.exit(0)
if len(available) == 1:
    print(available[0][2])
P19CPY
}

p19c_rebuild_composition() { # rows-file (may be empty) -> batch composition boundary
  local rows="$1" id m cil files=()
  p19c_unload_p19c
  files+=("$(write_cil_file_only "$M19A_BASE" "$(cat "$STATE_DIR/p19c-base.cil")")")
  while IFS= read -r id; do
    [ -n "$id" ] || continue
    m="$(p19c_row_module "$id")"
    cil="$(p19c_row_cil "$id")"
    [ -n "$cil" ] || conflict "candidate row not in normalized inventory: $id"
    files+=("$(write_cil_file_only "$m" "$cil")")
  done < "$rows"
  p19c_batch_load_files "p19c-composition-batch-load" "${files[@]}"
}

P19C_CONFIG_SHA='ba70cbb1968fd0f825c3d4901958e79f4e82bbdfbed61e7d74c3909f3b0aaa89'
P19C_CONFIG_HEX='5b686973746f72795d0a6d6178456e7472696573203d20300a'
P19C_PROMOTION_IDS=(A-02 A-03 B-01 B-02 B-03 C-06 C-08 C-09 C-10 C-13 C-15 C-17 C-19 C-20 C-21 C-22 C-23 C-24 C-27 C-28 C-29)
P19C_W_FIRST10_IDS=(A-02 A-03 B-01 B-02 B-03 C-06 C-08 C-09 C-10 C-13)
P19C_W_REMAINING_IDS=(C-15 C-17 C-19 C-20 C-21 C-22 C-23 C-24 C-27 C-28 C-29)
P19C_OMITTED_IDS=(A-01 C-01 C-02 C-03 C-04 C-05 C-14 C-16 C-18 C-26)

p19c_write_lists() {
  mkdir -p "$STATE_DIR"
  printf '%s\n' "${P19C_PROMOTION_IDS[@]}" > "$STATE_DIR/p19c-promotion-candidates.txt"
  printf '%s\n' "${P19C_OMITTED_IDS[@]}" > "$STATE_DIR/p19c-omitted-ids.txt"
}


p19c_install_candidate() { # label rpm sha
  local label="$1" rpm="$2" want="$3" got bin_sha init_out
  [ -f "$rpm" ] || conflict "$label candidate RPM missing: $rpm"
  got="$(sha256sum "$rpm" | awk '{print $1}')"
  [ "$got" = "$want" ] || conflict "$label candidate RPM sha mismatch: got=$got want=$want"
  systemctl stop "$MAIN_UNIT" "$BUILDER_UNIT" 2>/dev/null || true
  if rpm -q docker-helper >/dev/null 2>&1; then
    rpm -Uvh --replacepkgs --oldpackage "$rpm" > "$EVIDENCE_DIR/p19c-install-$label.log" 2>&1 \
      || { tail -20 "$EVIDENCE_DIR/p19c-install-$label.log"; fail "$label candidate RPM install failed"; }
  else
    zypper --non-interactive install -y --allow-unsigned-rpm "$rpm" > "$EVIDENCE_DIR/p19c-install-$label.log" 2>&1 \
      || { tail -20 "$EVIDENCE_DIR/p19c-install-$label.log"; fail "$label candidate provisioning install failed"; }
  fi
  if [ ! -d /var/lib/docker-helper ]; then
    init_out="$STATE_DIR/init-$label.out"
    /usr/bin/docker-helper init --allowed-root "$PRINCIPAL_HOME" > "$init_out" 2>&1 \
      || { sed -e 's/dht_[A-Za-z0-9]*/[REDACTED]/g' "$init_out" | tail -8; rm -f "$init_out"; \
           fail "$label first-install host initialization failed"; }
    rm -f "$init_out"
    printf 'init=success (admin token withheld from the evidence set)\n' > "$EVIDENCE_DIR/p19c-init-$label.txt"
  fi
  systemctl daemon-reload 2>/dev/null || true
  p19c_record_state_root "$label-before-activation"
  p19c_reset_state_root_acl
  p19c_record_state_root "$label-after-acl-reset"
  systemctl reset-failed "$MAIN_UNIT" "$BUILDER_UNIT" 2>/dev/null || true
  local svc_rc=0
  systemctl start "$MAIN_UNIT" > "$EVIDENCE_DIR/p19c-start-main-$label.log" 2>&1 || svc_rc=1
  systemctl start "$BUILDER_UNIT" > "$EVIDENCE_DIR/p19c-start-builder-$label.log" 2>&1 || svc_rc=1
  if [ "$svc_rc" != 0 ]     || [ "$(systemctl is-active "$MAIN_UNIT" 2>/dev/null || true)" != active ]     || [ "$(systemctl is-active "$BUILDER_UNIT" 2>/dev/null || true)" != active ]; then
    { systemctl status "$MAIN_UNIT" "$BUILDER_UNIT" --no-pager 2>&1 || true; } > "$EVIDENCE_DIR/p19c-service-failure-$label.log"
    { journalctl -u "$MAIN_UNIT" -u "$BUILDER_UNIT" -n 300 --no-pager 2>&1 || true; } | sed -e 's/dht_[A-Za-z0-9]*/[REDACTED]/g' >> "$EVIDENCE_DIR/p19c-service-failure-$label.log"
    tail -80 "$EVIDENCE_DIR/p19c-service-failure-$label.log"
    fail "$label candidate service activation failed"
  fi
  bin_sha="$(sha256sum /usr/bin/docker-helper 2>/dev/null | awk '{print $1}')"
  [ -n "$bin_sha" ] || fail "$label installed binary missing"
  printf '%s\n' "$bin_sha" > "$EVIDENCE_DIR/p19c-installed-binary-$label.sha256"
  printf '%s\n' "$(rpm -q docker-helper 2>/dev/null || true)" > "$EVIDENCE_DIR/p19c-installed-package-$label.txt"
  [ "$(sha256sum "$SHIP_PP" | awk '{print $1}')" = "$F12P19C_EXPECTED_PP_SHA256" ] \
    || conflict "$label installed docker_helper.pp does not match the dispatch digest"
  [ "$(getenforce 2>/dev/null || true)" = Enforcing ] || fail "$label install did not preserve Enforcing"
  semodule -l 2>/dev/null | grep -aq '^docker_helper$' || conflict "$label product module missing after install"
  semodule -l 2>/dev/null | grep -aq "^$CONSTRAINT_MODULE" || conflict "$label FIFO constraint module missing after install"
  unset DOCKER_HELPER_SESSION_TOKEN || true
  ensure_session
}

p19c_record_state_root() { # tag
  local tag="$1"
  local state_path='/var/lib/'docker-helper
  {
    ls -ldZ "$state_path" 2>&1 || true
    stat -c 'mode=%a uid=%u gid=%g links=%h context=%C path=%n' "$state_path" 2>&1 || true
  } > "$EVIDENCE_DIR/p19c-state-root-$tag.txt"
  python3 - "$state_path" "$EVIDENCE_DIR/p19c-state-root-$tag-acl.txt" <<'P19CACL'
import os, sys
p, out = sys.argv[1:3]
try:
    raw = os.getxattr(p, 'system.posix_acl_access')
    data = raw.hex()
except OSError as e:
    data = 'absent:%s' % e.errno
with open(out, 'w') as fh:
    fh.write('path=%s\nposix_acl_access=%s\n' % (p, data))
P19CACL
}

p19c_reset_state_root_acl() {
  local state_path='/var/lib/'docker-helper
  python3 - "$state_path" <<'P19CACLR'
import os, sys
p = sys.argv[1]
try:
    os.removexattr(p, 'system.posix_acl_access')
except OSError:
    pass
P19CACLR
  chmod 0700 "$state_path" 2>/dev/null || true
}

p19c_global_config_snapshot() {
  local tag="$1" p
  {
    for p in /etc/buildkit/buildkitd.toml "$PRINCIPAL_HOME/.config/buildkit/buildkitd.toml"; do
      if [ -e "$p" ]; then printf '%s sha=%s\n' "$p" "$(sha256sum "$p" 2>/dev/null | awk '{print $1}')"; else printf '%s absent\n' "$p"; fi
    done
  } > "$EVIDENCE_DIR/$tag-global-buildkit-config.txt"
}

p19c_verify_config_arm() {
  local arm="$1"
  local file="$EVIDENCE_DIR/$arm-config-sampler.txt"
  local out="$EVIDENCE_DIR/$arm-config-verification.txt"
  [ -s "$file" ] || conflict "$arm: config sampler is missing or empty"
  if ! python3 - "$file" "$BUILDER_STATE_ROOT" "$P19C_CONFIG_SHA" "$P19C_CONFIG_HEX" > "$out" <<'P19CCFG'
import os, re, sys
path, root, want_sha, want_hex = sys.argv[1:5]
pat = re.compile(re.escape(root) + r'/ops/[^/]+/buildkitd\.toml$')
ctxpat = re.compile(r'docker_helper_builder_state_t:s0:c[0-9]+$')
configs = []
procs = []
for line in open(path, errors='replace'):
    if not line.startswith('scan='): continue
    if ' config=' in line:
        d = {m.group(1): m.group(2) for m in re.finditer(r'(scan|t|config|sha|bytes_hex|mode|uid|gid|parent_uid|parent_gid|links|context|parent_context)=([^ \n]+)', line)}
        if 'config' in d: configs.append(d)
    elif ' pid=' in line and ' cmd=' in line:
        m = re.search(r'pid=([^ ]+).*?cmd=(.*)$', line.rstrip('\n'))
        if m:
            toks = [t for t in m.group(2).split() if t.startswith('--config')]
            if toks: procs.append((m.group(1), toks, m.group(2)))
errors = []
for d in configs:
    p = d.get('config', '')
    if not pat.match(p): errors.append('noncanonical config path: %r' % p)
    if d.get('sha') != want_sha: errors.append('config sha mismatch: %s' % d.get('sha'))
    if d.get('bytes_hex') != want_hex: errors.append('config bytes mismatch: %s' % d.get('bytes_hex'))
    if d.get('mode') != '600': errors.append('config mode mismatch: %s' % d.get('mode'))
    if d.get('links') != '1': errors.append('config links mismatch: %s' % d.get('links'))
    if d.get('uid') != d.get('parent_uid') or d.get('gid') != d.get('parent_gid'):
        errors.append('config owner does not match parent dir: %s:%s vs %s:%s' % (d.get('uid'), d.get('gid'), d.get('parent_uid'), d.get('parent_gid')))
    if d.get('context') != d.get('parent_context'):
        errors.append('config context does not match parent dir: %s vs %s' % (d.get('context'), d.get('parent_context')))
    if not ctxpat.search(d.get('context', '')):
        errors.append('config context is not the per-op state type/category: %s' % d.get('context'))
paths = set(d.get('config', '') for d in configs)
if not configs: errors.append('no per-operation config observed during build')
if not procs: errors.append('no canonical --config argv observed during build')
for pid, toks, cmd in procs:
    if len(toks) != 1:
        errors.append('pid %s has %d config arguments: %r' % (pid, len(toks), toks))
    for t in toks:
        if not t.startswith('--config='):
            errors.append('noncanonical config argument: %r' % t); continue
        p = t.split('=', 1)[1]
        if not pat.match(p): errors.append('noncanonical argv config path: %r' % p)
        if p not in paths: errors.append('argv config path not observed on disk: %r' % p)
if errors:
    for e in errors: print('ERROR ' + e)
    sys.exit(1)
first = sorted(configs, key=lambda d: int(d.get('scan', '0')))[0]
print('config_observed_count=%d' % len(configs))
print('config_path=%s' % first.get('config'))
print('config_sha256=%s' % first.get('sha'))
print('config_bytes_exact=yes')
print('config_mode=%s' % first.get('mode'))
print('config_owner_matches_parent=yes')
print('config_links=%s' % first.get('links'))
print('config_context=%s' % first.get('context'))
print('config_parent_context=%s' % first.get('parent_context'))
print('config_context_matches_parent=yes')
print('argv_process_count=%d' % len(procs))
print('argv_config_exact=yes')
P19CCFG
  then
    cat "$out" 2>/dev/null || true
    conflict "$arm: per-operation BuildKit configuration verification failed"
  fi
}

p19c_verify_no_config_arm() {
  local arm="$1"
  local file="$EVIDENCE_DIR/$arm-config-sampler.txt"
  local out="$EVIDENCE_DIR/$arm-config-verification.txt"
  [ -s "$file" ] || conflict "$arm: config sampler is missing or empty"
  if ! python3 - "$file" > "$out" <<'P19CNOCFG'
import re, sys
configs = 0; argv = 0
for line in open(sys.argv[1], errors='replace'):
    if not line.startswith('scan='): continue
    if ' config=' in line: configs += 1
    if ' cmd=' in line:
        m = re.search(r'cmd=(.*)$', line.rstrip('\n'))
        if m:
            for t in m.group(1).split():
                if t.startswith('--config'): argv += 1
if configs or argv:
    print('ERROR unexpected config observations=%d argv=%d' % (configs, argv))
    sys.exit(1)
print('config_observed_count=0')
print('argv_config_count=0')
print('negative_control_no_config=yes')
P19CNOCFG
  then
    cat "$out" 2>/dev/null || true
    conflict "$arm: historical candidate unexpectedly produced a config or --config argv"
  fi
}

p19c_assert_cleanup() {
  local tag="$1" residue ops_empty
  p18_wait_ops_converge || true
  residue="$(find "$BUILDER_STATE_ROOT" -name buildkitd.toml -print 2>/dev/null | head -20)"
  [ -z "$residue" ] || conflict "$tag: BuildKit config residue: $residue"
  expect_eq "$tag.config-residue" 0 "$(find "$BUILDER_STATE_ROOT" -name buildkitd.toml -print 2>/dev/null | wc -l)"
  ops_empty="$([ -z "$(ls -A "$BUILDER_STATE_ROOT/ops" 2>/dev/null || true)" ] && echo empty || echo nonempty)"
  expect_eq "$tag.operation-tree-empty" empty "$ops_empty"
  [ "$ops_empty" = empty ] || conflict "$tag: operation tree did not converge: $(ls -A "$BUILDER_STATE_ROOT/ops" 2>/dev/null || true)"
}

p19c_scan_procstat() {
  local arm="$1"
  local out="$EVIDENCE_DIR/$arm-procstat-classification.txt"
  local raw="$EVIDENCE_DIR/$arm.raw"
  local win="$EVIDENCE_DIR/$arm-audit-window.txt"
  local rc
  rc="$(arm_rc "$arm")"
  python3 - "$win" "$raw" "$rc" "$arm" "$out" <<'P19CPROC'
import re, sys
win, rawf, rc, arm, out = sys.argv[1:6]
lines = []
try:
    for line in open(win, errors='replace'):
        if 'avc:  denied' not in line: continue
        if 'scontext=' not in line or 'docker_helper_buildkitd_t:' not in line: continue
        if 'tcontext=' not in line or 'proc_t:' not in line: continue
        if 'tclass=file' not in line: continue
        if 'name="stat"' not in line or 'dev="proc"' not in line: continue
        lines.append(line.rstrip('\n'))
except Exception:
    pass
read = sum(1 for l in lines if re.search(r'denied\s+\{[^}]*\bread\b', l))
openp = sum(1 for l in lines if re.search(r'denied\s+\{[^}]*\bopen\b', l))
try:
    raw = open(rawf, errors='replace').read()
except Exception:
    raw = ''
fatal = ('Internal: open /proc/stat: permission denied' in raw)
if rc == '0':
    decision = 'accepted-nonfatal-denied-probe' if (read or openp) else 'zero-attempt-observed'
elif fatal:
    decision = 'fatal-c11-reproduced'
else:
    decision = 'nonzero-other-failure'
with open(out, 'w') as fh:
    fh.write('arm=%s\n' % arm)
    fh.write('procstat_denied_read_avcs=%d\n' % read)
    fh.write('procstat_denied_open_avcs=%d\n' % openp)
    fh.write('build_rc=%s\n' % rc)
    fh.write('fatal_procstat_error=%s\n' % ('yes' if fatal else 'no'))
    fh.write('classification=%s\n' % decision)
    fh.write('read_succeeded=no (all matching records are avc: denied)\n' if (read or openp) else 'read_succeeded=no-attempt-observed\n')
    for l in lines:
        fh.write('AVC %s\n' % l)
P19CPROC
  ev "$arm.procstat-decision" "$(sed -n 's/^classification=//p' "$out" | head -1)"
}

p19c_verify_prospective() { # tag
  local tag="$1" id subj tgt cls perm n t
  p19c_validate_prospective_query_prereqs "$tag"
  while IFS= read -r id; do
    [ -n "$id" ] || continue
    subj="$(p19c_row_field "$id" 2)"; tgt="$(p19c_row_field "$id" 3)"; cls="$(p19c_row_field "$id" 4)"; perm="$(p19c_row_field "$id" 5)"
    [ "$tgt" = self ] && t="$subj" || t="$tgt"
    n="$(p18_se_row_count -s "$subj" -t "$t" -c "$cls" -p "$perm")"
    [ "$n" -ge 1 ] || conflict "$tag: promotion candidate $id has no effective loaded row"
    ev "$tag.candidate-$id-effective" "$n"
  done < "$STATE_DIR/p19c-promotion-candidates.txt"
  for id in "${P19C_PREFIX_IDS[@]}"; do
    subj="$(p19c_row_field "$id" 2)"; tgt="$(p19c_row_field "$id" 3)"; cls="$(p19c_row_field "$id" 4)"; perm="$(p19c_row_field "$id" 5)"
    [ "$tgt" = self ] && t="$subj" || t="$tgt"
    n="$(p18_se_row_count -s "$subj" -t "$t" -c "$cls" -p "$perm")"
    if [ "$n" = 0 ] && [ "$id" = C-07 ]; then
      n="$(p18_se_row_count -s domain -t proc_t -c dir -p getattr)"
    fi
    [ "$n" -ge 1 ] || conflict "$tag: already-effective prefix $id is not loaded"
    ev "$tag.prefix-$id-effective" "$n"
  done
  while IFS= read -r id; do
    [ -n "$id" ] || continue
    subj="$(p19c_row_field "$id" 2)"; tgt="$(p19c_row_field "$id" 3)"; cls="$(p19c_row_field "$id" 4)"; perm="$(p19c_row_field "$id" 5)"
    [ "$tgt" = self ] && t="$subj" || t="$tgt"
    n="$(p18_se_row_count -s "$subj" -t "$t" -c "$cls" -p "$perm")"
    [ "$n" = 0 ] || conflict "$tag: omitted row $id is present in the composition"
  done < "$STATE_DIR/p19c-omitted-ids.txt"
  expect_eq "$tag.proc-file-read" 0 "$(p18_se_row_count -s docker_helper_buildkitd_t -t proc_t -c file -p read)"
  expect_eq "$tag.proc-file-open" 0 "$(p18_se_row_count -s docker_helper_buildkitd_t -t proc_t -c file -p open)"
  expect_match "$tag.proc-file-getattr" "$(p18_se_row_count -s docker_helper_buildkitd_t -t proc_t -c file -p getattr)"
  expect_match "$tag.proc-file-mounton" "$(p18_se_row_count -s docker_helper_buildkitd_t -t proc_t -c file -p mounton)"
  expect_eq "$tag.proc-relabelfrom-zero" 0 "$(p18_se_row_count -s docker_helper_buildkitd_t -t proc_t -c file -p relabelfrom)"
  expect_eq "$tag.proc-relabelto-zero" 0 "$(p18_se_row_count -s docker_helper_buildkitd_t -t proc_t -c file -p relabelto)"
  expect_eq "$tag.proc-kcore-omitted-getattr" 0 "$(p18_se_row_count -s docker_helper_buildkitd_t -t proc_kcore_t -c file -p read)"
  expect_eq "$tag.sysctl-irq-omitted-remount" 0 "$(p18_se_row_count -s docker_helper_buildkitd_t -t sysctl_irq_t -c filesystem -p remount)"
  expect_eq "$tag.sysctl-omitted-remount" 0 "$(p18_se_row_count -s docker_helper_buildkitd_t -t sysctl_t -c filesystem -p remount)"
  expect_eq "$tag.sysctl-omitted-getattr" 0 "$(p18_se_row_count -s docker_helper_buildkitd_t -t sysctl_t -c file -p getattr)"
  expect_eq "$tag.daemon-kcore-getattr-unchanged" 0 "$(p18_se_row_count -s docker_helper_t -t proc_kcore_t -c file -p getattr)"
  expect_eq "$tag.buildkitd-state-execute-zero" 0 "$(p18_se_row_count -s docker_helper_buildkitd_t -t "$TRUSTED_T" -c file -p execute)"
  expect_eq "$tag.no-wlbs-observer" 0 "$(p18_se_row_count -s unconfined_t -t "$WL_DOMAIN")"
  expect_eq "$tag.diag-module-count" 22 "$(semodule -l 2>/dev/null | grep -ac '^docker_helper_diag_f12p19c_' || true)"
  ! semodule -l 2>/dev/null | grep -aq "^$M_CAP$" || conflict "$tag: M_CAP aggregate module loaded"
  ! semodule -l 2>/dev/null | grep -aq "^$CARRIER$" || conflict "$tag: carrier module loaded"
  ! semodule -l 2>/dev/null | grep -aq "^$M_WLOBS$" || conflict "$tag: WLOBS observer module loaded"
  p18_verify_net_inventory "$tag"
  p18_fs_policy_shape "$tag"
}

p19c_verify_failure_control() {
  local arm="$1"
  local raw="$EVIDENCE_DIR/$arm.raw"
  expect_eq "$arm.build-rc-nonzero" nonzero "$([ "$(arm_rc "$arm")" != 0 ] && echo nonzero || echo zero)"
  expect_match "$arm.failure-marker" "$(grep -aq 'F12P19C-FAIL-BEGIN' "$raw" && echo 1 || echo 0)"
  expect_eq "$arm.no-procstat-fatal" 0 "$(grep -aq 'open /proc/stat: permission denied' "$raw" && echo 1 || echo 0)"
  expect_eq "$arm.no-loaded-image" 0 "$(grep -aq '^Loaded image:' "$raw" && echo 1 || echo 0)"
  local img; img="$(cat "$EVIDENCE_DIR/$arm.image" 2>/dev/null || true)"
  if [ -n "$img" ]; then
    expect_eq "$arm.no-image-committed" absent "$(docker image inspect "$img" >/dev/null 2>&1 && echo present || echo absent)"
  fi
}

p19c_phase_a() {
  done_phase a && { say 'A: already complete'; return 0; }
  ledger_purge_phase a
  say 'A: accepted P18 positive control with the historical candidate'
  local base_rpm_sha base_bin
  if [ -f "$STATE_DIR/p19c-baseline-binary-sha256" ] && [ "$(sha256sum /usr/bin/docker-helper 2>/dev/null | awk '{print $1}')" = "$(cat "$STATE_DIR/p19c-baseline-binary-sha256")" ]; then
    ev a.baseline-already-provisioned yes
    unset DOCKER_HELPER_SESSION_TOKEN || true
    ensure_session
  else
    p19c_install_candidate baseline "$F12P19C_BASELINE_RPM" "$F12P19C_BASELINE_RPM_SHA256"
  fi
  base_rpm_sha="$(sha256sum "$F12P19C_BASELINE_RPM" | awk '{print $1}')"
  if [ "$P19C_QUALIFY" = 1 ]; then
    expect_eq 'a.reconstructed-baseline-rpm-dispatch' "$F12P19C_BASELINE_RPM_SHA256" "$base_rpm_sha"
    ev a.reconstructed-baseline-rpm-sha256 "$base_rpm_sha"
    ev a.historical-baseline-rpm-sha256 "$P18_RPM_SHA"
  else
    expect_eq 'a.baseline-rpm-reference' "$P18_RPM_SHA" "$base_rpm_sha"
  fi
  base_bin="$(cat "$EVIDENCE_DIR/p19c-installed-binary-baseline.sha256")"
  ev a.baseline-rpm-sha256 "$base_rpm_sha"
  ev a.baseline-binary-sha256 "$base_bin"
  p19c_verify_wrapper_identity a
  expect_eq 'a.baseline-wrapper-reference-match' yes "$([ "$(sha256sum "$WRAP" 2>/dev/null | awk '{print $1}')" = "$P18_WRAPPER_SHA" ] && echo yes || echo no)"
  ev a.new-candidate-rpm-sha256 "$(sha256sum "$RPM" | awk '{print $1}')"
  printf '%s\n' "$base_rpm_sha" > "$STATE_DIR/p19c-baseline-rpm-sha256"
  printf '%s\n' "$base_bin" > "$STATE_DIR/p19c-baseline-binary-sha256"
  p19c_normalize a
  p19c_verify_files
  p19c_write_lists
  load_accepted_r3_composition
  p18_load_full12
  local comp_sha; comp_sha="$(policy_sha)"
  ev a.composition-policy-sha "$comp_sha"
  printf '%s\n' "$comp_sha" > "$STATE_DIR/accepted-r3-policy-sha256"
  expect_eq 'a.composition-policy-sha' 'f1f9a28e3d5fa91f566602e791f700c75e9266ded2cb31c821ec7e7501e4b8a3' "$comp_sha"
  p19c_capture_allow a
  p18_verify_net_inventory a
  p19c_global_config_snapshot a-before
  p19c_build_arm a-canonical f12canon
  expect_eq 'a.canonical-build-rc' 0 "$(arm_rc a-canonical)"
  p19c_verify_no_config_arm a-canonical
  local img; img="$(cat "$EVIDENCE_DIR/a-canonical.image")"
  if p18_verify_canonical_image a-canonical "$img"; then ev a.image-verified yes; else ev a.image-verified no; fi
  expect_eq 'a.image-verified' yes "$(p18_ev_val a.image-verified)"
  expect_eq 'a.image-user' 65534:65534 "$(sed -n 's/^config-user=//p' "$EVIDENCE_DIR/a-canonical-img-verify.txt" | head -1 | cut -d' ' -f1)"
  p19c_assert_cleanup a
  mark a
  say 'A: complete'
}

p19c_phase_b() {
  done_phase b && { say 'B: already complete'; return 0; }
  ledger_purge_phase b
  say 'B: historical-candidate C-11 negative control under the exact prospective composition'
  local cur base_bin
  base_bin="$(cat "$EVIDENCE_DIR/p19c-installed-binary-baseline.sha256")"
  cur="$(sha256sum /usr/bin/docker-helper 2>/dev/null | awk '{print $1}')"
  [ "$cur" = "$base_bin" ] || p19c_install_candidate baseline "$F12P19C_BASELINE_RPM" "$F12P19C_BASELINE_RPM_SHA256"
  p19c_normalize b
  p19c_verify_files
  p19c_write_lists
  p19c_rebuild_composition "$STATE_DIR/p19c-promotion-candidates.txt"
  p19c_stage_verify_starting_composition 1b "$STATE_DIR/p19c-promotion-candidates.txt"
  p19c_capture_allow b-prospective
  p19c_verify_prospective b-prospective
  local sha; sha="$(policy_sha)"
  printf '%s\n' "$sha" > "$STATE_DIR/p19c-b-prospective-policy-sha"
  ev b.prospective-policy-sha "$sha"
  diff -u "$EVIDENCE_DIR/a-loaded-allow.txt" "$EVIDENCE_DIR/b-prospective-loaded-allow.txt" > "$EVIDENCE_DIR/b-vs-a-allow.diff" || true
  p19c_release_dontaudit b
  p19c_build_arm b-prospective f12canon
  local rc raw
  rc="$(arm_rc b-prospective)"; raw="$EVIDENCE_DIR/b-prospective.raw"
  expect_eq 'b.prospective-build-rc-nonzero' nonzero "$([ "$rc" != 0 ] && echo nonzero || echo zero)"
  [ "$rc" != 0 ] || conflict "b: historical candidate unexpectedly succeeded under the exact prospective composition"
  expect_match 'b.export-completed' "$(grep -aq '#6 DONE' "$raw" && echo 1 || echo 0)"
  expect_match 'b.c11-procstat-error' "$(grep -aq 'Internal: open /proc/stat: permission denied' "$raw" && echo 1 || echo 0)"
  expect_eq 'b.no-loaded-image' 0 "$(grep -aq '^Loaded image:' "$raw" && echo 1 || echo 0)"
  p19c_verify_no_config_arm b-prospective
  p19c_scan_procstat b-prospective
  local c11read; c11read="$(sed -n 's/^procstat_denied_read_avcs=//p' "$EVIDENCE_DIR/b-prospective-procstat-classification.txt" | head -1)"
  expect_match 'b.c11-audit-read' "$([ "${c11read:-0}" -ge 1 ] && echo 1 || echo 0)"
  expect_eq 'b.procstat-classification' fatal-c11-reproduced "$(sed -n 's/^classification=//p' "$EVIDENCE_DIR/b-prospective-procstat-classification.txt" | head -1)"
  local bimg; bimg="$(cat "$EVIDENCE_DIR/b-prospective.image" 2>/dev/null || true)"
  if [ -n "$bimg" ]; then
    expect_eq 'b.no-image-committed' absent "$(docker image inspect "$bimg" >/dev/null 2>&1 && echo present || echo absent)"
  fi
  p19c_assert_cleanup b
  mark b
  say 'B: complete (C-11 boundary reproduced)'
}

p19c_phase_c() {
  done_phase c && { say 'C: already complete'; return 0; }
  ledger_purge_phase c
  say 'C: corrected candidate full canonical BUILD with the history-disable config'
  p19c_install_candidate new "$RPM" "$R7_ARTIFACT_SHA256"
  ev c.candidate-rpm-sha256 "$(sha256sum "$RPM" | awk '{print $1}')"
  ev c.candidate-binary-sha256 "$(cat "$EVIDENCE_DIR/p19c-installed-binary-new.sha256")"
  ev c.baseline-rpm-sha256 "$(cat "$STATE_DIR/p19c-baseline-rpm-sha256")"
  ev c.baseline-binary-sha256 "$(cat "$STATE_DIR/p19c-baseline-binary-sha256")"
  expect_eq 'c.candidate-rpm-sha256-dispatch' "$R7_ARTIFACT_SHA256" "$(sha256sum "$RPM" | awk '{print $1}')"
  p19c_verify_wrapper_identity c
  expect_eq 'c.candidate-wrapper-differs-from-baseline' yes "$([ "$(sha256sum "$WRAP" 2>/dev/null | awk '{print $1}')" != "$P18_WRAPPER_SHA" ] && echo yes || echo no)"
  p19c_normalize c
  p19c_verify_files
  p19c_write_lists
  p19c_global_config_snapshot c-before
  p19c_rebuild_composition "$STATE_DIR/p19c-promotion-candidates.txt"
  p19c_capture_allow c-prospective
  p19c_verify_prospective c-prospective
  local sha; sha="$(policy_sha)"
  printf '%s\n' "$sha" > "$STATE_DIR/p19c-c-prospective-policy-sha"
  ev c.prospective-policy-sha "$sha"
  expect_eq 'c.policy-sha-equals-b' "$(cat "$STATE_DIR/p19c-b-prospective-policy-sha")" "$sha"
  cmp -s "$EVIDENCE_DIR/b-prospective-loaded-allow.txt" "$EVIDENCE_DIR/c-prospective-loaded-allow.txt" \
    || conflict "c: loaded prospective authority changed between historical and corrected candidates"
  cp "$EVIDENCE_DIR/b-prospective-loaded-allow.txt" "$EVIDENCE_DIR/c-vs-b-allow-same.txt"
  p19c_release_dontaudit c
  p19c_build_arm c-corrected f12canon
  local rc raw
  rc="$(arm_rc c-corrected)"; raw="$EVIDENCE_DIR/c-corrected.raw"
  expect_eq 'c.corrected-build-rc' 0 "$rc"
  cp "$STATE_DIR/p19c-promotion-candidates.txt" "$EVIDENCE_DIR/c-added-rows.txt"
  if [ "$rc" != 0 ]; then
    printf 'state-c-status=failed\nreason=canonical-build-failed\nrc=%s\n' "$rc" > "$EVIDENCE_DIR/c-status.txt"
    say 'C: corrected canonical BUILD failed; preserving raw evidence and proceeding to restoration'
    return 0
  fi
  expect_match 'c.export-completed' "$(grep -aq '#6 DONE' "$raw" && echo 1 || echo 0)"
  expect_match 'c.loaded-image' "$(grep -aq '^Loaded image:' "$raw" && echo 1 || echo 0)"
  expect_eq 'c.no-procstat-fatal' 0 "$(grep -aq 'open /proc/stat: permission denied' "$raw" && echo 1 || echo 0)"
  p19c_verify_config_arm c-corrected
  local img; img="$(cat "$EVIDENCE_DIR/c-corrected.image")"
  if p18_verify_canonical_image c-corrected "$img"; then ev c.image-verified yes; else ev c.image-verified no; fi
  expect_eq 'c.image-verified' yes "$(p18_ev_val c.image-verified)"
  expect_eq 'c.image-user' 65534:65534 "$(sed -n 's/^config-user=//p' "$EVIDENCE_DIR/c-corrected-img-verify.txt" | head -1 | cut -d' ' -f1)"
  expect_match 'c.image-committed' "$(docker image inspect "$img" >/dev/null 2>&1 && echo 1 || echo 0)"
  p19c_scan_procstat c-corrected
  p19c_assert_cleanup c
  p19c_global_config_snapshot c-after
  diff -u "$EVIDENCE_DIR/c-before-global-buildkit-config.txt" "$EVIDENCE_DIR/c-after-global-buildkit-config.txt" > "$EVIDENCE_DIR/c-global-config-diff.txt" || true
  expect_eq 'c.global-config-unchanged' 0 "$(grep -ac '^[-+][^-+]' "$EVIDENCE_DIR/c-global-config-diff.txt" || true)"
  p19c_build_arm c-fail-control f12fail
  p19c_verify_failure_control c-fail-control
  p19c_verify_config_arm c-fail-control
  p19c_scan_procstat c-fail-control
  p19c_assert_cleanup c-fail-control
  {
    echo 'configuration=per-operation-manager-owned-buildkitd.toml'
    echo 'content-sha256=ba70cbb1968fd0f825c3d4901958e79f4e82bbdfbed61e7d74c3909f3b0aaa89'
    echo 'content-bytes=5b686973746f72795d0a6d6178456e7472696573203d20300a'
    echo 'argv=--config=<stDir>/buildkitd.toml (single canonical argument)'
    echo 'negative-control=historical candidate rc=1 at C-11 /proc/stat read after export'
    echo 'corrected=rc=0 full canonical BUILD, image verified, config consumed/cleaned'
    echo 'history-finalizer-avoided=yes (same prospective policy; differential controlled by the selected config delta)'
    echo 'policy-sha-b='$(cat "$STATE_DIR/p19c-b-prospective-policy-sha")
    echo 'policy-sha-c='$(cat "$STATE_DIR/p19c-c-prospective-policy-sha")
  } > "$EVIDENCE_DIR/history-configuration-effect.txt"
  printf 'state-c-status=success\n' > "$EVIDENCE_DIR/c-status.txt"
  mark c
  say 'C: complete (corrected canonical BUILD passed)'
}

p19c_w_validate_partition() {
  local combined
  combined="$(printf '%s\n' "${P19C_W_FIRST10_IDS[@]}" "${P19C_W_REMAINING_IDS[@]}")"
  [ "$combined" = "$(printf '%s\n' "${P19C_PROMOTION_IDS[@]}")" ] \
    || conflict "W withdrawal partition does not equal the promotion candidate ledger"
  [ "${#P19C_W_FIRST10_IDS[@]}" = 10 ] && [ "${#P19C_W_REMAINING_IDS[@]}" = 11 ] \
    || conflict "W withdrawal partition must be 10 + 11"
}
p19c_w_withdraw_arm() { # id
  local id="$1" m rc bid cls
  p19c_stage_check_deadline "before-w-arm-$id"
  m="$(p19c_row_module "$id")"
  unload_verified "$m"
  grep -vx "$id" "$STATE_DIR/p19c-loaded-rows.txt" > "$STATE_DIR/p19c-loaded-rows.tmp" 2>/dev/null || : > "$STATE_DIR/p19c-loaded-rows.tmp"
  mv "$STATE_DIR/p19c-loaded-rows.tmp" "$STATE_DIR/p19c-loaded-rows.txt"
  p19c_build_arm "w-$id" f12canon
  rc="$(arm_rc "w-$id")"
  bid="$(p19c_first_boundary "w-$id" || true)"
  p19c_load_row "$id"
  printf '%s\n' "$id" >> "$STATE_DIR/p19c-loaded-rows.txt"
  if [ "$rc" = 0 ]; then
    cls='redundant'
    printf '%s\n' "$id" >> "$STATE_DIR/p19c-removable.txt"
  elif [ "$bid" = "$id" ]; then
    cls='individually-required'
    printf '%s\n' "$id" >> "$STATE_DIR/p19c-kept.txt"
  else
    cls='conditionally-required-or-unattributed'
    printf '%s\n' "$id" >> "$STATE_DIR/p19c-conditional.txt"
    printf '%s\n' "$id" >> "$STATE_DIR/p19c-kept.txt"
  fi
  printf '%s\t%s\t%s\t%s\n' "$id" "$rc" "${bid:-none}" "$cls" >> "$EVIDENCE_DIR/w-withdrawal-ledger.tsv"
}
p19c_phase_w_full() {
  done_phase w && { say 'W(2a): already complete'; return 0; }
  ledger_purge_phase w
  say 'W(2a): full composition and the first ten individual withdrawal arms'
  ensure_session
  if ! grep -qx 'state-c-status=success' "$EVIDENCE_DIR/c-status.txt" 2>/dev/null; then
    cp "$EVIDENCE_DIR/c-status.txt" "$EVIDENCE_DIR/w-status.txt" 2>/dev/null || printf 'state-w-status=skipped-state-c-not-success\n' > "$EVIDENCE_DIR/w-status.txt"
    mark w
    say 'W(2a): skipped (State C not functionally successful)'
    return 0
  fi
  p19c_w_validate_partition
  p19c_normalize w
  p19c_verify_files
  p19c_write_lists
  cp "$STATE_DIR/p19c-promotion-candidates.txt" "$STATE_DIR/p19c-added.txt"
  p19c_rebuild_composition "$STATE_DIR/p19c-promotion-candidates.txt"
  cp "$STATE_DIR/p19c-promotion-candidates.txt" "$STATE_DIR/p19c-loaded-rows.txt"
  p19c_stage_verify_starting_composition 2a "$STATE_DIR/p19c-promotion-candidates.txt"
  p19c_capture_allow w-full
  p19c_verify_prospective w-full
  p19c_release_dontaudit w
  p19c_build_arm w-full f12canon
  [ "$(arm_rc w-full)" = 0 ] || conflict "w(2a): full 21-candidate composition did not reproduce success"
  : > "$EVIDENCE_DIR/w-withdrawal-ledger.tsv"
  : > "$STATE_DIR/p19c-kept.txt"
  : > "$STATE_DIR/p19c-removable.txt"
  : > "$STATE_DIR/p19c-conditional.txt"
  local id
  for id in "${P19C_W_FIRST10_IDS[@]}"; do p19c_w_withdraw_arm "$id"; done
  cp "$STATE_DIR/p19c-kept.txt" "$EVIDENCE_DIR/w-kept-rows.txt"
  cp "$STATE_DIR/p19c-removable.txt" "$EVIDENCE_DIR/w-removable-rows.txt"
  cp "$STATE_DIR/p19c-conditional.txt" "$EVIDENCE_DIR/w-conditional-rows.txt"
  mark w
  say "W(2a): complete (first 10 arms; $(grep -ac . "$EVIDENCE_DIR/w-withdrawal-ledger.tsv") rows)"
}
p19c_phase_w_remaining() {
  done_phase w && { say 'W(2b): already complete'; return 0; }
  ledger_purge_phase w
  say 'W(2b): remaining eleven individual withdrawal arms and retained composition'
  ensure_session
  if ! grep -qx 'state-c-status=success' "$EVIDENCE_DIR/c-status.txt" 2>/dev/null; then
    cp "$EVIDENCE_DIR/c-status.txt" "$EVIDENCE_DIR/w-status.txt" 2>/dev/null || printf 'state-w-status=skipped-state-c-not-success\n' > "$EVIDENCE_DIR/w-status.txt"
    mark w
    say 'W(2b): skipped (State C not functionally successful)'
    return 0
  fi
  p19c_w_validate_partition
  p19c_normalize w
  p19c_verify_files
  p19c_write_lists
  local id rows unique sorted_expected
  rows="$(grep -ac . "$EVIDENCE_DIR/w-withdrawal-ledger.tsv" 2>/dev/null || true)"
  unique="$(cut -f1 "$EVIDENCE_DIR/w-withdrawal-ledger.tsv" 2>/dev/null | sort -u | grep -ac . || true)"
  sorted_expected="$(printf '%s\n' "${P19C_W_FIRST10_IDS[@]}" | LC_ALL=C sort)"
  [ "$rows" = 10 ] && [ "$unique" = 10 ] \
    && [ "$(cut -f1 "$EVIDENCE_DIR/w-withdrawal-ledger.tsv" | LC_ALL=C sort)" = "$sorted_expected" ] \
    || conflict "w(2b): carried first-ten ledger is incomplete or inconsistent"
  for id in "${P19C_W_FIRST10_IDS[@]}"; do
    [ -f "$EVIDENCE_DIR/w-$id.rc" ] || conflict "w(2b): carried first-ten arm evidence missing: $id"
  done
  cp "$STATE_DIR/p19c-promotion-candidates.txt" "$STATE_DIR/p19c-loaded-rows.txt"
  p19c_rebuild_composition "$STATE_DIR/p19c-promotion-candidates.txt"
  p19c_stage_verify_starting_composition 2b "$STATE_DIR/p19c-promotion-candidates.txt"
  for id in "${P19C_W_REMAINING_IDS[@]}"; do p19c_w_withdraw_arm "$id"; done
  cp "$STATE_DIR/p19c-kept.txt" "$EVIDENCE_DIR/w-kept-rows.txt"
  cp "$STATE_DIR/p19c-removable.txt" "$EVIDENCE_DIR/w-removable-rows.txt"
  cp "$STATE_DIR/p19c-conditional.txt" "$EVIDENCE_DIR/w-conditional-rows.txt"
  p19c_normalize w-kept
  p19c_verify_files
  p19c_write_lists
  p19c_rebuild_composition "$STATE_DIR/p19c-kept.txt"
  p19c_stage_capture_retained_composition 2b "$STATE_DIR/p19c-kept.txt"
  p19c_release_dontaudit w-kept
  p19c_build_arm w-kept f12canon
  if [ "$(arm_rc w-kept)" = 0 ]; then
    printf 'state-w-status=success\nkept=%s\nremovable=%s\nconditional=%s\n' \
      "$(tr '\n' ',' < "$STATE_DIR/p19c-kept.txt")" \
      "$(tr '\n' ',' < "$STATE_DIR/p19c-removable.txt")" \
      "$(tr '\n' ',' < "$STATE_DIR/p19c-conditional.txt")" > "$EVIDENCE_DIR/w-status.txt"
  else
    printf 'state-w-status=joint-dependency\n' > "$EVIDENCE_DIR/w-status.txt"
    printf 'R7-F12P19C-CONFLICT: removing individually-removable rows jointly failed\n' >> "$EVIDENCE_DIR/conflicts.txt"
  fi
  cp "$EVIDENCE_DIR/w-status.txt" "$STATE_DIR/p19c-w-status.txt"
  p19c_assert_cleanup w-kept
  mark w
  say "W(2b): complete ($(tr '\n' ' ' < "$EVIDENCE_DIR/w-status.txt"))"
}

p19c_meta_sampler_start() { # outfile
  if p18_poller_alive "${P18_META_PID:-}"; then return 0; fi
  {
    local end=$((SECONDS + 900)) n=0 od f ts
    while [ "$SECONDS" -lt "$end" ]; do
      n=$((n+1))
      p18_now_hms ts
      for od in "$BUILDER_STATE_ROOT"/ops/*/root/runc-native/snapshots; do
        [ -d "$od" ] || continue
        f="$od/metadata.db"
        if [ -f "$f" ]; then
          printf 'scan=%d t=%s metadata=%s sha=%s strings=%s\n' "$n" "$ts" "$f" \
            "$(sha256sum "$f" 2>/dev/null | awk '{print $1}')" \
            "$(strings "$f" 2>/dev/null | grep -aE 'snapshots|active|committed|snapshot' | head -12 | tr '\n' ';' || true)"
        fi
        printf 'scan=%d t=%s dirs=%s\n' "$n" "$ts" "$(find "$od" -maxdepth 1 -mindepth 1 -type d -printf '%f ' 2>/dev/null || true)"
      done
      sleep 0.2
    done
  } > "$1" 2>/dev/null &
  P18_META_PID=$!
  p18_poller_registry_add "$P18_META_PID"
}

p19c_scan_omitted() {
  local out="$EVIDENCE_DIR/omitted-rows-reconnaissance.txt"
  python3 - "$STATE_DIR/p19c-candidates.tsv" "$STATE_DIR/p19c-omitted-ids.txt" "$EVIDENCE_DIR" "$out" <<'P19COMIT'
import os, re, sys
candfile, omitfile, evdir, out = sys.argv[1:5]
cand = {}
for line in open(candfile):
    parts = line.rstrip('\n').split('|', 5)
    if len(parts) == 6:
        cid, subj, tgt, cls, perm, cil = parts
        cand[cid] = (subj, tgt, cls, perm)
omit = [x.strip() for x in open(omitfile) if x.strip()]
arms = ['c-corrected', 'c-fail-control', 'w-full', 'w-kept', 'v-final-canon', 'v-execprobe', 'v-observer']
counts = {cid: {a: 0 for a in arms} for cid in omit}
for arm in arms:
    p = os.path.join(evdir, arm + '-audit-window.txt')
    if not os.path.exists(p): continue
    for line in open(p, errors='replace'):
        if 'avc:  denied' not in line: continue
        sm = re.search(r'scontext=([^ ]+)', line); tm = re.search(r'tcontext=([^ ]+)', line)
        cm = re.search(r'tclass=([^ ]+)', line); dm = re.search(r'denied\s+\{([^}]*)\}', line)
        if not (sm and tm and cm and dm): continue
        try:
            st = sm.group(1).split(':')[2]; tt = tm.group(1).split(':')[2]
        except Exception:
            continue
        perms = dm.group(1).split()
        for cid in omit:
            subj, tgt, cls, perm = cand[cid]
            target = subj if tgt == 'self' else tgt
            if st == subj and tt == target and cm.group(1) == cls and perm in perms:
                counts[cid][arm] += 1
with open(out, 'w') as fh:
    fh.write('row\tsuccess_arm_observations\tfailed_arm_observations\tfunctionally_required\tclassification\n')
    for cid in omit:
        succ = sum(counts[cid][a] for a in ['c-corrected', 'w-full', 'w-kept', 'v-final-canon', 'v-execprobe', 'v-observer'])
        failed = counts[cid].get('c-fail-control', 0)
        if succ:
            cls = 'omitted-residual-nonfatal-denied-probe'
        else:
            cls = 'omitted-no-denial-observed'
        fh.write('%s\t%d\t%d\tno\t%s\n' % (cid, succ, failed, cls))
P19COMIT
}

p19c_phase_v() {
  done_phase v && { say 'V: already complete'; return 0; }
  ledger_purge_phase v
  say 'V: final composition functional, security, observer, and authority checks'
  ensure_session
  if ! grep -qx 'state-w-status=success' "$EVIDENCE_DIR/w-status.txt" 2>/dev/null; then
    cp "$EVIDENCE_DIR/w-status.txt" "$EVIDENCE_DIR/v-status.txt" 2>/dev/null || printf 'state-v-status=skipped-no-final-subset\n' > "$EVIDENCE_DIR/v-status.txt"
    mark v
    say 'V: skipped (no successful final subset)'
    return 0
  fi
  p19c_normalize v
  p19c_verify_files
  p19c_write_lists
  p19c_rebuild_composition "$STATE_DIR/p19c-kept.txt"
  p19c_stage_verify_starting_composition 3 "$STATE_DIR/p19c-kept.txt"
  p19c_validate_prospective_query_prereqs v-final
  p19c_capture_allow v-final
  local comp_sha; comp_sha="$(policy_sha)"
  printf '%s\n' "$comp_sha" > "$STATE_DIR/p19c-final-policy-sha"
  p18_verify_net_inventory v-final
  p18_fs_policy_shape v-final
  expect_eq 'v.buildkitd-state-execute-zero' 0 "$(p18_se_row_count -s docker_helper_buildkitd_t -t "$TRUSTED_T" -c file -p execute)"
  expect_eq 'v.proc-file-read' 0 "$(p18_se_row_count -s docker_helper_buildkitd_t -t proc_t -c file -p read)"
  expect_eq 'v.proc-file-open' 0 "$(p18_se_row_count -s docker_helper_buildkitd_t -t proc_t -c file -p open)"
  local keptn rowmods
  keptn="$(grep -ac . "$STATE_DIR/p19c-kept.txt" || true)"
  rowmods="$(semodule -l 2>/dev/null | grep -ac '^docker_helper_diag_f12p19c_row_' || true)"
  expect_eq 'v.row-module-count-matches-kept' "$keptn" "$rowmods"
  p19c_global_config_snapshot v-before
  p19c_build_arm v-final-canon f12canon
  expect_eq 'v.canonical-build-rc' 0 "$(arm_rc v-final-canon)"
  p19c_verify_config_arm v-final-canon
  local img; img="$(cat "$EVIDENCE_DIR/v-final-canon.image")"
  if p18_verify_canonical_image v-final-canon "$img"; then ev v.image-verified yes; else ev v.image-verified no; fi
  expect_eq 'v.image-verified' yes "$(p18_ev_val v.image-verified)"
  expect_eq 'v.image-user' 65534:65534 "$(sed -n 's/^config-user=//p' "$EVIDENCE_DIR/v-final-canon-img-verify.txt" | head -1 | cut -d' ' -f1)"
  p19c_scan_procstat v-final-canon
  p18_compile_probe
  p19c_build_arm v-execprobe execprobe
  expect_eq 'v.execprobe-build-rc' 0 "$(arm_rc v-execprobe)"
  expect_match 'v.execprobe-external-marker' "$(grep -aq 'P18-EXTERNAL-BUSYBOX-OK' "$EVIDENCE_DIR/v-execprobe.raw" && echo 1 || echo 0)"
  expect_match 'v.execprobe-probe-marker' "$(grep -aq 'P18-EXTERNAL-PROBE-DONE' "$EVIDENCE_DIR/v-execprobe.raw" && echo 1 || echo 0)"
  write_cil_module "$M_WLOBS" "$(wlobs_cil)"
  p18_label_poller_start "$EVIDENCE_DIR/v-label-poller.txt"
  p18_integrity_sampler_start "$EVIDENCE_DIR/v-integrity-sampler.txt"
  p18_mountinfo_poller_start "$EVIDENCE_DIR/v-mountinfo-sampler.txt"
  p19c_meta_sampler_start "$EVIDENCE_DIR/v-meta-identity-sampler.txt"
  p18_attr_poller_start "$EVIDENCE_DIR/v-attr-poller.txt" "$EVIDENCE_DIR/v-attr-poller.err" || true
  p19c_build_arm v-observer p14mut
  p18_stop_pollers
  p18_label_collect "$EVIDENCE_DIR/v-label-poller.txt" "$EVIDENCE_DIR/v-labels-raw.txt"
  p18_label_classify v
  p18_integrity_analyze "$EVIDENCE_DIR/v-integrity-sampler.txt" "$EVIDENCE_DIR/v-integrity-analysis.txt"
  local marker; marker="$(grep -aoE 'p14-marker-[0-9]+' "$EVIDENCE_DIR/v-observer.raw" | head -1 || true)"
  local obimg; obimg="$(cat "$EVIDENCE_DIR/v-observer.image")"
  if [ -n "$marker" ] && p18_verify_marker_image v-observer "$obimg" "$marker"; then ev v.observer-marker-image yes; else ev v.observer-marker-image no; fi
  expect_eq 'v.observer-build-rc' 0 "$(arm_rc v-observer)"
  expect_eq 'v.observer-marker-image' yes "$(p18_ev_val v.observer-marker-image)"
  p19c_scan_procstat v-observer
  p19c_scan_procstat v-execprobe
  p19c_scan_omitted
  local snapc rootc; snapc="$(p18_label_count v "$SNAP_T")"; rootc="$(p18_label_count v "$SNAPROOT_T")"
  expect_match 'v.label-snaproot-observed' "$rootc"
  expect_match 'v.label-snap-content-observed' "$snapc"
  local activechg stable active_marker
  activechg="$(sed -n 's/^active.content-changed=//p' "$EVIDENCE_DIR/v-integrity-analysis.txt" | head -1)"
  stable="$(sed -n 's/^stable-non-active-dirs=//p' "$EVIDENCE_DIR/v-integrity-analysis.txt" | head -1)"
  active_marker="$(sed -n 's/^active.marker=//p' "$EVIDENCE_DIR/v-integrity-analysis.txt" | head -1)"
  expect_eq 'v.active-content-changed' 1 "$activechg"
  expect_eq 'v.active-marker' 1 "$active_marker"
  expect_eq 'v.stable-non-active-at-least' yes "$([ "${stable:-0}" -ge 2 ] && echo yes || echo no)"
  local transcur transkey transexec
  transcur="$(grep -a "current=system_u:system_r:$WL_DOMAIN:s0:c" "$EVIDENCE_DIR/v-attr-poller.txt" 2>/dev/null | head -1 || true)"
  transkey="$(grep -a "keycreate=.*$WL_DOMAIN" "$EVIDENCE_DIR/v-attr-poller.txt" 2>/dev/null | head -1 || true)"
  transexec="$(grep -a "exec=.*$WL_DOMAIN" "$EVIDENCE_DIR/v-attr-poller.txt" 2>/dev/null | head -1 || true)"
  ev v.workload-current-sample "${transcur:-absent}"
  ev v.keycreate-sample "${transkey:-absent}"
  ev v.exec-sample "${transexec:-absent}"
  [ -n "$transcur$transkey$transexec" ] && ev v.workload-transition-observed yes || ev v.workload-transition-observed no
  expect_eq 'v.workload-transition-observed' yes "$(p18_ev_val v.workload-transition-observed)"
  local cap_plain; cap_plain="$(p18_se_row_count -s docker_helper_buildkitd_t -c capability,capability2)"
  expect_eq 'v.buildkitd-plain-capability-rows' 0 "$cap_plain"
  local wl_cap; wl_cap="$(p18_se_row_count -s "$WL_DOMAIN" -c capability,capability2,cap_userns)"
  expect_eq 'v.workload-capability-rows' 0 "$wl_cap"
  unload_verified "$M_WLOBS"
  local sha_after; sha_after="$(policy_sha)"
  expect_eq 'v.observer-removal-policy-sha' "$comp_sha" "$sha_after"
  expect_eq 'v.no-wlbs-after-observer-removal' 0 "$(p18_se_row_count -s unconfined_t -t "$WL_DOMAIN")"
  p18_verify_net_inventory v-final-after-observer
  p18_wait_ops_converge || {
    systemctl restart "$BUILDER_UNIT" || true
    for _ in $(seq 1 60); do [ "$(systemctl is-active "$BUILDER_UNIT" 2>/dev/null || true)" = active ] && break; sleep 1; done
  }
  p18_wait_ops_converge || true
  p19c_assert_cleanup v
  p19c_global_config_snapshot v-after
  diff -u "$EVIDENCE_DIR/v-before-global-buildkit-config.txt" "$EVIDENCE_DIR/v-after-global-buildkit-config.txt" > "$EVIDENCE_DIR/v-global-config-diff.txt" || true
  expect_eq 'v.global-config-unchanged' 0 "$(grep -ac '^[-+][^-+]' "$EVIDENCE_DIR/v-global-config-diff.txt" || true)"
  { find "$BUILDER_STATE_ROOT/ops" -print0 2>/dev/null | xargs -0 -r stat -c '%C|%n' 2>/dev/null || true; } > "$EVIDENCE_DIR/v-ops-final-labels.txt"
  local leftover; leftover="$(grep -acE "object_r:($SNAPROOT_T|$SNAP_T):" "$EVIDENCE_DIR/v-ops-final-labels.txt" || true)"
  expect_eq 'v.operation-snapshot-leftover' 0 "$leftover"
  printf 'state-v-status=success\n' > "$EVIDENCE_DIR/v-status.txt"
  mark v
  say 'V: complete'
}

p19c_phase_z() {
  done_phase z && { say 'Z: already complete'; return 0; }
  ledger_purge_phase z
  say 'Z: pure-policy restore, deny-again, cleanup, machine status'
  ensure_session
  p19c_normalize z
  local base restored mods
  base="$(cat "$STATE_DIR/policy-sha-base")"
  restored="$(policy_sha)"
  expect_eq 'z.policy-restored-to-base' "$base" "$restored"
  mods="$(semodule -l 2>/dev/null | grep -acE '^docker_helper$|^docker-helper-fifo-rw-constraint$' || true)"
  expect_eq 'z.two-product-modules' 2 "$mods"
  expect_eq 'z.no-diagnostic-modules' empty "$([ -z "$(diag_modules_present)" ] && echo empty || echo residue)"
  expect_eq 'z.fifo-constraint-canonical' canonical "$( { seinfo --constrain fifo_file "$POLICYPATH" 2>/dev/null || true; } | sed 's/^[[:space:]]*//' | { grep -Fx "$CONSTRAINT_STATEMENT" || true; } | grep -aq . && echo canonical || echo missing )"
  p19c_global_config_snapshot z-before
  p19c_build_arm z-deny-again f12canon
  local rc raw gate; rc="$(arm_rc z-deny-again)"; raw="$EVIDENCE_DIR/z-deny-again.raw"; gate=no
  [ "$rc" != 0 ] && { grep -aqF "$GATEMSG_CTX" "$raw" && gate=ctx || true; }
  ev z.deny-again-rc "$rc"; ev z.deny-again-gate "$gate"
  expect_eq 'z.deny-again-gate' ctx "$gate"
  expect_eq 'z.enforcing' Enforcing "$(getenforce 2>/dev/null || true)"
  p19c_assert_cleanup z
  p19c_global_config_snapshot z-after
  diff -u "$EVIDENCE_DIR/z-before-global-buildkit-config.txt" "$EVIDENCE_DIR/z-after-global-buildkit-config.txt" > "$EVIDENCE_DIR/z-global-config-diff.txt" || true
  expect_eq 'z.global-config-unchanged' 0 "$(grep -ac '^[-+][^-+]' "$EVIDENCE_DIR/z-global-config-diff.txt" || true)"
  mark z
  local mismatch=0 conflicts=0 unresolved=0
  if grep -aq 'MISMATCH' "$MISMATCH_FILE" 2>/dev/null; then mismatch=1; fi
  if [ -s "$EVIDENCE_DIR/conflicts.txt" ]; then conflicts=1; fi
  if [ -f "$EVIDENCE_DIR/c-status.txt" ] && ! grep -qx 'state-c-status=success' "$EVIDENCE_DIR/c-status.txt"; then unresolved=1; fi
  if [ -f "$EVIDENCE_DIR/v-status.txt" ] && ! grep -qx 'state-v-status=success' "$EVIDENCE_DIR/v-status.txt"; then unresolved=1; fi
  {
    echo "mismatch=$mismatch conflicts=$conflicts unresolved=$unresolved"
    echo "base=$base restored=$restored"
    echo "final-policy-sha=$(cat "$STATE_DIR/p19c-final-policy-sha" 2>/dev/null || echo none)"
    echo "added=$(tr '\n' ',' < "$EVIDENCE_DIR/c-added-rows.txt" 2>/dev/null || true)"
    echo "kept=$(tr '\n' ',' < "$EVIDENCE_DIR/w-kept-rows.txt" 2>/dev/null || true)"
    echo "removable=$(tr '\n' ',' < "$EVIDENCE_DIR/w-removable-rows.txt" 2>/dev/null || true)"
    echo "conditional=$(tr '\n' ',' < "$EVIDENCE_DIR/w-conditional-rows.txt" 2>/dev/null || true)"
    echo "config-residue=$(find "$BUILDER_STATE_ROOT" -name buildkitd.toml -print 2>/dev/null | wc -l)"
    echo "omitted-reconnaissance-done=$([ -f "$EVIDENCE_DIR/omitted-rows-reconnaissance.txt" ] && echo yes || echo no)"
  } > "$EVIDENCE_DIR/z-summary.txt"
  cat "$EVIDENCE_DIR/z-summary.txt"
  if [ "$mismatch" = 0 ] && [ "$conflicts" = 0 ] && [ "$unresolved" = 0 ]; then
    printf 'state-z-status=success\n' > "$EVIDENCE_DIR/z-status.txt"
    printf 'R7-F12P19C-STAGE3-PHASE-VERDICT=PASS (V/Z phases only; stage/final aggregation pending)\n' | tee "$EVIDENCE_DIR/f12p19c-stage3-phase-status.txt"
  elif [ "$conflicts" = 1 ]; then
    printf 'state-z-status=unresolved-conflict\n' > "$EVIDENCE_DIR/z-status.txt"
    printf 'R7-F12P19C-STAGE3-PHASE-VERDICT=UNRESOLVED-CONFLICT (stage 3 phase result; pure policy restored)\n' | tee "$EVIDENCE_DIR/f12p19c-stage3-phase-status.txt"
  elif [ "$mismatch" = 1 ]; then
    printf 'state-z-status=failed\n' > "$EVIDENCE_DIR/z-status.txt"
    printf 'R7-F12P19C-STAGE3-PHASE-VERDICT=FAILED (stage 3 phase result; raw evidence retained)\n' | tee "$EVIDENCE_DIR/f12p19c-stage3-phase-status.txt"
  else
    printf 'state-z-status=unresolved\n' > "$EVIDENCE_DIR/z-status.txt"
    printf 'R7-F12P19C-STAGE3-PHASE-VERDICT=UNRESOLVED (stage 3 phase result; raw evidence retained)\n' | tee "$EVIDENCE_DIR/f12p19c-stage3-phase-status.txt"
  fi
}

p19c_stage_deadline_calc() { # start outer reserve safety -> "experiment restore"
  local start="$1" outer="$2" reserve="$3" safety="$4"
  printf '%s %s\n' "$((start + outer - reserve - safety))" "$((start + outer - safety))"
}
p19c_stage_restoration_classify() { # cleanup_rc policy_ok modules_ok residue_ok enforcing_ok constraint_ok deadline_ok
  if [ "$1" = 0 ] && [ "$2" = 1 ] && [ "$3" = 1 ] && [ "$4" = 1 ] && [ "$5" = 1 ] && [ "$6" = 1 ] && [ "$7" = 1 ]; then
    printf 'VERIFIED\n'
  else
    printf 'UNRESOLVED\n'
  fi
}
p19c_stage_check_deadline() { # point
  local point="$1" now deadline
  printf -v now '%(%s)T' -1
  if [ "$P19C_RESTORING" = 1 ]; then deadline="$P19C_RESTORATION_DEADLINE_EPOCH"; else deadline="$P19C_EXPERIMENT_DEADLINE_EPOCH"; fi
  if [ "$now" -ge "$deadline" ]; then
    printf 'point=%s now=%s deadline=%s restoring=%s\n' "$point" "$now" "$deadline" "${P19C_RESTORING:-0}" >> "$EVIDENCE_DIR/stage-deadline-failure.txt"
    conflict "stage deadline exceeded at $point (now=$now deadline=$deadline)"
  fi
}
p19c_checkpoint_script() {
  local dst="$STATE_DIR/p19c-checkpoint.py" src=/tmp/r7-diag/release-2.4-p19c-checkpoint.py
  if [ -r "$src" ]; then cp "$src" "$dst"; fi
  [ -r "$dst" ] || conflict "staged checkpoint helper missing"
  printf '%s\n' "$dst"
}
p19c_stage_prev() {
  case "$1" in
    1b) printf '1a\n' ;;
    2a) printf '1b\n' ;;
    2b) printf '2a\n' ;;
    3) printf '2b\n' ;;
    *) return 1 ;;
  esac
}
p19c_stage_persist_input() {
  [ "${P19C_STAGE:-}" != 1a ] || return 0
  local prev src dst
  prev="$(p19c_stage_prev "$P19C_STAGE" 2>/dev/null || true)"
  [ -n "$prev" ] || return 0
  src="/tmp/r7-diag/f12p19c-input-stage$prev.tar.gz"
  dst="$STATE_DIR/p19c-input-stage$prev.tar.gz"
  if [ -r "$src" ]; then cp "$src" "$dst"; fi
}
p19c_stage_contract_sha() {
  printf '%s|%s|%s|%s|%s|%s|%s' "$P19C_CONTRACT_ID" "$(sha256sum "$0" | awk '{print $1}')" \
    "$P19C_BASE_SHA" "$P19C_INVENTORY_SHA" "$P18_POLICY_SHA" "$P18_PP_SHA" "$P18_RPM_SHA" | sha256sum | awk '{print $1}'
}
p19c_stage_validate_selection() {
  case "$P19C_STAGE" in 1a|1b|2a|2b|3) ;; *) conflict "staged P19c requires R7_F12P19C_STAGE=1a|1b|2a|2b|3 (got '${P19C_STAGE:-}')" ;; esac
  [[ "$P19C_SOURCE_COMMIT" =~ ^[0-9a-f]{40}$ ]] || conflict "R7_SOURCE_COMMIT missing/invalid for staged P19c"
  local d exp rest
  for d in "$P19C_OUTER_TIMEOUT" "$P19C_RESTORATION_RESERVE" "$P19C_STAGE_SAFETY"; do
    [[ "$d" =~ ^[0-9]+$ ]] || conflict "stage deadline parameter is not an integer: $d"
  done
  read -r exp rest < <(p19c_stage_deadline_calc "$P19C_STAGE_START_EPOCH" "$P19C_OUTER_TIMEOUT" "$P19C_RESTORATION_RESERVE" "$P19C_STAGE_SAFETY")
  P19C_EXPERIMENT_DEADLINE_EPOCH="$exp"
  P19C_RESTORATION_DEADLINE_EPOCH="$rest"
  [ "$P19C_RESTORATION_DEADLINE_EPOCH" -gt "$P19C_EXPERIMENT_DEADLINE_EPOCH" ] \
    || conflict "restoration deadline must exceed experiment deadline"
}
p19c_stage_write_identity_json() { # outfile stage [starting-composition-json]
  local out="$1" stage="$2" comp="${3:-}" guest_sha manifest_sha contract_sha
  guest_sha="$(sha256sum "$0" | awk '{print $1}')"
  manifest_sha="$(sha256sum "$REF_MANIFEST" | awk '{print $1}')"
  contract_sha="$(p19c_stage_contract_sha)"
  python3 - "$out" "$stage" "$P19C_SOURCE_COMMIT" "$P19C_CONTRACT_ID" "$guest_sha" "$contract_sha" \
    "$REF_MANIFEST" "$manifest_sha" "$(manifest_get reference.kernel.release)" "$(manifest_get reference.policy.sha256)" \
    "$(manifest_get reference.repo.repomd.sha256)" "$(sha256sum "$RPM" | awk '{print $1}')" \
    "$(sha256sum "$F12P19C_BASELINE_RPM" | awk '{print $1}')" "$F12P19C_EXPECTED_PP_SHA256" "$comp" <<'P19CID'
import json, os, sys
out, stage, source_commit, cid, guest_sha, contract_sha, manifest, manifest_sha, kernel, policy, repomd, new_sha, base_sha, pp_sha, comp = sys.argv[1:16]
doc = {
  "stage": stage,
  "source_commit": source_commit,
  "diagnostic_contract": {"id": cid, "guest_script_sha256": guest_sha, "contract_sha256": contract_sha},
  "reference": {"manifest_sha256": manifest_sha, "kernel_release": kernel, "policy_sha256": policy, "repo_repomd_sha256": repomd},
  "candidates": {"new_rpm_sha256": new_sha, "baseline_rpm_sha256": base_sha, "expected_pp_sha256": pp_sha},
}
if comp and os.path.isfile(comp):
    with open(comp, encoding="utf-8") as fh:
        doc["composition"] = {"starting_composition": json.load(fh)}
with open(out, "w", encoding="utf-8") as fh:
    json.dump(doc, fh, sort_keys=True, indent=2)
    fh.write("\n")
P19CID
}
p19c_stage_prepare_identities() {
  [ -f "$REF_MANIFEST" ] || conflict "reference manifest missing"
  [ -n "${F12P19C_EXPECTED_PP_SHA256:-}" ] || conflict "F12P19C_EXPECTED_PP_SHA256 missing"
  [ -f "$RPM" ] || conflict "candidate RPM missing: $RPM"
  [ -f "$F12P19C_BASELINE_RPM" ] || conflict "baseline RPM missing: $F12P19C_BASELINE_RPM"
  [ "$(sha256sum "$RPM" | awk '{print $1}')" = "$R7_ARTIFACT_SHA256" ] || conflict "candidate RPM sha mismatch"
  [ "$(sha256sum "$F12P19C_BASELINE_RPM" | awk '{print $1}')" = "$F12P19C_BASELINE_RPM_SHA256" ] || conflict "baseline RPM sha mismatch"
  local missing; missing="$(manifest_require_keys $MANIFEST_KEYS)"
  [ -z "$missing" ] || conflict "reference manifest incomplete:$missing"
  p19c_stage_write_identity_json "$EVIDENCE_DIR/stage${P19C_STAGE}-identity.json" "$P19C_STAGE" ""
}
p19c_stage_write_starting_composition() { # stage rows-file policy-sha outfile
  local stage="$1" rows="$2" psha="$3" out="$4"
  python3 - "$stage" "$STATE_DIR" "$rows" "$psha" "$out" <<'P19CSTART'
import hashlib, json, os, sys
stage, state_dir, rows_file, psha, out = sys.argv[1:6]
base = open(os.path.join(state_dir, "p19c-base.cil"), "rb").read()
base_sha = hashlib.sha256(base).hexdigest()
rows = [x.strip() for x in open(rows_file, encoding="utf-8") if x.strip()]
cand = {}
for line in open(os.path.join(state_dir, "p19c-candidates.tsv"), encoding="utf-8"):
    parts = line.rstrip("\n").split("|", 5)
    if len(parts) == 6:
        cand[parts[0]] = parts[5]
modules = [{"module": "docker_helper_diag_f12p19c_prospective", "cil_sha256": base_sha, "priority": 400}]
for rid in rows:
    if rid not in cand:
        raise SystemExit(f"candidate row missing: {rid}")
    mod = "docker_helper_diag_f12p19c_row_" + rid.lower().replace("-", "_")
    csha = hashlib.sha256((cand[rid] + "\n").encode()).hexdigest()
    modules.append({"module": mod, "cil_sha256": csha, "priority": 400})
obj = {"rows": rows, "modules": modules, "policy_sha256": psha}
with open(out, "w", encoding="utf-8") as fh:
    json.dump(obj, fh, sort_keys=True, indent=2)
    fh.write("\n")
P19CSTART
}
p19c_stage_check_loaded_composition() { # stage rows-file tag
  local stage="$1" rows="$2" tag="$3" id m mods=() expected=() missing=0 prio_missing=0
  p19c_write_files
  expected+=("$M19A_BASE")
  while IFS= read -r id; do
    [ -n "$id" ] || continue
    expected+=("$(p19c_row_module "$id")")
  done < "$rows"
  semodule -l 2>/dev/null | LC_ALL=C sort > "$EVIDENCE_DIR/stage${stage}-${tag}-modules.txt"
  { find /var/lib/selinux /etc/selinux -type d -path "*/modules/400/*" -printf '%f\n' 2>/dev/null || true; } \
    | LC_ALL=C sort -u > "$EVIDENCE_DIR/stage${stage}-${tag}-priorities.txt"
  for m in "${expected[@]}"; do
    if ! awk -v m="$m" '$1 == m {found=1} END {exit(found ? 0 : 1)}' "$EVIDENCE_DIR/stage${stage}-${tag}-modules.txt"; then
      missing=$((missing + 1)); printf 'missing module: %s\n' "$m" >> "$EVIDENCE_DIR/stage${stage}-${tag}-composition-check.txt"
    fi
    if ! grep -Fqx -- "$m" "$EVIDENCE_DIR/stage${stage}-${tag}-priorities.txt"; then
      prio_missing=$((prio_missing + 1)); printf 'missing priority-400: %s\n' "$m" >> "$EVIDENCE_DIR/stage${stage}-${tag}-composition-check.txt"
    fi
  done
  local loaded_count expected_count
  loaded_count="$(awk '$1 ~ /^docker_helper_diag_f12p19c_/ {n++} END {print n+0}' "$EVIDENCE_DIR/stage${stage}-${tag}-modules.txt")"
  expected_count="${#expected[@]}"
  if [ "$missing" != 0 ] || [ "$prio_missing" != 0 ] || [ "$loaded_count" != "$expected_count" ]; then
    conflict "stage $stage starting composition mismatch (missing=$missing prio_missing=$prio_missing loaded=$loaded_count expected=$expected_count)"
  fi
  printf 'modules=%s priorities=400 missing=0 extra=0\n' "$expected_count" > "$EVIDENCE_DIR/stage${stage}-${tag}-composition-check.txt"
}
p19c_stage_verify_starting_composition() { # stage rows-file
  local stage="$1" rows="$2" comp="$EVIDENCE_DIR/stage${1}-starting-composition.json" script psha
  p19c_stage_check_deadline "before-stage${stage}-starting-composition"
  p19c_stage_check_loaded_composition "$stage" "$rows" starting
  psha="$(policy_sha)"
  p19c_stage_write_starting_composition "$stage" "$rows" "$psha" "$comp"
  printf '%s\n' "$psha" > "$STATE_DIR/p19c-stage${stage}-starting-policy-sha"
  p19c_stage_write_identity_json "$EVIDENCE_DIR/stage${stage}-current-composition.json" "$stage" "$comp"
  script="$(p19c_checkpoint_script)"
  python3 "$script" verify --stage "$stage" --checkpoint "$P19C_INPUT_CHECKPOINT_PATH" \
    --expected-sha "$P19C_INPUT_CHECKPOINT_SHA" --input-evidence-dir "$P19C_INPUT_EVIDENCE_DIR" \
    --chain-dir "$P19C_INPUT_EVIDENCE_DIR/p19c-checkpoint-chain" \
    --current "$EVIDENCE_DIR/stage${stage}-current-composition.json" > "$EVIDENCE_DIR/stage${stage}-input-verification.txt" 2>&1 \
    || { cat "$EVIDENCE_DIR/stage${stage}-input-verification.txt" >&2; conflict "stage $stage starting composition/input checkpoint verification failed"; }
  P19C_STAGE_START_VERIFIED=1
}
p19c_stage_capture_retained_composition() { # stage rows-file
  local stage="$1" rows="$2" psha
  p19c_stage_check_deadline "before-stage${stage}-retained-composition"
  p19c_stage_check_loaded_composition "$stage" "$rows" retained
  psha="$(policy_sha)"
  p19c_stage_write_starting_composition "$stage" "$rows" "$psha" "$EVIDENCE_DIR/stage${stage}-retained-composition.json"
  printf '%s\n' "$psha" > "$STATE_DIR/p19c-w-kept-policy-sha"
  printf '%s\n' "$psha" > "$EVIDENCE_DIR/w-kept-composition-policy.txt"
}
p19c_stage_verify_input_precheck() {
  [ "$P19C_STAGE" != 1a ] || return 0
  local stage="$P19C_STAGE" prev
  prev="$(p19c_stage_prev "$stage")" || conflict "stage $stage has no predecessor"
  local expected="${R7_F12P19C_INPUT_CHECKPOINT_SHA256:-}"
  [[ "$expected" =~ ^[0-9a-f]{64}$ ]] || conflict "input checkpoint sha256 missing/invalid for stage $stage"
  local tar="${R7_F12P19C_INPUT_EVIDENCE_TAR:-/tmp/r7-diag/f12p19c-input-stage$prev.tar.gz}"
  if [ ! -r "$tar" ] && [ -r "$STATE_DIR/p19c-input-stage$prev.tar.gz" ]; then tar="$STATE_DIR/p19c-input-stage$prev.tar.gz"; fi
  [ -r "$tar" ] || conflict "input checkpoint evidence archive missing for stage $stage: $tar"
  local base="$STATE_DIR/p19c-input-stage$prev" input_dir="$STATE_DIR/p19c-input-stage$prev/evidence"
  rm -rf "$base"; mkdir -p "$input_dir"
  tar --no-same-owner --no-same-permissions -xzf "$tar" -C "$input_dir" || conflict "input checkpoint archive extraction failed"
  local all_cp=() cp_file
  mapfile -t all_cp < <(find "$input_dir" -type f -name 'p19c-checkpoint-stage*.json' | sort)
  [ "${#all_cp[@]}" = 1 ] || conflict "expected exactly one input checkpoint in archive; found ${#all_cp[@]}"
  cp_file="${all_cp[0]}"
  [ "$(basename "$cp_file")" = "p19c-checkpoint-stage${prev}.json" ] \
    || conflict "input checkpoint stage filename mismatch: $(basename "$cp_file") != p19c-checkpoint-stage${prev}.json"
  local script; script="$(p19c_checkpoint_script)"
  python3 "$script" verify --stage "$stage" --checkpoint "$cp_file" --expected-sha "$expected" \
    --input-evidence-dir "$input_dir" --chain-dir "$input_dir/p19c-checkpoint-chain" \
    --current "$EVIDENCE_DIR/stage${stage}-identity.json" --skip-composition \
    > "$EVIDENCE_DIR/stage${stage}-input-precheck.txt" 2>&1 \
    || { cat "$EVIDENCE_DIR/stage${stage}-input-precheck.txt" >&2; conflict "input checkpoint precheck rejected (stage $stage)"; }
  P19C_INPUT_CHECKPOINT_PATH="$cp_file"
  P19C_INPUT_EVIDENCE_DIR="$input_dir"
  P19C_INPUT_CHECKPOINT_SHA="$expected"
  P19C_INPUT_STAGE="$prev"
}
p19c_stage_apply_checkpoint_state() {
  [ "$P19C_STAGE" != 1a ] || return 0
  python3 - "$P19C_STAGE" "$P19C_INPUT_CHECKPOINT_PATH" "$P19C_INPUT_EVIDENCE_DIR" "$EVIDENCE_DIR" "$STATE_DIR" <<'P19CAPPLY'
import glob, json, os, shutil, sys
stage, cp_path, input_dir, evidence_dir, state_dir = sys.argv[1:6]
order = ["1a", "1b", "2a", "2b", "3"]
prev = order[order.index(stage) - 1]
doc = json.load(open(cp_path, encoding="utf-8"))
state = doc["state"]
def write_state(name, value):
    with open(os.path.join(state_dir, name), "w", encoding="utf-8") as fh:
        fh.write(str(value).rstrip("\n") + "\n")
scalar = [
    ("policy_sha_base", "policy-sha-base"),
    ("base_modules_sha256", "base-modules-sha256"),
    ("accepted_r3_policy_sha256", "accepted-r3-policy-sha256"),
    ("p19c_b_prospective_policy_sha", "p19c-b-prospective-policy-sha"),
    ("p19c_c_prospective_policy_sha", "p19c-c-prospective-policy-sha"),
    ("candidate_binary_sha256", "p19c-candidate-binary-sha256"),
    ("baseline_binary_sha256", "p19c-baseline-binary-sha256"),
    ("baseline_rpm_sha256", "p19c-baseline-rpm-sha256"),
]
for key, name in scalar:
    if state.get(key):
        write_state(name, state[key])
def rows_from_state(key):
    raw = str(state.get(key) or "").strip()
    if not raw or raw == "none":
        return []
    return [x.strip() for x in raw.splitlines() if x.strip()]
if stage == "2b":
    for key, name in [
        ("w_kept_rows", "p19c-kept.txt"),
        ("w_removable_rows", "p19c-removable.txt"),
        ("w_conditional_rows", "p19c-conditional.txt"),
    ]:
        write_state(name, "\n".join(rows_from_state(key)))
    rows = rows_from_state("w_kept_rows")
elif stage == "3":
    write_state("p19c-kept.txt", "\n".join(rows_from_state("kept_rows")))
    write_state("p19c-w-kept-policy-sha", state["w_kept_policy_sha256"])
    rows = rows_from_state("kept_rows")
else:
    rows = []
required = []
if stage in ("2a", "2b", "3"):
    required += ["c-status.txt", "c-added-rows.txt"]
if stage == "2b":
    required += ["w-withdrawal-ledger.tsv"]
elif stage == "3":
    required += ["w-status.txt", "w-kept-rows.txt", "w-removable-rows.txt", "w-conditional-rows.txt",
                 "stage2b-retained-composition.json"]
for name in required:
    src = os.path.join(input_dir, name)
    if not os.path.isfile(src):
        raise SystemExit(f"required prior-stage evidence missing: {name}")
    shutil.copy2(src, os.path.join(evidence_dir, name))
if stage == "2b":
    for src in sorted(glob.glob(os.path.join(input_dir, "w-*.rc"))):
        shutil.copy2(src, os.path.join(evidence_dir, os.path.basename(src)))
chain_dir = os.path.join(evidence_dir, "p19c-checkpoint-chain")
os.makedirs(chain_dir, exist_ok=True)
prior_chain = os.path.join(input_dir, "p19c-checkpoint-chain")
if os.path.isdir(prior_chain):
    for src in sorted(glob.glob(os.path.join(prior_chain, "stage*.json"))):
        shutil.copy2(src, os.path.join(chain_dir, os.path.basename(src)))
shutil.copy2(cp_path, os.path.join(chain_dir, f"stage{prev}.json"))
P19CAPPLY
}
p19c_stage_verify_installed_candidate() {
  local expected actual base current
  expected="$(cat "$STATE_DIR/p19c-candidate-binary-sha256" 2>/dev/null || true)"
  actual="$(sha256sum /usr/bin/docker-helper 2>/dev/null | awk '{print $1}')"
  [ -n "$expected" ] && [ "$expected" = "$actual" ] \
    || conflict "stage $P19C_STAGE installed candidate binary sha mismatch (expected=$expected actual=$actual)"
  base="$(cat "$STATE_DIR/policy-sha-base" 2>/dev/null || true)"
  current="$(policy_sha)"
  [ -n "$base" ] && [ "$base" = "$current" ] \
    || conflict "stage $P19C_STAGE starting pure-policy sha mismatch (expected=$base actual=$current)"
  p19c_verify_wrapper_identity "stage${P19C_STAGE}-setup"
  {
    echo "candidate_binary_sha256=$actual"
    echo "pure_policy_sha256=$current"
    echo "enforcing=$(getenforce 2>/dev/null || true)"
  } > "$EVIDENCE_DIR/stage${P19C_STAGE}-installed-candidate-check.txt"
}
p19c_stage_verify_installed_baseline() {
  local expected actual rpm_sha policy_base current
  expected="$(cat "$STATE_DIR/p19c-baseline-binary-sha256" 2>/dev/null || true)"
  actual="$(sha256sum /usr/bin/docker-helper 2>/dev/null | awk '{print $1}')"
  [ -n "$expected" ] && [ "$expected" = "$actual" ] \
    || conflict "stage $P19C_STAGE installed baseline binary sha mismatch (expected=$expected actual=$actual)"
  rpm_sha="$(cat "$STATE_DIR/p19c-baseline-rpm-sha256" 2>/dev/null || true)"
  [ -n "$rpm_sha" ] && [ "$rpm_sha" = "$F12P19C_BASELINE_RPM_SHA256" ] \
    || conflict "stage $P19C_STAGE baseline RPM identity mismatch"
  policy_base="$(cat "$STATE_DIR/policy-sha-base" 2>/dev/null || true)"
  current="$(policy_sha)"
  [ -n "$policy_base" ] && [ "$policy_base" = "$current" ] \
    || conflict "stage $P19C_STAGE starting pure-policy sha mismatch (expected=$policy_base actual=$current)"
  p19c_verify_wrapper_identity "stage${P19C_STAGE}-baseline-setup"
  {
    echo "baseline_binary_sha256=$actual"
    echo "baseline_rpm_sha256=$rpm_sha"
    echo "pure_policy_sha256=$current"
    echo "enforcing=$(getenforce 2>/dev/null || true)"
  } > "$EVIDENCE_DIR/stage${P19C_STAGE}-installed-baseline-check.txt"
}
p19c_stage_setup() {
  p19c_stage_validate_selection
  p19c_stage_prepare_identities
  if [ "$P19C_STAGE" = 1a ]; then
    P19C_STAGE_ACTIVE=1
    p19c_stage_check_deadline "before-stage1a-phases"
    return 0
  fi
  p19c_stage_verify_input_precheck
  p19c_stage_apply_checkpoint_state
  P19C_STAGE_ACTIVE=1
  p19c_stage_check_deadline "before-stage${P19C_STAGE}-candidate-install"
  if [ "$P19C_STAGE" = 1b ]; then
    p19c_install_candidate baseline "$F12P19C_BASELINE_RPM" "$F12P19C_BASELINE_RPM_SHA256"
    p19c_stage_verify_installed_baseline
  else
    p19c_install_candidate new "$RPM" "$R7_ARTIFACT_SHA256"
    p19c_stage_verify_installed_candidate
  fi
}
p19c_ev_safe() { { grep -a "^$1=" "$EVIDENCE_DIR/expectations.txt" 2>/dev/null || true; } | tail -1 | cut -d= -f2-; }
p19c_mis_line() { { grep -a "^$1:" "$MISMATCH_FILE" 2>/dev/null || true; } | tail -1; }
p19c_mis_result() {
  local line; line="$(p19c_mis_line "$1")"
  if [ -z "$line" ]; then printf 'MISSING\n'; return 0; fi
  awk '{print $NF}' <<< "$line"
}
p19c_mis_count() { { grep -ac ' MISMATCH' "$MISMATCH_FILE" 2>/dev/null || true; } | head -1; }
p19c_conflict_count() { if [ -f "$EVIDENCE_DIR/conflicts.txt" ]; then grep -ac . "$EVIDENCE_DIR/conflicts.txt" 2>/dev/null || true; else printf '0\n'; fi; }
p19c_arm_rc_safe() { sed 's/^rc=//' "$EVIDENCE_DIR/$1.rc" 2>/dev/null || echo missing; }
p19c_stage_write_aux_tsv() { # outfile
  local out="$1" pair module fn sha
  : > "$out"
  for pair in "M_CAP:mcap_cil" "CARRIER:carrier_cil" "V_MIN:vmin_cil" "M_KC:kc_cil" "M_KS:ks_cil" \
              "M_KV:kv_cil" "M_KSP:ksp_cil" "M_FORK:fork_cil" "M_SELFCH:selfch_cil" "M_W7:w7_cil" \
              "M_NULL:null_cil" "M_SNAPTYPE:snaptype_cil" "M_SNAPBK:snapbk_cil" "M_SNAPMGR:snapmgr_cil" \
              "M_SNAPCONT:snapcont_cil" "M_SNAPEXEC:snapexec_cil" "M_WLOBS:wlobs_cil" "M_MINREAD:minread_cil"; do
    module="${pair%%:*}"; fn="${pair##*:}"
    if [ -z "${!module:-}" ]; then continue; fi
    sha="$(printf '%s\n' "$("$fn")" | sha256sum | awk '{print $1}')"
    printf 'r3\t%s\t%s\t%s\t400\n' "${!module}" "${!module}" "$sha" >> "$out"
  done
  p18_write_full12 "$STATE_DIR/full12.cil"
  sha="$(sha256sum "$STATE_DIR/full12.cil" | awk '{print $1}')"
  printf 'net12\t%s\t%s\t%s\t400\n' "$M_WLNET" "$M_WLNET" "$sha" >> "$out"
}
p19c_stage_write_composition_metadata() { # stage outfile retained-json
  local stage="$1" out="$2" retained="${3:-}" aux="$STATE_DIR/stage${P19C_STAGE}-aux.tsv"
  local full_policy a_policy
  p19c_write_files
  p19c_stage_write_aux_tsv "$aux"
  full_policy="$(cat "$STATE_DIR/p19c-c-prospective-policy-sha" 2>/dev/null || true)"
  if [ -z "$full_policy" ]; then full_policy="$(cat "$STATE_DIR/p19c-b-prospective-policy-sha" 2>/dev/null || true)"; fi
  a_policy="$(cat "$STATE_DIR/accepted-r3-policy-sha256" 2>/dev/null || true)"
  if [ -z "$a_policy" ]; then a_policy="$(p19c_ev_safe a.composition-policy-sha)"; fi
  python3 - "$stage" "$STATE_DIR" "$out" "$aux" "$full_policy" "$a_policy" \
    "$retained" "${P19C_PROMOTION_IDS[*]}" <<'P19CCOMP'
import hashlib, json, os, sys
stage, state_dir, out, aux_file, full_policy, a_policy, retained_file, promotion_s = sys.argv[1:9]
base_path = os.path.join(state_dir, "p19c-base.cil")
base_bytes = open(base_path, "rb").read()
base_sha = hashlib.sha256(base_bytes).hexdigest()
cand = {}
for line in open(os.path.join(state_dir, "p19c-candidates.tsv"), encoding="utf-8"):
    parts = line.rstrip("\n").split("|", 5)
    if len(parts) == 6:
        rid, subj, tgt, cls, perm, cil = parts
        csha = hashlib.sha256((cil + "\n").encode()).hexdigest()
        mod = "docker_helper_diag_f12p19c_row_" + rid.lower().replace("-", "_")
        cand[rid] = {"name": f"p19c_row_{rid}", "module": mod, "kind": "p19c_candidate",
                     "sha256": csha, "priority": 400}
base_entry = {"name": "p19c_base", "module": "docker_helper_diag_f12p19c_prospective",
              "kind": "p19c_base", "sha256": base_sha, "priority": 400}
aux_entries = []
accepted_r3 = []
for line in open(aux_file, encoding="utf-8"):
    parts = line.rstrip("\n").split("\t")
    if len(parts) != 5:
        continue
    kind, name, mod, sha, prio = parts
    entry = {"name": name, "module": mod, "kind": kind, "sha256": sha, "priority": int(prio)}
    aux_entries.append(entry)
    if kind in ("r3", "net12"):
        accepted_r3.append({"module": mod, "cil_sha256": sha, "priority": int(prio)})
promotion = promotion_s.split()
p19c_comp = [{"module": base_entry["module"], "cil_sha256": base_sha, "priority": 400}]
for rid in promotion:
    if rid not in cand:
        raise SystemExit(f"promotion candidate missing while building composition metadata: {rid}")
    p19c_comp.append({"module": cand[rid]["module"], "cil_sha256": cand[rid]["sha256"], "priority": 400})
cil_inventory = [base_entry] + [cand[k] for k in sorted(cand)] + aux_entries
prio_map = {}
for e in p19c_comp + accepted_r3:
    prio_map[e["module"]] = e["priority"]
module_priorities = [{"module": k, "priority": prio_map[k]} for k in sorted(prio_map)]
dig = {"p19c_full_policy_sha256": full_policy or "missing"}
if a_policy:
    dig["accepted_r3_policy_sha256"] = a_policy
comp = {
    "p19c_base_sha256": base_sha,
    "p19c_candidates_sha256": hashlib.sha256(open(os.path.join(state_dir, "p19c-candidates.tsv"), "rb").read()).hexdigest(),
    "full12_sha256": hashlib.sha256(open(os.path.join(state_dir, "full12.cil"), "rb").read()).hexdigest(),
    "cil_inventory": cil_inventory,
    "module_priorities": module_priorities,
    "p19c_composition": p19c_comp,
    "accepted_r3_composition": accepted_r3,
    "composition_digests": dig,
}
if retained_file and os.path.isfile(retained_file):
    ret = json.load(open(retained_file, encoding="utf-8"))
    comp["retained_composition"] = ret
    if ret.get("policy_sha256"):
        dig["retained_policy_sha256"] = ret["policy_sha256"]
with open(out, "w", encoding="utf-8") as fh:
    json.dump(comp, fh, sort_keys=True, indent=2)
    fh.write("\n")
P19CCOMP
}
p19c_stage_assert_init() {
  : > "$STATE_DIR/stage${P19C_STAGE}-assertions.tsv"
}
p19c_stage_assert_record() { # name result value
  local v; v="$(printf '%s' "${3:-missing}" | tr '\n\t' '  ' | cut -c1-300)"
  [ -n "$v" ] || v="missing"
  printf '%s\t%s\t%s\n' "$1" "$2" "$v" >> "$STATE_DIR/stage${P19C_STAGE}-assertions.tsv"
}
p19c_stage_assert_eq() { # name expected actual
  if [ "$2" = "$3" ]; then p19c_stage_assert_record "$1" PASS "${3:-missing}"; else p19c_stage_assert_record "$1" FAIL "${3:-missing}"; fi
}
p19c_stage_eval_assertions() {
  local stage="$P19C_STAGE" a_rc b_rc c_rc val cls sha_b sha_c
  p19c_stage_assert_init
  if [ "$stage" = 1a ]; then
    if [[ "$P19C_SOURCE_COMMIT" =~ ^[0-9a-f]{40}$ ]] && [ "$P19C_CONTRACT_ID" = 'r7-f12p19c-staged-v1' ]; then
      p19c_stage_assert_record source.identity PASS "${P19C_SOURCE_COMMIT:0:12}:$P19C_CONTRACT_ID"
    else
      p19c_stage_assert_record source.identity FAIL "${P19C_SOURCE_COMMIT:-missing}"
    fi
    if [ -f "$EVIDENCE_DIR/refpreflight-summary.txt" ] && [ "$(uname -r)" = "$P18_KERNEL" ] \
       && [ "$(getenforce 2>/dev/null || true)" = Enforcing ]; then
      p19c_stage_assert_record p0.reference_identity PASS "$(uname -r)"
    else
      p19c_stage_assert_record p0.reference_identity FAIL "$(uname -r 2>/dev/null || echo unknown)"
    fi
    val="$(p19c_ev_safe p0.pure-store-workload-type)"
    p19c_stage_assert_eq p0.pure_store_workload_type_absent absent "${val:-missing}"
    val="$(p19c_ev_safe p0.pure-store-workload-socket-rows)"
    if [ "$val" = type-absent ] && [ "$(p19c_mis_result p0.pure-store-no-workload-socket-authority)" = MATCH ]; then
      p19c_stage_assert_record p0.pure_store_no_workload_socket_authority PASS type-absent
    else
      p19c_stage_assert_record p0.pure_store_no_workload_socket_authority FAIL "${val:-missing}"
    fi
    val="$(p19c_ev_safe p0.pure-store-workload-forbidden-socket-rows)"
    if [ "$val" = type-absent ] && [ "$(p19c_mis_result p0.pure-store-no-forbidden-socket-authority)" = MATCH ]; then
      p19c_stage_assert_record p0.pure_store_no_forbidden_socket_authority PASS type-absent
    else
      p19c_stage_assert_record p0.pure_store_no_forbidden_socket_authority FAIL "${val:-missing}"
    fi
    p19c_stage_assert_eq p0.policy_sha_base "$P18_POLICY_SHA" "$(cat "$STATE_DIR/policy-sha-base" 2>/dev/null || true)"
    p19c_stage_assert_eq a.composition_policy_sha 'f1f9a28e3d5fa91f566602e791f700c75e9266ded2cb31c821ec7e7501e4b8a3' "$(p19c_ev_safe a.composition-policy-sha)"
    p19c_stage_assert_eq a.canonical_build_rc 0 "$(p19c_arm_rc_safe a-canonical)"
    p19c_stage_assert_eq a.canonical_image_verified yes "$(p19c_ev_safe a.image-verified)"
    val="$(sed -n 's/^config-user=//p' "$EVIDENCE_DIR/a-canonical-img-verify.txt" 2>/dev/null | head -1 | cut -d' ' -f1)"
    p19c_stage_assert_eq a.canonical_image_user 65534:65534 "$val"
    val="$(p19c_mis_count)"; [ "$val" = 0 ] && cls=PASS || cls=FAIL
    p19c_stage_assert_record stage.no_mismatch "$cls" "$val"
    val="$(p19c_conflict_count)"; [ "$val" = 0 ] && cls=PASS || cls=FAIL
    p19c_stage_assert_record stage.no_conflicts "$cls" "$val"
  elif [ "$stage" = 1b ]; then
    if grep -aq 'P19C-CHECKPOINT-VERIFIED stage=1b' "$EVIDENCE_DIR/stage1b-input-precheck.txt" 2>/dev/null; then
      p19c_stage_assert_record input_checkpoint_verified PASS "${P19C_INPUT_CHECKPOINT_SHA}"
    else
      p19c_stage_assert_record input_checkpoint_verified FAIL missing
    fi
    if grep -aq 'P19C-CHECKPOINT-VERIFIED stage=1b' "$EVIDENCE_DIR/stage1b-input-verification.txt" 2>/dev/null; then
      p19c_stage_assert_record b.starting_composition_verified PASS "$(cat "$STATE_DIR/p19c-stage1b-starting-policy-sha" 2>/dev/null || echo missing)"
    else
      p19c_stage_assert_record b.starting_composition_verified FAIL missing
    fi
    sha_b="$(cat "$STATE_DIR/p19c-b-prospective-policy-sha" 2>/dev/null || true)"
    p19c_stage_assert_eq b.prospective_policy_sha true "$( [[ "$sha_b" =~ ^[0-9a-f]{64}$ ]] && echo true || echo false )"
    b_rc="$(p19c_arm_rc_safe b-prospective)"
    val="$(sed -n 's/^classification=//p' "$EVIDENCE_DIR/b-prospective-procstat-classification.txt" 2>/dev/null | head -1)"
    if [ "$b_rc" != 0 ] && [ "$val" = fatal-c11-reproduced ] \
       && grep -aqF '#6 DONE' "$EVIDENCE_DIR/b-prospective.raw" 2>/dev/null \
       && grep -aqF 'Internal: open /proc/stat: permission denied' "$EVIDENCE_DIR/b-prospective.raw" 2>/dev/null; then
      p19c_stage_assert_record b.c11_negative_control_reproduced PASS "$val"
    else
      p19c_stage_assert_record b.c11_negative_control_reproduced FAIL "${val:-missing}"
    fi
    p19c_stage_assert_eq c.corrected_build_rc 0 "$(p19c_arm_rc_safe c-corrected)"
    p19c_stage_assert_eq c.corrected_image_verified yes "$(p19c_ev_safe c.image-verified)"
    sha_c="$(cat "$STATE_DIR/p19c-c-prospective-policy-sha" 2>/dev/null || true)"
    if [ -n "$sha_b" ] && [ "$sha_b" = "$sha_c" ] \
       && cmp -s "$EVIDENCE_DIR/b-prospective-loaded-allow.txt" "$EVIDENCE_DIR/c-prospective-loaded-allow.txt"; then
      p19c_stage_assert_record c.prospective_policy_sha_matches_b PASS "$sha_c"
    else
      p19c_stage_assert_record c.prospective_policy_sha_matches_b FAIL "${sha_c:-missing}"
    fi
    if ! grep -aqF 'open /proc/stat: permission denied' "$EVIDENCE_DIR/c-corrected.raw" 2>/dev/null \
       && [ "$(p19c_mis_result c.no-procstat-fatal)" = MATCH ]; then
      p19c_stage_assert_record c.c11_absent_on_corrected PASS absent
    else
      p19c_stage_assert_record c.c11_absent_on_corrected FAIL present
    fi
    c_rc="$(p19c_arm_rc_safe c-fail-control)"
    if [ "$c_rc" != 0 ] && grep -aqF 'F12P19C-FAIL-BEGIN' "$EVIDENCE_DIR/c-fail-control.raw" 2>/dev/null \
       && ! grep -aqF '^Loaded image:' "$EVIDENCE_DIR/c-fail-control.raw" 2>/dev/null; then
      p19c_stage_assert_record c.failure_control_reproduced PASS "$c_rc"
    else
      p19c_stage_assert_record c.failure_control_reproduced FAIL "${c_rc:-missing}"
    fi
    val="$(p19c_mis_count)"; [ "$val" = 0 ] && cls=PASS || cls=FAIL
    p19c_stage_assert_record stage.no_mismatch "$cls" "$val"
    val="$(p19c_conflict_count)"; [ "$val" = 0 ] && cls=PASS || cls=FAIL
    p19c_stage_assert_record stage.no_conflicts "$cls" "$val"
  elif [ "$stage" = 2a ]; then
    if grep -aq 'P19C-CHECKPOINT-VERIFIED stage=2a' "$EVIDENCE_DIR/stage2a-input-precheck.txt" 2>/dev/null; then
      p19c_stage_assert_record input_checkpoint_verified PASS "${P19C_INPUT_CHECKPOINT_SHA}"
    else
      p19c_stage_assert_record input_checkpoint_verified FAIL missing
    fi
    if grep -aq 'P19C-CHECKPOINT-VERIFIED stage=2a' "$EVIDENCE_DIR/stage2a-input-verification.txt" 2>/dev/null; then
      p19c_stage_assert_record w.starting_composition_verified PASS "$(cat "$STATE_DIR/p19c-stage2a-starting-policy-sha" 2>/dev/null || echo missing)"
    else
      p19c_stage_assert_record w.starting_composition_verified FAIL missing
    fi
    p19c_stage_assert_eq w.full_build_rc 0 "$(p19c_arm_rc_safe w-full)"
    local ledger_rows ledger_unique arm_files expected_ids
    ledger_rows="$(grep -ac . "$EVIDENCE_DIR/w-withdrawal-ledger.tsv" 2>/dev/null || true)"
    ledger_unique="$(cut -f1 "$EVIDENCE_DIR/w-withdrawal-ledger.tsv" 2>/dev/null | sort -u | grep -ac . || true)"
    expected_ids="$(printf '%s\n' "${P19C_W_FIRST10_IDS[@]}" | LC_ALL=C sort)"
    if [ "$ledger_rows" = 10 ] && [ "$ledger_unique" = 10 ] \
       && [ "$(cut -f1 "$EVIDENCE_DIR/w-withdrawal-ledger.tsv" 2>/dev/null | LC_ALL=C sort)" = "$expected_ids" ]; then
      p19c_stage_assert_record w.first_10_arms_complete PASS "rows=10 unique=10"
    else
      p19c_stage_assert_record w.first_10_arms_complete FAIL "rows=$ledger_rows unique=$ledger_unique"
    fi
    arm_files=0
    for val in "${P19C_W_FIRST10_IDS[@]}"; do
      [ -f "$EVIDENCE_DIR/w-$val.rc" ] && arm_files=$((arm_files + 1))
    done
    if [ "$arm_files" = 10 ] && [ "$ledger_rows" = 10 ]; then
      p19c_stage_assert_record w.individual_withdrawal_transitions_first10 PASS "individual_arms=10"
    else
      p19c_stage_assert_record w.individual_withdrawal_transitions_first10 FAIL "individual_arms=$arm_files"
    fi
    val="$(p19c_mis_count)"; [ "$val" = 0 ] && cls=PASS || cls=FAIL
    p19c_stage_assert_record stage.no_mismatch "$cls" "$val"
    val="$(p19c_conflict_count)"; [ "$val" = 0 ] && cls=PASS || cls=FAIL
    p19c_stage_assert_record stage.no_conflicts "$cls" "$val"
  elif [ "$stage" = 2b ]; then
    if grep -aq 'P19C-CHECKPOINT-VERIFIED stage=2b' "$EVIDENCE_DIR/stage2b-input-precheck.txt" 2>/dev/null; then
      p19c_stage_assert_record input_checkpoint_verified PASS "${P19C_INPUT_CHECKPOINT_SHA}"
    else
      p19c_stage_assert_record input_checkpoint_verified FAIL missing
    fi
    if grep -aq 'P19C-CHECKPOINT-VERIFIED stage=2b' "$EVIDENCE_DIR/stage2b-input-verification.txt" 2>/dev/null; then
      p19c_stage_assert_record w.starting_composition_verified PASS "$(cat "$STATE_DIR/p19c-stage2b-starting-policy-sha" 2>/dev/null || echo missing)"
    else
      p19c_stage_assert_record w.starting_composition_verified FAIL missing
    fi
    local ledger_rows ledger_unique arm_files remaining_expected all_expected
    ledger_rows="$(grep -ac . "$EVIDENCE_DIR/w-withdrawal-ledger.tsv" 2>/dev/null || true)"
    ledger_unique="$(cut -f1 "$EVIDENCE_DIR/w-withdrawal-ledger.tsv" 2>/dev/null | sort -u | grep -ac . || true)"
    remaining_expected="$(printf '%s\n' "${P19C_W_REMAINING_IDS[@]}" | LC_ALL=C sort)"
    all_expected="$(printf '%s\n' "${P19C_PROMOTION_IDS[@]}" | LC_ALL=C sort)"
    if [ "$ledger_rows" = 21 ] && [ "$ledger_unique" = 21 ] \
       && [ "$(cut -f1 "$EVIDENCE_DIR/w-withdrawal-ledger.tsv" 2>/dev/null | LC_ALL=C sort)" = "$all_expected" ]; then
      p19c_stage_assert_record w.full_withdrawal_ledger_complete PASS "rows=21 unique=21"
    else
      p19c_stage_assert_record w.full_withdrawal_ledger_complete FAIL "rows=$ledger_rows unique=$ledger_unique"
    fi
    if [ "$(grep -Fxf <(printf '%s\n' "${P19C_W_REMAINING_IDS[@]}") <(cut -f1 "$EVIDENCE_DIR/w-withdrawal-ledger.tsv" 2>/dev/null) | LC_ALL=C sort -u)" = "$remaining_expected" ]; then
      p19c_stage_assert_record w.remaining_11_arms_complete PASS "remaining=11"
    else
      p19c_stage_assert_record w.remaining_11_arms_complete FAIL "remaining=missing"
    fi
    arm_files=0
    for val in "${P19C_W_REMAINING_IDS[@]}"; do
      [ -f "$EVIDENCE_DIR/w-$val.rc" ] && arm_files=$((arm_files + 1))
    done
    if [ "$arm_files" = 11 ]; then
      p19c_stage_assert_record w.individual_withdrawal_transitions_remaining11 PASS "individual_arms=11"
    else
      p19c_stage_assert_record w.individual_withdrawal_transitions_remaining11 FAIL "individual_arms=$arm_files"
    fi
    val="$(cat "$STATE_DIR/p19c-w-kept-policy-sha" 2>/dev/null || true)"
    p19c_stage_assert_eq w.kept_composition_policy_sha true "$( [[ "$val" =~ ^[0-9a-f]{64}$ ]] && echo true || echo false )"
    p19c_stage_assert_eq w.kept_build_rc 0 "$(p19c_arm_rc_safe w-kept)"
    p19c_stage_assert_eq w.status_success success "$(sed -n 's/^state-w-status=//p' "$EVIDENCE_DIR/w-status.txt" 2>/dev/null | head -1)"
    val="$(p19c_mis_count)"; [ "$val" = 0 ] && cls=PASS || cls=FAIL
    p19c_stage_assert_record stage.no_mismatch "$cls" "$val"
    val="$(p19c_conflict_count)"; [ "$val" = 0 ] && cls=PASS || cls=FAIL
    p19c_stage_assert_record stage.no_conflicts "$cls" "$val"
  else
    if grep -aq 'P19C-CHECKPOINT-VERIFIED stage=3' "$EVIDENCE_DIR/stage3-input-precheck.txt" 2>/dev/null; then
      p19c_stage_assert_record input_checkpoint_verified PASS "${P19C_INPUT_CHECKPOINT_SHA}"
    else
      p19c_stage_assert_record input_checkpoint_verified FAIL missing
    fi
    if grep -aq 'P19C-CHECKPOINT-VERIFIED stage=3' "$EVIDENCE_DIR/stage3-input-verification.txt" 2>/dev/null; then
      p19c_stage_assert_record v.kept_composition_reconstructed PASS "$(cat "$STATE_DIR/p19c-stage3-starting-policy-sha" 2>/dev/null || echo missing)"
    else
      p19c_stage_assert_record v.kept_composition_reconstructed FAIL missing
    fi
    p19c_stage_assert_eq v.canonical_build_rc 0 "$(p19c_arm_rc_safe v-final-canon)"
    p19c_stage_assert_eq v.execprobe_build_rc 0 "$(p19c_arm_rc_safe v-execprobe)"
    p19c_stage_assert_eq v.observer_build_rc 0 "$(p19c_arm_rc_safe v-observer)"
    if ! p18_module_listed "$M_WLOBS" && [ "$(p19c_mis_result v.observer-removal-policy-sha)" = MATCH ] \
       && [ "$(p19c_mis_result v.no-wlbs-after-observer-removal)" = MATCH ]; then
      p19c_stage_assert_record v.observer_removed_restored PASS restored
    else
      p19c_stage_assert_record v.observer_removed_restored FAIL not-restored
    fi
    p19c_stage_assert_eq z.deny_again_gate_ctx ctx "$(p19c_ev_safe z.deny-again-gate)"
    if grep -aq '^state-z-status=success' "$EVIDENCE_DIR/z-status.txt" 2>/dev/null \
       && [ "$(p19c_mis_result z.policy-restored-to-base)" = MATCH ] \
       && [ "$(p19c_mis_result z.two-product-modules)" = MATCH ] \
       && [ "$(p19c_mis_result z.no-diagnostic-modules)" = MATCH ] \
       && [ "$(p19c_mis_result z.fifo-constraint-canonical)" = MATCH ]; then
      p19c_stage_assert_record z.pure_policy_restored PASS "$(cat "$STATE_DIR/policy-sha-base" 2>/dev/null || echo missing)"
    else
      p19c_stage_assert_record z.pure_policy_restored FAIL missing
    fi
    val="$(p19c_mis_count)"; [ "$val" = 0 ] && cls=PASS || cls=FAIL
    p19c_stage_assert_record stage.no_mismatch "$cls" "$val"
    val="$(p19c_conflict_count)"; [ "$val" = 0 ] && cls=PASS || cls=FAIL
    p19c_stage_assert_record stage.no_conflicts "$cls" "$val"
  fi
  local assessment="$EVIDENCE_DIR/stage${stage}-assessment.txt"
  {
    printf 'stage=%s\n' "$stage"
    printf 'name\tresult\tvalue\n'
    cat "$STATE_DIR/stage${stage}-assertions.tsv"
  } > "$assessment"
}
p19c_stage_restore_verify() { # reason
  local reason="${1:-stage-restore}" rc=0 m mods=() diag=() policy modules_sha count enforcing residue residue_ok=1 product_ok=1 constraint_ok=0 deadline_ok=1 policy_ok=0 modules_ok=0 enforcing_ok=0 now status
  if [ -f "$P19C_DONTAUDIT_FLAG" ]; then
    semodule -B > "$EVIDENCE_DIR/stage${P19C_STAGE}-restoration-B.log" 2>&1 || rc=1
    if [ "$rc" = 0 ]; then rm -f "$P19C_DONTAUDIT_FLAG"; fi
  fi
  while IFS= read -r m; do [ -n "$m" ] && mods+=("$m"); done < <(semodule -l 2>/dev/null | awk '$1 ~ /^docker_helper_diag_f12p19c_/ {print $1}' | LC_ALL=C sort -u)
  if [ "${#mods[@]}" -gt 0 ]; then
    semodule -r "${mods[@]}" > "$EVIDENCE_DIR/stage${P19C_STAGE}-restoration-remove-p19c.log" 2>&1 || {
      for m in "${mods[@]}"; do
        if p18_module_listed "$m"; then semodule -r "$m" >> "$EVIDENCE_DIR/stage${P19C_STAGE}-restoration-remove-p19c.log" 2>&1 || rc=1; fi
      done
    }
  fi
  for m in "$M_WLNET" "$M_SNAPCONT" "$M_SNAPEXEC" "$M_WLOBS" "$M_MINREAD" "$M_SNAPMGR" "$M_SNAPBK" "$M_SNAPTYPE" \
           "$M_NULL" "$M_W7" "$M_SELFCH" "$M_FORK" "$M_KSP" "$M_KV" "$M_KS" "$M_KC" "$V_MIN" "$CARRIER" "$M_CAP"; do
    if p18_module_listed "$m"; then diag+=("$m"); fi
  done
  if [ "${#diag[@]}" -gt 0 ]; then
    semodule -r "${diag[@]}" > "$EVIDENCE_DIR/stage${P19C_STAGE}-restoration-remove-diag.log" 2>&1 || {
      for m in "${diag[@]}"; do
        if p18_module_listed "$m"; then semodule -r "$m" >> "$EVIDENCE_DIR/stage${P19C_STAGE}-restoration-remove-diag.log" 2>&1 || rc=1; fi
      done
    }
  fi
  if ! semodule -l 2>/dev/null | awk -v m="$CONSTRAINT_MODULE" '$1 == m {found=1} END {exit(found ? 0 : 1)}'; then
    semodule -X 400 -i "$CONSTRAINT_CIL" > "$EVIDENCE_DIR/stage${P19C_STAGE}-restoration-constraint.log" 2>&1 || rc=1
  fi
  semodule -B > "$EVIDENCE_DIR/stage${P19C_STAGE}-restoration-semodule-B.log" 2>&1 || rc=1
  local modf="$STATE_DIR/stage${P19C_STAGE}-restoration-modules.txt"
  if semodule -l 2>/dev/null | LC_ALL=C sort > "$modf"; then :; else rc=1; : > "$modf"; fi
  policy="$(policy_sha 2>/dev/null || echo missing)"
  modules_sha="$(sha256sum "$modf" 2>/dev/null | awk '{print $1}')"
  count="$(wc -l < "$modf" 2>/dev/null | tr -d ' ')"
  enforcing="$(getenforce 2>/dev/null || true)"
  residue="$(diag_modules_present 2>/dev/null || true)"
  if [ -z "$residue" ]; then residue=none; residue_ok=1; else residue_ok=0; fi
  if awk -v a='docker_helper' -v b="$CONSTRAINT_MODULE" '$1 == a {x=1} $1 == b {y=1} END {exit((x && y) ? 0 : 1)}' "$modf"; then product_ok=1; else product_ok=0; fi
  if { seinfo --constrain fifo_file "$POLICYPATH" 2>/dev/null || true; } | sed 's/^[[:space:]]*//' \
      | { grep -Fx "$CONSTRAINT_STATEMENT" || true; } | grep -aq .; then constraint_ok=1; fi
  if [ "$policy" = "$P18_POLICY_SHA" ]; then policy_ok=1; fi
  if [ "$product_ok" = 1 ] && [ "$count" -gt 0 ]; then modules_ok=1; fi
  if [ "$enforcing" = Enforcing ]; then enforcing_ok=1; fi
  printf -v now '%(%s)T' -1
  if [ "$now" -ge "$P19C_RESTORATION_DEADLINE_EPOCH" ]; then deadline_ok=0; fi
  status="$(p19c_stage_restoration_classify "$rc" "$policy_ok" "$modules_ok" "$residue_ok" "$enforcing_ok" "$constraint_ok" "$deadline_ok")"
  python3 - "$EVIDENCE_DIR/stage${P19C_STAGE}-restoration.json" "$status" "$reason" "$policy" "$modules_sha" \
    "$count" "$enforcing" "$residue" "$constraint_ok" "$deadline_ok" "$rc" "$product_ok" <<'P19CREST'
import json, sys
out, status, reason, policy, modules_sha, count, enforcing, residue, constraint_ok, deadline_ok, rc, product_ok = sys.argv[1:13]
doc = {
  "status": status, "reason": reason,
  "policy_sha256": policy, "modules_sha256": modules_sha,
  "modules_count": int(count) if count.isdigit() else 0,
  "enforcing": enforcing, "diagnostic_residue": residue,
  "constraint_canonical": bool(int(constraint_ok)), "deadline_ok": bool(int(deadline_ok)),
  "cleanup_rc": int(rc), "product_modules_present": bool(int(product_ok)),
  "restoration_deadline_epoch": int(sys.argv[13]) if len(sys.argv) > 13 else 0,
}
with open(out, "w", encoding="utf-8") as fh:
    json.dump(doc, fh, sort_keys=True, indent=2)
    fh.write("\n")
P19CREST
  printf 'R7-F12P19C-STAGE%s-RESTORATION=%s (reason=%s; policy_sha=%s; modules_count=%s; enforcing=%s; residue=%s; constraint=%s; deadline_ok=%s; cleanup_rc=%s)\n' \
    "$P19C_STAGE" "$status" "$reason" "$policy" "$count" "$enforcing" "$residue" "$constraint_ok" "$deadline_ok" "$rc"
  [ "$status" = VERIFIED ]
}
p19c_stage_write_metadata_and_checkpoint() {
  local stage="$P19C_STAGE" assessment="$EVIDENCE_DIR/stage${P19C_STAGE}-assessment.txt"
  local comp_json="$EVIDENCE_DIR/stage${stage}-composition.json"
  local retained=""
  case "$stage" in 2b|3) retained="$EVIDENCE_DIR/stage2b-retained-composition.json" ;; esac
  p19c_stage_write_composition_metadata "$stage" "$comp_json" "$retained"
  local script; script="$(p19c_checkpoint_script)"
  local meta="$STATE_DIR/stage${stage}-checkpoint-metadata.json"
  python3 - "$stage" "$EVIDENCE_DIR" "$STATE_DIR" "$comp_json" "$assessment" "$P19C_INPUT_CHECKPOINT_PATH" "$P19C_INPUT_CHECKPOINT_SHA" "$meta" <<'P19CMETA'
import json, os, re, sys
stage, ev, state_dir, comp_path, assessment, input_cp, input_sha, out = sys.argv[1:9]
order = ["1a", "1b", "2a", "2b", "3"]
idx = order.index(stage)
identity = json.load(open(os.path.join(ev, f"stage{stage}-identity.json"), encoding="utf-8"))
comp = json.load(open(comp_path, encoding="utf-8"))
rest_path = os.path.join(ev, f"stage{stage}-restoration.json")
if os.path.isfile(rest_path):
    restoration = json.load(open(rest_path, encoding="utf-8"))
else:
    restoration = {"status": "UNRESOLVED", "reason": "restoration-evidence-missing", "deadline_ok": False}
assertions = {}
for line in open(os.path.join(state_dir, f"stage{stage}-assertions.tsv"), encoding="utf-8"):
    parts = line.rstrip("\n").split("\t")
    if len(parts) == 3:
        assertions[parts[0]] = {"result": parts[1], "value": parts[2] or "missing",
                                "evidence": os.path.basename(assessment)}
def read_file(path, default=""):
    try:
        return open(path, encoding="utf-8").read().strip()
    except Exception:
        return default
def state_key_file(name, default=""):
    return read_file(os.path.join(state_dir, name), default)
def ev_file(name, default=""):
    return read_file(os.path.join(ev, name), default)
def nonempty_or_none(value):
    return value if value else "none"
def status_value(text):
    m = re.search(r"^state-(?:w|c)-status=(.+)$", text, re.M)
    return m.group(1) if m else text
base_modules = state_key_file("base-modules-sha256") or restoration.get("modules_sha256", "")
state = {
    "policy_sha_base": state_key_file("policy-sha-base"),
    "base_modules_sha256": base_modules,
    "accepted_r3_policy_sha256": state_key_file("accepted-r3-policy-sha256"),
}
if stage != "1a":
    state["p19c_b_prospective_policy_sha"] = state_key_file("p19c-b-prospective-policy-sha")
    state["p19c_c_prospective_policy_sha"] = state_key_file("p19c-c-prospective-policy-sha")
    state["candidate_binary_sha256"] = state_key_file("p19c-candidate-binary-sha256") \
        or ev_file("p19c-installed-binary-new.sha256")
if stage in ("1a", "1b"):
    state["baseline_rpm_sha256"] = state_key_file("p19c-baseline-rpm-sha256",
        os.environ.get("F12P19C_BASELINE_RPM_SHA256", ""))
    state["baseline_binary_sha256"] = state_key_file("p19c-baseline-binary-sha256",
        ev_file("p19c-installed-binary-baseline.sha256"))
if stage == "1b":
    state["c_status"] = status_value(ev_file("c-status.txt"))
if stage in ("2a", "2b", "3"):
    state["c_status"] = status_value(ev_file("c-status.txt"))
if stage == "2a":
    ledger = ev_file("w-withdrawal-ledger.tsv")
    ids = [line.split("\t", 1)[0] for line in ledger.splitlines() if line.strip()]
    state["w_completed_arms"] = ",".join(ids)
    state["w_ledger_rows"] = ledger
    state["w_kept_rows"] = nonempty_or_none(state_key_file("p19c-kept.txt"))
    state["w_removable_rows"] = nonempty_or_none(state_key_file("p19c-removable.txt"))
    state["w_conditional_rows"] = nonempty_or_none(state_key_file("p19c-conditional.txt"))
if stage == "2b":
    ledger = ev_file("w-withdrawal-ledger.tsv")
    ids = [line.split("\t", 1)[0] for line in ledger.splitlines() if line.strip()]
    state["w_completed_arms"] = ",".join(ids)
    state["w_ledger_rows"] = ledger
    state["kept_rows"] = nonempty_or_none(state_key_file("p19c-kept.txt"))
    state["w_kept_policy_sha256"] = state_key_file("p19c-w-kept-policy-sha")
    state["w_status"] = status_value(ev_file("w-status.txt"))
if stage == "3":
    state["kept_rows"] = nonempty_or_none(state_key_file("p19c-kept.txt"))
    state["w_status"] = status_value(ev_file("w-status.txt"))
    state["final_policy_sha"] = os.environ.get("P19C_FINAL_POLICY_SHA", "")
if idx == 0:
    ic = {"stage": "none", "sha256": "none", "path": "none"}
    lineage = []
else:
    prev = order[idx - 1]
    ic = {"stage": prev, "sha256": input_sha, "path": f"p19c-checkpoint-stage{prev}.json"}
    prev_doc = json.load(open(input_cp, encoding="utf-8"))
    lineage = list(prev_doc.get("lineage", [])) + [{"stage": prev, "sha256": input_sha}]
mismatch_path = os.path.join(ev, "expectation-mismatches.txt")
mis = sum(1 for l in open(mismatch_path, encoding="utf-8", errors="replace") if " MISMATCH" in l) if os.path.isfile(mismatch_path) else 0
conf_path = os.path.join(ev, "conflicts.txt")
conf = sum(1 for _ in open(conf_path, encoding="utf-8", errors="replace")) if os.path.isfile(conf_path) else 0
all_assert_pass = all(v["result"] == "PASS" for v in assertions.values())
result = "PASS" if (mis == 0 and conf == 0 and all_assert_pass) else "FAIL"
rest_status = restoration.get("status", "UNRESOLVED")
if rest_status != "VERIFIED":
    status = "RESTORATION_FAILED"
elif result == "PASS":
    status = "STAGE_PASS"
else:
    status = "STAGE_FAIL"
doc = {
  "schema": "r7-f12p19c-checkpoint/v2",
  "stage": stage,
  "stage_name": {"1a": "P0/A", "1b": "B/C", "2a": "W arms 1-10",
                 "2b": "W arms 11-21 + retained", "3": "V/Z"}[stage],
  "status": status,
  "source_commit": identity["source_commit"],
  "diagnostic_contract": identity["diagnostic_contract"],
  "reference": identity["reference"],
  "candidates": identity["candidates"],
  "input_checkpoint": ic,
  "lineage": lineage,
  "composition": comp,
  "mandatory_assertions": assertions,
  "stage_result": {"result": result, "mismatches": mis, "conflicts": conf,
                   "notes": "stage result only; not an overall P19c verdict"},
  "restoration": restoration,
  "state": state,
}
with open(out, "w", encoding="utf-8") as fh:
    json.dump(doc, fh, sort_keys=True, indent=2)
    fh.write("\n")
P19CMETA
  python3 "$script" create --metadata "$meta" --evidence-dir "$EVIDENCE_DIR" \
    --output "$EVIDENCE_DIR/p19c-checkpoint-stage${stage}.json" > "$STATE_DIR/stage${stage}-checkpoint-create.txt" 2>&1
  local __crc=$?
  cat "$STATE_DIR/stage${stage}-checkpoint-create.txt"
  return "$__crc"
}
p19c_stage_finalize() { # reason
  local reason="${1:-stage-success}" restore_rc=0 create_rc=0 final_rc=0 status="" stage_verdict=""
  trap - EXIT
  P19C_RESTORING=1
  p19c_stage_restore_verify "$reason" || restore_rc=$?
  P19C_RESTORING=0
  p19c_stage_eval_assertions
  P19C_FINAL_POLICY_SHA="$(policy_sha 2>/dev/null || echo missing)"
  export P19C_FINAL_POLICY_SHA
  p19c_stage_write_metadata_and_checkpoint || create_rc=$?
  if [ -f "$EVIDENCE_DIR/p19c-checkpoint-stage${P19C_STAGE}.json" ]; then
    status="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("status",""))' \
      "$EVIDENCE_DIR/p19c-checkpoint-stage${P19C_STAGE}.json" 2>/dev/null || true)"
  fi
  if [ "$P19C_STAGE" = 3 ]; then
    if [ "$status" = STAGE_PASS ]; then
      local script sha3
      script="$(p19c_checkpoint_script)"
      sha3="$(sha256sum "$EVIDENCE_DIR/p19c-checkpoint-stage3.json" | awk '{print $1}')"
      python3 "$script" aggregate --checkpoint "$EVIDENCE_DIR/p19c-checkpoint-stage3.json" \
        --expected-sha "$sha3" --chain-dir "$EVIDENCE_DIR/p19c-checkpoint-chain" \
        --output "$EVIDENCE_DIR/p19c-final-verdict.json" > "$EVIDENCE_DIR/stage3-final-aggregate.txt" 2>&1 || final_rc=$?
    else
      final_rc=1
    fi
  fi
  if [ "$status" = STAGE_PASS ]; then stage_verdict=PASS; else stage_verdict="FAILED (stage-status=${status:-CHECKPOINT_FAILED})"; fi
  printf 'R7-F12P19C-STAGE%s-VERDICT=%s (stage-only result; not overall P19c PASS)\n' "$P19C_STAGE" "$stage_verdict"
  if [ "$P19C_STAGE" = 3 ]; then
    if [ "$status" = STAGE_PASS ] && [ "$final_rc" = 0 ]; then
      printf 'R7-F12P19C-VERDICT=PASS (staged P19c final aggregation: stages 1a,1b,2a,2b,3 PASS; reference policy restored; checkpoint chain verified)\n'
    else
      printf 'R7-F12P19C-VERDICT=FAILED (staged P19c final aggregation failed: stage3_status=%s aggregate_rc=%s; raw evidence retained)\n' \
        "$status" "$final_rc"
    fi
  fi
  P19C_STAGE_ACTIVE=0
  P19C_STAGE_FINALIZED=1
  [ "$create_rc" = 0 ] && [ "$status" = STAGE_PASS ] && [ "$final_rc" = 0 ]
}
p19c_stage_exit_trap() {
  local rc=$?
  trap - EXIT
  if [ "${P19C_STAGE_FINALIZED:-0}" = 1 ]; then return 0; fi
  if [ "${P19C_STAGE_ACTIVE:-0}" != 1 ]; then
    p19c_cleanup_trap || true
    return 0
  fi
  printf 'stage_exit_rc=%s\n' "$rc" > "$EVIDENCE_DIR/stage${P19C_STAGE}-failure.txt"
  p19c_stage_finalize "stage-failure-exit-rc-${rc}" || true
  exit "$rc"
}
p19c_stage_control_selftest() {
  local tmp exp rest res rc
  tmp="$(mktemp -d /tmp/p19c-stage-control-selftest.XXXXXX)"
  mkdir -p "$tmp/ev"
  read -r exp rest < <(p19c_stage_deadline_calc 1000 660 90 20)
  [ "$exp" = 1550 ] && [ "$rest" = 1640 ] || { rm -rf "$tmp"; fail "stage deadline arithmetic mismatch exp=$exp rest=$rest"; }
  res="$(p19c_stage_restoration_classify 0 1 1 1 1 1 1)"
  [ "$res" = VERIFIED ] || { rm -rf "$tmp"; fail "restoration classification expected VERIFIED got $res"; }
  res="$(p19c_stage_restoration_classify 0 1 1 1 1 1 0)"
  [ "$res" = UNRESOLVED ] || { rm -rf "$tmp"; fail "restoration deadline failure was not classified UNRESOLVED"; }
  res="$(p19c_stage_restoration_classify 0 0 1 1 1 1 1)"
  [ "$res" = UNRESOLVED ] || { rm -rf "$tmp"; fail "restoration policy mismatch was not classified UNRESOLVED"; }
  [ "$(p19c_stage_prev 1b)" = 1a ] && [ "$(p19c_stage_prev 2a)" = 1b ] \
    && [ "$(p19c_stage_prev 2b)" = 2a ] && [ "$(p19c_stage_prev 3)" = 2b ] \
    || { rm -rf "$tmp"; fail "five-stage predecessor order is inconsistent"; }
  ! p19c_stage_prev 1a 2>/dev/null \
    || { rm -rf "$tmp"; fail "stage 1a unexpectedly has a predecessor"; }
  local save_ev="${EVIDENCE_DIR:-}" save_deadline="${P19C_EXPERIMENT_DEADLINE_EPOCH:-0}" save_restore_deadline="${P19C_RESTORATION_DEADLINE_EPOCH:-0}" save_restoring="${P19C_RESTORING:-0}"
  EVIDENCE_DIR="$tmp/ev"
  P19C_RESTORING=0
  P19C_EXPERIMENT_DEADLINE_EPOCH=1
  rc=0
  ( p19c_stage_check_deadline test-expired ) 2>/dev/null || rc=$?
  [ "$rc" != 0 ] && grep -aq 'point=test-expired' "$EVIDENCE_DIR/stage-deadline-failure.txt" \
    || { EVIDENCE_DIR="$save_ev"; P19C_EXPERIMENT_DEADLINE_EPOCH="$save_deadline"; P19C_RESTORATION_DEADLINE_EPOCH="$save_restore_deadline"; P19C_RESTORING="$save_restoring"; rm -rf "$tmp"; fail "experiment deadline was not enforced"; }
  P19C_RESTORING=1
  P19C_RESTORATION_DEADLINE_EPOCH=9999999999
  p19c_stage_check_deadline test-restoration-ok || { EVIDENCE_DIR="$save_ev"; P19C_EXPERIMENT_DEADLINE_EPOCH="$save_deadline"; P19C_RESTORATION_DEADLINE_EPOCH="$save_restore_deadline"; P19C_RESTORING="$save_restoring"; rm -rf "$tmp"; fail "restoration window rejected a valid call"; }
  EVIDENCE_DIR="$save_ev"; P19C_EXPERIMENT_DEADLINE_EPOCH="$save_deadline"; P19C_RESTORATION_DEADLINE_EPOCH="$save_restore_deadline"; P19C_RESTORING="$save_restoring"
  rm -rf "$tmp"
  printf 'P19C-STAGE-CONTROL-SELFTEST=PASS\n'
}
# ---- historical-control qualification (one bounded VM run; no Stage 1/2/3 work) ----
P19C_QUAL_HIST_A_ALLOW_SHA='2bba0f4e09ac355b0a618abac65ff1820e88abe4f52e959ee1095e4597c57644'
P19C_QUAL_HIST_B_ALLOW_SHA='d9d1d3dd474b2d049fd0367ce653f60b3981fa97e638173b76e95d02c1406ec2'
P19C_QUAL_HIST_A_MODULES_SHA='07d55916a0e5d468459a6507c104dbcc92b868a41960a04563a03b706ce84b89'
P19C_QUAL_HIST_B_MODULES_SHA='62492c9678f0d6fa982a115cc2d3ef8c306762f8a88c85acfa828d855eb65e7b'
P19C_QUAL_HIST_MCS_SHA='9b72085cd4a70e5c9219396efc8c2e46e22fab91dd5ef17a8c74faa10239809b'
P19C_QUAL_HIST_ATTR_WORKLOAD_SHA='99f410bd20875093b5f8e07248d41e52d17283b4fca1a95f726dd5e5030f44ab'
P19C_QUAL_HIST_ATTR_BUILDKITD_SHA='91cd7ea601fa1c7f37bffbf9958ca0f1b2ab558c52f14fc8c37771d4fc8468c3'
P19C_QUAL_HIST_ATTR_SNAP_SHA='7417477eca1ee9325419dae6c9ca935f8662144faf6238c4be321f4f3f0e7539'
P19C_QUAL_HIST_ATTR_SNAPROOT_SHA='3a9714508c8b0a52732853ead7326c23b4924d5c066ff562031060e66f533f4a'
P19C_QUAL_HIST_ATTR_BUILDER_SHA='fbf6fd2b14f237454aa02bb3dd995fae81749e3996367bb63818a72b84ecf2c1'
P19C_QUAL_HIST_ATTR_INIT_SHA='9dfd328cd3d631c07ee9a89819c90bba99ba38070bf31594b7c08d5dd8724034'
P19C_QUAL_HIST_NET_SHA='5aeeb07547e3c1f5f5f5f8d435fbd2621536c78be960c0051f6299402a55d6e5'
P19C_QUAL_HIST_A_POLICY_SHA='f1f9a28e3d5fa91f566602e791f700c75e9266ded2cb31c821ec7e7501e4b8a3'
P19C_QUAL_HIST_B_POLICY_SHA='2075e859d1a1fe959adf133e1dd78866bac1948f2a2dc1fa672e8a51ea439eb3'

p19c_qualify_validate() {
  local exp rest
  [[ "$P19C_SOURCE_COMMIT" =~ ^[0-9a-f]{40}$ ]] || conflict "qualification requires R7_SOURCE_COMMIT"
  read -r exp rest < <(p19c_stage_deadline_calc "$P19C_STAGE_START_EPOCH" "$P19C_OUTER_TIMEOUT" "$P19C_RESTORATION_RESERVE" "$P19C_STAGE_SAFETY")
  P19C_EXPERIMENT_DEADLINE_EPOCH="$exp"
  P19C_RESTORATION_DEADLINE_EPOCH="$rest"
  [ "$P19C_RESTORATION_DEADLINE_EPOCH" -gt "$P19C_EXPERIMENT_DEADLINE_EPOCH" ] \
    || conflict "qualification restoration deadline must exceed experiment deadline"
}
p19c_qualify_record() { # name result expected measured
  printf '%s\t%s\t%s\t%s\n' "$1" "$2" "${3:-}" "${4:-}" >> "$EVIDENCE_DIR/qualification-historical-comparison.tsv"
  return 0
}
p19c_qualify_compare_file_sha() { # name file expected
  local got
  if [ ! -f "$2" ]; then p19c_qualify_record "$1" FAIL "$3" missing; return 1; fi
  got="$(sha256sum "$2" | awk '{print $1}')"
  if [ "$got" = "$3" ]; then p19c_qualify_record "$1" PASS "$3" "$got"; else p19c_qualify_record "$1" FAIL "$3" "$got"; return 1; fi
}
p19c_qualify_capture_pure_base() {
  semodule -l 2>/dev/null | LC_ALL=C sort > "$EVIDENCE_DIR/qualification-pure-base-modules.txt"
  {
    echo "policy_sha256=$(policy_sha)"
    echo "modules_sha256=$(sha256sum "$EVIDENCE_DIR/qualification-pure-base-modules.txt" | awk '{print $1}')"
    echo "modules_count=$(wc -l < "$EVIDENCE_DIR/qualification-pure-base-modules.txt" | tr -d ' ')"
    echo "wrapper_sha256=$(sha256sum "$WRAP" 2>/dev/null | awk '{print $1}')"
    echo "pp_sha256=$(sha256sum "$SHIP_PP" 2>/dev/null | awk '{print $1}')"
    echo "pinned_runtime_sha256=$(sha256sum "$PINNED_RUNTIME" 2>/dev/null | awk '{print $1}')"
    echo "enforcing=$(getenforce 2>/dev/null || true)"
  } > "$EVIDENCE_DIR/qualification-pure-base.txt"
}
p19c_qualify_evaluate() {
  local fail=0 mis conf
  : > "$EVIDENCE_DIR/qualification-historical-comparison.tsv"
  # P0 strict assertions and reference identity (candidate RPM container delta only)
  p19c_qualify_record p0.authorization_selftest PASS PASS "$(p19c_ev_safe p0.authorization-selftest)"
  [ "$(p19c_ev_safe p0.authorization-selftest)" = PASS ] || fail=1
  p19c_qualify_record p0.policy_sha_base PASS "$P18_POLICY_SHA" "$(cat "$STATE_DIR/policy-sha-base" 2>/dev/null || true)"
  [ "$(cat "$STATE_DIR/policy-sha-base" 2>/dev/null || true)" = "$P18_POLICY_SHA" ] || fail=1
  p19c_qualify_record p0.pp_digest PASS "$P18_PP_SHA" "$(sha256sum "$SHIP_PP" 2>/dev/null | awk '{print $1}')"
  [ "$(sha256sum "$SHIP_PP" 2>/dev/null | awk '{print $1}')" = "$P18_PP_SHA" ] || fail=1
  p19c_qualify_record p0.wrapper_digest PASS "$P18_WRAPPER_SHA" "$(sha256sum "$WRAP" 2>/dev/null | awk '{print $1}')"
  [ "$(sha256sum "$WRAP" 2>/dev/null | awk '{print $1}')" = "$P18_WRAPPER_SHA" ] || fail=1
  p19c_qualify_record p0.pinned_runtime_digest PASS "$P18_RUNTIME_SHA" "$(sha256sum "$PINNED_RUNTIME" 2>/dev/null | awk '{print $1}')"
  [ "$(sha256sum "$PINNED_RUNTIME" 2>/dev/null | awk '{print $1}')" = "$P18_RUNTIME_SHA" ] || fail=1
  [ "$(p19c_ev_safe p0.pure-store-workload-type)" = absent ] || fail=1
  p19c_qualify_record p0.pure_store_workload_type_absent PASS absent "$(p19c_ev_safe p0.pure-store-workload-type)"
  [ "$(p19c_mis_result p0.pure-store-refusal-exact-context-gate)" = MATCH ] || fail=1
  p19c_qualify_record p0.pure_store_refusal_gate PASS ctx "$(p19c_ev_safe p0.pure-store-refusal-gate)"
  [ "$(p19c_ev_safe p0.fifo-constraint)" = canonical ] || fail=1
  p19c_qualify_record p0.fifo_constraint PASS canonical "$(p19c_ev_safe p0.fifo-constraint)"
  local idgate; idgate="$(p19c_ev_safe p0.identity-gate)"
  case "$idgate" in *candidate\ RPM\ package\ digest\ differs*) : ;; *) fail=1 ;; esac
  p19c_qualify_record p0.identity_gate_reference PASS 64d136/candidate-only-delta "$idgate"
  p19c_qualify_record p0.reconstructed_rpm_sha256 PASS "$F12P19C_BASELINE_RPM_SHA256" "$(p19c_ev_safe p0.baseline-rpm-sha256)"
  [ "$(p19c_ev_safe p0.baseline-rpm-sha256)" = "$F12P19C_BASELINE_RPM_SHA256" ] || fail=1
  # Phase A positive control + effective authority/policy composition anchors
  p19c_qualify_record a.canonical_build_rc PASS 0 "$(p19c_arm_rc_safe a-canonical)"
  [ "$(p19c_arm_rc_safe a-canonical)" = 0 ] || fail=1
  p19c_qualify_record a.image_verified PASS yes "$(p19c_ev_safe a.image-verified)"
  [ "$(p19c_ev_safe a.image-verified)" = yes ] || fail=1
  p19c_qualify_record a.composition_policy_sha PASS "$P19C_QUAL_HIST_A_POLICY_SHA" "$(p19c_ev_safe a.composition-policy-sha)"
  [ "$(p19c_ev_safe a.composition-policy-sha)" = "$P19C_QUAL_HIST_A_POLICY_SHA" ] || fail=1
  p19c_qualify_compare_file_sha a.loaded_allow "$EVIDENCE_DIR/a-loaded-allow.txt" "$P19C_QUAL_HIST_A_ALLOW_SHA" || fail=1
  p19c_qualify_compare_file_sha a.modules "$EVIDENCE_DIR/a-modules.txt" "$P19C_QUAL_HIST_A_MODULES_SHA" || fail=1
  p19c_qualify_compare_file_sha a.mcs_members "$EVIDENCE_DIR/a-mcs-members.txt" "$P19C_QUAL_HIST_MCS_SHA" || fail=1
  p19c_qualify_compare_file_sha a.net_inventory "$EVIDENCE_DIR/a-net-inventory-check.txt" "$P19C_QUAL_HIST_NET_SHA" || fail=1
  p19c_qualify_compare_file_sha a.attr_workload "$EVIDENCE_DIR/a-attrs-docker_helper_builder_workload_t.txt" "$P19C_QUAL_HIST_ATTR_WORKLOAD_SHA" || fail=1
  p19c_qualify_compare_file_sha a.attr_buildkitd "$EVIDENCE_DIR/a-attrs-docker_helper_buildkitd_t.txt" "$P19C_QUAL_HIST_ATTR_BUILDKITD_SHA" || fail=1
  p19c_qualify_compare_file_sha a.attr_snap "$EVIDENCE_DIR/a-attrs-docker_helper_builder_snap_t.txt" "$P19C_QUAL_HIST_ATTR_SNAP_SHA" || fail=1
  p19c_qualify_compare_file_sha a.attr_snaproot "$EVIDENCE_DIR/a-attrs-docker_helper_builder_snaproot_t.txt" "$P19C_QUAL_HIST_ATTR_SNAPROOT_SHA" || fail=1
  p19c_qualify_compare_file_sha a.attr_builder "$EVIDENCE_DIR/a-attrs-docker_helper_builder_t.txt" "$P19C_QUAL_HIST_ATTR_BUILDER_SHA" || fail=1
  p19c_qualify_compare_file_sha a.attr_init "$EVIDENCE_DIR/a-attrs-init_t.txt" "$P19C_QUAL_HIST_ATTR_INIT_SHA" || fail=1
  # Phase B C-11 negative control + attributable post-export /proc/stat failure
  local brc bcls braw
  brc="$(p19c_arm_rc_safe b-prospective)"
  [ "$brc" != 0 ] && [ "$brc" != missing ] || fail=1
  p19c_qualify_record b.prospective_build_rc_nonzero PASS nonzero "$brc"
  bcls="$(sed -n 's/^classification=//p' "$EVIDENCE_DIR/b-prospective-procstat-classification.txt" 2>/dev/null | head -1)"
  [ "$bcls" = fatal-c11-reproduced ] || fail=1
  p19c_qualify_record b.procstat_classification PASS fatal-c11-reproduced "${bcls:-missing}"
  braw="$EVIDENCE_DIR/b-prospective.raw"
  if grep -aqF '#6 DONE' "$braw" && grep -aqF 'Internal: open /proc/stat: permission denied' "$braw"; then
    p19c_qualify_record b.post_export_procstat_failure PASS attributable post-export-procstat-failure
  else
    p19c_qualify_record b.post_export_procstat_failure FAIL attributable missing; fail=1
  fi
  if grep -aq 'procstat_denied_read_avcs=1' "$EVIDENCE_DIR/b-prospective-procstat-classification.txt" 2>/dev/null; then
    p19c_qualify_record b.procstat_read_avc PASS 1 present
  else
    p19c_qualify_record b.procstat_read_avc FAIL 1 missing; fail=1
  fi
  p19c_qualify_record b.prospective_policy_sha PASS "$P19C_QUAL_HIST_B_POLICY_SHA" "$(p19c_ev_safe b.prospective-policy-sha)"
  [ "$(p19c_ev_safe b.prospective-policy-sha)" = "$P19C_QUAL_HIST_B_POLICY_SHA" ] || fail=1
  p19c_qualify_compare_file_sha b.loaded_allow "$EVIDENCE_DIR/b-prospective-loaded-allow.txt" "$P19C_QUAL_HIST_B_ALLOW_SHA" || fail=1
  p19c_qualify_compare_file_sha b.modules "$EVIDENCE_DIR/b-prospective-modules.txt" "$P19C_QUAL_HIST_B_MODULES_SHA" || fail=1
  p19c_qualify_compare_file_sha b.mcs_members "$EVIDENCE_DIR/b-prospective-mcs-members.txt" "$P19C_QUAL_HIST_MCS_SHA" || fail=1
  p19c_qualify_compare_file_sha b.net_inventory "$EVIDENCE_DIR/b-prospective-net-inventory-check.txt" "$P19C_QUAL_HIST_NET_SHA" || fail=1
  p19c_qualify_compare_file_sha b.attr_workload "$EVIDENCE_DIR/b-prospective-attrs-docker_helper_builder_workload_t.txt" "$P19C_QUAL_HIST_ATTR_WORKLOAD_SHA" || fail=1
  mis="$(p19c_mis_count)"; conf="$(p19c_conflict_count)"
  if [ "$mis" = 0 ]; then p19c_qualify_record stage.no_mismatch PASS 0 "$mis"; else p19c_qualify_record stage.no_mismatch FAIL 0 "$mis"; fail=1; fi
  if [ "$conf" = 0 ]; then p19c_qualify_record stage.no_conflicts PASS 0 "$conf"; else p19c_qualify_record stage.no_conflicts FAIL 0 "$conf"; fail=1; fi
  return "$fail"
}
p19c_qualify_check_restoration() {
  local base_sha mods_sha count now_sha now_mods now_count status
  base_sha="$(sed -n 's/^policy_sha256=//p' "$EVIDENCE_DIR/qualification-pure-base.txt" | head -1)"
  mods_sha="$(sed -n 's/^modules_sha256=//p' "$EVIDENCE_DIR/qualification-pure-base.txt" | head -1)"
  count="$(sed -n 's/^modules_count=//p' "$EVIDENCE_DIR/qualification-pure-base.txt" | head -1)"
  now_sha="$(policy_sha 2>/dev/null || echo missing)"
  semodule -l 2>/dev/null | LC_ALL=C sort > "$EVIDENCE_DIR/qualification-restored-modules.txt" || true
  now_mods="$(sha256sum "$EVIDENCE_DIR/qualification-restored-modules.txt" | awk '{print $1}')"
  now_count="$(wc -l < "$EVIDENCE_DIR/qualification-restored-modules.txt" | tr -d ' ')"
  status="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("status",""))' "$EVIDENCE_DIR/stage0-restoration.json" 2>/dev/null || echo missing)"
  {
    echo "restoration_json_status=$status"
    echo "base_policy_sha256=$base_sha"
    echo "restored_policy_sha256=$now_sha"
    echo "base_modules_sha256=$mods_sha"
    echo "restored_modules_sha256=$now_mods"
    echo "base_modules_count=$count"
    echo "restored_modules_count=$now_count"
    echo "wrapper_sha256=$(sha256sum "$WRAP" 2>/dev/null | awk '{print $1}')"
    echo "pp_sha256=$(sha256sum "$SHIP_PP" 2>/dev/null | awk '{print $1}')"
    echo "pinned_runtime_sha256=$(sha256sum "$PINNED_RUNTIME" 2>/dev/null | awk '{print $1}')"
  } > "$EVIDENCE_DIR/qualification-restoration-proof.txt"
  p19c_qualify_record restoration.json_status PASS VERIFIED "$status"
  p19c_qualify_record restoration.policy_sha256 PASS "$base_sha" "$now_sha"
  p19c_qualify_record restoration.modules_sha256 PASS "$mods_sha" "$now_mods"
  p19c_qualify_record restoration.modules_count PASS "$count" "$now_count"
  [ "$status" = VERIFIED ] && [ "$now_sha" = "$base_sha" ] && [ "$now_mods" = "$mods_sha" ] && [ "$now_count" = "$count" ]
}
p19c_qualify_finalize() { # mode reason
  local mode="${1:-success}" reason="${2:-qualification-success}" restore_rc=0 eval_rc=0 rest_rc=0 verdict=FAILED
  trap - EXIT
  P19C_RESTORING=1
  p19c_stage_restore_verify "$reason" || restore_rc=$?
  P19C_RESTORING=0
  if [ "$mode" = success ]; then
    p19c_qualify_evaluate || eval_rc=1
    p19c_qualify_check_restoration || rest_rc=1
    if [ "$restore_rc" = 0 ] && [ "$eval_rc" = 0 ] && [ "$rest_rc" = 0 ]; then verdict=PASS; fi
  else
    printf 'qualification_failure_reason=%s\n' "$reason" > "$EVIDENCE_DIR/qualification-failure.txt"
  fi
  {
    echo "qualification_verdict=$verdict"
    echo "mode=$mode"
    echo "reason=$reason"
    echo "stage_restoration_rc=$restore_rc"
    echo "historical_eval_rc=$eval_rc"
    echo "restoration_check_rc=$rest_rc"
    echo "source_commit=$P19C_SOURCE_COMMIT"
    echo "reconstructed_baseline_rpm_sha256=$F12P19C_BASELINE_RPM_SHA256"
    echo "historical_baseline_rpm_sha256=$P18_RPM_SHA"
    echo "reconstructed_baseline_binary_sha256=$(sha256sum /usr/bin/docker-helper 2>/dev/null | awk '{print $1}')"
    echo "historical_baseline_binary_sha256=$P18_WRAPPER_SHA"
    echo "compiled_pp_sha256=$(sha256sum "$SHIP_PP" 2>/dev/null | awk '{print $1}')"
    echo "historical_compiled_pp_sha256=$P18_PP_SHA"
    echo "pinned_runtime_sha256=$(sha256sum "$PINNED_RUNTIME" 2>/dev/null | awk '{print $1}')"
    echo "historical_pinned_runtime_sha256=$P18_RUNTIME_SHA"
  } > "$EVIDENCE_DIR/qualification-summary.txt"
  cat "$EVIDENCE_DIR/qualification-summary.txt"
  printf 'R7-F12P19C-QUALIFY-VERDICT=%s (historical-control qualification; reason=%s; restoration_rc=%s; historical_eval_rc=%s)\n' \
    "$verdict" "$reason" "$restore_rc" "$eval_rc"
  P19C_STAGE_ACTIVE=0
  P19C_STAGE_FINALIZED=1
  [ "$verdict" = PASS ]
}
p19c_qualify_exit_trap() {
  local rc=$?
  trap - EXIT
  if [ "${P19C_STAGE_FINALIZED:-0}" = 1 ]; then return 0; fi
  if [ "${P19C_STAGE_ACTIVE:-0}" != 1 ]; then
    p19c_cleanup_trap || true
    return 0
  fi
  set +e
  p19c_qualify_finalize failure "qualification-failure-exit-rc-${rc}" || true
  exit "$rc"
}
p19c_qualify_main() {
  P19C_STAGE=0
  p19c_qualify_validate
  P19C_STAGE_ACTIVE=1
  p19c_stage_check_deadline "before-qualification-p0"
  r7_boundary phase-start "phase=qualification-p0"
  phase_p0
  r7_boundary phase-end "phase=qualification-p0"
  p19c_qualify_capture_pure_base
  p19c_stage_check_deadline "before-qualification-a"
  r7_boundary phase-start "phase=qualification-a"
  p19c_phase_a
  r7_boundary phase-end "phase=qualification-a"
  p19c_stage_check_deadline "before-qualification-b"
  r7_boundary phase-start "phase=qualification-b"
  p19c_phase_b
  r7_boundary phase-end "phase=qualification-b"
  p19c_qualify_finalize success qualification-success
}
# ---- P19c phase driver ----
if [ "$P19C_EMIT_COMPOSITION" = 1 ]; then
  trap - EXIT
  p19c_write_files
  p19c_verify_files
  printf 'P19C-COMPOSITION-BASE=%s\n' "$STATE_DIR/p19c-base.cil"
  printf 'P19C-COMPOSITION-CANDIDATES=%s\n' "$STATE_DIR/p19c-candidates.tsv"
  printf 'P19C-COMPOSITION-PROMOTION-IDS=%s\n' "${P19C_PROMOTION_IDS[*]}"
  printf 'P19C-COMPOSITION-PREFIX-IDS=%s\n' "${P19C_PREFIX_IDS[*]}"
  printf 'P19C-COMPOSITION-OMITTED-IDS=%s\n' "${P19C_OMITTED_IDS[*]}"
  exit 0
fi
if [ "$P19C_QUERY_SELFTEST" = 1 ]; then
  trap - EXIT
  p19c_query_selftest
  exit 0
fi
if [ "${R7_POLLER_TERMINATION_SELFTEST:-0}" = 1 ]; then
  p18_poller_termination_selftest
  exit 0
fi
if [ "${R7_POLLER_INTERRUPT_SELFTEST:-0}" = 1 ]; then
  p18_poller_interrupt_selftest
fi
if [ "${R7_POLLER_SELFTEST:-0}" = 1 ]; then
  p18_poller_selftest
  p19c_config_poller_selftest
  exit 0
fi
p19c_batch_selftest() {
  local __tmp __save_path="$PATH" __save_ev="$EVIDENCE_DIR" __save_state="$STATE_DIR"
  __tmp="$(mktemp -d /tmp/p19c-batch-selftest.XXXXXX)"
  mkdir -p "$__tmp/bin" "$__tmp/ev" "$__tmp/state"
  cat > "$__tmp/bin/semodule" <<'FAKE_SEMODULE'
#!/bin/bash
printf '%s\n' "$*" >> "$FAKE_SEMODULE_LOG"
case "$1" in
  -l) cat "$FAKE_SEMODULE_STATE" ;;
  -X)
    op="$3"; shift 3
    if [ "$op" = "-i" ]; then
      for f in "$@"; do
        b="$(basename "$f" .cil)"
        printf '%s 1.0\n' "$b" >> "$FAKE_SEMODULE_STATE"
      done
    elif [ "$op" = "-r" ]; then
      for m in "$@"; do
        grep -v "^$m 1.0$" "$FAKE_SEMODULE_STATE" > "$FAKE_SEMODULE_STATE.tmp" || true
        mv "$FAKE_SEMODULE_STATE.tmp" "$FAKE_SEMODULE_STATE"
      done
    fi
    ;;
  -r)
    shift
    for m in "$@"; do
      grep -v "^$m 1.0$" "$FAKE_SEMODULE_STATE" > "$FAKE_SEMODULE_STATE.tmp" || true
      mv "$FAKE_SEMODULE_STATE.tmp" "$FAKE_SEMODULE_STATE"
    done
    ;;
  *) exit 9 ;;
esac
FAKE_SEMODULE
  chmod +x "$__tmp/bin/semodule"
  : > "$__tmp/state/modules.txt"
  : > "$__tmp/state/calls.log"
  export FAKE_SEMODULE_STATE="$__tmp/state/modules.txt"
  export FAKE_SEMODULE_LOG="$__tmp/state/calls.log"
  EVIDENCE_DIR="$__tmp/ev"
  STATE_DIR="$__tmp/state"
  PATH="$__tmp/bin:$PATH"
  p19c_write_files
  : > "$STATE_DIR/p19c-rows.txt"
  printf 'C-19\nC-20\n' > "$STATE_DIR/p19c-rows.txt"
  p19c_rebuild_composition "$STATE_DIR/p19c-rows.txt"
  [ "$(grep -c '^-X 400 -i ' "$FAKE_SEMODULE_LOG")" = 1 ] \
    || { PATH="$__save_path"; EVIDENCE_DIR="$__save_ev"; STATE_DIR="$__save_state"; rm -rf "$__tmp"; fail "batch composition did not use one semodule load transaction"; }
  grep -q -- '-X 400 -i .*p19c_prospective.cil .*row_c_19.cil .*row_c_20.cil' "$FAKE_SEMODULE_LOG" \
    || { PATH="$__save_path"; EVIDENCE_DIR="$__save_ev"; STATE_DIR="$__save_state"; rm -rf "$__tmp"; fail "batch composition load omitted modules"; }
  [ "$(grep -c '^docker_helper_diag_f12p19c_' "$FAKE_SEMODULE_STATE")" = 3 ] \
    || { PATH="$__save_path"; EVIDENCE_DIR="$__save_ev"; STATE_DIR="$__save_state"; rm -rf "$__tmp"; fail "batch composition did not list all modules"; }
  p19c_unload_p19c
  [ "$(grep -c '^-r docker_helper_diag_f12p19c_' "$FAKE_SEMODULE_LOG")" = 1 ] \
    || { PATH="$__save_path"; EVIDENCE_DIR="$__save_ev"; STATE_DIR="$__save_state"; rm -rf "$__tmp"; fail "batch composition removal was not one semodule transaction"; }
  [ ! -s "$FAKE_SEMODULE_STATE" ] \
    || { PATH="$__save_path"; EVIDENCE_DIR="$__save_ev"; STATE_DIR="$__save_state"; rm -rf "$__tmp"; fail "batch composition removal left modules"; }
  PATH="$__save_path"
  EVIDENCE_DIR="$__save_ev"
  STATE_DIR="$__save_state"
  rm -rf "$__tmp"
  printf 'P19C-BATCH-SELFTEST=PASS\n'
}
if [ "$P19C_BATCH_SELFTEST" = 1 ]; then
  trap - EXIT
  p19c_batch_selftest
  exit 0
fi
if [ "$P19C_STAGE_CONTROL_SELFTEST" = 1 ]; then
  trap - EXIT
  p19c_stage_control_selftest
  exit 0
fi
if [ "$P19C_SELFTEST" = 1 ]; then
  p19c_write_files
  p19c_verify_files
  printf 'P19C-AUTHORIZATION-SELFTEST=PASS\n'
  exit 0
fi
p19c_write_files
p19c_query_prereq_script >/dev/null
p19c_checkpoint_script >/dev/null
if [ "$P19C_QUALIFY" = 1 ]; then
  trap 'p19c_qualify_exit_trap' EXIT
else
  p19c_stage_persist_input
  trap 'p19c_stage_exit_trap' EXIT
fi
p19c_ref_restore_environment
heal_marks
if [ "$P19C_QUALIFY" = 1 ]; then
  if p19c_qualify_main; then
    say "R7-F12-P19c historical qualification completed"
    exit 0
  else
    say "R7-F12-P19c historical qualification failed"
    exit 1
  fi
fi
p19c_stage_setup
declare -a P19C_STAGE_PHASES=()
case "$P19C_STAGE" in
  1a) P19C_STAGE_PHASES=(phase_p0 p19c_phase_a) ;;
  1b) P19C_STAGE_PHASES=(p19c_phase_b p19c_phase_c) ;;
  2a) P19C_STAGE_PHASES=(p19c_phase_w_full) ;;
  2b) P19C_STAGE_PHASES=(p19c_phase_w_remaining) ;;
  3) P19C_STAGE_PHASES=(p19c_phase_v p19c_phase_z) ;;
esac
for PHASE_FN in "${P19C_STAGE_PHASES[@]}"; do
  p19c_stage_check_deadline "before-$PHASE_FN"
  r7_boundary phase-start "phase=$PHASE_FN stage=${P19C_STAGE}"
  "$PHASE_FN"
  r7_boundary phase-end "phase=$PHASE_FN stage=${P19C_STAGE}"
done
if p19c_stage_finalize "stage${P19C_STAGE}-success"; then
  say "R7-F12-P19c staged harness completed (stage ${P19C_STAGE})"
  exit 0
else
  say "R7-F12-P19c staged harness failed (stage ${P19C_STAGE})"
  exit 1
fi
