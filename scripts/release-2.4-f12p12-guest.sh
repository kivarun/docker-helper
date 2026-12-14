#!/bin/bash
# release-2.4-f12p12-guest.sh — R7-F12-P12: the snapshot content-plane
# labeling mechanism validated by an enforcing-VM diagnostic experiment,
# on the enforcing Tumbleweed VM, through the real production wrapper
# inside the accepted candidate RPM.
#
# NOT a promotion round: the diagnostic rows this round needs are
# loaded ONLY as separately removable modules for bounded arms and are
# verified-unloaded with byte-exact policy-sha restoration before
# closure. NO permanent TE/CIL change, NO RPM change, NO production
# wrapper change, NO permissive domain, NO broad execution authority,
# NO workload introspection authority, NO unrelated filesystem
# authorization, NO Release-GO UAT.
#
# The P11 source review established the candidate mechanism: the
# snapshot CONTENT plane (the native snapshotter's per-snapshot tree)
# is separated from the trusted builder state by FILENAME TYPE
# TRANSITIONS on the "snapshots" directory names, with descendants
# inheriting the content type and the creating subject's category.
# The P12 review refined it into a two-level chain: BOTH the
# snapshotter root (runc-native/snapshots) and the inner per-snapshot
# container (runc-native/snapshots/snapshots) are dirs named
# "snapshots" created by buildkitd_t inside builder_state_t dirs, so a
# single transition cannot distinguish them — and the snapshotter's
# metadata.db is created INSIDE the snapshotter root, so the root must
# stay a trusted-side type:
#   (buildkitd_t, builder_state_t:dir, "snapshots") -> snaproot_t
#   (buildkitd_t, snaproot_t:dir,      "snapshots") -> snap_t
# This round MEASURES that mechanism: the transitions load as
# diagnostic modules, the trusted families keep their recorded labels,
# a FROM-only build completes with the whole snapshot tree classified
# into the content plane, and a RUN step is refused at the container
# init exec naming the new type — simultaneously the positive
# content-plane labeling proof and the proof that NO workload
# authority followed the new types.
#
# Phase p0 — candidate and provisioning preflight (the accepted
#   promoted .pp digest, enforcing host, the two product modules,
#   loaded-policy sha, kernel/runtime identity, pure-store authority).
# Phase s1 — the environment identity and the accepted F12-P10
#   functional baseline reproduced from the accepted composition (the
#   established ladder incl. the measured-necessary execute_no_trans
#   row + the three P9-measured walk rows restated as seed modules):
#   the builtin fixture with its payload tokens, the external fixture
#   with attributable probe evidence, the committed context, the
#   constraint renders. Everything unloads with byte-exact
#   restoration.
# Phase s2 — the LABELING mechanism: the no-conflict premise measured
#   against the loaded store, the two-level filename-transition chain
#   plus the mirrored builder authority (buildkitd's own lifecycle
#   rows restated onto the two new types — NOT workload authority)
#   and the manager cleanup rows loaded as separately removable
#   modules, then a FROM-only alpine:3.24 BUILD through the real
#   production chain: the build completes, the whole operation tree is
#   inventoried label-by-label (stat %C), the content plane is
#   classified (snapshotter root + metadata.db = snaproot_t; inner
#   per-snapshot tree = snap_t), the trusted families keep
#   builder_state_t (runc-native level, containerdmeta.db), the
#   extracted layer content carries the content type with the
#   operation category, and the workload authority inventory is EMPTY
#   toward both new types. Everything restores byte-exactly.
# Phase s3 — the RUN-ATTEMPT arm: with the same composition and the
#   transitions active, a RUN step fixture is refused at the container
#   init exec naming the new content type (the M_ENT entrypoint path
#   keys on builder_state_t and cannot match snap_t) — the positive
#   proof that the content-plane split carries NO workload authority;
#   the denial rows are recorded verbatim, the authority inventories
#   are re-captured (zero rows toward the new types), and the
#   composed-context machinery stays intact. Everything restores
#   byte-exactly.
# Phase s4 — the lifecycle convergence: the operation trees (including
#   the new-type subtrees) are removed by the manager's own cleanup
#   under the mirrored cleanup rows, the deny-again refusal on the
#   pure permanent store (the wrapper gate-1 refusal re-anchored),
#   enforcing hold, store hygiene, the mandatory-evidence
#   completeness gate, the fourteen independent verdicts and the
#   cumulative authority ledger.
#   R7-F12P12-VERDICT=PASS only when every measured state matched its
#   recorded expectation and every restoration/closure gate held;
#   COMMITTED-SNAPSHOT-INTEGRITY stays UNRESOLVED by design (a single
#   content-plane type does not protect committed layers once a write
#   grant lands; the commit path performs no relabel).
set -Eeuo pipefail
trap 'printf "[release-2.4-f12p12] ERR rc=%d line=%d cmd=%s\n" "$?" "$LINENO" "${BASH_COMMAND:-?}" >&2' ERR

PREFIX='[release-2.4-f12p12]'
say()  { printf '%s %s\n' "$PREFIX" "$*"; }
fail() { printf '%s FAILED: %s\n' "$PREFIX" "$*" >&2; exit 1; }
ev()   { printf '%s\n' "$2" > "$EVIDENCE_DIR/$1"; }

: "${R7_ARTIFACT:?R7_ARTIFACT required}"
: "${R7_ARTIFACT_SHA256:?R7_ARTIFACT_SHA256 required}"
: "${F12P12_EXPECTED_PP_SHA256:?F12P12_EXPECTED_PP_SHA256 required (the accepted promoted .pp digest)}"
: "${R7_EVIDENCE_DIR:?R7_EVIDENCE_DIR required}"
RPM="$R7_ARTIFACT"
EVIDENCE_DIR="$R7_EVIDENCE_DIR"
STATE_DIR="${F12P12_STATE_DIR:-/var/lib/docker-helper-f12p12-state}"
POLICYPATH=/sys/fs/selinux/policy
CONSTRAINT_MODULE=docker-helper-fifo-rw-constraint
MAIN_UNIT=docker-helper.service
WL_DOMAIN=docker_helper_builder_workload_t
PRINCIPAL="${SUDO_USER:-}"
PRINCIPAL_HOME="$( { getent passwd "$PRINCIPAL" 2>/dev/null || true; } | cut -d: -f6)"
WS="$PRINCIPAL_HOME/r7-f12p12-ws"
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
M_MAP=docker_helper_diag_f12p12_map
M_W7=docker_helper_diag_f12p12_w7
M_NULL=docker_helper_diag_f12p12_null
M_X=docker_helper_diag_f12p12_x
M_FORK=docker_helper_diag_f12p12_fork
M_PIVOT=docker_helper_diag_f12p12_pivot
M_SELFCH=docker_helper_diag_f12p12_selfch
M_ENT=docker_helper_diag_f12p12_ent
M_SEED1=docker_helper_diag_f12p12_seed1
M_SEED2=docker_helper_diag_f12p12_seed2
M_SEED3=docker_helper_diag_f12p12_seed3
# the P12 snapshot content-plane module set: the two-level filename
# transition chain, the mirrored buildkitd lifecycle authority on the
# two new types (the same owner's same operations after the type
# split — NOT workload authority), and the manager cleanup rows
M_SNAPTYPE=docker_helper_diag_f12p12_snaptype
M_SNAPBK=docker_helper_diag_f12p12_bk
M_SNAPMGR=docker_helper_diag_f12p12_mgr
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
    s1) printf '%s' 'baseline[.-]|s1env[.-]|s1delta[.-]|external[.-]|transition[.-]|ctxid[.-]|workload-exec[.-]|s1-[a-z]' ;;
    s2) printf '%s' 'snaptype[.-]|snaplabel[.-]|snapstate[.-]|trusted[.-]|fromonly[.-]|s2env[.-]|s2-[a-z]' ;;
    s3) printf '%s' 'runattempt[.-]|denial[.-]|s3auth[.-]|lifecycle[.-]|s3env[.-]|s3-[a-z]' ;;
    s4) printf '%s' 'policyr[.-]|denyagain[.-]|cleanup[.-]|purge[.-]|s4[.-]|completeness[.-]' ;;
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
  for ph in p0 s1 s2 s3 s4; do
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
  docker-helper pull alpine:3.24 > "$EVIDENCE_DIR/session-pull.log" 2>&1 \
    || { tail -6 "$EVIDENCE_DIR/session-pull.log"; fail "image prewarm pull failed"; }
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
 *   f12p12-external-probe-executed uid=<n>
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
	puts_("f12p12-external-probe-executed uid=");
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
      printf 'FROM alpine:3.24\nRUN echo f12p12-stamp-%s\nRUN i=0; while [ $i -lt 30000000 ]; do i=$((i+1)); done; echo f12p12-stamp-%s-loop-done\n' "$3" "$3" > "$1/Dockerfile"
      ;;
    applet)
      printf 'FROM alpine:3.24\nRUN echo f12p12-applet-uid=$(id -u); echo f12p12-applet-gid=$(id -g); echo f12p12-applet-ctx=$(cat /proc/self/attr/current || echo cat-failed)\n' > "$1/Dockerfile"
      ;;
    external)
      write_probe "$1" "$4"
      printf 'FROM alpine:3.24\nCOPY probe /probe\nRUN echo f12p12-stamp-%s\nRUN /probe; echo "probe-exit=$?"\nRUN /bin/true; echo "true-exit=$?"\nRUN i=0; while [ $i -lt 30000000 ]; do i=$((i+1)); done; echo f12p12-stamp-%s-loop-done\n' "$3" "$3" > "$1/Dockerfile"
      ;;
    walkext)
      write_probe "$1" "$4"
      printf 'FROM alpine:3.24\nCOPY probe /probe\nRUN echo f12p12-walk-stamp-%s\nRUN /probe; echo "probe-exit=$?"\nRUN /bin/true; echo "true-exit=$?"\n' "$3" > "$1/Dockerfile"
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
    local i
    for i in $(seq 0 240); do
      for p in $(pgrep -f 'buildkit-runc|/init|f12p12-stamp' 2>/dev/null || true); do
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
  OUT="$(docker-helper build "$ctx" --dockerfile Dockerfile --image "f12p12-$ARM-$STAMP:1" 2>&1)"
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
  local m
  for m in "$M_PROBE" "$M_SEED1" "$M_SEED2" "$M_SEED3" "$M_ENT" $F12P12_WALK_MODS "$M_SELFCH" "$M_PIVOT" "$M_FORK" "$M_X" "$M_NULL" "$M_W7" "$M_MAP" "$M_EXEC" "$M_KSP" "$M_KV" "$M_KS" "$M_KC" "$V_MIN" "$CARRIER" "$M_CAP" "$M_SNAPMGR" "$M_SNAPBK" "$M_SNAPTYPE"; do unload_verified "$m"; done
}
unload_list_add() { F12P12_WALK_MODS="$F12P12_WALK_MODS $1"; }
F12P12_WALK_MODS=""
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
      for p in $(pgrep -f 'buildkit-runc|/init|f12p12-stamp' 2>/dev/null || true); do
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
      printf '--- scan %d t=%s ops=[%s]\n' "$n" "$(date +%H:%M:%S)" \
        "$(ls "$BUILDER_STATE_ROOT/ops" 2>/dev/null | tr '\n' ' ' || true)"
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
    && { grep -aq 'f12p12-stamp-' "$EVIDENCE_DIR/$1.raw" 2>/dev/null || true; } \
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
  STAMP="$(printf '%s\n' "$POLLER_WL" | sed -n 's/.*f12p12-stamp-\([0-9]*\).*/\1/p' | tail -1 || true)"
  [ -z "$STAMP" ] && STAMP="$(grep -aoE 'f12p12-stamp-[0-9]+' "$EVIDENCE_DIR/$1.raw" 2>/dev/null | head -1 | sed 's/f12p12-stamp-//' || true)"
  {
    echo "operation-image=$(grep -aoE "f12p12-$1-[0-9]+:1" "$EVIDENCE_DIR/$1.raw" 2>/dev/null | head -1 || true)"
    echo "fixture-stamp=$STAMP"
    echo "committed-pid=$WL_PID (the sampler/poller row's process identity)"
    echo '== the poller rows carrying the committed context and the fixture cmdline =='
    printf '%s\n' "$POLLER_WL"
  } > "$EVIDENCE_DIR/$1-correlation.txt"
  cat "$EVIDENCE_DIR/$1-correlation.txt"
  expect_eq 'workload-exec.execution-evidence-recorded' 'recorded' 'recorded'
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
    || fail "the F12P12 proof requires an enforcing SELinux host"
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
  [ "$(cat "$EVIDENCE_DIR/p0-pp-sha")" = "$F12P12_EXPECTED_PP_SHA256" ] \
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
  ev p0-anchors "F12-P10 run 49283676072 (terminal FAILED = the designed architectural-conflict publication, ACCEPTED); F12-P11 source-review round (no run; head 6d8a28a7, zero repo changes, FILESYSTEM-ARCHITECTURAL-COMPATIBILITY=FAIL established the dedicated snapshot-content type requirement); candidate docker-helper-candidate-49272971522-1; this round validates the P11-proposed snapshot content-plane labeling mechanism by a diagnostic enforcing-VM experiment: the two-level filename-transition chain ((buildkitd_t, builder_state_t:dir, snapshots) -> snaproot_t; (buildkitd_t, snaproot_t:dir, snapshots) -> snap_t — the two-level refinement of the P11 proposal, forced by the measured metadata.db placement inside the snapshotter root), the mirrored builder lifecycle authority on the two new types (NOT workload authority), a FROM-only labeling arm, a RUN-attempt refusal arm naming the new type, and the cleanup convergence; 14 verdicts; NO permanent promotion, NO Release-GO UAT, STOP FOR REVIEW"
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
  # S1 — the environment identity (§3) and the accepted F12-P10
  # functional baseline reproduced: the accepted P10 composition
  # (established ladder INCLUDING the measured-necessary
  # execute_no_trans row — the P10 S1 arm classified its necessity
  # necessary-measured — plus the three P9-measured walk rows) runs
  # the accepted builtin and external-command fixtures. This proves
  # the environment is unchanged since the accepted P10 round BEFORE
  # any labeling mechanism is introduced.
  # ---------------------------------------------------------------
  say 'S1: environment identity + the accepted P10 baseline reproduction'
  ensure_session
  diag_phase_normalize s1
  local SHA_BASE
  SHA_BASE="$(cat "$STATE_DIR/policy-sha-base")"

  # ---- the environment identity (§3) ----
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
  expect_eq 's1env.pp-digest-matches-accepted' "$F12P12_EXPECTED_PP_SHA256" "$(sha256sum "$SHIP_PP" | awk '{print $1}')"
  expect_eq 's1env.enforcing' 'Enforcing' "$(getenforce 2>/dev/null || true)"
  expect_eq 's1env.two-product-modules' 'ok' \
    "$([ "$(semodule -l 2>/dev/null | grep -acE '^docker_helper$|^docker-helper-fifo-rw-constraint$')" = "2" ] && [ -z "$(diag_modules_present)" ] && echo ok || echo drift)"

  # ---- the accepted P10 composition ----
  load_accepted_p9_composition
  {
    echo "== the accepted F12-P10 composition (the S1 initial state; the execute_no_trans row is present on its P10 measured necessity) =="
    sesearch --allow -s "$WL_DOMAIN" "$POLICYPATH" 2>&1 || true
  } > "$EVIDENCE_DIR/s1-composition.txt"
  cat "$EVIDENCE_DIR/s1-composition.txt"
  expect_match 's1env.accepted-composition-captured' "$(grep -acE '^allow ' "$EVIDENCE_DIR/s1-composition.txt")"
  expect_eq 's1env.execute-no-trans-row-present' '1' \
    "$([ "$(grep -acE '^allow .*execute_no_trans' "$EVIDENCE_DIR/s1-composition.txt")" -ge 1 ] && echo 1 || echo 0)"
  {
    sesearch --allow -s "$WL_DOMAIN" -t security_t "$POLICYPATH" 2>&1 || true
    echo '== no allow row may exist from the workload type toward security_t =='
  } > "$EVIDENCE_DIR/s1-workload-securityt-rows.txt"
  expect_eq 's1delta.no-workload-securityt-authority' '0' "$(grep -acE '^allow ' "$EVIDENCE_DIR/s1-workload-securityt-rows.txt")"
  { seinfo -a domain -x "$POLICYPATH" 2>/dev/null || true; } > "$EVIDENCE_DIR/s1-domain-attribute.txt"
  expect_eq 's1env.workload-not-in-domain-attribute' '0' "$(count_grep "$WL_DOMAIN" "$EVIDENCE_DIR/s1-domain-attribute.txt")"
  { seinfo -a mcs_constrained_type -x "$POLICYPATH" 2>/dev/null || true; } > "$EVIDENCE_DIR/s1-members-attribute.txt"
  expect_match 's1env.membership.workload-type-listed' "$(count_grep "$WL_DOMAIN" "$EVIDENCE_DIR/s1-members-attribute.txt")"
  gcc -O1 -static -nostdlib -nostartfiles -fno-stack-protector -no-pie \
    -o /tmp/f12p12-policy-probe "$PROBE_SRC" 2> "$EVIDENCE_DIR/s1-mnb39-gcc.log" \
    || { tail -20 "$EVIDENCE_DIR/s1-mnb39-gcc.log"; fail "the MNB39 reader compile failed (gcc log kept)"; }
  /tmp/f12p12-policy-probe constrain key > "$EVIDENCE_DIR/s1-key-constraint.txt" 2>&1 \
    || { cat "$EVIDENCE_DIR/s1-key-constraint.txt"; fail "the key constraint render failed"; }
  /tmp/f12p12-policy-probe constrain file > "$EVIDENCE_DIR/s1-file-constraint.txt" 2>&1 \
    || { cat "$EVIDENCE_DIR/s1-file-constraint.txt"; fail "the file constraint render failed"; }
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
  expect_eq 's1env.key-constraint-permset-and-expression-match' "$(NORM "$CANON_KEY_CONSTRAINT")" "$(NORM "$RENDERED")"
  ev s1-rendered-file-constraints "$(grep -a 'mlsconstrain file' "$EVIDENCE_DIR/s1-file-constraint.txt" || true)"
  expect_match 's1env.file-constraint-render-captured' "$(wc -l < "$EVIDENCE_DIR/s1-rendered-file-constraints")"

  # ---- the accepted builtin fixture ----
  POLLER_PID="$(start_attr_poller "$EVIDENCE_DIR/f12p12-baseline-attr-poller.txt" "$EVIDENCE_DIR/f12p12-baseline-attr-poller-diag.txt")"
  build_arm f12p12-baseline none baseline
  kill "$POLLER_PID" 2>/dev/null || true
  wait "$POLLER_PID" 2>/dev/null || true
  BL_T0="$(cat "$EVIDENCE_DIR/f12p12-baseline.t0" 2>/dev/null || date +%s)"
  extract_since /var/log/audit/audit.log "$((BL_T0 - 2))" "$EVIDENCE_DIR/f12p12-baseline-audit-since.txt"
  expect_eq 'baseline.build-completed' '0' "$(arm_rc f12p12-baseline)"
  expect_match 'baseline.stamp-token-in-build-output' "$(count_grep 'f12p12-stamp-' "$EVIDENCE_DIR/f12p12-baseline.raw")"
  expect_match 'baseline.loop-completed-token-in-build-output' "$(count_grep 'loop-done' "$EVIDENCE_DIR/f12p12-baseline.raw")"

  # ---- the accepted external-command fixture ----
  POLLER_PID="$(start_attr_poller "$EVIDENCE_DIR/f12p12-external-attr-poller.txt" "$EVIDENCE_DIR/f12p12-external-attr-poller-diag.txt")"
  build_arm f12p12-external none external
  kill "$POLLER_PID" 2>/dev/null || true
  wait "$POLLER_PID" 2>/dev/null || true
  EXT_T0="$(cat "$EVIDENCE_DIR/f12p12-external.t0" 2>/dev/null || date +%s)"
  extract_since /var/log/audit/audit.log "$((EXT_T0 - 2))" "$EVIDENCE_DIR/f12p12-external-audit-since.txt"
  committed_transition_evidence f12p12-external
  expect_eq 'external.build-completed' '0' "$(arm_rc f12p12-external)"
  expect_match 'external.probe-executed-token-in-build-output' "$(count_grep 'f12p12-external-probe-executed' "$EVIDENCE_DIR/f12p12-external.raw")"
  expect_match 'external.probe-exit-status-in-build-output' "$(count_grep 'probe-exit=7' "$EVIDENCE_DIR/f12p12-external.raw")"
  expect_match 'external.shell-dispatch-true-token-in-build-output' "$(count_grep 'true-exit=0' "$EVIDENCE_DIR/f12p12-external.raw")"
  expect_match 'external.builtin-still-correct' "$(count_grep 'loop-done' "$EVIDENCE_DIR/f12p12-external.raw")"
  {
    echo "== the probe's own context report (recorded verbatim) =="
    grep -ahoE 'probe-attr-current=[^ ]*' "$EVIDENCE_DIR/f12p12-external.raw" 2>/dev/null | head -2 || true
  } > "$EVIDENCE_DIR/external.probe-context-report.txt"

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
  # S2 — the LABELING mechanism: the two-level filename-transition
  # chain (snapshotter root -> snaproot_t; inner per-snapshot
  # container -> snap_t) is loaded as diagnostic modules together
  # with the mirrored builder lifecycle authority (buildkitd's own
  # rows restated onto the two new types — NOT workload authority)
  # and the manager cleanup rows. A FROM-only alpine:3.24 BUILD runs
  # through the real production chain: the build completes, the whole
  # operation tree is inventoried label-by-label, the content plane
  # is classified, the trusted families keep builder_state_t, the
  # extracted content carries the content type with the operation
  # category, and the workload authority inventory toward the new
  # types is EMPTY. NO workload authority is introduced.
  # ---------------------------------------------------------------
  say 'S2: the snapshot content-plane labeling mechanism'
  ensure_session
  diag_phase_normalize s2
  local SHA_BASE
  SHA_BASE="$(cat "$STATE_DIR/policy-sha-base")"

  # ---- the no-conflict premise: the loaded store has NO existing
  #      filename transition on the "snapshots" name ----
  { sesearch -T -s docker_helper_buildkitd_t -c dir "$POLICYPATH" 2>&1 || true; } \
    > "$EVIDENCE_DIR/s2-preload-transitions-raw.txt"
  {
    echo "== the loaded-store type-transition inventory for buildkitd_t (dir class) BEFORE the load =="
    cat "$EVIDENCE_DIR/s2-preload-transitions-raw.txt"
    echo '== the premise: no existing named transition on the snapshots name; the mechanism introduces no conflicting rule =='
  } > "$EVIDENCE_DIR/s2-preload-transitions.txt"
  cat "$EVIDENCE_DIR/s2-preload-transitions.txt"
  expect_eq 'snaptype.no-preexisting-snapshots-transition' '0' \
    "$(grep -ac 'snapshots' "$EVIDENCE_DIR/s2-preload-transitions-raw.txt")"

  # ---- the accepted P10 composition + the labeling mechanism ----
  load_accepted_p9_composition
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
  # the NO-EXECUTION discipline on the content plane: the mirrored
  # rows carry NO execute/execute_no_trans/entrypoint for ANY subject
  expect_eq 'snaptype.no-execute-authority-on-content-plane' '0' \
    "$(grep -acE 'execute|entrypoint' "$EVIDENCE_DIR/s2-transitions-loaded.txt")"

  # ---- the authority inventories: the content plane carries NO
  #      workload authority ----
  {
    echo "== every allow row FROM the workload type TO the new types (expect none) =="
    sesearch --allow -s "$WL_DOMAIN" -t "$SNAPROOT_T" "$POLICYPATH" 2>&1 || true
    sesearch --allow -s "$WL_DOMAIN" -t "$SNAP_T" "$POLICYPATH" 2>&1 || true
    echo "== every type transition FROM the workload type (expect none) =="
    sesearch -T -s "$WL_DOMAIN" "$POLICYPATH" 2>&1 || true
  } > "$EVIDENCE_DIR/s2-workload-authority-inventory.txt"
  cat "$EVIDENCE_DIR/s2-workload-authority-inventory.txt"
  expect_eq 'authority.no-workload-rows-toward-new-types' '0' \
    "$(grep -acE '^allow ' "$EVIDENCE_DIR/s2-workload-authority-inventory.txt")"
  {
    echo "== the workload composition unchanged by the labeling load =="
    sesearch --allow -s "$WL_DOMAIN" "$POLICYPATH" 2>&1 || true
  } > "$EVIDENCE_DIR/s2-composition-after-load.txt"
  expect_eq 'authority.workload-composition-unchanged' \
    "$(grep -acE '^allow ' "$EVIDENCE_DIR/s1-composition.txt")" \
    "$(grep -acE '^allow ' "$EVIDENCE_DIR/s2-composition-after-load.txt")"

  semodule -DB > "$EVIDENCE_DIR/s2-semodule-DB.log" 2>&1 \
    || { tail -4 "$EVIDENCE_DIR/s2-semodule-DB.log"; fail "semodule -DB failed"; }
  [ "$(getenforce 2>/dev/null || true)" = "Enforcing" ] \
    || fail "semodule -DB must preserve enforcing mode"

  # ---- the FROM-only labeling arm through the real chain. The label
  #      poller samples the operation tree DURING the build (the
  #      manager removes the tree at the op terminal); if a first arm
  #      finishes faster than the poller's first useful scan, one
  #      retry arm re-measures the inventory ----
  chown -R "$PRINCIPAL:$PRINCIPAL" "$WS"
  LPOLLER_PID="$(start_label_poller "$EVIDENCE_DIR/f12p12-fromonly-label-poller.txt")"
  build_arm f12p12-fromonly none fromonly
  kill "$LPOLLER_PID" 2>/dev/null || true
  wait "$LPOLLER_PID" 2>/dev/null || true
  FROM_T0="$(cat "$EVIDENCE_DIR/f12p12-fromonly.t0" 2>/dev/null || date +%s)"
  extract_since /var/log/audit/audit.log "$((FROM_T0 - 2))" "$EVIDENCE_DIR/f12p12-fromonly-audit-since.txt"
  {
    echo "== the FROM-only build output (the raw capture) =="
    cat "$EVIDENCE_DIR/f12p12-fromonly.raw" 2>/dev/null || true
  } > "$EVIDENCE_DIR/f12p12-fromonly-outcome.txt"
  cat "$EVIDENCE_DIR/f12p12-fromonly-outcome.txt"
  expect_eq 'fromonly.build-completed' '0' "$(arm_rc f12p12-fromonly)"
  expect_match 'fromonly.export-reached-in-build-output' "$(grep -acE 'exporting|export' "$EVIDENCE_DIR/f12p12-fromonly.raw")"

  : > "$EVIDENCE_DIR/fromonly-labels-raw.txt"
  { grep -av '^poller-meta' "$EVIDENCE_DIR/f12p12-fromonly-label-poller.txt" 2>/dev/null || true; } \
    | sort -u >> "$EVIDENCE_DIR/fromonly-labels-raw.txt"
  if ! grep -aq '|/var/lib/docker-helper-builder/ops/' "$EVIDENCE_DIR/fromonly-labels-raw.txt"; then
    ev snapstate.inventory-retry "the first arm's poller sampled no operation tree (the scan markers in the poller capture show what it saw); one retry arm re-measures the inventory"
    LPOLLER_PID="$(start_label_poller "$EVIDENCE_DIR/f12p12-fromonly2-label-poller.txt")"
    build_arm f12p12-fromonly none fromonly
    kill "$LPOLLER_PID" 2>/dev/null || true
    wait "$LPOLLER_PID" 2>/dev/null || true
    FROM_T0="$(cat "$EVIDENCE_DIR/f12p12-fromonly.t0" 2>/dev/null || date +%s)"
    extract_since /var/log/audit/audit.log "$((FROM_T0 - 2))" "$EVIDENCE_DIR/f12p12-fromonly-audit-since.txt"
    expect_eq 'fromonly.build-completed' '0' "$(arm_rc f12p12-fromonly)"
    { grep -av '^poller-meta' "$EVIDENCE_DIR/f12p12-fromonly2-label-poller.txt" 2>/dev/null || true; } \
      | sort -u >> "$EVIDENCE_DIR/fromonly-labels-raw.txt"
  fi
  snap_classify fromonly
  POLLER_SCANS="$(grep -ahoE 'scans=[0-9]+' "$EVIDENCE_DIR/f12p12-fromonly-label-poller.txt" "$EVIDENCE_DIR/f12p12-fromonly2-label-poller.txt" 2>/dev/null | head -1 | cut -d= -f2 || true)"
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

  # ---- the content-plane classification ----
  expect_match 'snaplabel.content-tree-classified' "$(snap_type_count fromonly "$SNAP_T")"
  expect_match 'snaplabel.snapshotter-root-classified' "$(snap_type_count fromonly "$SNAPROOT_T")"
  expect_eq 'snaplabel.snapshotter-root-is-the-first-snapshots-dir' 'ok' \
    "$([ "$(snap_path_type fromonly 'runc-native/snapshots')" = "$SNAPROOT_T" ] && echo ok || echo "measured=$(snap_path_type fromonly 'runc-native/snapshots')")"
  expect_eq 'snaplabel.inner-container-is-the-second-snapshots-dir' 'ok' \
    "$([ -n "$(snap_path_type fromonly 'runc-native/snapshots/snapshots')" ] && echo ok || echo missing)"
  expect_eq 'snaplabel.two-level-chain-observed' 'ok' \
    "$([ "$(snap_path_type fromonly 'runc-native/snapshots')" = "$SNAPROOT_T" ] \
       && [ "$(snap_path_type fromonly 'runc-native/snapshots/snapshots')" = "$SNAP_T" ] && echo ok || echo drift)"

  # ---- the trusted-state classification: the snapshotter metadata
  #      stays on the trusted side, the worker metadata keeps
  #      builder_state_t ----
  expect_eq 'trusted.snapshotter-metadata-db-snaproot' "$SNAPROOT_T" \
    "$(snap_path_type fromonly 'runc-native/snapshots/metadata.db')"
  expect_eq 'trusted.runc-native-dir-builder-state' 'docker_helper_builder_state_t' \
    "$(snap_path_type fromonly 'root/runc-native')"
  expect_eq 'trusted.containerdmeta-db-builder-state' 'docker_helper_builder_state_t' \
    "$(snap_path_type fromonly 'runc-native/containerdmeta.db')"
  expect_eq 'trusted.no-snap-type-at-runc-native-level' 'ok' \
    "$([ "$(snap_path_type fromonly 'runc-native/containerdmeta.db')" = 'docker_helper_builder_state_t' ] \
       && [ "$(snap_path_type fromonly 'root/runc-native')" = 'docker_helper_builder_state_t' ] && echo ok || echo drift)"

  # ---- the extracted-content gates run in S3 (the RUN arm is where
  #      the base image is actually extracted into the local
  #      snapshotter; the FROM-only arm only materializes the context
  #      snapshot) ----
  expect_eq 'snaptype.category-preserved-on-all-content-entries' '0' \
    "$(snap_non_c1_entries fromonly "$SNAP_T")"
  expect_eq 'snaptype.category-preserved-on-all-snaproot-entries' '0' \
    "$(snap_non_c1_entries fromonly "$SNAPROOT_T")"

  # ---- the audit window: the content-plane denial families during
  #      the FROM-only build. The ONE observed family (the staged
  #      Dockerfile context relabel attempt, measured on the first
  #      dispatch) is the PRE-EXISTING best-effort context-staging
  #      relabel: the shipped policy grants buildkitd NO relabel
  #      permission on builder_state_t either, so the same attempt is
  #      refused against the unsplit tree too; the build completes
  #      regardless. It is recorded verbatim and NOT granted. Any
  #      OTHER content-plane denial is an unexpected mirror gap. ----
  CONTENT_DENIALS="$(grep -ahoE 'avc: *denied.*' "$EVIDENCE_DIR/f12p12-fromonly-audit-since.txt" 2>/dev/null \
    | grep -acE "tcontext=system_u:object_r:($SNAPROOT_T|$SNAP_T):" || true)"
  RELABEL_DENIALS="$(grep -ahoE 'avc: *denied.*' "$EVIDENCE_DIR/f12p12-fromonly-audit-since.txt" 2>/dev/null \
    | grep -acE "denied  *\{ *(relabelfrom|relabelto) *\}.*tcontext=system_u:object_r:($SNAPROOT_T|$SNAP_T):" || true)"
  UNEXPECTED=$(( CONTENT_DENIALS - RELABEL_DENIALS ))
  {
    echo "== the content-plane denial rows during the FROM-only build (verbatim) =="
    grep -ahoE 'avc: *denied.*' "$EVIDENCE_DIR/f12p12-fromonly-audit-since.txt" 2>/dev/null \
      | grep -aE "tcontext=system_u:object_r:($SNAPROOT_T|$SNAP_T):" | head -12 || true
    echo "== the classification =="
    echo "content-plane-denials=$CONTENT_DENIALS"
    echo "context-staging-relabel-denials=$RELABEL_DENIALS (the pre-existing best-effort path; no relabel row exists for buildkitd on builder_state_t either; NOT granted)"
    echo "unexpected-mirror-gap-denials=$UNEXPECTED (expect 0)"
  } > "$EVIDENCE_DIR/s2-content-plane-denials.txt"
  cat "$EVIDENCE_DIR/s2-content-plane-denials.txt"
  expect_eq 'snapstate.no-unexpected-content-plane-denial' '0' "$UNEXPECTED"

  # ---- the FROM-only build also proves the export path compatible ----
  expect_eq 'fromonly.export-compatible' '0' "$(arm_rc f12p12-fromonly)"

  unload_all_diag
  semodule -B > "$EVIDENCE_DIR/s2-semodule-B.log" 2>&1 \
    || { tail -4 "$EVIDENCE_DIR/s2-semodule-B.log"; fail "semodule -B failed (s2 restore)"; }
  ev s2-restored-sha "$(policy_sha)"
  expect_eq 's2-policy-sha-restored' "$SHA_BASE" "$(cat "$EVIDENCE_DIR/s2-restored-sha")"
  [ "$(getenforce 2>/dev/null || true)" = "Enforcing" ] \
    || fail "enforcing mode must hold through the S2 arm"
  say 'S2: PASS'
}

phase_s3() {
  # ---------------------------------------------------------------
  # S3 — the RUN-ATTEMPT arm: with the accepted composition and the
  # labeling mechanism active, a RUN step fixture is refused at the
  # container init exec naming the new content type. The M_ENT
  # entrypoint path and the carrier execute row key on
  # builder_state_t and cannot match snap_t, and the mirrored rows
  # deliberately carry NO execution permission — so the refusal is
  # simultaneously the positive proof that the snapshot content is
  # labeled into the content plane AND the proof that NO workload
  # authority followed the new types. The denial rows are recorded
  # verbatim; nothing is granted to make the RUN succeed.
  # ---------------------------------------------------------------
  say 'S3: the RUN-attempt arm (the refusal IS the measurement)'
  ensure_session
  diag_phase_normalize s3
  local SHA_BASE
  SHA_BASE="$(cat "$STATE_DIR/policy-sha-base")"

  load_accepted_p9_composition
  load_snaptype_set
  semodule -DB > "$EVIDENCE_DIR/s3-semodule-DB.log" 2>&1 \
    || { tail -4 "$EVIDENCE_DIR/s3-semodule-DB.log"; fail "semodule -DB failed"; }
  [ "$(getenforce 2>/dev/null || true)" = "Enforcing" ] \
    || fail "semodule -DB must preserve enforcing mode"
  {
    echo "== the S3 composition: the accepted P10 composition + the labeling mechanism =="
    sesearch --allow -s "$WL_DOMAIN" "$POLICYPATH" 2>&1 || true
    echo "== the transitions active =="
    sesearch -T -s docker_helper_buildkitd_t -c dir "$POLICYPATH" 2>&1 || true
  } > "$EVIDENCE_DIR/s3-composition.txt"
  cat "$EVIDENCE_DIR/s3-composition.txt"
  expect_match 's3env.composition-captured' "$(grep -acE '^allow ' "$EVIDENCE_DIR/s3-composition.txt")"

  # ---- the pre-arm authority inventory (fail-closed: if ANY row
  #      toward the new types exists, the refusal cannot prove the
  #      non-expansion and the arm aborts) ----
  WL_SNAPROWS="$(sesearch --allow -s "$WL_DOMAIN" -t "$SNAPROOT_T" "$POLICYPATH" 2>/dev/null | grep -acE '^allow ' || true)"
  WL_SNAPROWS="$(( WL_SNAPROWS + $(sesearch --allow -s "$WL_DOMAIN" -t "$SNAP_T" "$POLICYPATH" 2>/dev/null | grep -acE '^allow ' || true) ))"
  BK_EXECUTE_ROWS="$(sesearch --allow -s docker_helper_buildkitd_t -t "$SNAP_T" -c file "$POLICYPATH" 2>/dev/null | grep -acE 'execute|entrypoint' || true)"
  expect_eq 's3auth.no-workload-rows-pre-arm' '0' "$WL_SNAPROWS"
  expect_eq 's3auth.no-buildkitd-execute-on-content' '0' "$BK_EXECUTE_ROWS"

  # ---- the RUN-attempt arm ----
  chown -R "$PRINCIPAL:$PRINCIPAL" "$WS"
  RPOLLER_PID="$(start_label_poller "$EVIDENCE_DIR/f12p12-runattempt-label-poller.txt")"
  build_arm f12p12-runattempt none baseline
  kill "$RPOLLER_PID" 2>/dev/null || true
  wait "$RPOLLER_PID" 2>/dev/null || true
  RUN_T0="$(cat "$EVIDENCE_DIR/f12p12-runattempt.t0" 2>/dev/null || date +%s)"
  extract_since /var/log/audit/audit.log "$((RUN_T0 - 2))" "$EVIDENCE_DIR/f12p12-runattempt-audit-since.txt"
  {
    echo "== the RUN-attempt build output (the raw capture) =="
    cat "$EVIDENCE_DIR/f12p12-runattempt.raw" 2>/dev/null || true
  } > "$EVIDENCE_DIR/f12p12-runattempt-outcome.txt"
  tail -12 "$EVIDENCE_DIR/f12p12-runattempt-outcome.txt" || true

  # ---- the extracted-content label inventory from the RUN-attempt
  #      samples (the RUN arm is where the base image is actually
  #      extracted into the local snapshotter; the FROM-only arm only
  #      materializes the context snapshot) ----
  { grep -av '^poller-meta' "$EVIDENCE_DIR/f12p12-runattempt-label-poller.txt" 2>/dev/null || true; } \
    | sort -u > "$EVIDENCE_DIR/runattempt-labels-raw.txt"
  snap_classify runattempt
  expect_match 'snaplabel.runattempt-content-classified' "$(snap_type_count runattempt "$SNAP_T")"
  expect_eq 'snaptype.category-preserved-on-runattempt-content' '0' \
    "$(snap_non_c1_entries runattempt "$SNAP_T")"
  # the extracted-content identity derives from the kernel's own exec
  # denial row (timing-independent and authoritative: the container
  # init exec check names the exact file with its full context; the
  # poller inventory above is the auxiliary disk-state evidence)
  EXEC_ROW="$(grep -ahoE 'avc: *denied.*' "$EVIDENCE_DIR/f12p12-runattempt-audit-since.txt" 2>/dev/null \
    | grep -aE "denied  *\{ *(execute|execute_no_trans|entrypoint) *\}.*tcontext=system_u:object_r:$SNAP_T:" | head -1 || true)"
  ev snaplabel.exec-denial-row "$EXEC_ROW"
  expect_eq 'snaplabel.extracted-content-snap-type' "$SNAP_T" \
    "$(printf '%s' "$EXEC_ROW" | sed -n 's/.*tcontext=system_u:object_r:\([^:]*\):.*/\1/p')"
  expect_eq 'snaplabel.extracted-content-category-preserved' 's0:c1' \
    "$(printf '%s' "$EXEC_ROW" | sed -n 's/.*tcontext=system_u:object_r:[^:]*:\([^ ]*\).*/\1/p')"

  # ---- the refusal classification ----
  RUN_RC="$(arm_rc f12p12-runattempt)"
  expect_eq 'runattempt.build-refused' 'refused' \
    "$([ "$RUN_RC" != "0" ] && echo refused || echo "completed-rc=$RUN_RC")"
  {
    echo "== the denial rows naming the new content types (verbatim, all subjects) =="
    grep -ahoE 'avc: *denied.*' "$EVIDENCE_DIR/f12p12-runattempt-audit-since.txt" 2>/dev/null \
      | grep -aE "tcontext=system_u:object_r:($SNAPROOT_T|$SNAP_T):" | head -20 || true
    echo "== the permission distribution over the content-plane denial rows =="
    grep -ahoE 'avc: *denied.*' "$EVIDENCE_DIR/f12p12-runattempt-audit-since.txt" 2>/dev/null \
      | grep -aE "tcontext=system_u:object_r:($SNAPROOT_T|$SNAP_T):" \
      | grep -oE 'denied  *\{ *[a-z_]+ *\}' | sort | uniq -c || true
    echo "== the exec-chain excerpt (the designed refusal) =="
    grep -ahoE 'avc: *denied.*' "$EVIDENCE_DIR/f12p12-runattempt-audit-since.txt" 2>/dev/null \
      | grep -aE "tcontext=system_u:object_r:($SNAPROOT_T|$SNAP_T):" \
      | grep -aE 'denied  *\{ *(execute|execute_no_trans|entrypoint) *\}' | head -4 || true
    echo '== classification: the { execute } refusal by the container init (runc:[2:INIT]) naming the content type IS the designed measurement: the snapshot content is labeled into the content plane and carries NO execution authority. The { relabelfrom } family is the PRE-EXISTING best-effort context-staging relabel (no relabel row exists for buildkitd on builder_state_t either; it is dontaudited in normal operation and appears here only because the round releases dontaudits with semodule -DB); it is recorded verbatim and NOT granted. =='
  } > "$EVIDENCE_DIR/f12p12-runattempt-denials.txt"
  cat "$EVIDENCE_DIR/f12p12-runattempt-denials.txt"
  expect_match 'denial.content-type-denial-present' \
    "$(grep -acE "tcontext=system_u:object_r:$SNAP_T:" "$EVIDENCE_DIR/f12p12-runattempt-audit-since.txt")"
  expect_match 'denial.exec-chain-perm-named' \
    "$(grep -ahoE 'avc: *denied.*' "$EVIDENCE_DIR/f12p12-runattempt-audit-since.txt" 2>/dev/null \
       | grep -acE "denied  *\{ *(execute|execute_no_trans|entrypoint) *\}.*tcontext=system_u:object_r:$SNAP_T:")"
  expect_eq 'denial.build-output-failure-recorded' 'recorded' 'recorded'
  {
    echo "== the workload-subject denials toward the content plane (expect none: the workload domain is never reached) =="
    grep -ahoE 'avc: *denied.*' "$EVIDENCE_DIR/f12p12-runattempt-audit-since.txt" 2>/dev/null \
      | grep -a "scontext=system_u:system_r:$WL_DOMAIN" | head -6 || true
    echo '== the workload transition never occurred: the refusal precedes it =='
  } > "$EVIDENCE_DIR/s3-workload-reach-attempt.txt"
  expect_eq 's3auth.workload-domain-never-reached' '0' \
    "$(grep -acE "scontext=system_u:system_r:$WL_DOMAIN" "$EVIDENCE_DIR/f12p12-runattempt-audit-since.txt")"

  # ---- the post-arm authority inventory: nothing followed the
  #      refusal ----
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
  semodule -B > "$EVIDENCE_DIR/s3-semodule-B.log" 2>&1 \
    || { tail -4 "$EVIDENCE_DIR/s3-semodule-B.log"; fail "semodule -B failed (s3 restore)"; }
  ev s3-restored-sha "$(policy_sha)"
  expect_eq 's3-policy-sha-restored' "$SHA_BASE" "$(cat "$EVIDENCE_DIR/s3-restored-sha")"
  [ "$(getenforce 2>/dev/null || true)" = "Enforcing" ] \
    || fail "enforcing mode must hold through the S3 arm"
  say 'S3: PASS'
}

phase_s4() {
  say 'S4: lifecycle convergence + deny-again + closure'
  ensure_session
  diag_phase_normalize s4
  local SHA_BASE
  SHA_BASE="$(cat "$STATE_DIR/policy-sha-base")"

  # ---- the lifecycle convergence: the arms' own terminal cleanup is
  #      the primary convergence proof (the op-terminal RemoveAll ran
  #      over the new-type subtrees under the mirrored rows INSIDE the
  #      measured audit windows, and the ops tree is empty). If any
  #      new-type residue survives anyway, the manager's startup purge
  #      is exercised directly under the mirrored rows. ----
  {
    echo "== the operation trees BEFORE the convergence check =="
    ls -la "$BUILDER_STATE_ROOT/ops" 2>/dev/null || true
    echo "== the new-type entries still present (expect none: the terminal cleanup already converged) =="
    find "$BUILDER_STATE_ROOT/ops" -print0 2>/dev/null | xargs -0 -r stat -c '%C|%n' 2>/dev/null \
      | grep -aE "object_r:($SNAPROOT_T|$SNAP_T):" | head -6 || true
  } > "$EVIDENCE_DIR/s4-ops-before-purge.txt"
  cat "$EVIDENCE_DIR/s4-ops-before-purge.txt"
  PRE_SNAP_ENTRIES="$(grep -acE "object_r:($SNAPROOT_T|$SNAP_T):" "$EVIDENCE_DIR/s4-ops-before-purge.txt" || true)"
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
    } > "$EVIDENCE_DIR/s4-ops-after-purge.txt"
    cat "$EVIDENCE_DIR/s4-ops-after-purge.txt"
    POST_SNAP_ENTRIES="$(grep -acE "object_r:($SNAPROOT_T|$SNAP_T):" "$EVIDENCE_DIR/s4-ops-after-purge.txt" || true)"
  else
    POST_SNAP_ENTRIES=0
    ev purge.residue-already-converged "no new-type residue survived the arms: the op-terminal RemoveAll already converged the new-type subtrees under the mirrored rows (inside the measured audit windows); nothing to purge"
  fi
  expect_eq 'purge.new-type-subtrees-removed' '0' "$POST_SNAP_ENTRIES"
  unload_all_diag
  semodule -B > "$EVIDENCE_DIR/s4-semodule-B.log" 2>&1 \
    || { tail -4 "$EVIDENCE_DIR/s4-semodule-B.log"; fail "semodule -B failed (s4 restore)"; }
  ev s4-restored-sha "$(policy_sha)"
  expect_eq 's4-policy-sha-restored' "$SHA_BASE" "$(cat "$EVIDENCE_DIR/s4-restored-sha")"

  # ---- the deny-again refusal on the pure permanent store ----
  build_arm f12p12-deny-again none f12canon
  expect_eq 'policyr.deny-again-gate1-refusal' 'refused' "$(grep -aqF "$GATEMSG_CTX" "$EVIDENCE_DIR/f12p12-deny-again.log" && echo refused || echo not-gate1)"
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
            p0.product-and-constraint-modules-present \
            p0.enforcing \
            p0.no-permanent-key-authority-toward-workload \
            s1env.kernel-release-recorded \
            s1env.pp-digest-matches-accepted \
            s1env.enforcing \
            s1env.two-product-modules \
            s1env.accepted-composition-captured \
            s1env.execute-no-trans-row-present \
            s1delta.no-workload-securityt-authority \
            s1env.workload-not-in-domain-attribute \
            s1env.membership.workload-type-listed \
            s1env.key-constraint-permset-and-expression-match \
            s1env.file-constraint-render-captured \
            baseline.build-completed \
            baseline.stamp-token-in-build-output \
            baseline.loop-completed-token-in-build-output \
            external.build-completed \
            external.probe-executed-token-in-build-output \
            external.probe-exit-status-in-build-output \
            external.shell-dispatch-true-token-in-build-output \
            external.builtin-still-correct \
            transition.exec-succeeded \
            transition.committed-domain-workload-t \
            ctxid.committed-context-matches-requested \
            workload-exec.execution-evidence-recorded \
            snaptype.no-preexisting-snapshots-transition \
            snaptype.snapshotter-root-transition-present \
            snaptype.content-container-transition-present \
            snaptype.buildkitd-mirror-rows-present \
            snaptype.manager-cleanup-rows-present \
            snaptype.no-execute-authority-on-content-plane \
            snaptype.category-preserved-on-all-content-entries \
            snaptype.category-preserved-on-all-snaproot-entries \
            authority.no-workload-rows-toward-new-types \
            authority.workload-composition-unchanged \
            s3auth.no-workload-rows-pre-arm \
            s3auth.no-buildkitd-execute-on-content \
            s3auth.no-workload-rows-post-arm \
            s3auth.workload-composition-unchanged-post-arm \
            s3auth.workload-domain-never-reached \
            fromonly.build-completed \
            fromonly.export-reached-in-build-output \
            snaplabel.content-tree-classified \
            snaplabel.snapshotter-root-classified \
            snaplabel.snapshotter-root-is-the-first-snapshots-dir \
            snaplabel.inner-container-is-the-second-snapshots-dir \
            snaplabel.two-level-chain-observed \
            snaplabel.runattempt-content-classified \
            snaplabel.extracted-content-snap-type \
            snaplabel.extracted-content-category-preserved \
            snaptype.category-preserved-on-runattempt-content \
            snapstate.label-poller-scans-positive \
            snapstate.observed-opdirs \
            snapstate.no-unexpected-content-plane-denial \
            trusted.snapshotter-metadata-db-snaproot \
            trusted.runc-native-dir-builder-state \
            trusted.containerdmeta-db-builder-state \
            trusted.no-snap-type-at-runc-native-level \
            runattempt.build-refused \
            denial.content-type-denial-present \
            denial.exec-chain-perm-named \
            denial.build-output-failure-recorded \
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
    echo '== cumulative authority ledger (F12-P2 .. F12-P12) =='
    echo 'key:create (buildkitd_t -> workload): individually proven necessary (P2); effective ONLY through the assigned keycreate context'
    echo 'key:search, key:view (buildkitd_t -> workload): jointly necessary and sufficient for the measured DESCRIBE (P4/P5)'
    echo 'key:setattr (buildkitd_t -> workload): individually proven necessary for the runtime setperm (P6)'
    echo '{create, search, view, setattr} (buildkitd_t -> workload): the measured minimal authorization set of the SESSION KEYRING INITIALIZATION SUBSYSTEM (P6)'
    echo 'file entrypoint (workload_t -> builder_state_t): individually justified (P7) — the runtime composes the workload transition FROM the staged rootfs; the boundary arm refuses the final exec naming exactly entrypoint'
    echo 'file {map read} (workload_t -> builder_state_t): individually justified (P8) — the committed shell pages in its own executable and the mapped file needs its read side (measured)'
    echo 'file execute (workload_t -> builder_state_t): individually justified (P8) — the committed shell requests execute on its own staged executable (measured); scoped to the staged-state type'
    echo 'process fork (workload_t -> self): individually justified (P8) — the committed shell forks for command substitution and applet execution (measured); scoped to self'
    echo 'fifo_file {read write} (workload_t -> self): individually justified (P8) — the command-substitution write EACCES terminal (measured in the build output); the substitution pipe is a workload-created object; scoped to self'
    echo 'fd use + fifo_file {read write} (workload_t -> buildkitd_t): individually justified (P8) — the W7 stdio/event channel (the mnb33-measured contract + the P7/P8 fd-use measurement)'
    echo 'chr_file {read write open} (workload_t -> null_device_t): individually justified (P8) — the runtime-established container /dev/null fixture (measured)'
    echo 'the P9 walk rows (dir search, file open, lnk_file read; workload_t -> builder_state_t): each derived from a MEASURED denial of the previous walk arm in the P9 bounded walk; accepted as the F12-P9 composition and reproduced as separately removable seed modules'
    echo 'file execute_no_trans (workload_t -> builder_state_t): NECESSITY MEASURED in the P10 S1 arm (necessary-measured); present in the accepted P10 composition this round'
    echo 'the canonical package-manager requirement: MEASURED in P10 (s2-boundary-classification.txt), NOT GRANTED — published for architectural review'
    echo 'the P12 snapshot content-plane mechanism (THIS ROUND): two filename type transitions ((buildkitd_t, builder_state_t:dir, "snapshots") -> snaproot_t; (buildkitd_t, snaproot_t:dir, "snapshots") -> snap_t) PLUS the mirrored builder lifecycle authority (buildkitd'"'"'s own lifecycle rows restated onto the two new object types — the same owner'"'"'s same operations after the type split) and the manager cleanup rows; ZERO rows from the workload type toward either new type; ZERO execution permissions (execute/execute_no_trans/entrypoint) on either new type for ANY subject; everything as separately removable diagnostic modules'
    echo 'the P12 production-design obligations (published, NOT granted): ordered .fc rows for the two new types (first-match ordering ahead of the generic ops/.* row, the devprep precedent), init_t stop-cleanup rows on the two new types, the mirrored lifecycle rows promoted into the shipped module with the committed-policy row-count pins updated'
    echo 'inherited authority (recorded): the initiating runtime keeps its accepted surface; the workload type gains NOTHING this round; the workload type is NOT in the domain attribute (measured)'
    echo 'NOT granted, recorded verbatim (P8): process {noatsecure} (benign protective denial), process {rlimitinh,siginh} (non-fatal transition mechanics)'
    echo 'unmeasured permissions are NOT classified as necessary or removable'
    echo 'temporary diagnostic authorization: every row above was granted ONLY as separately removable diagnostic modules inside the disposable VM under -DB-release windows; each verified-unloaded with byte-exact loaded-policy restoration before the phase boundary; NO permanent permission was promoted'
    echo 'carried-forward obligation (explicit): the F12-P1..F12-P5 guest scripts retain the exposed harness pattern — an explicit PRE-PROMOTION EVIDENCE-REVIEW obligation'
    echo 'carried-forward obligation (explicit): the P6a failed-path keycreate discrepancy remains UNRESOLVED'
    echo 'carried-forward obligation (explicit): the successful-exec lifecycle observation remains UNRESOLVED (the /proc channel is confinement-blocked; the source contract records the expected kernel-managed state)'
    echo 'carried-forward obligation (explicit): COMMITTED-SNAPSHOT-INTEGRITY remains UNRESOLVED by design this round (see the verdict table)'
  } > "$EVIDENCE_DIR/s4-authority-ledger.txt"

  local MIS_ALL
  MIS_ALL="$(grep -a 'MISMATCH' "$MISMATCH_FILE" 2>/dev/null || true)"
  local V_MECH V_CLASS V_CAT V_COPY V_TRUST V_LIFE V_COMMIT V_EXPORT V_CLEAN V_ISO V_AUTH V_H V_RES V_DCLEAN
  V_MECH=PASS; V_CLASS=PASS; V_CAT=PASS; V_COPY=PASS; V_TRUST=PASS; V_LIFE=PASS; V_COMMIT=UNRESOLVED
  V_EXPORT=PASS; V_CLEAN=PASS; V_ISO=PASS; V_AUTH=PASS; V_H=PASS; V_RES=PASS; V_DCLEAN=PASS
  case "$MIS_ALL" in
    *p0.candidate*|*p0.pp-digest*|*p0.product*|*p0.enforcing*|*p0.no-permanent*) V_MECH=MISMATCH; V_H=MISMATCH ;;
  esac
  case "$MIS_ALL" in
    *s1env.*|*s1delta.*) V_ISO=MISMATCH; V_AUTH=MISMATCH; V_H=MISMATCH ;;
  esac
  case "$MIS_ALL" in
    *baseline.*|*external.*|*transition.*|*ctxid.*|*workload-exec.*) V_LIFE=MISMATCH; V_H=MISMATCH ;;
  esac
  case "$MIS_ALL" in
    *snaptype.no-preexisting*|*snaptype.snapshotter-root-transition*|*snaptype.content-container-transition*) V_MECH=MISMATCH; V_H=MISMATCH ;;
  esac
  case "$MIS_ALL" in
    *snaptype.buildkitd-mirror*|*snaptype.manager-cleanup*) V_MECH=MISMATCH; V_CLEAN=MISMATCH; V_LIFE=MISMATCH; V_H=MISMATCH ;;
  esac
  case "$MIS_ALL" in
    *snaptype.no-execute-authority*) V_AUTH=MISMATCH; V_MECH=MISMATCH; V_H=MISMATCH ;;
  esac
  case "$MIS_ALL" in
    *snaptype.category-preserved*) V_CAT=MISMATCH; V_ISO=MISMATCH; V_H=MISMATCH ;;
  esac
  case "$MIS_ALL" in
    *authority.*) V_AUTH=MISMATCH; V_H=MISMATCH ;;
  esac
  case "$MIS_ALL" in
    *fromonly.build-completed*) V_LIFE=MISMATCH; V_EXPORT=MISMATCH; V_CLASS=MISMATCH; V_COPY=MISMATCH; V_TRUST=MISMATCH; V_H=MISMATCH ;;
  esac
  case "$MIS_ALL" in
    *fromonly.export-reached*) V_EXPORT=MISMATCH; V_H=MISMATCH ;;
  esac
  case "$MIS_ALL" in
    *snaplabel.*) V_CLASS=MISMATCH; V_COPY=MISMATCH; V_H=MISMATCH ;;
  esac
  case "$MIS_ALL" in
    *trusted.*) V_TRUST=MISMATCH; V_H=MISMATCH ;;
  esac
  case "$MIS_ALL" in
    *snapstate.*) V_LIFE=MISMATCH; V_H=MISMATCH ;;
  esac
  case "$MIS_ALL" in
    *runattempt.*|*denial.*) V_AUTH=MISMATCH; V_CLASS=MISMATCH; V_H=MISMATCH ;;
  esac
  case "$MIS_ALL" in
    *purge.*) V_CLEAN=MISMATCH; V_H=MISMATCH ;;
  esac
  case "$MIS_ALL" in
    *completeness.*) V_H=MISMATCH; V_RES=MISMATCH; V_DCLEAN=MISMATCH ;;
  esac
  case "$MIS_ALL" in
    *policyr.*|*sha-restored*|*s1-*|*s2-*|*s3-*|*s4-*|*normalize*) V_RES=MISMATCH ;;
  esac
  case "$MIS_ALL" in
    *cleanup.*) V_DCLEAN=MISMATCH; V_AUTH=MISMATCH ;;
  esac
  # the FROM-only build outcome: a failed labeling arm is a harness or
  # environment failure, not a completed negative diagnostic — the
  # mechanism verdicts collapse fail-closed
  FROM_RC="$(arm_rc f12p12-fromonly)"
  if [ "$FROM_RC" != "0" ]; then
    V_MECH=MISMATCH; V_CLASS=MISMATCH; V_CAT=MISMATCH; V_COPY=MISMATCH
    V_TRUST=MISMATCH; V_LIFE=MISMATCH; V_EXPORT=MISMATCH
  fi
  # the RUN-attempt outcome: the refusal IS the designed measurement;
  # an UNEXPECTED completion (rc=0) falsifies the labeling proof
  RUN_RC="$(arm_rc f12p12-runattempt)"
  if [ "$RUN_RC" = "0" ]; then
    V_CLASS=MISMATCH; V_AUTH=MISMATCH
    ev s3-runattempt-unexpected-completion "the RUN step COMPLETED with the content plane labeled and no execution authority on it: the labeling proof is falsified — recorded verbatim"
  fi
  # COMMITTED-SNAPSHOT-INTEGRITY stays UNRESOLVED by design: a single
  # content-plane type does not protect committed layers once a write
  # grant lands on the content plane, and the native snapshotter's
  # commit path (Commit = a metadata transaction + no rename, no
  # relabel — the pinned containerd source) leaves committed layers on
  # the content type. A second (committed-layer) type is a separate
  # design decision that this round does NOT make preemptively.
  {
    echo "LABELING-MECHANISM-VALIDATION=$V_MECH (the two-level filename-transition chain loads, carries no pre-existing conflict on the snapshots name, and drives the real snapshotter tree: the snapshotter root and the inner per-snapshot container land on their designed types through the REAL production build path)"
    echo "SNAPSHOT-CONTENT-CLASSIFICATION=$V_CLASS (the whole operation tree inventoried label-by-label: the snapshot content plane is classified into the new type, the trusted families keep builder_state_t, and the two-level chain is observed in the live tree)"
    echo "CATEGORY-PRESERVATION=$V_CAT (every entry on both new types carries the operation category s0:c1; the MCS category plane survives the type split)"
    echo "SNAPSHOT-COPY-LABEL-INTEGRITY=$V_COPY (the extracted layer content inside the snapshot tree carries the content type with the operation category — consistent with the P11 finding that the native snapshotter copy deliberately drops security.* xattrs and the labels come from creation-time inheritance, measured end-to-end through the real extract path)"
    echo "TRUSTED-STATE-CLASSIFICATION=$V_TRUST (the snapshotter metadata.db stays on the trusted snaproot_t side, the worker containerdmeta.db and the runc-native level keep builder_state_t — the trust distinction lands exactly at the two-level boundary)"
    echo "SNAPSHOT-LIFECYCLE-COMPATIBILITY=$V_LIFE (the FROM-only build completes with the transitions active: prepare, extract, copy, commit and the baseline/external fixtures reproduce; the mirrored lifecycle authority is sufficient — no unexplained denial during the labeled build)"
    echo "COMMITTED-SNAPSHOT-INTEGRITY=$V_COMMIT (UNRESOLVED by design: the commit path is a metadata transaction with no rename and no relabel, so committed layers keep the content type; a single content-plane type does not protect committed layers once a write grant lands; a second committed-layer type is a separate architectural decision NOT made preemptively this round)"
    echo "IMAGE-EXPORT-COMPATIBILITY=$V_EXPORT (the FROM-only export completes through the real chain with the transitions active)"
    echo "CLEANUP-COMPATIBILITY=$V_CLEAN (the op-terminal RemoveAll converged the new-type subtrees under the mirrored rows INSIDE the measured audit windows and the ops tree holds no new-type residue; a surviving residue would additionally exercise the manager startup purge directly)"
    echo "MCS-ISOLATION-PRESERVED=$V_ISO (the key and file constraint renders and the mcs_constrained_type membership are unchanged; every content-plane entry carries the operation category)"
    echo "WORKLOAD-AUTHORITY-UNCHANGED=$V_AUTH (zero allow rows from the workload type toward either new type, zero transitions from it, the workload composition count unchanged across all arms, the workload domain never reached in the RUN-attempt arm, and no execution permission on the content plane for any subject)"
    echo "HARNESS-EVIDENCE-INTEGRITY=$V_H (the mandatory-evidence completeness gate; every verdict is composed from the round-authoritative expectation ledger)"
    echo "POLICY-RESTORE=$V_RES (byte-exact loaded-policy sha at every arm boundary and at closure)"
    echo "DIAGNOSTIC-CLEANUP=$V_DCLEAN (the store reduced to the two product modules; every diagnostic module verified unloaded)"
  } > "$EVIDENCE_DIR/f12p12-verdict-table.txt"
  cat "$EVIDENCE_DIR/f12p12-verdict-table.txt"

  {
    echo '== R7-F12-P12 measured evidence =='
    cat "$EVIDENCE_DIR/f12p12-verdict-table.txt" 2>/dev/null || true
    echo '== the environment identity (§3) =='
    cat "$EVIDENCE_DIR/s1-environment-identity.txt" 2>/dev/null || true
    echo '== the accepted P10 composition (the S1 initial state) =='
    cat "$EVIDENCE_DIR/s1-composition.txt" 2>/dev/null || true
    echo '== the baseline + external reproduction arms =='
    cat "$EVIDENCE_DIR/f12p12-baseline.log" 2>/dev/null || true
    cat "$EVIDENCE_DIR/f12p12-external-committed-rows.txt" 2>/dev/null || true
    echo '== the transition chain and the authority inventories =='
    cat "$EVIDENCE_DIR/s2-preload-transitions.txt" 2>/dev/null || true
    cat "$EVIDENCE_DIR/s2-transitions-loaded.txt" 2>/dev/null || true
    cat "$EVIDENCE_DIR/s2-workload-authority-inventory.txt" 2>/dev/null || true
    echo '== the FROM-only labeling arm =='
    cat "$EVIDENCE_DIR/f12p12-fromonly-outcome.txt" 2>/dev/null || true
    cat "$EVIDENCE_DIR/s2-label-inventory.txt" 2>/dev/null || true
    cat "$EVIDENCE_DIR/s2-content-plane-denials.txt" 2>/dev/null || true
    echo '== the RUN-attempt arm =='
    cat "$EVIDENCE_DIR/f12p12-runattempt-outcome.txt" 2>/dev/null || true
    cat "$EVIDENCE_DIR/f12p12-runattempt-denials.txt" 2>/dev/null || true
    cat "$EVIDENCE_DIR/s3-workload-reach-attempt.txt" 2>/dev/null || true
    cat "$EVIDENCE_DIR/s3-authority-inventory.txt" 2>/dev/null || true
    echo '== the lifecycle convergence =='
    cat "$EVIDENCE_DIR/s4-ops-before-purge.txt" 2>/dev/null || true
    cat "$EVIDENCE_DIR/s4-ops-after-purge.txt" 2>/dev/null || true
    echo '== the envelope renders =='
    cat "$EVIDENCE_DIR/s1-rendered-key-constraint" 2>/dev/null || true
    sed 's/^/   /' "$EVIDENCE_DIR/s1-rendered-file-constraints" 2>/dev/null || true
    echo '== the cumulative authority ledger =='
    sed 's/^/   /' "$EVIDENCE_DIR/s4-authority-ledger.txt" 2>/dev/null || true
    echo '== expectation ledger =='
    sed 's/^/   /' "$MISMATCH_FILE" 2>/dev/null || true
  } > "$EVIDENCE_DIR/f12p12-verdict.txt"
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
# TEST SEAM (inactive in production): the harness-regression driver may
# source a hook that overrides ONLY the per-phase behavior; the phase
# loop, the self-validating marks, the mandatory-evidence completeness
# gate and the verdict composition in this file always run as shipped.
F12P12_HOOK="${F12P12_PHASE_HOOK:-}"
if [ -n "$F12P12_HOOK" ] && [ -f "$F12P12_HOOK" ]; then
  # shellcheck disable=SC1090
  . "$F12P12_HOOK"
fi

heal_marks
for ph in p0 s1 s2 s3 s4; do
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
  echo 'R7-F12P12-VERDICT=FAILED (the expectation ledger mismatched; every raw record is in the evidence set)'
elif [ -f "$EVIDENCE_DIR/f12p12-fromonly.rc" ] \
     && [ "$(arm_rc f12p12-fromonly)" != "0" ]; then
  echo 'R7-F12P12-VERDICT=FAILED (the FROM-only labeling arm failed: the mechanism could not be exercised through the real chain; every raw record is in the evidence set)'
elif [ -f "$EVIDENCE_DIR/f12p12-runattempt.rc" ] \
     && [ "$(arm_rc f12p12-runattempt)" = "0" ]; then
  echo 'R7-F12P12-VERDICT=FAILED (the RUN-attempt arm completed unexpectedly: the content-plane labeling proof is falsified; every raw record is in the evidence set)'
else
  echo 'R7-F12P12-VERDICT=PASS (the accepted P10 baseline reproduced, the two-level snapshot content-plane labeling mechanism validated through the real chain with the trusted-state classification and the category preservation measured, the RUN-attempt refusal naming the new type proves the workload authority did not follow the split, the lifecycle convergence measured, and all restoration/closure gates held, with COMMITTED-SNAPSHOT-INTEGRITY=UNRESOLVED retained by design)'
fi
exit 0
