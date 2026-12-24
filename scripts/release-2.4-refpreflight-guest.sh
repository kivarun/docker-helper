#!/bin/bash
# release-2.4-refpreflight-guest.sh — reference-environment preflight ONLY.
# Establishes whether the accepted 7.3.9 reference kernel can be restored
# from the pinned 20261219 snapshot, boots it, and verifies the full
# reference identity, loaded policy digest, enforcing state and candidate
# integrity. With R7_REF_OPT_PREFLIGHT=1 it additionally runs the bounded
# optimization preflight using temporary declaration-only CIL modules (no
# allow authority, no permanent policy change) and requires byte-exact
# restoration. No P19c experiment, no policy grant, no manifest roll.
set -Eeuo pipefail

ATTEMPT_START_EPOCH="${R7_REF_OPT_ATTEMPT_START_EPOCH:-$(date +%s)}"

PREFIX='[release-2.4-refpreflight]'
say() { printf '%s %s\n' "$PREFIX" "$*"; }
EVIDENCE_DIR="${R7_EVIDENCE_DIR:-/tmp/r7-diag-evidence}"
STATE_DIR="${REF_PREFLIGHT_STATE_DIR:-/var/lib/docker-helper-refpreflight-state}"
REF_MANIFEST="${F12_REF_MANIFEST:-/tmp/r7-diag/reference-env.manifest}"
BASELINE_RPM="${F12P19C_BASELINE_RPM:-/opt/uat-import/docker-helper-baseline.rpm}"
NEW_RPM="${R7_ARTIFACT:-/opt/uat-import/docker-helper.rpm}"
NEW_RPM_SHA="${R7_ARTIFACT_SHA256:-}"
POLICYPATH=/sys/fs/selinux/policy
REF_REPO_ID='refsnap20261219'
WRAP=/usr/libexec/docker-helper/buildkit/buildkit-runc
PINNED_RUNTIME=/usr/libexec/docker-helper/buildkit/runtime/buildkit-runc
SHIP_PP=/usr/share/selinux/docker_helper.pp
STATE_FILE="$STATE_DIR/kernel-restore-attempted"
IDENTITY_KEYS='policy.sha256 kernel.release os.id pkg.selinux-policy pkg.selinux-policy-targeted pkg.rootlesskit pkg.slirp4netns modules.product modules.nonproduct candidate.rpm.sha256 pp.sha256 wrapper.sha256 pinned-runtime.sha256'
MANIFEST_KEYS='reference.snapshot reference.repo.url reference.repo.repomd.sha256 reference.policy.sha256 reference.kernel.release reference.os.id reference.modules.product reference.modules.nonproduct reference.pkg.selinux-policy reference.pkg.selinux-policy-targeted reference.pkg.rootlesskit reference.pkg.slirp4netns reference.packages reference.candidate.rpm.sha256 reference.pp.sha256 reference.wrapper.sha256 reference.pinned-runtime.sha256'

mkdir -p "$EVIDENCE_DIR" "$STATE_DIR"
STATE_EVIDENCE="$STATE_DIR/evidence"
if [ -d "$STATE_EVIDENCE" ] && [ -z "$(ls -A "$EVIDENCE_DIR" 2>/dev/null || true)" ]; then
  cp -a "$STATE_EVIDENCE"/. "$EVIDENCE_DIR"/
fi
if [ ! -f "$REF_MANIFEST" ] && [ -f "$STATE_DIR/reference-env.manifest" ]; then
  REF_MANIFEST="$STATE_DIR/reference-env.manifest"
fi

fail() {
  local msg="$*"
  printf '%s FAILED: %s\n' "$PREFIX" "$msg" >&2
  printf 'R7-REF-PREFLIGHT-VERDICT=FAILED (%s)\n' "$msg"
  exit 0
}
trap 'rc=$?; if [ "$rc" != 0 ]; then printf "%s ERR rc=%s line=%s cmd=%s\n" "$PREFIX" "$rc" "$LINENO" "${BASH_COMMAND:-?}" >&2; printf "R7-REF-PREFLIGHT-VERDICT=FAILED (unexpected ERR rc=%s)\n" "$rc"; exit 0; fi' ERR

manifest_get() { sed -n "s/^$1=//p" "$REF_MANIFEST" | head -1; }
manifest_require_keys() {
  local k missing=""
  for k in $MANIFEST_KEYS; do [ -n "$(manifest_get "$k")" ] || missing="$missing $k"; done
  printf '%s' "$missing"
}
policy_sha() { sha256sum "$POLICYPATH" | awk '{print $1}'; }
sha_file() { sha256sum "$1" 2>/dev/null | awk '{print $1}'; }
pkg_evr() { rpm -q "$1" 2>/dev/null || echo MISSING; }

repo_provenance_verify() {
  local url expected measured
  url="$(manifest_get reference.repo.url)"
  expected="$(manifest_get reference.repo.repomd.sha256)"
  curl -fsSL --max-time 60 "$url/repodata/repomd.xml" -o "$EVIDENCE_DIR/repomd.xml" \
    || fail "pinned snapshot repository unreachable: $url"
  measured="$(sha256sum "$EVIDENCE_DIR/repomd.xml" | awk '{print $1}')"
  {
    echo "repo=$url"
    echo "repomd.sha256.expected=$expected"
    echo "repomd.sha256.measured=$measured"
  } > "$EVIDENCE_DIR/repo-provenance.txt"
  [ "$measured" = "$expected" ] || fail "pinned snapshot repomd digest mismatch: expected=$expected measured=$measured"
  say "snapshot repository provenance verified: $url (repomd sha256 $measured)"
}

repo_add() {
  zypper --non-interactive lr 2>/dev/null | grep -q "$REF_REPO_ID" || \
    zypper --non-interactive --gpg-auto-import-keys ar --refresh "$(manifest_get reference.repo.url)" "$REF_REPO_ID" \
      > "$EVIDENCE_DIR/repo-add.log" 2>&1 || fail "could not add pinned snapshot repository"
  zypper --non-interactive --gpg-auto-import-keys refresh "$REF_REPO_ID" \
    > "$EVIDENCE_DIR/repo-refresh.log" 2>&1 || fail "could not refresh pinned snapshot repository"
}

identity_collect() { # $1=outfile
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
    printf 'candidate.rpm.sha256=%s\n' "$(sha_file "$BASELINE_RPM")"
    printf 'pp.sha256=%s\n' "$(sha_file "$SHIP_PP")"
    printf 'wrapper.sha256=%s\n' "$(sha_file "$WRAP")"
    printf 'pinned-runtime.sha256=%s\n' "$(sha_file "$PINNED_RUNTIME")"
  } > "$1"
}
identity_diff() { # $1=live identity file
  local k ref live out=""
  for k in $IDENTITY_KEYS; do
    ref="$(manifest_get "reference.$k")"
    live="$({ grep -aE "^$k=" "$1" 2>/dev/null || true; } | head -1 | cut -d= -f2-)"
    [ "$ref" = "$live" ] || out="$out $k(ref=$ref live=$live)"
  done
  printf '%s' "$out"
}

restore_reference_system() {
  local ref_kernel current boot_id_before
  ref_kernel="$(manifest_get reference.kernel.release)"
  current="$(uname -r)"
  say "pre-restore kernel: $current; reference kernel: $ref_kernel"
  printf 'pre_restore_kernel=%s\nreference_kernel=%s\n' "$current" "$ref_kernel" > "$EVIDENCE_DIR/kernel-restore.txt"
  if [ "$current" = "$ref_kernel" ]; then
    printf 'already_reference_kernel=yes\n' >> "$EVIDENCE_DIR/kernel-restore.txt"
    return 0
  fi
  if [ -f "$STATE_FILE" ]; then
    fail "reference kernel $ref_kernel was not booted after pinned restoration (live $(uname -r))"
  fi
  repo_provenance_verify
  repo_add
  {
    echo '== kernel availability in repository cache (pinned snapshot added) =='
    zypper --non-interactive --no-refresh search -s kernel-default 2>&1 || true
    echo '== reference package availability =='
    for pkg in selinux-policy selinux-policy-targeted rootlesskit slirp4netns kernel-default-base; do
      zypper --non-interactive --no-refresh search -s "$pkg" 2>&1 || true
    done
  } > "$EVIDENCE_DIR/pinned-package-availability.txt"
  grep -aq '7.3.9-1.1' "$EVIDENCE_DIR/pinned-package-availability.txt" \
    || fail "kernel-default 7.3.9-1.1 is not available in the pinned snapshot repository"
  rpm -qa --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n' 'kernel-default*' | sort \
    > "$EVIDENCE_DIR/kernel-packages-before-install.txt" || true
  local kernel_specs=""
  if rpm -q kernel-default >/dev/null 2>&1; then
    kernel_specs="kernel-default=7.3.9-1.1"
  elif rpm -q kernel-default-base >/dev/null 2>&1; then
    kernel_specs="kernel-default-base=7.3.9-1.1.37.6"
  else
    fail "no installed kernel-default kernel package selected for restoration"
  fi
  say "installing reference kernel/packages from pinned snapshot only (kernel flavor: $kernel_specs)"
  local specs
  specs="$(manifest_get reference.packages) $kernel_specs"
  zypper --non-interactive --gpg-auto-import-keys install -y \
    --oldpackage --allow-downgrade --allow-vendor-change --repo "$REF_REPO_ID" $specs \
    > "$EVIDENCE_DIR/restore-install.log" 2>&1 || {
      tail -30 "$EVIDENCE_DIR/restore-install.log" >&2
      fail "pinned snapshot restoration install failed (see restore-install.log)"
    }
  rpm -qa --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n' 'kernel-default*' | sort \
    > "$EVIDENCE_DIR/kernel-packages-after-install.txt" || true
  ls -la /boot > "$EVIDENCE_DIR/boot-listing.txt" 2>&1 || true
  ls -1 /boot/vmlinuz-* 2>/dev/null | sort > "$EVIDENCE_DIR/boot-kernels.txt" || true
  { [ -e "/boot/vmlinuz-$ref_kernel" ] || [ -n "$(find /boot -name "vmlinuz-$ref_kernel" 2>/dev/null | head -1 || true)" ]; } || fail "restored kernel image vmlinuz-$ref_kernel is missing under /boot"
  # This disposable VM has classic GRUB2. Remove the newer kernel flavour so the
  # exact reference kernel is the only selectable boot entry after regeneration.
  rpm -qa --qf '%{NAME} %{VERSION} %{RELEASE} %{ARCH}\n' 'kernel-default*' | while read -r name ver rel arch; do
    [ "$ver" = "7.3.9" ] && continue
    echo "+ zypper rm $name-$ver-$rel.$arch" >> "$EVIDENCE_DIR/remove-old-kernels.log"
    zypper --non-interactive rm -y "$name-$ver-$rel.$arch" >> "$EVIDENCE_DIR/remove-old-kernels.log" 2>&1 || true
  done
  rpm -qa --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n' 'kernel-default*' | sort \
    > "$EVIDENCE_DIR/kernel-packages-after-removal.txt" || true
  local entry kept=0 bls_dir first_entry
  mkdir -p "$STATE_DIR/removed-bls"
  first_entry="$(find /boot -path '*/loader/entries/*.conf' 2>/dev/null | head -1 || true)"
  if [ -n "$first_entry" ]; then
    bls_dir="$(dirname "$first_entry")"
    for entry in "$bls_dir"/*.conf; do
      [ -e "$entry" ] || continue
      if grep -aq "$ref_kernel" "$entry"; then
        kept=$((kept+1))
      else
        mv "$entry" "$STATE_DIR/removed-bls/"
      fi
    done
    [ "$kept" -ge 1 ] || fail "no BLS boot entry for reference kernel $ref_kernel"
    ls -1 "$bls_dir" 2>/dev/null | sort > "$EVIDENCE_DIR/bls-entries.txt" || true
  else
    echo "no_bls_entries=classic_grub" >> "$EVIDENCE_DIR/kernel-restore.txt"
  fi
  update-bootloader --config > "$EVIDENCE_DIR/update-bootloader.log" 2>&1 || true
  grub2-mkconfig -o /boot/grub2/grub.cfg > "$EVIDENCE_DIR/grub2-mkconfig.log" 2>&1 || true
  [ -f /boot/grub2/grub.cfg ] || fail "classic GRUB2 configuration /boot/grub2/grub.cfg is missing"
  grep -aoE '/boot/vmlinuz-[0-9][^ ]*' /boot/grub2/grub.cfg | sort -u > "$EVIDENCE_DIR/grub-config-kernels.txt" || true
  grep -aq "vmlinuz-$ref_kernel" "$EVIDENCE_DIR/grub-config-kernels.txt" \
    || fail "GRUB2 configuration does not contain reference kernel $ref_kernel"
  if grep -aq 'vmlinuz-7.3.10-1-default' "$EVIDENCE_DIR/grub-config-kernels.txt"; then
    fail "GRUB2 configuration still contains the newer kernel entry after restoring $ref_kernel"
  fi
  boot_id_before="$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || true)"
  printf '%s\n' "$boot_id_before" > "$STATE_DIR/boot-id-before"
  printf 'restore_attempted=yes\nboot_id_before=%s\n' "$boot_id_before" >> "$EVIDENCE_DIR/kernel-restore.txt"
  printf 'attempted\n' > "$STATE_FILE"
  cp "$0" "$STATE_DIR/preflight-guest.sh"
  if [ -r /tmp/r7-diag/release-2.4-f12p19c-guest.sh ]; then
    cp /tmp/r7-diag/release-2.4-f12p19c-guest.sh "$STATE_DIR/p19c-composition-owner.sh"
  fi
  if [ -r /tmp/r7-diag/release-2.4-refopt-query-engine.py ]; then
    cp /tmp/r7-diag/release-2.4-refopt-query-engine.py "$STATE_DIR/refopt-query-engine.py"
  fi
  cp "$REF_MANIFEST" "$STATE_DIR/reference-env.manifest"
  mkdir -p "$STATE_EVIDENCE"
  cp -a "$EVIDENCE_DIR"/. "$STATE_EVIDENCE"/
  sync
  printf 'R7-REF-RESTORE-REBOOT=requested\n'
  say "rebooting into reference kernel $ref_kernel"
  systemctl reboot || true
  for _ in $(seq 1 120); do sleep 1; done
  fail "reboot did not occur within the bounded preflight wait"
}

verify_reference_system() {
  local ref_kernel ref_sha missing diff live boot_before boot_after
  ref_kernel="$(manifest_get reference.kernel.release)"
  [ "$(uname -r)" = "$ref_kernel" ] \
    || fail "booted kernel release $(uname -r) != reference $ref_kernel"
  if [ -f "$STATE_DIR/boot-id-before" ]; then
    boot_before="$(cat "$STATE_DIR/boot-id-before" 2>/dev/null || true)"
    boot_after="$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || true)"
    [ -n "$boot_before" ] && [ -n "$boot_after" ] && [ "$boot_before" != "$boot_after" ] \
      || fail "kernel reboot not proven: boot_id before=$boot_before after=$boot_after"
    printf 'boot_id_before=%s\nboot_id_after=%s\n' "$boot_before" "$boot_after" >> "$EVIDENCE_DIR/kernel-restore.txt"
    printf 'R7-REF-RESTORE-REBOOT=completed\n'
  fi
  [ -f "$REF_MANIFEST" ] || fail "reference manifest missing: $REF_MANIFEST"
  missing="$(manifest_require_keys)"
  [ -z "$missing" ] || fail "reference manifest incomplete:$missing"
  [ -f "$BASELINE_RPM" ] || fail "baseline candidate RPM missing: $BASELINE_RPM"
  [ -f "$NEW_RPM" ] || fail "new candidate RPM missing: $NEW_RPM"
  [ "$(sha_file "$BASELINE_RPM")" = "$(manifest_get reference.candidate.rpm.sha256)" ] \
    || fail "baseline candidate RPM digest mismatch"
  [ -n "$NEW_RPM_SHA" ] && [ "$(sha_file "$NEW_RPM")" = "$NEW_RPM_SHA" ] \
    || fail "new candidate RPM digest mismatch against dispatch identity"
  printf 'new_candidate_rpm_sha256=%s\nbaseline_rpm_sha256=%s\n' "$(sha_file "$NEW_RPM")" "$(sha_file "$BASELINE_RPM")" \
    > "$EVIDENCE_DIR/candidate-integrity.txt"
  getenforce 2>/dev/null | grep -qx Enforcing || fail "SELinux is not Enforcing"
  if ! rpm -q docker-helper >/dev/null 2>&1; then
    say "provisioning baseline candidate to verify loaded policy/candidate identity"
    zypper --non-interactive install -y --allow-unsigned-rpm "$BASELINE_RPM" \
      > "$EVIDENCE_DIR/baseline-install.log" 2>&1 || {
        tail -20 "$EVIDENCE_DIR/baseline-install.log" >&2
        fail "baseline candidate provisioning failed"
      }
    local principal principal_home init_out
    principal="${SUDO_USER:-root}"
    principal_home="$(getent passwd "$principal" 2>/dev/null | cut -d: -f6 || true)"
    [ -n "$principal_home" ] && [ -d "$principal_home" ] || principal_home=/root
    init_out="$STATE_DIR/init.out"
    /usr/bin/docker-helper init --allowed-root "$principal_home" > "$init_out" 2>&1 || {
      sed -e 's/dht_[A-Za-z0-9]*/[REDACTED]/g' "$init_out" | tail -8 >&2
      rm -f "$init_out"
      fail "baseline docker-helper init failed"
    }
    rm -f "$init_out"
  fi
  systemctl reset-failed docker-helper.service docker-helper-builder.service 2>/dev/null || true
  systemctl start docker-helper.service docker-helper-builder.service 2>/dev/null || true
  semodule -l 2>/dev/null | grep -aq '^docker_helper$' || semodule -B || true
  semodule -l 2>/dev/null | grep -aq '^docker_helper$' || fail "product docker_helper module is not loaded"
  semodule -l 2>/dev/null | grep -aq '^docker-helper-fifo-rw-constraint$' || fail "FIFO constraint module is not loaded"
  local live="$EVIDENCE_DIR/ref-identity-live.txt"
  identity_collect "$live"
  cat "$live"
  diff="$(identity_diff "$live")"
  [ -z "$diff" ] || fail "full reference identity mismatch:$diff"
  [ "$(sha_file /usr/bin/docker-helper)" = "$(sha_file "$WRAP")" ] \
    || fail "installed wrapper is not a byte-copy of the installed product binary"
  local new_pp_sha=""
  if command -v rpm2cpio >/dev/null 2>&1 && command -v cpio >/dev/null 2>&1; then
    new_pp_sha="$(rpm2cpio "$NEW_RPM" 2>/dev/null | cpio -i --quiet --to-stdout ./usr/share/selinux/docker_helper.pp 2>/dev/null | sha256sum | awk '{print $1}' || true)"
    printf 'new_candidate_pp_sha256=%s\n' "${new_pp_sha:-unavailable}" >> "$EVIDENCE_DIR/candidate-integrity.txt"
    [ -z "$new_pp_sha" ] || [ "$new_pp_sha" = "$(manifest_get reference.pp.sha256)" ] \
      || fail "new candidate pp digest mismatch: $new_pp_sha"
  fi
  {
    echo "kernel.release=$(uname -r)"
    echo "policy.sha256=$(policy_sha)"
    echo "enforcing=$(getenforce 2>/dev/null || true)"
    echo "os.id=$(grep -aE '^ID=' /etc/os-release | head -1 | cut -d= -f2- | tr -d '\"')"
    echo "new_candidate_rpm.sha256=$(sha_file "$NEW_RPM")"
    echo "baseline_candidate_rpm.sha256=$(sha_file "$BASELINE_RPM")"
    echo "installed_pp.sha256=$(sha_file "$SHIP_PP")"
    echo "installed_wrapper.sha256=$(sha_file "$WRAP")"
    echo "installed_binary.sha256=$(sha_file /usr/bin/docker-helper)"
    echo "pinned_runtime.sha256=$(sha_file "$PINNED_RUNTIME")"
  } > "$EVIDENCE_DIR/refpreflight-summary.txt"
  cat "$EVIDENCE_DIR/refpreflight-summary.txt"
  if zypper --non-interactive lr 2>/dev/null | grep -q "$REF_REPO_ID"; then
    zypper --non-interactive rr "$REF_REPO_ID" > "$EVIDENCE_DIR/repo-remove.log" 2>&1 || true
    printf 'repo_removed_at_closure=%s\n' "$(zypper --non-interactive lr 2>/dev/null | grep -q "$REF_REPO_ID" && echo no || echo yes)" \
      >> "$EVIDENCE_DIR/refpreflight-summary.txt"
  fi
  if [ "${R7_REF_OPT_PREFLIGHT:-0}" = 1 ]; then
    say "reference identity verified; optimization preflight follows"
  else
    printf 'R7-REF-PREFLIGHT-VERDICT=PASS (reference kernel=%s restored from pinned snapshot 20261219; full identity match; policy=%s; enforcing=Enforcing; candidate integrity verified)\n' \
      "$(uname -r)" "$(policy_sha)"
  fi
}

p19c_opt_remaining_until() { # absolute epoch -> remaining positive seconds or 1
  local __deadline="$1" __now __rem
  __now="$(date +%s)"
  __rem=$((__deadline - __now))
  if [ "$__rem" -le 0 ]; then return 1; fi
  printf '%s' "$__rem"
}
p19c_opt_bounded_cmd() { # active deadline bounded command
  local __rem
  __rem="$(p19c_opt_remaining_until "${OPT_ACTIVE_DEADLINE_EPOCH:-0}")" || return 124
  timeout --signal=TERM --kill-after=5 "$__rem" "$@"
}
p19c_opt_experiment_remaining_s() {
  p19c_opt_remaining_until "${OPT_EXPERIMENT_DEADLINE_EPOCH:-0}"
}
p19c_opt_check_experiment_deadline() {
  local __where="$1" __rem
  if ! __rem="$(p19c_opt_experiment_remaining_s)"; then
    p19c_opt_fail "experiment-deadline-exhausted before $__where"
  fi
  printf 'experiment_remaining_s=%s point=%s\n' "$__rem" "$__where" >> "$OPT_SUMMARY"
}
p19c_opt_module_listed() { # module [list-file] -> 0 present, 1 absent, 2 list command failure
  local __mod="$1" __file="${2:-${OPT_WORK:-/tmp}/module-list-current.txt}" __err __rc=0
  __err="${__file}.err"
  mkdir -p "$(dirname "$__file")"
  p19c_opt_bounded_cmd semodule -l > "$__file" 2> "$__err" || __rc=$?
  if [ "$__rc" != 0 ]; then
    printf 'module-list command failed rc=%s module=%s\n' "$__rc" "$__mod" >> "${OPT_WORK:-/tmp}/module-list-errors.txt"
    rm -f "$__err"
    return 2
  fi
  rm -f "$__err"
  if awk -v m="$__mod" '$1 == m {found=1} END {exit(found ? 0 : 1)}' "$__file"; then
    return 0
  fi
  return 1
}
p19c_opt_now_ns() { # $1=var
  local __var="$1" __e="${EPOCHREALTIME:-}" __sec __frac
  if [[ "$__e" =~ ^([0-9]+)\.([0-9]+)$ ]]; then
    __sec="${BASH_REMATCH[1]}"
    __frac="${BASH_REMATCH[2]}"
    while [ "${#__frac}" -lt 9 ]; do __frac="${__frac}0"; done
    printf -v "$__var" '%s' "$((10#$__sec * 1000000000 + 10#${__frac:0:9}))"
  else
    printf -v "$__var" '%s' "$(date +%s%N)"
  fi
}
p19c_opt_run_timed() { # label logfile cmd...
  local __label="$1" __log="$2" __t0 __t1 __rc=0
  shift 2
  p19c_opt_now_ns __t0
  p19c_opt_bounded_cmd "$@" > "$__log" 2>&1 || __rc=$?
  p19c_opt_now_ns __t1
  printf '%s\t%s\t%s\t%s\n' "$__label" "$__rc" "$((__t1 - __t0))" "$(((__t1 - __t0) / 1000000))" >> "$OPT_TIMINGS"
  printf 'operation=%s rc=%s duration_ms=%s\n' "$__label" "$__rc" "$(((__t1 - __t0) / 1000000))" >> "$OPT_LOG"
  return "$__rc"
}
p19c_opt_fail() {
  local __msg="$*" __restore_rc=0
  say "OPTIMIZATION PREFLIGHT FAILED: $__msg"
  if [ -f "${OPT_SUMMARY:-/dev/null}" ]; then
    printf 'original_failure=%s\n' "$__msg" >> "$OPT_SUMMARY"
  fi
  p19c_opt_restore_and_verify "original-failure" || __restore_rc=$?
  OPT_RESTORATION_DONE=1
  printf 'R7-REF-PREFLIGHT-VERDICT=FAILED (optimization preflight: %s)\n' "$__msg"
  exit 0
}


p19c_opt_se_capture_mode() { # outfile expected-line-ere sesearch-mode-args...
  local __out="$1" __re="$2" __err __rc=0 __bad __detail
  shift 2
  __err="${__out}.err"
  p19c_opt_bounded_cmd sesearch "$@" > "$__out" 2> "$__err" || __rc=$?
  if [ "$__rc" != 0 ]; then
    __detail="$(head -c 300 "$__out" "$__err" 2>/dev/null | tr '\n' ' ' | tr -s ' ')"
    printf 'args=%s rc=%s output=%s\n' "$*" "$__rc" "${__detail:-none}" >> "$OPT_WORK/query-errors.txt"
    rm -f "$__err"
    return "$__rc"
  fi
  __bad="$(grep -avE "$__re" "$__out" 2>/dev/null | head -1 || true)"
  if [ -n "$__bad" ]; then
    printf 'args=%s malformed=%s\n' "$*" "${__bad:0:300}" >> "$OPT_WORK/query-errors.txt"
    rm -f "$__err"
    return 1
  fi
  rm -f "$__err"
  return 0
}
p19c_opt_se_allow_to_file() { # outfile sesearch --allow args (policy path included by caller or helper?)
  local __out="$1"
  shift
  p19c_opt_se_capture_mode "$__out" '^allow |^[[:space:]]*$' --allow "$@"
}
p19c_opt_query_error_tail() { tail -1 "${OPT_WORK:-/tmp}/query-errors.txt" 2>/dev/null || true; }

p19c_opt_composition_init() {
  EXACT_WORK="$OPT_WORK/p19c-exact"
  rm -rf "$EXACT_WORK"
  mkdir -p "$EXACT_WORK/composition" "$EXACT_WORK/emit-evidence"
  local __owner=/tmp/r7-diag/release-2.4-f12p19c-guest.sh __val __id __mod __cil __f
  if [ ! -r "$__owner" ] && [ -r "$STATE_DIR/p19c-composition-owner.sh" ]; then
    cp "$STATE_DIR/p19c-composition-owner.sh" "$__owner"
  fi
  [ -r "$__owner" ] || p19c_opt_fail "exact P19c composition owner script missing: $__owner"
  if ! R7_EVIDENCE_DIR="$EXACT_WORK/emit-evidence" F12P19C_STATE_DIR="$EXACT_WORK/composition" \
      bash "$__owner" --emit-p19c-composition > "$EVIDENCE_DIR/opt-p19c-composition-emit.txt" 2>&1; then
    p19c_opt_fail "exact P19c composition emission failed: $(tail -2 "$EVIDENCE_DIR/opt-p19c-composition-emit.txt" 2>/dev/null | tr '\n' ' ')"
  fi
  EXACT_BASE_CIL="$EXACT_WORK/composition/p19c-base.cil"
  EXACT_CANDIDATES="$EXACT_WORK/composition/p19c-candidates.tsv"
  [ -f "$EXACT_BASE_CIL" ] && [ -f "$EXACT_CANDIDATES" ] || p19c_opt_fail "exact P19c composition files missing after emission"
  __val="$(sed -n 's/^P19C-COMPOSITION-PROMOTION-IDS=//p' "$EVIDENCE_DIR/opt-p19c-composition-emit.txt" | head -1)"
  # shellcheck disable=SC2206
  EXACT_PROMOTION_IDS=($__val)
  __val="$(sed -n 's/^P19C-COMPOSITION-PREFIX-IDS=//p' "$EVIDENCE_DIR/opt-p19c-composition-emit.txt" | head -1)"
  # shellcheck disable=SC2206
  EXACT_PREFIX_IDS=($__val)
  __val="$(sed -n 's/^P19C-COMPOSITION-OMITTED-IDS=//p' "$EVIDENCE_DIR/opt-p19c-composition-emit.txt" | head -1)"
  # shellcheck disable=SC2206
  EXACT_OMITTED_IDS=($__val)
  [ "${#EXACT_PROMOTION_IDS[@]}" = 21 ] || p19c_opt_fail "exact P19c promotion inventory count is not 21: ${#EXACT_PROMOTION_IDS[@]}"
  [ "${#EXACT_PREFIX_IDS[@]}" = 3 ] || p19c_opt_fail "exact P19c prefix inventory count is not 3: ${#EXACT_PREFIX_IDS[@]}"
  [ "${#EXACT_OMITTED_IDS[@]}" = 10 ] || p19c_opt_fail "exact P19c omitted inventory count is not 10: ${#EXACT_OMITTED_IDS[@]}"
  EXACT_MODS=()
  EXACT_FILES=()
  __mod=docker_helper_diag_f12p19c_prospective
  __f="$EXACT_WORK/$__mod.cil"
  cp "$EXACT_BASE_CIL" "$__f"
  EXACT_MODS+=("$__mod")
  EXACT_FILES+=("$__f")
  for __id in "${EXACT_PROMOTION_IDS[@]}"; do
    __mod="docker_helper_diag_f12p19c_row_$(printf '%s' "$__id" | tr '[:upper:]-' '[:lower:]_')"
    __cil="$(awk -F'|' -v id="$__id" '$1==id {print $6}' "$EXACT_CANDIDATES")"
    [ -n "$__cil" ] || p19c_opt_fail "exact P19c candidate row missing: $__id"
    __f="$EXACT_WORK/$__mod.cil"
    printf '%s\n' "$__cil" > "$__f"
    EXACT_MODS+=("$__mod")
    EXACT_FILES+=("$__f")
  done
  [ "${#EXACT_FILES[@]}" = 22 ] || p19c_opt_fail "exact P19c composition module count is not 22: ${#EXACT_FILES[@]}"
  printf 'exact_composition_base_sha256=%s\n' "$(sha256sum "$EXACT_BASE_CIL" | awk '{print $1}')" >> "$OPT_SUMMARY"
  printf 'exact_composition_inventory_sha256=%s\n' "$(sha256sum "$EXACT_CANDIDATES" | awk '{print $1}')" >> "$OPT_SUMMARY"
  printf 'exact_composition_module_count=%s\n' "${#EXACT_FILES[@]}" >> "$OPT_SUMMARY"
  p19c_opt_prepare_exact_queries
}
p19c_opt_exact_row_fields() { # id -> set __s __t __c __p
  local __id="$1" __line
  __line="$(awk -F'|' -v id="$__id" '$1==id {print $2"|"$3"|"$4"|"$5}' "$EXACT_CANDIDATES")"
  IFS='|' read -r __s __t __c __p <<< "$__line"
  [ -n "$__s" ] || p19c_opt_fail "exact P19c row fields missing for $__id"
  if [ "$__t" = self ]; then __t="$__s"; fi
}
p19c_opt_prepare_exact_queries() {
  EXACT_QUERY_SPECS=()
  local __id __s __t __c __p
  for __id in "${EXACT_PROMOTION_IDS[@]}"; do
    p19c_opt_exact_row_fields "$__id"
    EXACT_QUERY_SPECS+=("promotion|$__id|$__s|$__t|$__c|$__p|present")
  done
  for __id in "${EXACT_PREFIX_IDS[@]}"; do
    p19c_opt_exact_row_fields "$__id"
    EXACT_QUERY_SPECS+=("prefix|$__id|$__s|$__t|$__c|$__p|present")
  done
  for __id in "${EXACT_OMITTED_IDS[@]}"; do
    p19c_opt_exact_row_fields "$__id"
    EXACT_QUERY_SPECS+=("omitted|$__id|$__s|$__t|$__c|$__p|zero")
  done
  EXACT_QUERY_SPECS+=(
    "negative|proc-file-read|docker_helper_buildkitd_t|proc_t|file|read|zero"
    "negative|proc-file-open|docker_helper_buildkitd_t|proc_t|file|open|zero"
    "negative|proc-relabelfrom|docker_helper_buildkitd_t|proc_t|file|relabelfrom|zero"
    "negative|proc-relabelto|docker_helper_buildkitd_t|proc_t|file|relabelto|zero"
    "negative|proc-kcore-read|docker_helper_buildkitd_t|proc_kcore_t|file|read|zero"
    "negative|sysctl-irq-remount|docker_helper_buildkitd_t|sysctl_irq_t|filesystem|remount|zero"
    "negative|sysctl-remount|docker_helper_buildkitd_t|sysctl_t|filesystem|remount|zero"
    "negative|sysctl-getattr|docker_helper_buildkitd_t|sysctl_t|file|getattr|zero"
    "negative|daemon-kcore-getattr|docker_helper_t|proc_kcore_t|file|getattr|zero"
    "negative|buildkitd-state-execute|docker_helper_buildkitd_t|docker_helper_builder_state_t|file|execute|zero"
    "negative|no-wlbs-observer|unconfined_t|docker_helper_builder_workload_t|||zero"
    "positive|proc-file-getattr|docker_helper_buildkitd_t|proc_t|file|getattr|present"
    "positive|proc-file-mounton|docker_helper_buildkitd_t|proc_t|file|mounton|present"
    "positive|conditional-fips-fifo-create|docker_helper_buildkitd_t|docker_helper_buildkitd_t|fifo_file|create|present"
    "prefix_fallback|C-07-fallback|domain|proc_t|dir|getattr|fallback"
  )
}
p19c_opt_write_exact_specs() {
  mkdir -p "$OPT_WORK"
  printf '%s\n' "${EXACT_QUERY_SPECS[@]}" > "$OPT_WORK/exact-queries.spec"
  printf 'exact_query_spec_count=%s\n' "${#EXACT_QUERY_SPECS[@]}" >> "$OPT_SUMMARY"
}
p19c_opt_exact_query_args() { # spec policy outfile
  local __spec="$1" __pol="$2" __out="$3"
  local __kind __id __s __t __c __p __exp
  local -a __args=()
  IFS='|' read -r __kind __id __s __t __c __p __exp <<< "$__spec"
  __args=(-s "$__s")
  if [ -n "$__t" ]; then __args+=(-t "$__t"); fi
  if [ -n "$__c" ]; then __args+=(-c "$__c"); fi
  if [ -n "$__p" ]; then __args+=(-p "$__p"); fi
  p19c_opt_se_allow_to_file "$__out" "${__args[@]}" "$__pol"
}
p19c_opt_allow_count() { awk '/^allow / {n++} END {print n+0}' "$1"; }
p19c_opt_engine_run() { # mode tag specs outdir timings
  local __mode="$1" __tag="$2" __specs="$3" __outdir="$4" __timings="$5"
  local __script=/tmp/r7-diag/release-2.4-refopt-query-engine.py __rc=0
  if [ ! -r "$__script" ] && [ -r "$STATE_DIR/refopt-query-engine.py" ]; then
    cp "$STATE_DIR/refopt-query-engine.py" "$__script"
  fi
  [ -r "$__script" ] || p19c_opt_fail "refopt query engine script missing: $__script"
  mkdir -p "$__outdir"
  p19c_opt_bounded_cmd python3 "$__script" --policy "$POLICYPATH" --specs "$__specs" \
    --outdir "$__outdir" --timings "$__timings" --mode "$__mode" \
    > "$OPT_WORK/engine-$__tag.log" 2>&1 || __rc=$?
  [ "$__rc" = 0 ] || p19c_opt_fail "query engine $__mode/$__tag failed rc=$__rc: $(tail -2 "$OPT_WORK/engine-$__tag.log" 2>/dev/null | tr '\n' ' ')"
}
p19c_opt_engine_merge_timings() { # prefix timings-file
  local __prefix="$1" __timings="$2"
  awk -F'\t' -v p="$__prefix" 'NR>1 {print "engine_" p ":" $1 "\t0\t" $5 "\t" $6}' "$__timings" >> "$OPT_TIMINGS"
}
p19c_opt_engine_summary() { # prefix timings-file
  local __prefix="$1" __timings="$2" __load_ms __meta_ms __query_ms __query_n __total_ms
  __load_ms="$(awk -F'\t' '$1=="policy_load" {print $6; exit}' "$__timings")"
  __meta_ms="$(awk -F'\t' '$1=="metadata_build" {print $6; exit}' "$__timings")"
  __query_ms="$(awk -F'\t' 'NR>1 && $1!="policy_load" && $1!="metadata_build" {s+=$6} END {print s+0}' "$__timings")"
  __query_n="$(awk -F'\t' 'NR>1 && $1!="policy_load" && $1!="metadata_build" {n++} END {print n+0}' "$__timings")"
  __total_ms=$(( ${__load_ms:-0} + ${__meta_ms:-0} + ${__query_ms:-0} ))
  printf 'engine_%s_policy_load_ms=%s\n' "$__prefix" "${__load_ms:-0}" >> "$OPT_SUMMARY"
  printf 'engine_%s_metadata_ms=%s\n' "$__prefix" "${__meta_ms:-0}" >> "$OPT_SUMMARY"
  printf 'engine_%s_query_total_ms=%s\n' "$__prefix" "$__query_ms" >> "$OPT_SUMMARY"
  printf 'engine_%s_query_count=%s\n' "$__prefix" "$__query_n" >> "$OPT_SUMMARY"
  printf 'engine_%s_total_ms=%s\n' "$__prefix" "$__total_ms" >> "$OPT_SUMMARY"
}
p19c_opt_engine_validate_specs() { # tag
  local __tag="$1"
  local __outdir="$OPT_WORK/engine-$__tag" __timings="$OPT_WORK/engine-$__tag-timings.tsv"
  local __results="$__outdir/results.tsv" __idx __kind __id __s __t __c __p __outcome __count __sha __detail __bad=0 __n=0
  p19c_opt_engine_run validate "$__tag" "$OPT_WORK/exact-queries.spec" "$__outdir" "$__timings"
  p19c_opt_engine_merge_timings "$__tag" "$__timings"
  p19c_opt_engine_summary "$__tag" "$__timings"
  while IFS=$'\t' read -r __idx __kind __id __s __t __c __p __outcome __count __sha __detail; do
    [ "$__idx" = index ] && continue
    __n=$((__n + 1))
    if [ "$__outcome" != validated ]; then
      __bad=1
      printf 'exact_prereq_invalid index=%s kind=%s id=%s outcome=%s detail=%s\n' \
        "$__idx" "$__kind" "$__id" "$__outcome" "$__detail" >> "$OPT_WORK/exact-prereq-invalid.txt"
    fi
  done < "$__results"
  [ "$__bad" = 0 ] || p19c_opt_fail "exact query prerequisite validation failed ($(head -1 "$OPT_WORK/exact-prereq-invalid.txt" 2>/dev/null))"
  printf 'exact_query_prereqs_validated=%s\n' "$__n" >> "$OPT_SUMMARY"
  printf 'exact_query_prereq_validator=%s\n' "setools-policy-metadata" >> "$OPT_SUMMARY"
}
p19c_opt_engine_results_assertions() { # tag
  local __tag="$1"
  local __results="$OPT_WORK/engine-$__tag/results.tsv"
  local __idx __kind __id __s __t __c __p __outcome __count __sha __detail __bad=0 __spec __ekind __eid __es __et __ec __ep __eexp
  local -A __cnt=() __outc=()
  while IFS=$'\t' read -r __idx __kind __id __s __t __c __p __outcome __count __sha __detail; do
    [ "$__idx" = index ] && continue
    __cnt["$__id"]="$__count"
    __outc["$__id"]="$__outcome"
    case "$__outcome" in
      success-match|success-zero) ;;
      *)
        __bad=1
        printf 'exact_query_invalid index=%s kind=%s id=%s outcome=%s detail=%s\n' \
          "$__idx" "$__kind" "$__id" "$__outcome" "$__detail" >> "$OPT_WORK/exact-query-invalid.txt"
        ;;
    esac
  done < "$__results"
  [ "$__bad" = 0 ] || p19c_opt_fail "$__tag query outcome invalid ($(head -1 "$OPT_WORK/exact-query-invalid.txt" 2>/dev/null))"
  for __spec in "${EXACT_QUERY_SPECS[@]}"; do
    IFS='|' read -r __ekind __eid __es __et __ec __ep __eexp <<< "$__spec"
    __count="${__cnt[$__eid]:-missing}"
    [ "$__count" != missing ] || p19c_opt_fail "$__tag exact query missing result for $__eid"
    case "$__ekind" in
      promotion|positive)
        [ "$__count" -ge 1 ] || p19c_opt_fail "$__tag exact query $__eid expected-present measured=$__count"
        ;;
      omitted|negative)
        [ "$__count" = 0 ] || p19c_opt_fail "$__tag exact query $__eid expected-zero measured=$__count"
        ;;
      prefix)
        if [ "$__eid" = C-07 ]; then
          if [ "$__count" = 0 ] && [ "${__cnt[C-07-fallback]:-0}" -lt 1 ]; then
            p19c_opt_fail "$__tag exact query C-07 direct=0 and fallback missing"
          fi
        else
          [ "$__count" -ge 1 ] || p19c_opt_fail "$__tag exact query $__eid expected-present measured=$__count"
        fi
        ;;
      prefix_fallback)
        : # validated conditionally through C-07
        ;;
      *)
        p19c_opt_fail "$__tag unknown exact query kind: $__ekind"
        ;;
    esac
  done
  printf 'exact_query_assertions_%s=PASS\n' "$__tag" >> "$OPT_SUMMARY"
}
p19c_opt_engine_cli_oracle() { # tag [specs-file] -> strict CLI equivalence
  local __tag="$1"
  local __specs="${2:-$OPT_WORK/exact-queries.spec}"
  local __outdir="$OPT_WORK/engine-$__tag"
  local __engine_timings="$OPT_WORK/engine-$__tag-timings.tsv"
  local __report="$OPT_WORK/engine-cli-$__tag.tsv" __idx=0 __spec __kind __id __s __t __c __p __exp
  local __cli __cli_count __eng_count __eng_outcome __eng_sha __match __cli_rc __eng_ns __t0 __t1 __cli_ns
  local __cli_total_ns=0 __eng_total_ns=0 __bad=0
  printf 'index\tid\tengine_outcome\tengine_count\tengine_ns\tcli_count\tcli_ns\tmatch\tresult_sha256\n' > "$__report"
  while IFS= read -r __spec; do
    [ -n "$__spec" ] || continue
    __idx=$((__idx + 1))
    IFS='|' read -r __kind __id __s __t __c __p __exp <<< "$__spec"
    __cli="$OPT_WORK/cli-$__tag-$__idx.txt"
    __cli_rc=0
    p19c_opt_now_ns __t0
    p19c_opt_exact_query_args "$__spec" "$POLICYPATH" "$__cli" || __cli_rc=$?
    p19c_opt_now_ns __t1
    __cli_ns=$((__t1 - __t0))
    [ "$__cli_rc" = 0 ] || p19c_opt_fail "$__tag CLI oracle query $__idx/$__id failed rc=$__cli_rc ($(p19c_opt_query_error_tail))"
    LC_ALL=C sort -o "$__cli" "$__cli"
    __cli_count="$(p19c_opt_allow_count "$__cli")"
    __eng_count="$(awk -F'\t' -v i="$__idx" '$1==i {print $9; exit}' "$__outdir/results.tsv")"
    __eng_outcome="$(awk -F'\t' -v i="$__idx" '$1==i {print $8; exit}' "$__outdir/results.tsv")"
    __eng_sha="$(awk -F'\t' -v i="$__idx" '$1==i {print $10; exit}' "$__outdir/results.tsv")"
    __eng_ns="$(awk -F'\t' -v i="$__idx" 'NR>1 && $3==i && $2!="engine" {print $5; exit}' "$__engine_timings")"
    __match=yes
    if [ "$__eng_count" != "$__cli_count" ]; then __match=no; fi
    if [ "$__eng_outcome" = success-zero ] && [ "$__cli_count" != 0 ]; then __match=no; fi
    if [ "$__eng_outcome" = success-match ] && [ "$__cli_count" = 0 ]; then __match=no; fi
    if ! cmp -s "$OPT_WORK/engine-$__tag/query-$(printf '%03d' "$__idx").txt" "$__cli"; then __match=no; fi
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
      "$__idx" "$__id" "$__eng_outcome" "$__eng_count" "${__eng_ns:-0}" "$__cli_count" "$__cli_ns" "$__match" "$__eng_sha" >> "$__report"
    __eng_total_ns=$((__eng_total_ns + ${__eng_ns:-0}))
    __cli_total_ns=$((__cli_total_ns + __cli_ns))
    if [ "$__match" != yes ]; then
      __bad=1
      diff -u "$__cli" "$OPT_WORK/engine-$__tag/query-$(printf '%03d' "$__idx").txt" > "$OPT_WORK/engine-cli-$__tag-$__idx.diff" 2>&1 || true
    fi
  done < "$__specs"
  [ "$__bad" = 0 ] || p19c_opt_fail "$__tag engine-vs-CLI query result mismatch (see engine-cli-$__tag-*.diff)"
  printf 'engine_cli_queries_%s=%s\n' "$__tag" "$__idx" >> "$OPT_SUMMARY"
  printf 'engine_query_total_ms_%s=%s\n' "$__tag" "$((__eng_total_ns / 1000000))" >> "$OPT_SUMMARY"
  printf 'cli_oracle_total_ms_%s=%s\n' "$__tag" "$((__cli_total_ns / 1000000))" >> "$OPT_SUMMARY"
  printf 'engine_vs_cli_speedup_%s=%s\n' "$__tag" "$(awk -v e="$__eng_total_ns" -v c="$__cli_total_ns" 'BEGIN { if (e > 0) printf "%.2f", c / e; else print "na" }')" >> "$OPT_SUMMARY"
  printf 'engine_cli_equivalence_%s=PASS\n' "$__tag" >> "$OPT_SUMMARY"
}
p19c_opt_withdraw_queries() { # tag specs expect-c20 expect-c19
  local __tag="$1" __specs="$2" __want_c20="$3" __want_c19="$4"
  local __outdir="$OPT_WORK/engine-$__tag" __timings="$OPT_WORK/engine-$__tag-timings.tsv"
  local __results __c20 __c19 __o20 __o19
  p19c_opt_engine_run allow "$__tag" "$__specs" "$__outdir" "$__timings"
  p19c_opt_engine_merge_timings "$__tag" "$__timings"
  p19c_opt_engine_summary "$__tag" "$__timings"
  __results="$__outdir/results.tsv"
  __c20="$(awk -F'\t' '$3=="C-20" {print $9; exit}' "$__results")"
  __c19="$(awk -F'\t' '$3=="C-19" {print $9; exit}' "$__results")"
  __o20="$(awk -F'\t' '$3=="C-20" {print $8; exit}' "$__results")"
  __o19="$(awk -F'\t' '$3=="C-19" {print $8; exit}' "$__results")"
  case "$__o20" in success-match|success-zero) ;; *) p19c_opt_fail "$__tag C-20 withdrawal query outcome=$__o20";; esac
  case "$__o19" in success-match|success-zero) ;; *) p19c_opt_fail "$__tag C-19 withdrawal query outcome=$__o19";; esac
  [ "$__c20" = "$__want_c20" ] || p19c_opt_fail "$__tag C-20 count expected=$__want_c20 measured=$__c20"
  [ "$__c19" = "$__want_c19" ] || p19c_opt_fail "$__tag C-19 count expected=$__want_c19 measured=$__c19"
  p19c_opt_engine_cli_oracle "$__tag" "$__specs"
  printf 'withdraw_query_%s=PASS c20=%s c19=%s\n' "$__tag" "$__c20" "$__c19" >> "$OPT_SUMMARY"
}
p19c_opt_engine_compare_results() { # label tag-a tag-b
  local __label="$1" __a="$OPT_WORK/engine-$2/results.tsv" __b="$OPT_WORK/engine-$3/results.tsv"
  local __na="$OPT_WORK/engine-norm-$2.txt" __nb="$OPT_WORK/engine-norm-$3.txt"
  awk -F'\t' 'NR>1 {print $2"|"$3"|"$8"|"$9"|"$10}' "$__a" > "$__na"
  awk -F'\t' 'NR>1 {print $2"|"$3"|"$8"|"$9"|"$10}' "$__b" > "$__nb"
  if cmp -s "$__na" "$__nb"; then
    printf 'compare=%s match value=engine-query-results\n' "$__label" >> "$OPT_EQUIV"
    printf 'query_equivalence_%s=PASS\n' "$__label" >> "$OPT_SUMMARY"
  else
    printf 'compare=%s MISMATCH a=%s b=%s\n' "$__label" "$__na" "$__nb" >> "$OPT_EQUIV"
    p19c_opt_fail "$__label engine query results differ between states"
  fi
}
p19c_opt_engine_allowxperm_equiv() { # tag
  local __tag="$1"
  local __cli="$OPT_WORK/cli-allowxperm-$__tag.txt" __outdir="$OPT_WORK/engine-allowxperm-$__tag"
  local __timings="$OPT_WORK/engine-allowxperm-$__tag-timings.tsv" __eng="$__outdir/all-allowxperm.txt"
  p19c_opt_se_capture_mode "$__cli" '^allowxperm |^[[:space:]]*$' --allowxperm "$POLICYPATH" \
    || p19c_opt_fail "$__tag CLI allowxperm capture failed ($(p19c_opt_query_error_tail))"
  LC_ALL=C sort -o "$__cli" "$__cli"
  p19c_opt_engine_run allowxperm-all "allowxperm-$__tag" "$OPT_WORK/exact-queries.spec" "$__outdir" "$__timings"
  p19c_opt_engine_merge_timings "allowxperm_$__tag" "$__timings"
  p19c_opt_engine_summary "allowxperm_$__tag" "$__timings"
  [ -f "$__eng" ] || p19c_opt_fail "$__tag engine allowxperm output missing"
  LC_ALL=C sort -o "$__eng" "$__eng"
  if ! cmp -s "$__cli" "$__eng"; then
    diff -u "$__cli" "$__eng" > "$OPT_WORK/allowxperm-$__tag.diff" 2>&1 || true
    p19c_opt_fail "$__tag engine-vs-CLI allowxperm mismatch (see allowxperm-$__tag.diff)"
  fi
  printf 'allowxperm_rows_%s=%s\n' "$__tag" "$(wc -l < "$__eng" | tr -d ' ')" >> "$OPT_SUMMARY"
  printf 'allowxperm_sha256_%s=%s\n' "$__tag" "$(sha256sum "$__eng" | awk '{print $1}')" >> "$OPT_SUMMARY"
  printf 'allowxperm_equivalence_%s=PASS\n' "$__tag" >> "$OPT_SUMMARY"
}
p19c_opt_engine_classification_probes() { # tag
  local __tag="$1"
  local __specs="$OPT_WORK/classification-probes.spec" __outdir="$OPT_WORK/engine-probes-$__tag"
  local __timings="$OPT_WORK/engine-probes-$__tag-timings.tsv" __report="$OPT_WORK/classification-probes-$__tag.tsv"
  cat > "$__specs" <<'PROBESPEC'
probe|missing-type|refopt_no_such_type_t|docker_helper_builder_state_t|file|read|record
probe|invalid-class|docker_helper_buildkitd_t|proc_t|refopt_no_such_class|read|record
probe|invalid-perm|docker_helper_buildkitd_t|proc_t|file|refopt_no_such_perm|record
PROBESPEC
  p19c_opt_engine_run allow "probes-$__tag" "$__specs" "$__outdir" "$__timings"
  p19c_opt_engine_merge_timings "probes_$__tag" "$__timings"
  p19c_opt_engine_summary "probes_$__tag" "$__timings"
  local __results="$__outdir/results.tsv" __idx __kind __id __s __t __c __p __outcome __count __sha __detail __cli __rc
  local -A __want=( [missing-type]=type-absent [invalid-class]=invalid-class [invalid-perm]=invalid-perm )
  printf 'id\tengine_outcome\tcli_rc\tcli_output_sha256\tclassification\n' > "$__report"
  while IFS=$'\t' read -r __idx __kind __id __s __t __c __p __outcome __count __sha __detail; do
    [ "$__idx" = index ] && continue
    [ "$__outcome" = "${__want[$__id]:-missing}" ] || p19c_opt_fail "$__tag classification probe $__id expected=${__want[$__id]:-missing} measured=$__outcome"
    __cli="$OPT_WORK/cli-probe-$__tag-$__id.txt"
    __rc=0
    p19c_opt_se_allow_to_file "$__cli" -s "$__s" -t "$__t" -c "$__c" -p "$__p" "$POLICYPATH" || __rc=$?
    [ "$__rc" != 0 ] || p19c_opt_fail "$__tag CLI oracle accepted invalid probe $__id"
    printf '%s\t%s\t%s\t%s\t%s\n' "$__id" "$__outcome" "$__rc" "$(sha256sum "$__cli" | awk '{print $1}')" PASS >> "$__report"
  done < "$__results"
  printf 'query_classification_probes_%s=PASS\n' "$__tag" >> "$OPT_SUMMARY"
}

p19c_opt_cleanup() {
  local __rebuild="${1:-0}" __list="$OPT_WORK/cleanup-modules.txt" __all __remaining __m __rc=0
  if ! p19c_opt_bounded_cmd semodule -l > "$__list" 2>/dev/null; then
    __rc=1
    __all=""
  else
    __all="$(awk '$1 ~ /^(opt_(txn|fail)_|docker_helper_diag_f12p19c_)/ {print $1}' "$__list")"
  fi
  if [ -n "$__all" ]; then
    # shellcheck disable=SC2086
    p19c_opt_bounded_cmd semodule -r $__all >/dev/null 2>&1 || true
    if p19c_opt_bounded_cmd semodule -l > "$__list" 2>/dev/null; then
      __remaining="$(awk '$1 ~ /^(opt_(txn|fail)_|docker_helper_diag_f12p19c_)/ {print $1}' "$__list")"
    else
      __remaining="$__all"
      __rc=1
    fi
    for __m in $__remaining; do
      p19c_opt_bounded_cmd semodule -r "$__m" >/dev/null 2>&1 \
        || p19c_opt_bounded_cmd semodule -X 400 -r "$__m" >/dev/null 2>&1 || __rc=1
    done
  fi
  if p19c_opt_bounded_cmd semodule -l > "$__list" 2>/dev/null; then
    if awk '$1 ~ /^(opt_(txn|fail)_|docker_helper_diag_f12p19c_)/ {found=1} END {exit(found ? 0 : 1)}' "$__list"; then
      __rc=1
    fi
  else
    __rc=1
  fi
  if [ "$__rebuild" = 1 ]; then
    p19c_opt_bounded_cmd semodule -B >/dev/null 2>&1 || __rc=1
  fi
  return "$__rc"
}

p19c_opt_priorities_state() {
  local __m __loaded=0 __ok=1 __full="$OPT_WORK/current-modules-full.txt"
  if ! semodule -l 2>/dev/null | awk '{print $1}' | LC_ALL=C sort > "$OPT_WORK/current-modules.txt"; then
    : > "$OPT_WORK/current-modules.txt"
  fi
  if ! semodule -lfull > "$__full" 2>/dev/null || [ ! -s "$__full" ]; then
    if ! semodule --list-modules=full > "$__full" 2>/dev/null || [ ! -s "$__full" ]; then
      : > "$__full"
    fi
  fi
  { find /var/lib/selinux /etc/selinux -type d -path "*/modules/400/*" -printf '%f\n' 2>/dev/null || true; } \
    | LC_ALL=C sort -u > "$OPT_WORK/priority400-modules.txt"
  for __m in "${OPT_MODS[@]}"; do
    if grep -qx "$__m" "$OPT_WORK/current-modules.txt"; then
      __loaded=1
      if grep -qx "$__m" "$OPT_WORK/priority400-modules.txt" \
        || grep -E "(^|[[:space:]])$__m([[:space:]]|$)" "$__full" 2>/dev/null | grep -q '400'; then
        :
      else
        __ok=0
      fi
    else
      __ok=0
    fi
  done
  if [ "$__loaded" = 0 ]; then printf 'na\n'; elif [ "$__ok" = 1 ]; then printf 'yes\n'; else printf 'no\n'; fi
}
p19c_opt_capture_dontaudit() { # outfile -> prints mode; returns nonzero on execution/output error
  local __out="$1" __err="${1}.err" __mode=--dontaudit __rc=0 __bad __detail
  if ! p19c_opt_bounded_cmd sesearch --dontaudit "$POLICYPATH" > "$__out" 2> "$__err"; then
    __mode=-D
    __rc=0
    p19c_opt_bounded_cmd sesearch -D "$POLICYPATH" > "$__out" 2> "$__err" || __rc=$?
  fi
  if [ "$__rc" != 0 ]; then
    __detail="$(head -c 300 "$__out" "$__err" 2>/dev/null | tr '\n' ' ' | tr -s ' ')"
    rm -f "$__err"
    printf 'dontaudit capture failed mode=%s rc=%s output=%s\n' "$__mode" "$__rc" "${__detail:-none}" >> "$OPT_WORK/query-errors.txt"
    return 1
  fi
  __bad="$(grep -avE '^dontaudit |^[[:space:]]*$' "$__out" 2>/dev/null | head -1 || true)"
  if [ -n "$__bad" ]; then
    rm -f "$__err"
    printf 'dontaudit capture malformed mode=%s line=%s\n' "$__mode" "${__bad:0:300}" >> "$OPT_WORK/query-errors.txt"
    return 1
  fi
  rm -f "$__err"
  LC_ALL=C sort -o "$__out" "$__out"
  printf '%s' "$__mode"
}

p19c_opt_capture_state() { # tag
  local __tag="$1"
  local __af="$OPT_WORK/$__tag-allow.txt" __cf="$OPT_WORK/$__tag-constraints.txt"
  local __mf="$OPT_WORK/$__tag-mcs.txt" __modf="$OPT_WORK/$__tag-modules.txt" __df="$OPT_WORK/$__tag-dontaudit.txt"
  local __attrf="$OPT_WORK/$__tag-attrs.txt" __xpermf="$OPT_WORK/$__tag-allowxperm.txt" __condf="$OPT_WORK/$__tag-conditional-allow.txt"
  local __t0 __t1 __mode __prio __rc=0
  p19c_opt_now_ns __t0
  p19c_opt_se_allow_to_file "$__af" "$POLICYPATH" \
    || p19c_opt_fail "state $__tag allow capture failed: $(p19c_opt_query_error_tail)"
  LC_ALL=C sort -o "$__af" "$__af"
  p19c_opt_now_ns __t1
  printf 'capture_allow:%s\t0\t%s\t%s\n' "$__tag" "$((__t1 - __t0))" "$(((__t1 - __t0) / 1000000))" >> "$OPT_TIMINGS"
  p19c_opt_now_ns __t0
  : > "$__cf"
  for __c in fifo_file file dir process; do
    if ! p19c_opt_bounded_cmd seinfo --constrain "$__c" "$POLICYPATH" >> "$__cf" 2>/dev/null; then
      p19c_opt_fail "state $__tag constraint capture failed for class $__c"
    fi
  done
  LC_ALL=C sort -o "$__cf" "$__cf"
  [ -s "$__cf" ] || p19c_opt_fail "state $__tag constraint capture empty"
  p19c_opt_now_ns __t1
  printf 'capture_constraints:%s\t0\t%s\t%s\n' "$__tag" "$((__t1 - __t0))" "$(((__t1 - __t0) / 1000000))" >> "$OPT_TIMINGS"
  p19c_opt_now_ns __t0
  if ! p19c_opt_bounded_cmd seinfo -a mcs_constrained_type -x "$POLICYPATH" 2>/dev/null | sed 's/^[[:space:]]*//' | LC_ALL=C sort > "$__mf"; then
    p19c_opt_fail "state $__tag MCS membership capture failed"
  fi
  [ -s "$__mf" ] || p19c_opt_fail "state $__tag MCS membership capture empty"
  p19c_opt_now_ns __t1
  printf 'capture_mcs:%s\t0\t%s\t%s\n' "$__tag" "$((__t1 - __t0))" "$(((__t1 - __t0) / 1000000))" >> "$OPT_TIMINGS"
  p19c_opt_now_ns __t0
  : > "$__attrf"
  for __t in docker_helper_buildkitd_t docker_helper_builder_state_t docker_helper_builder_t docker_helper_builder_workload_t docker_helper_builder_snaproot_t docker_helper_builder_snap_t; do
    if seinfo -x -t "$__t" "$POLICYPATH" >> "$__attrf" 2>/dev/null; then
      :
    else
      printf 'absent:%s\n' "$__t" >> "$__attrf"
    fi
  done
  LC_ALL=C sort -o "$__attrf" "$__attrf"
  p19c_opt_now_ns __t1
  printf 'capture_attrs:%s\t0\t%s\t%s\n' "$__tag" "$((__t1 - __t0))" "$(((__t1 - __t0) / 1000000))" >> "$OPT_TIMINGS"
  p19c_opt_now_ns __t0
  p19c_opt_se_capture_mode "$__xpermf" '^allowxperm |^[[:space:]]*$' --allowxperm "$POLICYPATH" \
    || p19c_opt_fail "state $__tag allowxperm capture failed: $(p19c_opt_query_error_tail)"
  LC_ALL=C sort -o "$__xpermf" "$__xpermf"
  p19c_opt_now_ns __t1
  printf 'capture_allowxperm:%s\t0\t%s\t%s\n' "$__tag" "$((__t1 - __t0))" "$(((__t1 - __t0) / 1000000))" >> "$OPT_TIMINGS"
  { grep -aE '\[[^]]+\]:' "$__af" 2>/dev/null || true; } > "$__condf"
  semodule -l 2>/dev/null | LC_ALL=C sort > "$__modf"
  if ! __mode="$(p19c_opt_capture_dontaudit "$__df")"; then
    p19c_opt_fail "state $__tag dontaudit capture failed: $(p19c_opt_query_error_tail)"
  fi
  __prio="$(p19c_opt_priorities_state)"
  {
    echo "policy_sha256=$(policy_sha)"
    echo "allow_sha256=$(sha256sum "$__af" | awk '{print $1}')"
    echo "allow_bytes=$(wc -c < "$__af" | tr -d ' ')"
    echo "constraints_sha256=$(sha256sum "$__cf" | awk '{print $1}')"
    echo "mcs_sha256=$(sha256sum "$__mf" | awk '{print $1}')"
    echo "modules_sha256=$(sha256sum "$__modf" | awk '{print $1}')"
    echo "modules_count=$(wc -l < "$__modf" | tr -d ' ')"
    echo "attrs_sha256=$(sha256sum "$__attrf" | awk '{print $1}')"
    echo "allowxperm_sha256=$(sha256sum "$__xpermf" | awk '{print $1}')"
    echo "conditional_allow_sha256=$(sha256sum "$__condf" | awk '{print $1}')"
    echo "conditional_allow_count=$(wc -l < "$__condf" | tr -d ' ')"
    echo "enforcing=$(getenforce 2>/dev/null || true)"
    echo "dontaudit_mode=$__mode"
    echo "dontaudit_sha256=$(sha256sum "$__df" | awk '{print $1}')"
    echo "priority_verified=$__prio"
  } > "$OPT_WORK/$__tag-state.txt"
}

p19c_opt_light_state() { # tag: policy/modules/dontaudit/enforcing/priority without full allow/constraint captures
  local __tag="$1"
  local __modf="$OPT_WORK/$__tag-modules.txt" __df="$OPT_WORK/$__tag-dontaudit.txt"
  local __mode __prio __rc=0
  semodule -l 2>/dev/null | LC_ALL=C sort > "$__modf"
  __rc=0
  if ! __mode="$(p19c_opt_capture_dontaudit "$__df")"; then __rc=1; __mode=capture-failed; fi
  __prio="$(p19c_opt_priorities_state)"
  {
    echo "policy_sha256=$(policy_sha)"
    echo "modules_sha256=$(sha256sum "$__modf" | awk '{print $1}')"
    echo "modules_count=$(wc -l < "$__modf" | tr -d ' ')"
    echo "enforcing=$(getenforce 2>/dev/null || true)"
    echo "dontaudit_mode=$__mode"
    echo "dontaudit_sha256=$(sha256sum "$__df" | awk '{print $1}')"
    echo "priority_verified=$__prio"
  } > "$OPT_WORK/$__tag-state.txt"
  return "$__rc"
}
p19c_opt_state_val() { awk -v k="$2" 'index($0, k "=")==1 {print substr($0, length(k)+2); exit}' "$1"; }
p19c_opt_compare_states() { # label state-a state-b keys...
  local __label="$1" __a="$2" __b="$3" __k __va __vb __fail=0
  shift 3
  for __k in "$@"; do
    __va="$(p19c_opt_state_val "$__a" "$__k")"
    __vb="$(p19c_opt_state_val "$__b" "$__k")"
    if [ "$__va" = "$__vb" ]; then
      printf 'compare=%s key=%s match value=%s\n' "$__label" "$__k" "$__va" >> "$OPT_EQUIV"
    else
      printf 'compare=%s key=%s MISMATCH a=%s b=%s\n' "$__label" "$__k" "$__va" "$__vb" >> "$OPT_EQUIV"
      __fail=1
    fi
  done
  return "$__fail"
}
p19c_opt_compare_policy_digests() { # label state-a state-b (record equivalence; do not abort on symbol-order-only digest delta)
  local __label="$1" __a="$2" __b="$3" __va __vb
  __va="$(p19c_opt_state_val "$__a" policy_sha256)"
  __vb="$(p19c_opt_state_val "$__b" policy_sha256)"
  if [ "$__va" = "$__vb" ]; then
    printf 'compare=%s key=policy_sha256 match value=%s\n' "$__label" "$__va" >> "$OPT_EQUIV"
    printf 'policy_digest_%s=match\n' "$__label" >> "$OPT_SUMMARY"
  else
    printf 'compare=%s key=policy_sha256 digest-differs a=%s b=%s\n' "$__label" "$__va" "$__vb" >> "$OPT_EQUIV"
    printf 'policy_digest_%s=differs a=%s b=%s\n' "$__label" "$__va" "$__vb" >> "$OPT_SUMMARY"
  fi
}
p19c_opt_restore_and_verify() { # reason -> 0 iff full restoration fields match base
  local __reason="${1:-closure}" __cleanup_rc=0 __state_rc=0 __match=no __residue=no __status=UNRESOLVED
  local __prev_deadline="${OPT_ACTIVE_DEADLINE_EPOCH:-0}"
  OPT_ACTIVE_DEADLINE_EPOCH="$OPT_RESTORATION_DEADLINE_EPOCH"
  p19c_opt_cleanup 1 || __cleanup_rc=$?
  if ! p19c_opt_light_state restoration_final 2>/dev/null; then __state_rc=1; fi
  if [ -f "$OPT_WORK/base-state.txt" ] && [ -f "$OPT_WORK/restoration_final-state.txt" ]; then
    if p19c_opt_compare_states base_vs_restoration_final "$OPT_WORK/base-state.txt" "$OPT_WORK/restoration_final-state.txt" \
        policy_sha256 modules_sha256 enforcing dontaudit_mode dontaudit_sha256 priority_verified 2>/dev/null; then
      __match=yes
    fi
  fi
  if p19c_opt_no_test_modules 2>/dev/null; then __residue=no; else __residue=yes; fi
  if [ "$__cleanup_rc" = 0 ] && [ "$__state_rc" = 0 ] && [ "$__match" = yes ] && [ "$__residue" = no ]; then
    __status=VERIFIED
  fi
  if [ -f "${OPT_SUMMARY:-/dev/null}" ]; then
    {
      printf 'restoration_reason=%s\n' "$__reason"
      printf 'restoration_cleanup_rc=%s\n' "$__cleanup_rc"
      printf 'restoration_state_capture_rc=%s\n' "$__state_rc"
      printf 'restoration_full_fields_match=%s\n' "$__match"
      printf 'restoration_residue=%s\n' "$__residue"
      printf 'restoration_status=%s\n' "$__status"
      if [ -f "$OPT_WORK/restoration_final-state.txt" ]; then
        printf 'restoration_policy_sha256=%s\n' "$(p19c_opt_state_val "$OPT_WORK/restoration_final-state.txt" policy_sha256)"
        printf 'restoration_modules_sha256=%s\n' "$(p19c_opt_state_val "$OPT_WORK/restoration_final-state.txt" modules_sha256)"
        printf 'restoration_modules_count=%s\n' "$(p19c_opt_state_val "$OPT_WORK/restoration_final-state.txt" modules_count)"
        printf 'restoration_enforcing=%s\n' "$(p19c_opt_state_val "$OPT_WORK/restoration_final-state.txt" enforcing)"
        printf 'restoration_dontaudit_mode=%s\n' "$(p19c_opt_state_val "$OPT_WORK/restoration_final-state.txt" dontaudit_mode)"
        printf 'restoration_dontaudit_sha256=%s\n' "$(p19c_opt_state_val "$OPT_WORK/restoration_final-state.txt" dontaudit_sha256)"
      fi
    } >> "$OPT_SUMMARY"
  fi
  if [ "$__status" = VERIFIED ]; then
    printf 'R7-REF-OPT-RESTORATION=VERIFIED (reason=%s; cleanup_rc=0; fields=byte-exact; policy_sha=%s; modules_count=%s; enforcing=%s; dontaudit=%s)\n' \
      "$__reason" "$(p19c_opt_state_val "$OPT_WORK/restoration_final-state.txt" policy_sha256)" \
      "$(p19c_opt_state_val "$OPT_WORK/restoration_final-state.txt" modules_count)" \
      "$(p19c_opt_state_val "$OPT_WORK/restoration_final-state.txt" enforcing)" \
      "$(p19c_opt_state_val "$OPT_WORK/restoration_final-state.txt" dontaudit_mode)"
    OPT_ACTIVE_DEADLINE_EPOCH="$__prev_deadline"
    return 0
  fi
  printf 'R7-REF-OPT-RESTORATION=UNRESOLVED (reason=%s; cleanup_rc=%s; state_capture_rc=%s; fields_match=%s; residue=%s; policy_sha=%s; modules_count=%s; enforcing=%s; dontaudit=%s)\n' \
    "$__reason" "$__cleanup_rc" "$__state_rc" "$__match" "$__residue" \
    "$(p19c_opt_state_val "$OPT_WORK/restoration_final-state.txt" policy_sha256 2>/dev/null || echo missing)" \
    "$(p19c_opt_state_val "$OPT_WORK/restoration_final-state.txt" modules_count 2>/dev/null || echo missing)" \
    "$(p19c_opt_state_val "$OPT_WORK/restoration_final-state.txt" enforcing 2>/dev/null || echo missing)" \
    "$(p19c_opt_state_val "$OPT_WORK/restoration_final-state.txt" dontaudit_mode 2>/dev/null || echo missing)"
  OPT_ACTIVE_DEADLINE_EPOCH="$__prev_deadline"
  return 1
}
p19c_opt_emergency_exit() {
  if [ "${OPT_RESTORATION_DONE:-0}" = 1 ]; then return 0; fi
  say "optimization emergency exit: bounded restoration verification"
  p19c_opt_restore_and_verify "emergency-exit" || true
  OPT_RESTORATION_DONE=1
}
p19c_opt_emergency_term() { p19c_opt_emergency_exit; exit 0; }
p19c_opt_all_loaded() {
  local __list="$OPT_WORK/all-loaded-modules.txt" __m
  if ! p19c_opt_bounded_cmd semodule -l > "$__list" 2>/dev/null; then
    printf 'module-list command failed in all_loaded\n' >> "$OPT_WORK/module-list-errors.txt"
    return 2
  fi
  for __m in "${OPT_MODS[@]}"; do
    if ! awk -v m="$__m" '$1 == m {found=1} END {exit(found ? 0 : 1)}' "$__list"; then
      return 1
    fi
  done
  return 0
}
p19c_opt_no_test_modules() {
  local __list="$OPT_WORK/no-test-modules.txt"
  if ! p19c_opt_bounded_cmd semodule -l > "$__list" 2>/dev/null; then
    printf 'module-list command failed in no_test_modules\n' >> "$OPT_WORK/module-list-errors.txt"
    return 2
  fi
  if awk '$1 ~ /^(opt_(txn|fail)_|docker_helper_diag_f12p19c_)/ {found=1} END {exit(found ? 0 : 1)}' "$__list"; then
    return 1
  fi
  return 0
}

p19c_opt_assert_state_values() { # label statefile key=value...
  local __label="$1" __file="$2" __pair __key __want __got
  shift 2
  for __pair in "$@"; do
    __key="${__pair%%=*}"
    __want="${__pair#*=}"
    __got="$(p19c_opt_state_val "$__file" "$__key")"
    [ "$__got" = "$__want" ] || p19c_opt_fail "$__label $__key expected=$__want measured=$__got"
  done
}
p19c_opt_cli_withdraw_assert() { # tag expect-c20 expect-c19
  local __tag="$1" __want_c20="$2" __want_c19="$3" __pair __id __want __s __t __c __p __out __rc __count __spec
  for __pair in "C-20:$__want_c20" "C-19:$__want_c19"; do
    __id="${__pair%%:*}"
    __want="${__pair#*:}"
    p19c_opt_exact_row_fields "$__id"
    __spec="promotion|$__id|$__s|$__t|$__c|$__p|present"
    __out="$OPT_WORK/cli-withdraw-$__tag-$__id.txt"
    __rc=0
    p19c_opt_exact_query_args "$__spec" "$POLICYPATH" "$__out" || __rc=$?
    [ "$__rc" = 0 ] || p19c_opt_fail "$__tag $__id strict sesearch failed rc=$__rc"
    __count="$(p19c_opt_allow_count "$__out")"
    [ "$__count" = "$__want" ] || p19c_opt_fail "$__tag $__id allow count expected=$__want measured=$__count"
    printf 'withdraw_cli_%s_%s=PASS count=%s\n' "$__tag" "$__id" "$__count" >> "$OPT_SUMMARY"
  done
}

run_reference_opt_preflight() {
  OPT_WORK="$EVIDENCE_DIR/opt-work"
  OPT_TIMINGS="$EVIDENCE_DIR/opt-operation-timings.tsv"
  OPT_LOG="$EVIDENCE_DIR/opt-operations.txt"
  OPT_SUMMARY="$EVIDENCE_DIR/opt-summary.txt"
  OPT_EQUIV="$EVIDENCE_DIR/opt-equivalence.txt"
  mkdir -p "$OPT_WORK" "$OPT_WORK/prereq-base"
  printf 'label\trc\tduration_ns\tduration_ms\n' > "$OPT_TIMINGS"
  : > "$OPT_SUMMARY"
  : > "$OPT_EQUIV"
  : > "$OPT_WORK/query-errors.txt"
  local __outer="${R7_REF_OPT_OUTER_TIMEOUT_SECONDS:-660}"
  local __reserve="${R7_REF_OPT_RESTORATION_RESERVE_SECONDS:-150}"
  local __safety="${R7_REF_OPT_SAFETY_SECONDS:-20}"
  OPT_EXPERIMENT_DEADLINE_EPOCH=$((ATTEMPT_START_EPOCH + __outer - __reserve - __safety))
  OPT_RESTORATION_DEADLINE_EPOCH=$((ATTEMPT_START_EPOCH + __outer - __safety))
  OPT_ACTIVE_DEADLINE_EPOCH=$OPT_EXPERIMENT_DEADLINE_EPOCH
  OPT_RESTORATION_DONE=0
  {
    echo "attempt_start_epoch=$ATTEMPT_START_EPOCH"
    echo "outer_guest_timeout_s=$__outer"
    echo "restoration_reserve_s=$__reserve"
    echo "outer_safety_s=$__safety"
    echo "experiment_deadline_epoch=$OPT_EXPERIMENT_DEADLINE_EPOCH"
    echo "restoration_deadline_epoch=$OPT_RESTORATION_DEADLINE_EPOCH"
    echo "experiment_budget_s=$((OPT_EXPERIMENT_DEADLINE_EPOCH - ATTEMPT_START_EPOCH))"
    echo "restoration_window_s=$((OPT_RESTORATION_DEADLINE_EPOCH - OPT_EXPERIMENT_DEADLINE_EPOCH))"
  } > "$EVIDENCE_DIR/opt-budget.txt"
  cat "$EVIDENCE_DIR/opt-budget.txt" >> "$OPT_SUMMARY"
  local __opt_start __opt_end __t0 __t1 __rc __rrc=0 __mod_c20 __file_c20 __direct_count __withdraw_count
  local __base="$OPT_WORK/base-state.txt"
  local __fields="policy_sha256 allow_sha256 allow_bytes constraints_sha256 mcs_sha256 modules_sha256 modules_count attrs_sha256 allowxperm_sha256 conditional_allow_sha256 conditional_allow_count enforcing dontaudit_mode dontaudit_sha256 priority_verified"
  p19c_opt_now_ns __opt_start

  semodule --help > "$EVIDENCE_DIR/opt-semodule-help.txt" 2>&1 || true
  semodule -l > "$EVIDENCE_DIR/opt-semodule-list.txt" 2>&1 || true
  semodule -lfull > "$EVIDENCE_DIR/opt-semodule-listfull.txt" 2>&1 || true
  sesearch --help > "$EVIDENCE_DIR/opt-sesearch-help.txt" 2>&1 || true
  seinfo --help > "$EVIDENCE_DIR/opt-seinfo-help.txt" 2>&1 || true
  { sesearch --version 2>&1 || true; seinfo --version 2>&1 || true; semodule --version 2>&1 || true; } > "$EVIDENCE_DIR/opt-tool-versions.txt"
  rpm -q setools-console policycoreutils selinux-policy-targeted > "$EVIDENCE_DIR/opt-tool-packages.txt" 2>&1 || true

  p19c_opt_cleanup 0 || p19c_opt_fail "cleanup before base capture failed"
  p19c_opt_capture_state base
  trap 'p19c_opt_emergency_exit' EXIT
  trap 'p19c_opt_emergency_term' TERM INT

  p19c_opt_composition_init
  __mod_c20=docker_helper_diag_f12p19c_row_c_20
  __file_c20="$EXACT_WORK/${__mod_c20}.cil"
  OPT_MODS=("${EXACT_MODS[@]}")
  OPT_FILES=("${EXACT_FILES[@]}")
  [ -f "$__file_c20" ] || p19c_opt_fail "exact C-20 module file missing: $__file_c20"

  p19c_opt_check_experiment_deadline "before-closure-direct-batch-load"
  say "withdrawal closure: direct batch reconstruction of accepted exact P19c composition (${#EXACT_MODS[@]} modules)"
  __rc=0
  p19c_opt_run_timed "closure_exact_batch_load" "$OPT_WORK/closure-exact-batch-load.log" \
    semodule -X 400 -i "${EXACT_FILES[@]}" || __rc=$?
  if [ "$__rc" != 0 ] || ! p19c_opt_all_loaded; then
    p19c_opt_fail "closure exact direct batch load failed rc=$__rc"
  fi
  p19c_opt_capture_state exact_direct_full
  [ "$(p19c_opt_state_val "$OPT_WORK/exact_direct_full-state.txt" priority_verified)" = yes ] \
    || p19c_opt_fail "closure direct batch module names/priority 400 not verified"
  p19c_opt_assert_state_values accepted_exact_composition "$OPT_WORK/exact_direct_full-state.txt" \
    policy_sha256=2075e859d1a1fe959adf133e1dd78866bac1948f2a2dc1fa672e8a51ea439eb3 \
    allow_sha256=d9d1d3dd474b2d049fd0367ce653f60b3981fa97e638173b76e95d02c1406ec2 \
    allow_bytes=6292987 \
    constraints_sha256=38d49dc43078f076c9e9f382d868318423eb7f95e0e6d6f0c7cb0fae88919472 \
    mcs_sha256=3052323e001c47e31261b392930eeb7d270f33958f4ae1d4408608f833b53bb0 \
    modules_sha256=62492c9678f0d6fa982a115cc2d3ef8c306762f8a88c85acfa828d855eb65e7b \
    modules_count=467 \
    attrs_sha256=9e07f81ce096be41cadcba12c90b671d955e40c4a30e8143b92b327ff330ac4a \
    allowxperm_sha256=96bd280fcabde685bb2792dd69d7112b55a2b72cc9bdf78362b9f94994f70403 \
    conditional_allow_sha256=1d5b139f735de49d2f085bd945a2a9411637d1073891b493e972719da889a2aa \
    conditional_allow_count=7471 \
    enforcing=Enforcing \
    dontaudit_mode=--dontaudit \
    dontaudit_sha256=b2163a2c147215f6d7424462e38aeff6a42eafce65346dcbe18233bcb6eac3ef \
    priority_verified=yes
  printf 'accepted_exact_composition_identity=PASS\n' >> "$OPT_SUMMARY"

  p19c_opt_check_experiment_deadline "before-closure-withdrawal"
  say "withdrawal closure: withdraw C-20 and verify authority delta"
  __rc=0
  p19c_opt_run_timed "closure_withdraw_c20" "$OPT_WORK/closure-withdraw-c20.log" \
    semodule -r "$__mod_c20" || __rc=$?
  [ "$__rc" = 0 ] || p19c_opt_fail "closure C-20 withdrawal failed rc=$__rc"
  __rc=0
  p19c_opt_module_listed "$__mod_c20" || __rc=$?
  [ "$__rc" = 1 ] || p19c_opt_fail "closure C-20 post-withdrawal module-list check expected-absent rc=$__rc"
  p19c_opt_light_state exact_withdraw_c20
  p19c_opt_assert_state_values accepted_withdrawal_policy "$OPT_WORK/exact_withdraw_c20-state.txt" \
    policy_sha256=252e32377ae3b320b70cea02c78159ced1058c24e1136ea055fa139008db1030
  __direct_count="$(p19c_opt_state_val "$OPT_WORK/exact_direct_full-state.txt" modules_count)"
  __withdraw_count="$(p19c_opt_state_val "$OPT_WORK/exact_withdraw_c20-state.txt" modules_count)"
  [ "$__withdraw_count" = "$((__direct_count - 1))" ] \
    || p19c_opt_fail "closure C-20 withdrawal module count expected=$((__direct_count - 1)) measured=$__withdraw_count"
  printf 'exact_withdrawal_policy_sha256=252e32377ae3b320b70cea02c78159ced1058c24e1136ea055fa139008db1030\n' >> "$OPT_SUMMARY"
  printf 'exact_withdrawal_policy_changed=yes\n' >> "$OPT_SUMMARY"
  printf 'exact_withdrawal_module_count_delta=1\n' >> "$OPT_SUMMARY"
  p19c_opt_cli_withdraw_assert withdraw_after 0 1

  p19c_opt_check_experiment_deadline "before-closure-readd"
  say "withdrawal closure: reinstall C-20 and verify byte-exact full composition"
  __rc=0
  p19c_opt_run_timed "closure_readd_c20" "$OPT_WORK/closure-readd-c20.log" \
    semodule -X 400 -i "$__file_c20" || __rc=$?
  [ "$__rc" = 0 ] || p19c_opt_fail "closure C-20 re-addition failed rc=$__rc"
  __rc=0
  p19c_opt_module_listed "$__mod_c20" || __rc=$?
  [ "$__rc" = 0 ] || p19c_opt_fail "closure C-20 post-re-addition module-list check expected-present rc=$__rc"
  p19c_opt_capture_state exact_readded_full
  p19c_opt_compare_states closure_exact_direct_vs_readded "$OPT_WORK/exact_direct_full-state.txt" "$OPT_WORK/exact_readded_full-state.txt" $__fields \
    || p19c_opt_fail "closure C-20 re-addition did not restore byte-exact full composition"
  p19c_opt_assert_state_values accepted_exact_readded "$OPT_WORK/exact_readded_full-state.txt" \
    policy_sha256=2075e859d1a1fe959adf133e1dd78866bac1948f2a2dc1fa672e8a51ea439eb3 \
    allow_sha256=d9d1d3dd474b2d049fd0367ce653f60b3981fa97e638173b76e95d02c1406ec2 \
    modules_sha256=62492c9678f0d6fa982a115cc2d3ef8c306762f8a88c85acfa828d855eb65e7b \
    modules_count=467 \
    priority_verified=yes
  p19c_opt_cli_withdraw_assert withdraw_readded 1 1
  printf 'closure_full_composition_restoration=PASS\n' >> "$OPT_SUMMARY"

  p19c_opt_check_experiment_deadline "before-closure-final-batch-remove"
  say "withdrawal closure: remove complete diagnostic composition and verify pure-policy restoration"
  __rc=0
  p19c_opt_run_timed "closure_final_batch_remove" "$OPT_WORK/closure-final-batch-remove.log" \
    semodule -r "${EXACT_MODS[@]}" || __rc=$?
  if [ "$__rc" != 0 ] || ! p19c_opt_no_test_modules; then
    p19c_opt_fail "closure final diagnostic batch removal failed rc=$__rc"
  fi
  p19c_opt_capture_state exact_after_final_cleanup
  p19c_opt_compare_states closure_base_vs_final_full "$__base" "$OPT_WORK/exact_after_final_cleanup-state.txt" $__fields \
    || p19c_opt_fail "closure final removal left pure-policy drift"
  printf 'closure_pure_policy_restoration=PASS\n' >> "$OPT_SUMMARY"

  p19c_opt_check_experiment_deadline "before-success-restoration"
  p19c_opt_restore_and_verify "closure-success" || __rrc=$?
  OPT_RESTORATION_DONE=1
  if [ "$__rrc" != 0 ]; then
    printf 'R7-REF-PREFLIGHT-VERDICT=FAILED (optimization preflight: restoration-unresolved)\n'
    exit 0
  fi
  printf 'restoration_verified_before_teardown=yes\n' >> "$OPT_SUMMARY"
  p19c_opt_now_ns __opt_end
  printf 'optimization_total_ms=%s\n' "$(((__opt_end - __opt_start) / 1000000))" >> "$OPT_SUMMARY"
  printf 'R7-REF-PREFLIGHT-VERDICT=PASS (reference environment verified; exact P19c withdrawal closure PASS; accepted exact composition identity verified; C-20 withdrawal/re-addition and pure-policy restoration verified; see opt-summary.txt and opt-operation-timings.tsv)\n'
}

p19c_opt_module_list_selftest() {
  local __tmp __rc=0 __orig_path="$PATH"
  __tmp="$(mktemp -d /tmp/refopt-module-list-selftest.XXXXXX)"
  mkdir -p "$__tmp/bin" "$__tmp/ev" "$__tmp/state" "$__tmp/opt-work"
  cat > "$__tmp/bin/semodule" <<'FAKE_SEMODULE'
#!/bin/bash
mode="${FAKE_SEMODULE_MODE:-present}"
case "$mode" in
  present)
    printf 'docker_helper_diag_f12p19c_row_c_20 1.0\n'
    i=0
    while [ "$i" -lt 8000 ]; do printf 'module_%s 1.0\n' "$i"; i=$((i + 1)); done
    ;;
  absent)
    i=0
    while [ "$i" -lt 8000 ]; do printf 'module_%s 1.0\n' "$i"; i=$((i + 1)); done
    ;;
  fail)
    printf 'semodule list failure\n' >&2
    exit 7
    ;;
  *) exit 9 ;;
esac
FAKE_SEMODULE
  chmod +x "$__tmp/bin/semodule"
  OPT_WORK="$__tmp/opt-work"
  OPT_ACTIVE_DEADLINE_EPOCH=$(( $(date +%s) + 60 ))
  PATH="$__tmp/bin:$PATH"
  rc=0
  FAKE_SEMODULE_MODE=present p19c_opt_module_listed docker_helper_diag_f12p19c_row_c_20 || rc=$?
  [ "$rc" = 0 ] || { PATH="$__orig_path"; rm -rf "$__tmp"; printf 'REFOPT-MODULE-LIST-SELFTEST=FAIL present rc=%s\n' "$rc"; exit 1; }
  rc=0
  FAKE_SEMODULE_MODE=absent p19c_opt_module_listed docker_helper_diag_f12p19c_row_c_20 || rc=$?
  [ "$rc" = 1 ] || { PATH="$__orig_path"; rm -rf "$__tmp"; printf 'REFOPT-MODULE-LIST-SELFTEST=FAIL absent rc=%s\n' "$rc"; exit 1; }
  rc=0
  FAKE_SEMODULE_MODE=fail p19c_opt_module_listed docker_helper_diag_f12p19c_row_c_20 || rc=$?
  [ "$rc" = 2 ] || { PATH="$__orig_path"; rm -rf "$__tmp"; printf 'REFOPT-MODULE-LIST-SELFTEST=FAIL failure rc=%s\n' "$rc"; exit 1; }
  grep -aq 'module-list command failed rc=7' "$OPT_WORK/module-list-errors.txt" \
    || { PATH="$__orig_path"; rm -rf "$__tmp"; printf 'REFOPT-MODULE-LIST-SELFTEST=FAIL missing failure record\n'; exit 1; }
  PATH="$__orig_path"
  rm -rf "$__tmp"
  printf 'REFOPT-MODULE-LIST-SELFTEST=PASS\n'
}
if [ "${R7_REF_OPT_MODULE_LIST_SELFTEST:-0}" = 1 ]; then
  p19c_opt_module_list_selftest
  exit 0
fi

restore_reference_system
verify_reference_system
if [ "${R7_REF_OPT_PREFLIGHT:-0}" = 1 ]; then
  run_reference_opt_preflight
fi
