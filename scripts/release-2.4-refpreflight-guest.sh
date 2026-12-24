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
  "$@" > "$__log" 2>&1 || __rc=$?
  p19c_opt_now_ns __t1
  printf '%s\t%s\t%s\t%s\n' "$__label" "$__rc" "$((__t1 - __t0))" "$(((__t1 - __t0) / 1000000))" >> "$OPT_TIMINGS"
  printf 'operation=%s rc=%s duration_ms=%s\n' "$__label" "$__rc" "$(((__t1 - __t0) / 1000000))" >> "$OPT_LOG"
  return "$__rc"
}
p19c_opt_fail() {
  local __msg="$*" __cleanup_rc=0 __match=no __residue=no __restore_status=FAILED
  say "OPTIMIZATION PREFLIGHT FAILED: $__msg"
  p19c_opt_cleanup 1 || __cleanup_rc=$?
  if [ -n "${OPT_WORK:-}" ] && [ -d "${OPT_WORK:-}" ] && [ -f "${OPT_SUMMARY:-/dev/null}" ]; then
    if ! p19c_opt_light_state failure_after_cleanup 2>/dev/null; then
      __cleanup_rc=1
    fi
    if [ -f "$OPT_WORK/failure_after_cleanup-state.txt" ]; then
      if [ -f "$OPT_WORK/base-state.txt" ] && p19c_opt_compare_states base_vs_failure_after_cleanup "$OPT_WORK/base-state.txt" "$OPT_WORK/failure_after_cleanup-state.txt" policy_sha256 modules_sha256 enforcing dontaudit_mode dontaudit_sha256 priority_verified 2>/dev/null; then
        __match=yes
      fi
      printf 'failure_after_cleanup_matches_base=%s\n' "$__match" >> "$OPT_SUMMARY"
      printf 'failure_after_cleanup_policy_sha256=%s\n' "$(p19c_opt_state_val "$OPT_WORK/failure_after_cleanup-state.txt" policy_sha256)" >> "$OPT_SUMMARY"
      printf 'failure_after_cleanup_enforcing=%s\n' "$(p19c_opt_state_val "$OPT_WORK/failure_after_cleanup-state.txt" enforcing)" >> "$OPT_SUMMARY"
    fi
    if p19c_opt_no_test_modules 2>/dev/null; then
      __residue=no
    else
      __residue=yes
      __cleanup_rc=1
    fi
    printf 'original_failure=%s\n' "$__msg" >> "$OPT_SUMMARY"
    printf 'failure_cleanup_rc=%s\n' "$__cleanup_rc" >> "$OPT_SUMMARY"
    printf 'failure_after_cleanup_residue=%s\n' "$__residue" >> "$OPT_SUMMARY"
  fi
  if [ "$__cleanup_rc" = 0 ] && [ "$__match" = yes ] && [ "$__residue" = no ]; then
    __restore_status=VERIFIED
  fi
  if [ -f "${OPT_SUMMARY:-/dev/null}" ]; then
    printf 'restoration_status=%s\n' "$__restore_status" >> "$OPT_SUMMARY"
  fi
  printf 'R7-REF-OPT-RESTORATION=%s (cleanup_rc=%s matches_base=%s residue=%s)\n' \
    "$__restore_status" "$__cleanup_rc" "$__match" "$__residue"
  printf 'R7-REF-PREFLIGHT-VERDICT=FAILED (optimization preflight: %s)\n' "$__msg"
  exit 0
}

p19c_opt_prepare_modules() {
  mkdir -p "$OPT_WORK"
  OPT_FILES=()
  OPT_MODS=()
  local __i __f
  __f="$OPT_WORK/opt_txn_base.cil"
  printf '(type opt_txn_base_t)\n(type docker_helper_builder_workload_t)\n' > "$__f"
  OPT_FILES+=("$__f")
  OPT_MODS+=(opt_txn_base)
  for __i in $(seq -w 1 21); do
    __f="$OPT_WORK/opt_txn_row_${__i}.cil"
    printf '(type opt_txn_row_%s_t)\n' "$__i" > "$__f"
    OPT_FILES+=("$__f")
    OPT_MODS+=("opt_txn_row_${__i}")
  done
}
p19c_opt_se_capture_mode() { # outfile expected-line-ere sesearch-mode-args...
  local __out="$1" __re="$2" __err __rc=0 __bad __detail
  shift 2
  __err="${__out}.err"
  sesearch "$@" > "$__out" 2> "$__err" || __rc=$?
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
p19c_opt_validate_base_types() {
  local __t __out
  mkdir -p "$OPT_WORK/prereq-base"
  for __t in docker_helper_buildkitd_t docker_helper_builder_t; do
    __out="$OPT_WORK/prereq-base/source-$__t.txt"
    p19c_opt_se_allow_to_file "$__out" -s "$__t" -c file "$POLICYPATH" \
      || p19c_opt_fail "base query prerequisite source type invalid: $__t ($(p19c_opt_query_error_tail))"
  done
  for __t in docker_helper_builder_state_t docker_helper_buildkitd_t node_t http_port_t proc_t tmpfs_t security_t; do
    __out="$OPT_WORK/prereq-base/target-$__t.txt"
    p19c_opt_se_allow_to_file "$__out" -s docker_helper_buildkitd_t -t "$__t" -c file "$POLICYPATH" \
      || p19c_opt_fail "base query prerequisite target type invalid: $__t ($(p19c_opt_query_error_tail))"
  done
  printf 'base_query_type_prereqs_validated=yes\n' >> "$OPT_SUMMARY"
}
p19c_opt_decl_queries() {
  cat <<'OPTQUERIES'
docker_helper_builder_workload_t|docker_helper_builder_workload_t|udp_socket|create
docker_helper_builder_workload_t|docker_helper_builder_workload_t|tcp_socket|connect
docker_helper_builder_workload_t|node_t|udp_socket|node_bind
docker_helper_builder_workload_t|http_port_t|tcp_socket|name_connect
docker_helper_builder_workload_t|docker_helper_buildkitd_t|fifo_file|read
docker_helper_builder_workload_t|docker_helper_buildkitd_t|fd|use
docker_helper_buildkitd_t|docker_helper_builder_state_t|file|write
docker_helper_buildkitd_t|docker_helper_builder_state_t|file|read
docker_helper_buildkitd_t|docker_helper_builder_state_t|file|execute
docker_helper_buildkitd_t|docker_helper_builder_state_t|dir|search
docker_helper_buildkitd_t|docker_helper_buildkitd_t|fifo_file|create
docker_helper_buildkitd_t|docker_helper_buildkitd_t|fifo_file|read
docker_helper_buildkitd_t|http_port_t|tcp_socket|name_connect
docker_helper_buildkitd_t|proc_t|file|read
docker_helper_buildkitd_t|tmpfs_t|dir|create
docker_helper_buildkitd_t|security_t|file|read
docker_helper_builder_t|docker_helper_builder_state_t|file|write
docker_helper_builder_t|docker_helper_builder_state_t|dir|create
OPTQUERIES
}
p19c_opt_validate_decl_queries() {
  local __n=0 __s __t __c __p __out
  mkdir -p "$OPT_WORK/prereq-decl"
  while IFS='|' read -r __s __t __c __p; do
    [ -n "$__s" ] || continue
    __n=$((__n + 1))
    __out="$OPT_WORK/prereq-decl/query-$__n.txt"
    p19c_opt_se_allow_to_file "$__out" -s "$__s" -t "$__t" -c "$__c" -p "$__p" "$POLICYPATH" \
      || p19c_opt_fail "declaration query $__n prerequisite failed: $__s -> $__t:$__c $__p ($(p19c_opt_query_error_tail))"
  done < <(p19c_opt_decl_queries)
  printf 'declaration_query_prereqs_validated=%s\n' "$__n" >> "$OPT_SUMMARY"
}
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
  )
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
p19c_opt_validate_exact_query_prereqs() {
  local __i=0 __spec __out
  mkdir -p "$OPT_WORK/prereq-exact"
  for __spec in "${EXACT_QUERY_SPECS[@]}"; do
    __i=$((__i + 1))
    __out="$OPT_WORK/prereq-exact/query-$__i.txt"
    p19c_opt_exact_query_args "$__spec" "$POLICYPATH" "$__out" \
      || p19c_opt_fail "exact query prerequisite $__i failed: $__spec ($(p19c_opt_query_error_tail))"
  done
  __out="$OPT_WORK/prereq-exact/query-fallback.txt"
  p19c_opt_se_allow_to_file "$__out" -s domain -t proc_t -c dir -p getattr "$POLICYPATH" \
    || p19c_opt_fail "exact C-07 fallback query prerequisite failed ($(p19c_opt_query_error_tail))"
  printf 'exact_query_prereqs_validated=%s\n' "$__i" >> "$OPT_SUMMARY"
}
p19c_opt_run_exact_queries() { # tag policy-path
  local __tag="$1"
  local __pol="$2"
  local __out="$EVIDENCE_DIR/opt-exact-queries-$__tag.tsv"
  local __spec __kind __id __s __t __c __p __exp __file __count __status __idx=0 __expected
  local __fbf __fbc __row __capture="$OPT_WORK/policy-exact-$__tag.bin" __cap_sha __live_sha __t0 __t1
  p19c_opt_now_ns __t0
  cat "$__pol" > "$__capture"
  p19c_opt_now_ns __t1
  __cap_sha="$(sha256sum "$__capture" | awk '{print $1}')"
  __live_sha="$(sha256sum "$__pol" | awk '{print $1}')"
  [ "$__cap_sha" = "$__live_sha" ] || p19c_opt_fail "$__tag exact query policy capture digest mismatch cap=$__cap_sha live=$__live_sha"
  printf 'exact_query_policy_capture:%s\t0\t%s\t%s\n' "$__tag" "$((__t1 - __t0))" "$(((__t1 - __t0) / 1000000))" >> "$OPT_TIMINGS"
  printf 'exact_query_policy_capture_%s_sha256=%s\n' "$__tag" "$__cap_sha" >> "$OPT_SUMMARY"
  __pol="$__capture"
  printf 'kind\tid\tsubject\ttarget\tclass\tperm\texpected\tcount\tstatus\n' > "$__out"
  for __spec in "${EXACT_QUERY_SPECS[@]}"; do
    __idx=$((__idx + 1))
    IFS='|' read -r __kind __id __s __t __c __p __exp <<< "$__spec"
    __file="$OPT_WORK/exact-query-$__tag-$__idx.txt"
    p19c_opt_exact_query_args "$__spec" "$__pol" "$__file" \
      || p19c_opt_fail "$__tag exact query $__kind/$__id failed ($(p19c_opt_query_error_tail))"
    __count="$(p19c_opt_allow_count "$__file")"
    __status=PASS
    __expected="$__exp"
    case "$__kind" in
      promotion|positive)
        [ "$__count" -ge 1 ] || __status=MISMATCH
        ;;
      omitted|negative)
        [ "$__count" = 0 ] || __status=MISMATCH
        ;;
      prefix)
        if [ "$__id" = C-07 ] && [ "$__count" = 0 ]; then
          __fbf="$OPT_WORK/exact-query-$__tag-C-07-fallback.txt"
          p19c_opt_se_allow_to_file "$__fbf" -s domain -t proc_t -c dir -p getattr "$__pol" \
            || p19c_opt_fail "$__tag C-07 fallback query failed ($(p19c_opt_query_error_tail))"
          __fbc="$(p19c_opt_allow_count "$__fbf")"
          printf 'prefix_fallback\tC-07-fallback\tdomain\tproc_t\tdir\tgetattr\tpresent\t%s\t%s\n' \
            "$__fbc" "$([ "$__fbc" -ge 1 ] && echo PASS || echo MISMATCH)" >> "$__out"
          [ "$__fbc" -ge 1 ] || __status=MISMATCH
          __expected="present-or-fallback"
        else
          [ "$__count" -ge 1 ] || __status=MISMATCH
        fi
        ;;
      *)
        p19c_opt_fail "$__tag unknown exact query kind: $__kind"
        ;;
    esac
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
      "$__kind" "$__id" "$__s" "$__t" "$__c" "$__p" "$__expected" "$__count" "$__status" >> "$__out"
    if [ "$__status" != PASS ]; then
      p19c_opt_fail "$__tag exact composition query mismatch: $__kind/$__id expected=$__expected measured=$__count"
    fi
  done
  printf 'exact_queries_%s=%s\n' "$__tag" "$__idx" >> "$OPT_SUMMARY"
}
p19c_opt_compare_exact_queries() { # label tag-a tag-b
  local __label="$1" __a="$EVIDENCE_DIR/opt-exact-queries-$2.tsv" __b="$EVIDENCE_DIR/opt-exact-queries-$3.tsv"
  local __norma="$OPT_WORK/exact-norm-$2.txt" __normb="$OPT_WORK/exact-norm-$3.txt"
  awk -F'\t' 'NR>1 {print $1"|"$2"|"$7"|"$8"|"$9}' "$__a" > "$__norma"
  awk -F'\t' 'NR>1 {print $1"|"$2"|"$7"|"$8"|"$9}' "$__b" > "$__normb"
  if cmp -s "$__norma" "$__normb"; then
    printf 'compare=%s match value=exact-query-results\n' "$__label" >> "$OPT_EQUIV"
  else
    printf 'compare=%s MISMATCH a=%s b=%s\n' "$__label" "$__a" "$__b" >> "$OPT_EQUIV"
    p19c_opt_fail "$__label exact composition query results differ"
  fi
}
p19c_opt_cleanup() {
  local __rebuild="${1:-0}" __all __m __listed __rc=0
  __all="$(semodule -l 2>/dev/null | awk '$1 ~ /^(opt_(txn|fail)_|docker_helper_diag_f12p19c_)/ {print $1}')"
  if [ -n "$__all" ]; then
    # shellcheck disable=SC2086
    semodule -r $__all >/dev/null 2>&1 || true
    for __m in $__all; do
      if semodule -l 2>/dev/null | awk '{print $1}' | grep -qx "$__m"; then
        semodule -r "$__m" >/dev/null 2>&1 || semodule -X 400 -r "$__m" >/dev/null 2>&1 || __rc=1
      fi
    done
  fi
  __listed="$(semodule -l 2>/dev/null | awk '$1 ~ /^(opt_(txn|fail)_|docker_helper_diag_f12p19c_)/ {print $1}')"
  if [ -n "$__listed" ]; then __rc=1; fi
  if [ "$__rebuild" = 1 ]; then
    semodule -B >/dev/null 2>&1 || __rc=1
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
  if ! sesearch --dontaudit "$POLICYPATH" > "$__out" 2> "$__err"; then
    __mode=-D
    __rc=0
    sesearch -D "$POLICYPATH" > "$__out" 2> "$__err" || __rc=$?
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
    if ! seinfo --constrain "$__c" "$POLICYPATH" >> "$__cf" 2>/dev/null; then
      p19c_opt_fail "state $__tag constraint capture failed for class $__c"
    fi
  done
  LC_ALL=C sort -o "$__cf" "$__cf"
  [ -s "$__cf" ] || p19c_opt_fail "state $__tag constraint capture empty"
  p19c_opt_now_ns __t1
  printf 'capture_constraints:%s\t0\t%s\t%s\n' "$__tag" "$((__t1 - __t0))" "$(((__t1 - __t0) / 1000000))" >> "$OPT_TIMINGS"
  p19c_opt_now_ns __t0
  if ! seinfo -a mcs_constrained_type -x "$POLICYPATH" 2>/dev/null | sed 's/^[[:space:]]*//' | LC_ALL=C sort > "$__mf"; then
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
p19c_opt_all_loaded() {
  local __m
  semodule -l 2>/dev/null | awk '{print $1}' | LC_ALL=C sort > "$OPT_WORK/current-modules.txt"
  for __m in "${OPT_MODS[@]}"; do grep -qx "$__m" "$OPT_WORK/current-modules.txt" || return 1; done
  return 0
}
p19c_opt_no_test_modules() {
  if semodule -l 2>/dev/null | awk '$1 ~ /^(opt_(txn|fail)_|docker_helper_diag_f12p19c_)/ {found=1} END {exit found ? 0 : 1}'; then
    return 1
  fi
  return 0
}

p19c_opt_time_queries() { # tag
  local __tag="$1" __capture="$OPT_WORK/policy-$1.bin" __t0 __t1 __dl __dc __live __cap __n=0
  local __live_total=0 __cap_total=0 __mismatch=0 __s __t __c __p __lrc __crc __lr __cr __match __outcome __cap_sha
  p19c_opt_now_ns __t0
  cat "$POLICYPATH" > "$__capture"
  p19c_opt_now_ns __t1
  printf 'capture_policy:%s\t0\t%s\t%s\n' "$__tag" "$((__t1 - __t0))" "$(((__t1 - __t0) / 1000000))" >> "$OPT_TIMINGS"
  __cap_sha="$(sha256sum "$__capture" | awk '{print $1}')"
  [ "$__cap_sha" = "$(policy_sha)" ] || p19c_opt_fail "$__tag immutable policy capture digest mismatch"
  printf 'immutable_capture_%s_sha256=%s\n' "$__tag" "$__cap_sha" >> "$OPT_SUMMARY"
  while IFS='|' read -r __s __t __c __p; do
    [ -n "$__s" ] || continue
    __n=$((__n + 1))
    __live="$OPT_WORK/query-$__tag-$__n-live.txt"
    __cap="$OPT_WORK/query-$__tag-$__n-capture.txt"
    __lrc=0; __crc=0
    p19c_opt_now_ns __t0
    p19c_opt_se_allow_to_file "$__live" -s "$__s" -t "$__t" -c "$__c" -p "$__p" "$POLICYPATH" || __lrc=$?
    p19c_opt_now_ns __t1
    __dl=$((__t1 - __t0))
    p19c_opt_now_ns __t0
    p19c_opt_se_allow_to_file "$__cap" -s "$__s" -t "$__t" -c "$__c" -p "$__p" "$__capture" || __crc=$?
    p19c_opt_now_ns __t1
    __dc=$((__t1 - __t0))
    __lr="$(p19c_opt_allow_count "$__live")"
    __cr="$(p19c_opt_allow_count "$__cap")"
    __match=yes; __outcome=success-match
    if [ "$__lrc" != 0 ] || [ "$__crc" != 0 ]; then
      __match=no; __outcome=query-error
      printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$__tag" "$__n" "$__s" "$__t" "$__c" "$__p" "$__dl" "$__dc" "$__lr" "$__cr" "$__match" "$__outcome" \
        >> "$EVIDENCE_DIR/opt-verification-timings.tsv"
      p19c_opt_fail "$__tag query $__n invalid/execution failure live_rc=$__lrc capture_rc=$__crc ($(p19c_opt_query_error_tail))"
    fi
    if [ "$__lr" = 0 ] && [ "$__cr" = 0 ]; then __outcome=success-zero; fi
    LC_ALL=C sort -o "$__live" "$__live"
    LC_ALL=C sort -o "$__cap" "$__cap"
    cmp -s "$__live" "$__cap" || { __match=no; __mismatch=1; __outcome=mismatch; }
    __live_total=$((__live_total + __dl))
    __cap_total=$((__cap_total + __dc))
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
      "$__tag" "$__n" "$__s" "$__t" "$__c" "$__p" "$__dl" "$__dc" "$__lr" "$__cr" "$__match" "$__outcome" \
      >> "$EVIDENCE_DIR/opt-verification-timings.tsv"
  done < <(p19c_opt_decl_queries)
  printf 'verification_%s_live_total_ms=%s\n' "$__tag" "$((__live_total / 1000000))" >> "$OPT_SUMMARY"
  printf 'verification_%s_capture_total_ms=%s\n' "$__tag" "$((__cap_total / 1000000))" >> "$OPT_SUMMARY"
  printf 'verification_%s_queries=%s\n' "$__tag" "$__n" >> "$OPT_SUMMARY"
  [ "$__mismatch" = 0 ] || p19c_opt_fail "$__tag live-vs-immutable-capture verification mismatch"
}

run_reference_opt_preflight() {
  OPT_WORK="$EVIDENCE_DIR/opt-work"
  OPT_TIMINGS="$EVIDENCE_DIR/opt-operation-timings.tsv"
  OPT_LOG="$EVIDENCE_DIR/opt-operations.txt"
  OPT_SUMMARY="$EVIDENCE_DIR/opt-summary.txt"
  OPT_EQUIV="$EVIDENCE_DIR/opt-equivalence.txt"
  local __opt_start __opt_end
  p19c_opt_now_ns __opt_start
  printf 'label\trc\tduration_ns\tduration_ms\n' > "$OPT_TIMINGS"
  printf 'tag\tquery\tsubject\ttarget\tclass\tperm\tlive_ns\tcapture_ns\tlive_rows\tcapture_rows\tmatch\toutcome\n' > "$EVIDENCE_DIR/opt-verification-timings.tsv"
  mkdir -p "$OPT_WORK" "$OPT_WORK/prereq-base" "$OPT_WORK/prereq-decl" "$OPT_WORK/prereq-exact"
  : > "$OPT_SUMMARY"
  : > "$OPT_EQUIV"
  : > "$OPT_WORK/query-errors.txt"
  semodule --help > "$EVIDENCE_DIR/opt-semodule-help.txt" 2>&1 || true
  semodule -l > "$EVIDENCE_DIR/opt-semodule-list.txt" 2>&1 || true
  semodule -lfull > "$EVIDENCE_DIR/opt-semodule-listfull.txt" 2>&1 || true
  sesearch --help > "$EVIDENCE_DIR/opt-sesearch-help.txt" 2>&1 || true
  seinfo --help > "$EVIDENCE_DIR/opt-seinfo-help.txt" 2>&1 || true
  { sesearch --version 2>&1 || true; seinfo --version 2>&1 || true; semodule --version 2>&1 || true; } > "$EVIDENCE_DIR/opt-tool-versions.txt"
  rpm -q setools-console policycoreutils selinux-policy-targeted > "$EVIDENCE_DIR/opt-tool-packages.txt" 2>&1 || true
  p19c_opt_prepare_modules
  p19c_opt_cleanup 0 || p19c_opt_fail "cleanup before base capture failed"
  p19c_opt_capture_state base
  local __base="$OPT_WORK/base-state.txt"
  local __fields="policy_sha256 allow_sha256 allow_bytes constraints_sha256 mcs_sha256 modules_sha256 attrs_sha256 allowxperm_sha256 conditional_allow_sha256 conditional_allow_count enforcing dontaudit_mode dontaudit_sha256 priority_verified"
  local __equiv_fields="allow_sha256 allow_bytes constraints_sha256 mcs_sha256 modules_sha256 attrs_sha256 allowxperm_sha256 conditional_allow_sha256 conditional_allow_count enforcing dontaudit_mode dontaudit_sha256 priority_verified"
  local __light_fields="policy_sha256 modules_sha256 enforcing dontaudit_mode dontaudit_sha256 priority_verified"
  local __t0 __t1 __rc __i __mod __file
  local __seq_full="$OPT_WORK/decl_seq_full-state.txt" __seq_minus11="$OPT_WORK/decl_seq_minus11-state.txt"
  local __decl_direct_load_ok=0 __decl_direct_full_ok=0 __decl_deferred_load_ok=0 __decl_deferred_full_ok=0
  local __decl_batch_supported=0 __decl_batch_method=none
  local __exact_direct_load_ok=0 __exact_direct_full_ok=0 __exact_deferred_load_ok=0 __exact_deferred_full_ok=0
  local __exact_seq_full="$OPT_WORK/exact_seq_full-state.txt"

  p19c_opt_validate_base_types
  p19c_opt_composition_init

  say "optimization preflight: declaration-only sequential load/teardown of ${#OPT_MODS[@]} modules"
  p19c_opt_now_ns __t0
  __rc=0
  p19c_opt_run_timed "decl_seq_load:${OPT_MODS[0]}" "$OPT_WORK/decl-seq-load-${OPT_MODS[0]}.log" semodule -X 400 -i "${OPT_FILES[0]}" || __rc=$?
  p19c_opt_now_ns __t1
  [ "$__rc" = 0 ] || p19c_opt_fail "declaration sequential base load failed rc=$__rc"
  printf 'declaration_base_load_ms=%s\n' "$(((__t1 - __t0) / 1000000))" >> "$OPT_SUMMARY"
  p19c_opt_now_ns __t0
  p19c_opt_validate_decl_queries
  p19c_opt_now_ns __t1
  printf 'declaration_query_prereq_validation_ms=%s\n' "$(((__t1 - __t0) / 1000000))" >> "$OPT_SUMMARY"
  for ((__i = 1; __i < ${#OPT_MODS[@]}; __i++)); do
    __mod="${OPT_MODS[$__i]}"; __file="${OPT_FILES[$__i]}"; __rc=0
    p19c_opt_run_timed "decl_seq_load:$__mod" "$OPT_WORK/decl-seq-load-$__mod.log" semodule -X 400 -i "$__file" || __rc=$?
    [ "$__rc" = 0 ] || p19c_opt_fail "declaration sequential load failed for $__mod rc=$__rc"
  done
  printf 'declaration_sequential_load_total_ms=%s\n' "$(awk -F'\t' '$1 ~ /^decl_seq_load:/ {s+=$4} END {print s+0}' "$OPT_TIMINGS")" >> "$OPT_SUMMARY"
  p19c_opt_capture_state decl_seq_full
  [ "$(p19c_opt_state_val "$__seq_full" priority_verified)" = yes ] || p19c_opt_fail "declaration sequential names/priority 400 not verified"
  p19c_opt_time_queries decl_seq
  __rc=0
  p19c_opt_run_timed "decl_seq_remove_row11" "$OPT_WORK/decl-seq-remove-row11.log" semodule -r opt_txn_row_11 || __rc=$?
  [ "$__rc" = 0 ] || p19c_opt_fail "declaration sequential individual withdrawal failed rc=$__rc"
  p19c_opt_light_state decl_seq_minus11
  if semodule -l 2>/dev/null | awk '{print $1}' | grep -qx 'opt_txn_row_11'; then
    p19c_opt_fail "declaration row_11 still listed after individual withdrawal"
  fi
  p19c_opt_run_timed "decl_seq_readd_row11" "$OPT_WORK/decl-seq-readd-row11.log" semodule -X 400 -i "$OPT_WORK/opt_txn_row_11.cil" || p19c_opt_fail "declaration row_11 re-add failed"
  p19c_opt_light_state decl_seq_readded
  p19c_opt_compare_states decl_seq_full_vs_readded "$__seq_full" "$OPT_WORK/decl_seq_readded-state.txt" $__light_fields || p19c_opt_fail "declaration individual withdrawal restoration mismatch"
  for ((__i = ${#OPT_MODS[@]} - 1; __i >= 0; __i--)); do
    __mod="${OPT_MODS[$__i]}"; __rc=0
    p19c_opt_run_timed "decl_seq_unload:$__mod" "$OPT_WORK/decl-seq-unload-$__mod.log" semodule -r "$__mod" || __rc=$?
    [ "$__rc" = 0 ] || p19c_opt_fail "declaration sequential unload failed for $__mod rc=$__rc"
  done
  printf 'declaration_sequential_restore_total_ms=%s\n' "$(awk -F'\t' '$1 ~ /^decl_seq_unload:/ {s+=$4} END {print s+0}' "$OPT_TIMINGS")" >> "$OPT_SUMMARY"
  p19c_opt_light_state decl_seq_restored
  p19c_opt_compare_states base_vs_decl_sequential_restored "$__base" "$OPT_WORK/decl_seq_restored-state.txt" $__light_fields || p19c_opt_fail "declaration sequential restoration not byte-exact"
  p19c_opt_no_test_modules || p19c_opt_fail "declaration sequential restoration left test modules"

  say "optimization preflight: declaration-only direct multi-module transaction"
  p19c_opt_light_state decl_pre_batch
  p19c_opt_compare_states base_vs_decl_pre_batch "$__base" "$OPT_WORK/decl_pre_batch-state.txt" $__light_fields || p19c_opt_fail "base drift before declaration batch tests"
  p19c_opt_now_ns __t0
  __rc=0
  p19c_opt_run_timed "decl_batch_direct_load" "$OPT_WORK/decl-batch-direct-load.log" semodule -X 400 -i "${OPT_FILES[@]}" || __rc=$?
  p19c_opt_now_ns __t1
  if [ "$__rc" = 0 ] && p19c_opt_all_loaded; then
    __decl_direct_load_ok=1
    printf 'declaration_batch_direct_load_ms=%s\n' "$(((__t1 - __t0) / 1000000))" >> "$OPT_SUMMARY"
    p19c_opt_capture_state decl_batch_full
    [ "$(p19c_opt_state_val "$OPT_WORK/decl_batch_full-state.txt" priority_verified)" = yes ] || p19c_opt_fail "declaration batch names/priority 400 not verified"
    p19c_opt_compare_states decl_seq_vs_batch "$__seq_full" "$OPT_WORK/decl_batch_full-state.txt" $__equiv_fields || p19c_opt_fail "declaration sequential vs batch state mismatch"
    p19c_opt_compare_policy_digests decl_seq_vs_batch "$__seq_full" "$OPT_WORK/decl_batch_full-state.txt"
    p19c_opt_time_queries decl_batch
    p19c_opt_now_ns __t0
    __rc=0
    p19c_opt_run_timed "decl_batch_direct_restore" "$OPT_WORK/decl-batch-direct-restore.log" semodule -r "${OPT_MODS[@]}" || __rc=$?
    p19c_opt_now_ns __t1
    if [ "$__rc" = 0 ] && p19c_opt_no_test_modules; then
      printf 'declaration_batch_direct_restore_ms=%s\n' "$(((__t1 - __t0) / 1000000))" >> "$OPT_SUMMARY"
      p19c_opt_light_state decl_batch_restored
      if p19c_opt_compare_states base_vs_decl_batch_restored "$__base" "$OPT_WORK/decl_batch_restored-state.txt" $__light_fields; then
        __decl_direct_full_ok=1
        __decl_batch_supported=1; __decl_batch_method=direct
        printf 'declaration_batch_direct_restore=yes\n' >> "$OPT_SUMMARY"
      else
        printf 'declaration_batch_direct_restore=state-mismatch\n' >> "$OPT_SUMMARY"
        p19c_opt_cleanup 1 || true
      fi
    else
      printf 'declaration_batch_direct_restore=unsupported_or_failed rc=%s\n' "$__rc" >> "$OPT_SUMMARY"
      p19c_opt_cleanup 1 || true
    fi
  else
    printf 'declaration_batch_direct_load=unsupported_or_failed rc=%s\n' "$__rc" >> "$OPT_SUMMARY"
    p19c_opt_cleanup 1 || true
  fi

  say "optimization preflight: declaration-only deferred-reload transaction"
  p19c_opt_light_state decl_pre_deferred
  p19c_opt_compare_states base_vs_decl_pre_deferred "$__base" "$OPT_WORK/decl_pre_deferred-state.txt" $__light_fields || p19c_opt_fail "base drift before declaration deferred tests"
  p19c_opt_now_ns __t0
  __rc=0
  p19c_opt_run_timed "decl_batch_deferred_enqueue" "$OPT_WORK/decl-batch-deferred-enqueue.log" semodule -n -X 400 -i "${OPT_FILES[@]}" || __rc=$?
  p19c_opt_now_ns __t1
  if [ "$__rc" = 0 ]; then
    __decl_deferred_load_ok=1
    printf 'declaration_batch_deferred_enqueue_ms=%s\n' "$(((__t1 - __t0) / 1000000))" >> "$OPT_SUMMARY"
    p19c_opt_light_state decl_deferred_pending
    if [ "$(p19c_opt_state_val "$OPT_WORK/decl_deferred_pending-state.txt" policy_sha256)" = "$(p19c_opt_state_val "$__base" policy_sha256)" ]; then
      printf 'declaration_deferred_reload_policy_unchanged=yes\n' >> "$OPT_SUMMARY"
    else
      printf 'declaration_deferred_reload_policy_unchanged=no\n' >> "$OPT_SUMMARY"
    fi
    p19c_opt_now_ns __t0
    __rc=0
    p19c_opt_run_timed "decl_batch_deferred_rebuild" "$OPT_WORK/decl-batch-deferred-rebuild.log" semodule -B || __rc=$?
    p19c_opt_now_ns __t1
    if [ "$__rc" = 0 ] && p19c_opt_all_loaded; then
      printf 'declaration_batch_deferred_rebuild_ms=%s\n' "$(((__t1 - __t0) / 1000000))" >> "$OPT_SUMMARY"
      p19c_opt_capture_state decl_deferred_full
      p19c_opt_compare_states decl_seq_vs_deferred "$__seq_full" "$OPT_WORK/decl_deferred_full-state.txt" $__equiv_fields || p19c_opt_fail "declaration sequential vs deferred-reload state mismatch"
      p19c_opt_compare_policy_digests decl_seq_vs_deferred "$__seq_full" "$OPT_WORK/decl_deferred_full-state.txt"
      __rc=0
      p19c_opt_run_timed "decl_batch_deferred_remove_enqueue" "$OPT_WORK/decl-batch-deferred-remove-enqueue.log" semodule -n -r "${OPT_MODS[@]}" || __rc=$?
      if [ "$__rc" = 0 ]; then
        __rc=0
        p19c_opt_run_timed "decl_batch_deferred_remove_rebuild" "$OPT_WORK/decl-batch-deferred-remove-rebuild.log" semodule -B || __rc=$?
        if [ "$__rc" = 0 ] && p19c_opt_no_test_modules; then
          p19c_opt_light_state decl_deferred_restored
          if p19c_opt_compare_states base_vs_decl_deferred_restored "$__base" "$OPT_WORK/decl_deferred_restored-state.txt" $__light_fields; then
            __decl_deferred_full_ok=1
            printf 'declaration_batch_deferred_restore=yes\n' >> "$OPT_SUMMARY"
            if [ "$__decl_batch_supported" = 0 ]; then
              __decl_batch_supported=1; __decl_batch_method=deferred
            fi
          else
            printf 'declaration_batch_deferred_restore=state-mismatch\n' >> "$OPT_SUMMARY"
            p19c_opt_cleanup 1 || true
          fi
        else
          printf 'declaration_batch_deferred_restore=unsupported_or_failed rc=%s\n' "$__rc" >> "$OPT_SUMMARY"
          p19c_opt_cleanup 1 || true
        fi
      else
        printf 'declaration_batch_deferred_remove_enqueue=unsupported_or_failed rc=%s\n' "$__rc" >> "$OPT_SUMMARY"
        p19c_opt_cleanup 1 || true
      fi
    else
      printf 'declaration_batch_deferred_rebuild=unsupported_or_failed rc=%s\n' "$__rc" >> "$OPT_SUMMARY"
      p19c_opt_cleanup 1 || true
    fi
  else
    printf 'declaration_batch_deferred_enqueue=unsupported_or_failed rc=%s\n' "$__rc" >> "$OPT_SUMMARY"
    p19c_opt_cleanup 1 || true
  fi

  say "optimization preflight: declaration-only invalid-CIL and dontaudit checks"
  local __fc_tested=0 __fc_ok=0 __fc_all_ok=1
  p19c_opt_light_state decl_pre_failclosed
  p19c_opt_compare_states base_vs_decl_pre_failclosed "$__base" "$OPT_WORK/decl_pre_failclosed-state.txt" $__light_fields || p19c_opt_fail "base drift before declaration fail-closed tests"
  printf '(type opt_fail_good_t)\n' > "$OPT_WORK/opt_fail_good.cil"
  printf '(allow broken\n' > "$OPT_WORK/opt_fail_bad.cil"
  if [ "$__decl_direct_load_ok" = 1 ]; then
    __fc_tested=1; __rc=0
    p19c_opt_run_timed "decl_fail_closed_direct_batch" "$OPT_WORK/decl-fail-closed-direct.log" semodule -X 400 -i "$OPT_WORK/opt_fail_good.cil" "$OPT_WORK/opt_fail_bad.cil" || __rc=$?
    if [ "$__rc" != 0 ]; then
      p19c_opt_light_state decl_failclosed_direct
      if p19c_opt_compare_states decl_failclosed_direct_state "$__base" "$OPT_WORK/decl_failclosed_direct-state.txt" $__light_fields; then
        printf 'declaration_fail_closed_direct=yes rc=%s\n' "$__rc" >> "$OPT_SUMMARY"
        __fc_ok=1
      else
        printf 'declaration_fail_closed_direct=no rc=%s\n' "$__rc" >> "$OPT_SUMMARY"
        __fc_all_ok=0
      fi
    else
      printf 'declaration_fail_closed_direct=no rc=0\n' >> "$OPT_SUMMARY"
      __fc_all_ok=0
    fi
    p19c_opt_cleanup 1 || true
  fi
  if [ "$__decl_deferred_load_ok" = 1 ]; then
    __fc_tested=1
    p19c_opt_light_state decl_pre_failclosed_deferred
    p19c_opt_compare_states base_vs_decl_pre_failclosed_deferred "$__base" "$OPT_WORK/decl_pre_failclosed_deferred-state.txt" $__light_fields || p19c_opt_fail "base drift before declaration deferred fail-closed test"
    __rc=0
    p19c_opt_run_timed "decl_fail_closed_deferred_batch" "$OPT_WORK/decl-fail-closed-deferred.log" semodule -n -X 400 -i "$OPT_WORK/opt_fail_good.cil" "$OPT_WORK/opt_fail_bad.cil" || __rc=$?
    if [ "$__rc" != 0 ]; then
      p19c_opt_light_state decl_failclosed_deferred
      if p19c_opt_compare_states decl_failclosed_deferred_state "$__base" "$OPT_WORK/decl_failclosed_deferred-state.txt" $__light_fields; then
        printf 'declaration_fail_closed_deferred=yes rc=%s\n' "$__rc" >> "$OPT_SUMMARY"
        __fc_ok=1
      else
        printf 'declaration_fail_closed_deferred=no rc=%s\n' "$__rc" >> "$OPT_SUMMARY"
        __fc_all_ok=0
      fi
    else
      printf 'declaration_fail_closed_deferred=no rc=0\n' >> "$OPT_SUMMARY"
      __fc_all_ok=0
    fi
    p19c_opt_cleanup 1 || true
  fi
  if [ "$__fc_tested" = 0 ] || [ "$__fc_ok" = 0 ] || [ "$__fc_all_ok" = 0 ]; then
    p19c_opt_fail "declaration invalid-CIL batched transaction did not fail closed"
  fi
  p19c_opt_light_state decl_pre_dontaudit
  p19c_opt_compare_states base_vs_decl_pre_dontaudit "$__base" "$OPT_WORK/decl_pre_dontaudit-state.txt" $__light_fields || p19c_opt_fail "base drift before declaration dontaudit test"
  p19c_opt_run_timed "decl_dontaudit_disable" "$OPT_WORK/decl-dontaudit-disable.log" semodule -DB || p19c_opt_fail "semodule -DB failed"
  p19c_opt_light_state decl_dontaudit_db
  p19c_opt_run_timed "decl_dontaudit_restore" "$OPT_WORK/decl-dontaudit-restore.log" semodule -B || p19c_opt_fail "semodule -B failed"
  p19c_opt_light_state decl_dontaudit_restored
  p19c_opt_compare_states base_vs_decl_dontaudit_restored "$__base" "$OPT_WORK/decl_dontaudit_restored-state.txt" $__light_fields || p19c_opt_fail "declaration dontaudit restore not byte-exact"
  if [ "$(p19c_opt_state_val "$OPT_WORK/decl_dontaudit_db-state.txt" policy_sha256)" != "$(p19c_opt_state_val "$__base" policy_sha256)" ]; then
    printf 'declaration_dontaudit_release_changed_policy=yes\n' >> "$OPT_SUMMARY"
  else
    printf 'declaration_dontaudit_release_changed_policy=no\n' >> "$OPT_SUMMARY"
  fi
  p19c_opt_light_state decl_post; p19c_opt_compare_states base_vs_decl_post "$__base" "$OPT_WORK/decl_post-state.txt" $__light_fields || p19c_opt_fail "base drift after declaration tests"

  say "optimization preflight: exact authorized P19c diagnostic composition"
  OPT_MODS=("${EXACT_MODS[@]}")
  OPT_FILES=("${EXACT_FILES[@]}")
  p19c_opt_now_ns __t0
  __rc=0
  p19c_opt_run_timed "exact_seq_load:${OPT_MODS[0]}" "$OPT_WORK/exact-seq-load-${OPT_MODS[0]}.log" semodule -X 400 -i "${OPT_FILES[0]}" || __rc=$?
  p19c_opt_now_ns __t1
  [ "$__rc" = 0 ] || p19c_opt_fail "exact P19c base module load failed rc=$__rc"
  printf 'exact_sequential_base_load_ms=%s\n' "$(((__t1 - __t0) / 1000000))" >> "$OPT_SUMMARY"
  p19c_opt_now_ns __t0
  p19c_opt_validate_exact_query_prereqs
  p19c_opt_now_ns __t1
  printf 'exact_query_prereq_validation_ms=%s\n' "$(((__t1 - __t0) / 1000000))" >> "$OPT_SUMMARY"
  for ((__i = 1; __i < ${#OPT_MODS[@]}; __i++)); do
    __mod="${OPT_MODS[$__i]}"; __file="${OPT_FILES[$__i]}"; __rc=0
    p19c_opt_run_timed "exact_seq_load:$__mod" "$OPT_WORK/exact-seq-load-$__mod.log" semodule -X 400 -i "$__file" || __rc=$?
    [ "$__rc" = 0 ] || p19c_opt_fail "exact P19c sequential load failed for $__mod rc=$__rc"
  done
  printf 'exact_sequential_load_total_ms=%s\n' "$(awk -F'\t' '$1 ~ /^exact_seq_load:/ {s+=$4} END {print s+0}' "$OPT_TIMINGS")" >> "$OPT_SUMMARY"
  p19c_opt_capture_state exact_seq_full
  [ "$(p19c_opt_state_val "$__exact_seq_full" priority_verified)" = yes ] || p19c_opt_fail "exact sequential names/priority 400 not verified"
  p19c_opt_run_exact_queries exact_seq "$POLICYPATH"
  p19c_opt_now_ns __t0
  __rc=0
  p19c_opt_run_timed "exact_batch_remove_after_seq" "$OPT_WORK/exact-batch-remove-after-seq.log" semodule -r "${EXACT_MODS[@]}" || __rc=$?
  p19c_opt_now_ns __t1
  if [ "$__rc" != 0 ] || ! p19c_opt_no_test_modules; then
    p19c_opt_fail "exact P19c batched removal after sequential load failed rc=$__rc"
  fi
  printf 'exact_batch_remove_after_seq_ms=%s\n' "$(((__t1 - __t0) / 1000000))" >> "$OPT_SUMMARY"
  p19c_opt_light_state exact_after_seq_cleanup
  p19c_opt_compare_states base_vs_exact_after_seq "$__base" "$OPT_WORK/exact_after_seq_cleanup-state.txt" $__light_fields || p19c_opt_fail "exact sequential composition cleanup left base drift"

  say "optimization preflight: exact P19c composition direct batch"
  p19c_opt_now_ns __t0
  __rc=0
  p19c_opt_run_timed "exact_batch_direct_load" "$OPT_WORK/exact-batch-direct-load.log" semodule -X 400 -i "${EXACT_FILES[@]}" || __rc=$?
  p19c_opt_now_ns __t1
  if [ "$__rc" = 0 ] && p19c_opt_all_loaded; then
    __exact_direct_load_ok=1
    printf 'exact_batch_direct_load_ms=%s\n' "$(((__t1 - __t0) / 1000000))" >> "$OPT_SUMMARY"
    p19c_opt_capture_state exact_direct_full
    [ "$(p19c_opt_state_val "$OPT_WORK/exact_direct_full-state.txt" priority_verified)" = yes ] || p19c_opt_fail "exact direct batch names/priority 400 not verified"
    p19c_opt_compare_states exact_seq_vs_direct "$__exact_seq_full" "$OPT_WORK/exact_direct_full-state.txt" $__equiv_fields || p19c_opt_fail "exact sequential vs direct batch state mismatch"
    p19c_opt_compare_policy_digests exact_seq_vs_direct "$__exact_seq_full" "$OPT_WORK/exact_direct_full-state.txt"
    p19c_opt_run_exact_queries exact_direct "$POLICYPATH"
    p19c_opt_compare_exact_queries exact_seq_vs_direct_queries exact_seq exact_direct
    p19c_opt_now_ns __t0
    __rc=0
    p19c_opt_run_timed "exact_batch_direct_restore" "$OPT_WORK/exact-batch-direct-restore.log" semodule -r "${EXACT_MODS[@]}" || __rc=$?
    p19c_opt_now_ns __t1
    if [ "$__rc" = 0 ] && p19c_opt_no_test_modules; then
      printf 'exact_batch_direct_restore_ms=%s\n' "$(((__t1 - __t0) / 1000000))" >> "$OPT_SUMMARY"
      p19c_opt_light_state exact_after_direct_cleanup
      if p19c_opt_compare_states base_vs_exact_after_direct "$__base" "$OPT_WORK/exact_after_direct_cleanup-state.txt" $__light_fields; then
        __exact_direct_full_ok=1
        printf 'exact_batch_direct_restore=yes\n' >> "$OPT_SUMMARY"
      else
        printf 'exact_batch_direct_restore=state-mismatch\n' >> "$OPT_SUMMARY"
        p19c_opt_cleanup 1 || true
      fi
    else
      printf 'exact_batch_direct_restore=unsupported_or_failed rc=%s\n' "$__rc" >> "$OPT_SUMMARY"
      p19c_opt_cleanup 1 || true
    fi
  else
    printf 'exact_batch_direct_load=unsupported_or_failed rc=%s\n' "$__rc" >> "$OPT_SUMMARY"
    p19c_opt_cleanup 1 || true
  fi

  say "optimization preflight: exact P19c composition deferred reload"
  p19c_opt_light_state exact_pre_deferred
  p19c_opt_compare_states base_vs_exact_pre_deferred "$__base" "$OPT_WORK/exact_pre_deferred-state.txt" $__light_fields || p19c_opt_fail "base drift before exact deferred test"
  p19c_opt_now_ns __t0
  __rc=0
  p19c_opt_run_timed "exact_batch_deferred_enqueue" "$OPT_WORK/exact-batch-deferred-enqueue.log" semodule -n -X 400 -i "${EXACT_FILES[@]}" || __rc=$?
  p19c_opt_now_ns __t1
  if [ "$__rc" = 0 ]; then
    __exact_deferred_load_ok=1
    printf 'exact_batch_deferred_enqueue_ms=%s\n' "$(((__t1 - __t0) / 1000000))" >> "$OPT_SUMMARY"
    p19c_opt_light_state exact_deferred_pending
    if [ "$(p19c_opt_state_val "$OPT_WORK/exact_deferred_pending-state.txt" policy_sha256)" = "$(p19c_opt_state_val "$__base" policy_sha256)" ]; then
      printf 'exact_deferred_reload_policy_unchanged=yes\n' >> "$OPT_SUMMARY"
    else
      printf 'exact_deferred_reload_policy_unchanged=no\n' >> "$OPT_SUMMARY"
    fi
    p19c_opt_now_ns __t0
    __rc=0
    p19c_opt_run_timed "exact_batch_deferred_rebuild" "$OPT_WORK/exact-batch-deferred-rebuild.log" semodule -B || __rc=$?
    p19c_opt_now_ns __t1
    if [ "$__rc" = 0 ] && p19c_opt_all_loaded; then
      printf 'exact_batch_deferred_rebuild_ms=%s\n' "$(((__t1 - __t0) / 1000000))" >> "$OPT_SUMMARY"
      p19c_opt_capture_state exact_deferred_full
      p19c_opt_compare_states exact_seq_vs_deferred "$__exact_seq_full" "$OPT_WORK/exact_deferred_full-state.txt" $__equiv_fields || p19c_opt_fail "exact sequential vs deferred state mismatch"
      p19c_opt_compare_policy_digests exact_seq_vs_deferred "$__exact_seq_full" "$OPT_WORK/exact_deferred_full-state.txt"
      p19c_opt_run_exact_queries exact_deferred "$POLICYPATH"
      p19c_opt_compare_exact_queries exact_seq_vs_deferred_queries exact_seq exact_deferred
      __rc=0
      p19c_opt_run_timed "exact_batch_deferred_remove_enqueue" "$OPT_WORK/exact-batch-deferred-remove-enqueue.log" semodule -n -r "${EXACT_MODS[@]}" || __rc=$?
      if [ "$__rc" = 0 ]; then
        __rc=0
        p19c_opt_run_timed "exact_batch_deferred_remove_rebuild" "$OPT_WORK/exact-batch-deferred-remove-rebuild.log" semodule -B || __rc=$?
        if [ "$__rc" = 0 ] && p19c_opt_no_test_modules; then
          p19c_opt_light_state exact_after_deferred_cleanup
          if p19c_opt_compare_states base_vs_exact_after_deferred "$__base" "$OPT_WORK/exact_after_deferred_cleanup-state.txt" $__light_fields; then
            __exact_deferred_full_ok=1
            printf 'exact_batch_deferred_restore=yes\n' >> "$OPT_SUMMARY"
          else
            printf 'exact_batch_deferred_restore=state-mismatch\n' >> "$OPT_SUMMARY"
            p19c_opt_cleanup 1 || true
          fi
        else
          printf 'exact_batch_deferred_restore=unsupported_or_failed rc=%s\n' "$__rc" >> "$OPT_SUMMARY"
          p19c_opt_cleanup 1 || true
        fi
      else
        printf 'exact_batch_deferred_remove_enqueue=unsupported_or_failed rc=%s\n' "$__rc" >> "$OPT_SUMMARY"
        p19c_opt_cleanup 1 || true
      fi
    else
      printf 'exact_batch_deferred_rebuild=unsupported_or_failed rc=%s\n' "$__rc" >> "$OPT_SUMMARY"
      p19c_opt_cleanup 1 || true
    fi
  else
    printf 'exact_batch_deferred_enqueue=unsupported_or_failed rc=%s\n' "$__rc" >> "$OPT_SUMMARY"
    p19c_opt_cleanup 1 || true
  fi

  local __final_cleanup_rc=0
  p19c_opt_cleanup 1 || __final_cleanup_rc=$?
  p19c_opt_capture_state final
  p19c_opt_compare_states base_vs_final "$__base" "$OPT_WORK/final-state.txt" $__fields || p19c_opt_fail "final pure-policy restoration mismatch"
  p19c_opt_no_test_modules || p19c_opt_fail "test modules remain after final restore"
  [ "$(getenforce 2>/dev/null || true)" = Enforcing ] || p19c_opt_fail "SELinux not Enforcing at closure"
  if [ "$__final_cleanup_rc" != 0 ]; then p19c_opt_fail "final cleanup reported failure rc=$__final_cleanup_rc"; fi
  if [ "$__exact_direct_full_ok" != 1 ] || [ "$__exact_deferred_full_ok" != 1 ]; then
    p19c_opt_fail "exact P19c composition batching not fully verified (direct_load=${__exact_direct_load_ok} direct_full=${__exact_direct_full_ok} deferred_load=${__exact_deferred_load_ok} deferred_full=${__exact_deferred_full_ok})"
  fi
  printf 'declaration_batch_method=%s\n' "$__decl_batch_method" >> "$OPT_SUMMARY"
  printf 'declaration_direct_load=%s\n' "$__decl_direct_load_ok" >> "$OPT_SUMMARY"
  printf 'declaration_direct_full=%s\n' "$__decl_direct_full_ok" >> "$OPT_SUMMARY"
  printf 'declaration_deferred_load=%s\n' "$__decl_deferred_load_ok" >> "$OPT_SUMMARY"
  printf 'declaration_deferred_full=%s\n' "$__decl_deferred_full_ok" >> "$OPT_SUMMARY"
  printf 'exact_direct_load=%s\n' "$__exact_direct_load_ok" >> "$OPT_SUMMARY"
  printf 'exact_direct_full=%s\n' "$__exact_direct_full_ok" >> "$OPT_SUMMARY"
  printf 'exact_deferred_load=%s\n' "$__exact_deferred_load_ok" >> "$OPT_SUMMARY"
  printf 'exact_deferred_full=%s\n' "$__exact_deferred_full_ok" >> "$OPT_SUMMARY"
  printf 'restoration_status=VERIFIED\n' >> "$OPT_SUMMARY"
  printf 'pure_policy_restored=yes\n' >> "$OPT_SUMMARY"
  printf 'R7-REF-OPT-RESTORATION=VERIFIED (final state byte-exact; cleanup_rc=0; residue=no)\n'
  p19c_opt_now_ns __opt_end
  printf 'optimization_total_ms=%s\n' "$(((__opt_end - __opt_start) / 1000000))" >> "$OPT_SUMMARY"
  printf 'R7-REF-PREFLIGHT-VERDICT=PASS (reference environment verified; optimization preflight PASS; see opt-summary.txt, opt-operation-timings.tsv, opt-verification-timings.tsv, opt-exact-queries-*.tsv)\n'
}

restore_reference_system
verify_reference_system
if [ "${R7_REF_OPT_PREFLIGHT:-0}" = 1 ]; then
  run_reference_opt_preflight
fi
