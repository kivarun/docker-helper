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
  say "OPTIMIZATION PREFLIGHT FAILED: $*"
  p19c_opt_cleanup 1 2>/dev/null || true
  printf 'opt_failure=%s\n' "$*" >> "$OPT_SUMMARY"
  printf 'R7-REF-PREFLIGHT-VERDICT=FAILED (optimization preflight: %s)\n' "$*"
  exit 0
}
p19c_opt_prepare_modules() {
  mkdir -p "$OPT_WORK"
  OPT_FILES=()
  OPT_MODS=()
  local __i __f
  __f="$OPT_WORK/opt_txn_base.cil"
  printf '(type opt_txn_base_t)\n' > "$__f"
  OPT_FILES+=("$__f")
  OPT_MODS+=(opt_txn_base)
  for __i in $(seq -w 1 21); do
    __f="$OPT_WORK/opt_txn_row_${__i}.cil"
    printf '(type opt_txn_row_%s_t)\n' "$__i" > "$__f"
    OPT_FILES+=("$__f")
    OPT_MODS+=("opt_txn_row_${__i}")
  done
}
p19c_opt_cleanup() {
  local __rebuild="${1:-0}" __all __m
  __all="$(semodule -l 2>/dev/null | awk '$1 ~ /^opt_(txn|fail)_/ {print $1}')"
  if [ -n "$__all" ]; then
    # shellcheck disable=SC2086
    semodule -r $__all >/dev/null 2>&1 || true
    for __m in $__all; do
      if semodule -l 2>/dev/null | awk '{print $1}' | grep -qx "$__m"; then
        semodule -r "$__m" >/dev/null 2>&1 || semodule -X 400 -r "$__m" >/dev/null 2>&1 || true
      fi
    done
  fi
  if [ "$__rebuild" = 1 ]; then
    semodule -B >/dev/null 2>&1 || true
  fi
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
p19c_opt_capture_dontaudit() { # outfile
  local __out="$1" __mode=unavailable
  if sesearch --dontaudit "$POLICYPATH" > "$__out" 2>/dev/null; then
    __mode=--dontaudit
  elif sesearch -D "$POLICYPATH" > "$__out" 2>/dev/null; then
    __mode=-D
  else
    printf 'unavailable\n' > "$__out"
  fi
  [ "$__mode" = unavailable ] || LC_ALL=C sort -o "$__out" "$__out"
  printf '%s' "$__mode"
}
p19c_opt_capture_state() { # tag
  local __tag="$1"
  local __af="$OPT_WORK/$__tag-allow.txt" __cf="$OPT_WORK/$__tag-constraints.txt"
  local __mf="$OPT_WORK/$__tag-mcs.txt" __modf="$OPT_WORK/$__tag-modules.txt" __df="$OPT_WORK/$__tag-dontaudit.txt"
  local __t0 __t1 __mode __prio
  p19c_opt_now_ns __t0
  sesearch --allow "$POLICYPATH" 2>/dev/null | LC_ALL=C sort > "$__af"
  p19c_opt_now_ns __t1
  printf 'capture_allow:%s\t0\t%s\t%s\n' "$__tag" "$((__t1 - __t0))" "$(((__t1 - __t0) / 1000000))" >> "$OPT_TIMINGS"
  p19c_opt_now_ns __t0
  {
    for __c in fifo_file file dir process; do
      seinfo --constrain "$__c" "$POLICYPATH" 2>/dev/null || true
    done
  } | LC_ALL=C sort > "$__cf"
  p19c_opt_now_ns __t1
  printf 'capture_constraints:%s\t0\t%s\t%s\n' "$__tag" "$((__t1 - __t0))" "$(((__t1 - __t0) / 1000000))" >> "$OPT_TIMINGS"
  p19c_opt_now_ns __t0
  seinfo -a mcs_constrained_type -x "$POLICYPATH" 2>/dev/null | sed 's/^[[:space:]]*//' | LC_ALL=C sort > "$__mf"
  p19c_opt_now_ns __t1
  printf 'capture_mcs:%s\t0\t%s\t%s\n' "$__tag" "$((__t1 - __t0))" "$(((__t1 - __t0) / 1000000))" >> "$OPT_TIMINGS"
  semodule -l 2>/dev/null | LC_ALL=C sort > "$__modf"
  __mode="$(p19c_opt_capture_dontaudit "$__df")"
  __prio="$(p19c_opt_priorities_state)"
  {
    echo "policy_sha256=$(policy_sha)"
    echo "allow_sha256=$(sha256sum "$__af" | awk '{print $1}')"
    echo "allow_bytes=$(wc -c < "$__af" | tr -d ' ')"
    echo "constraints_sha256=$(sha256sum "$__cf" | awk '{print $1}')"
    echo "mcs_sha256=$(sha256sum "$__mf" | awk '{print $1}')"
    echo "modules_sha256=$(sha256sum "$__modf" | awk '{print $1}')"
    echo "modules_count=$(wc -l < "$__modf" | tr -d ' ')"
    echo "enforcing=$(getenforce 2>/dev/null || true)"
    echo "dontaudit_mode=$__mode"
    echo "dontaudit_sha256=$(sha256sum "$__df" | awk '{print $1}')"
    echo "priority_verified=$__prio"
  } > "$OPT_WORK/$__tag-state.txt"
}
p19c_opt_light_state() { # tag: policy/modules/dontaudit/enforcing/priority without full allow/constraint captures
  local __tag="$1"
  local __modf="$OPT_WORK/$__tag-modules.txt" __df="$OPT_WORK/$__tag-dontaudit.txt"
  local __mode __prio
  semodule -l 2>/dev/null | LC_ALL=C sort > "$__modf"
  __mode="$(p19c_opt_capture_dontaudit "$__df")"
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
p19c_opt_all_loaded() {
  local __m
  semodule -l 2>/dev/null | awk '{print $1}' | LC_ALL=C sort > "$OPT_WORK/current-modules.txt"
  for __m in "${OPT_MODS[@]}"; do grep -qx "$__m" "$OPT_WORK/current-modules.txt" || return 1; done
  return 0
}
p19c_opt_no_test_modules() {
  if semodule -l 2>/dev/null | awk '$1 ~ /^opt_(txn|fail)_/ {found=1} END {exit found ? 0 : 1}'; then
    return 1
  fi
  return 0
}
p19c_opt_time_queries() { # tag
  local __tag="$1" __capture="$OPT_WORK/policy-$1.bin" __t0 __t1 __dl __dc __live __cap __n=0
  local __live_total=0 __cap_total=0 __mismatch=0
  p19c_opt_now_ns __t0
  cat "$POLICYPATH" > "$__capture"
  p19c_opt_now_ns __t1
  printf 'capture_policy:%s\t0\t%s\t%s\n' "$__tag" "$((__t1 - __t0))" "$(((__t1 - __t0) / 1000000))" >> "$OPT_TIMINGS"
  local __cap_sha
  __cap_sha="$(sha256sum "$__capture" | awk '{print $1}')"
  [ "$__cap_sha" = "$(policy_sha)" ] || p19c_opt_fail "$__tag immutable policy capture digest mismatch"
  printf 'immutable_capture_%s_sha256=%s\n' "$__tag" "$__cap_sha" >> "$OPT_SUMMARY"
  while IFS='|' read -r __s __t __c __p; do
    [ -n "$__s" ] || continue
    __n=$((__n + 1))
    __live="$OPT_WORK/query-$__tag-$__n-live.txt"
    __cap="$OPT_WORK/query-$__tag-$__n-capture.txt"
    local __lrc=0 __crc=0
    p19c_opt_now_ns __t0
    sesearch --allow -s "$__s" -t "$__t" -c "$__c" -p "$__p" "$POLICYPATH" > "$__live" 2>"$OPT_WORK/query-$__tag-$__n-live.err" || __lrc=$?
    p19c_opt_now_ns __t1
    __dl=$((__t1 - __t0))
    p19c_opt_now_ns __t0
    sesearch --allow -s "$__s" -t "$__t" -c "$__c" -p "$__p" "$__capture" > "$__cap" 2>"$OPT_WORK/query-$__tag-$__n-capture.err" || __crc=$?
    p19c_opt_now_ns __t1
    __dc=$((__t1 - __t0))
    [ "$__lrc" = 0 ] && [ "$__crc" = 0 ] || p19c_opt_fail "$__tag query $__n failed live_rc=$__lrc capture_rc=$__crc"
    LC_ALL=C sort -o "$__live" "$__live"
    LC_ALL=C sort -o "$__cap" "$__cap"
    local __match=yes
    cmp -s "$__live" "$__cap" || { __match=no; __mismatch=1; }
    __live_total=$((__live_total + __dl))
    __cap_total=$((__cap_total + __dc))
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n'       "$__tag" "$__n" "$__s" "$__t" "$__c" "$__p" "$__dl" "$__dc" "$__match"       "$(sha256sum "$__live" | awk '{print $1}')" >> "$EVIDENCE_DIR/opt-verification-timings.tsv"
  done <<'OPTQUERIES'
docker_helper_builder_workload_t|docker_helper_builder_workload_t|udp_socket|create
docker_helper_builder_workload_t|docker_helper_builder_workload_t|udp_socket|bind
docker_helper_builder_workload_t|node_t|udp_socket|node_bind
docker_helper_builder_workload_t|docker_helper_builder_workload_t|udp_socket|write
docker_helper_builder_workload_t|docker_helper_builder_workload_t|udp_socket|read
docker_helper_builder_workload_t|docker_helper_builder_workload_t|udp_socket|connect
docker_helper_builder_workload_t|docker_helper_builder_workload_t|tcp_socket|create
docker_helper_builder_workload_t|docker_helper_builder_workload_t|tcp_socket|connect
docker_helper_builder_workload_t|docker_helper_builder_workload_t|tcp_socket|getopt
docker_helper_builder_workload_t|http_port_t|tcp_socket|name_connect
docker_helper_builder_workload_t|docker_helper_builder_workload_t|tcp_socket|write
docker_helper_builder_workload_t|docker_helper_builder_workload_t|tcp_socket|read
docker_helper_buildkitd_t|proc_t|file|getattr
docker_helper_buildkitd_t|proc_t|file|read
docker_helper_buildkitd_t|docker_helper_builder_runtime_t|fifo_file|read
docker_helper_buildkitd_t|docker_helper_builder_runtime_t|fifo_file|write
docker_helper_buildkitd_t|docker_helper_builder_state_t|file|execute
docker_helper_builder_workload_t|docker_helper_builder_state_t|file|entrypoint
OPTQUERIES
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
  printf 'tag\tquery\tsubject\ttarget\tclass\tperm\tlive_ns\tcapture_ns\tmatch\tresult_sha256\n' > "$EVIDENCE_DIR/opt-verification-timings.tsv"
  : > "$OPT_SUMMARY"
  : > "$OPT_EQUIV"
  mkdir -p "$OPT_WORK"
  semodule --help > "$EVIDENCE_DIR/opt-semodule-help.txt" 2>&1 || true
  semodule -l > "$EVIDENCE_DIR/opt-semodule-list.txt" 2>&1 || true
  semodule -lfull > "$EVIDENCE_DIR/opt-semodule-listfull.txt" 2>&1 || true
  sesearch --help > "$EVIDENCE_DIR/opt-sesearch-help.txt" 2>&1 || true
  seinfo --help > "$EVIDENCE_DIR/opt-seinfo-help.txt" 2>&1 || true
  { sesearch --version 2>&1 || true; seinfo --version 2>&1 || true; semodule --version 2>&1 || true; } > "$EVIDENCE_DIR/opt-tool-versions.txt"
  rpm -q setools-console policycoreutils selinux-policy-targeted > "$EVIDENCE_DIR/opt-tool-packages.txt" 2>&1 || true
  p19c_opt_prepare_modules
  p19c_opt_cleanup 0
  p19c_opt_capture_state base
  local __base="$OPT_WORK/base-state.txt" __seq_full="$OPT_WORK/seq_full-state.txt"
  local __seq_minus11="$OPT_WORK/seq_minus11-state.txt"
  local __fields="policy_sha256 allow_sha256 allow_bytes constraints_sha256 mcs_sha256 modules_sha256 enforcing dontaudit_mode dontaudit_sha256 priority_verified"
  local __light_fields="policy_sha256 modules_sha256 enforcing dontaudit_mode dontaudit_sha256 priority_verified"
  local __t0 __t1 __rc __i __mod __file
  local __direct_load_ok=0 __direct_full_ok=0 __deferred_load_ok=0 __deferred_full_ok=0
  local __batch_supported=0 __batch_method=none

  say "optimization preflight: sequential load/teardown of ${#OPT_MODS[@]} declaration-only CIL modules"
  p19c_opt_now_ns __t0
  for __i in "${!OPT_MODS[@]}"; do
    __mod="${OPT_MODS[$__i]}"; __file="${OPT_FILES[$__i]}"; __rc=0
    p19c_opt_run_timed "seq_load:$__mod" "$OPT_WORK/seq-load-$__mod.log" semodule -X 400 -i "$__file" || __rc=$?
    [ "$__rc" = 0 ] || p19c_opt_fail "sequential load failed for $__mod rc=$__rc"
  done
  p19c_opt_now_ns __t1
  printf 'sequential_load_total_ms=%s\n' "$(((__t1 - __t0) / 1000000))" >> "$OPT_SUMMARY"
  p19c_opt_capture_state seq_full
  [ "$(p19c_opt_state_val "$__seq_full" priority_verified)" = yes ] || p19c_opt_fail "sequential composition module names/priority 400 not verified"
  p19c_opt_time_queries seq
  __rc=0
  p19c_opt_run_timed "seq_remove_row11" "$OPT_WORK/seq-remove-row11.log" semodule -r opt_txn_row_11 || __rc=$?
  [ "$__rc" = 0 ] || p19c_opt_fail "sequential individual withdrawal failed rc=$__rc"
  p19c_opt_capture_state seq_minus11
  if semodule -l 2>/dev/null | awk '{print $1}' | grep -qx 'opt_txn_row_11'; then
    p19c_opt_fail "sequential row_11 still listed after individual withdrawal"
  fi
  p19c_opt_run_timed "seq_readd_row11" "$OPT_WORK/seq-readd-row11.log" semodule -X 400 -i "$OPT_WORK/opt_txn_row_11.cil" || p19c_opt_fail "sequential row_11 re-add failed"
  p19c_opt_capture_state seq_readded
  p19c_opt_compare_states seq_full_vs_readded "$__seq_full" "$OPT_WORK/seq_readded-state.txt" $__fields || p19c_opt_fail "sequential individual withdrawal restoration mismatch"
  p19c_opt_now_ns __t0
  for ((__i = ${#OPT_MODS[@]} - 1; __i >= 0; __i--)); do
    __mod="${OPT_MODS[$__i]}"; __rc=0
    p19c_opt_run_timed "seq_unload:$__mod" "$OPT_WORK/seq-unload-$__mod.log" semodule -r "$__mod" || __rc=$?
    [ "$__rc" = 0 ] || p19c_opt_fail "sequential unload failed for $__mod rc=$__rc"
  done
  p19c_opt_now_ns __t1
  printf 'sequential_restore_total_ms=%s\n' "$(((__t1 - __t0) / 1000000))" >> "$OPT_SUMMARY"
  p19c_opt_capture_state seq_restored
  p19c_opt_compare_states base_vs_sequential_restored "$__base" "$OPT_WORK/seq_restored-state.txt" $__fields || p19c_opt_fail "sequential restoration not byte-exact to reference state"

  say "optimization preflight: direct multi-module semodule transaction"
  p19c_opt_cleanup 0
  p19c_opt_light_state pre_batch
  p19c_opt_compare_states base_vs_pre_batch "$__base" "$OPT_WORK/pre_batch-state.txt" $__light_fields || p19c_opt_fail "base state drift before batched tests"
  p19c_opt_now_ns __t0
  __rc=0
  p19c_opt_run_timed "batch_direct_load" "$OPT_WORK/batch-direct-load.log" semodule -X 400 -i "${OPT_FILES[@]}" || __rc=$?
  p19c_opt_now_ns __t1
  if [ "$__rc" = 0 ] && p19c_opt_all_loaded; then
    __direct_load_ok=1
    printf 'batch_direct_load_total_ms=%s\n' "$(((__t1 - __t0) / 1000000))" >> "$OPT_SUMMARY"
    p19c_opt_capture_state batch_full
    [ "$(p19c_opt_state_val "$OPT_WORK/batch_full-state.txt" priority_verified)" = yes ] || p19c_opt_fail "batched composition module names/priority 400 not verified"
    p19c_opt_compare_states seq_vs_batch "$__seq_full" "$OPT_WORK/batch_full-state.txt" $__fields || p19c_opt_fail "sequential vs batched composition state mismatch"
    p19c_opt_time_queries batch
    __rc=0
    p19c_opt_run_timed "batch_remove_row11" "$OPT_WORK/batch-remove-row11.log" semodule -r opt_txn_row_11 || __rc=$?
    [ "$__rc" = 0 ] || p19c_opt_fail "batched composition individual withdrawal failed"
    p19c_opt_capture_state batch_minus11
    p19c_opt_compare_states seq_minus11_vs_batch_minus11 "$__seq_minus11" "$OPT_WORK/batch_minus11-state.txt" $__fields || p19c_opt_fail "individual withdrawal state mismatch"
    p19c_opt_run_timed "batch_readd_row11" "$OPT_WORK/batch-readd-row11.log" semodule -X 400 -i "$OPT_WORK/opt_txn_row_11.cil" || p19c_opt_fail "batched row_11 re-add failed"
    p19c_opt_now_ns __t0
    __rc=0
    p19c_opt_run_timed "batch_direct_restore" "$OPT_WORK/batch-direct-restore.log" semodule -r "${OPT_MODS[@]}" || __rc=$?
    p19c_opt_now_ns __t1
    if [ "$__rc" = 0 ] && p19c_opt_no_test_modules; then
      printf 'batch_direct_restore_total_ms=%s\n' "$(((__t1 - __t0) / 1000000))" >> "$OPT_SUMMARY"
      p19c_opt_capture_state batch_restored
      if p19c_opt_compare_states base_vs_batch_restored "$__base" "$OPT_WORK/batch_restored-state.txt" $__fields; then
        __direct_full_ok=1
        __batch_supported=1; __batch_method=direct
        printf 'batch_direct_restore=yes\n' >> "$OPT_SUMMARY"
      else
        printf 'batch_direct_restore=state-mismatch\n' >> "$OPT_SUMMARY"
        p19c_opt_cleanup 1
      fi
    else
      printf 'batch_direct_restore=unsupported_or_failed rc=%s\n' "$__rc" >> "$OPT_SUMMARY"
      p19c_opt_cleanup 1
    fi
  else
    printf 'batch_direct_load=unsupported_or_failed rc=%s\n' "$__rc" >> "$OPT_SUMMARY"
    p19c_opt_cleanup 1
  fi

  say "optimization preflight: deferred-reload semodule batch with single rebuild"
  p19c_opt_cleanup 0
  p19c_opt_light_state pre_deferred
  p19c_opt_compare_states base_vs_pre_deferred "$__base" "$OPT_WORK/pre_deferred-state.txt" $__light_fields || p19c_opt_fail "base state drift before deferred tests"
  p19c_opt_now_ns __t0
  __rc=0
  p19c_opt_run_timed "batch_deferred_enqueue" "$OPT_WORK/batch-deferred-enqueue.log" semodule -n -X 400 -i "${OPT_FILES[@]}" || __rc=$?
  p19c_opt_now_ns __t1
  if [ "$__rc" = 0 ]; then
    __deferred_load_ok=1
    printf 'batch_deferred_enqueue_total_ms=%s\n' "$(((__t1 - __t0) / 1000000))" >> "$OPT_SUMMARY"
    p19c_opt_light_state deferred_pending
    if [ "$(p19c_opt_state_val "$OPT_WORK/deferred_pending-state.txt" policy_sha256)" = "$(p19c_opt_state_val "$__base" policy_sha256)" ]; then
      printf 'deferred_reload_policy_unchanged=yes\n' >> "$OPT_SUMMARY"
    else
      printf 'deferred_reload_policy_unchanged=no\n' >> "$OPT_SUMMARY"
    fi
    p19c_opt_now_ns __t0
    __rc=0
    p19c_opt_run_timed "batch_deferred_rebuild" "$OPT_WORK/batch-deferred-rebuild.log" semodule -B || __rc=$?
    p19c_opt_now_ns __t1
    if [ "$__rc" = 0 ] && p19c_opt_all_loaded; then
      printf 'batch_deferred_rebuild_total_ms=%s\n' "$(((__t1 - __t0) / 1000000))" >> "$OPT_SUMMARY"
      p19c_opt_capture_state deferred_full
      p19c_opt_compare_states seq_vs_deferred_full "$__seq_full" "$OPT_WORK/deferred_full-state.txt" $__fields || p19c_opt_fail "sequential vs deferred-reload state mismatch"
      if [ "$__batch_supported" = 0 ]; then
        p19c_opt_time_queries deferred
      fi
      __rc=0
      p19c_opt_run_timed "batch_deferred_remove_enqueue" "$OPT_WORK/batch-deferred-remove-enqueue.log" semodule -n -r "${OPT_MODS[@]}" || __rc=$?
      if [ "$__rc" = 0 ]; then
        __rc=0
        p19c_opt_run_timed "batch_deferred_remove_rebuild" "$OPT_WORK/batch-deferred-remove-rebuild.log" semodule -B || __rc=$?
        if [ "$__rc" = 0 ] && p19c_opt_no_test_modules; then
          p19c_opt_capture_state deferred_restored
          if p19c_opt_compare_states base_vs_deferred_restored "$__base" "$OPT_WORK/deferred_restored-state.txt" $__fields; then
            __deferred_full_ok=1
            printf 'batch_deferred_restore=yes\n' >> "$OPT_SUMMARY"
            if [ "$__batch_supported" = 0 ]; then
              __batch_supported=1; __batch_method=deferred
            fi
          else
            printf 'batch_deferred_restore=state-mismatch\n' >> "$OPT_SUMMARY"
            p19c_opt_cleanup 1
          fi
        else
          printf 'batch_deferred_restore=unsupported_or_failed rc=%s\n' "$__rc" >> "$OPT_SUMMARY"
          p19c_opt_cleanup 1
        fi
      else
        printf 'batch_deferred_remove_enqueue=unsupported_or_failed rc=%s\n' "$__rc" >> "$OPT_SUMMARY"
        p19c_opt_cleanup 1
      fi
    else
      printf 'batch_deferred_rebuild=unsupported_or_failed rc=%s\n' "$__rc" >> "$OPT_SUMMARY"
      p19c_opt_cleanup 1
    fi
  else
    printf 'batch_deferred_enqueue=unsupported_or_failed rc=%s\n' "$__rc" >> "$OPT_SUMMARY"
    p19c_opt_cleanup 1
  fi

  say "optimization preflight: invalid-CIL batch fail-closed transaction test"
  local __fc_tested=0 __fc_ok=0 __fc_all_ok=1
  p19c_opt_cleanup 0
  p19c_opt_light_state pre_failclosed
  p19c_opt_compare_states base_vs_pre_failclosed "$__base" "$OPT_WORK/pre_failclosed-state.txt" $__light_fields || p19c_opt_fail "base state drift before fail-closed tests"
  printf '(type opt_fail_good_t)\n' > "$OPT_WORK/opt_fail_good.cil"
  printf '(allow broken\n' > "$OPT_WORK/opt_fail_bad.cil"
  if [ "$__direct_load_ok" = 1 ]; then
    __fc_tested=1; __rc=0
    p19c_opt_run_timed "fail_closed_direct_batch" "$OPT_WORK/fail-closed-direct-batch.log" semodule -X 400 -i "$OPT_WORK/opt_fail_good.cil" "$OPT_WORK/opt_fail_bad.cil" || __rc=$?
    if [ "$__rc" != 0 ]; then
      p19c_opt_capture_state failclosed_direct
      if p19c_opt_compare_states failclosed_direct_state "$__base" "$OPT_WORK/failclosed_direct-state.txt" $__fields; then
        printf 'fail_closed_direct=yes rc=%s\n' "$__rc" >> "$OPT_SUMMARY"
        __fc_ok=1
      else
        printf 'fail_closed_direct=no rc=%s\n' "$__rc" >> "$OPT_SUMMARY"
        __fc_all_ok=0
      fi
    else
      printf 'fail_closed_direct=no rc=0\n' >> "$OPT_SUMMARY"
      __fc_all_ok=0
    fi
    p19c_opt_cleanup 1
  fi
  if [ "$__deferred_load_ok" = 1 ]; then
    __fc_tested=1
    p19c_opt_light_state pre_failclosed_deferred
    p19c_opt_compare_states base_vs_pre_failclosed_deferred "$__base" "$OPT_WORK/pre_failclosed_deferred-state.txt" $__light_fields || p19c_opt_fail "base state drift before deferred fail-closed test"
    __rc=0
    p19c_opt_run_timed "fail_closed_deferred_batch" "$OPT_WORK/fail-closed-deferred-batch.log" semodule -n -X 400 -i "$OPT_WORK/opt_fail_good.cil" "$OPT_WORK/opt_fail_bad.cil" || __rc=$?
    if [ "$__rc" != 0 ]; then
      p19c_opt_capture_state failclosed_deferred
      if p19c_opt_compare_states failclosed_deferred_state "$__base" "$OPT_WORK/failclosed_deferred-state.txt" $__fields; then
        printf 'fail_closed_deferred=yes rc=%s\n' "$__rc" >> "$OPT_SUMMARY"
        __fc_ok=1
      else
        printf 'fail_closed_deferred=no rc=%s\n' "$__rc" >> "$OPT_SUMMARY"
        __fc_all_ok=0
      fi
    else
      printf 'fail_closed_deferred=no rc=0\n' >> "$OPT_SUMMARY"
      __fc_all_ok=0
    fi
    p19c_opt_cleanup 1
  fi
  if [ "$__fc_tested" = 0 ]; then
    p19c_opt_fail "no batch implementation available for fail-closed transaction test"
  fi
  if [ "$__fc_ok" = 0 ] || [ "$__fc_all_ok" = 0 ]; then
    p19c_opt_fail "invalid-CIL batched transaction did not fail closed"
  fi

  say "optimization preflight: dontaudit release/restore regression"
  p19c_opt_cleanup 0
  p19c_opt_light_state pre_dontaudit
  p19c_opt_compare_states base_vs_pre_dontaudit "$__base" "$OPT_WORK/pre_dontaudit-state.txt" $__light_fields || p19c_opt_fail "base state drift before dontaudit test"
  p19c_opt_run_timed "dontaudit_disable" "$OPT_WORK/dontaudit-disable.log" semodule -DB || p19c_opt_fail "semodule -DB failed"
  p19c_opt_light_state dontaudit_db
  p19c_opt_run_timed "dontaudit_restore" "$OPT_WORK/dontaudit-restore.log" semodule -B || p19c_opt_fail "semodule -B failed"
  p19c_opt_capture_state dontaudit_restored
  p19c_opt_compare_states base_vs_dontaudit_restored "$__base" "$OPT_WORK/dontaudit_restored-state.txt" $__fields || p19c_opt_fail "dontaudit restore not byte-exact"
  if [ "$(p19c_opt_state_val "$OPT_WORK/dontaudit_db-state.txt" policy_sha256)" != "$(p19c_opt_state_val "$__base" policy_sha256)" ]; then
    printf 'dontaudit_release_changed_policy=yes\n' >> "$OPT_SUMMARY"
  else
    printf 'dontaudit_release_changed_policy=no\n' >> "$OPT_SUMMARY"
  fi

  p19c_opt_cleanup 0
  p19c_opt_capture_state final
  p19c_opt_compare_states base_vs_final "$__base" "$OPT_WORK/final-state.txt" $__fields || p19c_opt_fail "final pure-policy restoration mismatch"
  p19c_opt_no_test_modules || p19c_opt_fail "test modules remain after final restore"
  [ "$(getenforce 2>/dev/null || true)" = Enforcing ] || p19c_opt_fail "SELinux not Enforcing at closure"
  [ "$__batch_supported" = 1 ] || p19c_opt_fail "no full batched load+restore implementation verified (direct_load=${__direct_load_ok} direct_full=${__direct_full_ok} deferred_load=${__deferred_load_ok} deferred_full=${__deferred_full_ok})"
  printf 'batch_method=%s\n' "$__batch_method" >> "$OPT_SUMMARY"
  printf 'batch_direct_load=%s\n' "$__direct_load_ok" >> "$OPT_SUMMARY"
  printf 'batch_direct_full=%s\n' "$__direct_full_ok" >> "$OPT_SUMMARY"
  printf 'batch_deferred_load=%s\n' "$__deferred_load_ok" >> "$OPT_SUMMARY"
  printf 'batch_deferred_full=%s\n' "$__deferred_full_ok" >> "$OPT_SUMMARY"
  printf 'pure_policy_restored=yes\n' >> "$OPT_SUMMARY"
  p19c_opt_now_ns __opt_end
  printf 'optimization_total_ms=%s\n' "$(((__opt_end - __opt_start) / 1000000))" >> "$OPT_SUMMARY"
  printf 'R7-REF-PREFLIGHT-VERDICT=PASS (reference environment verified; optimization preflight PASS; see opt-summary.txt, opt-operation-timings.tsv, opt-verification-timings.tsv)\n'
}

restore_reference_system
verify_reference_system
if [ "${R7_REF_OPT_PREFLIGHT:-0}" = 1 ]; then
  run_reference_opt_preflight
fi
