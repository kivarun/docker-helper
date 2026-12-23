#!/bin/bash
# release-2.4-refpreflight-guest.sh — reference-environment preflight ONLY.
# Establishes whether the accepted 7.3.9 reference kernel can be restored
# from the pinned 20261219 snapshot, boots it, and verifies the full
# reference identity, loaded policy digest, enforcing state and candidate
# integrity. No P19c experiment, no policy grant, no manifest roll.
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
  printf 'R7-REF-PREFLIGHT-VERDICT=PASS (reference kernel=%s restored from pinned snapshot 20261219; full identity match; policy=%s; enforcing=Enforcing; candidate integrity verified)\n' \
    "$(uname -r)" "$(policy_sha)"
}

restore_reference_system
verify_reference_system
