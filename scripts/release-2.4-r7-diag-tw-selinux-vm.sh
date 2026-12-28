#!/usr/bin/env bash
#
# release-2.4-r7-diag-tw-selinux-vm.sh — R7 full-gate corrective diagnosis on
# a disposable ENFORCING openSUSE Tumbleweed VM (RPM candidate). Proves the
# R7-A buildctl execution defect and the builder-chain AVC staircase on the
# exact candidate bytes (R7-C/R7-D evidence), without touching any release
# artifact ownership: the candidate set is consumed exactly as the failed
# full gate produced it.
#
# Reuses the canonical VM machinery (scripts/uat-vm-tumbleweed.sh) and the
# shared SELinux host construction (scripts/uat-vm-opensuse-selinux-lib.sh) —
# no second harness, no second SELinux bootstrap.
#
# Env inputs (host side):
#   UAT_REPO_DIR        host checkout (default: repo root)
#   UAT_RPM             host path to the exact candidate RPM
#   UAT_RPM_SHA256      expected SHA-256 of that RPM
#   R7_DIAG_EVIDENCE_DIR  host evidence directory (default under /tmp)
#   R7_MODE             diag (default) = the R7 red/green diagnosis;
#                       mcs-audit = the R7 MCS-isolation audit (the loaded
#                       policy's constraint semantics + membership + the
#                       live cross-category probe attempt + the cgroup
#                       forensics; NO grants, NO production changes)
#                       p21e = the R7 P21-E OBL-8 live config.json capture
#                       (read-only inotify specimen poller over the
#                       production executor bundles; NO grants, NO
#                       production changes)
#                       p21e3 = the R7 P21-E-R4-P3-P3 first enforcing
#                       wrapper integration measurement (one bounded build
#                       with strace + /proc/context sampling + a pinned
#                       audit window; NO grants, NO policy changes)

set -Eeuo pipefail

PREFIX='[release-2.4-r7-diag-tw-selinux-vm]'
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
UAT_REPO_DIR="${UAT_REPO_DIR:-$(cd "$SCRIPT_DIR/.." && pwd)}"
EVIDENCE_DIR="${R7_DIAG_EVIDENCE_DIR:-/tmp/release-2.4-r7-diag-selinux-evidence}"
GUEST_EVIDENCE_DIR='/tmp/r7-diag-evidence'
R7_MODE="${R7_MODE:-diag}"
case "$R7_MODE" in
  diag) GUEST_SCRIPT='release-2.4-r7-diag-guest.sh' ;;
  mcs-audit) GUEST_SCRIPT='release-2.4-r7-mcs-audit-guest.sh' ;;
  exeseal) GUEST_SCRIPT='release-2.4-r7-exeseal-guest.sh' ;;
  bprime) GUEST_SCRIPT='release-2.4-r7-bprime-guest.sh' ;;
  p21a) GUEST_SCRIPT='release-2.4-r7-p21a-guest.sh' ;;
  p21b) GUEST_SCRIPT='release-2.4-r7-p21b-guest.sh' ;;
  p21c) GUEST_SCRIPT='release-2.4-r7-p21c-guest.sh' ;;
  p21d) GUEST_SCRIPT='release-2.4-r7-p21d-guest.sh' ;;
  p21e) GUEST_SCRIPT='release-2.4-r7-p21e-guest.sh' ;;
  p21e3) GUEST_SCRIPT='release-2.4-r7-p21e3-guest.sh' ;;
  # p21e3probe = the SAME p21e3 guest script in its read-only baseline probe
  # branch (no diag module, no build, no session); no extra script file.
  p21e3probe) GUEST_SCRIPT='release-2.4-r7-p21e3-guest.sh' ;;
  # p21e3proc-sys = the SAME p21e3 guest script in its read-only /proc/sys
  # preflight branch (no diag module, no build, no session). Reads genfscon
  # from the loaded policy and the /proc/sys mountinfo view.
  p21e3proc-sys) GUEST_SCRIPT='release-2.4-r7-p21e3-guest.sh' ;;
  # p21e3proc-file = the SAME p21e3 guest script in its read-only /proc/sysrq-trigger
  # preflight branch (no diag module, no build; metadata-only coverage capture).
  p21e3proc-file) GUEST_SCRIPT='release-2.4-r7-p21e3-guest.sh' ;;
  # p21e3proc-keys = the SAME p21e3 guest script in its read-only /proc/keys
  # dedicated-type policy/label analysis branch (no diag module, no build,
  # no relabel; metadata + loaded-policy queries only).
  p21e3proc-keys) GUEST_SCRIPT='release-2.4-r7-p21e3-guest.sh' ;;
  # p21e3diag-keys = the SAME p21e3 guest script in its MNB22 measurement
  # branch: the seven reviewed rows PLUS the temporary dedicated-type CIL
  # module (proc_keys_t:file getattr and mounton, proc_timer_list_t:file
  # getattr and mounton), one bounded enforcing build with OCI path
  # inventory, then verified unload.
  p21e3diag-keys) GUEST_SCRIPT='release-2.4-r7-p21e3-guest.sh' ;;
  # mnb30 = the FIRST TRACER-FREE transition round (the same p21e3 guest
  # script, MNB30 branch): NO ptrace at any boundary — the /proc sampler
  # and the audit window are the instruments. Hard preflight gates: the
  # candidate RPM's runtime member extracted and byte-pinned, the four
  # loader checks plus the create probe on the EXTRACTED binary, and the
  # seinfo --role_types workload roletype calibration. The measured build
  # runs under the temporary three-rule capability module only (MNB24/26/27
  # grants, unload verified at the teardown); the transition verdict comes
  # from the live sampler contexts (composed workload domain + MCS
  # category, Cap*, NoNewPrivs) and the libselinux kernel-decision matrix
  # over the observed categories, including the cross-operation rootfs
  # denial.
  mnb30) GUEST_SCRIPT='release-2.4-r7-p21e3-guest.sh' ;;
  # mnb32 = the MNB32 policy-breadth and syscall-boundary review (the same
  # p21e3 guest script, MNB32 branch): the MNB30 pin preflight rides along
  # unchanged (artifact identity), and the round adds the S1 bin_t scope
  # inventory, the P5 proc_t label/mode/DAC inventory, the extended
  # kernel-decision matrix (lock/ioctl/setattr/mmap rows, own+cross), a
  # temporary dedicated-rolecheck-type demonstration module (load, matrix,
  # verified unload), and one bounded build under the MNB31 Tier-A rows
  # MINUS the proc_t read/open rows (the P5 counterfactual) with a static
  # guest-compiled syscall-ladder probe run as the composed workload.
  # No permanent policy change, no relabel, no permissive domain.
  mnb32) GUEST_SCRIPT='release-2.4-r7-p21e3-guest.sh' ;;
  # mnb33 = the R7 MNB33 W7-stdout/stderr-channel round (the same p21e3
  # guest script, MNB33 branch): the unchanged MNB30/MNB32 pin preflight,
  # the measured diagnostic permission set (the MNB31 Tier-A rows WITH the
  # load-bearing P5 proc read/open pair), plus EXACTLY the proposed W7
  # FIFO permissions loaded as a separate, named diagnostic module
  # (docker_helper_diag_w7: workload_t -> buildkitd_t:fifo_file
  # { read write }). The positive test runs a real producing RUN step whose
  # stdout and stderr carry distinct known tokens; the harness FAILS if
  # either token is missing from the operation event stream; the image
  # export must complete. The isolation test queries the kernel decisions
  # for workload c1 against buildkitd FIFO objects in c1 and c2 with the
  # loaded fifo_file constraint captured verbatim; the cross fd-use probe
  #   is attempted only through existing channels and is recorded as a GAP
  # when no channel exists. Unload-verified, policy-sha closure recorded.
  mnb33) GUEST_SCRIPT='release-2.4-r7-p21e3-guest.sh' ;;
  # mnb36 = the R7 MNB36 live CIL constraint-integration gate (the same
  # p21e3 guest script, MNB36 branch, which reuses the MNB33 machinery
  # wholesale): the unchanged MNB30/MNB32/MNB33 pin preflight and the
  # diagnostic module set (cap, workload-with-P5, W7), the guest's policy
  # identity / module store / baseline FIFO constraints, the candidate
  # CIL module (docker-helper-fifo-rw-constraint, priority 400, identity
  # verified from the store), the live four-cell FIFO kernel-decision
  # matrix under the ACTIVE constraint (own ALLOW / cross DENY; baseline
  # cross-ALLOW recorded before the install), the fd:use / open / TE
  # invariance checks, the MNB33 producing-RUN flow with the constraint
  # active, and the verified rollback (module removal, baseline
  # constraint restoration, policy-sha closure, release .pp unchanged,
  # all diagnostic modules unloaded, dontaudit restored). ONE controlled
  # experiment: removal on every path; NO permanent RPM change, NO
  # Release-GO UAT.
  mnb36) GUEST_SCRIPT='release-2.4-r7-p21e3-guest.sh' ;;
  # mnb38 = the MNB38 RPM lifecycle UAT on the enforcing consumer (the
  # dedicated MNB38 guest script, NOT the p21e3 diagnostic stack): the
  # exact candidate RPM through the real package-manager lifecycle —
  # P0 candidate/metadata preflight (Requires carry the conditional
  # container-selinux/bzip2/setools-console SELinux lifecycle deps),
  # P1 fresh install (CIL artifact identity, priority-400 store module
  # with byte-exact blob identity, the exact loaded-policy constraint,
  # release .pp baseline), P2 repeated install/upgrade shape (UNCHANGED
  # store blob inode/mtime/bytes: no absent-constraint window),
  # P3 failed upgrade by a controlled constraint-install failure (both
  # services stopped AND verified, no automatic restart, restart-decision
  # preserved, rpm rc 0 distinguished from scriptlet failure),
  # P4 recovery with no implicit restart plus EXPLICIT activation and
  # MainPID proof, P5 final erase removing only the product-owned
  # modules (no orphans, container policy survives, units removed).
  # Packaging lifecycle only: NO policy grants, NO permissive mode,
  # NO Release-GO UAT.
  mnb38) GUEST_SCRIPT='release-2.4-mnb38-guest.sh' ;;
  # mnb39 = the no-exec wrapper policy verification feasibility on the
  # enforcing consumer (the dedicated MNB39 guest script + the
  # guest-compiled C probe): both wrapper admission-gate checks measured
  # IN-PROCESS under docker_helper_buildkitd_t — (1) the kernel-native
  # security_check_context interface against the exact composed workload
  # context (behavior matrix: valid/unknown-type/unauthorized-role/
  # bad-category/unavailable interface), (2) an in-process parse of the
  # loaded binary policy rendering the fifo_file constraint statements
  # and the roletype relation, compared against the root-run seinfo
  # reference outputs. Separately removable diagnostic modules only
  # (stage 1 parse-only face set; stage 2 adds exactly the
  # security:check_context row); full unload verification (policy sha
  # restored byte-exactly, deny-again proof). NO permanent policy
  # integration, NO product code change, NO Release-GO UAT.
  mnb39) GUEST_SCRIPT='release-2.4-mnb39-guest.sh' ;;
  # mnb40a = the production-wrapper evidence reconciliation on the
  # enforcing consumer (the dedicated MNB40a guest script): the MNB40
  # candidate binary is verified through the REAL managed-run chain —
  # a staged permission ladder of separately removable, mnb40a-named
  # modules — proving per stage (S0..S4): the context-validation gate
  # refuses closed without any selinuxfs faces and moves its denial to
  # security_t:security check_context when the file faces land; the
  # FIFO gate refuses with all file faces present (the security
  # read_policy denial at the policy OPEN — read_policy can NOT be
  # inferred unnecessary from an ordinary file open/read); the positive
  # run admission with the exact canonical fifo_file statement; the
  # missing-constraint case (semodule -X 400 -r) with same-snapshot
  # seinfo parity and the exact remediation refusal plus byte-exact
  # restore; full unload verification, policy sha restored, deny-again
  # refused closed. NO permanent policy integration, NO Release-GO UAT.
  mnb40a) GUEST_SCRIPT='release-2.4-mnb40a-guest.sh' ;;
  # mnb40b = the admission-boundary trace + the minimal authority proof
  # on the enforcing consumer (the dedicated MNB40b guest script): the
  # S0 face trace records the RUN-op path (the system docker engine;
  # no wrapper) against the BUILD-op path (the wrapper gates) with the
  # process-identity samples; M1 removes each of the five previously
  # unproven faces INDEPENDENTLY and records the exact denial
  # ({ search } dir / { getattr open read write } file), the wrapper
  # decision, the affected syscalls via the captured AVCs, and the
  # loaded-policy SHA per arm; M2 enumerates the of the write-bit
  # authority surface; M3 validates the COMBINED minimal set through
  # both faces; verified unload, byte-exact restore, deny-again. NO
  # permanent policy integration, NO Release-GO UAT.
  mnb40b) GUEST_SCRIPT='release-2.4-mnb40b-guest.sh' ;;
  # mnb41 = the enforcing-VM acceptance of the PERMANENT MNB41 promotion
  # (module docker_helper 1.3: the exact MNB40b-measured minimal set on the
  # buildkitd payload domain — file {getattr open read write} and security
  # {check_context read_policy}; dir search stays ungranted, no workload
  # grant). The dedicated guest verifies: the effective compiled-policy
  # delta against the pinned accepted baseline candidate (the byte-identical
  # 1.2 .pp from the accepted MNB40a RPM installed through the same store
  # path, sesearch captures of the whole security_t surface at baseline and
  # after the promoted reinstall, the accepted-baseline BUILD refused
  # closed, the reinstall restoring the loaded sha byte-exactly); the
  # production BUILD admitted through both wrapper gates and the RUN
  # through its independent lane; the exact FIFO constraint recognition
  # plus the fail-closed missing-constraint behavior BEFORE execution commit
  # (semodule -X 400 -r + the exact remediation refusal + byte-exact
  # restore + re-admission); the boundary audit (no workload security_t
  # grant anywhere, no diagnostic module anywhere, the store holds exactly
  # the two product modules); the closure identity (the .pp digest,
  # constraint digest and loaded-policy sha unchanged at closure).
  mnb41) GUEST_SCRIPT='release-2.4-mnb41-guest.sh' ;;
  # f12p1 = the R7-F12-P1 workload transition and minimal-authority
  # proof on the enforcing guest: the accepted MNB41 record correction
  # comes from the measured policy timelines; the diagnostic ladder runs
  # through the real production wrapper (pure-permanent refusals, the
  # accepted scaffold positives, the one-dimension transition
  # decomposition with the carrier-plus-variant modules, the inherited
  # authority inventory, and the USER-first non-root execution arm);
  # every module load is separately removable with a byte-exact sha
  # restoration check; NO permanent policy integration, NO production
  # wrapper change, NO Release-GO UAT.
  f12p1) GUEST_SCRIPT='release-2.4-f12p1-guest.sh' ;;
  # f12p2 = the R7-F12-P2 container-init keycreate denial localization:
  # the accepted candidate executes the w5-state reproduction with live
  # boundary evidence (the strace attach on the production chain, the
  # no-ptrace subject sampler, the sesearch key sweep), the dontaudit
  # suppression cycle records the exact kernel denial row and its
  # subject/target/class/perm and proves the P1 empty windows were
  # audit suppression (restore + deny-again with no AVC), and the
  # single-cause discipline grants exactly the derived row once, measures
  # the next boundary, removes it and reproduces the original refusal;
  # enforcing preserved in every arm, byte-exact sha restoration, both
  # product modules only at closure; diagnostic modules only, no
  # permanent policy integration, no RPM change, no production wrapper
  # change, no runc mechanics change, no permissive domain, no
  # additional UID/GID capability grant, no Release-GO UAT.
  f12p2) GUEST_SCRIPT='release-2.4-f12p2-guest.sh' ;;
  # f12p3 = the R7-F12-P3 session keyring permission boundary: the
  # F12-P2 state is reconstituted and both accumulated terminals are
  # reproduced in order (the keycreate refusal WITHOUT the granted
  # row, the keyring-permission terminal WITH it), the keyring denial
  # is localized with the live strace surface plus the dontaudit-
  # release audit procedure (raw records correlated with the failing
  # syscall; the audit rule state recorded before and after), the
  # single-cause discipline grants exactly one derived permission
  # (removal 1 restores the P3 terminal, removal 2 restores the P2
  # keycreate terminal, closure restores the p0 sha byte-exactly), and
  # the key-class authority/MCS reconciliation captures the loaded
  # constrain/allow/dontaudit surfaces without introducing any
  # constraint or permission; enforcing preserved, no production
  # change, no permissive domain, no Release-GO UAT.
  f12p3) GUEST_SCRIPT='release-2.4-f12p3-guest.sh' ;;
  # f12p4 = the R7-F12-P4 session keyring authorization and isolation
  # review: no new permission is granted; the P3 keyring state is
  # reproduced with the dontaudit release taken before the arm so the
  # kernel check sequence for the keyctl DESCRIBE syscall is
  # reproduced-or-falsified on this boot, the second arm loads the
  # P3-proven search row only and captures the remaining sequence (the
  # mandatory/conditional discriminator; chronological AVC order is
  # never read as a mandatory-permission ordering), the source-backed
  # authorization analysis retrieves the runtime ModKeyringPerm source
  # and the guest kernel key implementation when the network provides
  # them (bounded), the key-class isolation gate renders the loaded
  # binary policy constraints with the guest-compiled MNB39 reader and
  # classifies the kernel-enforced-vs-trusted-runtime boundary (the
  # NOT READY FOR PROMOTION classification is recorded when the render
  # cannot establish it), and the closure holds enforcing mode, both
  # wrapper gates and the FIFO constraint with byte-exact sha
  # restoration; no permanent policy integration, no Release-GO UAT.
  f12p4) GUEST_SCRIPT='release-2.4-f12p4-guest.sh' ;;
  # f12p5 = the R7-F12-P5 KEYCTL_DESCRIBE authorization closure and
  # effective MCS isolation proof: the F12-P4 anchors are reproduced
  # and the create+view contradiction is reconciled with a key:view
  # reconciliation arm; the joint state (key:create + key:search +
  # key:view) runs the real flow with the decisive positive evidence a
  # successful keyctl(KEYCTL_DESCRIBE) syscall outcome and the next
  # reached boundary (the KeyctlSetperm attempt) recorded verbatim
  # WITHOUT correcting it; the effective MCS proof renders the loaded
  # binary policy's mcs_constrained_type membership for both measured
  # types (setools plus the MNB39 reader) and measures the controlled
  # MNB42 keyctl category matrix (same-category success, identical
  # rows with a distinct-category actor refused 213 with an empty
  # AVC window, the c2 category control, and the audited-transport
  # control) without touching the wrapper's category-composition
  # invariant; preserving enforcing mode, both wrapper gates and the
  # FIFO constraint with byte-exact sha restoration and a two-product-
  # module store at closure; no permanent policy integration, no
  # Release-GO UAT.
  # f12p6 = the R7-F12-P6 session keyring initialization closure: the
  # accepted F12-P5 composition is reproduced (identity, effective
  # membership, enforcing mode, both wrapper gates) together with the
  # recorded SETPERM refusal verbatim as the negative control; the
  # completion arm adds EXACTLY the key:setattr row as a separately
  # removable diagnostic module with the effective-authority delta
  # captured in both directions and completes the runtime's keyring
  # initialization path (keycreate assignment -> session keyring
  # creation -> DESCRIBE -> SETPERM success -> resulting permission
  # mask -> keycreate restoration), the next runtime boundary recorded
  # verbatim WITHOUT being assumed; the MCS isolation preservation
  # proof re-renders the constraint and membership in the +setattr
  # state and re-measures the controlled MNB43 category matrix plus
  # the controlled setperm legs (same-category success, distinct-
  # category silent refusal, the kernel-side mask readback); the
  # corrected P5 record, the corrected cumulative F12-P2..P6 ledger
  # and a subsystem-level conclusion (NOT extrapolated to the full
  # workload path) are published; preserving enforcing mode, both
  # wrapper gates and the FIFO constraint with byte-exact sha
  # restoration and a two-product-module store at closure; no
  # permanent policy integration, no Release-GO UAT.
  f12p6) GUEST_SCRIPT='release-2.4-f12p6-guest.sh' ;;
  # f12p6a = the R7-F12-P6a keycreate lifecycle observation: the
  # accepted F12-P6 completion composition is reconstituted as the
  # measured envelope (NO new allow row; the setattr row is again a
  # separately removable diagnostic module); a dedicated 2ms attr
  # poller and a patient strace window observe the runc:[*:INIT]
  # processes' /proc/attr {current,keycreate,exec} lifecycle across
  # the real flow, classifying the eventual keycreate attr state on
  # the failed-final-exec path fail-closed (restored-before-exit /
  # persisted-until-exit / unobserved => the round verdict FAILS and
  # the round re-measures). The effective-authority delta and the
  # envelope renders are re-anchored in this round's loaded state; the
  # next boundary is recorded verbatim WITHOUT being assumed;
  # preserving enforcing mode, both wrapper gates and the FIFO
  # constraint with byte-exact sha restoration and a two-product-
  # module store at closure; no permanent policy integration, no
  # Release-GO UAT.
  f12p6a) GUEST_SCRIPT='release-2.4-f12p6a-guest.sh' ;;
  # f12p7 = the R7-F12-P7 workload execution boundary and committed
  # domain transition proof (SELinux consumer only): the accepted
  # F12-P6/P6a composition reconstituted WITHOUT the historical
  # scaffold; the boundary arm reproduces the keyring closure, the
  # attr/exec assignment, the final exec refusal and the { entrypoint }
  # denial with full correlation (executable object, process identity,
  # requested transition context, failed syscall; the current-vs-
  # prospective context distinction); ONE individually-justified
  # diagnostic row (workload_t -> builder_state_t:file entrypoint) is
  # loaded as a separately removable module and the transition arm
  # proves the committed domain from kernel-derived observations (the
  # root-side /proc sampler and the audit scontext rows; NOT workload
  # introspection), with the operation category preserved, the
  # post-exec security-label lifecycle measured and classified
  # (kernel-managed on the success path; the P6a failed-path
  # discrepancy NOT reclassified), and the build outcome recorded
  # verbatim including any subsequent boundary WITHOUT granting
  # anything further; the effective delta is exactly entrypoint
  # forward, empty backward, no reverse direction, no workload->
  # security_t authority, the negative-space inventory captured, the
  # workload type excluded from the broad domain attribute; preserving
  # enforcing mode, both wrapper gates and the FIFO constraint with
  # byte-exact sha restoration and a two-product-module store at
  # closure; no permanent policy integration, no Release-GO UAT.
  f12p7) GUEST_SCRIPT='release-2.4-f12p7-guest.sh' ;;
  # f12p8 = the R7-F12-P8 workload initialization and security-label
  # lifecycle closure: the accepted F12-P7 record is corrected WITHOUT
  # re-running its experiment (the committed domain transition is
  # distinguished from payload execution; the unobserved post-exec
  # attributes and the missing mandatory payload evidence are
  # reclassified UNRESOLVED with the original records preserved); the
  # initialization boundary is investigated as a coherent subsystem
  # (the reproduced P7 denial window classified kernel-confirmed vs
  # source-established vs hypothesis vs unresolved, with each AVC
  # judged against the intended confinement architecture before any
  # corrective scope); the payload arm loads ONLY the individually-
  # justified minimal initialization ladder as separately removable
  # modules (the measured loader map-read rows and the mnb33-measured W7
  # stdio channel rows) and requires ATTRIBUTABLE payload evidence
  # (the workload's own context/identity echo in the build output, the
  # committed-context audit rows, the payload exit outcome; never
  # image export, bare context assignment or an empty AVC window); a
  # pure-builtin busy loop gives the 2ms attr poller a multi-second
  # window on the untraced workload process for the carried-forward
  # successful-exec security-label lifecycle observation (UNRESOLVED
  # stays a legitimate outcome); preserving enforcing mode, both
  # wrapper gates, the FIFO constraint and the full negative space
  # with byte-exact sha restoration and a two-product-module store at
  # closure; the retry-policy and CI-verdict integrity obligations
  # close with focused regression tests, not additional VM dispatches;
  # no permanent policy integration, no Release-GO UAT.
  f12p8) GUEST_SCRIPT='release-2.4-f12p8-guest.sh' ;;
  # f12p9 = the R7-F12-P9 external command execution and workload
  # re-exec contract: the accepted F12-P8 functional baseline is
  # reproduced EXACTLY (the accepted six-row ladder with the builtin-only
  # payload fixture) and the P8 record is reconciled WITHOUT re-running
  # the P8 experiment (the six workload-source rows are a functionally
  # sufficient set for the measured fixture, NOT an experimentally
  # established global minimum; the self-transition explanation is
  # reclassified; the lifecycle obligation stays UNRESOLVED; the original
  # P8 evidence is preserved and corrections published separately); the
  # applet/external-command EACCES boundary is localized with the -DB
  # dontaudit release issued AFTER all module loads (the P8 order undid
  # the release with every subsequent semodule -i) on the ESTABLISHED
  # five-row ladder (the accepted P8 ladder WITHOUT the self-transition
  # row — the upstream v6.12 source analysis PREDICTS it is consumed at
  # the committed transition, a HYPOTHESIS for the measured guest kernel
  # that this round's measurements test, never a grant basis); the S2
  # localization records a machine-readable prediction-support
  # classification and the S3 diagnostic authorization is DERIVED from
  # the measured boundary row-by-row (the bounded single-cause walk,
  # each grant from a measured denial of the previous arm, the next
  # boundary recorded verbatim; the walk stops fail-closed rather than
  # granting speculatively); the intended controlled external command
  # carries attributable evidence (the freestanding syscall-only
  # probe's own output and its ACTUAL exit status in the build result,
  # the shell-managed external dispatch outcome, and the continued
  # correctness of the accepted builtin-only fixture); the
  # successful-exec security label lifecycle is a HYPOTHESIS review
  # (no repeat of the confinement-blocked /proc observation experiment,
  # and a successful external execution does not resolve it); preserving
  # enforcing mode, both wrapper gates, the FIFO constraint and the full
  # negative space with byte-exact sha restoration and a
  # two-product-module store at closure; no permanent policy integration,
  # no Release-GO UAT.
  f12p9) GUEST_SCRIPT='release-2.4-f12p9-guest.sh' ;;
  # f12p10 = the R7-F12-P10 canonical BUILD functional acceptance
  # (SELinux consumer only): the P9 authority reconciliation is
  # published host-side from the retained P9 evidence WITHOUT re-running
  # P9 (the S3 successful-arm composition captured verbatim; the
  # execute_no_trans row WAS present, hypothesis-based, so the P9 ledger
  # text claiming otherwise is corrected and its necessity is resolved
  # by a measured S1 arm); the environment identity recorded; the
  # accepted F12-P9 functional baseline reproduced from the accepted
  # composition (the builtin and external fixtures with attributable
  # evidence); the CANONICAL consumer fixture (scripts/uat-blackbox.sh
  # phase 6, byte-identical) executed through the real production BUILD
  # chain WITHOUT adding package-manager authority: the outcome is
  # classified stage by stage, the first attributable functional
  # boundary is established, and any functional-requirement conflict
  # with the confinement architecture is published for architectural
  # review (an observed denial is not sufficient justification for
  # additional authority); the post-canonical regression proves no
  # authority or state residue; the lifecycle obligation stays
  # UNRESOLVED; preserving enforcing mode, both wrapper gates, the FIFO
  # constraint and the full negative space with byte-exact sha
  # restoration and a two-product-module store at closure; no permanent
  # policy integration, no Release-GO UAT.
  f12p10) GUEST_SCRIPT='release-2.4-f12p10-guest.sh' ;;
  # f12p12 = the R7-F12-P12 snapshot content-plane labeling-mechanism
  # validation (SELinux consumer only): the P11 source review
  # established the dedicated snapshot-content type requirement; the
  # P12 review refined the single proposed filename transition into a
  # two-level chain (snapshotter root -> snaproot_t; inner
  # per-snapshot container -> snap_t) because the two directories
  # share the (subject, parent-type, name) triple and the snapshotter
  # metadata.db is created INSIDE the snapshotter root. The chain plus
  # the mirrored builder lifecycle authority (NO execution permission)
  # and the manager cleanup rows load as separately removable modules;
  # the accepted P10 baseline is reproduced; a FROM-only build is
  # inventoried label-by-label (content-plane classification,
  # trusted-state classification, category preservation, no unexplained
  # denial); a RUN step is refused at the container init exec naming
  # the new content type (the labeling proof AND the
  # authority-non-expansion proof); the manager cleanup convergence is
  # measured over the new-type subtrees; byte-exact restoration,
  # deny-again refusal, two-product-module store; no permanent policy
  # integration, no Release-GO UAT.
  f12p12) GUEST_SCRIPT='release-2.4-f12p12-guest.sh' ;;
  # f12p14 = the R7-F12-P14 content-plane functional and isolation
  # validation (the dedicated guest script): the accepted P12 labeling
  # baseline reproduced and reconciled with the P13 lifecycle model,
  # then the P13 subsequent-validation contract executed — the
  # reviewed workload content-plane whitelist module (snap_t only; the
  # accepted development-tree semantics; NO relabel, NO trusted-side
  # row), TWO controlled network-independent RUN arms legitimately
  # modifying the operation's own active rootfs through the real
  # production chain, the during-build integrity sampler (committed
  # manifests byte-stable, the active dir identified as the marker dir
  # with a changing manifest, fresh-inode ownership), the live
  # /proc mountinfo rootfs-bind-source identification, the independent
  # docker-save image verification with the hygiene scan and per-arm
  # marker isolation, the trusted-state and category gates, the
  # seven-stage lifecycle ledger, the five-way effective-authority
  # ledger and the separately published architectural conclusion;
  # verified unload, byte-exact policy-sha restoration, the deny-again
  # refusal and the two-product-module store at closure; 15 verdicts;
  # NO permanent policy integration, NO relabel authority, NO
  # dedicated committed type, NO package-manager or USER-first
  # acceptance, NO Release-GO UAT.
  f12p14) GUEST_SCRIPT='release-2.4-f12p14-guest.sh' ;;
  # f12p14a = the R7-F12-P14a reproducible reference environment
  # restoration (the dedicated guest script): after the P14
  # environment rejection, the accepted F12-P12 snapshot environment
  # is restored through the checked-in reference manifest and
  # openSUSE's official snapshot package repository for 20261210,
  # under a NON-RETRYABLE early identity gate that runs after
  # provisioning and BEFORE any diagnostic policy load or functional
  # measurement; the restoration resolves ONLY from the pinned
  # repository (repomd digest verified first; no rolling-repo
  # resolution) and the running kernel delta is rejected explicitly.
  # Then the BOUNDED baseline verification: the accepted P10
  # functional baseline (the builder startup through the real chain
  # without the rootlesskit child-spawn failure, the completed build,
  # the independent docker-save image verification) and the accepted
  # P12 labeling mechanism (the two-level transition chain, the
  # FROM-only classification, the trusted-state families, the category
  # preservation, the RUN-attempt refusal naming the content type) and
  # the manager cleanup convergence; byte-exact restoration, the
  # deny-again refusal, the two-product-module store at closure; 14
  # verdicts; NO new allow rule, NO RootlessKit compatibility
  # correction, NO full P14 rerun, NO permanent policy integration, NO
  # Release-GO UAT.
  f12p14a) GUEST_SCRIPT='release-2.4-f12p14a-guest.sh' ;;
  # f12p14r3 = the R7-F12-P14-R3 filesystem authority minimization and
  # concurrent isolation validation (the dedicated guest script):
  # Stage A removes the pre-split workload ladder modules toward
  # builder_state_t and restores only the minimal file open/read
  # residual (the R2a R-1 closure), then the mut arms re-measure the
  # full P14 acceptance baseline on the MINIMIZED composition;
  # Stage B measures two genuinely concurrent operations with distinct
  # allocator-allocated MCS categories and kernel-derived cross-
  # category denials from the workload domain through the SAME setexec
  # mechanism the container init uses (the R2a R-4 closure; no new
  # authority); the R-5 refined inode analysis matches the copy-parent
  # modulo the measured injected extras; 15 original verdicts plus 11
  # closure verdicts; NO new authority, NO permanent policy
  # integration, NO Release-GO UAT.
  # f12p15 = the R7-F12-P15 canonical BUILD functional boundary localization
  # (SELinux consumer only): the accepted minimized R3 composition
  # reconstructed and verified against R3/R3a, the accepted P14a
  # reference-environment identity gate, the network-independent positive
  # control run FIRST, then the ORIGINAL canonical consumer fixture
  # (scripts/uat-blackbox.sh phase 6, byte-identical) through the real
  # production chain with NO additional authority, the stage
  # classification, the COMPLETE-record denial inventory (R13), the R14
  # raw-capture digest and traceability chain, the attribution
  # discipline, the post-canonical regression and the convergence purge,
  # and byte-exact restoration with a two-product-module store
  f12p15) GUEST_SCRIPT='release-2.4-f12p15-guest.sh' ;;
  # f12p17 = the R7-F12-P17 workload client-network functional and isolation
  # validation (the P16 architecture validated through the real chain: the
  # measure-first ladder module, the necessity/sufficiency controls, and the
  # contracted isolation boundaries with working positive controls)
  f12p17) GUEST_SCRIPT='release-2.4-f12p17-guest.sh' ;;
  # f12p17b = the R7-F12-P17b reference-baseline and network-boundary
  # validation (strict 20261219 identity, exact 13-row authorization
  # envelope, per-permission withdrawal, host/management/cross-op
  # isolation, restoration and independent image verification)
  f12p17b) GUEST_SCRIPT='release-2.4-f12p17b-guest.sh' ;;
  # f12p18 = the R7-F12-P18 reference-security regression closure
  # (strict 20261219 identity, exact 12-row composition, base/product
  # policy reconciliation, execution/keyring/labels/integrity/network
  # regression evidence, feature diff and full restoration)
  f12p18) GUEST_SCRIPT='release-2.4-f12p18-guest.sh' ;;
  # f12p19a = the R7-F12-P19a diagnostic carrier dependency elimination
  # (State A accepted positive control, State B exact prospective composition,
  # State C measure-next-denial ladder and individual withdrawal controls)
  f12p19a) GUEST_SCRIPT='release-2.4-f12p19a-guest.sh' ;;
  # f12p19c = the R7-F12-P19c BuildKit history configuration validation
  # (historical-candidate C-11 negative control, corrected-candidate full
  # canonical BUILD, per-op config verification, residual procfs
  # classification, individual withdrawal and omitted-row re-evaluation)
  f12p19c) GUEST_SCRIPT='release-2.4-f12p19c-guest.sh' ;;
  f12p19c-qualify) GUEST_SCRIPT='release-2.4-f12p19c-guest.sh' ;;
  refpreflight) GUEST_SCRIPT='release-2.4-refpreflight-guest.sh' ;;
  # refopt = the SAME reference preflight guest in its bounded optimization
  # preflight branch: verify the reference environment first, then measure
  # sequential versus batched semodule composition, immutable-policy
  # verification queries, fail-closed invalid transaction behavior and pure
  # policy restoration. No full P19c experiment, no policy grants, no
  # reference-pin changes, no Release-GO UAT.
  refopt) GUEST_SCRIPT='release-2.4-refpreflight-guest.sh' ;;
  *) fail "unknown R7_MODE '$R7_MODE' (diag | mcs-audit | exeseal | bprime | p21a | p21b | p21c | p21d | p21e | p21e3 | p21e3probe | p21e3proc-sys | p21e3proc-file | p21e3proc-keys | p21e3diag-keys | mnb30 | mnb32 | mnb33 | mnb36 | mnb38 | mnb39 | mnb40a | mnb40b | mnb41 | f12p1 | f12p2 | f12p3 | f12p4 | f12p5 | f12p6 | f12p6a | f12p7 | f12p8 | f12p9 | f12p12 | f12p14 | f12p14a | f12p14r3 | f12p15 | f12p17 | f12p17b | f12p18 | f12p19a | f12p19c | refpreflight | refopt)" ;;
esac

log()  { printf '%s %s\n' "$PREFIX" "$*"; }
fail() { printf '%s FAILED: %s\n' "$PREFIX" "$*" >&2; exit 1; }

: "${UAT_RPM:?UAT_RPM required}"
: "${UAT_RPM_SHA256:?UAT_RPM_SHA256 required}"

# shellcheck source=scripts/uat-vm-tumbleweed.sh
source "$SCRIPT_DIR/uat-vm-tumbleweed.sh"
# shellcheck source=scripts/uat-vm-opensuse-selinux-lib.sh
source "$SCRIPT_DIR/uat-vm-opensuse-selinux-lib.sh"
# shellcheck source=scripts/release-2.4-r7-diag-retry-policy.sh
source "$SCRIPT_DIR/release-2.4-r7-diag-retry-policy.sh"
# shellcheck source=scripts/release-2.4-r7-diag-bounded.sh
source "$SCRIPT_DIR/release-2.4-r7-diag-bounded.sh"
# CI deadline hierarchy (20-minute workflow CI limit = 1200s):
#   workflow 1200 = post/pre reserve 60 + provisioning reserve 180
#                   + reference restore/reboot 90 + experiment attempt 660
#                   + retry budget 60
#                   + evidence 60 + guest cleanup 30 + VM cleanup 30
#                   + deadline safety 30 = 1200 (no extra slack).
# The guest attempt is additionally capped by the live remaining deadline;
# every attempt reserves evidence + both cleanup budgets + safety first.
# Provisioning and restoration consume actual elapsed script time; any
# overrun against their reserves shrinks the experiment cap through the
# live remaining deadline rather than extending the workflow.
# A reference-restoration reboot is expected and is not charged to the
# retry budget: its continuation reserves the retry budget and allocates
# the remaining experiment budget after restoration/reboot.
F12P19C_STAGE="${R7_F12P19C_STAGE:-1a}"
f12p19c_stage_prev() {
  case "$1" in
    1b) printf '1a\n' ;;
    2a) printf '1b\n' ;;
    2b) printf '2a\n' ;;
    3) printf '2b\n' ;;
    *) return 1 ;;
  esac
}
F12P19C_PREV_STAGE=''
if [ "$F12P19C_STAGE" != "1a" ]; then
  F12P19C_PREV_STAGE="$(f12p19c_stage_prev "$F12P19C_STAGE")"
fi
F12P19C_INPUT_ARTIFACT_DIR="${R7_F12P19C_INPUT_ARTIFACT_DIR:-}"
F12P19C_INPUT_CHECKPOINT_SHA256="${R7_F12P19C_INPUT_CHECKPOINT_SHA256:-}"
R7_SOURCE_COMMIT="${R7_SOURCE_COMMIT:-$(git -C "${UAT_REPO_DIR:-$PWD}" rev-parse HEAD 2>/dev/null || true)}"
R7_F12P19C_RESTORATION_RESERVE_SECONDS="${R7_F12P19C_RESTORATION_RESERVE_SECONDS:-120}"
R7_F12P19C_STAGE_SAFETY_SECONDS="${R7_F12P19C_STAGE_SAFETY_SECONDS:-20}"
R7_WORKFLOW_TIMEOUT_SECONDS="${R7_WORKFLOW_TIMEOUT_SECONDS:-1200}"
R7_WORKFLOW_POST_RESERVE_SECONDS="${R7_WORKFLOW_POST_RESERVE_SECONDS:-60}"
R7_PROVISIONING_RESERVE_SECONDS="${R7_PROVISIONING_RESERVE_SECONDS:-180}"
R7_REF_RESTORE_TIMEOUT_SECONDS="${R7_REF_RESTORE_TIMEOUT_SECONDS:-90}"
R7_GUEST_TIMEOUT_SECONDS="${R7_GUEST_TIMEOUT_SECONDS:-660}"
R7_RETRY_BUDGET_SECONDS="${R7_RETRY_BUDGET_SECONDS:-60}"
R7_MIN_GUEST_TIMEOUT_SECONDS="${R7_MIN_GUEST_TIMEOUT_SECONDS:-60}"
R7_SSH_WAIT_RESERVE_SECONDS="${R7_SSH_WAIT_RESERVE_SECONDS:-90}"
R7_DEADLINE_SAFETY_SECONDS="${R7_DEADLINE_SAFETY_SECONDS:-30}"
R7_EVIDENCE_TIMEOUT_SECONDS="${R7_EVIDENCE_TIMEOUT_SECONDS:-60}"
R7_CLEANUP_TIMEOUT_SECONDS="${R7_CLEANUP_TIMEOUT_SECONDS:-30}"
export VM_WAIT_SSH_TIMEOUT_SECONDS="${VM_WAIT_SSH_TIMEOUT_SECONDS:-60}"
export VM_WAIT_SSH_CLOUDINIT_SECONDS="${VM_WAIT_SSH_CLOUDINIT_SECONDS:-30}"
R7_BOUNDED_KILL_AFTER_SECONDS="${R7_BOUNDED_KILL_AFTER_SECONDS:-5}"
R7_TRANSPORT_QUIESCE_SECONDS="${R7_TRANSPORT_QUIESCE_SECONDS:-120}"
R7_TRANSPORT_VERIFY_TIMEOUT_SECONDS="${R7_TRANSPORT_VERIFY_TIMEOUT_SECONDS:-30}"
R7_RETRY_SPENT_MS=0
R7_REF_RESTORE_REBOOT_PENDING=0
R7_ATTEMPT_REF_RESTORE_CONTINUATION=0
r7_bounded_now_ms R7_WORKFLOW_START_MS
R7_WORKFLOW_DEADLINE_MS=$((R7_WORKFLOW_START_MS + (R7_WORKFLOW_TIMEOUT_SECONDS - R7_WORKFLOW_POST_RESERVE_SECONDS) * 1000))
r7_diag_prepare_attempt_timeout() { # uses current $attempt; sets R7_ATTEMPT_TIMEOUT_SECONDS
  local __now __remaining_s __reserve_s __cap __retry_left_s
  r7_bounded_now_ms __now
  __remaining_s=$(( (R7_WORKFLOW_DEADLINE_MS - __now) / 1000 ))
  __reserve_s=$(( R7_EVIDENCE_TIMEOUT_SECONDS + R7_CLEANUP_TIMEOUT_SECONDS * 2 + R7_DEADLINE_SAFETY_SECONDS ))
  __cap="$R7_GUEST_TIMEOUT_SECONDS"
  if [ "${R7_REF_RESTORE_REBOOT_PENDING:-0}" = 1 ]; then
    # expected restoration/reboot: allocate the remaining experiment budget
    # after reserving evidence, cleanup and the unexpected-retry budget.
    __reserve_s=$((__reserve_s + R7_RETRY_BUDGET_SECONDS))
  elif [ "${attempt:-1}" -gt 1 ]; then
    __retry_left_s=$(( R7_RETRY_BUDGET_SECONDS - (R7_RETRY_SPENT_MS + 999) / 1000 ))
    [ "$__retry_left_s" -lt "$__cap" ] && __cap="$__retry_left_s"
  fi
  if ! R7_ATTEMPT_TIMEOUT_SECONDS="$(r7_bounded_attempt_timeout "$__remaining_s" "$__reserve_s" "$__cap" "$R7_MIN_GUEST_TIMEOUT_SECONDS")"; then
    R7_ATTEMPT_TIMEOUT_SECONDS=0
    log "attempt ${attempt:-1} budget exhausted: remaining=${__remaining_s}s reserve=${__reserve_s}s cap=${__cap}s minimum=${R7_MIN_GUEST_TIMEOUT_SECONDS}s"
    return 1
  fi
  return 0
}
export VM_CLEANUP_STATUS_FILE="${VM_CLEANUP_STATUS_FILE:-$EVIDENCE_DIR/vm-cleanup-status.txt}"
export VM_CLEANUP_TIMEOUT_SECONDS="$R7_CLEANUP_TIMEOUT_SECONDS"
mkdir -p "$EVIDENCE_DIR"

r7_wait_previous_guest_inactive() { # $1=attempt label
  local __tag="${1:-attempt}" __start __now __deadline __check_timeout
  local __out="$RUNNER_TEMP/r7-transport-quiesce.out"
  local __err="$RUNNER_TEMP/r7-transport-quiesce.err"
  local __status="$RUNNER_TEMP/r7-transport-quiesce.status"
  local __result
  local -a __ssh=()
  __check_timeout="$R7_TRANSPORT_VERIFY_TIMEOUT_SECONDS"
  r7_bounded_now_ms __start
  __deadline=$((__start + R7_TRANSPORT_QUIESCE_SECONDS * 1000))
  while :; do
    __ssh=()
    vm_ssh_argv __ssh 'if [ -r /tmp/r7-diag/guest-invocation.pid ]; then pid=$(cat /tmp/r7-diag/guest-invocation.pid 2>/dev/null || true); case "$pid" in ""|*[!0-9]*) echo inactive ;; *) if [ -r "/proc/$pid/cmdline" ] && grep -aq "release-2.4-r7-diag-guest.sh" "/proc/$pid/cmdline" 2>/dev/null; then echo active; else echo inactive; fi ;; esac; else echo inactive; fi'
    r7_bounded_capture "$__check_timeout" "$__out" "$__err" "" "$__status" "${__ssh[@]}" || true
    __result="$(head -1 "$__out" 2>/dev/null || true)"
    printf 'check_outcome=%s rc=%s result=%s duration_ms=%s\n' \
      "${R7_BOUNDED_OUTCOME:-unknown}" "${R7_BOUNDED_RC:-unknown}" "${__result:-unknown}" "${R7_BOUNDED_DURATION_MS:-0}" \
      >> "$EVIDENCE_DIR/transport-quiesce-$__tag.txt" 2>/dev/null || true
    if [ "${R7_BOUNDED_OUTCOME:-}" = normal ] && [ "${R7_BOUNDED_RC:-1}" = 0 ] && [ "$__result" = inactive ]; then
      log "previous guest invocation verified inactive (quiesce check $__tag)"
      return 0
    fi
    if [ "${R7_BOUNDED_OUTCOME:-}" = normal ] && [ "${R7_BOUNDED_RC:-1}" = 0 ] && [ "$__result" = active ]; then
      log "previous guest invocation still active; waiting before retry (check $__tag)"
    else
      log "previous guest verification unavailable (outcome=${R7_BOUNDED_OUTCOME:-unknown} rc=${R7_BOUNDED_RC:-unknown}); waiting before retry (check $__tag)"
    fi
    r7_bounded_now_ms __now
    if [ "$__now" -ge "$__deadline" ]; then
      log "previous guest invocation could not be verified inactive within ${R7_TRANSPORT_QUIESCE_SECONDS}s (last result=${__result:-unknown})"
      return 1
    fi
    sleep 2
  done
}

on_err() { vm_serial_tail || true; }
trap on_err ERR

log '== 1-5. SELinux host construction (canonical bootstrap, enforcing proof)'
vm_selinux_bootstrap

log '== 6. transfer repo + exact candidate RPM into the guest'
vm_selinux_transfer_repo
vm_selinux_transfer_artifact "docker-helper.rpm" "$UAT_RPM"
if [ "$R7_MODE" = "mnb41" ]; then
  # the pinned accepted MNB40a candidate RPM carries the byte-identical
  # pre-promotion docker_helper.pp (module 1.2) — the effective-delta
  # baseline, installed through the same store path in the guest
  : "${MNB41_BASELINE_RPM:?MNB41_BASELINE_RPM required}"
  : "${MNB41_BASELINE_RPM_SHA256:?MNB41_BASELINE_RPM_SHA256 required}"
  vm_selinux_transfer_artifact "docker-helper-baseline.rpm" "$MNB41_BASELINE_RPM"
fi
if [ "$R7_MODE" = "f12p19c" ] || [ "$R7_MODE" = "f12p19c-qualify" ] || [ "$R7_MODE" = "refpreflight" ] || [ "$R7_MODE" = "refopt" ]; then
  : "${F12P19C_BASELINE_RPM:?F12P19C_BASELINE_RPM required}"
  : "${F12P19C_BASELINE_RPM_SHA256:?F12P19C_BASELINE_RPM_SHA256 required}"
  vm_selinux_transfer_artifact "docker-helper-baseline.rpm" "$F12P19C_BASELINE_RPM"
fi

log '== 6b-7a. two-stage Docker preparation + health gate'
vm_selinux_two_stage_docker

log '== 7. transfer and run the R7 guest diagnostic'
vm_ssh 'rm -rf /tmp/r7-diag && mkdir -p /tmp/r7-diag'
vm_scp "$SCRIPT_DIR/$GUEST_SCRIPT" opc@127.0.0.1:/tmp/r7-diag/release-2.4-r7-diag-guest.sh
if [ "$R7_MODE" = "mnb30" ] || [ "$R7_MODE" = "mnb32" ] || [ "$R7_MODE" = "mnb33" ] || [ "$R7_MODE" = "mnb36" ]; then
  # The loader harness rides along (the guest runs it against the runtime
  # member extracted from the candidate RPM), together with the payload
  # staging owner (the single pins authority for the runtime byte-pin).
  vm_scp "$SCRIPT_DIR/payload-runc-loader-harness.sh" \
    opc@127.0.0.1:/tmp/r7-diag/payload-runc-loader-harness.sh
  vm_scp "$SCRIPT_DIR/../build-buildkit-payload.sh" \
    opc@127.0.0.1:/tmp/r7-diag/build-buildkit-payload.sh
fi
if [ "$R7_MODE" = "bprime" ]; then
  # The B′ gate evaluator rides along: the guest invokes it for the
  # machine-readable verdict; the host re-uses it for the job gate below.
  vm_scp "$SCRIPT_DIR/release-2.4-r7-bprime-verdict.sh" \
    opc@127.0.0.1:/tmp/r7-diag/release-2.4-r7-bprime-verdict.sh
fi
if [ "$R7_MODE" = "p21b" ]; then
  # The P21-B gate evaluator rides along (the same contract as B′).
  vm_scp "$SCRIPT_DIR/release-2.4-r7-p21b-verdict.sh" \
    opc@127.0.0.1:/tmp/r7-diag/release-2.4-r7-p21b-verdict.sh
fi
if [ "$R7_MODE" = "p21c" ]; then
  # The P21-C gate evaluator rides along (the same contract as P21-B).
  vm_scp "$SCRIPT_DIR/release-2.4-r7-p21c-verdict.sh" \
    opc@127.0.0.1:/tmp/r7-diag/release-2.4-r7-p21c-verdict.sh
fi
if [ "$R7_MODE" = "p21d" ]; then
  # The P21-D gate evaluator rides along (the same contract as P21-B).
  vm_scp "$SCRIPT_DIR/release-2.4-r7-p21d-guest.sh" \
    opc@127.0.0.1:/tmp/r7-diag/release-2.4-r7-diag-guest.sh
  vm_scp "$SCRIPT_DIR/release-2.4-r7-p21d-verdict.sh" \
    opc@127.0.0.1:/tmp/r7-diag/release-2.4-r7-p21d-verdict.sh
fi
if [ "$R7_MODE" = "mnb39" ]; then
  # The guest-compiled C probe rides along: the no-exec in-process policy
  # reader (checkctx matrix, loaded-policy constraint render, roletype
  # render) that the mnb39 guest script compiles statically and runs
  # inside docker_helper_buildkitd_t.
  vm_scp "$SCRIPT_DIR/mnb39-probe.c" opc@127.0.0.1:/tmp/r7-diag/mnb39-probe.c
fi
if [ "$R7_MODE" = "f12p19c" ] || [ "$R7_MODE" = "f12p19c-qualify" ]; then
  # Metadata-only query prerequisite validator and staged checkpoint helper.
  vm_scp "$SCRIPT_DIR/release-2.4-p19c-query-prereq.py" \
    opc@127.0.0.1:/tmp/r7-diag/release-2.4-p19c-query-prereq.py
  vm_scp "$SCRIPT_DIR/release-2.4-p19c-checkpoint.py" \
    opc@127.0.0.1:/tmp/r7-diag/release-2.4-p19c-checkpoint.py
fi
if [ "$R7_MODE" = "f12p19c" ]; then
  case "$F12P19C_STAGE" in 1a|1b|2a|2b|3) ;; *) fail "F12P19C_STAGE must be 1a, 1b, 2a, 2b, or 3 (got '$F12P19C_STAGE')" ;; esac
  if [ "$F12P19C_STAGE" != 1a ]; then
    [ -n "$F12P19C_INPUT_ARTIFACT_DIR" ] || fail "F12P19C stage $F12P19C_STAGE requires an input checkpoint artifact directory"
    [ -d "$F12P19C_INPUT_ARTIFACT_DIR" ] || fail "F12P19C input checkpoint artifact directory missing: $F12P19C_INPUT_ARTIFACT_DIR"
    [[ "$F12P19C_INPUT_CHECKPOINT_SHA256" =~ ^[0-9a-f]{64}$ ]] || fail "F12P19C input checkpoint sha256 invalid/missing"
    prev="$(f12p19c_stage_prev "$F12P19C_STAGE")" || fail "F12P19C stage $F12P19C_STAGE has no predecessor"
    mapfile -t cp_files < <(find "$F12P19C_INPUT_ARTIFACT_DIR" -type f -name "p19c-checkpoint-stage${prev}.json" | sort)
    [ "${#cp_files[@]}" = 1 ] || fail "expected exactly one input checkpoint stage${prev}.json; found ${#cp_files[@]}"
    mapfile -t all_cp < <(find "$F12P19C_INPUT_ARTIFACT_DIR" -type f -name 'p19c-checkpoint-stage*.json' | sort)
    [ "${#all_cp[@]}" = 1 ] || fail "duplicate/inconsistent stage checkpoints in input artifact: ${#all_cp[@]}"
    [ -f "${cp_files[0]}.sha256" ] || fail "input checkpoint companion digest missing: ${cp_files[0]}.sha256"
    got_sha="$(sha256sum "${cp_files[0]}" | awk '{print $1}')"
    [ "$got_sha" = "$F12P19C_INPUT_CHECKPOINT_SHA256" ] || fail "input checkpoint sha mismatch: expected=$F12P19C_INPUT_CHECKPOINT_SHA256 actual=$got_sha"
    input_evidence_dir="$(dirname "${cp_files[0]}")"
    input_tar="$RUNNER_TEMP/f12p19c-input-stage${prev}.tar.gz"
    tar --no-same-owner --no-same-permissions -C "$input_evidence_dir" -czf "$input_tar" .
    vm_scp "$input_tar" "opc@127.0.0.1:/tmp/r7-diag/f12p19c-input-stage${prev}.tar.gz"
  elif [ -n "$F12P19C_INPUT_CHECKPOINT_SHA256" ]; then
    fail "F12P19C stage 1a must not receive an input checkpoint digest"
  fi
fi
if [ "$R7_MODE" = "refopt" ]; then
  # The exact authorized P19c diagnostic composition is owned by the P19c
  # guest harness; refopt invokes only its side-effect-free composition
  # emission mode to avoid duplicating the 21-row inventory and base CIL.
  vm_scp "$SCRIPT_DIR/release-2.4-f12p19c-guest.sh" \
    opc@127.0.0.1:/tmp/r7-diag/release-2.4-f12p19c-guest.sh
  vm_scp "$SCRIPT_DIR/release-2.4-refopt-query-engine.py" \
    opc@127.0.0.1:/tmp/r7-diag/release-2.4-refopt-query-engine.py
fi
if [ "$R7_MODE" = "f12p4" ] || [ "$R7_MODE" = "f12p5" ] || [ "$R7_MODE" = "f12p6" ] || [ "$R7_MODE" = "f12p6a" ] || [ "$R7_MODE" = "f12p7" ] || [ "$R7_MODE" = "f12p8" ] || [ "$R7_MODE" = "f12p9" ] || [ "$R7_MODE" = "f12p10" ] || [ "$R7_MODE" = "f12p12" ] || [ "$R7_MODE" = "f12p14" ] || [ "$R7_MODE" = "f12p14r3" ]; then
  # The same guest-compiled binary-policy reader rides along for the
  # F12-P4/P5/P6 key-class isolation renders and the controlled keyctl
  # matrix (and the F12-P9 envelope renders).
  vm_scp "$SCRIPT_DIR/mnb39-probe.c" opc@127.0.0.1:/tmp/r7-diag/mnb39-probe.c
fi
if [ "$R7_MODE" = "f12p14" ] || [ "$R7_MODE" = "f12p14a" ] || [ "$R7_MODE" = "f12p14r3" ] || [ "$R7_MODE" = "f12p15" ] || [ "$R7_MODE" = "f12p17" ] || [ "$R7_MODE" = "f12p17b" ] || [ "$R7_MODE" = "f12p18" ] || [ "$R7_MODE" = "f12p19a" ] || [ "$R7_MODE" = "f12p19c" ] || [ "$R7_MODE" = "f12p19c-qualify" ] || [ "$R7_MODE" = "refpreflight" ] || [ "$R7_MODE" = "refopt" ]; then
  # The checked-in reference environment manifest rides along: the
  # guest's identity gate compares the live environment key-by-key
  # against it, and the restoration resolves ONLY from the pinned
  # snapshot repository it records. (The P14 rerun runs under the same
  # accepted P14a reference-environment machinery: the full experiment
  # must measure the restored reference environment, never a drifted
  # one.)
  vm_scp "$SCRIPT_DIR/release-2.4-reference-env-20261219.manifest" \
    opc@127.0.0.1:/tmp/r7-diag/reference-env.manifest
fi
if [ "$R7_MODE" = "f12p5" ]; then
  # The controlled keyctl legs compile from the auditable MNB42 source.
  vm_scp "$SCRIPT_DIR/mnb42-keyprobe.c" opc@127.0.0.1:/tmp/r7-diag/mnb42-keyprobe.c
fi
if [ "$R7_MODE" = "f12p6" ]; then
  # The controlled setperm/mask-readback legs compile from the
  # auditable MNB43 source.
  vm_scp "$SCRIPT_DIR/mnb43-keyprobe.c" opc@127.0.0.1:/tmp/r7-diag/mnb43-keyprobe.c
fi

set +e
# The diag VM reboots mid-diagnosis (observed ~55s after boot; runs
# 39006788899+). The guest script is phased with state markers (the
# MNB38 lifecycle matrix keeps its markers on the persistent /var/lib
# because Tumbleweed mounts /tmp as tmpfs) and the evidence lives in a
# tmpfs dir, so each invocation's evidence is collected immediately and
# the invocation is repeated over fresh SSH sessions until the verdict
# appears.
ATTEMPTS=3
if [ "$R7_MODE" = "mnb38" ]; then
  # The lifecycle matrix is six sequential package transactions; with the
  # observed boot-length interruption each attempt reliably completes only
  # a couple of phases, so the re-entry budget must fit the matrix, not a
  # single-shot session.
  ATTEMPTS=8
fi
if [ "$R7_MODE" = "mnb39" ]; then
  # The probe matrix is five phases behind one provisioning install; give
  # the observed boot-length interruption the same treatment as the
  # lifecycle matrix (persistent markers handle the rest).
  ATTEMPTS=6
fi
if [ "$R7_MODE" = "mnb41" ]; then
  # The acceptance ladder is six phases (p0 s1..s4 m5) plus the repeated
  # store splices; give the observed boot-length interruption the same
  # re-entry treatment as the lifecycle matrix.
  ATTEMPTS=8
fi
if [ "$R7_MODE" = "f12p1" ]; then
  # The decomposition ladder is five phases with roughly fifteen builds
  # behind per-attempt sessions and one module splice per arm; the
  # observed boot-length interruption gets the same re-entry budget as
  # the acceptance ladder.
  ATTEMPTS=8
fi
if [ "$R7_MODE" = "f12p2" ]; then
  # The localization round is five phases behind one provisioning
  # install; the observed boot-length interruption gets the same
  # re-entry budget.
  ATTEMPTS=8
fi
if [ "$R7_MODE" = "f12p3" ]; then
  # The keyring-boundary round is six phases behind one provisioning
  # install; the observed boot-length interruption gets the same
  # re-entry budget.
  ATTEMPTS=8
fi
if [ "$R7_MODE" = "f12p4" ]; then
  # The review round is five phases behind one provisioning install;
  # the observed boot-length interruption gets the same re-entry
  # budget.
  ATTEMPTS=8
fi
if [ "$R7_MODE" = "f12p5" ]; then
  # The closure round is five phases with three reconciliation arms,
  # one completion arm and the controlled matrix behind one
  # provisioning install; the observed boot-length interruption gets
  # the same re-entry budget.
  ATTEMPTS=8
fi
if [ "$R7_MODE" = "f12p6" ]; then
  # The initialization-closure round is five phases (baseline
  # reproduction, the completion arm, the isolation-preservation
  # matrix with the setperm legs, closure) behind one provisioning
  # install; the observed boot-length interruption gets the same
  # re-entry budget.
  ATTEMPTS=8
fi
if [ "$R7_MODE" = "f12p6a" ]; then
  # The lifecycle-observation round is four phases behind one
  # provisioning install; the observed boot-length interruption gets
  # the same re-entry budget.
  ATTEMPTS=8
fi
if [ "$R7_MODE" = "f12p7" ]; then
  # The execution-boundary round is five phases (boundary
  # reproduction, the transition arm, deny-again closure) behind one
  # provisioning install; the observed boot-length interruption gets
  # the same re-entry budget.
  ATTEMPTS=8
fi
if [ "$R7_MODE" = "f12p8" ] || [ "$R7_MODE" = "f12p9" ] || [ "$R7_MODE" = "f12p10" ] || [ "$R7_MODE" = "f12p12" ] || [ "$R7_MODE" = "f12p14" ] || [ "$R7_MODE" = "f12p14a" ] || [ "$R7_MODE" = "f12p14r3" ] || [ "$R7_MODE" = "f12p15" ] || [ "$R7_MODE" = "f12p17" ] || [ "$R7_MODE" = "f12p17b" ] || [ "$R7_MODE" = "f12p18" ] || [ "$R7_MODE" = "f12p19a" ] || [ "$R7_MODE" = "f12p19c" ]; then
  # The initialization-closure / external-command round is five phases
  # behind one provisioning install; the observed boot-length
  # interruption gets the same re-entry budget.
  ATTEMPTS=8
fi
VERDICT=""
for attempt in $(seq 1 "$ATTEMPTS"); do
  if [ "$attempt" -gt 1 ]; then
    if ! r7_diag_prepare_attempt_timeout; then
      log "attempt $attempt retry refused: diagnostic deadline/budget exhausted before SSH wait"
      LIFECYCLE_FAILURE=1
      LIFECYCLE_FAILURE_NAME="deadline-budget-exhausted"
      VERDICT=""
      break
    fi
    if [ "$R7_ATTEMPT_TIMEOUT_SECONDS" -lt $((R7_MIN_GUEST_TIMEOUT_SECONDS + R7_SSH_WAIT_RESERVE_SECONDS)) ]; then
      log "attempt $attempt retry refused: insufficient time for bounded SSH wait (timeout=${R7_ATTEMPT_TIMEOUT_SECONDS}s reserve=${R7_SSH_WAIT_RESERVE_SECONDS}s)"
      LIFECYCLE_FAILURE=1
      LIFECYCLE_FAILURE_NAME="deadline-budget-exhausted"
      VERDICT=""
      break
    fi
    log "re-entry: waiting for SSH after the observed mid-diagnosis reboot"
    vm_wait_ssh
  fi
  if ! r7_diag_prepare_attempt_timeout; then
    LIFECYCLE_FAILURE=1
    LIFECYCLE_FAILURE_NAME="deadline-budget-exhausted"
    VERDICT=""
    break
  fi
  log "attempt $attempt configured deadline: guest=${R7_ATTEMPT_TIMEOUT_SECONDS}s evidence=${R7_EVIDENCE_TIMEOUT_SECONDS}s cleanup=${R7_CLEANUP_TIMEOUT_SECONDS}s (ref_restore_continuation=${R7_REF_RESTORE_REBOOT_PENDING:-0})"
  R7_ATTEMPT_REF_RESTORE_CONTINUATION=0
  if [ "${R7_REF_RESTORE_REBOOT_PENDING:-0}" = 1 ]; then
    R7_ATTEMPT_REF_RESTORE_CONTINUATION=1
    R7_REF_RESTORE_REBOOT_PENDING=0
  fi
  cat > "$RUNNER_TEMP/r7-diag-guest-input.sh" <<RMT
export R7_BACKEND=selinux R7_INSTALL=rpm
export R7_ARTIFACT=/opt/uat-import/docker-helper.rpm
export R7_ARTIFACT_SHA256="$UAT_RPM_SHA256"
export R7_EXPECT=fail
export R7_RUNTIME_DEPS=install
export R7_EVIDENCE_DIR='$GUEST_EVIDENCE_DIR'
# MNB38 pins: the installed CIL artifact identity (the same digest the
# wrapper admission gate and the store-identity acceptance verify).
export MNB38_CIL_SHA256='975490b5701c2d3bb1b59a6023a22d2807e42bfec4934be7c1b2691c704b3ce2'
export R7_P21E3_PROBE=$( [ "$R7_MODE" = p21e3probe ] && echo 1 || echo 0 )
export R7_P21E3_PROC_SYS=$( [ "$R7_MODE" = p21e3proc-sys ] && echo 1 || echo 0 )
export R7_P21E3_PROC_FILE=$( [ "$R7_MODE" = p21e3proc-file ] && echo 1 || echo 0 )
export R7_P21E3_PROC_KEYS=$( [ "$R7_MODE" = p21e3proc-keys ] && echo 1 || echo 0 )
export R7_P21E3_DIAG_KEYS=$( [ "$R7_MODE" = p21e3diag-keys ] && echo 1 || echo 0 )
export R7_MNB30=$( [ "$R7_MODE" = mnb30 ] && echo 1 || echo 0 )
export R7_MNB32=$( [ "$R7_MODE" = mnb32 ] && echo 1 || echo 0 )
export R7_MNB33=$( [ "$R7_MODE" = mnb33 ] && echo 1 || echo 0 )
export R7_MNB36=$( [ "$R7_MODE" = mnb36 ] && echo 1 || echo 0 )
export R7_REF_OPT_PREFLIGHT=$( [ "$R7_MODE" = refopt ] && echo 1 || echo 0 )
export R7_REF_OPT_OUTER_TIMEOUT_SECONDS="$R7_ATTEMPT_TIMEOUT_SECONDS"
# MNB39 pins: the guest-compiled probe source path and the pin-level
# loaded-policy sha BEFORE any diagnostic module (the unload gate's
# restore identity). The base is recomputed in the guest from the
# provisioned state; the orchestrator export is a cross-check only.
export MNB39_PROBE_SRC='/tmp/r7-diag/mnb39-probe.c'
export MNB41_BASELINE_RPM='/opt/uat-import/docker-helper-baseline.rpm'
export MNB41_BASELINE_RPM_SHA256="${MNB41_BASELINE_RPM_SHA256:-}"
export MNB41_EXPECTED_PP_SHA256="${MNB41_EXPECTED_PP_SHA256:-}"
# the F12P1/F12P2 ladders anchor the accepted promoted .pp digest
# (resolved by the workflow for f12p1/f12p2; the MNB41 fallback keeps
# the mnb41 round working)
export F12P1_EXPECTED_PP_SHA256="${F12P1_EXPECTED_PP_SHA256:-${MNB41_EXPECTED_PP_SHA256:-}}"
export F12P2_EXPECTED_PP_SHA256="${F12P2_EXPECTED_PP_SHA256:-${F12P1_EXPECTED_PP_SHA256:-${MNB41_EXPECTED_PP_SHA256:-}}}"
export F12P3_EXPECTED_PP_SHA256="${F12P3_EXPECTED_PP_SHA256:-${F12P1_EXPECTED_PP_SHA256:-${MNB41_EXPECTED_PP_SHA256:-}}}"
export F12P4_EXPECTED_PP_SHA256="${F12P4_EXPECTED_PP_SHA256:-${F12P1_EXPECTED_PP_SHA256:-${MNB41_EXPECTED_PP_SHA256:-}}}"
export F12P5_EXPECTED_PP_SHA256="${F12P5_EXPECTED_PP_SHA256:-${F12P1_EXPECTED_PP_SHA256:-${MNB41_EXPECTED_PP_SHA256:-}}}"
# the F12P5 controlled keyctl legs compile from the auditable MNB42
# source (transferred next to the MNB39 reader)
export F12P5_KEYPROBE2_SRC='/tmp/r7-diag/mnb42-keyprobe.c'
export F12P6_EXPECTED_PP_SHA256="${F12P6_EXPECTED_PP_SHA256:-${F12P1_EXPECTED_PP_SHA256:-${MNB41_EXPECTED_PP_SHA256:-}}}"
# the F12P6 controlled setperm/mask-readback legs compile from the
# auditable MNB43 source (transferred next to the MNB39 reader)
export F12P6_KEYPROBE3_SRC='/tmp/r7-diag/mnb43-keyprobe.c'
export F12P6A_EXPECTED_PP_SHA256="${F12P6A_EXPECTED_PP_SHA256:-${F12P1_EXPECTED_PP_SHA256:-${MNB41_EXPECTED_PP_SHA256:-}}}"
export F12P7_EXPECTED_PP_SHA256="${F12P7_EXPECTED_PP_SHA256:-${F12P1_EXPECTED_PP_SHA256:-${MNB41_EXPECTED_PP_SHA256:-}}}"
export F12P8_EXPECTED_PP_SHA256="${F12P8_EXPECTED_PP_SHA256:-${F12P1_EXPECTED_PP_SHA256:-${MNB41_EXPECTED_PP_SHA256:-}}}"
export F12P9_EXPECTED_PP_SHA256="${F12P9_EXPECTED_PP_SHA256:-${F12P1_EXPECTED_PP_SHA256:-${MNB41_EXPECTED_PP_SHA256:-}}}"
export F12P10_EXPECTED_PP_SHA256="${F12P10_EXPECTED_PP_SHA256:-${F12P1_EXPECTED_PP_SHA256:-${MNB41_EXPECTED_PP_SHA256:-}}}"
export F12P12_EXPECTED_PP_SHA256="${F12P12_EXPECTED_PP_SHA256:-${F12P1_EXPECTED_PP_SHA256:-${MNB41_EXPECTED_PP_SHA256:-}}}"
export F12P14_EXPECTED_PP_SHA256="${F12P14_EXPECTED_PP_SHA256:-${F12P1_EXPECTED_PP_SHA256:-${MNB41_EXPECTED_PP_SHA256:-}}}"
export F12P14A_EXPECTED_PP_SHA256="${F12P14A_EXPECTED_PP_SHA256:-${F12P1_EXPECTED_PP_SHA256:-${MNB41_EXPECTED_PP_SHA256:-}}}"
export F12P14R3_EXPECTED_PP_SHA256="${F12P14R3_EXPECTED_PP_SHA256:-${F12P1_EXPECTED_PP_SHA256:-${MNB41_EXPECTED_PP_SHA256:-}}}"
export F12P15_EXPECTED_PP_SHA256="${F12P15_EXPECTED_PP_SHA256:-${F12P1_EXPECTED_PP_SHA256:-${MNB41_EXPECTED_PP_SHA256:-}}}"
export F12P17_EXPECTED_PP_SHA256="${F12P17_EXPECTED_PP_SHA256:-${F12P1_EXPECTED_PP_SHA256:-${MNB41_EXPECTED_PP_SHA256:-}}}"
export F12P17B_EXPECTED_PP_SHA256="${F12P17B_EXPECTED_PP_SHA256:-${F12P17_EXPECTED_PP_SHA256:-${F12P1_EXPECTED_PP_SHA256:-${MNB41_EXPECTED_PP_SHA256:-}}}}"
export F12P18_EXPECTED_PP_SHA256="${F12P18_EXPECTED_PP_SHA256:-${F12P1_EXPECTED_PP_SHA256:-${MNB41_EXPECTED_PP_SHA256:-}}}"
export F12P19A_EXPECTED_PP_SHA256="${F12P19A_EXPECTED_PP_SHA256:-${F12P1_EXPECTED_PP_SHA256:-${MNB41_EXPECTED_PP_SHA256:-}}}"
export F12P19C_EXPECTED_PP_SHA256="${F12P19C_EXPECTED_PP_SHA256:-${F12P19A_EXPECTED_PP_SHA256:-${F12P1_EXPECTED_PP_SHA256:-${MNB41_EXPECTED_PP_SHA256:-}}}}"
export F12P19C_BASELINE_RPM='/opt/uat-import/docker-helper-baseline.rpm'
export F12P19C_BASELINE_RPM_SHA256="${F12P19C_BASELINE_RPM_SHA256:-}"
export R7_F12P19C_STAGE='$F12P19C_STAGE'
export R7_F12P19C_QUALIFY=$( [ "$R7_MODE" = "f12p19c-qualify" ] && echo 1 || echo 0 )
export R7_F12P19C_QUALIFY_BASELINE_RPM_SHA256="$F12P19C_BASELINE_RPM_SHA256"
export R7_F12P19C_INPUT_CHECKPOINT_SHA256='$F12P19C_INPUT_CHECKPOINT_SHA256'
export R7_F12P19C_OUTER_TIMEOUT_SECONDS="$R7_ATTEMPT_TIMEOUT_SECONDS"
export R7_F12P19C_RESTORATION_RESERVE_SECONDS="$R7_F12P19C_RESTORATION_RESERVE_SECONDS"
export R7_F12P19C_STAGE_SAFETY_SECONDS="$R7_F12P19C_STAGE_SAFETY_SECONDS"
export R7_SOURCE_COMMIT='$R7_SOURCE_COMMIT'
if [ "$F12P19C_STAGE" != "1a" ]; then
  export R7_F12P19C_INPUT_EVIDENCE_TAR="/tmp/r7-diag/f12p19c-input-stage$F12P19C_PREV_STAGE.tar.gz"
fi
# the F12P14A reference-environment contract: the guest's identity gate
# reads the checked-in manifest (transferred to the guest above) and,
# with restoration enabled, restores the accepted environment ONLY from
# the pinned snapshot repository the manifest records; WITHOUT the flag
# a mismatched environment is rejected non-retriably (the gate protects
# any F12P14A dispatch even without reference mode).
export F12_REF_MANIFEST='/tmp/r7-diag/reference-env.manifest'
export F12_REFERENCE_ENV=$( { [ "$R7_MODE" = f12p14 ] || [ "$R7_MODE" = f12p14a ] || [ "$R7_MODE" = f12p14r3 ] || [ "$R7_MODE" = f12p15 ] || [ "$R7_MODE" = f12p17 ] || [ "$R7_MODE" = f12p17b ] || [ "$R7_MODE" = f12p18 ] || [ "$R7_MODE" = f12p19a ] || [ "$R7_MODE" = f12p19c ] || [ "$R7_MODE" = f12p19c-qualify ] || [ "$R7_MODE" = refpreflight ] || [ "$R7_MODE" = refopt ]; } && echo 1 || echo 0 )
mkdir -p /tmp/r7-diag
if [ ! -r /tmp/r7-diag/release-2.4-r7-diag-guest.sh ]; then
  if [ -r /var/lib/docker-helper-f12p19c-state/persisted-guest.sh ]; then
    cp /var/lib/docker-helper-f12p19c-state/persisted-guest.sh /tmp/r7-diag/release-2.4-r7-diag-guest.sh
    cp /var/lib/docker-helper-f12p19c-state/reference-env.manifest /tmp/r7-diag/reference-env.manifest 2>/dev/null || true
  elif [ -r /var/lib/docker-helper-refpreflight-state/preflight-guest.sh ]; then
    cp /var/lib/docker-helper-refpreflight-state/preflight-guest.sh /tmp/r7-diag/release-2.4-r7-diag-guest.sh
    cp /var/lib/docker-helper-refpreflight-state/reference-env.manifest /tmp/r7-diag/reference-env.manifest 2>/dev/null || true
  fi
fi
if [ "$R7_MODE" = refopt ] && [ ! -r /tmp/r7-diag/release-2.4-f12p19c-guest.sh ] && [ -r /var/lib/docker-helper-refpreflight-state/p19c-composition-owner.sh ]; then
  cp /var/lib/docker-helper-refpreflight-state/p19c-composition-owner.sh /tmp/r7-diag/release-2.4-f12p19c-guest.sh
fi
if [ "$R7_MODE" = refopt ] && [ ! -r /tmp/r7-diag/release-2.4-refopt-query-engine.py ] && [ -r /var/lib/docker-helper-refpreflight-state/refopt-query-engine.py ]; then
  cp /var/lib/docker-helper-refpreflight-state/refopt-query-engine.py /tmp/r7-diag/release-2.4-refopt-query-engine.py
fi
printf '%s\n' "\$\$" > /tmp/r7-diag/guest-invocation.pid
exec bash /tmp/r7-diag/release-2.4-r7-diag-guest.sh
RMT
  guest_ssh=()
  vm_ssh_argv guest_ssh 'sudo bash -s'
  r7_bounded_stream "$R7_ATTEMPT_TIMEOUT_SECONDS" "$RUNNER_TEMP/r7-diag-guest.log" \
    "$RUNNER_TEMP/r7-diag-guest-input.sh" "$RUNNER_TEMP/r7-diag-guest.status" \
    "${guest_ssh[@]}" || true
  GUEST_RC="${R7_BOUNDED_RC:-125}"
  GUEST_OUTCOME="${R7_BOUNDED_OUTCOME:-unknown}"
  GUEST_DURATION_MS="${R7_BOUNDED_DURATION_MS:-0}"
  cp "$RUNNER_TEMP/r7-diag-guest.status" "$EVIDENCE_DIR/guest-attempt$attempt.status.txt" 2>/dev/null || true

  # Per-attempt evidence files: each attempt's console log and evidence
  # tarball is preserved under its own suffix (a later attempt never
  # overwrites an earlier attempt's captured evidence). Evidence collection
  # is bounded and retains any partial stream; it never inherits the guest
  # command's exit status.
  log "collect guest evidence (survives the verdict; attempt $attempt)"
  mkdir -p "$EVIDENCE_DIR"
  cp "$RUNNER_TEMP/r7-diag-guest.log" "$EVIDENCE_DIR/guest-attempt$attempt.log"
  EVIDENCE_OUTCOME=ok
  EVIDENCE_TIMEOUT=0
  ev_ssh=()
  vm_ssh_argv ev_ssh "test -d '$GUEST_EVIDENCE_DIR'"
  r7_bounded_capture "$R7_EVIDENCE_TIMEOUT_SECONDS" "$RUNNER_TEMP/ev-test.out" \
    "$RUNNER_TEMP/ev-test.err" "" "$RUNNER_TEMP/ev-test.status" "${ev_ssh[@]}" || true
  EVIDENCE_TEST_RC="${R7_BOUNDED_RC:-125}"
  if [ "${R7_BOUNDED_TIMEOUT:-0}" = 1 ]; then
    EVIDENCE_OUTCOME=timeout; EVIDENCE_TIMEOUT=1
  elif [ "$EVIDENCE_TEST_RC" = 0 ]; then
    ev_ssh=()
    vm_ssh_argv ev_ssh "tar -C '$GUEST_EVIDENCE_DIR' -czf - ."
    r7_bounded_capture "$R7_EVIDENCE_TIMEOUT_SECONDS" "$EVIDENCE_DIR/guest-evidence-attempt$attempt.tar.gz" \
      "$RUNNER_TEMP/ev-tar-attempt$attempt.err" "" "$RUNNER_TEMP/ev-tar-attempt$attempt.status" "${ev_ssh[@]}" || true
    if [ "${R7_BOUNDED_TIMEOUT:-0}" = 1 ]; then
      EVIDENCE_OUTCOME=timeout; EVIDENCE_TIMEOUT=1
    elif [ "${R7_BOUNDED_RC:-125}" = 255 ]; then
      EVIDENCE_OUTCOME=transport-failure
    elif [ "${R7_BOUNDED_RC:-125}" != 0 ]; then
      EVIDENCE_OUTCOME=failure
    else
      mkdir -p "$EVIDENCE_DIR/guest-attempt$attempt"
      tar -xzf "$EVIDENCE_DIR/guest-evidence-attempt$attempt.tar.gz" -C "$EVIDENCE_DIR/guest-attempt$attempt" 2>/dev/null || true
    fi
  elif [ "$EVIDENCE_TEST_RC" = 255 ]; then
    EVIDENCE_OUTCOME=transport-failure
  fi
  cp "$RUNNER_TEMP/ev-test.status" "$EVIDENCE_DIR/evidence-test-attempt$attempt.status.txt" 2>/dev/null || true
  if [ -f "$RUNNER_TEMP/ev-tar-attempt$attempt.status" ]; then
    cp "$RUNNER_TEMP/ev-tar-attempt$attempt.status" "$EVIDENCE_DIR/evidence-tar-attempt$attempt.status.txt" 2>/dev/null || true
  fi
  RESTORE_REBOOT_EXPECTED=0
  if grep -aq 'R7-REF-RESTORE-REBOOT=requested' "$RUNNER_TEMP/r7-diag-guest.log" 2>/dev/null && \
     ! grep -aq 'R7-REF-RESTORE-REBOOT=completed' "$RUNNER_TEMP/r7-diag-guest.log" 2>/dev/null; then
    RESTORE_REBOOT_EXPECTED=1
  fi
  LIFECYCLE_OUTCOME=ok
  if [ "$GUEST_OUTCOME" = timeout ]; then
    LIFECYCLE_OUTCOME=guest-timeout
  elif [ "$GUEST_OUTCOME" = stream-failure ]; then
    LIFECYCLE_OUTCOME=stream-failure
  elif [ "$GUEST_OUTCOME" = normal ] && [ "$GUEST_RC" = 255 ]; then
    LIFECYCLE_OUTCOME=guest-transport-failure
  fi
  if [ "$LIFECYCLE_OUTCOME" = ok ]; then
    if [ "$EVIDENCE_OUTCOME" = timeout ]; then LIFECYCLE_OUTCOME=evidence-timeout
    elif [ "$EVIDENCE_OUTCOME" = transport-failure ]; then LIFECYCLE_OUTCOME=evidence-transport-failure
    elif [ "$EVIDENCE_OUTCOME" = failure ]; then LIFECYCLE_OUTCOME=evidence-failure
    fi
  fi
  if [ "$attempt" -gt 1 ] && [ "${R7_ATTEMPT_REF_RESTORE_CONTINUATION:-0}" != 1 ]; then
    R7_RETRY_SPENT_MS=$((R7_RETRY_SPENT_MS + GUEST_DURATION_MS))
  fi
  printf 'guest_outcome=%s guest_rc=%s guest_duration_ms=%s attempt_timeout_seconds=%s ref_restore_continuation=%s retry_spent_ms=%s evidence_outcome=%s lifecycle_outcome=%s expected_restore_reboot=%s\n' \
    "$GUEST_OUTCOME" "$GUEST_RC" "$GUEST_DURATION_MS" "$R7_ATTEMPT_TIMEOUT_SECONDS" "${R7_ATTEMPT_REF_RESTORE_CONTINUATION:-0}" "$R7_RETRY_SPENT_MS" "$EVIDENCE_OUTCOME" "$LIFECYCLE_OUTCOME" "${RESTORE_REBOOT_EXPECTED:-0}" \
    > "$EVIDENCE_DIR/lifecycle-attempt$attempt.txt"
  log "attempt $attempt lifecycle outcome: guest=$GUEST_OUTCOME rc=$GUEST_RC duration_ms=$GUEST_DURATION_MS attempt_timeout_s=$R7_ATTEMPT_TIMEOUT_SECONDS ref_restore_continuation=${R7_ATTEMPT_REF_RESTORE_CONTINUATION:-0} evidence=$EVIDENCE_OUTCOME"
  if [ "$LIFECYCLE_OUTCOME" != ok ]; then
    LIFECYCLE_POLICY_INPUT="$LIFECYCLE_OUTCOME"
    if [ "$LIFECYCLE_OUTCOME" = guest-transport-failure ] && [ "${RESTORE_REBOOT_EXPECTED:-0}" = 1 ]; then
      LIFECYCLE_POLICY_INPUT=expected-ref-restore-reboot
      log "attempt $attempt expected reference-environment restoration reboot detected; classifying as expected reboot"
    fi
    DECISION="$(r7_diag_retry_decision "" "$attempt" "$ATTEMPTS" "$RUNNER_TEMP/r7-diag-guest.log" "$LIFECYCLE_POLICY_INPUT")"
    case "$DECISION" in
      retry-infra)
        if [ "$LIFECYCLE_OUTCOME" = guest-transport-failure ] || [ "$LIFECYCLE_OUTCOME" = evidence-transport-failure ]; then
          log "attempt $attempt lifecycle transport failure ($LIFECYCLE_OUTCOME); verifying the previous guest invocation is inactive before retry"
          if ! r7_wait_previous_guest_inactive "$attempt"; then
            log "attempt $attempt transport retry refused: previous guest invocation is active or unverifiable"
            LIFECYCLE_FAILURE=1
            LIFECYCLE_FAILURE_NAME="${LIFECYCLE_OUTCOME}:previous-guest-active-or-unverified"
            VERDICT=""
            break
          fi
          log "previous guest invocation verified inactive before transport retry (attempt $attempt of $ATTEMPTS)"
        fi
        if [ "$LIFECYCLE_POLICY_INPUT" = expected-ref-restore-reboot ]; then
          R7_REF_RESTORE_REBOOT_PENDING=1
          log "attempt $attempt expected reference-restoration reboot verified inactive; allocating remaining experiment budget after restoration/reboot"
        fi
        log "attempt $attempt lifecycle transport failure ($LIFECYCLE_OUTCOME); retrying within the attempt budget (attempt $attempt of $ATTEMPTS)"
        continue
        ;;
      terminate-*|fail-*)
        log "attempt $attempt lifecycle failure ($LIFECYCLE_OUTCOME); terminating without accepting a verdict: $DECISION"
        LIFECYCLE_FAILURE=1
        LIFECYCLE_FAILURE_NAME="$LIFECYCLE_OUTCOME"
        VERDICT=""
        break
        ;;
      *)
        fail "unknown lifecycle retry decision '$DECISION' for $LIFECYCLE_OUTCOME"
        ;;
    esac
  fi

  if [ "$R7_MODE" = "mcs-audit" ]; then
    VERDICT="$(grep -aoE 'R7-MCS-AUDIT=.*' "$RUNNER_TEMP/r7-diag-guest.log" | tail -1 || true)"
    case "$VERDICT" in
      R7-MCS-AUDIT=*)
        log "R7 MCS audit verdict: $VERDICT"
        break
        ;;
      *)
        if [ "$attempt" -eq 3 ]; then
          fail "the R7 MCS audit produced no verdict (guest exit $GUEST_RC)"
        fi
        log "attempt $attempt produced no verdict (guest exit $GUEST_RC); retrying"
        ;;
    esac
  elif [ "$R7_MODE" = "exeseal" ]; then
    VERDICT="$(grep -aoE 'R7-EXESEAL-VERDICT=.*' "$RUNNER_TEMP/r7-diag-guest.log" | tail -1 || true)"
    case "$VERDICT" in
      R7-EXESEAL-VERDICT=*)
        log "R7 exeseal probe verdict: $VERDICT"
        break
        ;;
      *)
        if [ "$attempt" -eq 3 ]; then
          fail "the R7 exeseal probe produced no verdict (guest exit $GUEST_RC)"
        fi
        log "attempt $attempt produced no verdict (guest exit $GUEST_RC); retrying"
        ;;
    esac
  elif [ "$R7_MODE" = "bprime" ]; then
    VERDICT="$(grep -aoE 'R7-BPRIME-VERDICT=.*' "$RUNNER_TEMP/r7-diag-guest.log" | tail -1 || true)"
    case "$VERDICT" in
      R7-BPRIME-VERDICT=*)
        log "R7 B′ probe verdict: $VERDICT"
        break
        ;;
      *)
        if [ "$attempt" -eq 3 ]; then
          fail "the R7 B′ probe produced no verdict (guest exit $GUEST_RC)"
        fi
        log "attempt $attempt produced no verdict (guest exit $GUEST_RC); retrying"
        ;;
    esac
  elif [ "$R7_MODE" = "p21b" ]; then
    VERDICT="$(grep -aoE 'R7-P21B-VERDICT=.*' "$RUNNER_TEMP/r7-diag-guest.log" | tail -1 || true)"
    case "$VERDICT" in
      R7-P21B-VERDICT=*)
        log "R7 P21-B probe verdict: $VERDICT"
        break
        ;;
      *)
        if [ "$attempt" -eq 3 ]; then
          fail "the R7 P21-B probe produced no verdict (guest exit $GUEST_RC)"
        fi
        log "attempt $attempt produced no verdict (guest exit $GUEST_RC); retrying"
        ;;
    esac
  elif [ "$R7_MODE" = "p21c" ]; then
    VERDICT="$(grep -aoE 'R7-P21C-VERDICT=.*' "$RUNNER_TEMP/r7-diag-guest.log" | tail -1 || true)"
    case "$VERDICT" in
      R7-P21C-VERDICT=*)
        log "R7 P21-C probe verdict: $VERDICT"
        break
        ;;
      *)
        if [ "$attempt" -eq 3 ]; then
          fail "the R7 P21-C probe produced no verdict (guest exit $GUEST_RC)"
        fi
        log "attempt $attempt produced no verdict (guest exit $GUEST_RC); retrying"
        ;;
    esac
  elif [ "$R7_MODE" = "p21d" ]; then
    VERDICT="$(grep -aoE 'R7-P21D-VERDICT=.*' "$RUNNER_TEMP/r7-diag-guest.log" | tail -1 || true)"
    case "$VERDICT" in
      R7-P21D-VERDICT=*)
        log "R7 P21-D probe verdict: $VERDICT"
        break
        ;;
      *)
        if [ "$attempt" -eq 3 ]; then
          fail "the R7 P21-D probe produced no verdict (guest exit $GUEST_RC)"
        fi
        log "attempt $attempt produced no verdict (guest exit $GUEST_RC); retrying"
        ;;
    esac
  elif [ "$R7_MODE" = "p21e" ]; then
    VERDICT="$(grep -aoE 'R7-P21E-VERDICT=.*' "$RUNNER_TEMP/r7-diag-guest.log" | tail -1 || true)"
    case "$VERDICT" in
      R7-P21E-VERDICT=*)
        log "R7 P21-E capture verdict: $VERDICT"
        break
        ;;
      *)
        if [ "$attempt" -eq 3 ]; then
          fail "the R7 P21-E capture produced no verdict (guest exit $GUEST_RC)"
        fi
        log "attempt $attempt produced no verdict (guest exit $GUEST_RC); retrying"
        ;;
    esac
  elif [ "$R7_MODE" = "mnb38" ]; then
    # The MNB38 lifecycle matrix verdicts on the phase-token summary: PASS
    # only when every phase recorded (the guest pre-req is the whole
    # matrix; the first failing gate otherwise exits with its FAILED line).
    VERDICT="$(grep -aoE 'R7-MNB38-VERDICT=(PASS|FAILED.*)' "$RUNNER_TEMP/r7-diag-guest.log" | tail -1 || true)"
    case "$VERDICT" in
      R7-MNB38-VERDICT=PASS)
        log "MNB38 lifecycle matrix verdict: $VERDICT"
        break
        ;;
      R7-MNB38-VERDICT=FAILED*)
        log "MNB38 lifecycle matrix verdict: $VERDICT"
        break
        ;;
      *)
        if [ "$attempt" -eq "$ATTEMPTS" ]; then
          fail "the MNB38 lifecycle matrix produced no verdict (guest exit $GUEST_RC)"
        fi
        log "attempt $attempt produced no verdict (guest exit $GUEST_RC); retrying"
        ;;
    esac
  elif [ "$R7_MODE" = "mnb39" ]; then
    # The MNB39 feasibility verdict on the phase-token summary (the probe
    # matrix is self-contained; the verdict appears only after every
    # phase marked PASS or the first failing gate exits with its line).
    VERDICT="$(grep -aoE 'R7-MNB39-VERDICT=(PASS|FAILED.*)' "$RUNNER_TEMP/r7-diag-guest.log" | tail -1 || true)"
    case "$VERDICT" in
      R7-MNB39-VERDICT=PASS)
        log "MNB39 no-exec feasibility verdict: $VERDICT"
        break
        ;;
      R7-MNB39-VERDICT=FAILED*)
        log "MNB39 no-exec feasibility verdict: $VERDICT"
        break
        ;;
      *)
        if [ "$attempt" -eq "$ATTEMPTS" ]; then
          fail "the MNB39 probe matrix produced no verdict (guest exit $GUEST_RC)"
        fi
        log "attempt $attempt produced no verdict (guest exit $GUEST_RC); retrying"
        ;;
    esac
  elif [ "$R7_MODE" = "mnb40a" ]; then
    # The MNB40a reconciliation verdict on the phase-token summary (the
    # ladder is self-contained; the verdict appears only after every
    # phase marked PASS or the first failing gate exits with its line).
    VERDICT="$(grep -aoE 'R7-MNB40A-VERDICT=(PASS|FAILED.*)' "$RUNNER_TEMP/r7-diag-guest.log" | tail -1 || true)"
    case "$VERDICT" in
      R7-MNB40A-VERDICT=PASS)
        log "MNB40a reconciliation verdict: $VERDICT"
        break
        ;;
      R7-MNB40A-VERDICT=FAILED*)
        log "MNB40a reconciliation verdict: $VERDICT"
        break
        ;;
      *)
        if [ "$attempt" -eq "$ATTEMPTS" ]; then
          fail "the MNB40a reconciliation ladder produced no verdict (guest exit $GUEST_RC)"
        fi
        log "attempt $attempt produced no verdict (guest exit $GUEST_RC); retrying"
        ;;
    esac
  elif [ "$R7_MODE" = "mnb40b" ]; then
    # The MNB40b reconciliation verdict on the phase-token summary.
    VERDICT="$(grep -aoE 'R7-MNB40B-VERDICT=(PASS|FAILED.*)' "$RUNNER_TEMP/r7-diag-guest.log" | tail -1 || true)"
    case "$VERDICT" in
      R7-MNB40B-VERDICT=PASS)
        log "MNB40b authority verdict: $VERDICT"
        break
        ;;
      R7-MNB40B-VERDICT=FAILED*)
        log "MNB40b authority verdict: $VERDICT"
        break
        ;;
      *)
        if [ "$attempt" -eq "$ATTEMPTS" ]; then
          fail "the MNB40b authority ladder produced no verdict (guest exit $GUEST_RC)"
        fi
        log "attempt $attempt produced no verdict (guest exit $GUEST_RC); retrying"
        ;;
    esac
  elif [ "$R7_MODE" = "mnb41" ]; then
    VERDICT="$(grep -aoE 'R7-MNB41-VERDICT=(PASS|FAILED.*)' "$RUNNER_TEMP/r7-diag-guest.log" | tail -1 || true)"
    case "$VERDICT" in
      R7-MNB41-VERDICT=PASS)
        log "MNB41 acceptance verdict: $VERDICT"
        break
        ;;
      R7-MNB41-VERDICT=FAILED*)
        log "MNB41 acceptance verdict: $VERDICT"
        break
        ;;
      *)
        if [ "$attempt" -eq "$ATTEMPTS" ]; then
          fail "the MNB41 acceptance ladder produced no verdict (guest exit $GUEST_RC)"
        fi
        log "attempt $attempt produced no verdict (guest exit $GUEST_RC); retrying"
        ;;
    esac
  elif [ "$R7_MODE" = "f12p1" ]; then
    # The F12P1 verdict on the composed expectation ledger (the ladder
    # measures refusals as legitimate outcomes; the verdict reads PASS
    # only when every measured arm matched its source-derived
    # expectation and every restoration/closure gate held).
    VERDICT="$(grep -aoE 'R7-F12P1-VERDICT=(PASS|FAILED.*)' "$RUNNER_TEMP/r7-diag-guest.log" | tail -1 || true)"
    case "$VERDICT" in
      R7-F12P1-VERDICT=PASS)
        log "F12P1 measurement verdict: $VERDICT"
        break
        ;;
      R7-F12P1-VERDICT=FAILED*)
        log "F12P1 measurement verdict: $VERDICT"
        break
        ;;
      *)
        if [ "$attempt" -eq "$ATTEMPTS" ]; then
          fail "the F12P1 decomposition ladder produced no verdict (guest exit $GUEST_RC)"
        fi
        log "attempt $attempt produced no verdict (guest exit $GUEST_RC); retrying"
        ;;
    esac
  elif [ "$R7_MODE" = "f12p2" ]; then
    # The F12P2 verdict on the composed expectation ledger (the
    # localization round measures refusals as legitimate outcomes; the
    # verdict reads PASS only when every measured arm matched its
    # source-derived expectation and every restoration/closure gate
    # held).
    VERDICT="$(grep -aoE 'R7-F12P2-VERDICT=(PASS|FAILED.*)' "$RUNNER_TEMP/r7-diag-guest.log" | tail -1 || true)"
    case "$VERDICT" in
      R7-F12P2-VERDICT=PASS)
        log "F12P2 localization verdict: $VERDICT"
        break
        ;;
      R7-F12P2-VERDICT=FAILED*)
        log "F12P2 localization verdict: $VERDICT"
        break
        ;;
      *)
        if [ "$attempt" -eq "$ATTEMPTS" ]; then
          fail "the F12P2 localization round produced no verdict (guest exit $GUEST_RC)"
        fi
        log "attempt $attempt produced no verdict (guest exit $GUEST_RC); retrying"
        ;;
    esac
  elif [ "$R7_MODE" = "f12p3" ]; then
    # The F12P3 verdict on the composed expectation ledger (the
    # localization round measures refusals as legitimate outcomes; the
    # verdict reads PASS only when every measured arm matched its
    # source-derived expectation and every restoration/closure gate
    # held).
    VERDICT="$(grep -aoE 'R7-F12P3-VERDICT=(PASS|FAILED.*)' "$RUNNER_TEMP/r7-diag-guest.log" | tail -1 || true)"
    case "$VERDICT" in
      R7-F12P3-VERDICT=PASS)
        log "F12P3 localization verdict: $VERDICT"
        break
        ;;
      R7-F12P3-VERDICT=FAILED*)
        log "F12P3 localization verdict: $VERDICT"
        break
        ;;
      *)
        if [ "$attempt" -eq "$ATTEMPTS" ]; then
          fail "the F12P3 localization round produced no verdict (guest exit $GUEST_RC)"
        fi
        log "attempt $attempt produced no verdict (guest exit $GUEST_RC); retrying"
        ;;
    esac
  elif [ "$R7_MODE" = "f12p4" ]; then
    # The F12P4 verdict on the composed expectation ledger (the review
    # round measures refusals as legitimate outcomes; the verdict reads
    # PASS only when every measured arm matched its source-derived
    # expectation and every restoration/closure gate held).
    VERDICT="$(grep -aoE 'R7-F12P4-VERDICT=(PASS|FAILED.*)' "$RUNNER_TEMP/r7-diag-guest.log" | tail -1 || true)"
    case "$VERDICT" in
      R7-F12P4-VERDICT=PASS)
        log "F12P4 review verdict: $VERDICT"
        break
        ;;
      R7-F12P4-VERDICT=FAILED*)
        log "F12P4 review verdict: $VERDICT"
        break
        ;;
      *)
        if [ "$attempt" -eq "$ATTEMPTS" ]; then
          fail "the F12P4 review round produced no verdict (guest exit $GUEST_RC)"
        fi
        log "attempt $attempt produced no verdict (guest exit $GUEST_RC); retrying"
        ;;
    esac


  elif [ "$R7_MODE" = "f12p5" ]; then
    # The F12P5 verdict on the composed expectation ledger (the closure
    # round measures refusals as legitimate outcomes; the verdict reads
    # PASS only when every measured arm and control matched its
    # recorded expectation and every restoration/closure gate held).
    VERDICT="$(grep -aoE 'R7-F12P5-VERDICT=(PASS|FAILED.*)' "$RUNNER_TEMP/r7-diag-guest.log" | tail -1 || true)"
    case "$VERDICT" in
      R7-F12P5-VERDICT=PASS)
        log "F12P5 closure verdict: $VERDICT"
        break
        ;;
      R7-F12P5-VERDICT=FAILED*)
        # the round has repeatedly measured a rotten first-boot state
        # (the P4 preflight pattern); retry within the attempt budget,
        # the phased markers make every re-entry start at the failing
        # phase
        log "F12P5 closure verdict: $VERDICT"
        if [ "$attempt" -eq "$ATTEMPTS" ]; then
          break
        fi
        log "retrying after the FAILED verdict (attempt $attempt of $ATTEMPTS)"
        ;;
      *)
        if [ "$attempt" -eq "$ATTEMPTS" ]; then
          fail "the F12P5 closure round produced no verdict (guest exit $GUEST_RC)"
        fi
        log "attempt $attempt produced no verdict (guest exit $GUEST_RC); retrying"
        ;;
    esac
  elif [ "$R7_MODE" = "refpreflight" ] || [ "$R7_MODE" = "refopt" ]; then
    VERDICT="$(grep -aoE 'R7-REF-PREFLIGHT-VERDICT=(PASS|FAILED.*)' "$RUNNER_TEMP/r7-diag-guest.log" | tail -1 || true)"
    DECISION="$(r7_diag_retry_decision "$VERDICT" "$attempt" "$ATTEMPTS" "$RUNNER_TEMP/r7-diag-guest.log")"
    case "$DECISION" in
      complete)
        log "reference-environment $R7_MODE verdict: $VERDICT"
        break
        ;;
      terminate)
        log "reference-environment $R7_MODE deterministic non-PASS verdict; terminating after evidence collection: $VERDICT"
        break
        ;;
      retry-infra)
        log "reference-environment $R7_MODE transient infrastructure signature; retrying within the budget (attempt $attempt of $ATTEMPTS)"
        ;;
      terminate-script-failure)
        log "reference-environment $R7_MODE deterministic guest script failure (no verdict); terminating after evidence collection"
        break
        ;;
      retry)
        log "attempt $attempt produced no $R7_MODE verdict (guest exit $GUEST_RC); retrying"
        ;;
      fail-no-verdict)
        fail "the reference-environment $R7_MODE preflight produced no verdict (guest exit $GUEST_RC)"
        ;;
      *)
        fail "unknown retry decision '$DECISION'"
        ;;
    esac
  elif [ "$R7_MODE" = "f12p19a" ] || [ "$R7_MODE" = "f12p19c" ] || [ "$R7_MODE" = "f12p19c-qualify" ]; then
    if [ "$R7_MODE" = "f12p19c" ]; then
      P19_VERDICT_PREFIX="R7-F12P19C-STAGE${F12P19C_STAGE}-VERDICT="; P19_NAME="F12p19c-stage${F12P19C_STAGE}"
    elif [ "$R7_MODE" = "f12p19c-qualify" ]; then
      P19_VERDICT_PREFIX='R7-F12P19C-QUALIFY-VERDICT='; P19_NAME='F12p19c-qualify'
    else
      P19_VERDICT_PREFIX='R7-F12P19A-VERDICT='; P19_NAME='F12p19a'
    fi
    VERDICT="$(grep -aoE "$P19_VERDICT_PREFIX"'(PASS|UNRESOLVED-CONFLICT|UNRESOLVED|FAILED)([^[:cntrl:]]*)' "$RUNNER_TEMP/r7-diag-guest.log" | tail -1 || true)"
    DECISION="$(r7_diag_retry_decision "$VERDICT" "$attempt" "$ATTEMPTS" "$RUNNER_TEMP/r7-diag-guest.log")"
    case "$DECISION" in
      complete)
        log "$P19_NAME measurement verdict: $VERDICT"
        break
        ;;
      terminate)
        log "$P19_NAME deterministic non-PASS verdict; terminating after evidence collection: $VERDICT"
        break
        ;;
      retry-infra)
        log "$P19_NAME FAILED/verdict path with a recorded transient-infrastructure signature; retrying within the budget (attempt $attempt of $ATTEMPTS)"
        ;;
      terminate-script-failure)
        log "$P19_NAME deterministic guest script failure (no verdict); terminating after evidence collection"
        break
        ;;
      retry)
        log "attempt $attempt produced no verdict (guest exit $GUEST_RC); retrying"
        ;;
      fail-no-verdict)
        fail "the $P19_NAME round produced no verdict (guest exit $GUEST_RC)"
        ;;
      *)
        fail "unknown retry decision '$DECISION'"
        ;;
    esac
  elif [ "$R7_MODE" = "f12p6" ] || [ "$R7_MODE" = "f12p6a" ] || [ "$R7_MODE" = "f12p7" ] || [ "$R7_MODE" = "f12p8" ] || [ "$R7_MODE" = "f12p9" ] || [ "$R7_MODE" = "f12p10" ] || [ "$R7_MODE" = "f12p12" ] || [ "$R7_MODE" = "f12p14" ] || [ "$R7_MODE" = "f12p14a" ] || [ "$R7_MODE" = "f12p14r3" ] || [ "$R7_MODE" = "f12p15" ] || [ "$R7_MODE" = "f12p17" ] || [ "$R7_MODE" = "f12p17b" ] || [ "$R7_MODE" = "f12p18" ]; then
    # The F12P6/F12P6A/F12P7 verdict on the composed expectation
    # ledger. The retry policy (the single owner in
    # release-2.4-r7-diag-retry-policy.sh) distinguishes a COMPLETED
    # negative diagnostic (terminate after evidence collection: the
    # guest reached its verdict composition against its round-
    # authoritative ledger, so re-running the same boot cannot change
    # the outcome) from a transient infrastructure interruption (no
    # verdict: retry within the budget; a mid-phase boot interruption
    # never prints a verdict). Fail-closed semantics are preserved: a
    # terminal FAILED verdict still reports FAILED.
    VERDICT="$(grep -aoE "R7-F12P(6|6A|7|8|9|10|12|14|14A|14R3|15|17B|17)-VERDICT=(PASS|FAILED.*)|R7-F12P18-VERDICT=(PASS|FAILED.*)" "$RUNNER_TEMP/r7-diag-guest.log" | tail -1 || true)"
    DECISION="$(r7_diag_retry_decision "$VERDICT" "$attempt" "$ATTEMPTS" "$RUNNER_TEMP/r7-diag-guest.log")"
    case "$DECISION" in
      complete)
        log "F12P6/A/P7/P8 closure verdict: $VERDICT"
        break
        ;;
      terminate)
        log "F12P6/A/P7/P8 deterministic negative verdict; terminating after evidence collection: $VERDICT"
        break
        ;;
      retry-infra)
        log "F12P6/A/P7/P8 FAILED verdict with a recorded transient-infrastructure signature; retrying within the budget (attempt $attempt of $ATTEMPTS)"
        ;;
      terminate-script-failure)
        log "F12P6/A/P7/P8 deterministic guest script failure (no verdict); terminating after evidence collection"
        break
        ;;
      retry)
        log "attempt $attempt produced no verdict (guest exit $GUEST_RC); retrying"
        ;;
      fail-no-verdict)
        fail "the F12P6/A/P7/P8 round produced no verdict (guest exit $GUEST_RC)"
        ;;
      *)
        fail "unknown retry decision '$DECISION'"
        ;;
    esac
  elif [ "$R7_MODE" = "p21e3" ] || [ "$R7_MODE" = "p21e3probe" ] || [ "$R7_MODE" = "p21e3proc-sys" ] || [ "$R7_MODE" = "p21e3proc-file" ] || [ "$R7_MODE" = "p21e3proc-keys" ] || [ "$R7_MODE" = "p21e3diag-keys" ] || [ "$R7_MODE" = "mnb30" ] || [ "$R7_MODE" = "mnb32" ] || [ "$R7_MODE" = "mnb33" ] || [ "$R7_MODE" = "mnb36" ]; then
    # The BUILD result line and the VERDICT line are matched SEPARATELY:
    # the previous tail -2 | tr '\n' ' ' fabrication produced a string
    # PREFIXED with R7-P21E3-BUILD=..., so the case below never matched
    # R7-P21E3-VERDICT=* even when the guest produced a valid verdict
    # (observed on the first p21e3 dispatch: verdict MEASURED, job failure
    # "produced no verdict").
    BUILD="R7-P21E3-BUILD=$(grep -aoE 'R7-P21E3-BUILD=.*' "$RUNNER_TEMP/r7-diag-guest.log" | tail -1 | cut -d= -f2- || true)"
    VERDICT="$(grep -aoE 'R7-P21E3-VERDICT=.*' "$RUNNER_TEMP/r7-diag-guest.log" | tail -1 || true)"
    case "$VERDICT" in
      R7-P21E3-VERDICT=*)
        log "R7 P21-E3 measurement verdict: $BUILD $VERDICT"
        break
        ;;
      *)
        if [ "$attempt" -eq 3 ]; then
          fail "the R7 P21-E3 measurement produced no verdict (guest exit $GUEST_RC)"
        fi
        log "attempt $attempt produced no verdict (guest exit $GUEST_RC); retrying"
        ;;
    esac
  else
  VERDICT="$(grep -aoE 'R7-DIAG-RESULT=[A-Z-]+' "$RUNNER_TEMP/r7-diag-guest.log" | tail -1 || true)"
  case "$VERDICT" in
    "R7-DIAG-RESULT=REPRODUCED")
      log 'R7 SELinux diagnosis REPRODUCED (the defect is still live on this branch; red evidence captured)'
      break
      ;;
    "R7-DIAG-RESULT=BUILD-OK")
      log 'R7 SELinux diagnosis BUILD-OK (the corrective holds on this branch; green evidence captured)'
      break
      ;;
    *)
      if [ "$attempt" -eq 3 ]; then
        fail "the R7 SELinux diagnosis produced no verdict (guest exit $GUEST_RC)"
      fi
      log "attempt $attempt produced no verdict (guest exit $GUEST_RC); retrying"
      ;;
  esac
  fi
done
set -e
if [ "${LIFECYCLE_FAILURE:-0}" = 1 ]; then
  fail "lifecycle failure (${LIFECYCLE_FAILURE_NAME:-unknown}) terminated the round without accepting a verdict"
fi

if [ "$R7_MODE" = "f12p19a" ] || [ "$R7_MODE" = "f12p19c" ] || [ "$R7_MODE" = "f12p19c-qualify" ] || [ "$R7_MODE" = "refpreflight" ] || [ "$R7_MODE" = "refopt" ]; then
  if [ "$R7_MODE" = "f12p19c" ]; then
    if [ "$F12P19C_STAGE" = "3" ]; then FINAL_TAG='R7-F12P19C-VERDICT='; FINAL_NAME='F12p19c-final';
    else FINAL_TAG="R7-F12P19C-STAGE${F12P19C_STAGE}-VERDICT="; FINAL_NAME="F12p19c-stage${F12P19C_STAGE}"; fi
  elif [ "$R7_MODE" = "f12p19c-qualify" ]; then FINAL_TAG='R7-F12P19C-QUALIFY-VERDICT='; FINAL_NAME='F12p19c-qualify';
  elif [ "$R7_MODE" = "refpreflight" ]; then FINAL_TAG='R7-REF-PREFLIGHT-VERDICT='; FINAL_NAME='Refpreflight';
  elif [ "$R7_MODE" = "refopt" ]; then FINAL_TAG='R7-REF-PREFLIGHT-VERDICT='; FINAL_NAME='Refopt';
  else FINAL_TAG='R7-F12P19A-VERDICT='; FINAL_NAME='F12p19a'; fi
  FINAL_VERDICT="$(grep -aoE "$FINAL_TAG"'(PASS|UNRESOLVED-CONFLICT|UNRESOLVED|FAILED)([^[:cntrl:]]*)' "$RUNNER_TEMP/r7-diag-guest.log" | tail -1 || true)"
  if [ -z "$FINAL_VERDICT" ]; then
    fail "the $FINAL_NAME round produced no machine verdict"
  fi
  case "$(r7_diag_final_exit "$FINAL_VERDICT")" in
    fail)
      log "$FINAL_NAME round non-PASS verdict; failing the job conclusion: $FINAL_VERDICT"
      exit 1
      ;;
    ok)
      log "$FINAL_NAME round complete: $FINAL_VERDICT"
      ;;
    *)
      fail "unknown final exit classification for the $FINAL_NAME round"
      ;;
  esac
fi

# The F12 job conclusion must REFLECT the machine verdict: a FAILED
# (or absent) verdict is a failed gate. The evidence artifacts still
# upload; the workflow-level upload step runs under `if: always()`.
# (Observed cost: the F12 loop terminated on a FAILED verdict but the
# script fell through to exit 0, so the evidence upload masked the
# negative diagnostic in a green job conclusion.)
if [ "$R7_MODE" = "f12p6" ] || [ "$R7_MODE" = "f12p6a" ] || [ "$R7_MODE" = "f12p7" ] || [ "$R7_MODE" = "f12p8" ] || [ "$R7_MODE" = "f12p9" ] || [ "$R7_MODE" = "f12p10" ] || [ "$R7_MODE" = "f12p12" ] || [ "$R7_MODE" = "f12p14" ] || [ "$R7_MODE" = "f12p14a" ] || [ "$R7_MODE" = "f12p14r3" ] || [ "$R7_MODE" = "f12p15" ] || [ "$R7_MODE" = "f12p17" ] || [ "$R7_MODE" = "f12p17b" ] || [ "$R7_MODE" = "f12p18" ]; then
  FINAL_VERDICT="$(grep -aoE 'R7-F12P(6|6A|7|8|9|10|12|14|14A|14R3|15|17B|17)-VERDICT=.*|R7-F12P18-VERDICT=.*' "$RUNNER_TEMP/r7-diag-guest.log" | tail -1 || true)"
  if [ -z "$FINAL_VERDICT" ]; then
    fail "the F12 round produced no machine verdict"
  fi
  case "$(r7_diag_final_exit "$FINAL_VERDICT")" in
    fail)
      log "F12 round verdict is a negative diagnostic; failing the job conclusion: $FINAL_VERDICT"
      exit 1
      ;;
    ok)
      log "F12 round verdict: $FINAL_VERDICT"
      ;;
  esac
fi

# The B′/P21-B job conclusion must REFLECT the machine verdict: a BLOCKED
# or FAIL result is a failed gate (the evidence artifacts still upload; the
# workflow-level upload step runs under `if: always()`).
if [ "$R7_MODE" = "p21b" ]; then
  FINAL_VERDICT="$(grep -aoE 'R7-P21B-VERDICT=.*' "$RUNNER_TEMP/r7-diag-guest.log" | tail -1 || true)"
  if [ -z "$FINAL_VERDICT" ]; then
    fail "the R7 P21-B run produced no machine verdict"
  fi
  if ! bash "$SCRIPT_DIR/release-2.4-r7-p21b-verdict.sh" --gate "$FINAL_VERDICT"; then
    fail "the R7 P21-B gate did not reach P21B-MEASURED: $FINAL_VERDICT"
  fi
  log "R7 P21-B gate: P21B-MEASURED"
fi
if [ "$R7_MODE" = "p21c" ]; then
  FINAL_VERDICT="$(grep -aoE 'R7-P21C-VERDICT=.*' "$RUNNER_TEMP/r7-diag-guest.log" | tail -1 || true)"
  if [ -z "$FINAL_VERDICT" ]; then
    fail "the R7 P21-C run produced no machine verdict"
  fi
  if ! bash "$SCRIPT_DIR/release-2.4-r7-p21c-verdict.sh" --gate "$FINAL_VERDICT"; then
    fail "the R7 P21-C gate did not reach P21C-MEASURED: $FINAL_VERDICT"
  fi
  log "R7 P21-C gate: P21C-MEASURED"
fi

if [ "$R7_MODE" = "p21d" ]; then
  FINAL_VERDICT="$(grep -aoE 'R7-P21D-VERDICT=.*' "$RUNNER_TEMP/r7-diag-guest.log" | tail -1 || true)"
  if [ -z "$FINAL_VERDICT" ]; then
    fail "the R7 P21-D run produced no machine verdict"
  fi
  if ! bash "$SCRIPT_DIR/release-2.4-r7-p21d-verdict.sh" --gate "$FINAL_VERDICT"; then
    fail "the R7 P21-D gate did not reach P21D-MEASURED: $FINAL_VERDICT"
  fi
  log "R7 P21-D gate: P21D-MEASURED"
  # The concurrent negative scenario (r7-p21d-corrective-1) is part of the
  # run's contract: a foreign pathless runc-init AVC inside a proven window
  # must be excluded WITH pid proof, never misattributed.
  CX_VERDICT="$(grep -aoE 'R7-P21D-CX-VERDICT=.*' "$RUNNER_TEMP/r7-diag-guest.log" | tail -1 || true)"
  if [ -z "$CX_VERDICT" ]; then
    fail "the R7 P21-D run produced no concurrent-scenario (cx) machine verdict"
  fi
  if ! bash "$SCRIPT_DIR/release-2.4-r7-p21d-verdict.sh" --cx-gate "$CX_VERDICT"; then
    fail "the R7 P21-D concurrent-scenario gate did not reach P21D-CX-PROVEN: $CX_VERDICT"
  fi
  log "R7 P21-D cx gate: $CX_VERDICT"
fi
if [ "$R7_MODE" = "bprime" ]; then
  FINAL_VERDICT="$(grep -aoE 'R7-BPRIME-VERDICT=.*' "$RUNNER_TEMP/r7-diag-guest.log" | tail -1 || true)"
  if [ -z "$FINAL_VERDICT" ]; then
    fail "the R7 B′ run produced no machine verdict"
  fi
  if ! bash "$SCRIPT_DIR/release-2.4-r7-bprime-verdict.sh" --gate "$FINAL_VERDICT"; then
    fail "the R7 B′ gate did not reach BPRIME-VIABLE: $FINAL_VERDICT"
  fi
  log "R7 B′ gate: BPRIME-VIABLE"
fi
if [ "$R7_MODE" = "p21e" ]; then
  FINAL_VERDICT="$(grep -aoE 'R7-P21E-VERDICT=.*' "$RUNNER_TEMP/r7-diag-guest.log" | tail -1 || true)"
  if [ -z "$FINAL_VERDICT" ]; then
    fail "the R7 P21-E run produced no machine verdict"
  fi
  case "$FINAL_VERDICT" in
    R7-P21E-VERDICT=CAPTURED=[1-9]*) log "R7 P21-E capture gate: $FINAL_VERDICT" ;;
    *) fail "the R7 P21-E capture gate failed: $FINAL_VERDICT" ;;
  esac
  # The host-side specimen validation: every captured config.json must be
  # ONE complete JSON object with no trailing data (the producer's terminal
  # newline allowed), and the extracted MOUNT list (destination/type/source/
  # options only — never the process section) is printed for the report.
  # A zero-valid-specimen outcome fails the gate; the evidence still uploads.
  python3 - "$EVIDENCE_DIR" <<'PYEOF'
import glob, hashlib, json, os, sys

root = sys.argv[1]
paths = sorted(glob.glob(os.path.join(root, "guest-attempt*", "spec-*", "spec-*.json")))
valid = 0
for path in paths:
    with open(path, "rb") as f:
        raw = f.read()
    sha = hashlib.sha256(raw).hexdigest()
    ok = True
    why = ""
    try:
        doc, end = json.JSONDecoder().raw_decode(raw.decode("utf-8"))
        if not isinstance(doc, dict):
            ok, why = False, "not a JSON object"
        elif raw[end:].strip():
            ok, why = False, "trailing data after the JSON object"
    except Exception as exc:  # noqa: BLE001 — the validator reports the reason
        ok, why = False, f"decode failed: {exc}"
    if ok:
        valid += 1
        print(f"VALID {os.path.basename(os.path.dirname(path))}/{os.path.basename(path)} "
              f"size={len(raw)} sha256={sha}")
        for m in doc.get("mounts", []):
            print("  MOUNT dest=%r type=%r source=%r options=%r"
                  % (m.get("destination"), m.get("type"), m.get("source"),
                     m.get("options")))
    else:
        print(f"INVALID {path}: {why}")
if valid == 0:
    print("P21E-SPECIMEN-VALIDATION: FAILED (no complete specimen)")
    sys.exit(1)
print(f"P21E-SPECIMEN-VALIDATION: PASSED ({valid} complete specimen(s))")
PYEOF
fi
