package main

// selinux_builder_policy_test.go protects the P5-S1 builder-domain SELinux
// invariants: the dedicated builder domain and its private file types exist,
// the domain is bound ONLY through the unit file's SELinuxContext (no global
// exec-type auto-transition of the shared binary), the daemon's access into
// the builder trees is exactly the manager-socket transport, the builder
// domain receives no grants toward any daemon-owned or forbidden surface,
// and the deployment lifecycle is the only relabeling owner for the
// builder-owned paths.

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

func readSELinuxPolicyFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%s not found: %v", path, err)
	}
	return string(data)
}

// TestSELinuxPolicyBuilderDomainTypes verifies the .te declares the dedicated
// builder domain with its role membership and the private builder
// runtime/state/exec file types (each as plain file_type — the builder types
// are neither entrypoints for transitions nor relabeled workspaces).
func TestSELinuxPolicyBuilderDomainTypes(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	for _, want := range []string{
		"type docker_helper_builder_t, domain;",
		"role system_r types docker_helper_builder_t;",
		"type docker_helper_builder_runtime_t, file_type;",
		"type docker_helper_builder_state_t, file_type;",
		"type docker_helper_rootlesskit_exec_t, file_type;",
	} {
		if !strings.Contains(policy, want) {
			t.Errorf("SELinux policy must declare %q", want)
		}
	}
}

// TestSELinuxPolicyBuilderNoGlobalExecTransition verifies the policy adds NO
// type_transition INTO the builder domain: the unit file's SELinuxContext= is
// the single binding owner. A transition whose SOURCE is the builder domain
// (the G32 r3 launcher self-reexec) is a different, legitimate shape and does
// not violate the invariant.
func TestSELinuxPolicyBuilderNoGlobalExecTransition(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !strings.HasPrefix(trimmed, "type_transition") {
			continue
		}
		fields := strings.Fields(strings.TrimSuffix(trimmed, ";"))
		// Process-class shape: "type_transition <source> <file>:process <dest>".
		if len(fields) == 4 && strings.Contains(fields[2], ":process") && fields[3] == "docker_helper_builder_t" {
			t.Errorf("no exec-type auto-transition into the builder domain may exist (the unit's SELinuxContext= is the single binding owner): %s", trimmed)
		}
	}
}

// TestSELinuxPolicyBuilderDaemonTransportExact verifies the daemon's access
// into the builder trees is exactly the manager-socket transport: directory
// traversal, the socket-file open/read/write/getattr for manager.sock (the
// runtime ROOT type after the G32 r3 root split) and the per-op buildkitd
// sockets (the per-op runtime type), and the connectto toward the builder
// domain — and no other docker_helper_t grant touches a builder type. The
// daemon keeps zero grants on the operation state type.
func TestSELinuxPolicyBuilderDaemonTransportExact(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	want := []string{
		"allow docker_helper_t docker_helper_builder_runtime_root_t:dir { search };",
		"allow docker_helper_t docker_helper_builder_runtime_root_t:sock_file { getattr open read write };",
		"allow docker_helper_t docker_helper_builder_runtime_t:dir { search };",
		"allow docker_helper_t docker_helper_builder_runtime_t:sock_file { getattr open read write };",
		"allow docker_helper_t docker_helper_builder_t:unix_stream_socket { connectto };",
		"allow docker_helper_t docker_helper_buildkitd_t:unix_stream_socket { connectto };",
	}
	for _, line := range want {
		if !strings.Contains(policy, line) {
			t.Errorf("daemon transport grant missing: %q", line)
		}
	}
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !strings.HasPrefix(trimmed, "allow docker_helper_t docker_helper_builder") {
			continue
		}
		seen := false
		for _, w := range want {
			if trimmed == w {
				seen = true
				break
			}
		}
		if !seen {
			t.Errorf("unexpected daemon grant into the builder trees (transport only): %s", trimmed)
		}
	}
}

// forbiddenBuilderTargets are the surfaces the builder domain must never
// receive a grant toward: the daemon's own trees and types, the admin token
// and config, the Session workspace types (non-home managed and /home), the
// Docker socket and runtime, and the helper's projection/CA/bindfs machinery.
var forbiddenBuilderTargets = []string{
	"container_var_run_t",
	"container_runtime_t",
	"container_runtime_exec_t",
	"docker_helper_admin_token_t",
	"docker_helper_config_t",
	"docker_helper_state_t",
	"docker_helper_runtime_t",
	"docker_helper_workspace_t",
	"docker_helper_trusted_ca_t",
	"docker_helper_ro_projection_t",
	"docker_helper_bindfs_exec_t",
	"docker_helper_t",
	"user_home_type",
	"user_home_dir_t",
}

// allowTargetToken extracts the target type token of one
// "allow <subjectPrefix><target>:<class>" line, or "" when the line does not
// start with the subject prefix.
func allowTargetToken(trimmed, subjectPrefix string) string {
	if !strings.HasPrefix(trimmed, subjectPrefix) {
		return ""
	}
	rest := strings.TrimPrefix(trimmed, subjectPrefix)
	if idx := strings.IndexByte(rest, ':'); idx >= 0 {
		return rest[:idx]
	}
	return ""
}

// builderAllowTarget extracts the target type token of one
// "allow docker_helper_builder_t <target>:<class>" line, or "" when the line
// is not a builder-subject allow rule.
func builderAllowTarget(trimmed string) string {
	return allowTargetToken(trimmed, "allow docker_helper_builder_t ")
}

// TestSELinuxPolicyBuilderIsolation verifies the builder domain receives no
// allow rule toward any forbidden surface (word-exact target matching, so
// docker_helper_builder_state_t is not confused with docker_helper_state_t).
func TestSELinuxPolicyBuilderIsolation(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		target := builderAllowTarget(trimmed)
		if target == "" {
			continue
		}
		for _, forbidden := range forbiddenBuilderTargets {
			if target == forbidden {
				t.Errorf("builder domain must not receive a grant toward %s: %s", forbidden, trimmed)
			}
		}
	}
}

// TestSELinuxPolicyBuilderNoCapabilities verifies the builder domain carries
// no SELinux capability grants: the P4 unit proof froze the manager at
// CapEff 0; the capability floor is owned by the unit's bounding set alone.
func TestSELinuxPolicyBuilderNoCapabilities(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "allow docker_helper_builder_t self:capability") {
			t.Errorf("builder domain must hold no SELinux capability grants: %s", trimmed)
		}
	}
}

// TestSELinuxPolicyBuilderStateRules verifies the builder state-tree grants
// stay exact: the manager's dir rule unchanged from the P5-S1 proof (the
// startup purge's tree traversal + the per-op dir lifecycle), the
// manager's file rule without the lock permission (the lock moved to the
// rootlesskit child domain, P5-S2), and the R7 stop/purge lnk_file rung
// (run 39029159060: the manager's removal of the extracted layer's
// symlink farm after a build that died inside the mount callback — the
// per-inode unlink hook that lets the STOP converge; readlink stays
// closed until its own evidence rung). The child's own state-tree grants
// are the rootlesskit-attributed evidence surface: the rootlesskit-state
// dir lifecycle plus the state-lock flock, without unlink/rmdir (the
// purge owns removal) and with the child's own api.sock socket lifecycle.
func TestSELinuxPolicyBuilderStateRules(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	for _, want := range []string{
		"allow docker_helper_builder_t docker_helper_builder_state_t:dir { getattr search read open write add_name remove_name create rmdir setattr };",
		"allow docker_helper_builder_t docker_helper_builder_state_t:file { create read write open getattr setattr unlink };",
		"allow docker_helper_builder_t docker_helper_builder_state_t:lnk_file unlink;",
		"allow docker_helper_rootlesskit_t docker_helper_builder_state_t:dir { search getattr read open write add_name remove_name lock rmdir };",
		"allow docker_helper_rootlesskit_t docker_helper_builder_state_t:file { create open read write getattr setattr lock unlink };",
		"allow docker_helper_rootlesskit_t docker_helper_builder_state_t:sock_file { create unlink };",
	} {
		if !strings.Contains(policy, want) {
			t.Errorf("the builder state-tree grant must be exact: %q", want)
		}
	}
	// The manager's state-tree lnk_file surface is exactly the ONE bare
	// unlink rule (the run-39029159060 stop-convergence hook): no second
	// rule, no widened permission set, no readlink — the lnk_file:read
	// denials of the same run are recorded in the module's evidence
	// comment and stay CLOSED until they prove necessary for the
	// convergence on their own live rung.
	lnkCount := 0
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || !strings.HasPrefix(trimmed, "allow docker_helper_builder_t docker_helper_builder_state_t:lnk_file") {
			continue
		}
		lnkCount++
		if trimmed != "allow docker_helper_builder_t docker_helper_builder_state_t:lnk_file unlink;" {
			t.Errorf("the manager's state-tree lnk_file authority must be exactly the ONE bare unlink rule (no second bit — lnk_file:read stays closed until its own rung): %s", trimmed)
		}
	}
	// The missing-rule mutation: a module without the rule fails the
	// exact-once check above (found 0); an extra or reshaped rule fails
	// the exact-shape check above.
	if lnkCount != 1 {
		t.Errorf("the manager's state-tree lnk_file grant must exist exactly once, found %d", lnkCount)
	}
}

// TestSELinuxPolicyBuilderRuncDirectoryAuthority pins the exact
// directory authority and transition sources for the runc subtree.
func TestSELinuxPolicyBuilderRuncDirectoryAuthority(t *testing.T) {
	te := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	want := map[string]int{
		"type docker_helper_builder_runc_dir_t, file_type;":                                                                                  1,
		"allow docker_helper_builder_t docker_helper_builder_runc_dir_t:dir { relabelto };":                                                  1,
		"allow docker_helper_builder_t docker_helper_builder_runc_dir_t:dir { getattr search read open write remove_name rmdir setattr };":   1,
		"allow init_t docker_helper_builder_runc_dir_t:dir { rmdir write remove_name setattr };":                                             1,
		"allow docker_helper_buildkitd_t docker_helper_builder_runc_dir_t:dir { getattr search write add_name create remove_name setattr };": 1,
		"type_transition docker_helper_buildkitd_t docker_helper_builder_runc_dir_t:dir docker_helper_builder_runc_dir_t;":                   1,
		`type_transition docker_helper_buildkitd_t docker_helper_builder_runc_dir_t:fifo_file docker_helper_builder_runtime_t "exec.fifo";`:  1,
		"type_transition docker_helper_buildkitd_t docker_helper_builder_runc_dir_t:file docker_helper_builder_runc_state_t;":                1,
	}
	for _, line := range strings.Split(te, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") || !strings.Contains(line, "docker_helper_builder_runc_dir_t") {
			continue
		}
		if want[line] != 1 {
			t.Errorf("unexpected or duplicate runc-directory rule: %s", line)
			continue
		}
		want[line]--
	}
	for line, remaining := range want {
		if remaining != 0 {
			t.Errorf("missing runc-directory rule: %s", line)
		}
	}
}

// TestSELinuxPolicyBuilderRuntimeFifoRecovery verifies the R7 recovery
// rung (UAT run 39307799540 at 25df1eb1): the manager's ONE bare
// fifo_file { unlink } rule on the categorized runtime tree — the
// analog of the state-tree lnk_file recovery rung (run 39029159060),
// one lifecycle stage later. Without it the created exec.fifo survives
// every remover (runc's failure path, the manager's cleanup retries,
// systemd's stop-time removal — the latter two recorded in the module's
// evidence comment, the latter NOT granted), removeInstanceDirs never
// converges, the startup purge fails closed, build admission stays
// closed and every later build returns the API 500 instead of its own
// result. The invariant set:
//   - exactly the ONE bare unlink singleton for the manager; no
//     setattr/read/write/open/getattr/append/ioctl/create (setattr is
//     the chmod rung's separate permission, granted on the buildkitd's
//     own create singleton only — never on the manager's rule), no
//     parallel rule, no brace-form alias;
//   - no OTHER subject gains a runtime-tree or runtime-root fifo
//     authority: not the buildkitd beyond its own { create setattr }
//     singleton, not init_t (systemd's independent cleanup contract
//     needs its own causal proof), not the daemon, the launcher, the
//     flow or any container/untrusted domain;
//   - no wrong target: the categorized state tree, the SHARED runtime
//     root and generic types gain no fifo unlink from any subject;
//   - no wrong class: the manager's file/sock_file/lnk_file/dir
//     inventories stay byte-unchanged.

// TestSELinuxPolicyBuilderRuncStateAuthority pins the R7 MNB23 delta:
// the dedicated type for the ordinary files of the per-op runtime tree's
// runc state plane (diag run 44500052007, AVC 1217: denied { create }
// name="state-1942865667" from docker_helper_buildkitd_t:s0:c1 toward
// docker_helper_builder_runtime_t:s0:c1). The invariant set:
//   - exactly ONE buildkitd file-cycle rule on the dedicated type, the
//     exact { create open read write rename getattr unlink } set (the
//     saveState confirmed AVC + the code-derived loadState/watchState/
//     destroyState surface; setattr/lock/append/map/execute/ioctl stay
//     closed);
//   - exactly ONE creation transition (source-scoped buildkitd_t,
//     parent-scoped runc_dir_t:file) onto the dedicated type; the
//     runtime-tree file surface from the buildkitd stays UNGRANTED and
//     the transition never name-scopes (saveState's temp name carries
//     a random suffix);
//   - exactly ONE manager unlink singleton and ONE init_t unlink
//     singleton over the dedicated type (the per-op teardown owners);
//   - no other subject, no other class (dir/lnk_file/sock_file/fifo),
//     no FC row for the type, no runtime_t:file buildkitd grant, no
//     wrong-target variant anywhere in the module.
func TestSELinuxPolicyBuilderRuncStateAuthority(t *testing.T) {
	te := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	const (
		canonicalCycle      = "allow docker_helper_buildkitd_t docker_helper_builder_runc_state_t:file { create open read write rename getattr unlink };"
		canonicalTransition = "type_transition docker_helper_buildkitd_t docker_helper_builder_runc_dir_t:file docker_helper_builder_runc_state_t;"
		canonicalManager    = "allow docker_helper_builder_t docker_helper_builder_runc_state_t:file unlink;"
		canonicalInit       = "allow init_t docker_helper_builder_runc_state_t:file unlink;"
	)
	if !strings.Contains(te, "type docker_helper_builder_runc_state_t, file_type;") {
		t.Error("the runc-state type must be declared with the file_type attribute")
	}
	cycleCount, transitionCount, managerCount, initCount := 0, 0, 0, 0
	for _, line := range strings.Split(te, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		switch {
		case strings.HasPrefix(trimmed, "type_transition ") && strings.Contains(trimmed, "docker_helper_builder_runc_state_t"):
			transitionCount++
			if trimmed != canonicalTransition {
				t.Errorf("the runc-state creation transition must be the exact source-scoped, parent-scoped, unname-scoped rule: %s", trimmed)
			}
		case strings.HasPrefix(trimmed, "allow ") && strings.Contains(trimmed, "docker_helper_builder_runc_state_t"):
			switch {
			case strings.Contains(trimmed, " docker_helper_builder_runc_state_t:file "):
				switch {
				case strings.Contains(trimmed, " docker_helper_buildkitd_t "):
					cycleCount++
					if trimmed != canonicalCycle {
						t.Errorf("the buildkitd runc-state file-cycle grant must be the one exact rule: %s", trimmed)
					}
				case strings.Contains(trimmed, " docker_helper_builder_t "):
					managerCount++
					if trimmed != canonicalManager {
						t.Errorf("the manager's runc-state surface is exactly the ONE bare unlink singleton: %s", trimmed)
					}
				case strings.Contains(trimmed, " init_t "):
					initCount++
					if trimmed != canonicalInit {
						t.Errorf("init_t's runc-state surface is exactly the ONE bare unlink singleton: %s", trimmed)
					}
				default:
					t.Errorf("no other subject may hold a runc-state file authority: %s", trimmed)
				}
			default:
				t.Errorf("the runc-state authority is the file class only (no dir/lnk_file/sock_file/fifo surface): %s", trimmed)
			}
		}
	}
	if cycleCount != 1 {
		t.Errorf("the buildkitd runc-state file-cycle grant must exist exactly once, found %d", cycleCount)
	}
	if transitionCount != 1 {
		t.Errorf("the runc-state creation transition must exist exactly once, found %d", transitionCount)
	}
	if managerCount != 1 {
		t.Errorf("the manager runc-state unlink singleton must exist exactly once, found %d", managerCount)
	}
	if initCount != 1 {
		t.Errorf("the init_t runc-state unlink singleton must exist exactly once, found %d", initCount)
	}
	// The module stays free of a buildkitd file grant on the runtime
	// tree: the standing freeze covers it; assert explicitly here too.
	const violationProbe = "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:file"
	for _, line := range strings.Split(te, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, violationProbe+" ") {
			t.Errorf("the buildkitd must hold NO file authority on the runtime tree (the dedicated type owns the cycle): %s", trimmed)
		}
	}
	fc := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.fc")
	if strings.Contains(fc, "docker_helper_builder_runc_state_t") {
		t.Error("the runc-state type is creation-assigned only and must not carry an fc row")
	}
}

// TestSELinuxPolicyBuilderRuntimeFifoRecovery verifies the R7 recovery
// rung (UAT run 39307799540 at 25df1eb1): the manager's ONE bare
// fifo_file { unlink } rule on the categorized runtime tree — the
// analog of the state-tree lnk_file recovery rung (run 39029159060),
// one lifecycle stage later. Without it the created exec.fifo survives
// every remover (runc's failure path, the manager's cleanup retries,
// systemd's stop-time removal — the latter two recorded in the module's
// evidence comment, the latter NOT granted), removeInstanceDirs never
// converges, the startup purge fails closed, build admission stays
// closed and every later build returns the API 500 instead of its own
// result. The invariant set:
//   - exactly the ONE bare unlink singleton for the manager; no
//     setattr/read/write/open/getattr/append/ioctl/create (setattr is
//     the chmod rung's separate permission, granted on the buildkitd's
//     own create singleton only — never on the manager's rule), no
//     parallel rule, no brace-form alias;
//   - no OTHER subject gains a runtime-tree or runtime-root fifo
//     authority: not the buildkitd beyond its own { create setattr }
//     singleton, not init_t (systemd's independent cleanup contract
//     needs its own causal proof), not the daemon, the launcher, the
//     flow or any container/untrusted domain;
//   - no wrong target: the categorized state tree, the SHARED runtime
//     root and generic types gain no fifo unlink from any subject;
//   - no wrong class: the manager's file/sock_file/lnk_file/dir
//     inventories stay byte-unchanged.
func TestSELinuxPolicyBuilderRuntimeFifoRecovery(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	const (
		canonicalUnlink = "allow docker_helper_builder_t docker_helper_builder_runtime_t:fifo_file unlink;"
		canonicalCreate = "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:fifo_file { create setattr };"
	)
	// checkPolicy recomputes the full invariant set over any policy text:
	// exactly ONE manager unlink singleton, exactly ONE buildkitd
	// { create setattr } singleton, and NO other fifo_file rule naming
	// either runtime type from any subject.
	checkPolicy := func(text string) (failed bool, reason string) {
		unlinkCount, createCount := 0, 0
		for _, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			if !strings.HasPrefix(trimmed, "allow ") || !strings.Contains(trimmed, ":fifo_file ") {
				continue
			}
			// The manager's OWN fifo authority is exactly the ONE
			// runtime-tree unlink rule: any other manager fifo rule (any
			// other target — the shared root, the state tree, a generic
			// type) is the wrong-target shape.
			if strings.Contains(trimmed, "docker_helper_builder_t ") && strings.Contains(trimmed, ":fifo_file ") && trimmed != canonicalUnlink {
				return true, "the manager's fifo authority is exactly the ONE runtime-tree unlink rule: " + trimmed
			}
			// The invariant owns the builder trees' fifo surface for the
			// other subjects too; the daemon's usr_t/workspace_t relabel
			// pairs are other owners' surfaces.
			if !strings.Contains(trimmed, "docker_helper_builder_runtime") &&
				!strings.Contains(trimmed, "docker_helper_builder_state_t") {
				continue
			}
			switch trimmed {
			case canonicalUnlink:
				unlinkCount++
			case canonicalCreate:
				createCount++
			default:
				return true, "non-canonical builder-tree fifo_file rule: " + trimmed
			}
		}
		if unlinkCount != 1 {
			return true, "the manager's unlink singleton count is not exactly one"
		}
		if createCount != 1 {
			return true, "the buildkitd's { create setattr } singleton count is not exactly one"
		}
		return false, ""
	}
	if failed, reason := checkPolicy(policy); failed {
		t.Errorf("the committed policy violates the runtime-tree fifo recovery invariants: %s", reason)
	}
	// The removal must actually remove the singleton, and its absence
	// must trip the exact-once check.
	withoutUnlink := strings.Replace(policy, canonicalUnlink+"\n", "", 1)
	if withoutUnlink == policy {
		t.Fatal("the standing manager fifo unlink line was not found for the removal mutation")
	}
	if failed, _ := checkPolicy(withoutUnlink); !failed {
		t.Error("the missing-unlink mutation must trip the runtime-tree fifo recovery invariants")
	}
	// Mutation guards: every forbidden shape must trip the invariant set.
	for _, mut := range []struct {
		name string
		rule string
	}{
		{"parallel duplicate of the unlink singleton", canonicalUnlink + "\n"},
		{"setattr ride-along (the chmod rung's permission must never join the manager's rule)", "allow docker_helper_builder_t docker_helper_builder_runtime_t:fifo_file { unlink setattr };\n"},
		{"read ride-along", "allow docker_helper_builder_t docker_helper_builder_runtime_t:fifo_file { unlink read };\n"},
		{"write ride-along", "allow docker_helper_builder_t docker_helper_builder_runtime_t:fifo_file { unlink write };\n"},
		{"open ride-along", "allow docker_helper_builder_t docker_helper_builder_runtime_t:fifo_file { unlink open };\n"},
		{"getattr ride-along", "allow docker_helper_builder_t docker_helper_builder_runtime_t:fifo_file { unlink getattr };\n"},
		{"create ride-along (the buildkitd rung's shape)", "allow docker_helper_builder_t docker_helper_builder_runtime_t:fifo_file { unlink create };\n"},
		{"bare create second rule (the manager must not create fifos)", "allow docker_helper_builder_t docker_helper_builder_runtime_t:fifo_file create;\n"},
		{"brace-single-perm alias of the bare rule", "allow docker_helper_builder_t docker_helper_builder_runtime_t:fifo_file { unlink };\n"},
		{"wrong source (the buildkitd)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:fifo_file unlink;\n"},
		{"wrong source (init_t, systemd's stop-time removal)", "allow init_t docker_helper_builder_runtime_t:fifo_file unlink;\n"},
		{"wrong source (the daemon)", "allow docker_helper_t docker_helper_builder_runtime_t:fifo_file unlink;\n"},
		{"wrong source (the launcher)", "allow docker_helper_builder_launcher_t docker_helper_builder_runtime_t:fifo_file unlink;\n"},
		{"wrong source (the flow)", "allow docker_helper_rootlesskit_t docker_helper_builder_runtime_t:fifo_file unlink;\n"},
		{"wrong target (the categorized state tree)", "allow docker_helper_builder_t docker_helper_builder_state_t:fifo_file unlink;\n"},
		{"wrong target (the SHARED runtime root)", "allow docker_helper_builder_t docker_helper_builder_runtime_root_t:fifo_file unlink;\n"},
		{"wrong target (a generic type)", "allow docker_helper_builder_t tmp_t:fifo_file unlink;\n"},
		{"shared runtime root fifo from the buildkitd", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_root_t:fifo_file create;\n"},
		{"shared runtime root fifo from init_t", "allow init_t docker_helper_builder_runtime_root_t:fifo_file unlink;\n"},
	} {
		if failed, _ := checkPolicy(policy + mut.rule); !failed {
			t.Errorf("mutation %q must trip the runtime-tree fifo recovery invariants", mut.name)
		}
	}
	// The standing inventories stay byte-unchanged, each exactly once.
	for _, want := range []string{
		"allow docker_helper_builder_t docker_helper_builder_runtime_t:dir { getattr search read open write add_name remove_name create rmdir setattr };",
		"allow docker_helper_builder_t docker_helper_builder_runtime_t:sock_file { create getattr setattr unlink };",
		"allow docker_helper_builder_t docker_helper_builder_runtime_t:file { create read write open getattr setattr unlink };",
		"allow docker_helper_builder_t docker_helper_builder_state_t:lnk_file unlink;",
	} {
		count := 0
		for _, line := range strings.Split(policy, "\n") {
			if strings.TrimSpace(line) == want {
				count++
			}
		}
		if count != 1 {
			t.Errorf("the standing manager inventory drifted (count %d): %s", count, want)
		}
	}
}

// TestSELinuxPolicyLauncherChainRootlesskitTransition verifies the G32 r3
// launch chain: the only production transition into the flow domain is the
// launcher edge (builder_t self-reexec -> docker_helper_builder_launcher_t
// -> rootlesskit_t, the forced setexeccon context), the legacy direct
// launch rules are gone, and the launcher domain carries exactly the
// structural chain grants.
func TestSELinuxPolicyLauncherChainRootlesskitTransition(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	for _, want := range []string{
		"type docker_helper_rootlesskit_t, domain;",
		"role system_r types docker_helper_rootlesskit_t;",
		"type docker_helper_builder_launcher_t, domain;",
		"role system_r types docker_helper_builder_launcher_t;",
		// Hop 1: the manager's self-reexec transitions into the launcher domain.
		"type_transition docker_helper_builder_t docker_helper_exec_t:process docker_helper_builder_launcher_t;",
		"allow docker_helper_builder_t docker_helper_builder_launcher_t:process { transition };",
		// The R2 live startup grants: execute on the shared entry image and
		// the inherited inst.diag pipe write (launcher-stage mirror of the
		// rootlesskit diag contract below).
		"allow docker_helper_builder_launcher_t docker_helper_exec_t:file { entrypoint read open getattr map execute };",
		// The launcher's own forced-context write; the manager carries none.
		"allow docker_helper_builder_launcher_t self:process { setexec };",
		"allow docker_helper_builder_launcher_t docker_helper_builder_t:fifo_file { write };",
		// Hop 2: the only transition into the flow domain.
		"type_transition docker_helper_builder_launcher_t docker_helper_rootlesskit_exec_t:process docker_helper_rootlesskit_t;",
		"allow docker_helper_builder_launcher_t docker_helper_rootlesskit_t:process { transition };",
		"allow docker_helper_builder_launcher_t docker_helper_rootlesskit_exec_t:file { execute read open getattr };",
		// The flow domain's own entry file (keyed to the target domain; reused
		// unchanged by the launcher edge).
		"allow docker_helper_rootlesskit_t docker_helper_rootlesskit_exec_t:file { entrypoint read open execute execute_no_trans getattr map };",
	} {
		if !strings.Contains(policy, want) {
			t.Errorf("SELinux policy must carry the launch-chain rule: %q", want)
		}
	}
	// The legacy direct launch path must be GONE (G32 r3 I9): no manager
	// rootlesskit exec grant, no direct builder_t -> rootlesskit_t transition.
	for _, gone := range []string{
		"allow docker_helper_builder_t docker_helper_rootlesskit_exec_t:file { execute read open };",
		"type_transition docker_helper_builder_t docker_helper_rootlesskit_exec_t:process docker_helper_rootlesskit_t;",
		"allow docker_helper_builder_t docker_helper_rootlesskit_t:process { transition };",
		"allow docker_helper_builder_t docker_helper_rootlesskit_exec_t:file { read open execute execute_no_trans getattr map };",
	} {
		if strings.Contains(policy, gone) {
			t.Errorf("the legacy direct launch rule must not exist: %q", gone)
		}
	}
	// The manager must hold no setexec authority and no execute grant on the
	// rootlesskit entry type: the launch path is launcher-only.
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "allow docker_helper_builder_t self:process") {
			t.Errorf("the manager domain must hold no self:process grant (setexec is launcher-only): %s", trimmed)
		}
		if strings.HasPrefix(trimmed, "allow docker_helper_builder_t docker_helper_rootlesskit_exec_t") {
			t.Errorf("the manager domain must hold no rootlesskit exec grant: %s", trimmed)
		}
	}
	// Single-entrypoint inventory: exactly one production type_transition
	// targets the flow domain, and it is the launcher edge on the
	// rootlesskit exec type.
	_, transitions := parseSELinuxRules(policy)
	rootlesskitTransitions := 0
	for _, tr := range transitions {
		if tr.dest != "docker_helper_rootlesskit_t" {
			continue
		}
		rootlesskitTransitions++
		if tr.source != "docker_helper_builder_launcher_t" || tr.entry != "docker_helper_rootlesskit_exec_t" || tr.class != "process" {
			t.Errorf("the only transition into the flow domain is the launcher edge, got: type_transition %s %s:%s %s", tr.source, tr.entry, tr.class, tr.dest)
		}
	}
	if rootlesskitTransitions != 1 {
		t.Errorf("exactly one type_transition into the flow domain may exist, found %d", rootlesskitTransitions)
	}
}

// s15LauncherCgroupViolations returns one violation per broken S15
// invariant: the launcher's cgroup2-root traversal grant (the launch-chain
// closure item, explicitly NOT a 4C staircase permission) must be EXACTLY
// the ONE bare dir { search } rule — search only, never a cgroup bundle —
// with NO launcher cgroup_t:file rule at all (the launcher dies at the
// execve before any cpu.max read), NO launcher cgroup_t:filesystem
// getattr (the buildkitd cgroup statfs probe is a different pair, owned
// by its own R7 rung — never the launcher's), and
// the three standing cgroup subjects (the daemon, the builder, the
// rootlesskit child) unchanged at their own bare { search } dir
// singletons. The buildkitd-named allow count is pinned as an edit
// tripwire: it was exactly nine through the S15 phase; the R7 full-gate
// corrective has grown it to twenty-six with every added rule owned by
// the buildkitdIdentityViolations enumeration (the manager child-lifecycle
// { signull signal } authority, the daemon's per-op BuildKit endpoint
// { connectto } peer edge, and the rung-by-rung staircase grants recorded
// in the module's R7 evidence comments).
// A buildkitd-named rider on the LAUNCHER cgroup surface is still
// forbidden by the launcher assertions above; the count pin catches any
// unreviewed bulk drift.
func s15LauncherCgroupViolations(policy string) []string {
	var violations []string
	const canonicalS15 = "allow docker_helper_builder_launcher_t cgroup_t:dir { search };"
	s15Count := 0
	var launcherCgroupLines []string
	buildkitdNamedAllow := 0
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "allow ") {
			continue
		}
		if strings.Contains(trimmed, "docker_helper_buildkitd") {
			buildkitdNamedAllow++
		}
		if !strings.HasPrefix(trimmed, "allow docker_helper_builder_launcher_t cgroup_t:") {
			continue
		}
		launcherCgroupLines = append(launcherCgroupLines, trimmed)
		if trimmed == canonicalS15 {
			s15Count++
		}
	}
	if s15Count != 1 {
		violations = append(violations, fmt.Sprintf("the launcher cgroup dir search grant must exist EXACTLY once in the canonical bare-singleton form, found %d", s15Count))
	}
	for _, l := range launcherCgroupLines {
		if l == canonicalS15 {
			continue
		}
		violations = append(violations, fmt.Sprintf("no launcher cgroup rule beyond the ONE bare dir { search } S15 grant may exist (no dir rider, no file class, no filesystem class): %s", l))
	}
	// The three standing cgroup subjects stay exactly their own owners.
	for _, want := range []string{
		"allow docker_helper_t cgroup_t:dir { search };",
		"allow docker_helper_builder_t cgroup_t:dir { search };",
		"allow docker_helper_rootlesskit_t cgroup_t:dir { search };",
	} {
		if !strings.Contains(policy, want) {
			violations = append(violations, fmt.Sprintf("the standing cgroup owner drifted (must stay exactly its bare { search } dir singleton): %s", want))
		}
	}
	if buildkitdNamedAllow != 61 {
		violations = append(violations, fmt.Sprintf("the buildkitd-named allow count must stay exactly 61 (the S15 phase had exactly 9; R7 added the manager child-lifecycle rule, the per-op endpoint peer edge, the rootlesskit parent's buildkitd child-authority rule the buildkitd temp-dir lifecycle rule, the payload cap_userns sys_admin+chown rule, the source-superblock remount/unmount rule, the /tmp file-create rule, the outbound udp/tcp client pair, the registry port-class dial, the trust-anchor read pair, the runtime-tree symlink-create, the snapshot-tree symlink pair, the user-namespace probe getattr, the unprivileged-mount-flags statfs getattr, the OCI-worker process-group setup rule, the cgroup2 root traversal singleton, the cgroup2 statfs detection filesystem getattr singleton, the runtime-tree exec.fifo fifo_file { create setattr } singleton (widened in place by the setattr rung), the P1 runc-memfd file write corrective (docker_helper_runc_memfd_t:file write), the P2 runc-memfd file setattr corrective (docker_helper_runc_memfd_t:file setattr) and the P3 runc-memfd file execute corrective (docker_helper_runc_memfd_t:file execute) and the P4 runc-memfd atomic { read open } corrective and the P5 runc-memfd execute_no_trans corrective and the P6 runc-memfd map corrective (docker_helper_runc_memfd_t:file map) and the P7 buildkitd cgroup_t:file read singleton (docker_helper_buildkitd_t cgroup_t:file read) and the P8 buildkitd cgroup_t:file open singleton (docker_helper_buildkitd_t cgroup_t:file open) and the P9 buildkitd nsfs_t:file read singleton (docker_helper_buildkitd_t nsfs_t:file read) and the P10 buildkitd nsfs_t:file open singleton (docker_helper_buildkitd_t nsfs_t:file open), the P11 buildkitd self:cap_userns sys_chroot singleton (docker_helper_buildkitd_t self:cap_userns sys_chroot), and the P12 buildkitd self:key view singleton (docker_helper_buildkitd_t self:key view), the P13 buildkitd self:key setattr singleton (docker_helper_buildkitd_t self:key setattr), and the P14 buildkitd root_t:dir mounton singleton (docker_helper_buildkitd_t root_t:dir mounton), and the P15 buildkitd proc_t:filesystem mount singleton (docker_helper_buildkitd_t proc_t:filesystem mount), and the P16 buildkitd tmpfs_t:filesystem mount singleton (docker_helper_buildkitd_t tmpfs_t:filesystem mount), and the P17 buildkitd tmpfs_t:dir create singleton (docker_helper_buildkitd_t tmpfs_t:dir create), and the P18 buildkitd tmpfs_t:dir mounton singleton (docker_helper_buildkitd_t tmpfs_t:dir mounton), and the P19 buildkitd devpts_t:filesystem mount singleton (docker_helper_buildkitd_t devpts_t:filesystem mount), and the P20 buildkitd builder_state_t:file mounton singleton (docker_helper_buildkitd_t docker_helper_builder_state_t:file mounton), and the P21-B devnode file-create singleton (docker_helper_buildkitd_t docker_helper_devnode_t:file create), and the P21-C devnode open-completion pair (docker_helper_buildkitd_t docker_helper_devnode_t:file { read open }), and the P21-D devnode bind-mount mounton singleton (docker_helper_buildkitd_t docker_helper_devnode_t:file mounton), and the P21-E-R3-P1 trusted dev-prep wrapper-inspection quartet (the state-root traversal singleton docker_helper_buildkitd_t docker_helper_state_t:dir search, and the prepared-tree metadata-inspection rows docker_helper_buildkitd_t docker_helper_devprep_t:dir { search getattr } and docker_helper_buildkitd_t docker_helper_devprep_t:chr_file getattr and docker_helper_buildkitd_t docker_helper_devprep_t:lnk_file getattr), and the R4-P3-P6-M3 wrapper destination dir mounton singleton (docker_helper_buildkitd_t docker_helper_devprep_t:dir mounton — the real-runc devpts overmount rung, M2 audit 1794575580.301:1231); and the MNB23 runc-state file-cycle rule (docker_helper_buildkitd_t -> docker_helper_builder_runc_state_t:file { create open read write rename getattr unlink }); and the MNB41 wrapper policy-check pair (docker_helper_buildkitd_t -> security_t:file { getattr open read write } and docker_helper_buildkitd_t -> security_t:security { check_context read_policy } — the MNB40a/MNB40b measured necessary-and-sufficient set; the measured-unnecessary dir search stays ungranted); a NON-buildkitd S15 rule never trips it), found %d", buildkitdNamedAllow))
	}
	return violations
}

// TestSELinuxPolicyBuildkitdCgroupAuthority pins the buildkitd domain's
// cgroup_t authority at EXACTLY the three canonical singletons, each its
// own proven surface:
//   - the R7 cgroup2 root traversal rung's ONE bare dir { search }
//     singleton (UAT run 39142656535's ordered denial wave) — no dir
//     rider (getattr/read/open/write/add_name/remove_name/rmdir/rename/
//     mounton);
//   - the R7 cgroup2 statfs detection rung's ONE bare filesystem
//     getattr singleton (UAT runs 39163362751 serial 1329 /
//     39168003071 serial 1334 + the pinned opencontainers/cgroups
//     v0.0.6 source proof: the denied statfs misdrives
//     IsCgroup2UnifiedMode into the erroneous v1 fallback whose
//     "no cgroup mount found in mountinfo" is the runtime's own
//     fatal) — no filesystem rider (mount/remount/unmount/relabelfrom/
//     relabelto/associate/quotamod/quotaget), no brace-form alias of
//     the bare rule;
//   - the R7 P7 cgroup-controllers read rung's ONE bare file read
//     singleton (UAT run 41141011880 serials 1336/1337/10353/10354 +
//     the pinned opencontainers/cgroups fs2 source proof:
//     supportedControllers()'s openat2 of /sys/fs/cgroup/
//     cgroup.controllers is the rootless cgroup stage's required
//     environment probe; its EACCES fails Apply and the parent's
//     cleanup kills the proven-started exeseal init child before its
//     first userspace syscall) — no file rider (write/append/lock/
//     create/setattr/unlink/execute/map/relabel*), no brace-form alias,
//     no merged { read open } (the standing subjects' pair shape);
//   - the R7 P8 cgroup-file open rung's ONE bare file open singleton
//     (UAT run 41181407043 + the loaded-policy dontaudit introspection:
//     the base policy's dontaudit domain cgroup_t:file { ... open ... }
//     silences the open-completion hook's TE denial — selinux_file_open
//     fires only once the read check passes, so read and open are TWO
//     sequentially reached checks, never one atomic check) — the two
//     rules stay separate singletons, never merged into { read open };
//   - no other domain gains a cgroup rule, and no rule is a
//     duplication of any other cgroup grant.
func TestSELinuxPolicyBuildkitdCgroupAuthority(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	const (
		canonicalTraversal = "allow docker_helper_buildkitd_t cgroup_t:dir { search };"
		canonicalStatfs    = "allow docker_helper_buildkitd_t cgroup_t:filesystem getattr;"
		canonicalReadFile  = "allow docker_helper_buildkitd_t cgroup_t:file read;"
		canonicalOpenFile  = "allow docker_helper_buildkitd_t cgroup_t:file open;"
	)
	// The standing cgroup subjects keep exactly their own authorities;
	// no NEW domain joined and no standing authority widened.
	want := map[string][]string{
		"docker_helper_t":                  {"allow docker_helper_t cgroup_t:dir { search };", "allow docker_helper_t cgroup_t:file { read open };"},
		"docker_helper_builder_t":          {"allow docker_helper_builder_t cgroup_t:dir { search };", "allow docker_helper_builder_t cgroup_t:file { read open };"},
		"docker_helper_rootlesskit_t":      {"allow docker_helper_rootlesskit_t cgroup_t:dir { search };", "allow docker_helper_rootlesskit_t cgroup_t:file { read open };", "allow docker_helper_rootlesskit_t cgroup_t:dir mounton;"},
		"docker_helper_builder_launcher_t": {"allow docker_helper_builder_launcher_t cgroup_t:dir { search };"},
	}
	// checkPolicy recomputes the full invariant set over any policy text
	// (the baseline and every mutation): exactly one canonical buildkitd
	// traversal singleton, exactly one canonical statfs singleton, no
	// other buildkitd cgroup rule, every standing owner's authority
	// present EXACTLY once, and no unknown cgroup rule.
	checkPolicy := func(text string) (failed bool, reason string) {
		traversal := 0
		statfs := 0
		readFile := 0
		openFile := 0
		var others []string
		for _, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			if !strings.HasPrefix(trimmed, "allow ") || !strings.Contains(trimmed, "cgroup_t:") {
				continue
			}
			if strings.Contains(trimmed, "docker_helper_buildkitd_t") {
				switch trimmed {
				case canonicalTraversal:
					traversal++
				case canonicalStatfs:
					statfs++
				case canonicalReadFile:
					readFile++
				case canonicalOpenFile:
					openFile++
				default:
					return true, "non-canonical buildkitd cgroup rule: " + trimmed
				}
			} else {
				others = append(others, trimmed)
			}
		}
		if traversal != 1 {
			return true, "the canonical traversal singleton count is not exactly one"
		}
		if statfs != 1 {
			return true, "the canonical statfs singleton count is not exactly one"
		}
		if readFile != 1 {
			return true, "the canonical read singleton count is not exactly one"
		}
		if openFile != 1 {
			return true, "the canonical open singleton count is not exactly one"
		}
		known := map[string]int{}
		for _, rules := range want {
			for _, rule := range rules {
				known[rule] = 0
			}
		}
		for _, l := range others {
			n, ok := known[l]
			if !ok {
				return true, "unknown cgroup rule: " + l
			}
			known[l] = n + 1
		}
		for rule, n := range known {
			if n != 1 {
				return true, "the standing cgroup authority drifted (count " + fmt.Sprint(n) + "): " + rule
			}
		}
		return false, ""
	}
	if failed, reason := checkPolicy(policy); failed {
		t.Errorf("the committed policy violates the buildkitd cgroup authority invariants: %s", reason)
	}
	// Mutations: every forbidden shape must trip the invariant set.
	// target "" appends the rule; "traversal"/"statfs"/"readFile" names
	// the singleton a removal ("") or a displacement ("REPLACE:...")
	// acts on.
	singleton := map[string]string{"traversal": canonicalTraversal, "statfs": canonicalStatfs, "readFile": canonicalReadFile, "openFile": canonicalOpenFile}
	for _, mut := range []struct {
		name   string
		target string
		rule   string
	}{
		{"missing search (the traversal singleton removed)", "traversal", ""},
		{"missing statfs getattr (the detection singleton removed)", "statfs", ""},
		{"missing cgroup.controllers read (the P7 rung removed)", "readFile", ""},
		{"missing cgroup file open (the P8 rung removed)", "openFile", ""},
		{"parallel duplicate search", "", "allow docker_helper_buildkitd_t cgroup_t:dir { search };\n"},
		{"parallel duplicate statfs getattr", "", "allow docker_helper_buildkitd_t cgroup_t:filesystem getattr;\n"},
		{"parallel duplicate file read", "", "allow docker_helper_buildkitd_t cgroup_t:file read;\n"},
		{"parallel duplicate file open", "", "allow docker_helper_buildkitd_t cgroup_t:file open;\n"},
		{"dir getattr rider", "", "allow docker_helper_buildkitd_t cgroup_t:dir { getattr };\n"},
		{"dir read rider", "", "allow docker_helper_buildkitd_t cgroup_t:dir { read };\n"},
		{"dir open rider", "", "allow docker_helper_buildkitd_t cgroup_t:dir { open };\n"},
		{"dir mounton rider", "", "allow docker_helper_buildkitd_t cgroup_t:dir mounton;\n"},
		{"file read open ride-along (the standing subjects' pair shape)", "", "allow docker_helper_buildkitd_t cgroup_t:file { read open };\n"},
		{"file getattr rider", "", "allow docker_helper_buildkitd_t cgroup_t:file { getattr };\n"},
		{"file write rider on the read singleton", "readFile", "REPLACE:allow docker_helper_buildkitd_t cgroup_t:file { read write };\n"},
		{"file write rider on the open singleton", "openFile", "REPLACE:allow docker_helper_buildkitd_t cgroup_t:file { open write };\n"},
		{"file read wrong source domain", "readFile", "REPLACE:allow docker_helper_builder_launcher_t cgroup_t:file read;"},
		{"file open wrong source domain", "openFile", "REPLACE:allow docker_helper_builder_launcher_t cgroup_t:file open;"},
		{"file read wrong class", "readFile", "REPLACE:allow docker_helper_buildkitd_t cgroup_t:dir read;"},
		{"file open wrong class", "openFile", "REPLACE:allow docker_helper_buildkitd_t cgroup_t:dir open;"},
		{"file open instead of read (the read singleton displaced)", "readFile", "REPLACE:allow docker_helper_buildkitd_t cgroup_t:file open;"},
		{"file read instead of open (the open singleton displaced)", "openFile", "REPLACE:allow docker_helper_buildkitd_t cgroup_t:file read;"},
		{"filesystem mount ride-along", "", "allow docker_helper_buildkitd_t cgroup_t:filesystem { mount };\n"},
		{"filesystem remount ride-along", "", "allow docker_helper_buildkitd_t cgroup_t:filesystem { remount };\n"},
		{"filesystem unmount ride-along", "", "allow docker_helper_buildkitd_t cgroup_t:filesystem { unmount };\n"},
		{"filesystem relabelfrom ride-along", "", "allow docker_helper_buildkitd_t cgroup_t:filesystem { relabelfrom };\n"},
		{"filesystem mount remount sweep (displaces the singleton)", "statfs", "REPLACE:allow docker_helper_buildkitd_t cgroup_t:filesystem { mount remount };"},
		{"brace-form alias of the bare getattr rule", "statfs", "REPLACE:allow docker_helper_buildkitd_t cgroup_t:filesystem { getattr };"},
		{"statfs wrong target type (fs_t displacement)", "statfs", "REPLACE:allow docker_helper_buildkitd_t fs_t:filesystem getattr;"},
		{"statfs wrong source domain (launcher displacement)", "statfs", "REPLACE:allow docker_helper_builder_launcher_t cgroup_t:filesystem getattr;"},
		// A wrong-type/wrong-domain grant displaces the traversal rule —
		// the singleton disappears and a non-cgroup (or duplicated)
		// authority appears; appending alone would leave the canonical
		// rule intact and the cgroup-only scan blind to a tmp_t target.
		{"traversal wrong target type", "traversal", "REPLACE:allow docker_helper_buildkitd_t tmp_t:dir { search };"},
		{"traversal wrong source domain", "traversal", "REPLACE:allow docker_helper_builder_launcher_t cgroup_t:dir { search };"},
	} {
		mutated := policy
		switch {
		case mut.target != "" && mut.rule == "":
			mutated = strings.Replace(policy, singleton[mut.target]+"\n", "", 1)
		case mut.target != "" && strings.HasPrefix(mut.rule, "REPLACE:"):
			after, _ := strings.CutPrefix(mut.rule, "REPLACE:")
			mutated = strings.Replace(policy, singleton[mut.target], after, 1)
		default:
			mutated = policy + mut.rule
		}
		if failed, _ := checkPolicy(mutated); !failed {
			t.Errorf("mutation %q must trip the buildkitd cgroup authority invariants", mut.name)
		}
	}
	// The removal mutations must actually remove their singletons.
	if removed := strings.Replace(policy, canonicalTraversal+"\n", "", 1); removed == policy {
		t.Fatal("the standing cgroup traversal line was not found for the removal mutation")
	}
	if removed := strings.Replace(policy, canonicalStatfs+"\n", "", 1); removed == policy {
		t.Fatal("the standing cgroup statfs line was not found for the removal mutation")
	}
}

// TestSELinuxPolicyBuildkitdNsfsAuthority pins the buildkitd domain's
// nsfs namespace-handle authority at EXACTLY the three canonical
// singletons, each its own proven surface:
//   - the 4C-83 user-namespace probe rung's ONE bare file getattr
//     singleton (the stat("/proc/self/ns/user") probe of
//     RunningInUserNS; UAT evidence in the 4C-83 window, every
//     enforcing run since, identical modulo pid/ino) — no getattr
//     rider, no brace-form alias;
//   - the R7 P9 nsfs namespace-handle read rung's ONE bare file read
//     singleton (UAT run 41185912572 serials 1344/10406 + the pinned
//     runc v1.4.3 process_linux.go:709 source proof: the mount-source
//     goroutine's os.Open("/proc/<pid>/ns/mnt") of the container init
//     child's mount namespace) — the observed check is exactly
//     { read };
//   - the R7 P10 nsfs namespace-handle open rung's ONE bare file open
//     singleton (UAT run 41198561676 serials 1354/10420 + the same
//     pinned source: the open-completion hook
//     do_dentry_open -> security_file_open -> selinux_file_open of the
//     SAME os.Open is the next separate check) — no merged
//     { read open }/{ getattr read open }, no ioctl/lock/write/execute/
//     map rider, no dir/lnk_file surface;
//   - no other domain gains a buildkitd-nsfs rule and no rule is a
//     duplication of the other.
//
// TestSELinuxPolicyBuildkitdKeyAuthority pins the R7 P12+P13 key-class
// surface: the module carries EXACTLY TWO key-class allow rules — the
// buildkitd domain's evidenced single-permission singletons `self:key view`
// (the runc ModKeyringPerm KEYCTL_DESCRIBE consumer the P11 UAT proved
// fatal: tclass=key, permission view, sctx=tctx=buildkitd_t:s0:c1, comm
// runc:[2:INIT]) and `self:key setattr` (the P12 UAT's next audited
// terminal: runc's KeyctlSetperm with newperm = described-mask |
// KEY_USR_SEARCH, serials 1343/10422 in the P12 run) — with the require
// block declaring exactly `class key { view setattr };`. The pin is EXACT:
// no merged or widened forms ({ view setattr }, any other set), no
// additional key permission for the buildkitd domain (read/write/search/
// link/create all stay closed — setattr never implies read and the
// write-class surface has no accepted precedent), no key-class rule for
// ANY other subject, and no other require declaration on the key class.
// Mutations prove the carve-out is narrow: a merged form on either
// singleton, a widened permission set, a removed singleton, a different
// subject's key grant, a widened require declaration, and the missing-bit
// regression all trip.
func TestSELinuxPolicyBuildkitdKeyAuthority(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	const canonicalView = "allow docker_helper_buildkitd_t self:key view;"
	const canonicalSetattr = "allow docker_helper_buildkitd_t self:key setattr;"
	const canonicalRequire = "class key { view setattr };"
	keyViolations := func(text string) []string {
		var violations []string
		allowRules := 0
		requireDecls := 0
		for _, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") {
				continue
			}
			if strings.Contains(trimmed, ":key ") && strings.HasPrefix(trimmed, "allow ") {
				if trimmed != canonicalView && trimmed != canonicalSetattr {
					violations = append(violations, "the module's key-class allow rules must be exactly the two buildkitd single-permission singletons view and setattr (no merged, widened, or foreign-subject forms): "+trimmed)
				}
				allowRules++
			}
			if strings.Contains(trimmed, "class key ") && !strings.HasPrefix(trimmed, "allow ") {
				if trimmed != canonicalRequire {
					violations = append(violations, "the require block's key-class declaration must be exactly the evidenced { view setattr } set: "+trimmed)
				}
				requireDecls++
			}
		}
		if allowRules != 2 {
			violations = append(violations, fmt.Sprintf("the module must carry exactly two key-class allow rules, found %d", allowRules))
		}
		if requireDecls != 1 {
			violations = append(violations, fmt.Sprintf("the module must carry exactly one key-class require declaration, found %d", requireDecls))
		}
		return violations
	}
	if violations := keyViolations(policy); len(violations) > 0 {
		t.Errorf("the committed policy violates the key-class authority invariants: %v", violations)
	}
	if !strings.Contains(policy, canonicalView) {
		t.Error("the committed policy must contain the exact P12 key:view singleton")
	}
	if !strings.Contains(policy, canonicalSetattr) {
		t.Error("the committed policy must contain the exact P13 key:setattr singleton")
	}
	// Mutations: each edit must trip the shape check.
	for name, mutated := range map[string]string{
		"merged setattr into the view singleton":  strings.Replace(policy, canonicalView, "allow docker_helper_buildkitd_t self:key { view setattr };", 1),
		"merged view into the setattr singleton":  strings.Replace(policy, canonicalSetattr, "allow docker_helper_buildkitd_t self:key { view setattr };", 1),
		"widened read into the setattr singleton": strings.Replace(policy, canonicalSetattr, "allow docker_helper_buildkitd_t self:key { setattr read };", 1),
		"removed setattr singleton":               strings.Replace(policy, canonicalSetattr+"\n", "", 1),
		"foreign subject key grant":               strings.Replace(policy, canonicalSetattr, canonicalSetattr+"\nallow docker_helper_rootlesskit_t self:key view;", 1),
		"widened require declaration":             strings.Replace(policy, canonicalRequire, "class key { view setattr read };", 1),
		"missing view bit regression":             strings.Replace(policy, canonicalView, "allow docker_helper_buildkitd_t self:key search;", 1),
	} {
		if violations := keyViolations(mutated); len(violations) == 0 {
			t.Errorf("mutation %q must trip the key-class authority check", name)
		}
	}
}

// testSELinuxPolicyBuildkitdProcfsMountSingleton is the exact R7 P15
// procfs singleton; the P14 root_t:dir authority test must accept it (it
// is its own separately-evidenced rung) while still tripping on every
// other proc_t:filesystem or root_t:filesystem form.
const testSELinuxPolicyBuildkitdProcfsMountSingleton = "allow docker_helper_buildkitd_t proc_t:filesystem mount;"

// testSELinuxPolicyBuildkitdTmpfsMountSingleton is the exact R7 P16
// tmpfs singleton; the P15 procfs authority test must accept it (its own
// separately-evidenced rung) while still tripping on every other
// tmpfs_t:filesystem form.
const testSELinuxPolicyBuildkitdTmpfsMountSingleton = "allow docker_helper_buildkitd_t tmpfs_t:filesystem mount;"

// testSELinuxPolicyBuildkitdTmpfsDirCreateSingleton is the exact R7 P17
// tmpfs_t:dir create singleton; the P16 tmpfs authority test must accept
// it (its own separately-evidenced rung) while still tripping on every
// other buildkitd tmpfs_t non-filesystem form.
const testSELinuxPolicyBuildkitdTmpfsDirCreateSingleton = "allow docker_helper_buildkitd_t tmpfs_t:dir create;"

// testSELinuxPolicyBuildkitdTmpfsDirMountonSingleton is the exact R7 P18
// canonical rule: the buildkitd container-init devpts mount's dir:mounton
// on the freshly created /dev/pts mountpoint dir (tmpfs_t:s0) inside the
// container's own /dev tmpfs.
const testSELinuxPolicyBuildkitdTmpfsDirMountonSingleton = "allow docker_helper_buildkitd_t tmpfs_t:dir mounton;"

// testSELinuxPolicyBuildkitdDevptsMountSingleton is the exact R7 P19
// canonical rule: the buildkitd container-init devpts superblock mount's
// FILESYSTEM__MOUNT check (security_sb_kern_mount on the genfscon-labeled
// devpts_t superblock) of the same /dev/pts devpts mount(2) the P18 rung
// unblocked at the sb_mount stage.
const testSELinuxPolicyBuildkitdDevptsMountSingleton = "allow docker_helper_buildkitd_t devpts_t:filesystem mount;"

// testSELinuxPolicyBuildkitdStateFileMountonSingleton is the exact R7 P20
// canonical rule: the buildkitd container-init per-op bind-target
// file:mounton (the /etc/resolv.conf bind's target file inside the op's
// own rootfs tree, builder_state_t:s0:c1) whose fatal denial the P19
// authoritative run audited (tclass=file, permission mounton, serials
// 1339/10429).
const testSELinuxPolicyBuildkitdStateFileMountonSingleton = "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file mounton;"

// TestSELinuxPolicyBuildkitdRootMountonAuthority pins the R7 P14
// root_t:dir mounton singleton: the buildkitd container init's runc
// prepareRoot propagation setup (mount("", "/", "", MS_REC|MS_SLAVE, "")),
// whose fatal denial the P13 UAT audited (tclass=dir, permission mounton,
// tcontext=root_t:s0, comm runc:[2:INIT], serials 1341/10424) with the
// build's own stderr naming the identical operation. The pin is EXACT:
// no other dir permission, no other target type, no filesystem-class
// grant (mount/remount stay closed — the proc_t:filesystem mount stage
// the P13 run observed is deliberately NOT part of this rung), no
// capability change, no second rule, no other subject. Mutations prove
// the carve-out is narrow.
func TestSELinuxPolicyBuildkitdRootMountonAuthority(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	const (
		canonical          = "allow docker_helper_buildkitd_t root_t:dir mounton;"
		canonicalPrecedent = "allow docker_helper_rootlesskit_t root_t:dir mounton;"
	)
	violations := func(text string) []string {
		var out []string
		count := 0
		for _, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") || !strings.HasPrefix(trimmed, "allow ") {
				continue
			}
			fields := strings.Fields(trimmed)
			if len(fields) < 4 {
				continue
			}
			if fields[2] == "root_t:filesystem" || (fields[2] == "proc_t:filesystem" && trimmed != testSELinuxPolicyBuildkitdProcfsMountSingleton) {
				out = append(out, "the filesystem class stays closed for the container-init rung (mount/remount belong to no grant of this rung — the proc_t:filesystem mount stage is granted ONLY by the exact R7 P15 procfs singleton, its own separately-evidenced rung): "+trimmed)
				continue
			}
			if fields[2] != "root_t:dir" {
				continue
			}
			if trimmed != canonical && trimmed != canonicalPrecedent {
				out = append(out, "the module's root_t:dir rules must be exactly the two evidenced mounton singletons (the 4C-39 rootlesskit parent precedent and the P14 buildkitd container-init rung — no merged, widened, rider, or foreign-subject forms): "+trimmed)
			}
			count++
		}
		if count != 2 {
			out = append(out, fmt.Sprintf("the module must carry exactly two root_t:dir allow rules (the two singletons), found %d", count))
		}
		if !strings.Contains(text, canonical) {
			out = append(out, "the committed policy must contain the exact P14 buildkitd root_t:dir mounton singleton")
		}
		if !strings.Contains(text, canonicalPrecedent) {
			out = append(out, "the committed policy must retain the exact 4C-39 rootlesskit root_t:dir mounton precedent")
		}
		return out
	}
	if v := violations(policy); len(v) > 0 {
		t.Errorf("the committed policy violates the root_t:dir authority invariants: %v", v)
	}
	for name, mutated := range map[string]string{
		"widened dir permission set": strings.Replace(policy, canonical, "allow docker_helper_buildkitd_t root_t:dir { mounton setattr };", 1),
		"second rule for the domain": strings.Replace(policy, canonical, canonical+"\nallow docker_helper_buildkitd_t root_t:dir search;", 1),
		"filesystem mount rider":     strings.Replace(policy, canonical, canonical+"\nallow docker_helper_buildkitd_t root_t:filesystem mount;", 1),
		"proc_t remount rider":       strings.Replace(policy, testSELinuxPolicyBuildkitdProcfsMountSingleton, testSELinuxPolicyBuildkitdProcfsMountSingleton+"\nallow docker_helper_buildkitd_t proc_t:filesystem remount;", 1),
		"proc_t widened mount rule":  strings.Replace(policy, testSELinuxPolicyBuildkitdProcfsMountSingleton, "allow docker_helper_buildkitd_t proc_t:filesystem { mount remount };", 1),
		"foreign subject mounton":    strings.Replace(policy, canonical, canonical+"\nallow docker_helper_t root_t:dir mounton;", 1),
		"removed singleton":          strings.Replace(policy, canonical+"\n", "", 1),
	} {
		if v := violations(mutated); len(v) == 0 {
			t.Errorf("mutation %q must trip the root_t:dir authority check", name)
		}
	}
}

// TestSELinuxPolicyBuildkitdProcfsMountAuthority pins the R7 P15
// proc_t:filesystem mount singleton: the buildkitd container init's runc
// procfs mount of the container /proc (mount(2), fstype "proc",
// MS_NOSUID|MS_NODEV|MS_NOEXEC), whose fatal denial the P14 authoritative
// run audited (tclass=filesystem, permission mount, tcontext=proc_t:s0,
// comm runc:[2:INIT], serials 1352/1353) with the build's own stderr
// naming the identical operation. The pin is EXACT: one bare-mount
// filesystem singleton, no remount/unmount/getattr/associate/mounton, no
// other target type, no proc_t file/dir surface (the /proc/stat read is a
// separate future rung), no capability change, no second rule, no other
// subject. Mutations prove the carve-out is narrow.
func TestSELinuxPolicyBuildkitdProcfsMountAuthority(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	const (
		canonical          = testSELinuxPolicyBuildkitdProcfsMountSingleton
		canonicalPrecedent = "allow docker_helper_rootlesskit_t tmpfs_t:filesystem mount;"
	)
	violations := func(text string) []string {
		var out []string
		count := 0
		for _, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") || !strings.HasPrefix(trimmed, "allow ") {
				continue
			}
			fields := strings.Fields(trimmed)
			if len(fields) < 4 {
				continue
			}
			if fields[2] == "proc_t:filesystem" {
				if trimmed != canonical {
					out = append(out, "the module's proc_t:filesystem rules must be exactly the one evidenced bare-mount singleton (the P15 container-init procfs rung — no merged, widened, rider, or foreign-subject forms): "+trimmed)
				}
				count++
				continue
			}
			if strings.Contains(trimmed, "docker_helper_buildkitd_t") && strings.HasPrefix(fields[2], "proc_t:") {
				out = append(out, "the buildkitd proc_t surface outside the filesystem class stays closed (the /proc/stat read and any proc_t file/dir authority are separate future rungs, never riders of the mount grant): "+trimmed)
				continue
			}
			if fields[2] == "tmpfs_t:filesystem" {
				// The standing manager getattr singleton, the 4C-45
				// precedent and the exact R7 P16 /dev singleton are the
				// accepted tmpfs_t:filesystem surface; anything else — a
				// widened or rider form — trips.
				if trimmed != canonicalPrecedent &&
					trimmed != testSELinuxPolicyBuildkitdTmpfsMountSingleton &&
					(strings.Contains(trimmed, "docker_helper_buildkitd_t") || strings.Contains(trimmed, "mount")) {
					out = append(out, "the module's tmpfs_t:filesystem mount authority has exactly two evidenced owners (the 4C-45 rootlesskit copy-up precedent and the R7 P16 buildkitd container-init /dev rung — each its own bare-mount singleton) and every other form violates: "+trimmed)
				}
				continue
			}
		}
		if count != 1 {
			out = append(out, fmt.Sprintf("the module must carry exactly one proc_t:filesystem allow rule (the P15 singleton), found %d", count))
		}
		if !strings.Contains(text, canonical) {
			out = append(out, "the committed policy must contain the exact P15 buildkitd proc_t:filesystem mount singleton")
		}
		if !strings.Contains(text, canonicalPrecedent) {
			out = append(out, "the committed policy must retain the exact 4C-45 rootlesskit tmpfs_t:filesystem mount precedent")
		}
		return out
	}
	if v := violations(policy); len(v) > 0 {
		t.Errorf("the committed policy violates the proc_t:filesystem authority invariants: %v", v)
	}
	for name, mutated := range map[string]string{
		"widened filesystem permission set": strings.Replace(policy, canonical, "allow docker_helper_buildkitd_t proc_t:filesystem { mount remount };", 1),
		"remount rider":                     strings.Replace(policy, canonical, canonical+"\nallow docker_helper_buildkitd_t proc_t:filesystem remount;", 1),
		"unmount rider":                     strings.Replace(policy, canonical, canonical+"\nallow docker_helper_buildkitd_t proc_t:filesystem unmount;", 1),
		"getattr rider":                     strings.Replace(policy, canonical, canonical+"\nallow docker_helper_buildkitd_t proc_t:filesystem getattr;", 1),
		"second mount rule":                 strings.Replace(policy, canonical, canonical+"\nallow docker_helper_buildkitd_t proc_t:filesystem mount;\nallow docker_helper_buildkitd_t proc_t:filesystem mount;", 1),
		"file read rider":                   strings.Replace(policy, canonical, canonical+"\nallow docker_helper_buildkitd_t proc_t:file read;", 1),
		"tmpfs widened rider":               strings.Replace(policy, canonical, canonical+"\nallow docker_helper_buildkitd_t tmpfs_t:filesystem { mount remount };", 1),
		"foreign subject mount":             strings.Replace(policy, canonical, canonical+"\nallow docker_helper_t proc_t:filesystem mount;", 1),
		"removed singleton":                 strings.Replace(policy, canonical+"\n", "", 1),
	} {
		if v := violations(mutated); len(v) == 0 {
			t.Errorf("mutation %q must trip the proc_t:filesystem authority check", name)
		}
	}
}

// TestSELinuxPolicyBuildkitdTmpfsMountAuthority pins the R7 P16
// tmpfs_t:filesystem mount singleton: the buildkitd container init's runc
// /dev tmpfs mount (mount(2), fstype "tmpfs", MS_NOSUID|MS_STRICTATIME,
// data mode=0755,size=65536k), whose fatal denial the P15 authoritative
// run audited (tclass=filesystem, permission mount, tcontext=tmpfs_t:s0,
// comm runc:[2:INIT]) with the build's own stderr naming the identical
// operation. The pin is EXACT: one bare-mount filesystem singleton, no
// remount/unmount/getattr/associate/mounton, no other target type, no
// tmpfs_t file/dir surface, no capability change, no second rule, no other
// subject. Mutations prove the carve-out is narrow.
func TestSELinuxPolicyBuildkitdTmpfsMountAuthority(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	const (
		canonical          = testSELinuxPolicyBuildkitdTmpfsMountSingleton
		canonicalPrecedent = "allow docker_helper_rootlesskit_t tmpfs_t:filesystem mount;"
		standingGetattr    = "allow docker_helper_t tmpfs_t:filesystem { getattr };"
		devnodeAssociate   = "allow docker_helper_devnode_t tmpfs_t:filesystem associate;"
	)
	violations := func(text string) []string {
		var out []string
		count := 0
		for _, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") || !strings.HasPrefix(trimmed, "allow ") {
				continue
			}
			fields := strings.Fields(trimmed)
			if len(fields) < 4 {
				continue
			}
			if fields[2] == "tmpfs_t:filesystem" {
				switch trimmed {
				case canonical:
					count++
				case canonicalPrecedent, standingGetattr, devnodeAssociate:
					// the 4C-45 copy-up precedent, the manager's standing
					// getattr singleton, and the P21-B devnode associate
					// singleton (subject = the placeholder type itself,
					// the may_create step-4 pair) are their own owners
				default:
					out = append(out, "the module's tmpfs_t:filesystem rules must be exactly the four evidenced forms (the P16 buildkitd bare-mount singleton, the 4C-45 rootlesskit precedent, the manager's getattr singleton, and the P21-B devnode associate singleton — no merged, widened, rider, or foreign-subject forms): "+trimmed)
				}
				continue
			}
			if strings.Contains(trimmed, "docker_helper_buildkitd_t") && strings.HasPrefix(fields[2], "tmpfs_t:") {
				if trimmed != testSELinuxPolicyBuildkitdTmpfsDirCreateSingleton && trimmed != testSELinuxPolicyBuildkitdTmpfsDirMountonSingleton {
					out = append(out, "the buildkitd tmpfs_t surface outside the filesystem class stays closed to every form except the exact R7 P17 dir:create and P18 dir:mounton singletons (file/symlink/node authority and any other dir permission are separate future rungs, never riders of the mount grants): "+trimmed)
				}
				continue
			}
			if fields[2] == "proc_t:filesystem" && trimmed != testSELinuxPolicyBuildkitdProcfsMountSingleton {
				out = append(out, "the P15 procfs singleton must stay the exact bare-mount form: "+trimmed)
				continue
			}
		}
		if count != 1 {
			out = append(out, fmt.Sprintf("the module must carry exactly one buildkitd tmpfs_t:filesystem allow rule (the P16 singleton), found %d", count))
		}
		if !strings.Contains(text, canonical) {
			out = append(out, "the committed policy must contain the exact P16 buildkitd tmpfs_t:filesystem mount singleton")
		}
		if !strings.Contains(text, canonicalPrecedent) {
			out = append(out, "the committed policy must retain the exact 4C-45 rootlesskit tmpfs_t:filesystem mount precedent")
		}
		if !strings.Contains(text, standingGetattr) {
			out = append(out, "the committed policy must retain the manager's standing tmpfs_t:filesystem getattr singleton")
		}
		if !strings.Contains(text, devnodeAssociate) {
			out = append(out, "the committed policy must retain the exact P21-B devnode tmpfs_t:filesystem associate singleton")
		}
		return out
	}
	if v := violations(policy); len(v) > 0 {
		t.Errorf("the committed policy violates the tmpfs_t:filesystem authority invariants: %v", v)
	}
	for name, mutated := range map[string]string{
		"widened filesystem permission set": strings.Replace(policy, canonical, "allow docker_helper_buildkitd_t tmpfs_t:filesystem { mount remount };", 1),
		"remount rider":                     strings.Replace(policy, canonical, canonical+"\nallow docker_helper_buildkitd_t tmpfs_t:filesystem remount;", 1),
		"unmount rider":                     strings.Replace(policy, canonical, canonical+"\nallow docker_helper_buildkitd_t tmpfs_t:filesystem unmount;", 1),
		"getattr rider":                     strings.Replace(policy, canonical, canonical+"\nallow docker_helper_buildkitd_t tmpfs_t:filesystem getattr;", 1),
		"second mount rule":                 strings.Replace(policy, canonical, canonical+"\nallow docker_helper_buildkitd_t tmpfs_t:filesystem mount;\nallow docker_helper_buildkitd_t tmpfs_t:filesystem mount;", 1),
		"file write rider":                  strings.Replace(policy, canonical, canonical+"\nallow docker_helper_buildkitd_t tmpfs_t:file write;", 1),
		"procfs widened rider":              strings.Replace(policy, canonical, canonical+"\nallow docker_helper_buildkitd_t proc_t:filesystem { mount remount };", 1),
		"foreign subject mount":             strings.Replace(policy, canonical, canonical+"\nallow docker_helper_t tmpfs_t:filesystem mount;", 1),
		"removed singleton":                 strings.Replace(policy, canonical+"\n", "", 1),
	} {
		if v := violations(mutated); len(v) == 0 {
			t.Errorf("mutation %q must trip the tmpfs_t:filesystem authority check", name)
		}
	}
}

// TestSELinuxPolicyBuildkitdTmpfsDirCreateAuthority pins the R7 P17
// tmpfs_t:dir create singleton: the buildkitd container init's mkdirat of
// the /dev/pts (and /dev/shm, /dev/mqueue) mountpoint directories INSIDE
// the fresh container /dev tmpfs, whose fatal denial the P16
// authoritative run audited (tclass=dir, permission create, name="pts",
// tcontext=tmpfs_t:s0, comm runc:[2:INIT], serials 1368/10458) with the
// build's own stderr naming the identical operation. The pin is EXACT:
// one bare-create dir singleton, no add_name/write/search/setattr/
// remove_name/rmdir (the parent-dir surface stays the standing base
// authority), no file/lnk_file/chr_file riders, no other subject. The
// 4C-46 rootlesskit { create mounton } pair stays its own owner, and the
// R7 P18 dir-mounton rung below is its own separately-evidenced
// singleton. Mutations prove the carve-out is narrow.
func TestSELinuxPolicyBuildkitdTmpfsDirCreateAuthority(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	const (
		canonical            = testSELinuxPolicyBuildkitdTmpfsDirCreateSingleton
		canonicalMounton     = testSELinuxPolicyBuildkitdTmpfsDirMountonSingleton
		canonicalPrecedent   = "allow docker_helper_rootlesskit_t tmpfs_t:dir { create mounton };"
		standingTmpfsMount   = testSELinuxPolicyBuildkitdTmpfsMountSingleton
		standingTmpfsGetattr = "allow docker_helper_t tmpfs_t:filesystem { getattr };"
	)
	violations := func(text string) []string {
		var out []string
		count := 0
		for _, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") || !strings.HasPrefix(trimmed, "allow ") {
				continue
			}
			fields := strings.Fields(trimmed)
			if len(fields) < 4 {
				continue
			}
			if fields[2] == "tmpfs_t:dir" {
				switch trimmed {
				case canonical:
					count++
				case canonicalMounton:
					count++
				case canonicalPrecedent:
					// the 4C-46 copy-up pair is its own owner
				default:
					out = append(out, "the module's tmpfs_t:dir rules must be exactly the three evidenced forms (the P17 buildkitd bare-create singleton, the P18 buildkitd bare-mounton singleton and the 4C-46 rootlesskit { create mounton } pair — no merged, widened, rider, or foreign-subject forms): "+trimmed)
				}
				continue
			}
			if strings.Contains(trimmed, "docker_helper_buildkitd_t") && strings.HasPrefix(fields[2], "tmpfs_t:") {
				if trimmed != standingTmpfsMount {
					out = append(out, "the buildkitd tmpfs_t surface carries exactly the P16 filesystem-mount singleton and the P17/P18 dir create+mounton singletons — every other class or permission form violates: "+trimmed)
				}
				continue
			}
			if fields[2] == "tmpfs_t:filesystem" {
				if trimmed != standingTmpfsMount && trimmed != standingTmpfsGetattr &&
					trimmed != "allow docker_helper_rootlesskit_t tmpfs_t:filesystem mount;" &&
					trimmed != "allow docker_helper_devnode_t tmpfs_t:filesystem associate;" {
					out = append(out, "the tmpfs_t:filesystem surface drifted beyond the evidenced owners: "+trimmed)
				}
				continue
			}
		}
		if count != 2 {
			out = append(out, fmt.Sprintf("the module must carry exactly two buildkitd tmpfs_t:dir allow rules (the P17 create and P18 mounton singletons), found %d", count))
		}
		if !strings.Contains(text, canonical) {
			out = append(out, "the committed policy must contain the exact P17 buildkitd tmpfs_t:dir create singleton")
		}
		if !strings.Contains(text, canonicalPrecedent) {
			out = append(out, "the committed policy must retain the exact 4C-46 rootlesskit tmpfs_t:dir { create mounton } pair")
		}
		return out
	}
	if v := violations(policy); len(v) > 0 {
		t.Errorf("the committed policy violates the tmpfs_t:dir authority invariants: %v", v)
	}
	for name, mutated := range map[string]string{
		"widened dir permission set": strings.Replace(policy, canonical, "allow docker_helper_buildkitd_t tmpfs_t:dir { create add_name };", 1),
		"add_name rider":             strings.Replace(policy, canonical, canonical+"\nallow docker_helper_buildkitd_t tmpfs_t:dir add_name;", 1),
		"write rider":                strings.Replace(policy, canonical, canonical+"\nallow docker_helper_buildkitd_t tmpfs_t:dir write;", 1),
		"setattr rider":              strings.Replace(policy, canonical, canonical+"\nallow docker_helper_buildkitd_t tmpfs_t:dir setattr;", 1),
		"rmdir rider":                strings.Replace(policy, canonical, canonical+"\nallow docker_helper_buildkitd_t tmpfs_t:dir rmdir;", 1),
		"file create rider":          strings.Replace(policy, canonical, canonical+"\nallow docker_helper_buildkitd_t tmpfs_t:file create;", 1),
		"lnk_file create rider":      strings.Replace(policy, canonical, canonical+"\nallow docker_helper_buildkitd_t tmpfs_t:lnk_file create;", 1),
		"chr_file create rider":      strings.Replace(policy, canonical, canonical+"\nallow docker_helper_buildkitd_t tmpfs_t:chr_file create;", 1),
		"second dir create rule":     strings.Replace(policy, canonical, canonical+"\nallow docker_helper_buildkitd_t tmpfs_t:dir create;\nallow docker_helper_buildkitd_t tmpfs_t:dir create;", 1),
		"brace mounton merge":        strings.Replace(policy, canonical, "allow docker_helper_buildkitd_t tmpfs_t:dir { create mounton };", 1),
		"foreign subject create":     strings.Replace(policy, canonical, canonical+"\nallow docker_helper_t tmpfs_t:dir create;", 1),
		"removed singleton":          strings.Replace(policy, canonical+"\n", "", 1),
	} {
		if v := violations(mutated); len(v) == 0 {
			t.Errorf("mutation %q must trip the tmpfs_t:dir authority check", name)
		}
	}
}

// TestSELinuxPolicyBuildkitdTmpfsDirMountonAuthority pins the R7 P18
// tmpfs_t:dir mounton singleton: the buildkitd container init's devpts
// mount(2) on the freshly created /dev/pts mountpoint dir inside the
// container's own /dev tmpfs, whose fatal denial the P17 authoritative
// run audited (tclass=dir, permission mounton, tcontext=tmpfs_t:s0,
// comm runc:[2:INIT], serials 1362/10452) with the build's own stderr
// naming the identical mount. The pin is EXACT: one bare-mounton dir
// singleton SEPARATE from the P17 create singleton (the merged
// { create mounton } form is forbidden), no other dir permission, no
// devpts_t/mqueue_t surface beyond the separately-evidenced R7 P19
// devpts_t:filesystem mount singleton (the devpts get_tree mount of the
// same syscall is its own rung), no file/lnk_file/chr_file riders, no
// other subject. Mutations prove the carve-out is narrow.
func TestSELinuxPolicyBuildkitdTmpfsDirMountonAuthority(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	const (
		canonical          = testSELinuxPolicyBuildkitdTmpfsDirMountonSingleton
		canonicalCreate    = testSELinuxPolicyBuildkitdTmpfsDirCreateSingleton
		canonicalPrecedent = "allow docker_helper_rootlesskit_t tmpfs_t:dir { create mounton };"
		standingTmpfsMount = testSELinuxPolicyBuildkitdTmpfsMountSingleton
	)
	violations := func(text string) []string {
		var out []string
		count := 0
		for _, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") || !strings.HasPrefix(trimmed, "allow ") {
				continue
			}
			fields := strings.Fields(trimmed)
			if len(fields) < 4 {
				continue
			}
			if fields[2] == "tmpfs_t:dir" {
				switch trimmed {
				case canonical:
					count++
				case canonicalCreate:
					// the P17 create singleton is its own rung
				case canonicalPrecedent:
					// the 4C-46 copy-up pair is its own owner
				default:
					out = append(out, "the module's tmpfs_t:dir rules must be exactly the three evidenced forms (the P18 buildkitd bare-mounton singleton, the P17 buildkitd bare-create singleton and the 4C-46 rootlesskit { create mounton } pair — no merged, widened, rider, or foreign-subject forms): "+trimmed)
				}
				continue
			}
			if strings.Contains(trimmed, "docker_helper_buildkitd_t") && strings.HasPrefix(fields[2], "tmpfs_t:") {
				if trimmed != standingTmpfsMount && trimmed != canonicalCreate {
					out = append(out, "the buildkitd tmpfs_t surface carries exactly the P16 filesystem-mount singleton and the P17/P18 dir create+mounton singletons — every other class or permission form violates: "+trimmed)
				}
				continue
			}
			if strings.Contains(trimmed, "docker_helper_buildkitd_t") && (strings.HasPrefix(fields[2], "devpts_t:") || strings.HasPrefix(fields[2], "mqueue_t:")) {
				if trimmed != testSELinuxPolicyBuildkitdDevptsMountSingleton {
					out = append(out, "the devpts_t/mqueue_t surfaces stay closed for the container-init rung beyond the exact R7 P19 devpts_t:filesystem mount singleton (the devpts get_tree mount of the same devpts syscall is its own separately-evidenced rung; any other devpts or mqueue class/permission violates): "+trimmed)
					continue
				}
				continue
			}
		}
		if count != 1 {
			out = append(out, fmt.Sprintf("the module must carry exactly one buildkitd tmpfs_t:dir mounton allow rule (the P18 singleton), found %d", count))
		}
		if !strings.Contains(text, canonical) {
			out = append(out, "the committed policy must contain the exact P18 buildkitd tmpfs_t:dir mounton singleton")
		}
		if !strings.Contains(text, canonicalCreate) {
			out = append(out, "the committed policy must retain the exact P17 buildkitd tmpfs_t:dir create singleton")
		}
		if !strings.Contains(text, canonicalPrecedent) {
			out = append(out, "the committed policy must retain the exact 4C-46 rootlesskit tmpfs_t:dir { create mounton } pair")
		}
		return out
	}
	if v := violations(policy); len(v) > 0 {
		t.Errorf("the committed policy violates the tmpfs_t:dir mounton authority invariants: %v", v)
	}
	for name, mutated := range map[string]string{
		"widened dir permission set":      strings.Replace(policy, canonical, "allow docker_helper_buildkitd_t tmpfs_t:dir { mounton setattr };", 1),
		"setattr rider":                   strings.Replace(policy, canonical, canonical+"\nallow docker_helper_buildkitd_t tmpfs_t:dir setattr;", 1),
		"add_name rider":                  strings.Replace(policy, canonical, canonical+"\nallow docker_helper_buildkitd_t tmpfs_t:dir add_name;", 1),
		"merged create+mounton rule":      strings.Replace(policy, canonical, "allow docker_helper_buildkitd_t tmpfs_t:dir { create mounton };", 1),
		"devpts filesystem remount rider": strings.Replace(policy, canonical, canonical+"\nallow docker_helper_buildkitd_t devpts_t:filesystem remount;", 1),
		"devpts dir search rider":         strings.Replace(policy, canonical, canonical+"\nallow docker_helper_buildkitd_t devpts_t:dir search;", 1),
		"mqueue filesystem mount rider":   strings.Replace(policy, canonical, canonical+"\nallow docker_helper_buildkitd_t mqueue_t:filesystem mount;", 1),
		"chr_file create rider":           strings.Replace(policy, canonical, canonical+"\nallow docker_helper_buildkitd_t tmpfs_t:chr_file create;", 1),
		"second mounton rule":             strings.Replace(policy, canonical, canonical+"\n"+canonical, 1),
		"foreign subject mounton":         strings.Replace(policy, canonical, canonical+"\nallow docker_helper_t tmpfs_t:dir mounton;", 1),
		"removed singleton":               strings.Replace(policy, canonical+"\n", "", 1),
	} {
		if v := violations(mutated); len(v) == 0 {
			t.Errorf("mutation %q must trip the tmpfs_t:dir mounton authority check", name)
		}
	}
}

// TestSELinuxPolicyBuildkitdDevptsMountAuthority pins the R7 P19
// devpts_t:filesystem mount singleton: the buildkitd container-init
// devpts mount(2)'s security_sb_kern_mount FILESYSTEM__MOUNT check on the
// genfscon-labeled devpts_t superblock, whose fatal denial the P18
// authoritative run audited (tclass=filesystem, permission mount,
// tcontext=devpts_t:s0, comm runc:[2:INIT], serials 1355/10445) with the
// build's own stderr naming the identical mount. The pin is EXACT: one
// bare-mount filesystem singleton, no remount/unmount/getattr/associate/
// mounton, no other devpts_t class (the ptmx node and PTY inodes are
// devpts_t objects — open/PTY allocation is a separate future surface),
// no mqueue_t/sysfs surface, no capability change, no second rule, no
// other subject. Mutations prove the carve-out is narrow.
func TestSELinuxPolicyBuildkitdDevptsMountAuthority(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	const (
		canonical            = testSELinuxPolicyBuildkitdDevptsMountSingleton
		standingTmpfsMount   = testSELinuxPolicyBuildkitdTmpfsMountSingleton
		standingTmpfsCreate  = testSELinuxPolicyBuildkitdTmpfsDirCreateSingleton
		standingTmpfsMounton = testSELinuxPolicyBuildkitdTmpfsDirMountonSingleton
	)
	violations := func(text string) []string {
		var out []string
		count := 0
		for _, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") || !strings.HasPrefix(trimmed, "allow ") {
				continue
			}
			fields := strings.Fields(trimmed)
			if len(fields) < 4 {
				continue
			}
			if fields[2] == "devpts_t:filesystem" {
				if trimmed != canonical {
					out = append(out, "the module's devpts_t:filesystem rules must be exactly the one evidenced bare-mount singleton (the P19 container-init devpts rung — no merged, widened, rider, or foreign-subject forms): "+trimmed)
				}
				count++
				continue
			}
			if strings.Contains(trimmed, "docker_helper_buildkitd_t") && strings.HasPrefix(fields[2], "devpts_t:") {
				out = append(out, "the buildkitd devpts_t surface outside the filesystem class stays closed (the ptmx node and PTY inodes are devpts_t objects; open/PTY allocation and any dir/file/chr_file authority are separate future rungs, never riders of the mount grant): "+trimmed)
				continue
			}
			if strings.Contains(trimmed, "docker_helper_buildkitd_t") && strings.HasPrefix(fields[2], "mqueue_t:") {
				out = append(out, "the mqueue_t surface stays closed for the container-init rung (the /dev/mqueue mount is the recorded NEXT terminal, deliberately NOT granted by this rung): "+trimmed)
				continue
			}
			if strings.Contains(trimmed, "docker_helper_buildkitd_t") && strings.HasPrefix(fields[2], "tmpfs_t:") {
				if trimmed != standingTmpfsMount && trimmed != standingTmpfsCreate && trimmed != standingTmpfsMounton {
					out = append(out, "the standing tmpfs_t surface drifted beyond the P16/P17/P18 singletons: "+trimmed)
				}
				continue
			}
		}
		if count != 1 {
			out = append(out, fmt.Sprintf("the module must carry exactly one buildkitd devpts_t:filesystem allow rule (the P19 singleton), found %d", count))
		}
		if !strings.Contains(text, canonical) {
			out = append(out, "the committed policy must contain the exact P19 buildkitd devpts_t:filesystem mount singleton")
		}
		return out
	}
	if v := violations(policy); len(v) > 0 {
		t.Errorf("the committed policy violates the devpts_t:filesystem authority invariants: %v", v)
	}
	for name, mutated := range map[string]string{
		"widened filesystem permission set": strings.Replace(policy, canonical, "allow docker_helper_buildkitd_t devpts_t:filesystem { mount remount };", 1),
		"remount rider":                     strings.Replace(policy, canonical, canonical+"\nallow docker_helper_buildkitd_t devpts_t:filesystem remount;", 1),
		"unmount rider":                     strings.Replace(policy, canonical, canonical+"\nallow docker_helper_buildkitd_t devpts_t:filesystem unmount;", 1),
		"getattr rider":                     strings.Replace(policy, canonical, canonical+"\nallow docker_helper_buildkitd_t devpts_t:filesystem getattr;", 1),
		"second mount rule":                 strings.Replace(policy, canonical, canonical+"\n"+canonical, 1),
		"devpts dir search rider":           strings.Replace(policy, canonical, canonical+"\nallow docker_helper_buildkitd_t devpts_t:dir search;", 1),
		"devpts chr_file open rider":        strings.Replace(policy, canonical, canonical+"\nallow docker_helper_buildkitd_t devpts_t:chr_file open;", 1),
		"mqueue filesystem mount rider":     strings.Replace(policy, canonical, canonical+"\nallow docker_helper_buildkitd_t mqueue_t:filesystem mount;", 1),
		"foreign subject mount":             strings.Replace(policy, canonical, canonical+"\nallow docker_helper_t devpts_t:filesystem mount;", 1),
		"removed singleton":                 strings.Replace(policy, canonical+"\n", "", 1),
	} {
		if v := violations(mutated); len(v) == 0 {
			t.Errorf("mutation %q must trip the devpts_t:filesystem authority check", name)
		}
	}
}

// TestSELinuxPolicyBuildkitdStateFileMountonAuthority pins the R7 P20
// builder_state_t:file mounton singleton: the buildkitd container-init
// per-op bind mount's FILE__MOUNTON check on the bind TARGET FILE (the
// op's own rootfs /etc/resolv.conf copy, builder_state_t:s0:c1), whose
// fatal denial the P19 authoritative run audited (tclass=file,
// permission mounton, comm runc:[2:INIT], serials 1339/10429) with the
// build's own stderr naming the identical bind. The pin is EXACT: one
// bare file-mounton singleton SEPARATE from the standing state-tree file
// lifecycle rule (the merged loaded form is the CIL linker's
// same-(subject,target,class) representation), no other file permission,
// no dir-class addition, no builder_runtime_t mounton, no chr_file/
// lnk_file tmpfs surface (the recorded next terminal measured by run
// 41518644028 — in the userns flow runc NEVER mknods: the NEWUSER
// namespace forces useBindMount=true, so createDevices'
// bindMountDeviceNode openat-O_CREATs a placeholder file in the container
// /dev tmpfs (tmpfs_t:file create) and binds the host device node over it
// (tmpfs_t:file mounton) — stays ungranted), no capability change, no
// other subject. Mutations prove the
// carve-out is narrow.
func TestSELinuxPolicyBuildkitdStateFileMountonAuthority(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	const (
		canonical           = testSELinuxPolicyBuildkitdStateFileMountonSingleton
		canonicalStateFile  = "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { create read open lock write getattr rename setattr unlink append };"
		canonicalStateDir   = "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir { getattr search write add_name read open create remove_name rmdir setattr rename mounton };"
		standingRuntimeTree = "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir { getattr search write add_name create remove_name mounton setattr };"
	)
	violations := func(text string) []string {
		var out []string
		count := 0
		for _, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") || !strings.HasPrefix(trimmed, "allow ") {
				continue
			}
			fields := strings.Fields(trimmed)
			if len(fields) < 4 {
				continue
			}
			if fields[2] == "docker_helper_builder_state_t:file" {
				switch {
				case trimmed == canonical:
					count++
				case trimmed == canonicalStateFile ||
					trimmed == "allow init_t docker_helper_builder_state_t:file { unlink };" ||
					trimmed == "allow docker_helper_builder_t docker_helper_builder_state_t:file { create read write open getattr setattr unlink };" ||
					trimmed == "allow docker_helper_rootlesskit_t docker_helper_builder_state_t:file { create open read write getattr setattr lock unlink };":
					// the standing lifecycle rule and the other subjects'
					// standing owners are their own owners
				default:
					out = append(out, "the module's buildkitd-subject builder_state_t:file rules must be exactly the two evidenced forms (the standing lifecycle rule and the P20 bare mounton singleton — no merged, widened, rider, or foreign-subject forms): "+trimmed)
				}
				continue
			}
			if fields[2] == "docker_helper_builder_state_t:dir" {
				if strings.Contains(trimmed, "docker_helper_buildkitd_t") && trimmed != canonicalStateDir {
					out = append(out, "the buildkitd state-tree dir surface drifted beyond the standing owner: "+trimmed)
				}
				continue
			}
			if strings.Contains(trimmed, "docker_helper_buildkitd_t") && strings.HasPrefix(fields[2], "docker_helper_builder_runtime_t:") {
				if trimmed != standingRuntimeTree && !strings.Contains(trimmed, "sock_file") && !strings.Contains(trimmed, "fifo_file") && !strings.Contains(trimmed, "lnk_file") {
					out = append(out, "the runtime-tree surface drifted: "+trimmed)
				}
				continue
			}
			if strings.Contains(trimmed, "docker_helper_buildkitd_t") && (strings.HasPrefix(fields[2], "tmpfs_t:chr_file") || strings.HasPrefix(fields[2], "tmpfs_t:lnk_file")) {
				out = append(out, "the tmpfs_t chr_file/lnk_file surfaces stay closed for the container-init rung (the createDevices device-node stage is the recorded NEXT terminal measured by run 41518644028 — the userns path bind-mounts the nodes and never mknods — deliberately NOT granted by this rung): "+trimmed)
				continue
			}
		}
		if count != 1 {
			out = append(out, fmt.Sprintf("the module must carry exactly one buildkitd builder_state_t:file mounton allow rule (the P20 singleton), found %d", count))
		}
		if !strings.Contains(text, canonical) {
			out = append(out, "the committed policy must contain the exact P20 buildkitd builder_state_t:file mounton singleton")
		}
		if !strings.Contains(text, canonicalStateFile) {
			out = append(out, "the committed policy must retain the exact standing buildkitd builder_state_t:file lifecycle rule")
		}
		return out
	}
	if v := violations(policy); len(v) > 0 {
		t.Errorf("the committed policy violates the builder_state_t:file mounton authority invariants: %v", v)
	}
	for name, mutated := range map[string]string{
		"widened file permission set": strings.Replace(policy, canonical, "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { mounton write };", 1),
		"write rider":                 strings.Replace(policy, canonical, canonical+"\nallow docker_helper_buildkitd_t docker_helper_builder_state_t:file write;", 1),
		"merged into lifecycle rule":  strings.Replace(policy, canonicalStateFile, "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { create read open lock write getattr rename setattr unlink append mounton };", 1),
		"second mounton rule":         strings.Replace(policy, canonical, canonical+"\n"+canonical, 1),
		"runtime-tree file mounton":   strings.Replace(policy, canonical, canonical+"\nallow docker_helper_buildkitd_t docker_helper_builder_runtime_t:file mounton;", 1),
		"chr_file create rider":       strings.Replace(policy, canonical, canonical+"\nallow docker_helper_buildkitd_t tmpfs_t:chr_file create;", 1),
		"lnk_file create rider":       strings.Replace(policy, canonical, canonical+"\nallow docker_helper_buildkitd_t tmpfs_t:lnk_file create;", 1),
		"foreign subject mounton":     strings.Replace(policy, canonical, canonical+"\nallow docker_helper_t docker_helper_builder_state_t:file mounton;", 1),
		"removed singleton":           strings.Replace(policy, canonical+"\n", "", 1),
	} {
		if v := violations(mutated); len(v) == 0 {
			t.Errorf("mutation %q must trip the builder_state_t:file mounton authority check", name)
		}
	}
}

// TestSELinuxPolicyCompiledBuildkitdTmpfsDirParity compiles the shipped
// module with checkmodule and proves the COMPILED policy — the artifact
// the kernel actually loads — carries exactly the source-pinned buildkitd
// tmpfs_t:dir and devpts_t:filesystem surface, both directions of the
// parity: the P17 create singleton, the P18 mounton singleton and the P19
// devpts mount singleton are present in the compiled CIL, and the
// compiled CIL contains NO other buildkitd_t -> tmpfs_t:dir allow and NO
// buildkitd_t -> devpts_t allow beyond the exact P19 filesystem mount
// (an effective permission that a source sweep would miss cannot hide in
// the compiled output). Skipped when checkmodule is unavailable (the
// plain go test run stays independent of the SELinux toolchain).
func TestSELinuxPolicyCompiledBuildkitdTmpfsDirParity(t *testing.T) {
	requirePackagingTool(t, "checkmodule")

	outDir := t.TempDir()
	cil := filepath.Join(outDir, "docker_helper.cil")
	cmd := exec.Command("checkmodule", "-M", "-m", "-C", "-o", cil, "packaging/selinux/docker-helper.te")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("checkmodule -C failed: %v\n%s", err, out)
	}
	compiled, err := os.ReadFile(cil)
	if err != nil {
		t.Fatal(err)
	}
	text := string(compiled)
	for _, want := range []string{
		"(allow docker_helper_buildkitd_t tmpfs_t (dir (create)))",
		"(allow docker_helper_buildkitd_t tmpfs_t (dir (mounton)))",
		"(allow docker_helper_buildkitd_t devpts_t (filesystem (mount)))",
		"(allow docker_helper_buildkitd_t docker_helper_builder_state_t (file (mounton)))",
		"(allow docker_helper_rootlesskit_t tmpfs_t (dir (create mounton)))",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("compiled policy must contain: %s", want)
		}
	}
	if n := strings.Count(text, "(allow docker_helper_buildkitd_t tmpfs_t (dir "); n != 2 {
		t.Errorf("compiled policy must carry exactly two buildkitd tmpfs_t:dir allow rules, got %d", n)
	}
	if n := strings.Count(text, "(allow docker_helper_buildkitd_t devpts_t "); n != 1 {
		t.Errorf("compiled policy must carry exactly one buildkitd devpts_t allow rule (the P19 filesystem mount singleton), got %d", n)
	}
	if n := strings.Count(text, "(allow docker_helper_buildkitd_t docker_helper_builder_state_t (file "); n != 2 {
		t.Errorf("compiled policy must carry exactly two buildkitd builder_state_t:file allow rules (the standing lifecycle rule and the P20 bare mounton singleton), got %d", n)
	}
}

func TestSELinuxPolicyBuildkitdNsfsAuthority(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	const (
		canonicalProbeGetattr = "allow docker_helper_buildkitd_t nsfs_t:file getattr;"
		canonicalReadFile     = "allow docker_helper_buildkitd_t nsfs_t:file read;"
		canonicalOpenFile     = "allow docker_helper_buildkitd_t nsfs_t:file open;"
	)
	checkPolicy := func(text string) (failed bool, reason string) {
		getattr := 0
		readFile := 0
		openFile := 0
		for _, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			if !strings.HasPrefix(trimmed, "allow ") || !strings.Contains(trimmed, "nsfs_t") {
				continue
			}
			if !strings.Contains(trimmed, "docker_helper_buildkitd_t") {
				continue
			}
			switch trimmed {
			case canonicalProbeGetattr:
				getattr++
			case canonicalReadFile:
				readFile++
			case canonicalOpenFile:
				openFile++
			default:
				return true, "non-canonical buildkitd nsfs rule: " + trimmed
			}
		}
		if getattr != 1 {
			return true, "the canonical getattr singleton count is not exactly one"
		}
		if readFile != 1 {
			return true, "the canonical read singleton count is not exactly one"
		}
		if openFile != 1 {
			return true, "the canonical open singleton count is not exactly one"
		}
		return false, ""
	}
	if failed, reason := checkPolicy(policy); failed {
		t.Errorf("the committed policy violates the buildkitd nsfs authority invariants: %s", reason)
	}
	singleton := map[string]string{"getattr": canonicalProbeGetattr, "readFile": canonicalReadFile, "openFile": canonicalOpenFile}
	for _, mut := range []struct {
		name   string
		target string
		rule   string
	}{
		{"missing getattr (the 4C-83 probe rung removed)", "getattr", ""},
		{"missing nsfs read (the P9 rung removed)", "readFile", ""},
		{"missing nsfs open (the P10 rung removed)", "openFile", ""},
		{"parallel duplicate getattr", "", "allow docker_helper_buildkitd_t nsfs_t:file getattr;\n"},
		{"parallel duplicate read", "", "allow docker_helper_buildkitd_t nsfs_t:file read;\n"},
		{"parallel duplicate open", "", "allow docker_helper_buildkitd_t nsfs_t:file open;\n"},
		{"merged { read open } (the open-completion hook is a separate check)", "", "allow docker_helper_buildkitd_t nsfs_t:file { read open };\n"},
		{"merged { getattr read open }", "", "allow docker_helper_buildkitd_t nsfs_t:file { getattr read open };\n"},
		{"getattr rider on the read singleton", "readFile", "REPLACE:allow docker_helper_buildkitd_t nsfs_t:file { read getattr };\n"},
		{"ioctl rider on the read singleton", "readFile", "REPLACE:allow docker_helper_buildkitd_t nsfs_t:file { read ioctl };\n"},
		{"lock rider on the read singleton", "readFile", "REPLACE:allow docker_helper_buildkitd_t nsfs_t:file { read lock };\n"},
		{"write rider on the read singleton", "readFile", "REPLACE:allow docker_helper_buildkitd_t nsfs_t:file { read write };\n"},
		{"write rider on the open singleton", "openFile", "REPLACE:allow docker_helper_buildkitd_t nsfs_t:file { open write };\n"},
		{"ioctl rider on the open singleton", "openFile", "REPLACE:allow docker_helper_buildkitd_t nsfs_t:file { open ioctl };\n"},
		{"read wrong source domain", "readFile", "REPLACE:allow docker_helper_builder_launcher_t nsfs_t:file read;"},
		{"read wrong class", "readFile", "REPLACE:allow docker_helper_buildkitd_t nsfs_t:dir read;"},
		{"open wrong source domain", "openFile", "REPLACE:allow docker_helper_builder_launcher_t nsfs_t:file open;"},
		{"read instead of getattr (the probe singleton displaced)", "getattr", "REPLACE:allow docker_helper_buildkitd_t nsfs_t:file read;"},
		{"getattr instead of read (the read singleton displaced)", "readFile", "REPLACE:allow docker_helper_buildkitd_t nsfs_t:file getattr;"},
		{"open instead of read (the read singleton displaced)", "readFile", "REPLACE:allow docker_helper_buildkitd_t nsfs_t:file open;"},
		{"read instead of open (the open singleton displaced)", "openFile", "REPLACE:allow docker_helper_buildkitd_t nsfs_t:file read;"},
	} {
		mutated := policy
		switch {
		case mut.target != "" && mut.rule == "":
			mutated = strings.Replace(policy, singleton[mut.target]+"\n", "", 1)
		case mut.target != "" && strings.HasPrefix(mut.rule, "REPLACE:"):
			after, _ := strings.CutPrefix(mut.rule, "REPLACE:")
			mutated = strings.Replace(policy, singleton[mut.target], after, 1)
		default:
			mutated = policy + mut.rule
		}
		if failed, _ := checkPolicy(mutated); !failed {
			t.Errorf("mutation %q must trip the buildkitd nsfs authority invariants", mut.name)
		}
	}
	// The removal mutations must actually remove their singletons.
	if removed := strings.Replace(policy, canonicalProbeGetattr+"\n", "", 1); removed == policy {
		t.Fatal("the standing nsfs getattr line was not found for the removal mutation")
	}
	if removed := strings.Replace(policy, canonicalReadFile+"\n", "", 1); removed == policy {
		t.Fatal("the standing nsfs read line was not found for the removal mutation")
	}
	if removed := strings.Replace(policy, canonicalOpenFile+"\n", "", 1); removed == policy {
		t.Fatal("the standing nsfs open line was not found for the removal mutation")
	}
}

func TestSELinuxPolicyLauncherCgroupClosureS15(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	if v := s15LauncherCgroupViolations(policy); len(v) > 0 {
		t.Errorf("the committed policy violates the S15 launcher cgroup closure invariants: %v", v)
	}
	// The decode pin + the anti-merge pins (the kernel classmap, the same
	// bit-layout lesson the 4C staircase pinned): decode(dir, 0x20000000)
	// = exactly { search }; decode(filesystem, 0x8) = exactly { getattr }
	// — a DIFFERENT tuple (the buildkitd cgroup statfs probe surface,
	// never the launcher traversal); the file-class read/open/getattr
	// tuples are DIFFERENT authorities from the dir search traversal.
	s15Decode := func(class string, mask uint) string {
		names := []struct {
			bit  uint
			name string
		}{}
		switch class {
		case "dir":
			names = []struct {
				bit  uint
				name string
			}{
				{0x1, "ioctl"}, {0x2, "read"}, {0x4, "write"}, {0x8, "create"},
				{0x10, "getattr"}, {0x20, "setattr"}, {0x40, "lock"}, {0x800, "unlink"},
				{0x4000, "link"}, {0x8000, "rename"}, {0x10000, "mounton"},
				{0x40000, "open"}, {0x4000000, "add_name"}, {0x8000000, "remove_name"},
				{0x20000000, "search"}, {0x40000000, "rmdir"},
			}
		case "file":
			names = []struct {
				bit  uint
				name string
			}{
				{0x1, "ioctl"}, {0x2, "read"}, {0x4, "write"}, {0x8, "create"},
				{0x10, "getattr"}, {0x20, "setattr"}, {0x40, "lock"}, {0x800, "unlink"},
				{0x40000, "open"},
			}
		case "filesystem":
			names = []struct {
				bit  uint
				name string
			}{
				{0x1, "mount"}, {0x2, "remount"}, {0x4, "unmount"}, {0x8, "getattr"},
				{0x10, "relabelfrom"}, {0x20, "relabelto"}, {0x40, "associate"},
				{0x400, "quotamod"}, {0x800, "quotaget"},
			}
		}
		perms := []string{}
		for _, n := range names {
			if mask&n.bit != 0 {
				perms = append(perms, n.name)
			}
		}
		return class + " { " + strings.Join(perms, " ") + " }"
	}
	if got := s15Decode("dir", 0x20000000); got != "dir { search }" {
		t.Errorf("kernel classmap decode: the S15 grant candidate must be the tuple (dir, { search }), got %s", got)
	}
	if got := s15Decode("filesystem", 0x8); got != "filesystem { getattr }" {
		t.Errorf("kernel classmap decode: the filesystem getattr tuple must stay (filesystem, { getattr }), got %s", got)
	}
	if s15Decode("filesystem", 0x8) == s15Decode("dir", 0x20000000) {
		t.Error("kernel classmap decode: the (filesystem, 0x8) and (dir, 0x20000000) tuples must stay DISTINCT authorities (the tclass-loss error) — the buildkitd cgroup statfs probe surface is never the launcher traversal")
	}
	if got := s15Decode("file", 0x40002); got != "file { read open }" {
		t.Errorf("kernel classmap decode: the file read|open tuple must stay (file, { read open }), got %s", got)
	}
	if s15Decode("file", 0x40002) == s15Decode("dir", 0x20000000) {
		t.Error("kernel classmap decode: the file read|open tuple and the dir search tuple must stay DISTINCT authorities")
	}
	if s15Decode("file", 0x10) == s15Decode("dir", 0x20000000) {
		t.Error("kernel classmap decode: the file getattr tuple and the dir search tuple must stay DISTINCT authorities")
	}
	// Mutations: the missing rule is the regression, every rider shape is
	// forbidden, and a second launcher cgroup rule in any class trips.
	mutations := []struct {
		name string
		rule string
	}{
		{"the rule removed (the pre-S15 regression)", ""},
		{"dir read rider", "allow docker_helper_builder_launcher_t cgroup_t:dir { search read };"},
		{"dir open rider", "allow docker_helper_builder_launcher_t cgroup_t:dir { search open };"},
		{"dir getattr rider", "allow docker_helper_builder_launcher_t cgroup_t:dir { search getattr };"},
		{"dir write rider", "allow docker_helper_builder_launcher_t cgroup_t:dir { search write };"},
		{"dir add_name rider", "allow docker_helper_builder_launcher_t cgroup_t:dir { search add_name };"},
		{"dir remove_name rider", "allow docker_helper_builder_launcher_t cgroup_t:dir { search remove_name };"},
		{"dir rmdir rider", "allow docker_helper_builder_launcher_t cgroup_t:dir { search rmdir };"},
		{"dir mounton rider", "allow docker_helper_builder_launcher_t cgroup_t:dir { search mounton };"},
		{"file read/open (the manager's cpu.max shape, NOT the launcher's)", "allow docker_helper_builder_launcher_t cgroup_t:file { read open };"},
		{"file getattr", "allow docker_helper_builder_launcher_t cgroup_t:file { getattr };"},
		{"filesystem getattr (the buildkitd statfs shape)", "allow docker_helper_builder_launcher_t cgroup_t:filesystem { getattr };"},
		{"second dir rule (split rule)", "allow docker_helper_builder_launcher_t cgroup_t:dir search;\nallow docker_helper_builder_launcher_t cgroup_t:dir getattr;"},
		{"a buildkitd cgroup rider (the forbidden merge)", "allow docker_helper_buildkitd_t cgroup_t:dir { search };"},
	}
	for _, mut := range mutations {
		mutated := policy
		if mut.rule == "" {
			mutated = strings.Replace(mutated, "allow docker_helper_builder_launcher_t cgroup_t:dir { search };", "", 1)
		} else {
			mutated = policy + "\n" + mut.rule
		}
		if len(s15LauncherCgroupViolations(mutated)) == 0 {
			t.Errorf("mutation %q must trip the S15 launcher cgroup closure invariant", mut.name)
		}
	}
}

// TestSELinuxPolicyRootlesskitMovedAccess verifies the child domain's
// non-state grants are exactly the rootlesskit-attributed evidence surface:
// the Go-runtime startup reads mirrored from the proven manager rules
// (cgroup2 walk, net sysctl, passwd identity resolution), the
// user-namespace limit read, the inst.diag output pipe, the 4C-3
// same-domain nsenter exec grant, and the 4C-6 same-domain ip execution
// grant over the DISTRO's ifconfig_exec_t identity. The nsenter block is
// the exec-identity structural invariant: the dedicated type exists, the
// grant is exactly the 4C-2 boundary's source-side set (execute/read/open/
// execute_no_trans/getattr/map, NO entrypoint), nsenter stays IN the flow
// domain (no type_transition, no docker_helper_nsenter_t domain anywhere),
// no other subject holds an nsenter_exec_t allow, and no generic bin_t
// execution exists for the child (getsubids stays closed). The ip block is
// the second exec-identity structural invariant: the distro ifconfig_exec_t
// type is required, the grant is exactly the proven same-domain loader set,
// the shipped .fc carries NO delta for it (no custom ip exec type, no
// relabel of the distro inode), the module contains ZERO ifconfig_t
// references (no transition into the distro's broad administration domain,
// no entrypoint, no role addition, no range_transition, no copied
// capability/socket/tun/sysctl rules), no other subject holds an
// ifconfig_exec_t allow, no generic bin_t execution exists, and the child
// domain stays an mcs_constrained_type member. Mutations prove both
// shapes: type_transitions, entrypoint additions, widened perm sets
// (+entrypoint/+ioctl/+lock/+setattr), the missing execute and missing
// execute_no_trans regressions, generic bin_t execute grants, and grants
// for another subject all trip.
func TestSELinuxPolicyRootlesskitMovedAccess(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	for _, want := range []string{
		"allow docker_helper_rootlesskit_t cgroup_t:dir { search };",
		"allow docker_helper_rootlesskit_t cgroup_t:file { read open };",
		"allow docker_helper_rootlesskit_t sysctl_net_t:dir { search };",
		"allow docker_helper_rootlesskit_t sysctl_net_t:file { read open };",
		"allow docker_helper_rootlesskit_t passwd_file_t:file { read open getattr };",
		"allow docker_helper_rootlesskit_t sysctl_t:file { read open getattr };",
		"allow docker_helper_rootlesskit_t docker_helper_builder_t:fifo_file { write };",
		"allow docker_helper_rootlesskit_t docker_helper_nsenter_exec_t:file { execute read open execute_no_trans getattr map };",
		// The 4C-6 same-domain ip execution over the DISTRO's shared
		// network-tool exec type; the require block must declare it.
		"type ifconfig_exec_t;",
		"allow docker_helper_rootlesskit_t ifconfig_exec_t:file { execute read open execute_no_trans getattr map };",
		// The domain's isolation shape (§6/§7 pins).
		"typeattribute docker_helper_rootlesskit_t mcs_constrained_type;",
	} {
		if !strings.Contains(policy, want) {
			t.Errorf("the rootlesskit child domain's moved access must be exact: %q", want)
		}
	}
	if !strings.Contains(policy, "type docker_helper_nsenter_exec_t, file_type;") {
		t.Error("SELinux policy must declare docker_helper_nsenter_exec_t")
	}
	// nsenterViolations returns one violation per line of module text that
	// breaks the nsenter exec-identity invariants: no nsenter process
	// domain may exist, no transition may involve the nsenter exec type,
	// no generic bin_t execution for the flow child (getsubids stays
	// closed), and the nsenter exec grant is unique to the rootlesskit
	// child domain and exact.
	nsenterViolations := func(text string) []string {
		var violations []string
		for _, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") {
				continue
			}
			if strings.Contains(trimmed, "type docker_helper_nsenter_t") {
				violations = append(violations, "nsenter must stay in the flow domain: no nsenter process domain may exist")
			}
			if strings.HasPrefix(trimmed, "type_transition ") && strings.Contains(trimmed, "docker_helper_nsenter") {
				violations = append(violations, "nsenter exec must not transition (execute_no_trans, same domain)")
			}
			if strings.HasPrefix(trimmed, "allow docker_helper_rootlesskit_t bin_t:file") {
				violations = append(violations, "no generic bin_t execution for the flow child (getsubids stays closed)")
			}
			if strings.HasPrefix(trimmed, "allow ") && strings.Contains(trimmed, "docker_helper_nsenter_exec_t:") &&
				trimmed != "allow docker_helper_rootlesskit_t docker_helper_nsenter_exec_t:file { execute read open execute_no_trans getattr map };" {
				violations = append(violations, "the nsenter exec grant is unique to the rootlesskit child domain and must be exact")
			}
		}
		return violations
	}
	if violations := nsenterViolations(policy); len(violations) > 0 {
		t.Errorf("the committed policy violates the nsenter exec-identity invariants: %v", violations)
	}
	for _, mut := range []struct {
		name string
		rule string
	}{
		{"transition to a separate nsenter domain", "type_transition docker_helper_rootlesskit_t docker_helper_nsenter_exec_t:process docker_helper_nsenter_t;"},
		{"transition on the same-domain identity", "type_transition docker_helper_rootlesskit_t docker_helper_nsenter_exec_t:process docker_helper_rootlesskit_t;"},
		{"entrypoint addition", "allow docker_helper_rootlesskit_t docker_helper_nsenter_exec_t:file { execute read open execute_no_trans getattr map entrypoint };"},
		{"widened nsenter perms", "allow docker_helper_rootlesskit_t docker_helper_nsenter_exec_t:file { execute read open execute_no_trans getattr map setattr };"},
		{"generic bin_t execute", "allow docker_helper_rootlesskit_t bin_t:file { execute };"},
		{"nsenter exec for the manager", "allow docker_helper_builder_t docker_helper_nsenter_exec_t:file { execute read open execute_no_trans getattr map };"},
		{"nsenter exec for the launcher", "allow docker_helper_builder_launcher_t docker_helper_nsenter_exec_t:file { execute read open };"},
		{"nsenter exec for the UID-map helper", "allow docker_helper_newuidmap_t docker_helper_nsenter_exec_t:file { execute };"},
		{"nsenter exec for the GID-map helper", "allow docker_helper_newgidmap_t docker_helper_nsenter_exec_t:file { execute };"},
		{"nsenter exec for the network helper", "allow docker_helper_slirp4netns_t docker_helper_nsenter_exec_t:file { execute };"},
	} {
		if len(nsenterViolations(policy+"\n"+mut.rule)) == 0 {
			t.Errorf("mutation %q must trip the nsenter exec-identity invariant", mut.name)
		}
	}
	// ipExecViolations returns one violation per line of module text that
	// breaks the ip execution-identity invariants: the distro ifconfig_t
	// administration domain must receive ZERO semantic references from
	// this module (no process transition, no entrypoint, no role addition,
	// no range_transition, no copied capability/socket/tun/sysctl rules —
	// the same-domain model only), no custom ip exec type may exist, no
	// generic bin_t execution for the flow child, the .fc must carry no
	// ip/ifconfig relabel, and the ifconfig_exec_t allow is unique to the
	// rootlesskit child domain and exact.
	fc := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.fc")
	if strings.Contains(fc, "ifconfig") {
		t.Errorf("the shipped .fc must carry no delta for the distro ip/ifconfig identity (the distro label stands): %q", "ifconfig")
	}
	ipExecViolations := func(text string) []string {
		var violations []string
		for _, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") {
				continue
			}
			// "ifconfig_t" is not a substring of "ifconfig_exec_t", so this
			// matches exactly the distro administration-domain references.
			if strings.Contains(trimmed, "ifconfig_t") {
				violations = append(violations, "the module must hold zero ifconfig_t references (same-domain execution, never the distro administration domain): "+trimmed)
			}
			if strings.Contains(trimmed, "docker_helper_ip_exec_t") {
				violations = append(violations, "no custom ip exec type may exist (the distro ifconfig_exec_t identity is used)")
			}
			if (strings.HasPrefix(trimmed, "type_transition ") || strings.HasPrefix(trimmed, "range_transition ")) &&
				strings.Contains(trimmed, "ifconfig_exec_t") {
				violations = append(violations, "the ip executable must not transition or carry a range_transition (execute_no_trans, same domain)")
			}
			if strings.HasPrefix(trimmed, "allow docker_helper_rootlesskit_t bin_t:file") {
				violations = append(violations, "no generic bin_t execution for the flow child (the ip grant stays pointed)")
			}
			if strings.HasPrefix(trimmed, "allow ") && strings.Contains(trimmed, "ifconfig_exec_t:") &&
				trimmed != "allow docker_helper_rootlesskit_t ifconfig_exec_t:file { execute read open execute_no_trans getattr map };" {
				violations = append(violations, "the ip execution grant is unique to the rootlesskit child domain and must be exact")
			}
		}
		return violations
	}
	if violations := ipExecViolations(policy); len(violations) > 0 {
		t.Errorf("the committed policy violates the ip execution-identity invariants: %v", violations)
	}
	// Missing-perm regressions: neither shortened shape is the evidenced
	// same-domain loader set.
	for _, regressed := range []struct {
		name string
		rule string
	}{
		{"missing execute", "allow docker_helper_rootlesskit_t ifconfig_exec_t:file { read open execute_no_trans getattr map };"},
		{"missing execute_no_trans", "allow docker_helper_rootlesskit_t ifconfig_exec_t:file { execute read open getattr map };"},
	} {
		mutated := strings.Replace(policy,
			"allow docker_helper_rootlesskit_t ifconfig_exec_t:file { execute read open execute_no_trans getattr map };",
			regressed.rule, 1)
		if len(ipExecViolations(mutated)) == 0 {
			t.Errorf("the ip grant %q regression must trip the exec-identity invariant", regressed.name)
		}
	}
	for _, mut := range []struct {
		name string
		rule string
	}{
		{"transition into the distro ifconfig_t domain", "type_transition docker_helper_rootlesskit_t ifconfig_exec_t:process ifconfig_t;"},
		{"process transition grant toward ifconfig_t", "allow docker_helper_rootlesskit_t ifconfig_t:process transition;"},
		{"entrypoint grant for ifconfig_t", "allow docker_helper_rootlesskit_t ifconfig_t:file entrypoint;"},
		{"role addition for ifconfig_t", "role system_r types ifconfig_t;"},
		{"range_transition into ifconfig_t", "range_transition docker_helper_rootlesskit_t ifconfig_exec_t:process s0;"},
		{"copied ifconfig_t netlink rule", "allow ifconfig_t self:netlink_route_socket { create };"},
		{"entrypoint addition", "allow docker_helper_rootlesskit_t ifconfig_exec_t:file { execute read open execute_no_trans getattr map entrypoint };"},
		{"ioctl addition", "allow docker_helper_rootlesskit_t ifconfig_exec_t:file { execute read open execute_no_trans getattr map ioctl };"},
		{"lock addition", "allow docker_helper_rootlesskit_t ifconfig_exec_t:file { execute read open execute_no_trans getattr map lock };"},
		{"setattr addition", "allow docker_helper_rootlesskit_t ifconfig_exec_t:file { execute read open execute_no_trans getattr map setattr };"},
		{"custom ip exec type", "type docker_helper_ip_exec_t, file_type;"},
		{"generic bin_t execute", "allow docker_helper_rootlesskit_t bin_t:file { execute };"},
		{"ip exec for the manager", "allow docker_helper_builder_t ifconfig_exec_t:file { execute read open execute_no_trans getattr map };"},
		{"ip exec for the launcher", "allow docker_helper_builder_launcher_t ifconfig_exec_t:file { execute read open };"},
		{"ip exec for the UID-map helper", "allow docker_helper_newuidmap_t ifconfig_exec_t:file { execute };"},
		{"ip exec for the GID-map helper", "allow docker_helper_newgidmap_t ifconfig_exec_t:file { execute };"},
		{"ip exec for the network helper", "allow docker_helper_slirp4netns_t ifconfig_exec_t:file { execute };"},
	} {
		if len(ipExecViolations(policy+"\n"+mut.rule)) == 0 {
			t.Errorf("mutation %q must trip the ip exec-identity invariant", mut.name)
		}
	}
	// The 4C-11/4C-12/4C-14/4C-17 TUN/TAP device-node invariant: the
	// require block declares the DISTRO-owned type tun_tap_device_t
	// (unchanged; chr_file already required ioctl — require delta zero),
	// and the rootlesskit child domain holds EXACTLY ONE allow on it —
	// the evidenced open(O_RDWR) chain EXTENDED by the ordinary ioctl bit
	// ({ read write open ioctl }; selinux_inode_permission() passed
	// { read write }, selinux_file_open() -> open_file_to_av() needed
	// `open`, and the canonical 4C-13 enforcing run 36731429729 proved
	// the ioctl gate at ioctlcmd=0x54ca = TUNSETIFF) — plus EXACTLY ONE
	// allowxperm rule pinning the extended-permission command authority
	// to { 0x54ca 0x54cb } (TUNSETIFF + TUNSETPERSIST, the two
	// live-proven create-the-tap commands: TUNSETIFF at the 4C-13
	// boundary and TUNSETPERSIST at the 4C-16 boundary — the iproute2
	// tap_add_ioctl() sequence's only two ioctls for this invocation;
	// every other chr_file ioctl command stays closed — no third value,
	// no range 0x5400-0x54ff / 0x54ca-0x54cc, no complement
	// ~{ 0x54ca 0x54cb }; an ordinary ioctl bit with no allowxperm for
	// the tuple would be UNRESTRICTED command authority). No other
	// permission of chr_file (getattr/append/lock/create/setattr all stay
	// closed), no distro macro import (corenet_rw_tun_tap_dev() expands
	// far beyond the observed chain AND carries no allowxperm — a macro
	// import would grant unrestricted ioctl), no custom tun device type,
	// no .fc relabel of the global node, no capability surface (the TUN
	// driver's ns_capable check is carried by the child's own cap_userns
	// rule), no other subject holds a tun_tap_device_t ioctl xperm rule —
	// the 4C-34 helper's independent single-command { 0x54ca } whitelist
	// is owned by the slirp4netns helper test, not by this rootlesskit
	// surface's owner — and no subject beyond the two TUN users holds a
	// tun_tap_device_t allow rule — the 4C-31/4C-32/4C-33 helper's
	// independent ordinary staircase is owned by the slirp4netns helper
	// test.
	for _, want := range []string{
		"type tun_tap_device_t;",
		"allow docker_helper_rootlesskit_t tun_tap_device_t:chr_file { read write open ioctl };",
		"allowxperm docker_helper_rootlesskit_t tun_tap_device_t:chr_file ioctl { 0x54ca 0x54cb };",
	} {
		if !strings.Contains(policy, want) {
			t.Errorf("the tun-tap device-node { read write open ioctl } + TUNSETIFF/TUNSETPERSIST xperm grant must be present: %q", want)
		}
	}
	if strings.Contains(fc, "/dev/net/tun") {
		t.Errorf("the shipped .fc must carry no delta for the global distro TUN node (the distro label stands): %q", "/dev/net/tun")
	}
	tunViolations := func(text string) []string {
		var violations []string
		rootlesskitTunRules := 0
		rootlesskitTunXpermRules := 0
		for _, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") || trimmed == "" {
				continue
			}
			switch {
			case strings.Contains(trimmed, "corenet_rw_tun_tap_dev"):
				violations = append(violations, "the distro macro must not be used (its rw_chr_file_perms expansion carries getattr/append/ioctl/lock beyond the observed chain, and a macro carries no allowxperm — an imported macro would grant unrestricted ioctl command authority): "+trimmed)
			case strings.Contains(trimmed, "docker_helper_tun_exec_t") || strings.Contains(trimmed, "docker_helper_tun_device_t"):
				violations = append(violations, "no custom tun device type may exist (the distro tun_tap_device_t identity is used): "+trimmed)
			case strings.HasPrefix(trimmed, "allowxperm ") && strings.Contains(trimmed, "tun_tap_device_t"):
				switch trimmed {
				case "allowxperm docker_helper_rootlesskit_t tun_tap_device_t:chr_file ioctl { 0x54ca 0x54cb };":
					rootlesskitTunXpermRules++
				case "allowxperm docker_helper_slirp4netns_t tun_tap_device_t:chr_file ioctl 0x54ca;":
					// The 4C-34 helper rule: an independent single-command
					// whitelist owned by the slirp4netns helper test
					// (not re-pinned here — no shared TUN abstraction).
				default:
					violations = append(violations, fmt.Sprintf("the tun_tap_device_t ioctl xperm surface is exactly the two TUN users' own pinned rules — the rootlesskit child's { 0x54ca 0x54cb } and the 4C-34 helper's { 0x54ca } — no third command, no range, no complement, no other subject: %s", trimmed))
				}
			case strings.HasPrefix(trimmed, "allow ") && strings.Contains(trimmed, "tun_tap_device_t:chr_file"):
				switch trimmed {
				case "allow docker_helper_rootlesskit_t tun_tap_device_t:chr_file { read write open ioctl };":
					rootlesskitTunRules++
				case "allow docker_helper_slirp4netns_t tun_tap_device_t:chr_file { read write open ioctl };":
					// The 4C-33 helper rule: an independent TUN
					// staircase owned by the slirp4netns helper test
					// (not re-pinned here — no shared TUN abstraction).
				default:
					violations = append(violations, fmt.Sprintf("the tun_tap_device_t surface is exactly the two TUN users' own pinned rules — the rootlesskit child's { read write open ioctl } plus its xperm and the 4C-33 helper { read write open ioctl } (the helper holds NO xperm) — no other permission, no other subject: %s", trimmed))
				}
			case strings.Contains(trimmed, "docker_helper_rootlesskit_t") && (strings.Contains(trimmed, "capability net_admin") || strings.Contains(trimmed, "capability net_raw") || strings.Contains(trimmed, "cap_userns net_admin")):
				violations = append(violations, fmt.Sprintf("no capability surface accompanies the tun open (the TUN driver's ns_capable check stays a separate live boundary): %s", trimmed))
			}
		}
		if rootlesskitTunRules != 1 {
			violations = append(violations, fmt.Sprintf("the rootlesskit child domain must hold exactly one tun_tap_device_t rule — the evidenced { read write open ioctl } grant — found %d", rootlesskitTunRules))
		}
		if rootlesskitTunXpermRules != 1 {
			violations = append(violations, fmt.Sprintf("the rootlesskit child domain must hold exactly one tun_tap_device_t ioctl xperm rule — the evidenced { 0x54ca 0x54cb } TUNSETIFF+TUNSETPERSIST rule — found %d", rootlesskitTunXpermRules))
		}
		return violations
	}
	if violations := tunViolations(policy); len(violations) > 0 {
		t.Errorf("the committed policy violates the tun-tap device-node invariants: %v", violations)
	}
	// Missing-perm regressions: no shortened shape is the evidenced
	// open(O_RDWR)+TUNSETIFF chain.
	for _, regressed := range []struct {
		name string
		rule string
	}{
		{"missing open", "allow docker_helper_rootlesskit_t tun_tap_device_t:chr_file { read write ioctl };"},
		{"missing write", "allow docker_helper_rootlesskit_t tun_tap_device_t:chr_file { read open ioctl };"},
		{"missing read", "allow docker_helper_rootlesskit_t tun_tap_device_t:chr_file { write open ioctl };"},
		{"missing ioctl (the 4C-12 shape must trip again)", "allow docker_helper_rootlesskit_t tun_tap_device_t:chr_file { read write open };"},
	} {
		mutated := strings.Replace(policy,
			"allow docker_helper_rootlesskit_t tun_tap_device_t:chr_file { read write open ioctl };",
			regressed.rule, 1)
		if len(tunViolations(mutated)) == 0 {
			t.Errorf("the tun grant %q regression must trip the device-node invariant", regressed.name)
		}
	}
	// Xperm regressions: the TUNSETIFF+TUNSETPERSIST xperm rule must
	// exist exactly once, exactly as pinned — removal, a missing
	// 0x54ca, a missing 0x54cb (the pre-4C-17 shape), and a wrong value
	// all destroy the exact two-command authority.
	for _, regressed := range []struct {
		name string
		rule string
	}{
		{"missing allowxperm", ""},
		{"missing 0x54ca", "allowxperm docker_helper_rootlesskit_t tun_tap_device_t:chr_file ioctl { 0x54c8 };"},
		{"missing 0x54cb (the pre-4C-17 { 0x54ca } shape must trip again)", "allowxperm docker_helper_rootlesskit_t tun_tap_device_t:chr_file ioctl { 0x54ca };"},
	} {
		mutated := strings.Replace(policy,
			"allowxperm docker_helper_rootlesskit_t tun_tap_device_t:chr_file ioctl { 0x54ca 0x54cb };",
			regressed.rule, 1)
		if len(tunViolations(mutated)) == 0 {
			t.Errorf("the tun xperm grant %q regression must trip the device-node invariant", regressed.name)
		}
	}
	for _, mut := range []struct {
		name string
		rule string
	}{
		{"widened getattr", "allow docker_helper_rootlesskit_t tun_tap_device_t:chr_file { read write open ioctl getattr };"},
		{"widened append", "allow docker_helper_rootlesskit_t tun_tap_device_t:chr_file { read write open ioctl append };"},
		{"widened lock", "allow docker_helper_rootlesskit_t tun_tap_device_t:chr_file { read write open ioctl lock };"},
		{"widened create", "allow docker_helper_rootlesskit_t tun_tap_device_t:chr_file { read write open ioctl create };"},
		{"widened setattr", "allow docker_helper_rootlesskit_t tun_tap_device_t:chr_file { read write open ioctl setattr };"},
		{"xperm duplicate rule", "allowxperm docker_helper_rootlesskit_t tun_tap_device_t:chr_file ioctl { 0x54ca 0x54cb };"},
		{"xperm parallel 0x54ca rule", "allowxperm docker_helper_rootlesskit_t tun_tap_device_t:chr_file ioctl 0x54ca;"},
		{"xperm parallel 0x54cb rule", "allowxperm docker_helper_rootlesskit_t tun_tap_device_t:chr_file ioctl 0x54cb;"},
		{"xperm widened +0x54c8", "allowxperm docker_helper_rootlesskit_t tun_tap_device_t:chr_file ioctl 0x54c8;"},
		{"xperm widened +0x54c9", "allowxperm docker_helper_rootlesskit_t tun_tap_device_t:chr_file ioctl 0x54c9;"},
		{"xperm widened +0x54cc (any third command)", "allowxperm docker_helper_rootlesskit_t tun_tap_device_t:chr_file ioctl 0x54cc;"},
		{"xperm widened set +0x54cc", "allowxperm docker_helper_rootlesskit_t tun_tap_device_t:chr_file ioctl { 0x54ca 0x54cb 0x54cc };"},
		{"xperm widened range 0x5400-0x54ff", "allowxperm docker_helper_rootlesskit_t tun_tap_device_t:chr_file ioctl 0x5400-0x54ff;"},
		{"xperm widened range 0x54ca-0x54cc", "allowxperm docker_helper_rootlesskit_t tun_tap_device_t:chr_file ioctl 0x54ca-0x54cc;"},
		{"xperm widened complement ~{ 0x54ca 0x54cb }", "allowxperm docker_helper_rootlesskit_t tun_tap_device_t:chr_file ioctl ~{ 0x54ca 0x54cb };"},
		{"distro macro import", "corenet_rw_tun_tap_dev(docker_helper_rootlesskit_t)"},
		{"custom tun device type", "type docker_helper_tun_device_t, file_type;"},
		{"custom tun device rule", "allow docker_helper_rootlesskit_t docker_helper_tun_device_t:chr_file { read write open ioctl };"},
		{"duplicate tun rule", "allow docker_helper_rootlesskit_t tun_tap_device_t:chr_file { read write open ioctl };"},
		{"parallel tun open rule", "allow docker_helper_rootlesskit_t tun_tap_device_t:chr_file open;"},
		{"cap_userns net_admin for the flow domain", "allow docker_helper_rootlesskit_t self:cap_userns net_admin;"},
		{"plain capability net_admin for the flow domain", "allow docker_helper_rootlesskit_t self:capability net_admin;"},
		{"plain capability net_raw for the flow domain", "allow docker_helper_rootlesskit_t self:capability net_raw;"},
		{"tun open for the manager", "allow docker_helper_builder_t tun_tap_device_t:chr_file { read write open ioctl };"},
		{"tun open for the launcher", "allow docker_helper_builder_launcher_t tun_tap_device_t:chr_file { read write open ioctl };"},
		{"tun open for the UID-map helper", "allow docker_helper_newuidmap_t tun_tap_device_t:chr_file { read write open ioctl };"},
		{"tun open for the GID-map helper", "allow docker_helper_newgidmap_t tun_tap_device_t:chr_file { read write open ioctl };"},
		{"the rootlesskit TUN xperm copied to the network helper", "allowxperm docker_helper_slirp4netns_t tun_tap_device_t:chr_file ioctl { 0x54ca 0x54cb };"},
	} {
		if len(tunViolations(policy+"\n"+mut.rule)) == 0 {
			t.Errorf("mutation %q must trip the tun-tap device-node invariant", mut.name)
		}
	}
	// The 4C-7/4C-8/4C-9/4C-10/4C-19/4C-20/4C-21 NETLINK_ROUTE socket
	// invariant: the require block declares exactly { create setopt bind
	// getattr write nlmsg_read read }, the rootlesskit child domain holds
	// EXACTLY ONE netlink_route_socket allow — the evidenced
	// create+setopt+bind+getattr+write+nlmsg_read+read rule (setopt: the
	// ONE class-level permission behind the SO_SNDBUF/SO_RCVBUF/
	// NETLINK_EXT_ACK sequence; bind: the local socket binding; getattr:
	// the getsockname metadata query; write: the GENERIC socket-level
	// send permission the sendmsg syscall path requires — hidden in the
	// canonical window by the distro base policy's domain-wide
	// `dontaudit domain domain:netlink_route_socket { read write };`
	// catch-all and proven in the 4C-18 dontaudit-disabled runs;
	// nlmsg_read: the message-class check the kernel's Netlink send path
	// requires for a read-class request (the RTM_GETLINK lookup) —
	// audible in the canonical 4C-19 run 36772822101 record 1306;
	// read: the GENERIC receive-side permission the kernel's reply path
	// checks via recvmsg → security_socket_recvmsg → selinux_socket_recvmsg
	// → sock_has_perm(SOCKET__READ) — the 4C-20 run 36823922085 proved the
	// lookup send succeeded (sendmsg fd 4, exit=52) and the failure moved
	// to the receive side (recvmsg exit=-13 twice, userspace "netlink
	// receive error Permission denied (13)"), exposed by the -DB
	// companion as record 32519) — no other permission of the class
	// (the mutation-class nlmsg_write, connect, getopt, ioctl/shutdown
	// all stay closed: nlmsg_write owns the later RTM_NEWLINK mutation
	// boundary), no capability surface (net_admin/net_raw stay closed;
	// capability mediation is a separate live boundary), and no other
	// subject holds a netlink_route_socket allow. This is the module's
	// only explicit route-netlink object surface: send+lookup+receive is
	// still not route-mutation authority.
	for _, want := range []string{
		"class netlink_route_socket { create setopt bind getattr write nlmsg_read read nlmsg_write };",
		"allow docker_helper_rootlesskit_t self:netlink_route_socket { create setopt bind getattr write nlmsg_read read nlmsg_write };",
	} {
		if !strings.Contains(policy, want) {
			t.Errorf("the netlink-route send+lookup+receive-surface grant must be present: %q", want)
		}
	}
	netlinkViolations := func(text string) []string {
		var violations []string
		rootlesskitNetlinkRules := 0
		for _, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") {
				continue
			}
			switch {
			case strings.Contains(trimmed, "class netlink_route_socket "):
				if trimmed != "class netlink_route_socket { create setopt bind getattr write nlmsg_read read nlmsg_write };" {
					violations = append(violations, fmt.Sprintf("the require block's netlink_route_socket declaration is exactly the eight evidenced permissions: %s", trimmed))
				}
			case strings.HasPrefix(trimmed, "allow ") && strings.Contains(trimmed, ":netlink_route_socket"):
				if trimmed == "allow docker_helper_rootlesskit_t self:netlink_route_socket { create setopt bind getattr write nlmsg_read read nlmsg_write };" {
					rootlesskitNetlinkRules++
				} else {
					violations = append(violations, fmt.Sprintf("the netlink_route_socket surface is exactly the rootlesskit child's create+setopt+bind+getattr+write+nlmsg_read+read+nlmsg_write rule (no other permission, no other subject): %s", trimmed))
				}
			case strings.Contains(trimmed, "docker_helper_rootlesskit_t") && (strings.Contains(trimmed, "capability net_admin") || strings.Contains(trimmed, "capability net_raw") || strings.Contains(trimmed, "cap_userns net_admin")):
				violations = append(violations, fmt.Sprintf("no capability surface accompanies the socket create (capability mediation is a separate live boundary): %s", trimmed))
			}
		}
		if rootlesskitNetlinkRules != 1 {
			violations = append(violations, fmt.Sprintf("the rootlesskit child domain must hold exactly one netlink_route_socket rule — the evidenced create+setopt+bind+getattr+write+nlmsg_read+read+nlmsg_write grant — found %d", rootlesskitNetlinkRules))
		}
		return violations
	}
	if violations := netlinkViolations(policy); len(violations) > 0 {
		t.Errorf("the committed policy violates the netlink-route invariants: %v", violations)
	}
	// Missing-perm regressions: no shortened shape is the evidenced
	// create+setopt+bind+getattr+write+nlmsg_read+read+nlmsg_write surface.
	for _, regressed := range []struct {
		name string
		rule string
	}{
		{"missing nlmsg_write (the pre-4C-22 seven-permission shape must trip again)", "allow docker_helper_rootlesskit_t self:netlink_route_socket { create setopt bind getattr write nlmsg_read read };"},
		{"missing read (the pre-4C-21 six-permission shape must trip again)", "allow docker_helper_rootlesskit_t self:netlink_route_socket { create setopt bind getattr write nlmsg_read nlmsg_write };"},
		{"missing nlmsg_read", "allow docker_helper_rootlesskit_t self:netlink_route_socket { create setopt bind getattr write read nlmsg_write };"},
		{"missing write", "allow docker_helper_rootlesskit_t self:netlink_route_socket { create setopt bind getattr nlmsg_read read nlmsg_write };"},
		{"missing getattr", "allow docker_helper_rootlesskit_t self:netlink_route_socket { create setopt bind write nlmsg_read read nlmsg_write };"},
		{"missing bind", "allow docker_helper_rootlesskit_t self:netlink_route_socket { create setopt getattr write nlmsg_read read nlmsg_write };"},
		{"missing setopt", "allow docker_helper_rootlesskit_t self:netlink_route_socket { create bind getattr write nlmsg_read read nlmsg_write };"},
		{"missing create", "allow docker_helper_rootlesskit_t self:netlink_route_socket { setopt bind getattr write nlmsg_read read nlmsg_write };"},
	} {
		mutated := strings.Replace(policy,
			"allow docker_helper_rootlesskit_t self:netlink_route_socket { create setopt bind getattr write nlmsg_read read nlmsg_write };",
			regressed.rule, 1)
		if len(netlinkViolations(mutated)) == 0 {
			t.Errorf("the netlink grant %q regression must trip the create invariant", regressed.name)
		}
	}
	for _, mut := range []struct {
		name string
		rule string
	}{
		{"widened getopt", "allow docker_helper_rootlesskit_t self:netlink_route_socket { create setopt bind getattr write nlmsg_read read nlmsg_write getopt };"},
		{"widened connect", "allow docker_helper_rootlesskit_t self:netlink_route_socket { create setopt bind getattr write nlmsg_read read nlmsg_write connect };"},
		{"widened ioctl", "allow docker_helper_rootlesskit_t self:netlink_route_socket { create setopt bind getattr write nlmsg_read read nlmsg_write ioctl };"},
		{"widened shutdown", "allow docker_helper_rootlesskit_t self:netlink_route_socket { create setopt bind getattr write nlmsg_read read nlmsg_write shutdown };"},
		{"widened require declaration", "class netlink_route_socket { create setopt bind getattr write nlmsg_read read nlmsg_write getopt };"},
		{"duplicate exact netlink send rule", "allow docker_helper_rootlesskit_t self:netlink_route_socket { create setopt bind getattr write nlmsg_read read nlmsg_write };"},
		{"parallel netlink nlmsg_write rule", "allow docker_helper_rootlesskit_t self:netlink_route_socket nlmsg_write;"},
		{"parallel netlink read rule", "allow docker_helper_rootlesskit_t self:netlink_route_socket read;"},
		{"parallel netlink write rule", "allow docker_helper_rootlesskit_t self:netlink_route_socket write;"},
		{"parallel netlink nlmsg_read rule", "allow docker_helper_rootlesskit_t self:netlink_route_socket nlmsg_read;"},
		{"parallel netlink getattr rule", "allow docker_helper_rootlesskit_t self:netlink_route_socket getattr;"},
		{"cap_userns net_admin for the flow domain", "allow docker_helper_rootlesskit_t self:cap_userns net_admin;"},
		{"plain capability net_admin for the flow domain", "allow docker_helper_rootlesskit_t self:capability net_admin;"},
		{"plain capability net_raw for the flow domain", "allow docker_helper_rootlesskit_t self:capability net_raw;"},
		{"netlink send for the manager", "allow docker_helper_builder_t self:netlink_route_socket write;"},
		{"netlink send for the launcher", "allow docker_helper_builder_launcher_t self:netlink_route_socket write;"},
		{"netlink send for the UID-map helper", "allow docker_helper_newuidmap_t self:netlink_route_socket write;"},
		{"netlink send for the GID-map helper", "allow docker_helper_newgidmap_t self:netlink_route_socket write;"},
		{"netlink send for the network helper", "allow docker_helper_slirp4netns_t self:netlink_route_socket write;"},
		{"netlink lookup for the manager", "allow docker_helper_builder_t self:netlink_route_socket nlmsg_read;"},
		{"netlink mutation for the launcher", "allow docker_helper_builder_launcher_t self:netlink_route_socket nlmsg_write;"},
	} {
		if len(netlinkViolations(policy+"\n"+mut.rule)) == 0 {
			t.Errorf("mutation %q must trip the netlink-route create invariant", mut.name)
		}
	}
	// The 4C-16 TUN-socket create invariant: the require block declares
	// exactly { create } on tun_socket, and the rootlesskit child domain
	// holds EXACTLY ONE self:tun_socket allow — the evidenced
	// security_tun_dev_create() boundary of the NEW-device TUNSETIFF path
	// (the canonical 4C-15 enforcing run 36755379800, audit record 422:
	// denied { create } comm="ip" self->self tclass=tun_socket
	// permissive=0, after the chr_file ioctl+xperm gate and the
	// cap_userns net_admin check both passed) — no attach_queue (the
	// TUNSETQUEUE/queue-attachment path, not the new-device creation), no
	// relabelfrom/relabelto (the attach-to-an-existing-TUN-object path),
	// no inherited generic socket permission, no distro
	// create_socket_perms-style macro, and no other subject holds a
	// tun_socket allow.
	for _, want := range []string{
		"class tun_socket { create relabelfrom relabelto };",
		"allow docker_helper_rootlesskit_t self:tun_socket create;",
	} {
		if !strings.Contains(policy, want) {
			t.Errorf("the tun-socket create grant must be present: %q", want)
		}
	}
	tunSocketViolations := func(text string) []string {
		var violations []string
		tunSocketRequireDecls := 0
		rootlesskitTunSocketRules := 0
		for _, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") || trimmed == "" {
				continue
			}
			switch {
			case strings.Contains(trimmed, "create_socket_perms"):
				violations = append(violations, "the distro socket macros are banned (create_socket_perms expands far beyond the evidenced new-device creation boundary): "+trimmed)
			case strings.Contains(trimmed, "class tun_socket "):
				if trimmed == "class tun_socket { create relabelfrom relabelto };" {
					tunSocketRequireDecls++
				} else {
					violations = append(violations, fmt.Sprintf("the require block's tun_socket declaration is exactly the three evidenced socket permissions — the rootlesskit child's evidenced creation permission plus the network helper's evidenced cross-domain attach relabel permission and self-targeted relabelto: %s", trimmed))
				}
			case strings.HasPrefix(trimmed, "allow ") && strings.Contains(trimmed, ":tun_socket"):
				switch trimmed {
				case "allow docker_helper_rootlesskit_t self:tun_socket create;":
					rootlesskitTunSocketRules++
				case "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:tun_socket relabelfrom;",
					"allow docker_helper_slirp4netns_t self:tun_socket relabelto;":
					// Routed: the network helper's TUN socket-relabel
					// surface (the cross-domain relabelfrom + the
					// self-targeted relabelto) has its own owner — the
					// helper domain's tun-socket invariants (counts,
					// targets, shapes, and every forbidden widening)
					// live in helperDomainPolicyViolations and the
					// slirp4netns domain test; this owner must not
					// mask them.
				default:
					violations = append(violations, fmt.Sprintf("the tun_socket surface is exactly the rootlesskit child's single self-create rule plus the network helper's single cross-domain relabelfrom rule and single self-relabelto rule (no attach_queue, no other relabel*, no inherited socket permission, no other subject, no other target): %s", trimmed))
				}
			}
		}
		if tunSocketRequireDecls != 1 {
			violations = append(violations, fmt.Sprintf("the require block must declare tun_socket exactly once as { create } — found %d", tunSocketRequireDecls))
		}
		if rootlesskitTunSocketRules != 1 {
			violations = append(violations, fmt.Sprintf("the rootlesskit child domain must hold exactly one tun_socket rule — the evidenced self:tun_socket create grant — found %d", rootlesskitTunSocketRules))
		}
		return violations
	}
	if violations := tunSocketViolations(policy); len(violations) > 0 {
		t.Errorf("the committed policy violates the tun-socket create invariants: %v", violations)
	}
	// Regressions: neither the require declaration nor the rule may lose
	// its evidenced shape.
	for _, regressed := range []struct {
		name string
		pin  string
	}{
		{"missing require create", "class tun_socket { create relabelfrom relabelto };"},
		{"missing allow create", "allow docker_helper_rootlesskit_t self:tun_socket create;"},
	} {
		mutated := strings.Replace(policy, regressed.pin, "", 1)
		if len(tunSocketViolations(mutated)) == 0 {
			t.Errorf("the tun-socket %q regression must trip the create invariant", regressed.name)
		}
	}
	for _, mut := range []struct {
		name string
		rule string
	}{
		{"require without relabelto (the pre-4C-36 shape)", "class tun_socket { create relabelfrom };"},
		{"duplicate create rule", "allow docker_helper_rootlesskit_t self:tun_socket create;"},
		{"parallel create rule (braced form)", "allow docker_helper_rootlesskit_t self:tun_socket { create };"},
		{"widened attach_queue", "allow docker_helper_rootlesskit_t self:tun_socket attach_queue;"},
		{"widened relabelfrom", "allow docker_helper_rootlesskit_t self:tun_socket relabelfrom;"},
		{"reversed cross-domain relabel (rootlesskit source, helper-target socket)", "allow docker_helper_rootlesskit_t docker_helper_slirp4netns_t:tun_socket relabelfrom;"},
		{"reversed relabelto (rootlesskit source, helper-target socket)", "allow docker_helper_rootlesskit_t docker_helper_slirp4netns_t:tun_socket relabelto;"},
		{"widened relabelto", "allow docker_helper_rootlesskit_t self:tun_socket relabelto;"},
		{"distro create_socket_perms macro", "create_socket_perms(docker_helper_rootlesskit_t)"},
		{"widened require declaration", "class tun_socket { create attach_queue };"},
		{"widened require declaration (relabelfrom only)", "class tun_socket { relabelfrom };"},
		{"widened require declaration (all four)", "class tun_socket { create relabelfrom relabelto attach_queue };"},
		{"widened require declaration (all three)", "class tun_socket { create relabelfrom attach_queue };"},
		{"tun_socket for the manager", "allow docker_helper_builder_t self:tun_socket create;"},
		{"tun_socket for the launcher", "allow docker_helper_builder_launcher_t self:tun_socket create;"},
		{"tun_socket for the network helper", "allow docker_helper_slirp4netns_t self:tun_socket create;"},
		{"tun_socket for the UID-map helper", "allow docker_helper_newuidmap_t self:tun_socket create;"},
		{"tun_socket for the GID-map helper", "allow docker_helper_newgidmap_t self:tun_socket create;"},
	} {
		if len(tunSocketViolations(policy+"\n"+mut.rule)) == 0 {
			t.Errorf("mutation %q must trip the tun-socket create invariant", mut.name)
		}
	}
}

// mcsMembershipViolations scans the policy against the mcs_constrained_type
// membership contract (the exact canonical single-attribute form, each
// wanted domain a member exactly once, the trusted control planes and the
// launch child out) and returns one human-readable violation per broken
// shape, empty when none.
func mcsMembershipViolations(policy string, want []string) []string {
	var violations []string
	var members []string
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "typeattribute ") || !strings.Contains(trimmed, "mcs_constrained_type") {
			continue
		}
		if !strings.HasSuffix(trimmed, " mcs_constrained_type;") {
			violations = append(violations, "membership in mcs_constrained_type must use the exact canonical single-attribute form: "+trimmed)
			continue
		}
		members = append(members, strings.Fields(strings.TrimSuffix(trimmed, " mcs_constrained_type;"))[1])
	}
	seen := map[string]int{}
	for _, member := range members {
		seen[member]++
	}
	for domain, n := range seen {
		if n > 1 {
			violations = append(violations, fmt.Sprintf("the mcs_constrained_type membership must not be duplicated: %s appears %d times", domain, n))
		}
	}
	for _, domain := range want {
		if seen[domain] != 1 {
			violations = append(violations, fmt.Sprintf("the flow-side domain must be a mcs_constrained_type member (exactly once): %s", domain))
		}
	}
	for _, member := range members {
		if seen[member] == 1 {
			found := false
			for _, domain := range want {
				if domain == member {
					found = true
					break
				}
			}
			if !found {
				violations = append(violations, fmt.Sprintf("no domain outside the accepted membership set may join mcs_constrained_type: %s", member))
			}
		}
	}
	for _, excluded := range []string{
		"docker_helper_t",
		"docker_helper_builder_t",
		"docker_helper_builder_launcher_t",
	} {
		for _, member := range members {
			if member == excluded {
				violations = append(violations, "the trusted control plane / launch child must NOT be mcs_constrained: "+excluded)
			}
		}
	}
	return violations
}

// TestSELinuxPolicyMCSMembership verifies the G32 r3 §6.A constrained
// membership: the managed-container domain (its own accepted boundary) and
// exactly the five flow-side domains are members of mcs_constrained_type
// (the G26 minimal set, the G28-revised slirp4netns, and the 4C-59
// structural foundation correction's buildkitd_t — the domain joins
// BEFORE it ever becomes reachable), and the trusted control planes /
// launch child stay OUT — their cross-category reachability is the
// measured escape mechanics the launch chain and the lifecycle depend on.
// The owner catches: a missing member, the removal of any standing member,
// the addition of a trusted control plane, the addition of an arbitrary
// unrelated docker-helper domain, and a duplicate or malformed membership
// line (membership must be declared in the exact canonical single-attribute
// form).
// TestSELinuxPolicyBuildctlExecIdentityR7 protects the R7-A delta (the
// failed full artifact-gate run 38944346311): the bundled buildctl payload
// carries its OWN exact executable identity, execed IN the daemon domain
// (execute_no_trans — the standing bin_t grant has no execute_no_trans and
// the generic label failed closed), and nothing else touches the identity.
func TestSELinuxPolicyBuildctlExecIdentityR7(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	if !strings.Contains(policy, "type docker_helper_buildctl_exec_t, file_type, exec_type;") {
		t.Error("the .te must declare the buildctl exec type")
	}
	canonicalAllow := "allow docker_helper_t docker_helper_buildctl_exec_t:file { execute execute_no_trans read open getattr map };"
	if !strings.Contains(policy, canonicalAllow) {
		t.Errorf("the daemon's in-domain buildctl exec grant must exist in the exact canonical form: %s", canonicalAllow)
	}
	allowCount := 0
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || !strings.HasPrefix(trimmed, "allow ") {
			continue
		}
		if strings.Contains(trimmed, "docker_helper_buildctl_exec_t") {
			allowCount++
		}
	}
	if allowCount != 1 {
		t.Errorf("exactly ONE allow rule may name the buildctl exec type (the daemon's in-domain exec), found %d", allowCount)
	}
	fc := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.fc")
	canonicalFC := "/usr/libexec/docker-helper/buildkit/buildctl  --  system_u:object_r:docker_helper_buildctl_exec_t:s0"
	if !strings.Contains(fc, canonicalFC) {
		t.Errorf("the .fc must label the exact buildctl path with its own exec identity: %s", canonicalFC)
	}
	for _, line := range strings.Split(fc, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || trimmed == "" {
			continue
		}
		if strings.Contains(trimmed, "docker-helper/buildkit/") && !strings.Contains(trimmed, "/usr/libexec/docker-helper/buildkit/build") &&
			!strings.Contains(trimmed, "/usr/libexec/docker-helper/buildkit/runtime/") {
			t.Errorf("the .fc must never cover the payload tree by directory regex: %s", trimmed)
		}
	}
	// Both shipped install paths must land the new label (label-only
	// restorecon, exact path).
	installer := readSELinuxPolicyFile(t, "packaging/install-system.sh")
	if !strings.Contains(installer, `"$RESTORECON" /usr/libexec/docker-helper/buildkit/buildctl 2>/dev/null || true`) {
		t.Error("install-system.sh must restorecon the exact buildctl path (the tarball install path)")
	}
	posttrans := readSELinuxPolicyFile(t, "packaging/scripts/rpm/posttrans.sh")
	if !strings.Contains(posttrans, "restorecon /usr/libexec/docker-helper/buildkit/buildctl 2>/dev/null || true") {
		t.Error("rpm posttrans must restorecon the exact buildctl path (the RPM install path)")
	}
}

// TestSELinuxPolicyBuilderChildLifecycleAuthorityR7 protects the R7-D delta:
// the manager's send-only child-lifecycle authority (the STOP escalation's
// signal and the liveness probes' signull) toward exactly the three flow
// child domains — the SELinux counterpart of the builder profile's
// signal (send) set=(term,kill) peer rules. No receive side, no other
// targets, no other process-class authority.
func TestSELinuxPolicyBuilderChildLifecycleAuthorityR7(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	for _, pair := range []string{
		"docker_helper_buildkitd_t",
		"docker_helper_rootlesskit_t",
		"docker_helper_slirp4netns_t",
	} {
		canonical := fmt.Sprintf("allow docker_helper_builder_t %s:process { signull signal sigkill };", pair)
		count := 0
		for _, line := range strings.Split(policy, "\n") {
			if strings.TrimSpace(line) == canonical {
				count++
			}
		}
		if count != 1 {
			t.Errorf("the manager's child-lifecycle grant toward %s must exist exactly once in the canonical form: %s", pair, canonical)
		}
	}
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || !strings.HasPrefix(trimmed, "allow docker_helper_builder_t ") {
			continue
		}
		if !strings.Contains(trimmed, ":process ") {
			continue
		}
		if !strings.Contains(trimmed, "{ signull signal sigkill };") && !strings.Contains(trimmed, "{ transition };") && !strings.Contains(trimmed, ":process transition;") {
			t.Errorf("the builder manager's process-class authority must stay send-only { signull signal sigkill } or the standing transition edges: %s", trimmed)
		}
	}
}

func TestSELinuxPolicyMCSMembership(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	want := []string{
		"docker_helper_container_t",
		"docker_helper_rootlesskit_t",
		"docker_helper_newuidmap_t",
		"docker_helper_newgidmap_t",
		"docker_helper_slirp4netns_t",
		"docker_helper_buildkitd_t",
	}
	if violations := mcsMembershipViolations(policy, want); len(violations) > 0 {
		t.Errorf("the committed policy violates the MCS membership invariants: %v", violations)
	}
	// Removal mutation: the policy without one standing member must trip.
	removed := strings.Replace(policy, "typeattribute docker_helper_slirp4netns_t mcs_constrained_type;\n", "", 1)
	if removed == policy {
		t.Fatal("the standing slirp4netns membership line was not found for the removal mutation")
	}
	if violations := mcsMembershipViolations(removed, want); len(violations) == 0 {
		t.Error("the removal mutation must trip the MCS membership invariants")
	}
	// Mutation guards: every forbidden membership shape must trip.
	for _, mut := range []struct {
		name string
		rule string
	}{
		{"trusted control plane joined", "typeattribute docker_helper_builder_t mcs_constrained_type;"},
		{"daemon joined", "typeattribute docker_helper_t mcs_constrained_type;"},
		{"launch child joined", "typeattribute docker_helper_builder_launcher_t mcs_constrained_type;"},
		{"arbitrary unrelated docker-helper domain joined", "typeattribute docker_helper_nsenter_t mcs_constrained_type;"},
		{"duplicate membership line", "typeattribute docker_helper_buildkitd_t mcs_constrained_type;"},
		{"malformed multi-attribute membership", "typeattribute docker_helper_rootlesskit_t mcs_constrained_type, container_net_domain;"},
	} {
		if violations := mcsMembershipViolations(policy+"\n"+mut.rule, want); len(violations) == 0 {
			t.Errorf("mutation %q must trip the MCS membership invariants", mut.name)
		}
	}
}

// TestSELinuxPolicyLauncherDomainSurface verifies the launcher domain is
// authority-free by construction: its only grants are the structural chain
// surface (its own entry file, the rootlesskit entry file's exec checks, its
// own setexec, and the two transitions) plus the two R2-live-evidence
// startup grants (execute on the shared entry image and the inherited
// inst.diag fifo write), it receives no grant toward any forbidden surface,
// and it is not an MCS member.
func TestSELinuxPolicyLauncherDomainSurface(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		target := allowTargetToken(trimmed, "allow docker_helper_builder_launcher_t ")
		if target == "" {
			continue
		}
		switch {
		case trimmed == "allow docker_helper_builder_launcher_t docker_helper_exec_t:file { entrypoint read open getattr map execute };",
			trimmed == "allow docker_helper_builder_launcher_t docker_helper_rootlesskit_exec_t:file { execute read open getattr };",
			// The launcher-stage mirror of the rootlesskit inst.diag contract
			// (R2 live evidence); exactly this rule and nothing else toward
			// the builder domain.
			trimmed == "allow docker_helper_builder_launcher_t docker_helper_builder_t:fifo_file { write };",
			// The structural chain's transitions (hop 2 lives here).
			trimmed == "allow docker_helper_builder_launcher_t docker_helper_rootlesskit_t:process { transition };",
			// The S15 launch-chain closure item (NOT a 4C staircase
			// permission): the launcher child's Go-runtime cgroup2-root
			// traversal for container GOMAXPROCS detection — the canonical
			// Release 2.4 proof run 38346501351's own standing START-chain
			// record, the same mechanic the manager, the builder and the
			// rootlesskit child carry from their own live AVC evidence.
			// EXACTLY the bare dir { search } singleton; the launcher stays
			// authority-free beyond this one traversal hook.
			trimmed == "allow docker_helper_builder_launcher_t cgroup_t:dir { search };":
			// The structural chain's entry/bprm/transition grants.
		case target == "self" && trimmed == "allow docker_helper_builder_launcher_t self:process { setexec };":
			// The launcher's own forced-context write (self rule).
		default:
			t.Errorf("unexpected launcher-domain grant (the launcher stays authority-free): %s", trimmed)
		}
	}
	// The launcher may complete the shared entry image's own mapping
	// startup (execute), but it must never exec the docker-helper binary
	// and REMAIN in the launcher domain: no execute_no_trans on the
	// docker-helper exec type.
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.Contains(trimmed, "docker_helper_builder_launcher_t docker_helper_exec_t:file") &&
			strings.Contains(trimmed, "execute_no_trans") {
			t.Errorf("the launcher must not carry execute_no_trans on the shared binary (the only in-domain exec is the rootlesskit entry): %s", trimmed)
		}
	}
	// The launcher's only grant toward the builder domain is the inherited
	// diag pipe write: every launcher_t -> docker_helper_builder_t rule must
	// be exactly that fifo_file write.
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "allow docker_helper_builder_launcher_t docker_helper_builder_t:") &&
			trimmed != "allow docker_helper_builder_launcher_t docker_helper_builder_t:fifo_file { write };" {
			t.Errorf("the launcher's builder-domain surface is exactly the diag fifo write: %s", trimmed)
		}
	}
	for _, forbidden := range forbiddenBuilderTargets {
		if strings.Contains(policy, "allow docker_helper_builder_launcher_t "+forbidden+":") {
			t.Errorf("the launcher domain must not receive a grant toward %s", forbidden)
		}
	}
	// The setexec authority is launcher-owned: exactly one self:process
	// setexec rule exists in the module and it names the launcher domain
	// (the manager must never gain setexec — its range never changes).
	setexecRules := 0
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.Contains(trimmed, "self:process { setexec };") {
			setexecRules++
			if !strings.HasPrefix(trimmed, "allow docker_helper_builder_launcher_t self:process { setexec };") {
				t.Errorf("the setexec authority must stay launcher-owned: %s", trimmed)
			}
		}
	}
	if setexecRules != 1 {
		t.Errorf("exactly one setexec rule may exist (launcher-owned), found %d", setexecRules)
	}
}

// TestSELinuxPolicyBuilderSELinuxStatusRead pins the Phase 4B-R1
// correction: the manager's per-START MAC-backend detection
// (builderProvisionGate -> detectLSM -> selinuxEnabled -> the
// /sys/fs/selinux/enforce read; Phase 4B run 36598995674 live evidence,
// the manager's own EACCES diagnostic) carries exactly the daemon's
// proven grant shape — and the correction widens nothing: exactly one
// builder_t security_t rule exists in the module, and the launcher and
// the flow domain receive no security_t grant from it.
func TestSELinuxPolicyBuilderSELinuxStatusRead(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	want := "allow docker_helper_builder_t security_t:file { read open getattr };"
	if !strings.Contains(policy, want) {
		t.Errorf("the builder MAC-detection grant must be exact: %q", want)
	}
	found := 0
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "allow docker_helper_builder_t security_t:") {
			found++
			if trimmed != want {
				t.Errorf("the builder security_t surface is exactly the status read; unexpected rule: %s", trimmed)
			}
		}
	}
	if found != 1 {
		t.Errorf("exactly one builder_t security_t rule may exist, found %d", found)
	}
	for _, subject := range []string{"docker_helper_builder_launcher_t", "docker_helper_rootlesskit_t"} {
		for _, line := range strings.Split(policy, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "allow "+subject+" security_t:") {
				t.Errorf("%s must receive no security_t grant from the MAC-detection correction: %s", subject, trimmed)
			}
		}
	}
}

// TestSELinuxPolicyBuildkitdWrapperPolicyCheckAuthority pins the MNB40
// promotion: the enforcing wrapper's policy-check authority is exactly
// the measured necessary-and-sufficient set — file { getattr open read
// write } and security { check_context read_policy } toward security_t
// from the buildkitd payload domain ONLY (MNB40a run 45842265856 staged
// the working set; MNB40b run 45860607197 removed each face and
// re-measured the same production wrapper path: file-face removals
// refused with the exact denial, dir-search removal admitted). The pin
// holds the class-perm require entry to exactly the two promoted perms,
// forbids security_t:dir search, forbids any workload-domain grant, and
// confirms no other security class permission lands on the domain.
func TestSELinuxPolicyBuildkitdWrapperPolicyCheckAuthority(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	for _, want := range []string{
		"allow docker_helper_buildkitd_t security_t:file { getattr open read write };",
		"allow docker_helper_buildkitd_t security_t:security { check_context read_policy };",
	} {
		if !strings.Contains(policy, want) {
			t.Errorf("the promoted wrapper policy-check grant must be exact: %q", want)
		}
	}
	found := map[string]int{}
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || !strings.HasPrefix(trimmed, "allow ") {
			continue
		}
		if !strings.Contains(trimmed, "security_t:") {
			continue
		}
		found[trimmed]++
		if !strings.HasPrefix(trimmed, "allow docker_helper_buildkitd_t security_t:") &&
			trimmed != "allow docker_helper_builder_t security_t:file { read open getattr };" &&
			trimmed != "allow docker_helper_t security_t:file { read open getattr };" {
			t.Errorf("no domain beyond the buildkitd payload and the MAC-detection rule may carry a security_t grant: %s", trimmed)
		}
	}
	if got := found["allow docker_helper_buildkitd_t security_t:file { getattr open read write };"]; got != 1 {
		t.Errorf("exactly one buildkitd security_t:file rule may exist, found %d", got)
	}
	if got := found["allow docker_helper_buildkitd_t security_t:security { check_context read_policy };"]; got != 1 {
		t.Errorf("exactly one buildkitd security_t:security rule may exist, found %d", got)
	}
	if len(found) != 4 {
		t.Errorf("the module's security_t surface is exactly the two promoted buildkitd rules plus the daemon/builder status reads; found %d rules: %v", len(found), found)
	}
	if strings.Contains(policy, "docker_helper_buildkitd_t security_t:dir") {
		t.Errorf("dir search was measured unnecessary (MNB40b) and must stay ungranted")
	}
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || !strings.HasPrefix(trimmed, "allow ") {
			continue
		}
		if strings.Contains(trimmed, "docker_helper_builder_workload_t security_t") {
			t.Errorf("the workload domain must receive no security_t grant: %s", trimmed)
		}
	}
	// The security class require entry carries exactly the two promoted
	// permissions; no broader security-class surface (setenforce,
	// setbool, load_policy, compute_* , validatetrans) may be required
	// or granted by this module.
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if trimmed == "class security { check_context read_policy };" {
			continue
		}
		if strings.Contains(trimmed, " security {") || strings.Contains(trimmed, " security { ") {
			t.Errorf("the security class surface is exactly { check_context read_policy }: %s", trimmed)
		}
	}
}

// TestSELinuxPolicyBuilderRootTypes verifies the G32 r3 root split: the
// dedicated root types exist; the manager's root-level surface is exactly
// the roots' verify/ops-container/manager.sock operations; systemd's root
// mirrors exist; and the flow child gets exactly traversal (search) — no
// create/add_name/unlink on the root plane.
func TestSELinuxPolicyBuilderRootTypes(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	for _, want := range []string{
		"type docker_helper_builder_state_root_t, file_type;",
		"type docker_helper_builder_runtime_root_t, file_type;",
		// The manager's root-level surface (rmdir covers the
		// pre-provisioning window: a per-op dir created before its relabel
		// inherits the root type and the manager's cleanup must remove it).
		"allow docker_helper_builder_t docker_helper_builder_runtime_root_t:dir { getattr search read open write add_name remove_name create rmdir };",
		"allow docker_helper_builder_t docker_helper_builder_runtime_root_t:sock_file { create getattr setattr unlink };",
		"allow docker_helper_builder_t docker_helper_builder_state_root_t:dir { getattr search read open write add_name remove_name create rmdir };",
		// systemd's root mirrors (the root dirs carry the unit directory
		// operations; the mounton grants were re-pointed by the split).
		"allow init_t docker_helper_builder_runtime_root_t:dir { create rmdir write remove_name setattr };",
		"allow init_t docker_helper_builder_state_root_t:dir { create rmdir write remove_name setattr };",
		"allow init_t docker_helper_builder_runtime_root_t:file { unlink };",
		"allow init_t docker_helper_builder_runtime_root_t:lnk_file { unlink };",
		"allow init_t docker_helper_builder_runtime_root_t:sock_file { unlink };",
		"allow init_t docker_helper_builder_state_root_t:file { unlink };",
		"allow init_t docker_helper_builder_state_root_t:lnk_file { unlink };",
		"allow init_t docker_helper_builder_runtime_root_t:dir { mounton };",
		"allow init_t docker_helper_builder_state_root_t:dir { mounton };",
		// The flow child's minimal traversal.
		"allow docker_helper_rootlesskit_t docker_helper_builder_state_root_t:dir { search };",
		"allow docker_helper_rootlesskit_t docker_helper_builder_runtime_root_t:dir { search };",
	} {
		if !strings.Contains(policy, want) {
			t.Errorf("the root-split policy surface is missing: %q", want)
		}
	}
	// The flow child's root-plane surface stays traversal-only: every
	// rootlesskit_t rule toward a root type must carry exactly { search }.
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "allow docker_helper_rootlesskit_t docker_helper_builder_") {
			continue
		}
		if !strings.Contains(trimmed, "_root_t:") {
			continue
		}
		if trimmed != "allow docker_helper_rootlesskit_t docker_helper_builder_state_root_t:dir { search };" &&
			trimmed != "allow docker_helper_rootlesskit_t docker_helper_builder_runtime_root_t:dir { search };" {
			t.Errorf("the flow child's root-plane surface must stay traversal-only: %s", trimmed)
		}
	}
}

// TestSELinuxPolicyBuilderContextFoundation verifies the context type is
// declared as the G32 r3 policy foundation: the type exists, NO fc rule
// assigns it (the Phase 5 runtime ingress relabel — type plus the
// operation's MCS category, after a successful START — is the only
// assignment owner; a broad fc pattern would pre-type the staging tree and
// widen the context grant surface), no access grant names it yet, and the
// daemon holds zero grants on the operation state type.
func TestSELinuxPolicyBuilderContextFoundation(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	if !strings.Contains(policy, "type docker_helper_builder_context_t, file_type;") {
		t.Error("SELinux policy must declare docker_helper_builder_context_t")
	}
	fc := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.fc")
	for _, line := range strings.Split(fc, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.Contains(trimmed, "docker_helper_builder_context_t") {
			t.Errorf("the fc must not assign the context type (the Phase 5 runtime relabel owns the assignment): %s", trimmed)
		}
	}
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.Contains(trimmed, "docker_helper_builder_context_t:") {
			t.Errorf("no access grant may name the context type before the ingress implementation: %s", trimmed)
		}
		if strings.HasPrefix(trimmed, "allow docker_helper_t docker_helper_builder_state_t") {
			t.Errorf("the daemon must keep zero grants on the operation state type: %s", trimmed)
		}
	}
}

// TestSELinuxPolicyManagerFlowSignalVocabulary pins the launch/signal
// separation: any manager grant toward a flow-side process class must be
// the STOP-path signal vocabulary only, never a transition (the launch
// path is launcher-only). The signal grants themselves arrive with the
// payload-ledger phase (G28 manager control-plane rules); until then the
// invariant holds vacuously on the allow rules and structurally on the
// transitions.
func TestSELinuxPolicyManagerFlowSignalVocabulary(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		for _, flowDomain := range []string{"docker_helper_rootlesskit_t", "docker_helper_slirp4netns_t", "docker_helper_newuidmap_t", "docker_helper_newgidmap_t"} {
			prefix := "allow docker_helper_builder_t " + flowDomain + ":process "
			if !strings.HasPrefix(trimmed, prefix) {
				continue
			}
			perms := strings.TrimSuffix(strings.TrimPrefix(trimmed, prefix), ";")
			for _, perm := range strings.Fields(strings.Trim(perms, "{} ")) {
				switch perm {
				case "sigkill", "signal", "signull":
					// STOP-path vocabulary.
				default:
					t.Errorf("manager grants toward a flow process must stay the STOP-path signal vocabulary: %s", trimmed)
				}
			}
		}
	}
}

// TestSELinuxPolicySlirp4netnsExecType verifies the P5-S2 step-3 exec type:
// the type and its exact fcontext rule exist, execution is granted ONLY to
// the rootlesskit child domain (never the manager or the daemon, never a
// generic bin_t grant), and no other allow rule names the type.
func TestSELinuxPolicySlirp4netnsExecType(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	fc := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.fc")
	if !strings.Contains(policy, "type docker_helper_slirp4netns_exec_t, file_type;") {
		t.Error("SELinux policy must declare docker_helper_slirp4netns_exec_t")
	}
	if !strings.Contains(fc, "/usr/bin/slirp4netns                --  system_u:object_r:docker_helper_slirp4netns_exec_t:s0") {
		t.Error("file contexts must label /usr/bin/slirp4netns with the dedicated exec type")
	}
	want := "allow docker_helper_rootlesskit_t docker_helper_slirp4netns_exec_t:file { execute read open getattr };"
	if !strings.Contains(policy, want) {
		t.Errorf("the slirp4netns execution grant must be exactly the transition-exec source set: %q", want)
	}
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !strings.HasPrefix(trimmed, "allow ") || !strings.Contains(trimmed, "docker_helper_slirp4netns_exec_t:") {
			continue
		}
		// The helper domain's own entry/loader rule is legitimate; only the
		// exec grant must be unique to the rootlesskit child domain.
		if strings.HasPrefix(trimmed, "allow docker_helper_slirp4netns_t docker_helper_slirp4netns_exec_t:file { entrypoint read open execute getattr map };") {
			continue
		}
		if trimmed != want {
			t.Errorf("no other domain may receive a slirp4netns exec grant: %s", trimmed)
		}
	}
	// The manager must not gain the right to execute slirp4netns.
	if strings.Contains(policy, "allow docker_helper_builder_t docker_helper_slirp4netns_exec_t") {
		t.Error("the manager domain must not be able to execute slirp4netns")
	}
}

// TestSELinuxPolicySlirp4netnsDomain verifies the P5-S2 helper domain: it is
// declared and entered ONLY through the pointed transition from the
// rootlesskit child domain on the existing exec type, its entry rule carries
// exactly the transition-required entrypoint plus the loader access, and the
// domain is held to the same isolation surface as the other two builder
// domains (no bin_t, no Docker socket/admin token/workspace targets, and no
// capability, capability2, or cap_userns grants — the current enforcing
// boundary stays ungranted, as do any manager-side capability grants).
// builderPolicyAllowRule is one parsed "allow <source> <target>:<class> ..." rule.
type builderPolicyAllowRule struct {
	source, target, class string
}

// builderPolicyTransitionRule is one parsed
// "type_transition <source> <entry>:<class> <dest>" rule.
type builderPolicyTransitionRule struct {
	source, entry, class, dest string
}

// parseSELinuxRules extracts every non-comment allow and type_transition
// rule of the module text with its real fields (source, target/class for
// allows; source, entry type/class, destination for transitions). Malformed
// lines are skipped; the invariant checks below assert on exact field
// values, not on substrings.
func parseSELinuxRules(policy string) ([]builderPolicyAllowRule, []builderPolicyTransitionRule) {
	var allows []builderPolicyAllowRule
	var transitions []builderPolicyTransitionRule
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(strings.TrimSuffix(trimmed, ";"))
		switch {
		case strings.HasPrefix(trimmed, "allow ") && len(fields) >= 3:
			if target, class, ok := strings.Cut(fields[2], ":"); ok {
				allows = append(allows, builderPolicyAllowRule{source: fields[1], target: target, class: class})
			}
		case strings.HasPrefix(trimmed, "type_transition ") && len(fields) >= 4:
			if entry, class, ok := strings.Cut(fields[2], ":"); ok {
				transitions = append(transitions, builderPolicyTransitionRule{source: fields[1], entry: entry, class: class, dest: fields[3]})
			}
		}
	}
	return allows, transitions
}

// helperDomainPolicyViolations scans the module's parsed rules against the
// helper-domain invariants and returns one human-readable violation per
// broken rule, empty when none:
//   - exactly one type_transition may enter docker_helper_slirp4netns_t, the
//     pointed rootlesskit-child path;
//   - the helper domain holds no bin_t grant and no forbidden-surface grant
//     (Docker socket, admin token, config/state/runtime, Session workspace);
//   - the helper's TUN device-node authority is exactly one
//     tun_tap_device_t:chr_file { read write open ioctl } allow plus
//     exactly one tun_tap_device_t:chr_file ioctl 0x54ca allowxperm
//     (the 4C-31 read/write + 4C-32 open + 4C-33 generic-ioctl grants
//     and the 4C-34 TUNSETIFF command whitelist; no other ioctl
//     command, no allowxperm on any other type, and no
//     getattr/append/lock/create/setattr, exactly TWO helper tun_socket
//     grants: the cross-domain relabelfrom toward the rootlesskit target
//     and the self relabelto
//     — the RootlessKit TUN staircase is owned by the rootlesskit
//     test's tun owner);
//   - the manager domain holds no capability, capability2, or cap_userns
//     grants, and the helper domain holds no plain capability or
//     capability2 grant (the helper's single self:cap_userns rule is
//     pinned by the slirp4netns test's string scan). The rootlesskit
//     child domain is deliberately NOT frozen here: its cap_userns
//     surface is owned by the dedicated cap_userns shape test, not by
//     this helper-invariant owner.
func helperDomainPolicyViolations(policy string) []string {
	var violations []string
	allows, transitions := parseSELinuxRules(policy)
	// Exactly one transition may enter the helper domain — count the
	// destination-matching rules, so a duplicate (even byte-identical)
	// transition also violates.
	selirpTransitions := 0
	for _, tr := range transitions {
		if tr.dest != "docker_helper_slirp4netns_t" {
			continue
		}
		selirpTransitions++
		if tr.source != "docker_helper_rootlesskit_t" || tr.entry != "docker_helper_slirp4netns_exec_t" || tr.class != "process" {
			violations = append(violations, fmt.Sprintf("the only transition into the helper domain is the rootlesskit child's exec of its entry type, got: type_transition %s %s:%s %s", tr.source, tr.entry, tr.class, tr.dest))
		}
	}
	if selirpTransitions > 1 {
		violations = append(violations, fmt.Sprintf("exactly one transition may enter the helper domain, found %d", selirpTransitions))
	}
	// The 4C-23 traversal grant exists exactly once per its triple; a
	// duplicate (even byte-identical) rule also violates.
	slirpTargetDirRules := 0
	for _, rule := range allows {
		if rule.source == "docker_helper_slirp4netns_t" && rule.target == "docker_helper_rootlesskit_t" && rule.class == "dir" {
			slirpTargetDirRules++
		}
	}
	if slirpTargetDirRules != 1 {
		violations = append(violations, fmt.Sprintf("exactly one dir-search grant may exist from the helper toward the rootlesskit namespace target, found %d", slirpTargetDirRules))
	}
	slirpTargetLnkRules := 0
	for _, rule := range allows {
		if rule.source == "docker_helper_slirp4netns_t" && rule.target == "docker_helper_rootlesskit_t" && rule.class == "lnk_file" {
			slirpTargetLnkRules++
		}
	}
	if slirpTargetLnkRules != 1 {
		violations = append(violations, fmt.Sprintf("exactly one lnk_file-read grant may exist from the helper toward the rootlesskit namespace target, found %d", slirpTargetLnkRules))
	}
	// The 4C-26 target-SID ptrace READ grant exists exactly once per its
	// triple; a duplicate (even byte-identical) rule also violates.
	slirpTargetFileRules := 0
	for _, rule := range allows {
		if rule.source == "docker_helper_slirp4netns_t" && rule.target == "docker_helper_rootlesskit_t" && rule.class == "file" {
			slirpTargetFileRules++
		}
	}
	if slirpTargetFileRules != 1 {
		violations = append(violations, fmt.Sprintf("exactly one file-read grant may exist from the helper toward the rootlesskit namespace target (the PTRACE_MODE_READ target-SID check), found %d", slirpTargetFileRules))
	}
	// The helper's own entry-file rule exists exactly once per its triple;
	// a widened duplicate also violates.
	slirpEntryFileRules := 0
	for _, rule := range allows {
		if rule.source == "docker_helper_slirp4netns_t" && rule.target == "docker_helper_slirp4netns_exec_t" && rule.class == "file" {
			slirpEntryFileRules++
		}
	}
	if slirpEntryFileRules != 1 {
		violations = append(violations, fmt.Sprintf("exactly one entry-file rule may exist for the helper domain, found %d", slirpEntryFileRules))
	}
	// The 4C-29 nsfs namespace-handle { read open } grant: exactly ONE
	// allow line may name slirp4netns_t -> nsfs_t:file, in the exact
	// brace shape { read open } (no bare read, no bare open, no split
	// into two rules, no extra perms). nsfs_t is globally labelled; the
	// categorized proc-target layer is what must keep the access
	// pointed (see the .te scope note).
	slirpNsfsFileLines := 0
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "allow docker_helper_slirp4netns_t nsfs_t:file") {
			slirpNsfsFileLines++
			if trimmed != "allow docker_helper_slirp4netns_t nsfs_t:file { read open };" {
				violations = append(violations, fmt.Sprintf("the helper's nsfs namespace-handle grant must be the exact { read open } shape (no bare-read, no bare-open, no split rules, no extra perms): %s", trimmed))
			}
		}
	}
	if slirpNsfsFileLines != 1 {
		violations = append(violations, fmt.Sprintf("exactly one nsfs:file-read grant may exist from the helper toward the namespace magic-link target, found %d", slirpNsfsFileLines))
	}
	// The 4C-31/4C-32/4C-33/4C-34 TUN device-node grant: exactly ONE
	// allow line may name slirp4netns_t -> tun_tap_device_t:chr_file, in
	// the exact brace shape { read write open ioctl } (no bare
	// read/write/open/ioctl, no split into
	// multiple rules, no getattr/append/lock/create/setattr), and the
	// allowxperm guard below pins the command whitelist: exactly ONE
	// allowxperm line, the exact 0x54ca (TUNSETIFF) shape — the 4C-34
	// hardening of the bitmap-less intermediate the 4C-33 run proved
	// command-unrestricted.
	// tun_tap_device_t
	// is globally labelled; the rule is NOT operation/category scoped
	// (see the .te scope note). The independent RootlessKit TUN surface
	// is owned by the rootlesskit test's tun owner.
	slirpTunFileLines := 0
	slirpTunXpermLines := 0
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "allow docker_helper_slirp4netns_t tun_tap_device_t:chr_file") {
			slirpTunFileLines++
			if trimmed != "allow docker_helper_slirp4netns_t tun_tap_device_t:chr_file { read write open ioctl };" {
				violations = append(violations, fmt.Sprintf("the helper's tun_tap_device_t grant must be the exact { read write open ioctl } shape (no bare-read/write/open/ioctl, no split rules, no getattr/append/lock/create/setattr): %s", trimmed))
			}
		}
		if strings.HasPrefix(trimmed, "allowxperm docker_helper_slirp4netns_t") {
			slirpTunXpermLines++
			if trimmed != "allowxperm docker_helper_slirp4netns_t tun_tap_device_t:chr_file ioctl 0x54ca;" {
				violations = append(violations, fmt.Sprintf("the helper's allowxperm surface must be exactly one tun_tap_device_t:chr_file ioctl 0x54ca rule (the single live-proven TUNSETIFF command; no 0x54cb, no third command, no range, no complement, no other type): %s", trimmed))
			}
		}
	}
	if slirpTunFileLines != 1 {
		violations = append(violations, fmt.Sprintf("exactly one tun_tap_device_t:chr_file grant may exist for the helper domain, found %d", slirpTunFileLines))
	}
	if slirpTunXpermLines != 1 {
		violations = append(violations, fmt.Sprintf("exactly one tun_tap_device_t:chr_file allowxperm rule may exist for the helper domain, found %d", slirpTunXpermLines))
	}
	// The 4C-35/4C-36 cross-domain + self TUN socket-relabel grants: the
	// attach path's relabel stage is ONE semantic owned by ONE block —
	// exactly ONE allow line may name slirp4netns_t ->
	// docker_helper_rootlesskit_t:tun_socket, in the exact bare-relabelfrom
	// shape (the 4C-34 canonical run's terminal boundary, record 2339 —
	// the relabelfrom check on the stored rootlesskit_t socket SID), and
	// exactly ONE allow line may name slirp4netns_t -> self:tun_socket, in
	// the exact bare-relabelto shape (the 4C-35 canonical run's terminal
	// boundary, record 2309 — a SELF-TARGETED relabelto: both recorded
	// SIDs are the helper's own). attach_queue, create, getattr, and every
	// other socket permission is ungranted; a second/split rule, a
	// relabelto toward the rootlesskit target, or a reverse-direction
	// rule is a pre-grant of an unproven boundary. The subject-scoped
	// class-level routing lives in the rootlesskit test's tun owner
	// (which routes both pinned helper rules explicitly so it cannot mask
	// the rootlesskit child's own invariants).
	slirpTunSocketLines := 0
	slirpTunRelabeltoLines := 0
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:tun_socket") {
			slirpTunSocketLines++
			if trimmed != "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:tun_socket relabelfrom;" {
				violations = append(violations, fmt.Sprintf("the helper's cross-domain TUN socket grant must be the exact bare-relabelfrom shape (no brace form, no split rules, no relabelto/attach_queue/create/getattr/read/write, no other permission): %s", trimmed))
			}
		}
		if strings.HasPrefix(trimmed, "allow docker_helper_slirp4netns_t self:tun_socket") {
			slirpTunRelabeltoLines++
			if trimmed != "allow docker_helper_slirp4netns_t self:tun_socket relabelto;" {
				violations = append(violations, fmt.Sprintf("the helper's self TUN socket grant must be the exact bare-relabelto shape (no brace form, no split rules, no relabelfrom/attach_queue/create/getattr/read/write, no other permission): %s", trimmed))
			}
		}
	}
	if slirpTunSocketLines != 1 {
		violations = append(violations, fmt.Sprintf("exactly one cross-domain tun_socket relabelfrom grant may exist from the helper toward the rootlesskit target, found %d", slirpTunSocketLines))
	}
	if slirpTunRelabeltoLines != 1 {
		violations = append(violations, fmt.Sprintf("exactly one self tun_socket relabelto grant may exist for the helper domain, found %d", slirpTunRelabeltoLines))
	}
	// The 4C-28 distro-nsfs-macro exclusion, identified structurally at
	// SOURCE level (a macro's name does not exist after policy
	// compilation — sesearch sees only the expanded rules — the same
	// rationale as the 4C-12 macro-provenance note): the module is
	// standalone-compiled and the distro fs_read_nsfs_files() interface
	// (and its read_file_perms expansion, { open getattr read ioctl
	// lock }) is materially broader than the evidenced nsfs_t:file
	// read. Any use of the interface name in the module text is a
	// widening; comment mentions document the exclusion and are
	// skipped.
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.Contains(trimmed, "fs_read_nsfs_files") {
			violations = append(violations, fmt.Sprintf("the distro fs_read_nsfs_files interface must not be used (its read_file_perms expansion is broader than the evidenced nsfs_t:file getattr, read and open singletons): %s", trimmed))
		}
	}
	// The 4C-25/4C-30 helper capability invariant: the helper's ONLY
	// cap_userns rule is the single self:cap_userns rule, now carrying
	// exactly { sys_ptrace sys_admin net_admin } after the R4-P3-P4
	// net_admin widening (audit record 568, CI run 43031588124).
	// The exact shape is asserted by the string scan in the slirp4netns
	// test; here the triple count and the forbidden class forms are
	// enforced.
	slirpSelfCapUsernsRules := 0
	for _, rule := range allows {
		if rule.source == "docker_helper_slirp4netns_t" && rule.target == "self" && rule.class == "cap_userns" {
			slirpSelfCapUsernsRules++
		}
	}
	if slirpSelfCapUsernsRules != 1 {
		violations = append(violations, fmt.Sprintf("exactly one self:cap_userns rule may exist for the helper domain, found %d", slirpSelfCapUsernsRules))
	}
	for _, rule := range allows {
		switch rule.source {
		case "docker_helper_slirp4netns_t":
			if rule.target == "bin_t" {
				violations = append(violations, fmt.Sprintf("no bin_t grant for the helper domain: allow %s %s:%s", rule.source, rule.target, rule.class))
			}
			for _, forbidden := range forbiddenBuilderTargets {
				if rule.target == forbidden {
					violations = append(violations, fmt.Sprintf("the helper domain must not receive a grant toward %s: allow %s %s:%s", forbidden, rule.source, rule.target, rule.class))
				}
			}
			// The 4C-23/4C-24/4C-26 namespace-target authority: dir
			// search (the traversal), lnk_file read (the magic-link
			// open), and file read (the SELinux ptrace READ target-SID
			// check) toward the rootlesskit target, exactly; any other
			// dir/lnk shape (widened perms, another target domain) is
			// a widening.
			if rule.class == "dir" && rule.target != "docker_helper_rootlesskit_t" {
				violations = append(violations, fmt.Sprintf("the helper domain holds no dir authority toward any target other than the rootlesskit namespace target: allow %s %s:%s", rule.source, rule.target, rule.class))
			}
			if rule.class == "lnk_file" && rule.target != "docker_helper_rootlesskit_t" {
				violations = append(violations, fmt.Sprintf("the helper domain holds no lnk_file authority toward any target other than the rootlesskit namespace target: allow %s %s:%s", rule.source, rule.target, rule.class))
			}
			// The helper's FILE authority is its own entry type plus the
			// single target-SID ptrace READ rule and the nsfs
			// namespace-handle read (count and exact shape enforced by
			// the count clauses and the slirp4netns test's string
			// scans); a file grant toward any OTHER target is a
			// pre-grant of an unproven boundary.
			if rule.class == "file" && rule.target != "docker_helper_slirp4netns_exec_t" && rule.target != "docker_helper_rootlesskit_t" && rule.target != "nsfs_t" && rule.target != "net_conf_t" {
				violations = append(violations, fmt.Sprintf("the helper domain's file authority is only its own entry type, the rootlesskit target-SID read, the nsfs namespace-handle read and the R7 relay resolver-config read (run 38985262949; no other file target): allow %s %s:%s", rule.source, rule.target, rule.class))
			}
			// The helper's capability surface: no plain capability/
			// capability2 grant of any target; the only cap_userns
			// authority is self (the exact sys_ptrace-only shape is
			// pinned by the slirp4netns test's string scan).
			if rule.class == "capability" || rule.class == "capability2" {
				violations = append(violations, fmt.Sprintf("the helper domain must hold no plain capability/capability2 grants: allow %s %s:%s", rule.source, rule.target, rule.class))
			}
			if rule.class == "cap_userns" && rule.target != "self" {
				violations = append(violations, fmt.Sprintf("the helper domain holds no cap_userns authority toward any target other than itself: allow %s %s:%s", rule.source, rule.target, rule.class))
			}
			// The 4C-35/4C-36 scope: the helper's attach path mediates
			// the EXISTING TAP's stored socket SID, so the helper
			// holds exactly TWO tun_socket authorities — the
			// cross-domain relabelfrom toward the rootlesskit target
			// (the 4C-34 canonical run's terminal boundary, record
			// 2339) and the SELF-targeted relabelto (the 4C-35
			// canonical run's terminal boundary, record 2309; the
			// rules' exact perm shapes are pinned by the slirp4netns
			// test's string scans). A tun_socket grant toward any
			// OTHER target (a second domain's socket, anything else)
			// is a pre-grant of an unproven boundary.
			if rule.class == "tun_socket" && rule.target != "docker_helper_rootlesskit_t" && rule.target != "self" {
				violations = append(violations, fmt.Sprintf("the helper domain's tun_socket authority is only the cross-domain relabelfrom toward the rootlesskit target and the self relabelto (no other target): allow %s %s:%s", rule.source, rule.target, rule.class))
			}
		}
		if rule.source == "docker_helper_rootlesskit_t" && rule.target == "docker_helper_slirp4netns_t" && rule.class == "dir" {
			violations = append(violations, fmt.Sprintf("no reversed proc-traversal direction (the target child gains no dir authority over the helper domain): allow %s %s:%s", rule.source, rule.target, rule.class))
		}
		if rule.target == "docker_helper_slirp4netns_t" && rule.class == "dir" {
			violations = append(violations, fmt.Sprintf("no proc-traversal authority into the helper domain's own proc tree from any subject: allow %s %s:%s", rule.source, rule.target, rule.class))
		}
		if rule.source == "docker_helper_builder_t" && rule.target == "self" {
			switch rule.class {
			case "capability", "capability2", "cap_userns":
				violations = append(violations, fmt.Sprintf("%s must hold no capability/capability2/cap_userns grants: allow %s %s:%s", rule.source, rule.source, rule.target, rule.class))
			}
		}
	}
	return violations
}

func TestSELinuxPolicySlirp4netnsDomain(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	for _, want := range []string{
		"type docker_helper_slirp4netns_t, domain;",
		"role system_r types docker_helper_slirp4netns_t;",
		"type_transition docker_helper_rootlesskit_t docker_helper_slirp4netns_exec_t:process docker_helper_slirp4netns_t;",
		"allow docker_helper_rootlesskit_t docker_helper_slirp4netns_t:process { transition };",
		"allow docker_helper_slirp4netns_t docker_helper_slirp4netns_exec_t:file { entrypoint read open execute getattr map };",
		"allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:fifo_file { write getattr };",
		"allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:dir search;",
		"allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:lnk_file read;",
		"allow docker_helper_slirp4netns_t self:cap_userns { sys_ptrace sys_admin net_admin };",
		"allow docker_helper_slirp4netns_t nsfs_t:file { read open };",
		"allow docker_helper_slirp4netns_t tun_tap_device_t:chr_file { read write open ioctl };",
		"allowxperm docker_helper_slirp4netns_t tun_tap_device_t:chr_file ioctl 0x54ca;",
		"allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:tun_socket relabelfrom;",
		"allow docker_helper_slirp4netns_t self:tun_socket relabelto;",
		"type nsfs_t;",
	} {
		if !strings.Contains(policy, want) {
			t.Errorf("SELinux policy must contain exactly this rule: %s", want)
		}
	}
	if violations := helperDomainPolicyViolations(policy); len(violations) > 0 {
		t.Errorf("the committed policy violates the helper-domain invariants: %v", violations)
	}
	// The 4C-23/4C-24 namespace-target authority: exactly ONE dir-search
	// rule and exactly ONE lnk_file-read rule toward the rootlesskit
	// target, in the exact pinned shapes.
	pinnedDirRule := "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:dir search;"
	pinnedLnkRule := "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:lnk_file read;"
	pinnedCapRule := "allow docker_helper_slirp4netns_t self:cap_userns { sys_ptrace sys_admin net_admin };"
	pinnedFileRule := "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:file read;"
	pinnedNsfsRule := "allow docker_helper_slirp4netns_t nsfs_t:file { read open };"
	pinnedTunRule := "allow docker_helper_slirp4netns_t tun_tap_device_t:chr_file { read write open ioctl };"
	pinnedTunXpermRule := "allowxperm docker_helper_slirp4netns_t tun_tap_device_t:chr_file ioctl 0x54ca;"
	pinnedTunSocketRule := "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:tun_socket relabelfrom;"
	pinnedTunRelabeltoRule := "allow docker_helper_slirp4netns_t self:tun_socket relabelto;"
	pinnedNsfsRequire := "type nsfs_t;"
	countPinned := func(text, rule string) int {
		n := 0
		for _, line := range strings.Split(text, "\n") {
			if strings.TrimSpace(line) == rule {
				n++
			}
		}
		return n
	}
	if countPinned(policy, pinnedDirRule) != 1 {
		t.Errorf("the helper's namespace-target traversal must be exactly one `dir search` rule toward the rootlesskit target, found %d", countPinned(policy, pinnedDirRule))
	}
	if countPinned(policy, pinnedLnkRule) != 1 {
		t.Errorf("the helper's namespace magic-link open must be exactly one `lnk_file read` rule toward the rootlesskit target, found %d", countPinned(policy, pinnedLnkRule))
	}
	if countPinned(policy, pinnedCapRule) != 1 {
		t.Errorf("the helper's capability surface must be exactly one `self:cap_userns { sys_ptrace sys_admin net_admin }` rule (the namespace-join authority 4C-30 + the accepted R4-P3-P4 slirp4netns net_admin widening, audit record 568), found %d", countPinned(policy, pinnedCapRule))
	}
	if countPinned(policy, pinnedFileRule) != 1 {
		t.Errorf("the helper's target-SID ptrace READ authority must be exactly one `rootlesskit_t:file read` rule, found %d", countPinned(policy, pinnedFileRule))
	}
	if countPinned(policy, pinnedNsfsRule) != 1 {
		t.Errorf("the helper's namespace-handle authority must be exactly one `nsfs_t:file { read open }` rule (the magic-link target's VFS read+open), found %d", countPinned(policy, pinnedNsfsRule))
	}
	if countPinned(policy, pinnedNsfsRequire) != 1 {
		t.Errorf("the module's external-type require set must declare nsfs_t exactly once, found %d", countPinned(policy, pinnedNsfsRequire))
	}
	if countPinned(policy, pinnedTunRule) != 1 {
		t.Errorf("the helper's TUN device-node authority must be exactly one `tun_tap_device_t:chr_file { read write open ioctl }` rule (the 4C-31 read/write + 4C-32 open + 4C-33 generic-ioctl grants, with NO allowxperm), found %d", countPinned(policy, pinnedTunRule))
	}
	if countPinned(policy, pinnedTunXpermRule) != 1 {
		t.Errorf("the helper's TUN command whitelist must be exactly one `allowxperm ... ioctl 0x54ca` rule (the 4C-34 TUNSETIFF hardening; no 0x54cb, no third command), found %d", countPinned(policy, pinnedTunXpermRule))
	}
	if countPinned(policy, pinnedTunSocketRule) != 1 {
		t.Errorf("the helper's cross-domain TUN socket authority must be exactly one `rootlesskit_t:tun_socket relabelfrom` rule (the 4C-35 attach-path grant; no relabelto, no attach_queue, no create, no second rule), found %d", countPinned(policy, pinnedTunSocketRule))
	}
	if countPinned(policy, pinnedTunRelabeltoRule) != 1 {
		t.Errorf("the helper's self TUN socket authority must be exactly one `self:tun_socket relabelto` rule (the 4C-36 self-targeted attach grant; no relabelfrom, no attach_queue, no create, no second rule), found %d", countPinned(policy, pinnedTunRelabeltoRule))
	}
	// Regression: each grant must exist; removing it, or replacing it
	// with a wrong-shape, must break the exactly-one invariant the count
	// guard asserts.
	for _, regressed := range []struct {
		name string
		old  string
		rule string
	}{
		{"missing traversal rule", pinnedDirRule, ""},
		{"missing search (getattr-only shape)", pinnedDirRule, "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:dir getattr;"},
		{"missing lnk_file rule", pinnedLnkRule, ""},
		{"missing lnk_file read (getattr-only shape)", pinnedLnkRule, "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:lnk_file getattr;"},
		{"missing cap_userns rule", pinnedCapRule, ""},
		{"missing sys_admin (pre-4C-30 ptrace-only shape)", pinnedCapRule, "allow docker_helper_slirp4netns_t self:cap_userns sys_ptrace;"},
		{"missing sys_ptrace (sys_admin-only shape)", pinnedCapRule, "allow docker_helper_slirp4netns_t self:cap_userns sys_admin;"},
		{"missing net_admin (the pre-R4-P3-P4 two-bit shape must trip again)", pinnedCapRule, "allow docker_helper_slirp4netns_t self:cap_userns { sys_ptrace sys_admin };"},
		{"widened +sys_chroot replaced shape (an additional cap_userns bit)", pinnedCapRule, "allow docker_helper_slirp4netns_t self:cap_userns { sys_ptrace sys_admin net_admin sys_chroot };"},
		{"widened +chown replaced shape (an additional cap_userns bit)", pinnedCapRule, "allow docker_helper_slirp4netns_t self:cap_userns { sys_ptrace sys_admin net_admin chown };"},
		{"missing target-file rule", pinnedFileRule, ""},
		{"missing target-file read (getattr-only shape)", pinnedFileRule, "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:file getattr;"},
		{"missing nsfs namespace-handle rule", pinnedNsfsRule, ""},
		{"missing nsfs open (pre-4C-29 bare-read shape)", pinnedNsfsRule, "allow docker_helper_slirp4netns_t nsfs_t:file read;"},
		{"missing nsfs read (bare-open-only shape)", pinnedNsfsRule, "allow docker_helper_slirp4netns_t nsfs_t:file open;"},
		{"missing nsfs_t require declaration", pinnedNsfsRequire, ""},
	} {
		mutated := strings.Replace(policy, regressed.old, regressed.rule, 1)
		if countPinned(mutated, regressed.old) == 1 {
			t.Errorf("the traversal/lnk/cap/file regression %q was not applied", regressed.name)
		}
	}
	// The 4C-31/4C-32 TUN device-node removal regressions: each removal
	// must APPLY and must actually trip the helper invariants (the
	// exact-shape/count guards above) — the owner pins the effective
	// surface, so any shortened shape fails it.
	for _, regressed := range []struct {
		name string
		rule string
	}{
		{"missing whole helper TUN device-node rule", ""},
		{"missing TUN read ({ write open ioctl }-only shape)", "allow docker_helper_slirp4netns_t tun_tap_device_t:chr_file { write open ioctl };"},
		{"missing TUN write ({ read open ioctl }-only shape)", "allow docker_helper_slirp4netns_t tun_tap_device_t:chr_file { read open ioctl };"},
		{"missing TUN open ({ read write ioctl }-only shape)", "allow docker_helper_slirp4netns_t tun_tap_device_t:chr_file { read write ioctl };"},
		{"missing TUN ioctl (the pre-4C-33 { read write open } shape must trip again)", "allow docker_helper_slirp4netns_t tun_tap_device_t:chr_file { read write open };"},
	} {
		mutated := strings.Replace(policy, pinnedTunRule, regressed.rule, 1)
		if countPinned(mutated, pinnedTunRule) == 1 {
			t.Errorf("the TUN regression %q was not applied", regressed.name)
			continue
		}
		if len(helperDomainPolicyViolations(mutated)) == 0 {
			t.Errorf("the TUN regression %q must fail the helper-domain invariants", regressed.name)
		}
	}
	// The 4C-34 xperm removal regression: the command whitelist must
	// exist; removing it (the pre-4C-34 bitmap-less shape — live-proven
	// command-unrestricted) must APPLY and must trip the invariants.
	for _, regressed := range []struct {
		name string
		rule string
	}{
		{"missing xperm command rule (the pre-4C-34 bitmap-less shape must trip again)", ""},
	} {
		mutated := strings.Replace(policy, pinnedTunXpermRule, regressed.rule, 1)
		if countPinned(mutated, pinnedTunXpermRule) == 1 {
			t.Errorf("the TUN xperm regression %q was not applied", regressed.name)
			continue
		}
		if len(helperDomainPolicyViolations(mutated)) == 0 {
			t.Errorf("the TUN xperm regression %q must fail the helper-domain invariants", regressed.name)
		}
	}
	// The 4C-35 cross-domain TUN socket-relabel removal regressions: each
	// removal/replacement must APPLY and must actually trip the helper
	// invariants (the exact-shape/count guards above) — the owner pins
	// the effective surface, so any other shape fails it.
	for _, regressed := range []struct {
		name string
		rule string
	}{
		{"missing whole cross-domain tun_socket rule (the pre-4C-35 boundary must trip again)", ""},
		{"missing relabelfrom (relabelto-only shape — the ungranted mirror permission)", "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:tun_socket relabelto;"},
		{"missing relabelfrom (attach_queue-only shape)", "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:tun_socket attach_queue;"},
		{"missing relabelfrom (create-only shape — the creator's own grant)", "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:tun_socket create;"},
	} {
		mutated := strings.Replace(policy, pinnedTunSocketRule, regressed.rule, 1)
		if countPinned(mutated, pinnedTunSocketRule) == 1 {
			t.Errorf("the TUN socket regression %q was not applied", regressed.name)
			continue
		}
		if len(helperDomainPolicyViolations(mutated)) == 0 {
			t.Errorf("the TUN socket regression %q must fail the helper-domain invariants", regressed.name)
		}
	}
	// The 4C-36 self relabelto removal regressions: each
	// removal/replacement must APPLY and must actually trip the helper
	// invariants — the owner pins the effective surface, so any other
	// shape fails it.
	for _, regressed := range []struct {
		name string
		rule string
	}{
		{"missing whole self relabelto rule (the pre-4C-36 boundary must trip again)", ""},
		{"missing relabelto (self relabelfrom-only shape — the ungranted self-side permission)", "allow docker_helper_slirp4netns_t self:tun_socket relabelfrom;"},
		{"missing relabelto (self attach_queue-only shape)", "allow docker_helper_slirp4netns_t self:tun_socket attach_queue;"},
	} {
		mutated := strings.Replace(policy, pinnedTunRelabeltoRule, regressed.rule, 1)
		if countPinned(mutated, pinnedTunRelabeltoRule) == 1 {
			t.Errorf("the TUN relabelto regression %q was not applied", regressed.name)
			continue
		}
		if len(helperDomainPolicyViolations(mutated)) == 0 {
			t.Errorf("the TUN relabelto regression %q must fail the helper-domain invariants", regressed.name)
		}
	}
	// Structural and widening mutations: appended or replacement rules
	// around the single traversal grant must trip.
	for _, mut := range []struct {
		name string
		rule string
	}{
		{"duplicate identical traversal rule", "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:dir search;"},
		{"parallel search rule (brace form)", "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:dir { search };"},
		{"widened { search getattr }", "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:dir { search getattr };"},
		{"widened { search read }", "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:dir { search read };"},
		{"widened { search open }", "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:dir { search open };"},
		{"widened { search write }", "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:dir { search write };"},
		{"widened { search ioctl }", "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:dir { search ioctl };"},
		{"widened uid-map helper's dir shape copied to the network helper", "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:dir { read open getattr search };"},
		{"wrong-target dir search toward the UID-map helper", "allow docker_helper_slirp4netns_t docker_helper_newuidmap_t:dir search;"},
		{"wrong-source reversed direction", "allow docker_helper_rootlesskit_t docker_helper_slirp4netns_t:dir search;"},
		{"wrong-source uid-map helper gains network-helper traversal", "allow docker_helper_newuidmap_t docker_helper_slirp4netns_t:dir search;"},
		{"namespace-path file pre-grant", "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:file { read open };"},
		{"namespace-path lnk_file pre-grant (widened lnk shape)", "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:lnk_file { read getattr };"},
		{"lnk_file structural: duplicate identical magic-link rule", "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:lnk_file read;"},
		{"lnk_file structural: parallel read rule (brace form)", "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:lnk_file { read };"},
		{"lnk_file widened { read write }", "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:lnk_file { read write };"},
		{"lnk_file widened { read ioctl }", "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:lnk_file { read ioctl };"},
		{"lnk_file widened { read lock }", "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:lnk_file { read lock };"},
		{"nsfs structural: duplicate identical namespace-handle rule", "allow docker_helper_slirp4netns_t nsfs_t:file { read open };"},
		{"nsfs structural: parallel read rule (brace form)", "allow docker_helper_slirp4netns_t nsfs_t:file { read };"},
		{"nsfs structural: parallel open rule", "allow docker_helper_slirp4netns_t nsfs_t:file open;"},
		{"nsfs structural: read/open split across two rules", "allow docker_helper_slirp4netns_t nsfs_t:file read;\nallow docker_helper_slirp4netns_t nsfs_t:file open;"},
		{"nsfs widened { read open getattr }", "allow docker_helper_slirp4netns_t nsfs_t:file { read open getattr };"},
		{"nsfs widened { read open ioctl }", "allow docker_helper_slirp4netns_t nsfs_t:file { read open ioctl };"},
		{"nsfs widened { read open lock }", "allow docker_helper_slirp4netns_t nsfs_t:file { read open lock };"},
		{"nsfs widened { read open write }", "allow docker_helper_slirp4netns_t nsfs_t:file { read open write };"},
		{"nsfs widened { read open map }", "allow docker_helper_slirp4netns_t nsfs_t:file { read open map };"},
		{"nsfs widened { read open execute }", "allow docker_helper_slirp4netns_t nsfs_t:file { read open execute };"},
		{"nsfs distro-macro expansion equivalent", "allow docker_helper_slirp4netns_t nsfs_t:file { open getattr read ioctl lock };"},
		{"nsfs distro-macro use (fs_read_nsfs_files interface call)", "fs_read_nsfs_files(docker_helper_slirp4netns_t);"},
		{"tun structural: duplicate identical device-node rule", "allow docker_helper_slirp4netns_t tun_tap_device_t:chr_file { read write open ioctl };"},
		{"tun structural: parallel read rule (brace form)", "allow docker_helper_slirp4netns_t tun_tap_device_t:chr_file { read };"},
		{"tun structural: parallel write rule", "allow docker_helper_slirp4netns_t tun_tap_device_t:chr_file write;"},
		{"tun structural: parallel open rule", "allow docker_helper_slirp4netns_t tun_tap_device_t:chr_file open;"},
		{"tun structural: parallel ioctl rule", "allow docker_helper_slirp4netns_t tun_tap_device_t:chr_file ioctl;"},
		{"tun structural: read/write split across two rules (union lacks the granted open/ioctl)", "allow docker_helper_slirp4netns_t tun_tap_device_t:chr_file read;\nallow docker_helper_slirp4netns_t tun_tap_device_t:chr_file write;"},
		{"tun structural: read/write/open split across three rules (union lacks the granted ioctl)", "allow docker_helper_slirp4netns_t tun_tap_device_t:chr_file read;\nallow docker_helper_slirp4netns_t tun_tap_device_t:chr_file write;\nallow docker_helper_slirp4netns_t tun_tap_device_t:chr_file open;"},
		{"tun structural: read/write/open/ioctl split across four rules (union = the granted surface)", "allow docker_helper_slirp4netns_t tun_tap_device_t:chr_file read;\nallow docker_helper_slirp4netns_t tun_tap_device_t:chr_file write;\nallow docker_helper_slirp4netns_t tun_tap_device_t:chr_file open;\nallow docker_helper_slirp4netns_t tun_tap_device_t:chr_file ioctl;"},
		{"tun widened +getattr", "allow docker_helper_slirp4netns_t tun_tap_device_t:chr_file { read write open ioctl getattr };"},
		{"tun widened +append", "allow docker_helper_slirp4netns_t tun_tap_device_t:chr_file { read write open ioctl append };"},
		{"tun widened +lock", "allow docker_helper_slirp4netns_t tun_tap_device_t:chr_file { read write open ioctl lock };"},
		{"tun widened +create", "allow docker_helper_slirp4netns_t tun_tap_device_t:chr_file { read write open ioctl create };"},
		{"tun widened +setattr", "allow docker_helper_slirp4netns_t tun_tap_device_t:chr_file { read write open ioctl setattr };"},
		{"xperm structural: duplicate identical TUNSETIFF whitelist rule", "allowxperm docker_helper_slirp4netns_t tun_tap_device_t:chr_file ioctl 0x54ca;"},
		{"xperm structural: parallel TUNSETIFF whitelist rule (brace form)", "allowxperm docker_helper_slirp4netns_t tun_tap_device_t:chr_file ioctl { 0x54ca };"},
		{"xperm structural: TUNSETIFF split across two rules (union = the surface, wrong shape)", "allowxperm docker_helper_slirp4netns_t tun_tap_device_t:chr_file ioctl { 0x54ca };\nallowxperm docker_helper_slirp4netns_t tun_tap_device_t:chr_file ioctl 0x54ca;"},
		{"xperm widened set { 0x54ca 0x54cb } (the RootlessKit set is NOT the helper's)", "allowxperm docker_helper_slirp4netns_t tun_tap_device_t:chr_file ioctl { 0x54ca 0x54cb };"},
		{"xperm widened +0x54cc (any third TUN command)", "allowxperm docker_helper_slirp4netns_t tun_tap_device_t:chr_file ioctl { 0x54ca 0x54cc };"},
		{"xperm widened +0x54c9", "allowxperm docker_helper_slirp4netns_t tun_tap_device_t:chr_file ioctl { 0x54ca 0x54c9 };"},
		{"xperm widened +0x1234 (an arbitrary non-TUN command)", "allowxperm docker_helper_slirp4netns_t tun_tap_device_t:chr_file ioctl { 0x54ca 0x1234 };"},
		{"xperm widened range 0x54ca-0x54cb", "allowxperm docker_helper_slirp4netns_t tun_tap_device_t:chr_file ioctl 0x54ca-0x54cb;"},
		{"xperm widened complement ~{ 0x54ca }", "allowxperm docker_helper_slirp4netns_t tun_tap_device_t:chr_file ioctl ~{ 0x54ca };"},
		{"xperm replaced by 0x54cb only (TUNSETPERSIST)", "allowxperm docker_helper_slirp4netns_t tun_tap_device_t:chr_file ioctl 0x54cb;"},
		{"xperm replaced by 0x54c9 only (wrong single command)", "allowxperm docker_helper_slirp4netns_t tun_tap_device_t:chr_file ioctl 0x54c9;"},
		{"helper tun_socket create pre-grant", "allow docker_helper_slirp4netns_t self:tun_socket create;"},
		{"helper tun_socket attach_queue pre-grant", "allow docker_helper_slirp4netns_t self:tun_socket attach_queue;"},
		{"helper tun_socket relabel pre-grant", "allow docker_helper_slirp4netns_t self:tun_socket { relabelfrom relabelto };"},
		{"cross-domain tun_socket structural: duplicate identical relabel rule", "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:tun_socket relabelfrom;"},
		{"cross-domain tun_socket structural: parallel relabel rule (brace form)", "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:tun_socket { relabelfrom };"},
		{"cross-domain tun_socket structural: relabel split across two rules", "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:tun_socket relabelfrom;\nallow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:tun_socket relabelfrom;"},
		{"cross-domain tun_socket widened +relabelto", "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:tun_socket { relabelfrom relabelto };"},
		{"cross-domain tun_socket widened +attach_queue", "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:tun_socket { relabelfrom attach_queue };"},
		{"cross-domain tun_socket widened +create", "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:tun_socket { relabelfrom create };"},
		{"cross-domain tun_socket widened +getattr", "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:tun_socket { relabelfrom getattr };"},
		{"cross-domain tun_socket widened +read/write", "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:tun_socket { relabelfrom read write };"},
		{"cross-domain tun_socket wrong target (self)", "allow docker_helper_slirp4netns_t self:tun_socket relabelfrom;"},
		{"cross-domain tun_socket wrong target (uid-map helper)", "allow docker_helper_slirp4netns_t docker_helper_newuidmap_t:tun_socket relabelfrom;"},
		{"self tun_socket structural: duplicate identical relabelto rule", "allow docker_helper_slirp4netns_t self:tun_socket relabelto;"},
		{"self tun_socket structural: parallel relabelto rule (brace form)", "allow docker_helper_slirp4netns_t self:tun_socket { relabelto };"},
		{"self tun_socket structural: relabelto split across two rules", "allow docker_helper_slirp4netns_t self:tun_socket relabelto;\nallow docker_helper_slirp4netns_t self:tun_socket relabelto;"},
		{"self tun_socket relabelto on the rootlesskit target instead of self", "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:tun_socket relabelto;"},
		{"self tun_socket relabelfrom (the ungranted self-side permission)", "allow docker_helper_slirp4netns_t self:tun_socket relabelfrom;"},
		{"self tun_socket widened +attach_queue", "allow docker_helper_slirp4netns_t self:tun_socket { relabelto attach_queue };"},
		{"self tun_socket widened +create", "allow docker_helper_slirp4netns_t self:tun_socket { relabelto create };"},
		{"self tun_socket widened +getattr", "allow docker_helper_slirp4netns_t self:tun_socket { relabelto getattr };"},
		{"self tun_socket widened both-side relabel brace set", "allow docker_helper_slirp4netns_t self:tun_socket { relabelfrom relabelto };"},
		{"cap_userns structural: parallel net_admin-only rule (the R4-P3-P4 permission delivered OUTSIDE the single rule = split grant)", "allow docker_helper_slirp4netns_t self:cap_userns net_admin;"},
		{"plain capability net_admin for the helper", "allow docker_helper_slirp4netns_t self:capability net_admin;"},
		{"cap_userns pre-grant toward the target", "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:cap_userns sys_admin;"},
		{"plain capability pre-grant for the helper", "allow docker_helper_slirp4netns_t self:capability sys_admin;"},
		{"cap_userns structural: parallel pre-R4 rule ({ sys_ptrace sys_admin }, the two-bit shape is no longer the accepted surface)", "allow docker_helper_slirp4netns_t self:cap_userns { sys_ptrace sys_admin };"},
		{"cap_userns structural: parallel sys_ptrace rule", "allow docker_helper_slirp4netns_t self:cap_userns sys_ptrace;"},
		{"cap_userns structural: parallel sys_admin rule", "allow docker_helper_slirp4netns_t self:cap_userns sys_admin;"},
		{"cap_userns structural: parallel sys_ptrace/sys_admin split across two rules", "allow docker_helper_slirp4netns_t self:cap_userns sys_ptrace;\nallow docker_helper_slirp4netns_t self:cap_userns sys_admin;"},
		{"cap_userns structural: sys_ptrace/sys_admin/net_admin three-way split", "allow docker_helper_slirp4netns_t self:cap_userns sys_ptrace;\nallow docker_helper_slirp4netns_t self:cap_userns sys_admin;\nallow docker_helper_slirp4netns_t self:cap_userns net_admin;"},
		{"cap_userns structural: accepted-surface duplicate (the R4-P3-P4 shape appended again)", "allow docker_helper_slirp4netns_t self:cap_userns { sys_ptrace sys_admin net_admin };"},
		{"cap_userns structural: parallel rule (brace form)", "allow docker_helper_slirp4netns_t self:cap_userns { sys_ptrace };"},
		{"cap_userns widened +sys_chroot", "allow docker_helper_slirp4netns_t self:cap_userns { sys_ptrace sys_admin net_admin sys_chroot };"},
		{"cap_userns widened +chown", "allow docker_helper_slirp4netns_t self:cap_userns { sys_ptrace sys_admin net_admin chown };"},
		{"cap_userns widened +sys_chroot+chown", "allow docker_helper_slirp4netns_t self:cap_userns { sys_ptrace sys_admin net_admin sys_chroot chown };"},
		{"plain capability sys_ptrace for the helper", "allow docker_helper_slirp4netns_t self:capability sys_ptrace;"},
		{"file-read structural: duplicate identical target rule", "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:file read;"},
		{"file-read structural: parallel read rule (brace form)", "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:file { read };"},
		{"file widened { read open }", "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:file { read open };"},
		{"file widened { read getattr }", "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:file { read getattr };"},
		{"file widened { read write }", "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:file { read write };"},
		{"file widened { read ioctl }", "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:file { read ioctl };"},
		{"file widened { read execute }", "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:file { read execute };"},
		{"file widened { read map }", "allow docker_helper_slirp4netns_t docker_helper_rootlesskit_t:file { read map };"},
		{"file widened for the entry type", "allow docker_helper_slirp4netns_t docker_helper_slirp4netns_exec_t:file { entrypoint read open execute getattr map ioctl };"},
		{"wrong-target file read toward the uid-map helper", "allow docker_helper_slirp4netns_t docker_helper_newuidmap_t:file read;"},
	} {
		mutated := policy + "\n" + mut.rule
		violations := helperDomainPolicyViolations(mutated)
		if len(violations) == 0 {
			t.Errorf("mutation %q must fail the helper-domain invariants", mut.name)
		}
	}
	// Mutation tests: each forbidden rule, appended to the module text, must
	// trip exactly the invariant that guards it.
	for _, mut := range []struct {
		name        string
		rule        string
		wantTripped string
	}{
		{"admin token grant to helper", "allow docker_helper_slirp4netns_t docker_helper_admin_token_t:file { read };", "docker_helper_admin_token_t"},
		{"generic bin_t execute for helper", "allow docker_helper_slirp4netns_t bin_t:file { execute };", "no bin_t grant for the helper domain"},
		{"manager-side transition into helper", "type_transition docker_helper_builder_t docker_helper_slirp4netns_exec_t:process docker_helper_slirp4netns_t;", "the only transition into the helper domain"},
		{"duplicate identical transition into helper", "type_transition docker_helper_rootlesskit_t docker_helper_slirp4netns_exec_t:process docker_helper_slirp4netns_t;", "exactly one transition may enter the helper domain"},
		{"cap_userns for manager", "allow docker_helper_builder_t self:cap_userns sys_admin;", "docker_helper_builder_t must hold no capability"},
		{"cap_userns sys_admin for helper", "allow docker_helper_slirp4netns_t self:cap_userns sys_admin;", "exactly one self:cap_userns rule may exist for the helper domain"},
		{"helper xperm widened set pre-grant", "allowxperm docker_helper_slirp4netns_t tun_tap_device_t:chr_file ioctl { 0x54ca 0x54cb };", "must be exactly one tun_tap_device_t:chr_file ioctl 0x54ca rule"},
		{"helper tun_socket pre-grant", "allow docker_helper_slirp4netns_t self:tun_socket create;", "no other permission"},
		{"helper plain capability net_admin", "allow docker_helper_slirp4netns_t self:capability net_admin;", "must hold no plain capability/capability2 grants"},
	} {
		mutated := policy + "\n" + mut.rule
		violations := helperDomainPolicyViolations(mutated)
		if len(violations) == 0 {
			t.Errorf("mutation %q must fail the helper-domain invariants", mut.name)
			continue
		}
		joined := strings.Join(violations, "\n")
		if !strings.Contains(joined, mut.wantTripped) {
			t.Errorf("mutation %q must trip the invariant naming %q, got violations: %v", mut.name, mut.wantTripped, violations)
		}
	}
}

// TestSELinuxPolicyNewuidmapDomainTransition verifies the P5-S2 UID-map
// helper domain: the exec type and the domain exist, the transition is the
// ONLY path in (from the rootlesskit child over the newuidmap entry type),
// the source-side exec set matches the proven sibling shape, the entry rule
// carries the transition-required entrypoint plus the loader access, the
// fcontext rule labels exactly /usr/bin/newuidmap, and the manager may not
// exec newuidmap.
func TestSELinuxPolicyNewuidmapDomainTransition(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	fc := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.fc")
	for _, want := range []string{
		"type docker_helper_newuidmap_exec_t, file_type;",
		"type docker_helper_newuidmap_t, domain;",
		"role system_r types docker_helper_newuidmap_t;",
		"type_transition docker_helper_rootlesskit_t docker_helper_newuidmap_exec_t:process docker_helper_newuidmap_t;",
		"allow docker_helper_rootlesskit_t docker_helper_newuidmap_t:process { transition };",
		"allow docker_helper_rootlesskit_t docker_helper_newuidmap_exec_t:file { execute read open getattr };",
		"allow docker_helper_newuidmap_t docker_helper_newuidmap_exec_t:file { entrypoint read open execute getattr map };",
	} {
		if !strings.Contains(policy, want) {
			t.Errorf("SELinux policy must contain exactly this rule: %s", want)
		}
	}
	if !strings.Contains(fc, "/usr/bin/newuidmap                  --  system_u:object_r:docker_helper_newuidmap_exec_t:s0") {
		t.Error("file contexts must label /usr/bin/newuidmap with the dedicated exec type")
	}
	// The transition into the UID-map helper domain is the ONLY path in.
	_, transitions := parseSELinuxRules(policy)
	newuidTransitions := 0
	for _, tr := range transitions {
		if tr.dest != "docker_helper_newuidmap_t" {
			continue
		}
		newuidTransitions++
		if tr.source != "docker_helper_rootlesskit_t" || tr.entry != "docker_helper_newuidmap_exec_t" || tr.class != "process" {
			t.Errorf("the only transition into the UID-map helper domain is the rootlesskit child's exec of its entry type, got: type_transition %s %s:%s %s", tr.source, tr.entry, tr.class, tr.dest)
		}
	}
	if newuidTransitions != 1 {
		t.Errorf("exactly one transition may enter the UID-map helper domain, found %d", newuidTransitions)
	}
	// The UID-map helper's target file surface toward the rootlesskit
	// namespace owner is exactly { write open }; a read/widened variant
	// trips (the 4C-26 target-SID ptrace READ rule is the network
	// helper's boundary, not this domain's).
	newuidPinnedFile := "allow docker_helper_newuidmap_t docker_helper_rootlesskit_t:file { write open };"
	countNewuidFile := func(text string) int {
		n := 0
		for _, line := range strings.Split(text, "\n") {
			if strings.TrimSpace(line) == newuidPinnedFile {
				n++
			}
		}
		return n
	}
	if countNewuidFile(policy) != 1 {
		t.Errorf("the UID-map helper's target file grant must be exactly one `{ write open }` rule, found %d", countNewuidFile(policy))
	}
	for _, wrong := range []struct {
		name string
		rule string
	}{
		{"file read variant", "allow docker_helper_newuidmap_t docker_helper_rootlesskit_t:file read;"},
		{"file widened read variant", "allow docker_helper_newuidmap_t docker_helper_rootlesskit_t:file { read open write };"},
	} {
		mutated := strings.Replace(policy, newuidPinnedFile, wrong.rule, 1)
		if countNewuidFile(mutated) == 1 {
			t.Errorf("the UID-map helper's target-file regression %q was not applied", wrong.name)
		}
	}
	// The manager must not gain the right to execute newuidmap.
	if strings.Contains(policy, "allow docker_helper_builder_t docker_helper_newuidmap_exec_t") {
		t.Error("the manager domain must not be able to execute newuidmap")
	}
	// No bin_t execution grants for any builder-family domain.
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		for _, subject := range []string{"docker_helper_builder_t", "docker_helper_rootlesskit_t", "docker_helper_newuidmap_t", "docker_helper_newgidmap_t", "docker_helper_slirp4netns_t"} {
			target := allowTargetToken(trimmed, "allow "+subject+" ")
			if target == "bin_t" {
				t.Errorf("no bin_t grant for %s: %s", subject, trimmed)
			}
		}
	}
}

// TestSELinuxPolicyNewuidmapIsolation verifies the UID-map helper domain's
// isolation surface: no Docker socket, admin token, config/state/runtime,
// or Session workspace grants; no cap_userns rule beyond the one evidenced
// sys_admin grant and no plain capability surface beyond the one evidenced
// setuid grant; and no transition or allow rule pointing into the domain
// other than the pinned ones.
func TestSELinuxPolicyNewuidmapIsolation(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		for _, subject := range []string{"docker_helper_builder_t", "docker_helper_newuidmap_t"} {
			target := allowTargetToken(trimmed, "allow "+subject+" ")
			if target == "" {
				continue
			}
			for _, forbidden := range forbiddenBuilderTargets {
				if target == forbidden {
					t.Errorf("%s must not receive a grant toward %s: %s", subject, forbidden, trimmed)
				}
			}
		}
	}
	// The module's cap_userns rules are EXACTLY the six evidenced
	// grants: the rootlesskit child's { sys_admin sys_ptrace sys_chroot
	// net_admin } set, the UID-map helper's sys_admin bit, the GID-map
	// helper's sys_admin bit, the slirp4netns helper's sys_ptrace
	// bit (all in-namespace, all self-targeted; the GID bit is the R5
	// gid_map-write boundary, the child's sys_ptrace bit is the 4C-3
	// nsenter ptrace_may_access boundary, its sys_chroot bit is the 4C-4
	// mount-namespace reassociation boundary, its net_admin bit is the
	// 4C-15 tun_set_iff() CAP_NET_ADMIN boundary, and the helper's
	// sys_ptrace bit is the 4C-25 proc-namespace-link dereference's
	// ptrace-may-access prerequisite), the R7 buildkitd payload's
	// { sys_admin chown } set (the snapshot/local-mount CAP_SYS_ADMIN
	// work, plus the audit-serial-650 fchownat(0,42) CAP_CHOWN fixup —
	// the proven lchown EPERM predicate), and the R7 P11 buildkitd
	// self:cap_userns sys_chroot singleton (the mntns_install hardening's
	// own-userns CAP_SYS_CHROOT check on the mount-source setns join; the
	// cred-side fact is proven by the AVC's very existence — the
	// commoncap hook short-circuits before the SELinux gate). No other
	// subject — the manager,
	// the launcher, the daemon, or any other helper — gets a cap_userns
	// rule.
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "allow ") && strings.Contains(trimmed, ":cap_userns ") {
			switch trimmed {
			case "allow docker_helper_rootlesskit_t self:cap_userns { sys_admin sys_ptrace sys_chroot net_admin };",
				"allow docker_helper_newuidmap_t self:cap_userns sys_admin;",
				"allow docker_helper_newgidmap_t self:cap_userns sys_admin;",
				// The R4-P3-P4 widening: the single helper rule now carries
				// the slirp4netns in-userns net_admin member (audit record
				// 568 of the R4-P3-P3-R1 enforcing measurement).
				"allow docker_helper_slirp4netns_t self:cap_userns { sys_ptrace sys_admin net_admin };",
				// R7 (run 38977886885): the payload's own namespace-internal
				// mount authority (buildkitd's snapshot/local-mount work);
				// widened by the R7 CAP_CHOWN rung (diag run 39049763739,
				// audit serial 650): the layer-apply fchownat(0,42) fixup.
				"allow docker_helper_buildkitd_t self:cap_userns { sys_admin chown };",
				// R7 P11 (run 41216831649): the mntns_install hardening's
				// own-userns CAP_SYS_CHROOT check — the sixth evidenced
				// in-namespace grant.
				"allow docker_helper_buildkitd_t self:cap_userns sys_chroot;":
			default:
				t.Errorf("no cap_userns grant may exist beyond the six evidenced in-namespace grants (rootlesskit { sys_admin sys_ptrace sys_chroot net_admin }, UID-map helper sys_admin, GID-map helper sys_admin, slirp4netns { sys_ptrace sys_admin net_admin }, the R7 buildkitd { sys_admin chown }, and the R7 P11 buildkitd sys_chroot singleton): %s", trimmed)
			}
		}
	}
	_, transitions := parseSELinuxRules(policy)
	for _, tr := range transitions {
		if tr.dest == "docker_helper_newuidmap_t" && (tr.source != "docker_helper_rootlesskit_t" || tr.entry != "docker_helper_newuidmap_exec_t") {
			t.Errorf("no other exec path may transition into the UID-map helper domain: type_transition %s %s:%s %s", tr.source, tr.entry, tr.class, tr.dest)
		}
	}
}

// newuidmapDomainSurface is the EXACT allow-rule surface of the UID-map
// helper domain: the entry/loader rule plus the live-AVC-evidenced surface
// grants (P5-S1 Tumbleweed runs 36229266623, 36248541393, and 36250310697
// P6 windows). Any additional or widened rule is a policy regression.
var newuidmapDomainSurface = []string{
	"allow docker_helper_newuidmap_t docker_helper_newuidmap_exec_t:file { entrypoint read open execute getattr map };",
	"allow docker_helper_newuidmap_t docker_helper_rootlesskit_t:fifo_file { write };",
	"allow docker_helper_newuidmap_t docker_helper_rootlesskit_t:dir { read open getattr search };",
	"allow docker_helper_newuidmap_t docker_helper_rootlesskit_t:file { write open };",
	"allow docker_helper_newuidmap_t self:cap_userns sys_admin;",
	"allow docker_helper_newuidmap_t self:capability setuid;",
	"allow docker_helper_newuidmap_t passwd_file_t:file { read open getattr };",
}

// newuidmapDomainPolicyViolations scans the module's parsed rules against
// the UID-map helper-domain surface invariants and returns one
// human-readable violation per broken rule, empty when none:
//   - the domain's allow-rule surface is EXACTLY newuidmapDomainSurface
//     (source-scoped, full-line equality, so widened permission sets and
//     extra grants both violate);
//   - the domain's plain self:capability surface is EXACTLY the evidenced
//     { setuid } bit (the uid_map write's out-of-namespace check; the
//     privilege owner stays the distro's chkstat-applied file caps), any
//     widening or additional bit violates, and every capability2 grant
//     violates; its cap_userns surface is exactly the evidenced
//     { sys_admin } in-namespace bit;
//   - the domain holds no grant toward any forbidden surface (same set as
//     the builder domain);
//   - the domain holds NO process-class grant toward
//     docker_helper_rootlesskit_t: the mem file's kernel
//     PTRACE_MODE_ATTACH check maps to process:ptrace between the
//     domains, and that barrier (signal/ptrace alike) stays closed — the
//     file-write grant must never be read as enabling memory writes.
func newuidmapDomainPolicyViolations(policy string) []string {
	var violations []string
	seen := 0
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !strings.HasPrefix(trimmed, "allow docker_helper_newuidmap_t ") {
			continue
		}
		seen++
		matched := false
		for _, want := range newuidmapDomainSurface {
			if trimmed == want {
				matched = true
				break
			}
		}
		if !matched {
			violations = append(violations, fmt.Sprintf("the UID-map helper domain's surface is exact; unexpected rule: %s", trimmed))
		}
		if strings.HasPrefix(trimmed, "allow docker_helper_newuidmap_t self:") {
			if strings.Contains(trimmed, ":capability2 ") {
				violations = append(violations, fmt.Sprintf("the UID-map helper domain must hold no capability2 grant: %s", trimmed))
			}
			if strings.Contains(trimmed, ":capability ") && trimmed != "allow docker_helper_newuidmap_t self:capability setuid;" {
				// The plain out-of-namespace surface is exactly the one
				// evidenced setuid bit (the uid_map write's kernel check,
				// enforcing run 36265505542 record 569); any widening or
				// additional capability bit is a violation.
				violations = append(violations, fmt.Sprintf("the UID-map helper domain's plain capability surface is exactly { setuid }: %s", trimmed))
			}
			// The in-namespace sys_admin bit is the one evidenced capability
			// surface (the uid_map write's cap_userns check, enforcing run
			// 36263531925 record 560); any other cap_userns permission —
			// including setuid — is a widening violation.
			if strings.Contains(trimmed, ":cap_userns ") && trimmed != "allow docker_helper_newuidmap_t self:cap_userns sys_admin;" {
				violations = append(violations, fmt.Sprintf("the UID-map helper domain's cap_userns surface is exactly { sys_admin }: %s", trimmed))
			}
		}
		if target, class, ok := strings.Cut(strings.TrimPrefix(trimmed, "allow docker_helper_newuidmap_t "), ":"); ok {
			class = strings.Fields(class)[0]
			// The helper's target allowlist: its own entry type, the
			// rootlesskit child domain (fifo/dir/file surface), the passwd
			// lookup file type, and the self-targets the surface scan
			// already pins. ANY other target type — daemon or builder trees,
			// the Docker socket, workspaces, or a sibling helper — is a
			// violation.
			switch target {
			case "docker_helper_newuidmap_exec_t", "docker_helper_rootlesskit_t", "passwd_file_t", "self":
			default:
				violations = append(violations, fmt.Sprintf("the UID-map helper domain must not receive a grant toward %s (unexpected target type): %s", target, trimmed))
			}
			if class == "process" && target == "docker_helper_rootlesskit_t" {
				violations = append(violations, fmt.Sprintf("the UID-map helper domain must hold no process-class grant toward the rootlesskit child domain (the mem file's ptrace barrier stays closed): %s", trimmed))
			}
		}
	}
	if seen != len(newuidmapDomainSurface) {
		violations = append(violations, fmt.Sprintf("the UID-map helper domain's surface must carry exactly %d allow rules, found %d", len(newuidmapDomainSurface), seen))
	}
	return violations
}

// TestSELinuxPolicyNewuidmapDomainSurface verifies the UID-map helper
// domain's own runtime surface is exactly the live-AVC-evidenced grants
// (fifo_file { write } on the inherited inst.diag pipe toward the
// rootlesskit child; dir { read open getattr search } on the
// /proc/<rootlesskit-pid> target of the uid_map write — the O_DIRECTORY
// open proven by run 36248541393, the target stat by run 36253390898, and
// the traversal by run 36256089858; passwd_file_t:file { read open } for
// the getpwuid caller lookup — the open(2) proven by run 36251483787)
// beside the entry rule — and nothing else. Mutation tests prove each
// guard fires: widened or regressed dir and passwd grants, extra
// dir/passwd permissions, capability/cap_userns widening or additional
// bits (only the evidenced setuid/sys_admin shapes are tolerated), and
// capability2 grants for the helper domain must trip the exact-surface
// invariant.
func TestSELinuxPolicyNewuidmapDomainSurface(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	if violations := newuidmapDomainPolicyViolations(policy); len(violations) > 0 {
		t.Errorf("the committed policy violates the UID-map helper surface invariants: %v", violations)
	}
	for _, want := range newuidmapDomainSurface {
		if !strings.Contains(policy, want) {
			t.Errorf("SELinux policy must contain exactly this rule: %s", want)
		}
	}
	for _, mut := range []struct {
		name        string
		rule        string
		wantTripped string
	}{
		{"widened fifo grant", "allow docker_helper_newuidmap_t docker_helper_rootlesskit_t:fifo_file { write append };", "unexpected rule"},
		{"widened proc-dir grant", "allow docker_helper_newuidmap_t docker_helper_rootlesskit_t:dir { read open getattr search write };", "unexpected rule"},
		{"regressed proc-dir search grant", "allow docker_helper_newuidmap_t docker_helper_rootlesskit_t:dir { read open getattr };", "unexpected rule"},
		{"widened uid_map file grant", "allow docker_helper_newuidmap_t docker_helper_rootlesskit_t:file { write open append };", "unexpected rule"},
		{"regressed uid_map file write grant", "allow docker_helper_newuidmap_t docker_helper_rootlesskit_t:file { open };", "unexpected rule"},
		{"regressed uid_map file open grant", "allow docker_helper_newuidmap_t docker_helper_rootlesskit_t:file { write };", "unexpected rule"},
		{"process ptrace toward the child domain", "allow docker_helper_newuidmap_t docker_helper_rootlesskit_t:process ptrace;", "no process-class grant toward the rootlesskit child domain"},
		{"process signal toward the child domain", "allow docker_helper_newuidmap_t docker_helper_rootlesskit_t:process signal;", "no process-class grant toward the rootlesskit child domain"},
		{"extra target type (builder state tree)", "allow docker_helper_newuidmap_t docker_helper_builder_state_t:file { write };", "unexpected target type"},
		// R7 (runs 38999078250 + 39002831855): the range-lookup stat is now
		// part of the canonical pair shape; regressions and further
		// widenings stay forbidden.
		{"widened passwd grant (write added)", "allow docker_helper_newuidmap_t passwd_file_t:file { read open getattr write };", "unexpected rule"},
		{"regressed passwd getattr grant", "allow docker_helper_newuidmap_t passwd_file_t:file { read open };", "unexpected rule"},
		{"regressed passwd open grant", "allow docker_helper_newuidmap_t passwd_file_t:file { read getattr };", "unexpected rule"},
		{"widened helper cap_userns", "allow docker_helper_newuidmap_t self:cap_userns { sys_admin setuid };", "cap_userns surface is exactly"},
		{"extra helper cap_userns permission", "allow docker_helper_newuidmap_t self:cap_userns setuid;", "cap_userns surface is exactly"},
		{"widened helper setuid capability", "allow docker_helper_newuidmap_t self:capability { setuid sys_admin };", "plain capability surface is exactly"},
		{"extended helper setuid capability", "allow docker_helper_newuidmap_t self:capability { setuid dac_override };", "plain capability surface is exactly"},
		{"extra helper capability bit", "allow docker_helper_newuidmap_t self:capability sys_admin;", "plain capability surface is exactly"},
		{"capability2 for helper", "allow docker_helper_newuidmap_t self:capability2 kill;", "no capability2 grant"},
	} {
		mutated := policy + "\n" + mut.rule
		violations := newuidmapDomainPolicyViolations(mutated)
		if len(violations) == 0 {
			t.Errorf("mutation %q must fail the UID-map helper surface invariants", mut.name)
			continue
		}
		joined := strings.Join(violations, "\n")
		if !strings.Contains(joined, mut.wantTripped) {
			t.Errorf("mutation %q must trip the invariant naming %q, got violations: %v", mut.name, mut.wantTripped, violations)
		}
	}
}

// TestSELinuxPolicyNewgidmapDomainTransition verifies the P5-S2 GID-map
// helper domain: the exec type and the domain exist, the transition is the
// ONLY path in (from the rootlesskit child over the newgidmap entry type),
// the source-side exec set matches the proven newuidmap shape, the entry
// rule carries the transition-required entrypoint plus the loader access,
// the fcontext rule labels exactly /usr/bin/newgidmap, and the manager may
// not exec newgidmap.
func TestSELinuxPolicyNewgidmapDomainTransition(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	fc := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.fc")
	for _, want := range []string{
		"type docker_helper_newgidmap_exec_t, file_type;",
		"type docker_helper_newgidmap_t, domain;",
		"role system_r types docker_helper_newgidmap_t;",
		"type_transition docker_helper_rootlesskit_t docker_helper_newgidmap_exec_t:process docker_helper_newgidmap_t;",
		"allow docker_helper_rootlesskit_t docker_helper_newgidmap_t:process { transition };",
		"allow docker_helper_rootlesskit_t docker_helper_newgidmap_exec_t:file { execute read open getattr };",
		"allow docker_helper_newgidmap_t docker_helper_newgidmap_exec_t:file { entrypoint read open execute getattr map };",
	} {
		if !strings.Contains(policy, want) {
			t.Errorf("SELinux policy must contain exactly this rule: %s", want)
		}
	}
	if !strings.Contains(fc, "/usr/bin/newgidmap                  --  system_u:object_r:docker_helper_newgidmap_exec_t:s0") {
		t.Error("file contexts must label /usr/bin/newgidmap with the dedicated exec type")
	}
	// The transition into the GID-map helper domain is the ONLY path in.
	_, transitions := parseSELinuxRules(policy)
	newgidTransitions := 0
	for _, tr := range transitions {
		if tr.dest != "docker_helper_newgidmap_t" {
			continue
		}
		newgidTransitions++
		if tr.source != "docker_helper_rootlesskit_t" || tr.entry != "docker_helper_newgidmap_exec_t" || tr.class != "process" {
			t.Errorf("the only transition into the GID-map helper domain is the rootlesskit child's exec of its entry type, got: type_transition %s %s:%s %s", tr.source, tr.entry, tr.class, tr.dest)
		}
	}
	if newgidTransitions != 1 {
		t.Errorf("exactly one transition may enter the GID-map helper domain, found %d", newgidTransitions)
	}
	// The manager must not gain the right to execute newgidmap.
	if strings.Contains(policy, "allow docker_helper_builder_t docker_helper_newgidmap_exec_t") {
		t.Error("the manager domain must not be able to execute newgidmap")
	}
	// No bin_t execution grants for any builder-family domain.
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		for _, subject := range []string{"docker_helper_builder_t", "docker_helper_rootlesskit_t", "docker_helper_newuidmap_t", "docker_helper_newgidmap_t", "docker_helper_slirp4netns_t"} {
			target := allowTargetToken(trimmed, "allow "+subject+" ")
			if target == "bin_t" {
				t.Errorf("no bin_t grant for %s: %s", subject, trimmed)
			}
		}
	}
}

// newgidmapDomainSurface is the EXACT allow-rule surface of the GID-map
// helper domain: the entry/loader rule plus the six live-AVC-evidenced
// runtime grants (the inherited-stdio fifo write, the /proc
// target-directory read-open-getattr-search, the gid_map file write-open,
// the getpwuid passwd read-open, the in-namespace sys_admin cap_userns
// bit — the R5 gid_map write's capability boundary — and the
// out-of-namespace setgid capability bit — the 4C-1 run's next boundary).
// The domain holds NO other capability surface: no userdb fallback, no
// passwd getattr, no file read/append, no setuid, no capability2 (the
// privilege model otherwise stays the distro's chkstat-applied cap_setgid
// file capability). Any additional or widened rule is a policy regression.
var newgidmapDomainSurface = []string{
	"allow docker_helper_newgidmap_t docker_helper_newgidmap_exec_t:file { entrypoint read open execute getattr map };",
	"allow docker_helper_newgidmap_t docker_helper_rootlesskit_t:fifo_file { write };",
	"allow docker_helper_newgidmap_t docker_helper_rootlesskit_t:dir { read open getattr search };",
	"allow docker_helper_newgidmap_t docker_helper_rootlesskit_t:file { write open };",
	"allow docker_helper_newgidmap_t passwd_file_t:file { read open getattr };",
	"allow docker_helper_newgidmap_t self:cap_userns sys_admin;",
	"allow docker_helper_newgidmap_t self:capability setgid;",
}

// newgidmapDomainPolicyViolations scans the module's parsed rules against
// the GID-map helper-domain invariants and returns one human-readable
// violation per broken rule, empty when none:
//   - the domain's allow-rule surface is EXACTLY newgidmapDomainSurface
//     (source-scoped, full-line equality, so widened permission sets and
//     extra grants both violate);
//   - the domain's only self-targeted grants are the evidenced
//     self:cap_userns sys_admin bit and the self:capability setgid bit
//     (any other self-targeted rule — setuid, a widened set, capability2,
//     or another cap_userns shape — violates);
//   - the domain's only runtime grants toward docker_helper_rootlesskit_t
//     are the inherited-stdio fifo { write }, the /proc target-dir
//     { read open getattr search }, and the gid_map file { write open }
//     rules; any other shape toward the child (the file read/append/
//     getattr/setattr surfaces) and ANY process-class grant (the mem
//     file's kernel PTRACE_MODE_ATTACH check maps to process:ptrace —
//     signal/ptrace alike) violate; every other target type except the
//     passwd lookup file (the passwd_file_t:file { read open } rule is
//     the one evidenced grant) is a violation (daemon/Docker/workspace/
//     state surfaces by construction);
//   - the ONLY transition into the domain is the rootlesskit child's exec
//     of the newgidmap entry type (duplicates, manager-side or daemon-side
//     entries violate), and the manager holds no exec grant for the
//     newgidmap entry type.
func newgidmapDomainPolicyViolations(policy string) []string {
	var violations []string
	seen := 0
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "allow docker_helper_newgidmap_t ") {
			seen++
			matched := false
			for _, want := range newgidmapDomainSurface {
				if trimmed == want {
					matched = true
					break
				}
			}
			if !matched {
				violations = append(violations, fmt.Sprintf("the GID-map helper domain's surface is exact; unexpected rule: %s", trimmed))
			}
			if strings.HasPrefix(trimmed, "allow docker_helper_newgidmap_t self:") {
				if trimmed != "allow docker_helper_newgidmap_t self:cap_userns sys_admin;" &&
					trimmed != "allow docker_helper_newgidmap_t self:capability setgid;" {
					violations = append(violations, fmt.Sprintf("the GID-map helper domain's only self-targeted grants are the evidenced cap_userns sys_admin bit and the capability setgid bit (no setuid, no widened sets, no capability2): %s", trimmed))
				}
			}
			if target, class, ok := strings.Cut(strings.TrimPrefix(trimmed, "allow docker_helper_newgidmap_t "), ":"); ok {
				class = strings.Fields(class)[0]
				switch target {
				case "docker_helper_newgidmap_exec_t", "self", "docker_helper_rootlesskit_t", "passwd_file_t":
				default:
					violations = append(violations, fmt.Sprintf("the GID-map helper domain must not receive a grant toward %s (unexpected target type): %s", target, trimmed))
				}
				if target == "docker_helper_rootlesskit_t" {
					if class == "process" {
						violations = append(violations, fmt.Sprintf("the GID-map helper domain must hold no process-class grant toward the rootlesskit child domain (the mem file's ptrace barrier stays closed): %s", trimmed))
					} else if trimmed != "allow docker_helper_newgidmap_t docker_helper_rootlesskit_t:fifo_file { write };" &&
						trimmed != "allow docker_helper_newgidmap_t docker_helper_rootlesskit_t:dir { read open getattr search };" &&
						trimmed != "allow docker_helper_newgidmap_t docker_helper_rootlesskit_t:file { write open };" {
						violations = append(violations, fmt.Sprintf("the GID-map helper domain's rootlesskit-child surface is exactly the inherited-stdio fifo { write }, the /proc target-dir { read open getattr search }, and the gid_map file { write open } (the file read/append/getattr/setattr surfaces stay ungranted): %s", trimmed))
					}
				}
			}
		}
		// The manager may not execute the GID-map helper binary (the entry
		// transition is child-domain-only; the daemon's own exec of the
		// shared binary never touches this entry type).
		if strings.HasPrefix(trimmed, "allow docker_helper_builder_t docker_helper_newgidmap_exec_t") {
			violations = append(violations, fmt.Sprintf("the manager domain must not be able to execute newgidmap: %s", trimmed))
		}
	}
	if seen != len(newgidmapDomainSurface) {
		violations = append(violations, fmt.Sprintf("the GID-map helper domain's surface must carry exactly %d allow rule, found %d", len(newgidmapDomainSurface), seen))
	}
	_, transitions := parseSELinuxRules(policy)
	for _, tr := range transitions {
		if tr.dest != "docker_helper_newgidmap_t" {
			continue
		}
		if tr.source != "docker_helper_rootlesskit_t" || tr.entry != "docker_helper_newgidmap_exec_t" || tr.class != "process" {
			violations = append(violations, fmt.Sprintf("the only transition into the GID-map helper domain is the rootlesskit child's exec of its entry type, got: type_transition %s %s:%s %s", tr.source, tr.entry, tr.class, tr.dest))
		}
	}
	newgidTransitions := 0
	for _, tr := range transitions {
		if tr.dest == "docker_helper_newgidmap_t" {
			newgidTransitions++
		}
	}
	if newgidTransitions != 1 {
		violations = append(violations, fmt.Sprintf("exactly one transition may enter the GID-map helper domain, found %d", newgidTransitions))
	}
	return violations
}

// TestSELinuxPolicyNewgidmapDomainSurface verifies the GID-map helper
// domain's runtime surface is EXACTLY the entry rule plus the five
// evidenced runtime grants (the inherited-stdio fifo write, the /proc
// target-dir read-open-getattr-search, the gid_map file write-open, the
// getpwuid passwd read-open, and the in-namespace sys_admin cap_userns
// bit) and nothing else — no userdb fallback, no passwd getattr, no file
// read/append, no plain capability/capability2 rule. Mutation tests
// prove each guard fires: extra entry paths (a manager-side transition, a
// duplicate transition, a manager exec grant), the passwd read/open
// regressions, the passwd grant's removal and its getattr extension, the
// userdb fallback shapes (the systemd-var-run dir search and the self
// unix dgram socket), the dir read/open/getattr/search regressions and
// the dir grant's removal, the dir surface widening, the gid_map file
// grant's narrowing (each perm dropped), removal and widening, the fifo
// widening/removal, forbidden surfaces (builder state, daemon runtime,
// Docker socket, workspace), widened entry sets, process ptrace/signal
// toward the child, and any self-targeted grant beyond the two evidenced
// bits (a setuid capability, a widened setgid set, an extra capability
// bit, a widened/extra cap_userns shape, a duplicate identical rule, a
// capability2 grant) must trip the invariants.
func TestSELinuxPolicyNewgidmapDomainSurface(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	if violations := newgidmapDomainPolicyViolations(policy); len(violations) > 0 {
		t.Errorf("the committed policy violates the GID-map helper surface invariants: %v", violations)
	}
	for _, want := range newgidmapDomainSurface {
		if !strings.Contains(policy, want) {
			t.Errorf("SELinux policy must contain exactly this rule: %s", want)
		}
	}
	for _, mut := range []struct {
		name        string
		rule        string
		removeRule  string
		wantTripped string
	}{
		{"manager-side transition into the domain", "type_transition docker_helper_builder_t docker_helper_newgidmap_exec_t:process docker_helper_newgidmap_t;", "", "the only transition into the GID-map helper domain"},
		{"duplicate identical transition", "type_transition docker_helper_rootlesskit_t docker_helper_newgidmap_exec_t:process docker_helper_newgidmap_t;", "", "exactly one transition may enter the GID-map helper domain"},
		{"manager exec of the helper binary", "allow docker_helper_builder_t docker_helper_newgidmap_exec_t:file { execute read open };", "", "the manager domain must not be able to execute newgidmap"},
		{"widened entry rule", "allow docker_helper_newgidmap_t docker_helper_newgidmap_exec_t:file { entrypoint read open execute getattr map append };", "", "unexpected rule"},
		{"regressed entry map permission", "allow docker_helper_newgidmap_t docker_helper_newgidmap_exec_t:file { entrypoint read open execute getattr };", "", "unexpected rule"},
		{"widened fifo grant (getattr added)", "allow docker_helper_newgidmap_t docker_helper_rootlesskit_t:fifo_file { write getattr };", "", "rootlesskit-child surface is exactly"},
		{"widened fifo grant (append added)", "allow docker_helper_newgidmap_t docker_helper_rootlesskit_t:fifo_file { write append };", "", "rootlesskit-child surface is exactly"},
		{"removed fifo grant", "", "allow docker_helper_newgidmap_t docker_helper_rootlesskit_t:fifo_file { write };\n", "must carry exactly 7 allow rule"},
		{"regressed proc-dir read grant", "allow docker_helper_newgidmap_t docker_helper_rootlesskit_t:dir { open getattr search };", "", "rootlesskit-child surface is exactly"},
		{"regressed proc-dir open grant", "allow docker_helper_newgidmap_t docker_helper_rootlesskit_t:dir { read getattr search };", "", "rootlesskit-child surface is exactly"},
		{"regressed proc-dir getattr grant", "allow docker_helper_newgidmap_t docker_helper_rootlesskit_t:dir { read open search };", "", "rootlesskit-child surface is exactly"},
		{"regressed proc-dir search grant", "allow docker_helper_newgidmap_t docker_helper_rootlesskit_t:dir { read open getattr };", "", "rootlesskit-child surface is exactly"},
		{"removed proc-dir grant", "", "allow docker_helper_newgidmap_t docker_helper_rootlesskit_t:dir { read open getattr search };\n", "must carry exactly 7 allow rule"},
		{"widened proc-dir grant", "allow docker_helper_newgidmap_t docker_helper_rootlesskit_t:dir { read open getattr search write };", "", "rootlesskit-child surface is exactly"},
		{"regressed gid_map file grant (open dropped)", "allow docker_helper_newgidmap_t docker_helper_rootlesskit_t:file { write };", "", "rootlesskit-child surface is exactly"},
		{"regressed gid_map file grant (write dropped)", "allow docker_helper_newgidmap_t docker_helper_rootlesskit_t:file { open };", "", "rootlesskit-child surface is exactly"},
		{"removed gid_map file grant", "", "allow docker_helper_newgidmap_t docker_helper_rootlesskit_t:file { write open };\n", "must carry exactly 7 allow rule"},
		{"widened gid_map file grant (append added)", "allow docker_helper_newgidmap_t docker_helper_rootlesskit_t:file { write open append };", "", "rootlesskit-child surface is exactly"},
		{"widened gid_map file grant (getattr added)", "allow docker_helper_newgidmap_t docker_helper_rootlesskit_t:file { write open getattr };", "", "rootlesskit-child surface is exactly"},
		{"process ptrace toward the child domain", "allow docker_helper_newgidmap_t docker_helper_rootlesskit_t:process ptrace;", "", "no process-class grant toward the rootlesskit child domain"},
		{"process signal toward the child domain", "allow docker_helper_newgidmap_t docker_helper_rootlesskit_t:process signal;", "", "no process-class grant toward the rootlesskit child domain"},
		{"regressed passwd read grant", "allow docker_helper_newgidmap_t passwd_file_t:file { read };", "", "unexpected rule"},
		{"regressed passwd open grant", "allow docker_helper_newgidmap_t passwd_file_t:file { open };", "", "unexpected rule"},
		// R7 (runs 38999078250 + 39002831855): the range-lookup stat is
		// now part of the canonical pair shape; a further widening stays
		// forbidden.
		{"widened passwd grant (write added)", "allow docker_helper_newgidmap_t passwd_file_t:file { read open getattr write };", "", "unexpected rule"},
		{"removed passwd grant", "", "allow docker_helper_newgidmap_t passwd_file_t:file { read open getattr };\n", "must carry exactly 7 allow rule"},
		{"userdb fallback dir search", "allow docker_helper_newgidmap_t init_var_run_t:dir { search };", "", "unexpected target type"},
		{"userdb fallback unix_dgram_socket", "allow docker_helper_newgidmap_t self:unix_dgram_socket { create };", "", "only self-targeted grants"},
		{"builder state tree", "allow docker_helper_newgidmap_t docker_helper_builder_state_t:file { write };", "", "unexpected target type"},
		{"daemon runtime tree", "allow docker_helper_newgidmap_t docker_helper_runtime_t:file { read };", "", "unexpected target type"},
		{"Docker socket", "allow docker_helper_newgidmap_t container_var_run_t:sock_file { write };", "", "unexpected target type"},
		{"Session workspace", "allow docker_helper_newgidmap_t docker_helper_workspace_t:file { read };", "", "unexpected target type"},
		{"setuid capability", "allow docker_helper_newgidmap_t self:capability setuid;", "", "only self-targeted grants"},
		{"widened setgid capability set", "allow docker_helper_newgidmap_t self:capability { setgid setuid };", "", "only self-targeted grants"},
		{"extra capability bit", "allow docker_helper_newgidmap_t self:capability dac_override;", "", "only self-targeted grants"},
		{"duplicate setgid capability", "allow docker_helper_newgidmap_t self:capability setgid;", "", "must carry exactly 7 allow rule"},
		{"widened cap_userns grant", "allow docker_helper_newgidmap_t self:cap_userns { sys_admin setuid };", "", "surface is exact"},
		{"extra cap_userns permission", "allow docker_helper_newgidmap_t self:cap_userns setuid;", "", "surface is exact"},
		{"duplicate cap_userns grant", "allow docker_helper_newgidmap_t self:cap_userns sys_admin;", "", "must carry exactly 7 allow rule"},
		{"capability2 grant", "allow docker_helper_newgidmap_t self:capability2 kill;", "", "only self-targeted grants"},
	} {
		var mutated string
		if mut.removeRule != "" {
			mutated = strings.Replace(policy, mut.removeRule, "", 1)
		} else {
			mutated = policy + "\n" + mut.rule
		}
		violations := newgidmapDomainPolicyViolations(mutated)
		if len(violations) == 0 {
			t.Errorf("mutation %q must fail the GID-map helper surface invariants", mut.name)
			continue
		}
		joined := strings.Join(violations, "\n")
		if !strings.Contains(joined, mut.wantTripped) {
			t.Errorf("mutation %q must trip the invariant naming %q, got violations: %v", mut.name, mut.wantTripped, violations)
		}
	}
}

// TestSELinuxPolicyCapUsernsShape verifies the global capability-shape
// invariant: the module carries EXACTLY the canonically enumerated
// cap_userns rule groups — the rootlesskit child domain's evidenced set,
// the two UID/GID-map helpers' evidenced sys_admin bits, the slirp4netns
// helper's evidenced { sys_ptrace sys_admin net_admin } set (the R7
// R4-P3-P4 widening of audit record 568), the R7 buildkitd
// payload's evidenced { sys_admin chown } set, and the R7 P11 buildkitd
// sys_chroot singleton — as: the
// rootlesskit child domain's evidenced
// { sys_admin sys_ptrace sys_chroot net_admin } set (the P5-S1 userns
// re-exec boundary, the 4C-3 nsenter ptrace_may_access boundary, the 4C-4
// mount-namespace reassociation boundary of the composite setns, and the
// 4C-15 tun_set_iff() in-namespace CAP_NET_ADMIN boundary), the UID-map
// helper domain's evidenced sys_admin bit (the uid_map write's in-namespace
// check), and the GID-map helper domain's evidenced sys_admin bit (the
// gid_map write's in-namespace check, the 4C-1 boundary) — with the require
// block declaring exactly { sys_admin sys_ptrace sys_chroot net_admin } on
// cap_userns. EXACTLY TWO plain self:capability rules: the UID-map helper's
// evidenced setuid (the uid_map write's out-of-namespace check) and the
// GID-map helper's evidenced setgid (the gid_map write's out-of-namespace
// check, the 4C-1 boundary). The manager, the launcher, the slirp4netns
// helper, and every other subject hold no cap_userns rules; the rootlesskit
// child keeps exactly one cap_userns rule (no duplicate/parallel rule) and
// a zero plain self:capability surface — plain CAP_SYS_PTRACE, plain
// CAP_SYS_CHROOT, plain CAP_NET_ADMIN, and plain CAP_NET_RAW in particular
// stay closed because the live AVCs name cap_userns, not capability; the
// net_admin bit is the in-namespace network-administration authority the
// 4C-15 live cap_userns boundary proved (materially broader than
// tap-creation — the cross-operation c1-vs-c2 namespace-authority proof
// stays mandatory); newuidmap keeps exactly setuid (no setgid, no
// sys_ptrace, no sys_chroot, no net_admin) and newgidmap keeps exactly
// setgid (no setuid, no sys_ptrace, no sys_chroot, no net_admin); all three
// subjects keep zero self:capability2 surfaces; and the module carries no
// process:ptrace grant and no capability2 grant at all, while the
// rootlesskit child domain stays an mcs_constrained_type member. Mutations
// prove the carve-out is narrow: any capability-class grant for the
// rootlesskit child, a setgid grant for the UID-map helper, a setuid grant
// for the GID-map helper, widened/extra helper capability sets, helper
// capability2 grants, duplicate/parallel rootlesskit cap_userns rules, the
// missing-bit regressions (sys_admin/sys_ptrace/sys_chroot/net_admin), any
// additional cap_userns bit (net_raw/sys_module/sys_boot/sys_time/
// sys_resource/setuid/setgid), a widened require declaration,
// process:ptrace grants, and cap_userns grants for the control-plane
// subjects all trip.
func TestSELinuxPolicyCapUsernsShape(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	// capUsernsShapeViolations returns one violation per line of text that
	// breaks the shape invariant: a cap_userns rule beyond the three
	// evidenced grants, a cap_userns require declaration beyond the three
	// evidenced bits, a plain capability grant that is not one of the two
	// helpers' single evidenced bits (setuid for the UID-map helper, setgid
	// for the GID-map helper; the rootlesskit child keeps zero), any
	// capability2 or process:ptrace grant, and a rootlesskit cap_userns
	// rule count other than exactly one.
	capUsernsShapeViolations := func(text string) []string {
		var violations []string
		rootlesskitCapUsernsRules := 0
		for _, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") {
				continue
			}
			switch {
			case strings.Contains(trimmed, "class cap_userns "):
				if trimmed != "class cap_userns { sys_admin sys_ptrace sys_chroot net_admin chown };" {
					violations = append(violations, fmt.Sprintf("the require block's cap_userns declaration is exactly the evidenced in-namespace bits (the four 4C bits plus the R7 audit-serial-650 chown bit): %s", trimmed))
				}
			case strings.Contains(trimmed, ":cap_userns "):
				switch trimmed {
				case "allow docker_helper_rootlesskit_t self:cap_userns { sys_admin sys_ptrace sys_chroot net_admin };":
					rootlesskitCapUsernsRules++
				case "allow docker_helper_newuidmap_t self:cap_userns sys_admin;",
					"allow docker_helper_newgidmap_t self:cap_userns sys_admin;",
					// The R4-P3-P4 widening: the single helper rule now
					// carries the slirp4netns in-userns net_admin member
					// (audit record 568 of the R4-P3-P3-R1 measurement).
					"allow docker_helper_slirp4netns_t self:cap_userns { sys_ptrace sys_admin net_admin };",
					// R7 (run 38977886885): the payload's own namespace-
					// internal mount authority — the fifth evidenced
					// in-namespace grant (buildkitd's snapshot/local-mount
					// work requires CAP_SYS_ADMIN inside the flow userns);
					// widened by the R7 CAP_CHOWN rung (diag run
					// 39049763739, audit serial 650): the layer-apply
					// fchownat(0,42) ownership fixup.
					"allow docker_helper_buildkitd_t self:cap_userns { sys_admin chown };",
					// R7 P11 (run 41216831649): the mntns_install hardening's
					// own-userns CAP_SYS_CHROOT check — the sixth evidenced
					// in-namespace grant.
					"allow docker_helper_buildkitd_t self:cap_userns sys_chroot;":
				default:
					violations = append(violations, fmt.Sprintf("no cap_userns rule may exist beyond the six evidenced in-namespace grants (rootlesskit { sys_admin sys_ptrace sys_chroot net_admin }, newuidmap sys_admin, newgidmap sys_admin, slirp4netns { sys_ptrace sys_admin net_admin }, the R7 buildkitd { sys_admin chown }, and the R7 P11 buildkitd sys_chroot singleton; the manager, the launcher, and other subjects get none): %s", trimmed))
				}
			case strings.Contains(trimmed, ":capability ") && strings.Contains(trimmed, "docker_helper_rootlesskit_t"):
				violations = append(violations, fmt.Sprintf("the rootlesskit child domain must keep zero plain self:capability surfaces (no plain sys_ptrace/sys_chroot: the live AVCs name cap_userns): %s", trimmed))
			case strings.Contains(trimmed, ":capability ") && strings.Contains(trimmed, "docker_helper_newgidmap_t") && trimmed != "allow docker_helper_newgidmap_t self:capability setgid;":
				violations = append(violations, fmt.Sprintf("the GID-map helper's only plain capability grant is the evidenced setgid bit (no setuid, no sys_ptrace, no sys_chroot, no widened sets): %s", trimmed))
			case strings.Contains(trimmed, ":capability ") && strings.Contains(trimmed, "docker_helper_newuidmap_t") && trimmed != "allow docker_helper_newuidmap_t self:capability setuid;":
				violations = append(violations, fmt.Sprintf("the UID-map helper's only plain capability grant is the evidenced setuid bit (no setgid, no sys_ptrace, no sys_chroot, no widened sets): %s", trimmed))
			case strings.Contains(trimmed, ":capability2 ") && strings.HasPrefix(trimmed, "allow "):
				violations = append(violations, fmt.Sprintf("no capability2 grant may exist (the capability2 surface stays unchanged): %s", trimmed))
			case strings.Contains(trimmed, ":process ") && strings.Contains(trimmed, "ptrace"):
				violations = append(violations, fmt.Sprintf("no process:ptrace grant may exist: %s", trimmed))
			}
		}
		if rootlesskitCapUsernsRules != 1 {
			violations = append(violations, fmt.Sprintf("the rootlesskit child domain must hold exactly one cap_userns rule — the evidenced { sys_admin sys_ptrace sys_chroot net_admin } set — found %d", rootlesskitCapUsernsRules))
		}
		return violations
	}
	if violations := capUsernsShapeViolations(policy); len(violations) > 0 {
		t.Errorf("the committed policy violates the cap_userns/capability shape invariants: %v", violations)
	}
	for _, rule := range []string{
		"class cap_userns { sys_admin sys_ptrace sys_chroot net_admin chown };",
		"allow docker_helper_rootlesskit_t self:cap_userns { sys_admin sys_ptrace sys_chroot net_admin };",
		"allow docker_helper_newuidmap_t self:cap_userns sys_admin;",
		"allow docker_helper_newgidmap_t self:cap_userns sys_admin;",
		"allow docker_helper_buildkitd_t self:cap_userns { sys_admin chown };",
		"allow docker_helper_newuidmap_t self:capability setuid;",
		"allow docker_helper_newgidmap_t self:capability setgid;",
		"typeattribute docker_helper_rootlesskit_t mcs_constrained_type;",
	} {
		if !strings.Contains(policy, rule) {
			t.Errorf("the evidenced capability grant must be present: %q", rule)
		}
	}
	for _, mut := range []struct {
		name string
		rule string
	}{
		{"setuid capability for the rootlesskit child", "allow docker_helper_rootlesskit_t self:capability setuid;"},
		{"plain sys_admin capability for the rootlesskit child", "allow docker_helper_rootlesskit_t self:capability sys_admin;"},
		{"plain sys_ptrace capability for the rootlesskit child", "allow docker_helper_rootlesskit_t self:capability sys_ptrace;"},
		{"plain sys_chroot capability for the rootlesskit child", "allow docker_helper_rootlesskit_t self:capability sys_chroot;"},
		{"plain capability net_admin for the rootlesskit child", "allow docker_helper_rootlesskit_t self:capability net_admin;"},
		{"plain capability net_raw for the rootlesskit child", "allow docker_helper_rootlesskit_t self:capability net_raw;"},
		{"widened rootlesskit cap_userns +net_raw", "allow docker_helper_rootlesskit_t self:cap_userns { sys_admin sys_ptrace sys_chroot net_admin net_raw };"},
		{"widened rootlesskit cap_userns +sys_module", "allow docker_helper_rootlesskit_t self:cap_userns { sys_admin sys_ptrace sys_chroot net_admin sys_module };"},
		{"widened rootlesskit cap_userns +sys_boot", "allow docker_helper_rootlesskit_t self:cap_userns { sys_admin sys_ptrace sys_chroot net_admin sys_boot };"},
		{"widened rootlesskit cap_userns +sys_time", "allow docker_helper_rootlesskit_t self:cap_userns { sys_admin sys_ptrace sys_chroot net_admin sys_time };"},
		{"widened rootlesskit cap_userns +sys_resource", "allow docker_helper_rootlesskit_t self:cap_userns { sys_admin sys_ptrace sys_chroot net_admin sys_resource };"},
		{"widened rootlesskit cap_userns +setuid", "allow docker_helper_rootlesskit_t self:cap_userns { sys_admin sys_ptrace sys_chroot net_admin setuid };"},
		{"widened rootlesskit cap_userns +setgid", "allow docker_helper_rootlesskit_t self:cap_userns { sys_admin sys_ptrace sys_chroot net_admin setgid };"},
		{"duplicate rootlesskit cap_userns rule", "allow docker_helper_rootlesskit_t self:cap_userns { sys_admin sys_ptrace sys_chroot net_admin };"},
		{"parallel rootlesskit cap_userns net_admin rule", "allow docker_helper_rootlesskit_t self:cap_userns net_admin;"},
		{"parallel rootlesskit cap_userns rule", "allow docker_helper_rootlesskit_t self:cap_userns sys_chroot;"},
		{"net_admin cap_userns for the UID-map helper", "allow docker_helper_newuidmap_t self:cap_userns net_admin;"},
		{"net_admin cap_userns for the GID-map helper", "allow docker_helper_newgidmap_t self:cap_userns net_admin;"},
		{"net_admin cap_userns for the manager", "allow docker_helper_builder_t self:cap_userns net_admin;"},
		{"net_admin cap_userns for the launcher", "allow docker_helper_builder_launcher_t self:cap_userns net_admin;"},
		{"net_admin cap_userns for slirp4netns", "allow docker_helper_slirp4netns_t self:cap_userns net_admin;"},
		{"sys_chroot cap_userns for the UID-map helper", "allow docker_helper_newuidmap_t self:cap_userns sys_chroot;"},
		{"sys_chroot cap_userns for the GID-map helper", "allow docker_helper_newgidmap_t self:cap_userns sys_chroot;"},
		{"sys_ptrace cap_userns for the UID-map helper", "allow docker_helper_newuidmap_t self:cap_userns sys_ptrace;"},
		{"sys_ptrace cap_userns for the GID-map helper", "allow docker_helper_newgidmap_t self:cap_userns sys_ptrace;"},
		{"sys_chroot cap_userns for the manager", "allow docker_helper_builder_t self:cap_userns sys_chroot;"},
		{"sys_chroot cap_userns for the launcher", "allow docker_helper_builder_launcher_t self:cap_userns sys_chroot;"},
		{"sys_chroot cap_userns for slirp4netns", "allow docker_helper_slirp4netns_t self:cap_userns sys_chroot;"},
		{"sys_ptrace cap_userns for the manager", "allow docker_helper_builder_t self:cap_userns sys_ptrace;"},
		{"sys_ptrace cap_userns for the launcher", "allow docker_helper_builder_launcher_t self:cap_userns sys_ptrace;"},
		{"setgid capability for the UID-map helper", "allow docker_helper_newuidmap_t self:capability setgid;"},
		{"widened UID-map helper capability set", "allow docker_helper_newuidmap_t self:capability { setuid setgid };"},
		{"additional UID-map helper capability bit", "allow docker_helper_newuidmap_t self:capability dac_override;"},
		{"setuid capability for the GID-map helper", "allow docker_helper_newgidmap_t self:capability setuid;"},
		{"widened GID-map helper capability set", "allow docker_helper_newgidmap_t self:capability { setgid setuid };"},
		{"process ptrace grant", "allow docker_helper_newuidmap_t docker_helper_rootlesskit_t:process ptrace;"},
		{"widened cap_userns require declaration", "class cap_userns { sys_admin sys_ptrace sys_chroot net_admin net_raw };"},
		{"capability2 for the UID-map helper", "allow docker_helper_newuidmap_t self:capability2 kill;"},
		{"capability2 for the GID-map helper", "allow docker_helper_newgidmap_t self:capability2 kill;"},
		{"cap_userns for the manager", "allow docker_helper_builder_t self:cap_userns sys_admin;"},
		{"cap_userns for the launcher", "allow docker_helper_builder_launcher_t self:cap_userns sys_admin;"},
		{"cap_userns for slirp4netns", "allow docker_helper_slirp4netns_t self:cap_userns sys_admin;"},
		{"cap_userns chown for the manager", "allow docker_helper_builder_t self:cap_userns chown;"},
		{"cap_userns chown for the launcher", "allow docker_helper_builder_launcher_t self:cap_userns chown;"},
		{"cap_userns chown ride-along for the rootlesskit child", "allow docker_helper_rootlesskit_t self:cap_userns { sys_admin sys_ptrace sys_chroot net_admin chown };"},
		{"cap_userns chown ride-along for slirp4netns", "allow docker_helper_slirp4netns_t self:cap_userns { sys_ptrace sys_admin chown };"},
		{"parallel buildkitd cap_userns chown rule", "allow docker_helper_buildkitd_t self:cap_userns chown;"},
		{"parallel buildkitd cap_userns sys_admin rule", "allow docker_helper_buildkitd_t self:cap_userns sys_admin;"},
		{"widened cap_userns require declaration +net_raw (the chown bit must not ride with an unproven bit)", "class cap_userns { sys_admin sys_ptrace sys_chroot net_admin chown net_raw };"},
	} {
		if violations := capUsernsShapeViolations(policy + "\n" + mut.rule); len(violations) == 0 {
			t.Errorf("mutation %q must fail the cap_userns/capability shape invariant", mut.name)
		}
	}
	// The missing-bit regressions (the pre-4C-4/pre-4C-5 shapes and the
	// pre-4C-15 shape) must fail the shape invariant: no shortened set is
	// the evidenced four-bit grant.
	for _, regressed := range []struct {
		name    string
		oldRule string
	}{
		{"missing sys_admin", "allow docker_helper_rootlesskit_t self:cap_userns { sys_ptrace sys_chroot net_admin };"},
		{"missing sys_ptrace", "allow docker_helper_rootlesskit_t self:cap_userns { sys_admin sys_chroot net_admin };"},
		{"missing sys_chroot", "allow docker_helper_rootlesskit_t self:cap_userns { sys_admin sys_ptrace net_admin };"},
		{"missing net_admin (the pre-4C-15 shape must trip again)", "allow docker_helper_rootlesskit_t self:cap_userns { sys_admin sys_ptrace sys_chroot };"},
	} {
		mutated := strings.Replace(policy,
			"allow docker_helper_rootlesskit_t self:cap_userns { sys_admin sys_ptrace sys_chroot net_admin };",
			regressed.oldRule, 1)
		if violations := capUsernsShapeViolations(mutated); len(violations) == 0 {
			t.Errorf("the %q rootlesskit cap_userns shape must fail the shape invariant", regressed.name)
		}
	}
	// The R7 CAP_CHOWN rung's missing-bit regressions (the pre-serial-650
	// sys_admin-only shape and the chown-only shape) must fail the shape
	// invariant: no shortened set is the evidenced buildkitd grant.
	for _, regressed := range []struct {
		name    string
		oldRule string
	}{
		{"missing chown (the pre-serial-650 shape must trip again)", "allow docker_helper_buildkitd_t self:cap_userns { sys_admin };"},
		{"missing sys_admin (chown-only shape)", "allow docker_helper_buildkitd_t self:cap_userns { chown };"},
	} {
		mutated := strings.Replace(policy,
			"allow docker_helper_buildkitd_t self:cap_userns { sys_admin chown };",
			regressed.oldRule, 1)
		if violations := capUsernsShapeViolations(mutated); len(violations) == 0 {
			t.Errorf("the %q buildkitd cap_userns shape must fail the shape invariant", regressed.name)
		}
	}
}

// TestSELinuxPolicyRootlesskitUsernsCreate verifies the P5-S2 userns grant:
// exactly one self:user_namespace create rule exists, it belongs to the
// rootlesskit child domain only (never the manager or the daemon), and no
// rule in the module grants the rootlesskit child domain any unproven
// capability set (cap_userns, self:capability) beyond the previously
// established builder-domain capability surface.
func TestSELinuxPolicyRootlesskitUsernsCreate(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	want := "allow docker_helper_rootlesskit_t self:user_namespace create;"
	if !strings.Contains(policy, want) {
		t.Errorf("the rootlesskit child domain must have exactly the evidenced userns grant: %q", want)
	}
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.Contains(trimmed, ":user_namespace ") && trimmed != want {
			t.Errorf("unexpected additional user_namespace rule: %s", trimmed)
		}
		if strings.Contains(trimmed, ":capability ") && strings.Contains(trimmed, "docker_helper_rootlesskit_t") {
			t.Errorf("the rootlesskit child domain must have no capability grant: %s", trimmed)
		}
		if strings.Contains(trimmed, ":capability2 ") && strings.Contains(trimmed, "docker_helper_rootlesskit_t") {
			t.Errorf("the rootlesskit child domain must have no capability2 grant: %s", trimmed)
		}
	}
	if strings.Contains(policy, "allow docker_helper_builder_t self:user_namespace") {
		t.Error("the manager domain must not gain user_namespace rights")
	}
}

// TestSELinuxPolicyRootlesskitRootMounton owns the exact surface of the
// 4C-39 root mount-propagation grant: docker_helper_rootlesskit_t ->
// root_t:dir { mounton }. The grant exists because the rootlesskit
// child's mount-namespace setup issues mount("none", "/", ...) — the
// "share mount point: /" step — and the canonical 4C-38 run's primary
// boundary was exactly this check (denied 0x10000, result=-13, 39µs
// before the holder's exit(1), rootlesskit's "failed to share mount
// point: /: permission denied"). The surface is exact: one rule, one
// permission. Since R7 P14 the root_t:dir mounton authority has exactly
// TWO owners (this rule and the buildkitd container-init rung, both the
// bare single-permission shape); relabelto is the 4C-38 DECODER MISREAD of the same
// record's 0x10000 mask (dir:relabelto is 0x100, dir:mounton is
// 0x10000 — see TestSELinuxPermissionNumericValues) and must never
// become policy; no other domain and no widened set may receive root_t
// authority from this module, and the two evidenced owners are pinned by
// TestSELinuxPolicyBuildkitdRootMountonAuthority.
func TestSELinuxPolicyRootlesskitRootMounton(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	for _, want := range []string{
		"type root_t;",
		"allow docker_helper_rootlesskit_t root_t:dir mounton;",
	} {
		if !strings.Contains(policy, want) {
			t.Errorf("the rootlesskit child domain's root mount-propagation surface must be exact: %q", want)
		}
	}
	pinnedRootMounton := "allow docker_helper_rootlesskit_t root_t:dir mounton;"
	countExact := func(text, rule string) int {
		n := 0
		for _, line := range strings.Split(text, "\n") {
			if strings.TrimSpace(line) == rule {
				n++
			}
		}
		return n
	}
	// rootMountonViolations returns one violation per line of module text
	// that breaks the grant's invariants: exactly one allow rule may name
	// docker_helper_rootlesskit_t -> root_t, in the exact bare-mounton
	// dir shape (no brace form, no split rules, no duplicates); no other
	// permission (relabelto first) and no other class may ride the
	// rootlesskit_t -> root_t pair; no other subject may receive root_t
	// authority from this module; and the flow child's dir-mounton
	// authority is granted on exactly THREE targets — root_t (this rule,
	// 4C-39), tmp_t (the copy-up bind-mount target, owned by
	// TestSELinuxPolicyRootlesskitTmpDirWrite since 4C-43) and etc_t (the
	// tmpfs-mount target, owned by TestSELinuxPolicyRootlesskitEtcMounton
	// since 4C-44) — any other target stays ungranted.
	rootMountonViolations := func(text string) []string {
		var violations []string
		count := 0
		for _, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") {
				continue
			}
			switch {
			case strings.HasPrefix(trimmed, "allow docker_helper_rootlesskit_t root_t:"):
				count++
				if trimmed != pinnedRootMounton {
					violations = append(violations, "the root mount-propagation grant must be the exact bare-mounton dir shape (no brace form, no split rules, no second permission — relabelto is the 4C-38 decoder misread and must never become policy): "+trimmed)
				}
			case strings.HasPrefix(trimmed, "allow ") && strings.Contains(trimmed, " root_t:"):
				// P14: root_t authority has exactly TWO owners — the
				// 4C-39 rootlesskit parent precedent and the buildkitd
				// container-init propagation rung — both the exact bare
				// single-permission mounton shape; any other root_t rule
				// (any other subject, any widened set) violates.
				if trimmed != "allow docker_helper_buildkitd_t root_t:dir mounton;" {
					violations = append(violations, "root_t authority has exactly two owners (the 4C-39 rootlesskit precedent and the R7 P14 buildkitd container-init rung, both bare mounton singletons): "+trimmed)
				}
			case strings.HasPrefix(trimmed, "allow docker_helper_rootlesskit_t ") &&
				strings.Contains(trimmed, ":dir ") && strings.Contains(trimmed, "mounton") &&
				!strings.Contains(trimmed, " tmp_t:") && !strings.Contains(trimmed, " etc_t:") &&
				!strings.Contains(trimmed, " tmpfs_t:") && !strings.Contains(trimmed, " cgroup_t:") &&
				!strings.Contains(trimmed, " sysfs_t:"):
				violations = append(violations, "the flow child's dir mounton authority is granted only on root_t (4C-39), tmp_t (the copy-up owner), etc_t (the tmpfs-mount owner), tmpfs_t (the 4C-47 move-mount owner), cgroup_t (the 4C-49 cgroup-preservation move owner) and sysfs_t (the R7 evidenced /sys projection mount, run 38944346311) — any other target is ungranted: "+trimmed)
			}
		}
		if count == 0 {
			violations = append(violations, "the root mount-propagation grant (rootlesskit_t -> root_t:dir mounton) is missing")
		} else if count > 1 {
			violations = append(violations, fmt.Sprintf("exactly one root_t grant may exist for the rootlesskit child domain, found %d", count))
		}
		return violations
	}
	if violations := rootMountonViolations(policy); len(violations) > 0 {
		t.Errorf("the committed policy violates the root mount-propagation invariants: %v", violations)
	}
	// The replacement regressions: each replacement must APPLY (the
	// pinned rule's count changes) and must actually trip the
	// invariants — the owner pins the effective surface, so any other
	// shape fails it.
	for _, regressed := range []struct {
		name string
		rule string
	}{
		{"missing whole rule", ""},
		{"missing mounton (relabelto-only shape — the 4C-38 decoder misread)", "allow docker_helper_rootlesskit_t root_t:dir relabelto;"},
		{"relabelto instead of mounton", "allow docker_helper_rootlesskit_t root_t:dir relabelto;"},
		{"mounton + relabelto brace set", "allow docker_helper_rootlesskit_t root_t:dir { mounton relabelto };"},
		{"duplicate identical rule", pinnedRootMounton + "\n" + pinnedRootMounton},
		{"parallel mounton rule (brace form)", pinnedRootMounton + "\nallow docker_helper_rootlesskit_t root_t:dir { mounton };"},
		{"equivalent brace-single-perm shape", "allow docker_helper_rootlesskit_t root_t:dir { mounton };"},
		{"wrong target type", "allow docker_helper_rootlesskit_t var_t:dir mounton;"},
	} {
		mutated := strings.Replace(policy, pinnedRootMounton, regressed.rule, 1)
		applied := func() bool {
			if regressed.rule == "" {
				return countExact(mutated, pinnedRootMounton) == 0
			}
			return strings.Contains(mutated, regressed.rule)
		}
		if !applied() {
			t.Errorf("the root-mounton regression %q was not applied", regressed.name)
			continue
		}
		if len(rootMountonViolations(mutated)) == 0 {
			t.Errorf("the root-mounton regression %q must fail the root mount-propagation invariants", regressed.name)
		}
	}
	// The widening sweep: { mounton <X> } for every other dir permission
	// — relabelto first — must fail the invariants in every case.
	for _, extra := range []string{
		"relabelto", "setattr", "write", "create", "search", "add_name",
		"remove_name", "rmdir", "reparent", "getattr", "open", "read",
		"ioctl", "lock", "link", "unlink", "rename", "map",
		"execmod", "audit_access",
	} {
		mutated := strings.Replace(policy, pinnedRootMounton,
			fmt.Sprintf("allow docker_helper_rootlesskit_t root_t:dir { mounton %s };", extra), 1)
		if countExact(mutated, pinnedRootMounton) == 1 {
			t.Errorf("the root-mounton widening +%s was not applied", extra)
			continue
		}
		if len(rootMountonViolations(mutated)) == 0 {
			t.Errorf("the root-mounton widening +%s must fail the root mount-propagation invariants", extra)
		}
	}
	// The subject regressions: no other domain may gain root_t authority
	// (the manager/launcher/helper shapes, the misread's relabelto
	// included), appended beside the real grant.
	for _, mut := range []struct {
		name string
		rule string
	}{
		{"root mounton for the manager", "allow docker_helper_builder_t root_t:dir mounton;"},
		{"root mounton for the launcher", "allow docker_helper_builder_launcher_t root_t:dir mounton;"},
		{"root mounton for the network helper", "allow docker_helper_slirp4netns_t root_t:dir mounton;"},
		{"root relabelto for the manager (the misdecode widened)", "allow docker_helper_builder_t root_t:dir relabelto;"},
		{"root relabelto for the network helper", "allow docker_helper_slirp4netns_t root_t:dir relabelto;"},
	} {
		if len(rootMountonViolations(policy+"\n"+mut.rule)) == 0 {
			t.Errorf("mutation %q must trip the root mount-propagation invariants", mut.name)
		}
	}
}

// TestSELinuxPolicyRootlesskitTmpDirWrite owns the exact surface of the
// tmp copy-up grant as widened by 4C-43: docker_helper_rootlesskit_t ->
// tmp_t:dir { write add_name create mounton }. The grant exists because
// the rootlesskit child's copy-up path on /tmp — the MkdirTemp mkdir(2)
// and the bind mount onto the created temp dir — is mediated by exactly
// these four dir permissions, each from its own live enforcing boundary:
// write was the canonical 4C-39 run's (37101080574) causal boundary
// (denied 0x4), add_name the canonical 4C-40 run's (37104707444) —
// denied 0x4000000 inside the SAME sys_mkdirat window, create the
// canonical 4C-41 run's (37107847258) — denied 0x8 in the same window
// with the target type LIVE-PROVEN as tmp_t (mkdirat then returned 0x0 —
// the ROOTLESSKIT-BIND0-CREATE milestone, the residue's real SID
// confirmed), mounton the canonical 4C-42 run's (37109745209) — denied
// 0x10000 INSIDE the failing bind-mount window
// (sys_mount("/etc", "/tmp/rootlesskit-b...", MS_BIND|MS_REC) -> -13),
// 175µs before the holder's exit(1). All raw kernel decisions, the
// audit slice silent in all windows (the measured userspace-audit gap),
// all decodes pinned by the kernel's own static classmap
// (TestSELinuxPermissionKernelClassmapDecode). The surface is exact:
// one rule, exactly these four permissions. The 4C-39 write record's
// requested mask carried 0x20000000 (dir:search) NOT denied — search
// passed on the base policy's standing surface and must NOT ride this
// grant. The failed launches' RemoveAll surface (remove_name/read) must
// NOT ride this grant — those denials sit AFTER the failing mount and
// are POST-FAILURE/CLEANUP (the 4C-42 report's correction); no other
// class may be granted on tmp_t from this module; no other subject may
// receive tmp_t authority; and a confusable sibling target (user_tmp_t)
// is not the evidenced pair.
func TestSELinuxPolicyRootlesskitTmpDirWrite(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	for _, want := range []string{
		"type tmp_t;",
		"allow docker_helper_rootlesskit_t tmp_t:dir { write add_name create mounton };",
	} {
		if !strings.Contains(policy, want) {
			t.Errorf("the rootlesskit child domain's tmp copy-up surface must be exact: %q", want)
		}
	}
	pinnedTmpDirWrite := "allow docker_helper_rootlesskit_t tmp_t:dir { write add_name create mounton };"
	countExact := func(text, rule string) int {
		n := 0
		for _, line := range strings.Split(text, "\n") {
			if strings.TrimSpace(line) == rule {
				n++
			}
		}
		return n
	}
	// tmpDirWriteViolations returns one violation per line of module text
	// that breaks the grant's invariants: exactly one allow rule may name
	// docker_helper_rootlesskit_t -> tmp_t, in the exact brace dir shape
	// { write add_name create mounton } (no split rules, no duplicates,
	// no fifth permission — search rides the base policy's standing
	// surface, remove_name/read/rmdir are the RemoveAll cleanup surface,
	// setattr/rename and every other dir permission are ungranted); no
	// other class (file/lnk_file/sock_file/...) may ride the
	// rootlesskit_t -> tmp_t pair; no other subject may receive tmp_t
	// authority from this module; and a rootlesskit-subject rule naming a
	// tmp_t-suffixed sibling target (user_tmp_t) is a confusable shape
	// the evidenced pair does not cover.
	tmpDirWriteViolations := func(text string) []string {
		var violations []string
		count := 0
		for _, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") {
				continue
			}
			switch {
			case strings.HasPrefix(trimmed, "allow docker_helper_rootlesskit_t tmp_t:"):
				count++
				if trimmed != pinnedTmpDirWrite {
					violations = append(violations, "the tmp copy-up grant must be the exact { write add_name create mounton } dir shape (no split rules, no duplicates, no fifth permission — search rides the standing base surface, the RemoveAll surface stays cleanup): "+trimmed)
				}
			case strings.HasPrefix(trimmed, "allow ") && strings.Contains(trimmed, " tmp_t:"):
				// R7 (run 38973516904): the buildkitd temp-dir mkdir inside
				// the child namespace's /tmp is the ONE admitted second
				// subject (the build's own temp-dir lifecycle, fatal-evidenced).
				// The buildkitd /tmp surface is the ONE admitted second
				// subject: the dir lifecycle (the temp-dir mkdir/mount/
				// removal, run 38973516904+) and the file-create bit of
				// the same window (run 38979563860).
				if trimmed != "allow docker_helper_buildkitd_t tmp_t:dir { write add_name create mounton remove_name read };" &&
					trimmed != "allow docker_helper_buildkitd_t tmp_t:file { create };" {
					violations = append(violations, "tmp_t authority is unique to the rootlesskit child domain (and the R7-evidenced buildkitd temp-dir lifecycle): "+trimmed)
				}
			case strings.HasPrefix(trimmed, "allow docker_helper_rootlesskit_t ") &&
				strings.Contains(trimmed, "tmp_t:") && !strings.Contains(trimmed, " tmp_t:"):
				violations = append(violations, "the flow child's tmp copy-up authority names a confusable sibling target (user_tmp_t is not the evidenced tmp_t): "+trimmed)
			}
		}
		if count == 0 {
			violations = append(violations, "the tmp copy-up grant (rootlesskit_t -> tmp_t:dir { write add_name create mounton }) is missing")
		} else if count > 1 {
			violations = append(violations, fmt.Sprintf("exactly one tmp_t grant may exist for the rootlesskit child domain, found %d", count))
		}
		return violations
	}
	if violations := tmpDirWriteViolations(policy); len(violations) > 0 {
		t.Errorf("the committed policy violates the tmp copy-up invariants: %v", violations)
	}
	// The replacement regressions: each replacement must APPLY (the
	// pinned rule's count changes) and must actually trip the
	// invariants — the owner pins the effective surface, so any other
	// shape fails it.
	for _, regressed := range []struct {
		name string
		rule string
	}{
		{"missing whole rule", ""},
		{"missing write", "allow docker_helper_rootlesskit_t tmp_t:dir { add_name create mounton };"},
		{"missing add_name", "allow docker_helper_rootlesskit_t tmp_t:dir { write create mounton };"},
		{"missing create", "allow docker_helper_rootlesskit_t tmp_t:dir { write add_name mounton };"},
		{"missing mounton (the pre-4C-43 { write add_name create } shape)", "allow docker_helper_rootlesskit_t tmp_t:dir { write add_name create };"},
		{"mounton-only", "allow docker_helper_rootlesskit_t tmp_t:dir mounton;"},
		{"relabelto instead of mounton", "allow docker_helper_rootlesskit_t tmp_t:dir { write add_name create relabelto };"},
		{"write add_name create relabelto brace set", "allow docker_helper_rootlesskit_t tmp_t:dir { write add_name create relabelto };"},
		{"+ remove_name", "allow docker_helper_rootlesskit_t tmp_t:dir { write add_name create mounton remove_name };"},
		{"+ read", "allow docker_helper_rootlesskit_t tmp_t:dir { write add_name create mounton read };"},
		{"+ rmdir", "allow docker_helper_rootlesskit_t tmp_t:dir { write add_name create mounton rmdir };"},
		{"+ setattr", "allow docker_helper_rootlesskit_t tmp_t:dir { write add_name create mounton setattr };"},
		{"duplicate identical rule", pinnedTmpDirWrite + "\n" + pinnedTmpDirWrite},
		{"parallel mounton rule (bare form)", pinnedTmpDirWrite + "\nallow docker_helper_rootlesskit_t tmp_t:dir mounton;"},
		{"split mounton rule", pinnedTmpDirWrite + "\nallow docker_helper_rootlesskit_t tmp_t:dir { mounton };"},
		{"structural brace-single equivalent", "allow docker_helper_rootlesskit_t tmp_t:dir { write add_name };\nallow docker_helper_rootlesskit_t tmp_t:dir { create mounton };"},
		{"wrong target type", "allow docker_helper_rootlesskit_t var_t:dir { write add_name create mounton };"},
		{"confusable sibling target (user_tmp_t)", "allow docker_helper_rootlesskit_t user_tmp_t:dir { write add_name create mounton };"},
	} {
		mutated := strings.Replace(policy, pinnedTmpDirWrite, regressed.rule, 1)
		applied := func() bool {
			if regressed.rule == "" {
				return countExact(mutated, pinnedTmpDirWrite) == 0
			}
			return strings.Contains(mutated, regressed.rule)
		}
		if !applied() {
			t.Errorf("the tmp-dir-write regression %q was not applied", regressed.name)
			continue
		}
		if len(tmpDirWriteViolations(mutated)) == 0 {
			t.Errorf("the tmp-dir-write regression %q must fail the tmp copy-up invariants", regressed.name)
		}
	}
	// The widening sweep: { write add_name create mounton <X> } for every
	// other dir permission — the RemoveAll cleanup surface first — must
	// fail the invariants in every case.
	for _, extra := range []string{
		"remove_name", "read", "rmdir", "search", "setattr", "reparent",
		"getattr", "open", "ioctl", "lock", "link", "unlink", "rename",
		"map", "relabelfrom", "relabelto", "execmod", "audit_access",
	} {
		mutated := strings.Replace(policy, pinnedTmpDirWrite,
			fmt.Sprintf("allow docker_helper_rootlesskit_t tmp_t:dir { write add_name create mounton %s };", extra), 1)
		if countExact(mutated, pinnedTmpDirWrite) == 1 {
			t.Errorf("the tmp-dir-write widening +%s was not applied", extra)
			continue
		}
		if len(tmpDirWriteViolations(mutated)) == 0 {
			t.Errorf("the tmp-dir-write widening +%s must fail the tmp copy-up invariants", extra)
		}
	}
	// The subject regressions: no other domain may gain tmp_t authority
	// (the manager/launcher/helper shapes), appended beside the real
	// grant.
	for _, mut := range []struct {
		name string
		rule string
	}{
		{"tmp dir quartet for the manager", "allow docker_helper_builder_t tmp_t:dir { write add_name create mounton };"},
		{"tmp dir quartet for the launcher", "allow docker_helper_builder_launcher_t tmp_t:dir { write add_name create mounton };"},
		{"tmp dir quartet for the network helper", "allow docker_helper_slirp4netns_t tmp_t:dir { write add_name create mounton };"},
		{"tmp dir quartet for the uid-map helper", "allow docker_helper_newuidmap_t tmp_t:dir { write add_name create mounton };"},
		{"tmp dir quartet for the gid-map helper", "allow docker_helper_newgidmap_t tmp_t:dir { write add_name create mounton };"},
		{"tmp file write for the flow child (no other class rides the pair)", "allow docker_helper_rootlesskit_t tmp_t:file write;"},
		{"parallel mounton-only rule (bare)", "allow docker_helper_rootlesskit_t tmp_t:dir mounton;"},
		{"tmp dir remove_name for the flow child (the RemoveAll cleanup stays forbidden)", "allow docker_helper_rootlesskit_t tmp_t:dir remove_name;"},
	} {
		if len(tmpDirWriteViolations(policy+"\n"+mut.rule)) == 0 {
			t.Errorf("mutation %q must trip the tmp copy-up invariants", mut.name)
		}
	}
}

// TestSELinuxPolicyRootlesskitEtcMounton owns the exact surface of the
// 4C-44 etc copy-up grant: docker_helper_rootlesskit_t -> etc_t:dir
// { mounton }. The grant exists because the copy-up flow's tmpfs mount
// over the source directory issues mount("none", "/etc", "tmpfs", 0)
// and the canonical 4C-43 run's (37143508859) next causal boundary was
// exactly this check (requested=0x10000 denied=0x10000, result=-13,
// tcontext=etc_t:s0, INSIDE the C-mount's sys_mount window, 21µs before
// the first failing syscall exit, T0+3ms). The target type is the
// distro's own /etc label etc_t — NOT root_t and NOT tmp_t; a NEW
// evidenced pair granted as its OWN rule (the three mounton targets —
// root_t/tmp_t/etc_t — stay three distinct evidenced pairs). The
// surface is exact: one rule, one permission. Deliberately NOT granted:
// etc_t:dir write/add_name/create (the .ro creation — the NEXT
// boundaries, whose target types materialize live), read/remove_name/
// rmdir/setattr/rename (the scan/rebuild steps), any filesystem-class
// permission (a superblock hook, if reached, owns its own phase —
// never auto-converted), every other etc_t permission, any new
// tmp_t/root_t grant, any other class, any other subject.
func TestSELinuxPolicyRootlesskitEtcMounton(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	for _, want := range []string{
		"type etc_t;",
		"allow docker_helper_rootlesskit_t etc_t:dir mounton;",
	} {
		if !strings.Contains(policy, want) {
			t.Errorf("the rootlesskit child domain's etc copy-up surface must be exact: %q", want)
		}
	}
	pinnedEtcMounton := "allow docker_helper_rootlesskit_t etc_t:dir mounton;"
	countExact := func(text, rule string) int {
		n := 0
		for _, line := range strings.Split(text, "\n") {
			if strings.TrimSpace(line) == rule {
				n++
			}
		}
		return n
	}
	// etcMountonViolations returns one violation per line of module text
	// that breaks the grant's invariants: exactly one allow rule may name
	// docker_helper_rootlesskit_t -> etc_t, in the exact bare-mounton
	// dir shape (no brace form, no split rules, no second permission);
	// no other subject may receive etc_t authority from this module; and
	// the sibling-family confusion (user_tmp_t-style confusables have no
	// etc_t sibling here, but a root_t/tmp_t target mixed into the rule
	// would be a different pair's authority) is covered by the exact
	// line pin.
	etcMountonViolations := func(text string) []string {
		var violations []string
		count := 0
		for _, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") {
				continue
			}
			switch {
			case strings.HasPrefix(trimmed, "allow docker_helper_rootlesskit_t etc_t:"):
				count++
				if trimmed != pinnedEtcMounton {
					violations = append(violations, "the etc copy-up grant must be the exact bare-mounton dir shape (no brace form, no split rules, no second permission — the .ro/scan steps are the NEXT boundaries): "+trimmed)
				}
			case strings.HasPrefix(trimmed, "allow ") && strings.Contains(trimmed, " etc_t:"):
				violations = append(violations, "etc_t authority is unique to the rootlesskit child domain: "+trimmed)
			}
		}
		if count == 0 {
			violations = append(violations, "the etc copy-up grant (rootlesskit_t -> etc_t:dir mounton) is missing")
		} else if count > 1 {
			violations = append(violations, fmt.Sprintf("exactly one etc_t grant may exist for the rootlesskit child domain, found %d", count))
		}
		return violations
	}
	if violations := etcMountonViolations(policy); len(violations) > 0 {
		t.Errorf("the committed policy violates the etc copy-up invariants: %v", violations)
	}
	// The replacement regressions: each replacement must APPLY and must
	// actually trip the invariants.
	for _, regressed := range []struct {
		name string
		rule string
	}{
		{"missing whole rule", ""},
		{"missing mounton (mounton-less standing-only shape)", "allow docker_helper_rootlesskit_t etc_t:dir getattr;"},
		{"relabelto instead of mounton", "allow docker_helper_rootlesskit_t etc_t:dir relabelto;"},
		{"mounton relabelto brace set", "allow docker_helper_rootlesskit_t etc_t:dir { mounton relabelto };"},
		{"duplicate identical rule", pinnedEtcMounton + "\n" + pinnedEtcMounton},
		{"parallel mounton rule (brace form)", pinnedEtcMounton + "\nallow docker_helper_rootlesskit_t etc_t:dir { mounton };"},
		{"equivalent brace-single-perm shape", "allow docker_helper_rootlesskit_t etc_t:dir { mounton };"},
		{"wrong target type (root_t)", "allow docker_helper_rootlesskit_t root_t:dir mounton;"},
		{"wrong target type (tmp_t)", "allow docker_helper_rootlesskit_t tmp_t:dir mounton;"},
		{"wrong target type (var_t)", "allow docker_helper_rootlesskit_t var_t:dir mounton;"},
	} {
		mutated := strings.Replace(policy, pinnedEtcMounton, regressed.rule, 1)
		applied := func() bool {
			if regressed.rule == "" {
				return countExact(mutated, pinnedEtcMounton) == 0
			}
			return strings.Contains(mutated, regressed.rule)
		}
		if !applied() {
			t.Errorf("the etc-mounton regression %q was not applied", regressed.name)
			continue
		}
		if len(etcMountonViolations(mutated)) == 0 {
			t.Errorf("the etc-mounton regression %q must fail the etc copy-up invariants", regressed.name)
		}
	}
	// The widening sweep: { mounton <X> } for every other dir permission
	// — the .ro/scan surfaces first — must fail the invariants in every
	// case.
	for _, extra := range []string{
		"write", "add_name", "create", "remove_name", "read", "rmdir",
		"search", "setattr", "reparent", "getattr", "open", "ioctl",
		"lock", "link", "unlink", "rename", "map", "relabelfrom",
		"relabelto", "execmod", "audit_access",
	} {
		mutated := strings.Replace(policy, pinnedEtcMounton,
			fmt.Sprintf("allow docker_helper_rootlesskit_t etc_t:dir { mounton %s };", extra), 1)
		if countExact(mutated, pinnedEtcMounton) == 1 {
			t.Errorf("the etc-mounton widening +%s was not applied", extra)
			continue
		}
		if len(etcMountonViolations(mutated)) == 0 {
			t.Errorf("the etc-mounton widening +%s must fail the etc copy-up invariants", extra)
		}
	}
	// The subject regressions: no other domain may gain etc_t authority
	// (the manager/launcher/helper shapes), appended beside the real
	// grant.
	for _, mut := range []struct {
		name string
		rule string
	}{
		{"etc mounton for the manager", "allow docker_helper_builder_t etc_t:dir mounton;"},
		{"etc mounton for the launcher", "allow docker_helper_builder_launcher_t etc_t:dir mounton;"},
		{"etc mounton for the network helper", "allow docker_helper_slirp4netns_t etc_t:dir mounton;"},
		{"etc mounton for the uid-map helper", "allow docker_helper_newuidmap_t etc_t:dir mounton;"},
		{"etc mounton for the gid-map helper", "allow docker_helper_newgidmap_t etc_t:dir mounton;"},
	} {
		if len(etcMountonViolations(policy+"\n"+mut.rule)) == 0 {
			t.Errorf("mutation %q must trip the etc copy-up invariants", mut.name)
		}
	}
}

// TestSELinuxPolicyRootlesskitTmpfsFilesystemMount owns the exact surface
// of the 4C-45 tmpfs superblock grant: docker_helper_rootlesskit_t ->
// tmpfs_t:filesystem { mount }. The grant exists because the copy-up
// flow's tmpfs mount over /etc — after PASSING the granted etc_t:dir
// mounton stage (4C-44's progression proof) — is denied at the NEW
// superblock's own filesystem-class check: the canonical 4C-44 run
// (37145319964) recorded requested=0x1 denied=0x1 result=-13
// tcontext=tmpfs_t:s0 tclass=filesystem INSIDE the C-mount window
// (mount("none", "/etc", "tmpfs", 0) -> -13), 14µs before the first
// failing syscall exit. The class is the evidence — filesystem, never a
// dir permission; the target is the superblock's own type tmpfs_t.
// SCOPE — a GLOBAL-TYPE grant: tmpfs_t:s0 carries no per-operation MCS
// category, so this allow is not operation-scoped (the nsfs_t scope
// shape); the cross-operation gate stays mandatory. The surface is
// exact: one rule, one permission. Deliberately NOT granted:
// remount/unmount/getattr/associate/mounton/relabelfrom/relabelto on
// this pair, any second filesystem rule, any dir/file surface of the
// next copy-up steps (their target types materialize live — after the
// tmpfs mount the labels are NOT assumed), any other class, any other
// subject.
func TestSELinuxPolicyRootlesskitTmpfsFilesystemMount(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	for _, want := range []string{
		"allow docker_helper_rootlesskit_t tmpfs_t:filesystem mount;",
	} {
		if !strings.Contains(policy, want) {
			t.Errorf("the rootlesskit child domain's tmpfs superblock surface must be exact: %q", want)
		}
	}
	pinnedTmpfsMount := "allow docker_helper_rootlesskit_t tmpfs_t:filesystem mount;"
	countExact := func(text, rule string) int {
		n := 0
		for _, line := range strings.Split(text, "\n") {
			if strings.TrimSpace(line) == rule {
				n++
			}
		}
		return n
	}
	// tmpfsMountViolations returns one violation per line of module text
	// that breaks the grant's invariants: exactly one allow rule may name
	// docker_helper_rootlesskit_t -> tmpfs_t:filesystem, in the exact
	// bare-mount shape (no brace form, no split rules, no second
	// filesystem permission — remount/unmount/getattr/associate/mounton/
	// relabel* are distinct hooks); no tmpfs_t:dir mounton may ride (the
	// dir-class confusion); no other subject may receive tmpfs_t
	// filesystem authority from this module.
	tmpfsMountViolations := func(text string) []string {
		var violations []string
		count := 0
		for _, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") {
				continue
			}
			switch {
			case strings.HasPrefix(trimmed, "allow docker_helper_rootlesskit_t tmpfs_t:filesystem"):
				count++
				if trimmed != pinnedTmpfsMount {
					violations = append(violations, "the tmpfs superblock grant must be the exact bare-mount filesystem shape (no brace form, no split rules, no second permission — remount/unmount/getattr/associate/mounton/relabel* are distinct hooks): "+trimmed)
				}
			case strings.HasPrefix(trimmed, "allow ") && strings.Contains(trimmed, " tmpfs_t:filesystem"):
				// The daemon's own getattr grant (the trusted-CA era,
				// pre-existing) and the exact R7 P16 buildkitd container-init
				// /dev singleton (its own separately-evidenced rung) are the
				// other accepted tmpfs_t:filesystem forms; any other subject
				// or a widened form is module-borne authority beyond the
				// evidenced surfaces.
				if trimmed != "allow docker_helper_t tmpfs_t:filesystem { getattr };" &&
					trimmed != testSELinuxPolicyBuildkitdTmpfsMountSingleton &&
					trimmed != "allow docker_helper_devnode_t tmpfs_t:filesystem associate;" {
					violations = append(violations, "tmpfs_t filesystem authority outside the evidenced forms (the flow child's mount, the daemon's getattr, the R7 P16 buildkitd /dev singleton, the P21-B devnode associate singleton) is forbidden: "+trimmed)
				}
			case strings.HasPrefix(trimmed, "allow docker_helper_rootlesskit_t tmpfs_t:") &&
				!strings.Contains(trimmed, " tmpfs_t:dir ") &&
				!strings.Contains(trimmed, " tmpfs_t:lnk_file ") &&
				!strings.Contains(trimmed, " tmpfs_t:file "):
				// The dir-class surface of tmpfs_t has its own owner
				// (the 4C-46 .ro create grant — TestSELinuxPolicy-
				// RootlesskitTmpfsDir); the file-class surface has
				// its own owner too (the 4C-54/55 replacement-file
				// surface — TestSELinuxPolicyRootlesskitTmpfsFile);
				// this filesystem pair's invariant is only
				// that no OTHER-class surface rides here. The
				// trailing space keeps "tmpfs_t:file" from matching
				// "tmpfs_t:filesystem" (this case's own class).
				violations = append(violations, "the flow child's tmpfs_t authority beyond the evidenced filesystem-mount and dir-create pairs is forbidden: "+trimmed)
			}
		}
		if count == 0 {
			violations = append(violations, "the tmpfs superblock grant (rootlesskit_t -> tmpfs_t:filesystem mount) is missing")
		} else if count > 1 {
			violations = append(violations, fmt.Sprintf("exactly one tmpfs_t:filesystem grant may exist for the rootlesskit child domain, found %d", count))
		}
		return violations
	}
	if violations := tmpfsMountViolations(policy); len(violations) > 0 {
		t.Errorf("the committed policy violates the tmpfs superblock invariants: %v", violations)
	}
	// The replacement regressions: each replacement must APPLY and must
	// actually trip the invariants.
	for _, regressed := range []struct {
		name string
		rule string
	}{
		{"missing whole rule", ""},
		{"missing mount (getattr-only shape)", "allow docker_helper_rootlesskit_t tmpfs_t:filesystem getattr;"},
		{"remount instead of mount", "allow docker_helper_rootlesskit_t tmpfs_t:filesystem remount;"},
		{"mount remount brace set", "allow docker_helper_rootlesskit_t tmpfs_t:filesystem { mount remount };"},
		{"mount unmount brace set", "allow docker_helper_rootlesskit_t tmpfs_t:filesystem { mount unmount };"},
		{"mount getattr brace set", "allow docker_helper_rootlesskit_t tmpfs_t:filesystem { mount getattr };"},
		{"mount associate brace set", "allow docker_helper_rootlesskit_t tmpfs_t:filesystem { mount associate };"},
		{"duplicate identical rule", pinnedTmpfsMount + "\n" + pinnedTmpfsMount},
		{"parallel mount rule (brace form)", pinnedTmpfsMount + "\nallow docker_helper_rootlesskit_t tmpfs_t:filesystem { mount };"},
		{"equivalent brace-single-perm shape", "allow docker_helper_rootlesskit_t tmpfs_t:filesystem { mount };"},
		{"wrong target filesystem type (fs_t)", "allow docker_helper_rootlesskit_t fs_t:filesystem mount;"},
		{"wrong class (tmpfs_t:dir mounton)", "allow docker_helper_rootlesskit_t tmpfs_t:dir mounton;"},
	} {
		mutated := strings.Replace(policy, pinnedTmpfsMount, regressed.rule, 1)
		applied := func() bool {
			if regressed.rule == "" {
				return countExact(mutated, pinnedTmpfsMount) == 0
			}
			return strings.Contains(mutated, regressed.rule)
		}
		if !applied() {
			t.Errorf("the tmpfs-mount regression %q was not applied", regressed.name)
			continue
		}
		if len(tmpfsMountViolations(mutated)) == 0 {
			t.Errorf("the tmpfs-mount regression %q must fail the tmpfs superblock invariants", regressed.name)
		}
	}
	// The widening sweep: { mount <X> } for every other filesystem
	// permission must fail the invariants in every case.
	for _, extra := range []string{
		"remount", "unmount", "getattr", "associate", "mounton",
		"relabelfrom", "relabelto",
	} {
		mutated := strings.Replace(policy, pinnedTmpfsMount,
			fmt.Sprintf("allow docker_helper_rootlesskit_t tmpfs_t:filesystem { mount %s };", extra), 1)
		if countExact(mutated, pinnedTmpfsMount) == 1 {
			t.Errorf("the tmpfs-mount widening +%s was not applied", extra)
			continue
		}
		if len(tmpfsMountViolations(mutated)) == 0 {
			t.Errorf("the tmpfs-mount widening +%s must fail the tmpfs superblock invariants", extra)
		}
	}
	// The subject regressions: no other domain may gain tmpfs_t
	// filesystem authority (the manager/launcher/helper shapes and the
	// dir-class confusion), appended beside the real grant.
	for _, mut := range []struct {
		name string
		rule string
	}{
		{"tmpfs filesystem mount for the manager", "allow docker_helper_builder_t tmpfs_t:filesystem mount;"},
		{"tmpfs filesystem mount for the launcher", "allow docker_helper_builder_launcher_t tmpfs_t:filesystem mount;"},
		{"tmpfs filesystem mount for the network helper", "allow docker_helper_slirp4netns_t tmpfs_t:filesystem mount;"},
	} {
		if len(tmpfsMountViolations(policy+"\n"+mut.rule)) == 0 {
			t.Errorf("mutation %q must trip the tmpfs superblock invariants", mut.name)
		}
	}
}

// TestSELinuxPolicyRootlesskitTmpfsDir owns the whole evidenced module
// surface of the copy-up `.ro` dir pair: docker_helper_rootlesskit_t ->
// tmpfs_t:dir = exactly { create mounton }. Provenance stays per-perm:
//
//   - create — the canonical 4C-45 run (37147831964) recorded
//     requested=0x8 denied=0x8 result=-13 tcontext=tmpfs_t:s0
//     tclass=dir INSIDE the .ro mkdirat window
//     (mkdirat(AT_FDCWD, "/etc/.ro1295760542", 0700) -> -13), 25µs
//     before the first failing syscall exit; the child SID is
//     inherited from the tmpfs root's own label tmpfs_t:s0 (the
//     live-proven pair, NOT an assumed etc_t/tmp_t); added by 4C-46.
//   - mounton — the canonical 4C-46 run (37151310682) recorded
//     requested=0x10000 denied=0x10000 result=-13 tcontext=tmpfs_t:s0
//     tclass=dir INSIDE the move-mount window
//     (mount("/tmp/rootlesskit-b806505358", "/etc/.ro1982736738", "",
//     MS_MOVE, 0) -> -13), 25µs before the first failing syscall
//     exit; the target-dir mediation of the moved mount's own label;
//     added by 4C-47.
//
// The class is the evidence — a dir pair, never the filesystem pair's
// rule (4C-45's separate owner); the two tmpfs_t rules stay separate
// owners (different classes, different hooks, different provenance).
// The parent-side add_name/remove_name/write are already STANDING
// base-policy attribute authority — this module must not copy them.
// SCOPE — a GLOBAL-TYPE grant (tmpfs_t:s0): not operation-scoped (the
// nsfs_t scope shape); the cross-operation gate stays mandatory.
// Deliberately NOT granted: add_name/write/remove_name/rmdir/read/
// setattr/rename/relabel* on this pair, any file/lnk_file/blk/chr
// surface of the tmpfs (the rebuild stages' target types materialize
// live), any second dir rule, any filesystem-class permission, any
// other class, any other subject.
func TestSELinuxPolicyRootlesskitTmpfsDir(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	pinnedTmpfsDirCreate := "allow docker_helper_rootlesskit_t tmpfs_t:dir { create mounton };"
	if !strings.Contains(policy, pinnedTmpfsDirCreate) {
		t.Fatalf("the rootlesskit child domain's .ro dir-create surface must be exact: %q", pinnedTmpfsDirCreate)
	}
	// tmpfsDirViolations returns one violation per line of module text
	// that breaks the grant's invariants: exactly one allow rule may name
	// docker_helper_rootlesskit_t -> tmpfs_t:dir, in the exact brace-pair
	// shape { create mounton } (no split rules, no second dir permission
	// — add_name/write/remove_name/rmdir/read/setattr/rename/relabel*
	// are distinct hooks; the first three are STANDING base-policy
	// authority and must not be copied into this module); no other
	// subject may receive tmpfs_t:dir authority from this module; no
	// tmpfs_t:filesystem create/mounton may ride (the class confusion).
	tmpfsDirViolations := func(text string) []string {
		var violations []string
		count := 0
		for _, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") {
				continue
			}
			switch {
			case strings.HasPrefix(trimmed, "allow docker_helper_rootlesskit_t tmpfs_t:dir"):
				count++
				if trimmed != pinnedTmpfsDirCreate {
					violations = append(violations, "the .ro dir grant must be the exact brace-pair shape { create mounton } (no split rules, no second permission — add_name/write/remove_name/rmdir/read/setattr/rename/relabel* are distinct hooks; the first three are standing base-policy authority, not module content): "+trimmed)
				}
			case strings.HasPrefix(trimmed, "allow ") && strings.Contains(trimmed, " tmpfs_t:dir") &&
				trimmed != testSELinuxPolicyBuildkitdTmpfsDirCreateSingleton &&
				trimmed != testSELinuxPolicyBuildkitdTmpfsDirMountonSingleton:
				// the R7 P17 buildkitd container-init /dev create singleton
				// and the R7 P18 devpts-mount mounton singleton are their
				// own separately-evidenced rungs; every OTHER subject or
				// form on tmpfs_t:dir violates
				violations = append(violations, "tmpfs_t dir authority outside the evidenced forms (the 4C-46 rootlesskit pair and the R7 P17/P18 buildkitd bare-create and bare-mounton singletons) is forbidden: "+trimmed)
			case strings.HasPrefix(trimmed, "allow docker_helper_rootlesskit_t tmpfs_t:filesystem") && strings.Contains(trimmed, " create"):
				violations = append(violations, "the class confusion is forbidden — create is a dir-class permission, the filesystem pair's rule stays bare-mount: "+trimmed)
			case strings.HasPrefix(trimmed, "allow docker_helper_rootlesskit_t tmpfs_t:filesystem") && strings.Contains(trimmed, " mounton"):
				violations = append(violations, "the class confusion is forbidden — mounton is a dir-class permission here, the filesystem pair's rule stays bare-mount: "+trimmed)
			}
		}
		if count == 0 {
			violations = append(violations, "the .ro dir grant (rootlesskit_t -> tmpfs_t:dir { create mounton }) is missing")
		} else if count > 1 {
			violations = append(violations, fmt.Sprintf("exactly one tmpfs_t:dir grant may exist for the rootlesskit child domain, found %d", count))
		}
		return violations
	}
	if violations := tmpfsDirViolations(policy); len(violations) > 0 {
		t.Errorf("the committed policy violates the .ro dir invariants: %v", violations)
	}
	// The replacement regressions: each replacement must APPLY and must
	// actually trip the invariants.
	for _, regressed := range []struct {
		name string
		rule string
	}{
		{"missing whole rule", ""},
		{"pre-4C-47 shape (create only)", "allow docker_helper_rootlesskit_t tmpfs_t:dir { create };"},
		{"pre-4C-47 shape (bare create)", "allow docker_helper_rootlesskit_t tmpfs_t:dir create;"},
		{"missing create (mounton-only)", "allow docker_helper_rootlesskit_t tmpfs_t:dir { mounton };"},
		{"missing mounton (create-only)", "allow docker_helper_rootlesskit_t tmpfs_t:dir { create };"},
		{"mounton-only bare shape", "allow docker_helper_rootlesskit_t tmpfs_t:dir mounton;"},
		{"relabelto instead of mounton", "allow docker_helper_rootlesskit_t tmpfs_t:dir { create relabelto };"},
		{"widened add_name", "allow docker_helper_rootlesskit_t tmpfs_t:dir { create mounton add_name };"},
		{"widened write", "allow docker_helper_rootlesskit_t tmpfs_t:dir { create mounton write };"},
		{"widened remove_name", "allow docker_helper_rootlesskit_t tmpfs_t:dir { create mounton remove_name };"},
		{"widened setattr", "allow docker_helper_rootlesskit_t tmpfs_t:dir { create mounton setattr };"},
		{"widened rename", "allow docker_helper_rootlesskit_t tmpfs_t:dir { create mounton rename };"},
		{"duplicate identical rule", pinnedTmpfsDirCreate + "\n" + pinnedTmpfsDirCreate},
		{"parallel old-shape rule", pinnedTmpfsDirCreate + "\nallow docker_helper_rootlesskit_t tmpfs_t:dir { create };"},
		{"split into two bare rules", "allow docker_helper_rootlesskit_t tmpfs_t:dir create;\nallow docker_helper_rootlesskit_t tmpfs_t:dir mounton;"},
		{"split into two bare rules (reversed)", "allow docker_helper_rootlesskit_t tmpfs_t:dir mounton;\nallow docker_helper_rootlesskit_t tmpfs_t:dir create;"},
		{"wrong target type (tmp_t — the standing quartet's own pair)", "allow docker_helper_rootlesskit_t tmp_t:dir create;"},
		{"wrong target type (etc_t)", "allow docker_helper_rootlesskit_t etc_t:dir create;"},
		{"wrong class (tmpfs_t:filesystem create)", "allow docker_helper_rootlesskit_t tmpfs_t:filesystem create;"},
		{"wrong class (tmpfs_t:filesystem mounton)", "allow docker_helper_rootlesskit_t tmpfs_t:filesystem mounton;"},
	} {
		mutated := strings.Replace(policy, pinnedTmpfsDirCreate, regressed.rule, 1)
		applied := func() bool {
			if regressed.rule == "" {
				return !strings.Contains(mutated, pinnedTmpfsDirCreate)
			}
			return strings.Contains(mutated, regressed.rule)
		}
		if !applied() {
			t.Errorf("the .ro dir regression %q was not applied", regressed.name)
			continue
		}
		if len(tmpfsDirViolations(mutated)) == 0 {
			t.Errorf("the .ro dir regression %q must fail the .ro dir invariants", regressed.name)
		}
	}
	// The widening sweep: { create mounton <X> } for every other dir
	// permission must fail the invariants in every case.
	for _, extra := range []string{
		"add_name", "remove_name", "rmdir", "read", "setattr",
		"rename", "write", "unlink", "symlink", "search", "getattr",
		"relabelto", "reparent", "watch", "watch_reads", "quotaget",
		"quotamod", "ioctl", "lock", "execmod",
	} {
		mutated := strings.Replace(policy, pinnedTmpfsDirCreate,
			fmt.Sprintf("allow docker_helper_rootlesskit_t tmpfs_t:dir { create mounton %s };", extra), 1)
		if !strings.Contains(mutated, fmt.Sprintf("allow docker_helper_rootlesskit_t tmpfs_t:dir { create mounton %s };", extra)) {
			t.Errorf("the .ro dir widening +%s was not applied", extra)
			continue
		}
		if len(tmpfsDirViolations(mutated)) == 0 {
			t.Errorf("the .ro dir widening +%s must fail the .ro dir invariants", extra)
		}
	}
	// The subject regressions: no other domain may gain tmpfs_t dir
	// authority, appended beside the real grant.
	for _, mut := range []struct {
		name string
		rule string
	}{
		{"tmpfs dir pair for the manager", "allow docker_helper_builder_t tmpfs_t:dir { create mounton };"},
		{"tmpfs dir pair for the launcher", "allow docker_helper_builder_launcher_t tmpfs_t:dir { create mounton };"},
		{"tmpfs dir pair for the network helper", "allow docker_helper_slirp4netns_t tmpfs_t:dir { create mounton };"},
		{"tmpfs dir pair for the daemon", "allow docker_helper_t tmpfs_t:dir { create mounton };"},
	} {
		if len(tmpfsDirViolations(policy+"\n"+mut.rule)) == 0 {
			t.Errorf("mutation %q must trip the .ro dir invariants", mut.name)
		}
	}
}

// TestSELinuxPolicyRootlesskitTmpfsSymlink owns the whole evidenced
// module surface of the rebuild-symlink triple: docker_helper_rootlesskit_t
// -> tmpfs_t:lnk_file = exactly { create read unlink }. ONE pair, ONE rule,
// widened IN PLACE per phase — never two parallel owners for the same
// pair/class. Provenance stays per-perm:
//
//   - create — the canonical 4C-47 run (37153317223) recorded
//     requested=0x8 denied=0x8 result=-13 tcontext=tmpfs_t:s0
//     tclass=lnk_file INSIDE the symlinkat(".ro2286969802/.pwd.lock" ->
//     "/etc/.pwd.lock") window, 16µs before the failing exit; the
//     symlink object's own creation check (may_create with
//     SECCLASS_LNK_FILE, the SID inherited from the parent dir's label
//     tmpfs_t:s0); added by 4C-48.
//   - read — the canonical 4C-49 run (37191972618) recorded
//     requested=0x2 denied=0x2 result=-13 tcontext=tmpfs_t:s0
//     tclass=lnk_file INSIDE the openat("/etc/hosts", O_RDONLY|
//     O_CLOEXEC) window — generateEtcHosts()'s os.ReadFile, the
//     startup's first /etc read — 9µs before the failing exit; the link
//     traversal's own read hook (followed-symlink mediation), the same
//     pair/class shape the flow's earlier /etc/localtime openat hit as a
//     HANDLED/NON-TERMINAL probe; added by 4C-50.
//   - unlink — the canonical 4C-52 run's terminal boundary (the 4C-52
//     phase-end record NEXT-STARTUP-BOUNDARY: scontext=
//     docker_helper_rootlesskit_t:s0:c1 tcontext=tmpfs_t:s0
//     tclass=lnk_file, denied { unlink }) INSIDE the
//     RemoveAll("/etc/resolv.conf") stage's own unlinkat("/etc/
//     resolv.conf", 0) window — the setupNet resolv-replacement step's
//     DESTINATION symlink-removal hook, the SAME pair the create and
//     read hooks own; added by 4C-53.
//
// The read is the LINK-TRAVERSAL hook, not the resolved target's own
// file access: the original /etc file behind the rebuilt link (on the
// .ro mount's own labels) mediates on its own type/class and its
// read/open pair is the net_conf_t:file owner's separate grant (4C-51/
// 4C-52). The class is the evidence — an lnk_file triple, never the
// tmpfs_t:dir { create mounton } pair (4C-46/47's separate owner),
// never the tmpfs_t:filesystem mount rule (4C-45's separate owner),
// never a tmpfs_t:file surface. SCOPE — a GLOBAL-TYPE grant (tmpfs_t:
// s0): not operation-scoped (the nsfs_t scope shape); the
// cross-operation gate stays mandatory. Deliberately NOT granted:
// write/getattr/setattr/link/rename/relabelfrom/relabelto or any other
// lnk_file permission on this pair (each a distinct hook — the link()
// stage's own link permission is NOT this create, and the setupNet
// replacement stages' write hooks stay ungranted), any
// dir/file/filesystem permission, any other type's lnk_file surface,
// any other class, any other subject.
func TestSELinuxPolicyRootlesskitTmpfsSymlink(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	pinnedSymlinkTriple := "allow docker_helper_rootlesskit_t tmpfs_t:lnk_file { create read unlink };"
	pinnedTmpfsDirPair := "allow docker_helper_rootlesskit_t tmpfs_t:dir { create mounton };"
	pinnedTmpfsFsMount := "allow docker_helper_rootlesskit_t tmpfs_t:filesystem mount;"
	pinnedTmpfsFileCreate := "allow docker_helper_rootlesskit_t tmpfs_t:file { create write open mounton };"
	if !strings.Contains(policy, pinnedSymlinkTriple) {
		t.Fatalf("the rootlesskit child domain's rebuild-symlink surface must be exact: %q", pinnedSymlinkTriple)
	}
	// symlinkTripleViolations returns one violation per line of module
	// text that breaks the grant invariants: exactly one allow rule may
	// name docker_helper_rootlesskit_t -> tmpfs_t:lnk_file, in the exact
	// brace-triple shape { create read unlink } (no bare single-perm
	// shape, no split rules, no reordering — { read create unlink } is a
	// different written shape, no missing member — the pre-4C-53
	// { create read } shape is the old boundary that must not return,
	// and unlink-only/create+unlink/read+unlink shapes are incomplete
	// hook sets — no fourth permission — write/getattr/setattr/link/
	// rename/relabel* are distinct hooks); no other subject may receive
	// tmpfs_t:lnk_file authority from this module; no tmpfs_t:file
	// surface may ride (the class confusion); the tmpfs_t:dir and
	// tmpfs_t:filesystem surfaces stay their own owners' exact rules.
	symlinkTripleViolations := func(text string) []string {
		var violations []string
		count := 0
		for _, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") {
				continue
			}
			switch {
			case strings.HasPrefix(trimmed, "allow docker_helper_rootlesskit_t tmpfs_t:lnk_file"):
				count++
				if trimmed != pinnedSymlinkTriple {
					violations = append(violations, "the rebuild-symlink grant must be the exact brace-triple lnk_file shape { create read unlink } (no bare shape, no split rules, no reorder, no missing member — the pre-4C-53 pair shape is the old unlink boundary — and no fourth permission — write/getattr/setattr/link/rename/relabel* are distinct hooks): "+trimmed)
				}
			case strings.HasPrefix(trimmed, "allow ") && strings.Contains(trimmed, " tmpfs_t:lnk_file"):
				violations = append(violations, "tmpfs_t lnk_file authority is unique to the rootlesskit child domain's pinned triple rule: "+trimmed)
			case strings.HasPrefix(trimmed, "allow docker_helper_rootlesskit_t tmpfs_t:file "):
				// The 4C-54/55: the tmpfs_t:file surface has its OWN
				// owner now (the replacement resolv.conf regular-file
				// surface rule, widened in place to the exact brace
				// triple { create write open }) — the class confusion
				// is no longer "any file-class rule"; the file surface
				// must be exactly the file owner's pinned triple rule,
				// and any other file shape is forbidden here. The
				// trailing space in the prefix keeps "tmpfs_t:file"
				// from matching "tmpfs_t:filesystem".
				if trimmed != pinnedTmpfsFileCreate {
					violations = append(violations, "the tmpfs_t:file surface belongs to the 4C-54/55/56 owner's exact brace quartet { create write open mounton }; any other file shape is forbidden here: "+trimmed)
				}
			case strings.HasPrefix(trimmed, "allow docker_helper_rootlesskit_t tmpfs_t:dir"):
				if trimmed != pinnedTmpfsDirPair {
					violations = append(violations, "the tmpfs_t:dir surface belongs to the 4C-46/47 owner's exact pair; any other dir shape is forbidden here: "+trimmed)
				}
			case strings.HasPrefix(trimmed, "allow docker_helper_rootlesskit_t tmpfs_t:filesystem"):
				if trimmed != pinnedTmpfsFsMount {
					violations = append(violations, "the tmpfs_t:filesystem surface belongs to the 4C-45 owner's exact bare-mount rule; any other filesystem shape is forbidden here: "+trimmed)
				}
			}
		}
		if count == 0 {
			violations = append(violations, "the rebuild-symlink grant (rootlesskit_t -> tmpfs_t:lnk_file { create read unlink }) is missing")
		} else if count > 1 {
			violations = append(violations, fmt.Sprintf("exactly one tmpfs_t:lnk_file grant may exist for the rootlesskit child domain, found %d", count))
		}
		return violations
	}
	if violations := symlinkTripleViolations(policy); len(violations) > 0 {
		t.Errorf("the committed policy violates the rebuild-symlink invariants: %v", violations)
	}
	// The replacement regressions: each replacement must APPLY and must
	// actually trip the invariants.
	for _, regressed := range []struct {
		name string
		rule string
	}{
		{"missing whole rule", ""},
		{"pre-4C-50 shape (bare create)", "allow docker_helper_rootlesskit_t tmpfs_t:lnk_file create;"},
		{"pre-4C-50 shape (brace create)", "allow docker_helper_rootlesskit_t tmpfs_t:lnk_file { create };"},
		{"pre-4C-53 shape (the 4C-52-era pair, missing unlink)", "allow docker_helper_rootlesskit_t tmpfs_t:lnk_file { create read };"},
		{"missing create (read-only bare shape)", "allow docker_helper_rootlesskit_t tmpfs_t:lnk_file read;"},
		{"missing create (read-only brace shape)", "allow docker_helper_rootlesskit_t tmpfs_t:lnk_file { read };"},
		{"unlink-only shape (missing create read)", "allow docker_helper_rootlesskit_t tmpfs_t:lnk_file unlink;"},
		{"unlink-only brace shape (missing create read)", "allow docker_helper_rootlesskit_t tmpfs_t:lnk_file { unlink };"},
		{"create unlink without read", "allow docker_helper_rootlesskit_t tmpfs_t:lnk_file { create unlink };"},
		{"read unlink without create", "allow docker_helper_rootlesskit_t tmpfs_t:lnk_file { read unlink };"},
		{"write instead of read", "allow docker_helper_rootlesskit_t tmpfs_t:lnk_file { create write };"},
		{"getattr instead of read", "allow docker_helper_rootlesskit_t tmpfs_t:lnk_file { create getattr };"},
		{"write instead of unlink", "allow docker_helper_rootlesskit_t tmpfs_t:lnk_file { create read write };"},
		{"getattr instead of unlink", "allow docker_helper_rootlesskit_t tmpfs_t:lnk_file { create read getattr };"},
		{"setattr instead of unlink", "allow docker_helper_rootlesskit_t tmpfs_t:lnk_file { create read setattr };"},
		{"link instead of unlink", "allow docker_helper_rootlesskit_t tmpfs_t:lnk_file { create read link };"},
		{"rename instead of unlink", "allow docker_helper_rootlesskit_t tmpfs_t:lnk_file { create read rename };"},
		{"create read unlink write brace set", "allow docker_helper_rootlesskit_t tmpfs_t:lnk_file { create read unlink write };"},
		{"create read unlink getattr brace set", "allow docker_helper_rootlesskit_t tmpfs_t:lnk_file { create read unlink getattr };"},
		{"create read unlink link brace set", "allow docker_helper_rootlesskit_t tmpfs_t:lnk_file { create read unlink link };"},
		{"create read unlink rename brace set", "allow docker_helper_rootlesskit_t tmpfs_t:lnk_file { create read unlink rename };"},
		{"duplicate identical rule", pinnedSymlinkTriple + "\n" + pinnedSymlinkTriple},
		{"parallel pair rule (brace form)", pinnedSymlinkTriple + "\nallow docker_helper_rootlesskit_t tmpfs_t:lnk_file { create read };"},
		{"split into two bare rules (create, read)", "allow docker_helper_rootlesskit_t tmpfs_t:lnk_file create;\nallow docker_helper_rootlesskit_t tmpfs_t:lnk_file read;"},
		{"split into two bare rules (read, create)", "allow docker_helper_rootlesskit_t tmpfs_t:lnk_file read;\nallow docker_helper_rootlesskit_t tmpfs_t:lnk_file create;"},
		{"split into bare create and parallel brace-read rule", "allow docker_helper_rootlesskit_t tmpfs_t:lnk_file create;\nallow docker_helper_rootlesskit_t tmpfs_t:lnk_file { read };"},
		{"split into bare read and parallel brace-unlink rule", "allow docker_helper_rootlesskit_t tmpfs_t:lnk_file read;\nallow docker_helper_rootlesskit_t tmpfs_t:lnk_file { unlink };"},
		{"reordered brace content (read create unlink)", "allow docker_helper_rootlesskit_t tmpfs_t:lnk_file { read create unlink };"},
		{"wrong class (tmpfs_t:file read)", "allow docker_helper_rootlesskit_t tmpfs_t:file read;"},
		{"wrong class (tmpfs_t:dir read)", "allow docker_helper_rootlesskit_t tmpfs_t:dir read;"},
		{"wrong target type (tmp_t)", "allow docker_helper_rootlesskit_t tmp_t:lnk_file { create read unlink };"},
		{"wrong target type (etc_t)", "allow docker_helper_rootlesskit_t etc_t:lnk_file { create read unlink };"},
	} {
		mutated := strings.Replace(policy, pinnedSymlinkTriple, regressed.rule, 1)
		applied := func() bool {
			if regressed.rule == "" {
				return !strings.Contains(mutated, pinnedSymlinkTriple)
			}
			return strings.Contains(mutated, regressed.rule)
		}
		if !applied() {
			t.Errorf("the rebuild-symlink regression %q was not applied", regressed.name)
			continue
		}
		if len(symlinkTripleViolations(mutated)) == 0 {
			t.Errorf("the rebuild-symlink regression %q must fail the rebuild-symlink invariants", regressed.name)
		}
	}
	// The widening sweep: { create read unlink <X> } for every other
	// lnk_file permission must fail the invariants in every case (the
	// fourth-permission sweep; the third-permission sweep — unlink
	// replaced by another hook — is covered by the regressions above).
	for _, extra := range []string{
		"write", "getattr", "setattr", "lock", "relabelfrom", "relabelto",
		"append", "map", "link", "rename", "execute", "quotaon",
		"mounton", "audit_access", "open", "execmod",
	} {
		mutated := strings.Replace(policy, pinnedSymlinkTriple,
			fmt.Sprintf("allow docker_helper_rootlesskit_t tmpfs_t:lnk_file { create read unlink %s };", extra), 1)
		if !strings.Contains(mutated, fmt.Sprintf("allow docker_helper_rootlesskit_t tmpfs_t:lnk_file { create read unlink %s };", extra)) {
			t.Errorf("the rebuild-symlink widening +%s was not applied", extra)
			continue
		}
		if len(symlinkTripleViolations(mutated)) == 0 {
			t.Errorf("the rebuild-symlink widening +%s must fail the rebuild-symlink invariants", extra)
		}
	}
	// The subject regressions: no other domain may gain tmpfs_t lnk_file
	// authority, appended beside the real grant.
	for _, mut := range []struct {
		name string
		rule string
	}{
		{"tmpfs lnk_file triple for the manager", "allow docker_helper_builder_t tmpfs_t:lnk_file { create read unlink };"},
		{"tmpfs lnk_file triple for the launcher", "allow docker_helper_builder_launcher_t tmpfs_t:lnk_file { create read unlink };"},
		{"tmpfs lnk_file triple for the network helper", "allow docker_helper_slirp4netns_t tmpfs_t:lnk_file { create read unlink };"},
		{"tmpfs lnk_file triple for the daemon", "allow docker_helper_t tmpfs_t:lnk_file { create read unlink };"},
		{"tmpfs lnk_file bare unlink for the manager", "allow docker_helper_builder_t tmpfs_t:lnk_file unlink;"},
	} {
		if len(symlinkTripleViolations(policy+"\n"+mut.rule)) == 0 {
			t.Errorf("mutation %q must trip the rebuild-symlink invariants", mut.name)
		}
	}
}

// TestSELinuxPolicyRootlesskitTmpfsFile owns the whole evidenced module
// surface of the replacement /etc/resolv.conf regular-file creation:
// docker_helper_rootlesskit_t -> tmpfs_t:file = exactly the brace
// quartet { create write open mounton } (4C-54 granted exactly
// { create }; 4C-55 widened the SAME rule in place with the combined
// write|open boundary; 4C-56 widened it again in place with the bind
// mount's mounton boundary — one owner, no second rule). A NEW
// pair/class surface — never merged into the tmpfs_t:lnk_file
// { create read unlink } triple (the 4C-48/50/53 owner), the
// tmpfs_t:dir { create mounton } pair (the 4C-46/47 owner), or the
// tmpfs_t:filesystem mount (the 4C-45 owner).
//
// Live enforcing evidence, canonical 4C-53 run 37350350345: with the
// lnk_file unlink removal hook granted, the resolv-replacement stage's
// RemoveAll completed (the rebuilt destination symlink actually
// removed: the AT_FDCWD unlinkat("/etc/resolv.conf", 0) pair ret 0x0 at
// trace-ts 234.517271..234.517283; the fresh run's first pass was
// legitimately -ENOENT — RemoveAll's own contract makes "the path does
// not exist" a completed removal) and the flow's very next production
// step — the replacement file's own creation — failed at the file's own
// create hook:
//
//	sys_openat(dfd: AT_FDCWD, filename: "/etc/resolv.conf",
//	flags: O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC, mode: 0644)
//	enter trace-ts 234.517284, exit 234.517318
//
// with the denial INSIDE the openat(2) window (trace-ts 234.517307,
// 11µs before the failing openat exit; T0 = the attach at trace-ts
// 234.476447, the failing exit at T0+0.041s, no later production
// progress): requested=0x8 denied=0x8 audited=0x8 result=-13 (EACCES)
// scontext=system_u:system_r:docker_helper_rootlesskit_t:s0:c1
// tcontext=system_u:object_r:tmpfs_t:s0 tclass=file.
//
// THE DECODER CORRECTION this owner pins: the kernel's AVC bitmap for
// the file class follows COMMON_FILE_PERMS — ioctl=0x1 read=0x2
// write=0x4 create=0x8 getattr=0x10 — the same kernel-classmap order
// every live-proven association of this staircase uses. Raw 0x8 on
// tclass=file is the CREATE hook, not write (the 4C-53 deliverable's
// raw {write} decode was produced from the loaded policy's perms-file
// VALUES — the policy's own numbering, with the distro's swapon entry
// diverging from the kernel's file common — and is corrected; the
// classmap fixture below and TestSELinuxPermissionKernelClassmapDecode
// pin the authoritative decode).
//
// THE 4C-55 COMBINED-BOUNDARY DELTA this owner pins: the canonical
// 4C-54 run 37370262779's SAME openat(O_CREAT) window (enter trace-ts
// 186.870735, exit 186.870759, ret 0xfffffffffffffff3, who exe-24175)
// carried ONE combined decision, trace-ts 186.870752: requested=0x40004
// denied=0x40004 audited=0x40004 result=-13 (EACCES)
// tcontext=system_u:object_r:tmpfs_t:s0 tclass=file — decoded per
// COMMON_FILE_PERMS as exactly { write open } (write=bit 2, open=bit
// 18). One audited decision, denied simultaneously, inside one terminal
// openat, neither permission ever granted before — one evidenced
// boundary, widened as one grant, no one-bit-per-phase split and no bit
// beyond the denied mask. The hooks: the open-completion hook
// (security_file_open → selinux_file_open) requests FILE__OPEN with the
// f_mode-derived FILE__WRITE in ONE check; the kernel's own do_open()
// strips O_TRUNC and zeroes acc_mode for freshly created (FMODE_CREATED)
// files, so the O_TRUNC setattr hook (0x20) is NOT on the fresh-file
// path and the openat returns fd >= 0 once create+write+open are
// granted. Deliberately NOT granted: read/getattr/setattr/append/map/
// unlink/link/rename/execute/lock or any other file permission — each
// a distinct hook, and this is deliberately NOT the typical file-RW
// bundle (read stays ungranted: the file is written blind, never read
// back); the fd is REQUIRED for the 4C-55 recreate milestone (the
// replacement regular file successfully created/opened), while the
// write(2) syscall is NOT (the SELinux file:write permission was
// already checked at the open-completion hook via the file's f_mode;
// a zero-length payload legitimately has no write(2)).
//
// THE 4C-56 MOUNTON DELTA this owner pins: the canonical 4C-55 run
// 37414244341's SAME replacement stage completed the whole recreate
// chain (the resolv openat ret 0x3 = fd 3 at trace-ts
// 173.273944..173.273963 with the zero-length write ret 0x0 and the
// close ret 0x0; the hosts equivalents on the SAME surfaces: the
// unlinkat ret 0x0 on the standing lnk_file unlink, the openat ret 0x3
// with NO denial) and then failed at the flow's next production step —
// the generated-file bind mount:
//
//	sys_mount(dev_name: ... "/var/lib/docker-helper-builder/ops/
//	op_2290e535.../resolv.conf", dir_name: ... "/etc/resolv.conf",
//	flags: 0x1000 (MS_BIND), data: 0)
//	enter trace-ts 173.274006, exit 173.274025
//
// with the denial INSIDE the mount(2) window (trace-ts 173.274015,
// 10µs before the failing mount exit; T0 = the attach at trace-ts
// 173.241903, the failing exit at T0+0.032s, no later production
// progress): requested=0x10000 denied=0x10000 audited=0x10000
// result=-13 (EACCES)
// scontext=system_u:system_r:docker_helper_rootlesskit_t:s0:c1
// tcontext=system_u:object_r:tmpfs_t:s0 tclass=file. The hook:
// security_mount → selinux_mount → path_has_perm() on the MOUNTPOINT
// — FILE__MOUNTON = bit 16 = 0x10000 of COMMON_FILE_PERMS (quotaon bit
// 15 = 0x8000, audit_access bit 17 = 0x20000, open bit 18 = 0x40000);
// the denial's tcontext is the just-recreated replacement file's own
// LIVE type (tmpfs_t — the created inode inherited the parent dir's
// type; not a pathname-derived assumption). The source-side lookup ran
// before and passed (no source-side denial exists in the window; no
// source-side permission is granted here). SCOPE CAVEAT: type-wide TE
// authority — NOT path-scoped, NOT operation-scoped (tmpfs_t:s0
// carries no per-operation MCS category); the acceptance re-proves per
// canonical run: the holder's mount namespace is its own and distinct
// from every manager-side reference, the recursive-private propagation
// pair precedes the moves, and the host-side mount table stays CLEAN.
// PROVEN: the observed mount operation is confined to the production
// holder's private mount namespace. NOT PROVEN: tmpfs_t:file mounton
// is cross-operation safe as type-wide TE authority (the
// cross-operation gate stays OPEN/Critical; the Release GO stays
// CLOSED).
func TestSELinuxPolicyRootlesskitTmpfsFile(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	pinnedTmpfsFileSurface := "allow docker_helper_rootlesskit_t tmpfs_t:file { create write open mounton };"
	pinnedSymlinkTriple := "allow docker_helper_rootlesskit_t tmpfs_t:lnk_file { create read unlink };"
	pinnedTmpfsDirPair := "allow docker_helper_rootlesskit_t tmpfs_t:dir { create mounton };"
	pinnedTmpfsFsMount := "allow docker_helper_rootlesskit_t tmpfs_t:filesystem mount;"
	pinnedNetconfPair := "allow docker_helper_rootlesskit_t net_conf_t:file { read open };"
	if !strings.Contains(policy, pinnedTmpfsFileSurface) {
		t.Fatalf("the rootlesskit child domain's replacement-file surface must be exact: %q", pinnedTmpfsFileSurface)
	}
	// fileSurfaceViolations returns one violation per line of module
	// text that breaks the grant invariants: exactly one allow rule may
	// name docker_helper_rootlesskit_t -> tmpfs_t:file, in the exact
	// brace-quartet shape { create write open mounton } (no bare
	// single-perm shape — mounton-only is the pre-4C-56 boundary; no
	// pre-4C-56 triple shape — { create write open } is the old
	// boundary that must not return; no missing member — any
	// three-of-four set is an incomplete hook set, and the 4C-54
	// phase's own forbidden shape { create write } stays forbidden as
	// the missing-open form; no fifth permission — read/getattr/
	// setattr/append/map/unlink/link/rename/execute/lock are distinct
	// hooks and this is deliberately NOT the file-RW bundle; no split
	// rules — bare or brace pairs reconstruct the same surface as
	// separate grants; no duplicate; no reorder — a different written
	// shape). No other subject may receive tmpfs_t:file
	// authority from this module; the lnk_file/dir/filesystem surfaces
	// stay their own owners' exact rules; the net_conf_t:file pair
	// stays the 4C-51/52 owner's exact rule.
	fileSurfaceViolations := func(text string) []string {
		var violations []string
		count := 0
		for _, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") {
				continue
			}
			switch {
			// "file " (with the trailing space) — "tmpfs_t:file" is a
			// prefix of "tmpfs_t:filesystem"; the class token's own
			// boundary discriminates them.
			case strings.HasPrefix(trimmed, "allow docker_helper_rootlesskit_t tmpfs_t:file "):
				count++
				if trimmed != pinnedTmpfsFileSurface {
					violations = append(violations, "the replacement-file grant must be the exact brace quartet { create write open mounton } (no bare shape — the pre-4C-56 mounton-only boundary, no pre-4C-56 triple — { create write open } is the old boundary that must not return, no split rules, no duplicate, no reorder, no missing member — any three-of-four set is an incomplete hook set, no fifth permission — read/getattr/setattr/append/map/unlink/link/rename/execute/lock are distinct hooks and this is deliberately NOT the file-RW bundle): "+trimmed)
				}
			case strings.HasPrefix(trimmed, "allow ") && strings.Contains(trimmed, " tmpfs_t:file "):
				violations = append(violations, "tmpfs_t file authority is unique to the rootlesskit child domain's pinned replacement-file surface rule: "+trimmed)
			case strings.HasPrefix(trimmed, "allow docker_helper_rootlesskit_t tmpfs_t:lnk_file"):
				if trimmed != pinnedSymlinkTriple {
					violations = append(violations, "the tmpfs_t:lnk_file surface belongs to the 4C-48/50/53 owner's exact triple; any other lnk_file shape is forbidden here: "+trimmed)
				}
			case strings.HasPrefix(trimmed, "allow docker_helper_rootlesskit_t tmpfs_t:dir"):
				if trimmed != pinnedTmpfsDirPair {
					violations = append(violations, "the tmpfs_t:dir surface belongs to the 4C-46/47 owner's exact pair; any other dir shape is forbidden here: "+trimmed)
				}
			case strings.HasPrefix(trimmed, "allow docker_helper_rootlesskit_t tmpfs_t:filesystem"):
				if trimmed != pinnedTmpfsFsMount {
					violations = append(violations, "the tmpfs_t:filesystem surface belongs to the 4C-45 owner's exact bare-mount rule; any other filesystem shape is forbidden here: "+trimmed)
				}
			case strings.HasPrefix(trimmed, "allow docker_helper_rootlesskit_t net_conf_t:file"):
				if trimmed != pinnedNetconfPair {
					violations = append(violations, "the net_conf_t:file surface belongs to the 4C-51/52 owner's exact pair; any other net_conf file shape is forbidden here: "+trimmed)
				}
			}
		}
		if count == 0 {
			violations = append(violations, "the replacement-file surface grant (rootlesskit_t -> tmpfs_t:file { create write open mounton }) is missing")
		} else if count > 1 {
			violations = append(violations, fmt.Sprintf("exactly one tmpfs_t:file grant may exist for the rootlesskit child domain, found %d", count))
		}
		return violations
	}
	if violations := fileSurfaceViolations(policy); len(violations) > 0 {
		t.Errorf("the committed policy violates the replacement-file surface invariants: %v", violations)
	}
	// The replacement regressions: each replacement must APPLY and must
	// actually trip the invariants.
	for _, regressed := range []struct {
		name string
		rule string
	}{
		{"missing whole rule", ""},
		{"the pre-4C-55 bare create shape", "allow docker_helper_rootlesskit_t tmpfs_t:file create;"},
		{"the pre-4C-55 brace-create shape", "allow docker_helper_rootlesskit_t tmpfs_t:file { create };"},
		{"the pre-4C-56 triple shape (the old boundary must not return)", "allow docker_helper_rootlesskit_t tmpfs_t:file { create write open };"},
		{"missing mounton (create write open)", "allow docker_helper_rootlesskit_t tmpfs_t:file { create write open };"},
		{"missing create (write open mounton)", "allow docker_helper_rootlesskit_t tmpfs_t:file { write open mounton };"},
		{"missing write (create open mounton)", "allow docker_helper_rootlesskit_t tmpfs_t:file { create open mounton };"},
		{"missing open (create write mounton)", "allow docker_helper_rootlesskit_t tmpfs_t:file { create write mounton };"},
		{"mounton-only", "allow docker_helper_rootlesskit_t tmpfs_t:file mounton;"},
		{"mounton replaced by getattr", "allow docker_helper_rootlesskit_t tmpfs_t:file { create write open getattr };"},
		{"mounton replaced by setattr", "allow docker_helper_rootlesskit_t tmpfs_t:file { create write open setattr };"},
		{"mounton replaced by relabelto", "allow docker_helper_rootlesskit_t tmpfs_t:file { create write open relabelto };"},
		{"fifth perm getattr", "allow docker_helper_rootlesskit_t tmpfs_t:file { create write open mounton getattr };"},
		{"fifth perm setattr", "allow docker_helper_rootlesskit_t tmpfs_t:file { create write open mounton setattr };"},
		{"fifth perm unlink", "allow docker_helper_rootlesskit_t tmpfs_t:file { create write open mounton unlink };"},
		{"duplicate identical rule", pinnedTmpfsFileSurface + "\n" + pinnedTmpfsFileSurface},
		{"parallel brace rule", pinnedTmpfsFileSurface + "\nallow docker_helper_rootlesskit_t tmpfs_t:file { create write open mounton };"},
		{"reordered brace quartet", "allow docker_helper_rootlesskit_t tmpfs_t:file { mounton open write create };"},
		{"split into bare mounton and parallel brace triple", "allow docker_helper_rootlesskit_t tmpfs_t:file mounton;\nallow docker_helper_rootlesskit_t tmpfs_t:file { create write open };"},
		{"split into two brace pairs", "allow docker_helper_rootlesskit_t tmpfs_t:file { create write };\nallow docker_helper_rootlesskit_t tmpfs_t:file { open mounton };"},
		{"wrong class (tmpfs_t:dir mounton)", "allow docker_helper_rootlesskit_t tmpfs_t:dir mounton;"},
		{"wrong class (tmpfs_t:lnk_file mounton)", "allow docker_helper_rootlesskit_t tmpfs_t:lnk_file mounton;"},
		{"wrong target type (tmp_t)", "allow docker_helper_rootlesskit_t tmp_t:file { create write open mounton };"},
		{"wrong target type (net_conf_t)", "allow docker_helper_rootlesskit_t net_conf_t:file { create write open mounton };"},
	} {
		mutated := strings.Replace(policy, pinnedTmpfsFileSurface, regressed.rule, 1)
		applied := func() bool {
			if regressed.rule == "" {
				return !strings.Contains(mutated, pinnedTmpfsFileSurface)
			}
			return strings.Contains(mutated, regressed.rule)
		}
		if !applied() {
			t.Errorf("the replacement-file surface regression %q was not applied", regressed.name)
			continue
		}
		if len(fileSurfaceViolations(mutated)) == 0 {
			t.Errorf("the replacement-file surface regression %q must fail the replacement-file surface invariants", regressed.name)
		}
	}
	// The widening sweep: { create write open mounton <X> } for every
	// other file-class permission must fail the invariants in every
	// case (the fifth-permission sweep; the single/pair/triple
	// replacements are covered by the regressions above).
	for _, extra := range []string{
		"ioctl", "read", "getattr", "setattr", "lock",
		"relabelfrom", "relabelto", "append", "map", "unlink", "link",
		"rename", "execute", "quotaon", "audit_access",
		"execmod", "watch", "watch_mount", "watch_sb",
		"watch_with_perm", "watch_reads", "watch_mountns",
		"execute_no_trans", "entrypoint",
	} {
		mutated := strings.Replace(policy, pinnedTmpfsFileSurface,
			fmt.Sprintf("allow docker_helper_rootlesskit_t tmpfs_t:file { create write open mounton %s };", extra), 1)
		if !strings.Contains(mutated, fmt.Sprintf("allow docker_helper_rootlesskit_t tmpfs_t:file { create write open mounton %s };", extra)) {
			t.Errorf("the replacement-file widening +%s was not applied", extra)
			continue
		}
		if len(fileSurfaceViolations(mutated)) == 0 {
			t.Errorf("the replacement-file widening +%s must fail the replacement-file surface invariants", extra)
		}
	}
	// The subject regressions: no other domain may gain tmpfs_t file
	// authority, appended beside the real grant.
	for _, mut := range []struct {
		name string
		rule string
	}{
		{"tmpfs file quartet for the manager", "allow docker_helper_builder_t tmpfs_t:file { create write open mounton };"},
		{"tmpfs file quartet for the launcher", "allow docker_helper_builder_launcher_t tmpfs_t:file { create write open mounton };"},
		{"tmpfs file quartet for the network helper", "allow docker_helper_slirp4netns_t tmpfs_t:file { create write open mounton };"},
		{"tmpfs file quartet for the daemon", "allow docker_helper_t tmpfs_t:file { create write open mounton };"},
		{"tmpfs file bare mounton for the manager", "allow docker_helper_builder_t tmpfs_t:file mounton;"},
		{"tmpfs file bare write for the manager", "allow docker_helper_builder_t tmpfs_t:file write;"},
		{"tmpfs file bare create for the manager (the old boundary)", "allow docker_helper_builder_t tmpfs_t:file create;"},
	} {
		if len(fileSurfaceViolations(policy+"\n"+mut.rule)) == 0 {
			t.Errorf("mutation %q must trip the replacement-file surface invariants", mut.name)
		}
	}
}

// TestSELinuxPolicyRootlesskitNetconfFile owns the whole evidenced module
// surface of the resolved /etc/hosts configuration-file read:
// docker_helper_rootlesskit_t -> net_conf_t:file = exactly { read }. The
// RESOLVED TARGET's own regular-file read after the 4C-50 link-traversal
// read passed: the rebuilt /etc/hosts symlink (tmpfs_t:lnk_file, the
// 4C-48/4C-50 pair's owner) traversal succeeded and the SAME
// openat("/etc/hosts", O_RDONLY|O_CLOEXEC) advanced into the resolved
// object's own file-class mediation.
//
// Live enforcing evidence, canonical 4C-50 run 37264978329: the kernel
// decision INSIDE the openat window (trace-ts 279.786326, 13µs before the
// failing exit 279.786339; T0 = the attach at trace-ts 279.762339):
// requested=0x2 denied=0x2 audited=0x2 result=-13 (EACCES)
// scontext=system_u:system_r:docker_helper_rootlesskit_t:s0:c1
// tcontext=system_u:object_r:net_conf_t:s0 tclass=file, with the direct
// userspace failure "[rootlesskit:child ] error: open /etc/hosts:
// permission denied." and exit_group(1). Confirmed in three observations:
// the 4C-50 harness run 37263373116's canonical window (c1, exe-3796,
// trace-ts 181.091658, the machinery's STARTUP-CAUSAL owner record), the
// canonical run's own window (c1), and the canonical run's companion
// dontaudit-disabled window (c2, exe-15530, trace-ts 379.143815).
//
// The target type is LIVE-PROVEN — the kernel's own tcontext for the
// RESOLVED object (the original /etc/hosts entry behind the rebuilt
// symlink, the moved original /etc tree's label net_conf_t), never a
// pathname inference. The class is the evidence — file, never
// net_conf_t:lnk_file (the traversal's own hook, the tmpfs_t pair's
// owner) and never net_conf_t:dir. The OPEN completion hook ({ open } —
// the separate two-hook open structure the 4C-11/4C-32 boundaries
// proved) is NOT granted here: if it materializes live it owns the next
// phase. SCOPE — a GLOBAL-TYPE grant (net_conf_t:s0, the distro's
// /etc-network-configuration file label): not operation-scoped (the
// nsfs/tmpfs scope shape); the cross-operation gate stays OPEN/Critical.
// Deliberately NOT granted: open/getattr/write/append/lock/create/
// setattr/unlink/rename/link/execute/map/relabelfrom/relabelto or any
// other file permission on this pair, any net_conf_t lnk_file/dir
// surface, any other subject's bare-read shape (the daemon's own braced
// rule { read open getattr } is the prior live-evidenced contribution
// and stays intact), any other class, any other subject.
func TestSELinuxPolicyRootlesskitNetconfFile(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	pinnedNetconfPair := "allow docker_helper_rootlesskit_t net_conf_t:file { read open };"
	pinnedDaemonNetconf := "allow docker_helper_t net_conf_t:file { read open getattr };"
	pinnedSlirpNetconf := "allow docker_helper_slirp4netns_t net_conf_t:file { read open getattr };"
	if !strings.Contains(policy, pinnedNetconfPair) {
		t.Fatalf("the rootlesskit child domain's resolved-/etc read-open pair must be exact: %q", pinnedNetconfPair)
	}
	if !strings.Contains(policy, pinnedSlirpNetconf) {
		t.Fatalf("the slirp4netns relay resolver-config rule must carry the measured getattr: %q", pinnedSlirpNetconf)
	}
	// netconfPairViolations returns one violation per line of module text
	// that breaks the pair invariants: exactly one allow rule may name
	// docker_helper_rootlesskit_t -> net_conf_t:file, in the exact brace
	// pair shape { read open } (the 4C-50 read evidence and the 4C-51
	// open evidence are the pair's two recorded provenances; no bare
	// single-perm form, no split read/open rules, no reordered brace
	// form, no second rule — getattr/write/append/setattr/create/unlink/
	// rename/link/execute/map/relabel* are distinct hooks, and the
	// pre-4C-52 read-only shape is the old boundary that must not
	// return); no other subject may name net_conf_t:file with anything
	// but the daemon's braced { read open getattr } rule (the prior
	// live-evidenced contribution, exactly once); no net_conf_t:lnk_file
	// or net_conf_t:dir surface may exist for any subject (the class
	// confusion).
	netconfPairViolations := func(text string) []string {
		var violations []string
		pairCount := 0
		daemonCount := 0
		slirpCount := 0
		for _, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") {
				continue
			}
			switch {
			case strings.HasPrefix(trimmed, "allow docker_helper_rootlesskit_t net_conf_t:file"):
				pairCount++
				if trimmed != pinnedNetconfPair {
					violations = append(violations, "the resolved-/etc read-open pair must be the exact brace pair shape (no bare single-perm form, no split read/open rules, no reordering, no second rule — getattr/write/append/setattr/create/unlink/rename/link/execute/map/relabel* are distinct hooks): "+trimmed)
				}
			case strings.HasPrefix(trimmed, "allow ") && strings.Contains(trimmed, " net_conf_t:file"):
				switch {
				case trimmed == pinnedDaemonNetconf:
					daemonCount++
				case trimmed == pinnedSlirpNetconf:
					// R7 (run 38985262949): the relay's upstream resolver
					// configuration read — the DNS relay cannot forward
					// without reading the host's resolver config. R7-F12-P17
					// (runs 50420377197 / 50426589248): the relay's
					// get_dns_addr() stats the same config once per second
					// after its first parse and silently drops the query on
					// the denied stat — the getattr is part of the pair.
					slirpCount++
				default:
					violations = append(violations, "the module's net_conf_t:file surfaces are the rootlesskit pair, the daemon's braced rule and the R7 slirp4netns relay pair: "+trimmed)
				}
			case strings.HasPrefix(trimmed, "allow ") && strings.Contains(trimmed, " net_conf_t:lnk_file"):
				violations = append(violations, "the class confusion is forbidden — the lnk_file class surface of net_conf_t is not this pair: "+trimmed)
			case strings.HasPrefix(trimmed, "allow ") && strings.Contains(trimmed, " net_conf_t:dir"):
				violations = append(violations, "the class confusion is forbidden — the dir class surface of net_conf_t is not this pair: "+trimmed)
			}
		}
		if pairCount == 0 {
			violations = append(violations, "the resolved-/etc read-open pair (rootlesskit_t -> net_conf_t:file { read open }) is missing")
		} else if pairCount > 1 {
			violations = append(violations, fmt.Sprintf("exactly one net_conf_t:file read-open pair may exist for the rootlesskit child domain, found %d", pairCount))
		}
		if daemonCount != 1 {
			violations = append(violations, fmt.Sprintf("the module's own standing daemon net_conf_t read-open-getattr rule must appear exactly once, found %d", daemonCount))
		}
		if slirpCount != 1 {
			violations = append(violations, fmt.Sprintf("the R7 slirp4netns relay resolver-config pair must appear exactly once, found %d", slirpCount))
		}
		return violations
	}
	if violations := netconfPairViolations(policy); len(violations) > 0 {
		t.Errorf("the committed policy violates the resolved-/etc pair invariants: %v", violations)
	}
	// The replacement regressions: each replacement must APPLY and must
	// actually trip the invariants.
	for _, regressed := range []struct {
		name string
		rule string
	}{
		{"missing whole rule", ""},
		{"pre-4C-52 read-only shape (missing open)", "allow docker_helper_rootlesskit_t net_conf_t:file read;"},
		{"open-only shape (missing read)", "allow docker_helper_rootlesskit_t net_conf_t:file open;"},
		{"getattr instead of open", "allow docker_helper_rootlesskit_t net_conf_t:file { read getattr };"},
		{"write instead of open", "allow docker_helper_rootlesskit_t net_conf_t:file { read write };"},
		{"execute instead of open", "allow docker_helper_rootlesskit_t net_conf_t:file { read execute };"},
		{"read open getattr bundle", "allow docker_helper_rootlesskit_t net_conf_t:file { read open getattr };"},
		{"read open write", "allow docker_helper_rootlesskit_t net_conf_t:file { read open write };"},
		{"read open setattr", "allow docker_helper_rootlesskit_t net_conf_t:file { read open setattr };"},
		{"read open execute", "allow docker_helper_rootlesskit_t net_conf_t:file { read open execute };"},
		{"duplicate identical pair rule", pinnedNetconfPair + "\n" + pinnedNetconfPair},
		{"parallel pair rule", pinnedNetconfPair + "\nallow docker_helper_rootlesskit_t net_conf_t:file { open read };"},
		{"reordered brace form (open read)", "allow docker_helper_rootlesskit_t net_conf_t:file { open read };"},
		{"split read/open bare rules", "allow docker_helper_rootlesskit_t net_conf_t:file read;\nallow docker_helper_rootlesskit_t net_conf_t:file open;"},
		{"wrong class (net_conf_t:lnk_file open)", "allow docker_helper_rootlesskit_t net_conf_t:lnk_file open;"},
		{"wrong class (net_conf_t:dir open)", "allow docker_helper_rootlesskit_t net_conf_t:dir open;"},
		{"wrong target type (tmpfs_t)", "allow docker_helper_rootlesskit_t tmpfs_t:file { read open };"},
		{"wrong target type (etc_t)", "allow docker_helper_rootlesskit_t etc_t:file { read open };"},
	} {
		mutated := strings.Replace(policy, pinnedNetconfPair, regressed.rule, 1)
		applied := func() bool {
			if regressed.rule == "" {
				return !strings.Contains(mutated, pinnedNetconfPair)
			}
			return strings.Contains(mutated, regressed.rule)
		}
		if !applied() {
			t.Errorf("the resolved-/etc pair regression %q was not applied", regressed.name)
			continue
		}
		if len(netconfPairViolations(mutated)) == 0 {
			t.Errorf("the resolved-/etc pair regression %q must fail the resolved-/etc pair invariants", regressed.name)
		}
	}
	// The slirp4netns relay rule regressions: the pre-measurement
	// { read open } shape and every widening beyond the measured
	// read-open-getattr set must trip the invariants.
	for _, regressed := range []struct {
		name string
		rule string
	}{
		{"pre-measurement pair (missing getattr)", "allow docker_helper_slirp4netns_t net_conf_t:file { read open };"},
		{"bare getattr instead of the pair", "allow docker_helper_slirp4netns_t net_conf_t:file getattr;"},
		{"pair plus write", "allow docker_helper_slirp4netns_t net_conf_t:file { read open getattr write };"},
		{"pair reordered", "allow docker_helper_slirp4netns_t net_conf_t:file { getattr open read };"},
		{"duplicate slirp rule", pinnedSlirpNetconf + "\n" + pinnedSlirpNetconf},
	} {
		mutated := strings.Replace(policy, pinnedSlirpNetconf, regressed.rule, 1)
		if !strings.Contains(mutated, regressed.rule) {
			t.Errorf("the slirp4netns relay rule regression %q was not applied", regressed.name)
			continue
		}
		if len(netconfPairViolations(mutated)) == 0 {
			t.Errorf("the slirp4netns relay rule regression %q must fail the resolved-/etc pair invariants", regressed.name)
		}
	}
	// The widening sweep: { read open <X> } for every other file
	// permission must fail the invariants in every case.
	for _, extra := range []string{
		"getattr", "setattr", "lock", "append", "create", "unlink", "link",
		"rename", "execute", "execute_no_trans", "map", "execmod", "ioctl",
		"audit_access", "mounton", "quotaon", "swapon", "entrypoint",
		"relabelfrom", "relabelto", "watch", "watch_mount", "watch_mountns",
		"watch_reads", "watch_sb", "watch_with_perm",
	} {
		mutated := strings.Replace(policy, pinnedNetconfPair,
			fmt.Sprintf("allow docker_helper_rootlesskit_t net_conf_t:file { read open %s };", extra), 1)
		if !strings.Contains(mutated, fmt.Sprintf("allow docker_helper_rootlesskit_t net_conf_t:file { read open %s };", extra)) {
			t.Errorf("the resolved-/etc pair widening +%s was not applied", extra)
			continue
		}
		if len(netconfPairViolations(mutated)) == 0 {
			t.Errorf("the resolved-/etc pair widening +%s must fail the resolved-/etc pair invariants", extra)
		}
	}
	// The subject regressions: no other domain may gain the pair shape,
	// appended beside the real pair rule.
	for _, mut := range []struct {
		name string
		rule string
	}{
		{"pair for the manager", "allow docker_helper_builder_t net_conf_t:file { read open };"},
		{"pair for the launcher", "allow docker_helper_builder_launcher_t net_conf_t:file { read open };"},
		{"pair for the network helper", "allow docker_helper_slirp4netns_t net_conf_t:file { read open getattr };"},
		{"pre-measurement pair for the network helper", "allow docker_helper_slirp4netns_t net_conf_t:file { read open };"},
		{"pair for the uid-map shim", "allow docker_helper_newuidmap_t net_conf_t:file { read open };"},
		{"bare open for the daemon", "allow docker_helper_t net_conf_t:file open;"},
		{"bare read for the daemon", "allow docker_helper_t net_conf_t:file read;"},
		{"brace read for the daemon", "allow docker_helper_t net_conf_t:file { read };"},
		{"duplicate daemon rule", "allow docker_helper_t net_conf_t:file { read open getattr };"},
	} {
		if len(netconfPairViolations(policy+"\n"+mut.rule)) == 0 {
			t.Errorf("mutation %q must trip the resolved-/etc pair invariants", mut.name)
		}
	}
}

// TestSELinuxPolicyRootlesskitCapset pins the R7-F12-P17 reference-
// environment roll's rootlesskit 3.4.0 grant: the stage-2 re-exec's
// capability-set update (Go's forkExec child CAPSET before the
// /proc/self/exe execve for the ambient set, and the child's
// dropInheritableAndAmbientCaps CAPSET) triggers selinux_capset's
// process:setcap check from docker_helper_rootlesskit_t to itself.
// Live enforcing AVC evidence (run 50760878052, rootlesskit-3.4.0-1.1 /
// kernel 7.3.9-1-default / selinux-policy-20261215-1.1): denied
// { setcap } comm="rootlesskit" scontext/tcontext
// docker_helper_rootlesskit_t:s0:c1 tclass=process permissive=0, the
// parent's "failed to start the child: fork/exec /proc/self/exe:
// permission denied". The grant is exactly the ONE bare canonical
// self:process singleton: no getcap, no other process permission, no
// explicit-target spelling, no braced/parallel form, no duplicate, and
// no other subject (the manager, launcher, network helper and UID/GID-
// map helpers get no process:setcap). The require block must declare
// the permission so the module resolves it.
func TestSELinuxPolicyRootlesskitCapset(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	pinnedSetcap := "allow docker_helper_rootlesskit_t self:process setcap;"
	pinnedRequire := "class process { transition siginh noatsecure rlimitinh sigkill setexec signull signal setpgid setcap };"
	if !strings.Contains(policy, pinnedSetcap) {
		t.Fatalf("the rootlesskit stage-2 re-exec capset grant must be exact: %q", pinnedSetcap)
	}
	if !strings.Contains(policy, pinnedRequire) {
		t.Fatalf("the module require block must declare process:setcap: %q", pinnedRequire)
	}
	// capsetViolations returns one violation per line of module text that
	// breaks the setcap invariants: exactly one process:setcap allow rule
	// may exist in the whole module and it must be the exact bare
	// canonical rootlesskit self singleton; no process:getcap rule may
	// exist; no other subject may hold process:setcap in any spelling.
	capsetViolations := func(text string) []string {
		var violations []string
		setcapCount := 0
		for _, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") {
				continue
			}
			if !strings.HasPrefix(trimmed, "allow ") {
				continue
			}
			if strings.Contains(trimmed, ":process") && strings.Contains(trimmed, "getcap") {
				violations = append(violations, "the module must hold no process:getcap grant (the measured permission is setcap only): "+trimmed)
			}
			if !strings.Contains(trimmed, ":process") {
				continue
			}
			if !strings.Contains(trimmed, "setcap") && !strings.Contains(trimmed, "{ setcap") && !strings.Contains(trimmed, " setcap }") {
				continue
			}
			setcapCount++
			if trimmed != pinnedSetcap {
				violations = append(violations, "the process:setcap authority must be exactly the bare rootlesskit self singleton (no braced form, no explicit target, no widening, no second rule, no other subject): "+trimmed)
			}
		}
		if setcapCount == 0 {
			violations = append(violations, "the rootlesskit stage-2 re-exec setcap singleton (docker_helper_rootlesskit_t self:process setcap) is missing")
		} else if setcapCount > 1 {
			violations = append(violations, fmt.Sprintf("exactly one process:setcap allow rule may exist, found %d", setcapCount))
		}
		return violations
	}
	if violations := capsetViolations(policy); len(violations) > 0 {
		t.Errorf("the committed policy violates the rootlesskit capset invariants: %v", violations)
	}
	// The replacement/removal regressions: each must APPLY and must trip.
	for _, regressed := range []struct {
		name string
		rule string
	}{
		{"missing whole rule", ""},
		{"braced singleton form", "allow docker_helper_rootlesskit_t self:process { setcap };"},
		{"explicit-target self spelling", "allow docker_helper_rootlesskit_t docker_helper_rootlesskit_t:process setcap;"},
		{"widened with getcap", "allow docker_helper_rootlesskit_t self:process { setcap getcap };"},
		{"widened with share", "allow docker_helper_rootlesskit_t self:process { setcap share };"},
		{"widened with setpgid", "allow docker_helper_rootlesskit_t self:process { setcap setpgid };"},
		{"widened with setexec", "allow docker_helper_rootlesskit_t self:process { setcap setexec };"},
		{"replaced by getcap only", "allow docker_helper_rootlesskit_t self:process getcap;"},
		{"wrong class (capability setpcap)", "allow docker_helper_rootlesskit_t self:capability setpcap;"},
		{"wrong class (cap_userns setcap)", "allow docker_helper_rootlesskit_t self:cap_userns setcap;"},
	} {
		mutated := strings.Replace(policy, pinnedSetcap, regressed.rule, 1)
		applied := func() bool {
			if regressed.rule == "" {
				return !strings.Contains(mutated, pinnedSetcap)
			}
			return strings.Contains(mutated, regressed.rule)
		}
		if !applied() {
			t.Errorf("the rootlesskit capset regression %q was not applied", regressed.name)
			continue
		}
		if len(capsetViolations(mutated)) == 0 {
			t.Errorf("the rootlesskit capset regression %q must fail the capset invariants", regressed.name)
		}
	}
	// The duplicate and parallel-rule regressions.
	for _, mut := range []struct {
		name string
		rule string
	}{
		{"duplicate identical singleton", pinnedSetcap + "\n" + pinnedSetcap},
		{"parallel explicit-target rule", pinnedSetcap + "\nallow docker_helper_rootlesskit_t docker_helper_rootlesskit_t:process setcap;"},
		{"parallel braced rule", pinnedSetcap + "\nallow docker_helper_rootlesskit_t self:process { setcap };"},
		{"parallel getcap rule", pinnedSetcap + "\nallow docker_helper_rootlesskit_t self:process getcap;"},
	} {
		if len(capsetViolations(policy+"\n"+mut.rule)) == 0 {
			t.Errorf("mutation %q must trip the rootlesskit capset invariants", mut.name)
		}
	}
	// The subject regressions: no other domain may hold process:setcap.
	for _, mut := range []struct {
		name string
		rule string
	}{
		{"setcap for the daemon", "allow docker_helper_t self:process setcap;"},
		{"setcap for the manager", "allow docker_helper_builder_t self:process setcap;"},
		{"setcap for the launcher", "allow docker_helper_builder_launcher_t self:process setcap;"},
		{"setcap for the buildkitd worker", "allow docker_helper_buildkitd_t self:process setcap;"},
		{"setcap for the network helper", "allow docker_helper_slirp4netns_t self:process setcap;"},
		{"setcap for the UID-map helper", "allow docker_helper_newuidmap_t self:process setcap;"},
		{"setcap for the GID-map helper", "allow docker_helper_newgidmap_t self:process setcap;"},
		{"cross-domain setcap to the manager", "allow docker_helper_rootlesskit_t docker_helper_builder_t:process setcap;"},
		{"cross-domain setcap to buildkitd", "allow docker_helper_rootlesskit_t docker_helper_buildkitd_t:process setcap;"},
	} {
		if len(capsetViolations(policy+"\n"+mut.rule)) == 0 {
			t.Errorf("mutation %q must trip the rootlesskit capset invariants", mut.name)
		}
	}
}

// TestSELinuxPolicyRootlesskitCgroupMounton pins the cgroup preservation
// move-mount's own grant: the rootlesskit child domain's move of its rksys
// bind onto /sys/fs/cgroup (the canonical 4C-48 run's denial: the MS_MOVE
// window's cgroup_t:dir mounton, mask 0x10000 = bit 16 of the kernel's
// static dir classmap, 12us before the failing exit). This is a NEW
// global target type pair with its own security scope, so the grant gets
// its own rule — never folded into the module's own standing cgroup_t:dir
// { search } rule (the P5-S1 cgroup2-root-walk contribution) or into any
// other mounton surface. cgroup_t:s0 is a global label and mounton is
// path-insensitive TE authority; the confinement of the observed mount
// side effect is the production holder's own mount namespace (the 4C-49
// gate's live proof), not this rule.
func TestSELinuxPolicyRootlesskitCgroupMounton(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	pinnedCgroupMounton := "allow docker_helper_rootlesskit_t cgroup_t:dir mounton;"
	pinnedCgroupSearch := "allow docker_helper_rootlesskit_t cgroup_t:dir { search };"
	pinnedCgroupFilePair := "allow docker_helper_rootlesskit_t cgroup_t:file { read open };"
	// The R7 cgroup2 statfs detection rung's buildkitd singleton: the ONE
	// module rule on the cgroup_t:filesystem class, a different subject
	// and a different surface from the rootlesskit move-mount grant.
	pinnedBuildkitdCgroupStatfs := "allow docker_helper_buildkitd_t cgroup_t:filesystem getattr;"
	if !strings.Contains(policy, pinnedCgroupMounton) {
		t.Fatalf("the rootlesskit child domain's cgroup move-mount surface must be exact: %q", pinnedCgroupMounton)
	}
	if !strings.Contains(policy, pinnedCgroupSearch) {
		t.Fatalf("the module's own standing cgroup2-root-walk rule must stay intact: %q", pinnedCgroupSearch)
	}
	if !strings.Contains(policy, pinnedCgroupFilePair) {
		t.Fatalf("the module's own standing cgroup file pair must stay intact: %q", pinnedCgroupFilePair)
	}
	// cgroupMountonViolations returns one violation per line of module
	// text that breaks the grant invariants: exactly one allow rule may
	// name docker_helper_rootlesskit_t -> cgroup_t:dir with the mounton
	// permission, in the exact bare shape (no brace form, no split
	// rules, no second mounton-naming rule — write/add_name/create/
	// remove_name/rmdir/rename/setattr/relabel* are distinct hooks);
	// no other subject may receive the cgroup_t:dir MOUNTON shape (the
	// module's own standing cgroup search/read surfaces for the daemon
	// and the builder are prior live-evidenced contributions, not part
	// of this grant); the standing search rule and the file pair must
	// each appear exactly once; no cgroup_t:file permission beyond the
	// standing pairs and no cgroup_t:filesystem surface beyond the ONE
	// buildkitd statfs detection getattr singleton may ride (the class
	// confusion; the rootlesskit child itself carries NO filesystem
	// surface).
	cgroupMountonViolations := func(text string) []string {
		var violations []string
		mountonCount := 0
		searchCount := 0
		fileCount := 0
		for _, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") {
				continue
			}
			switch {
			case strings.HasPrefix(trimmed, "allow docker_helper_rootlesskit_t cgroup_t:dir"):
				if strings.Contains(trimmed, "mounton") {
					mountonCount++
					if trimmed != pinnedCgroupMounton {
						violations = append(violations, "the cgroup move-mount grant must be the exact bare mounton shape (no brace form, no split rules, no second mounton permission — write/add_name/create/remove_name/rmdir/rename/setattr/relabel* are distinct hooks): "+trimmed)
					}
				} else if trimmed == pinnedCgroupSearch {
					searchCount++
				} else {
					violations = append(violations, "the standing cgroup2-root-walk rule is the only other cgroup_t:dir surface this module may carry: "+trimmed)
				}
			case strings.HasPrefix(trimmed, "allow ") && strings.Contains(trimmed, " cgroup_t:dir") && strings.Contains(trimmed, "mounton"):
				violations = append(violations, "the cgroup_t:dir mounton shape is unique to the rootlesskit child domain's pinned grant: "+trimmed)
			case strings.HasPrefix(trimmed, "allow docker_helper_rootlesskit_t cgroup_t:file"):
				fileCount++
				if trimmed != pinnedCgroupFilePair {
					violations = append(violations, "the standing cgroup file pair { read open } is the module's only cgroup_t:file surface for the rootlesskit child: "+trimmed)
				}
			case strings.HasPrefix(trimmed, "allow ") && strings.Contains(trimmed, " cgroup_t:file") && strings.Contains(trimmed, "mounton"):
				violations = append(violations, "no cgroup_t:file mounton shape may exist for any subject: "+trimmed)
			case strings.HasPrefix(trimmed, "allow docker_helper_rootlesskit_t cgroup_t:filesystem"):
				violations = append(violations, "the class confusion is forbidden — the filesystem class surface of cgroup_t is never the rootlesskit move-mount grant: "+trimmed)
			case strings.HasPrefix(trimmed, "allow ") && strings.Contains(trimmed, " cgroup_t:filesystem") && trimmed != pinnedBuildkitdCgroupStatfs:
				violations = append(violations, "the cgroup_t:filesystem surface has exactly ONE module rule — the buildkitd statfs detection getattr singleton (the R7 detection rung); any mount/remount/unmount write-family shape or second rule is the class confusion: "+trimmed)
			}
		}
		if mountonCount == 0 {
			violations = append(violations, "the cgroup move-mount grant (rootlesskit_t -> cgroup_t:dir mounton) is missing")
		} else if mountonCount > 1 {
			violations = append(violations, fmt.Sprintf("exactly one cgroup_t:dir mounton grant may exist for the rootlesskit child domain, found %d", mountonCount))
		}
		if searchCount != 1 {
			violations = append(violations, fmt.Sprintf("the module's own standing cgroup2-root-walk rule must appear exactly once, found %d", searchCount))
		}
		if fileCount != 1 {
			violations = append(violations, fmt.Sprintf("the module's own standing cgroup file pair must appear exactly once, found %d", fileCount))
		}
		return violations
	}
	if violations := cgroupMountonViolations(policy); len(violations) > 0 {
		t.Errorf("the committed policy violates the cgroup move-mount invariants: %v", violations)
	}
	// The replacement regressions: each replacement must APPLY and must
	// actually trip the invariants.
	for _, regressed := range []struct {
		name string
		rule string
	}{
		{"missing whole rule", ""},
		{"missing mounton (write-only shape)", "allow docker_helper_rootlesskit_t cgroup_t:dir write;"},
		{"write instead of mounton", "allow docker_helper_rootlesskit_t cgroup_t:dir write;"},
		{"relabelto instead of mounton", "allow docker_helper_rootlesskit_t cgroup_t:dir relabelto;"},
		{"create instead of mounton", "allow docker_helper_rootlesskit_t cgroup_t:dir create;"},
		{"setattr instead of mounton", "allow docker_helper_rootlesskit_t cgroup_t:dir setattr;"},
		{"mounton relabelto brace set", "allow docker_helper_rootlesskit_t cgroup_t:dir { mounton relabelto };"},
		{"mounton write brace set", "allow docker_helper_rootlesskit_t cgroup_t:dir { mounton write };"},
		{"mounton create brace set", "allow docker_helper_rootlesskit_t cgroup_t:dir { mounton create };"},
		{"duplicate identical rule", pinnedCgroupMounton + "\n" + pinnedCgroupMounton},
		{"parallel mounton rule (brace form)", pinnedCgroupMounton + "\nallow docker_helper_rootlesskit_t cgroup_t:dir { mounton };"},
		{"equivalent brace-single-perm shape", "allow docker_helper_rootlesskit_t cgroup_t:dir { mounton };"},
		{"wrong class (cgroup_t:filesystem mount)", "allow docker_helper_rootlesskit_t cgroup_t:filesystem mount;"},
		{"wrong class (cgroup_t:file mounton)", "allow docker_helper_rootlesskit_t cgroup_t:file mounton;"},
		{"wrong target type (root_t)", "allow docker_helper_rootlesskit_t root_t:dir mounton;"},
		{"wrong target type (tmp_t)", "allow docker_helper_rootlesskit_t tmp_t:dir mounton;"},
		{"wrong target type (etc_t)", "allow docker_helper_rootlesskit_t etc_t:dir mounton;"},
		{"wrong target type (tmpfs_t)", "allow docker_helper_rootlesskit_t tmpfs_t:dir mounton;"},
	} {
		mutated := strings.Replace(policy, pinnedCgroupMounton, regressed.rule, 1)
		applied := func() bool {
			if regressed.rule == "" {
				return !strings.Contains(mutated, pinnedCgroupMounton)
			}
			return strings.Contains(mutated, regressed.rule)
		}
		if !applied() {
			t.Errorf("the cgroup move-mount regression %q was not applied", regressed.name)
			continue
		}
		if len(cgroupMountonViolations(mutated)) == 0 {
			t.Errorf("the cgroup move-mount regression %q must fail the cgroup move-mount invariants", regressed.name)
		}
	}
	// The widening sweep: { mounton <X> } for every other dir permission
	// must fail the invariants in every case.
	for _, extra := range []string{
		"read", "write", "getattr", "setattr", "lock", "open", "append",
		"map", "execmod", "audit_access", "execute", "reparent", "create",
		"rmdir", "add_name", "remove_name", "rename", "relabelfrom",
		"relabelto", "search", "watch", "audit",
	} {
		mutated := strings.Replace(policy, pinnedCgroupMounton,
			fmt.Sprintf("allow docker_helper_rootlesskit_t cgroup_t:dir { mounton %s };", extra), 1)
		if !strings.Contains(mutated, fmt.Sprintf("allow docker_helper_rootlesskit_t cgroup_t:dir { mounton %s };", extra)) {
			t.Errorf("the cgroup move-mount widening +%s was not applied", extra)
			continue
		}
		if len(cgroupMountonViolations(mutated)) == 0 {
			t.Errorf("the cgroup move-mount widening +%s must fail the cgroup move-mount invariants", extra)
		}
	}
	// The subject regressions: no other domain may gain cgroup_t dir
	// authority, appended beside the real grant.
	for _, mut := range []struct {
		name string
		rule string
	}{
		{"cgroup dir mounton for the manager", "allow docker_helper_builder_t cgroup_t:dir mounton;"},
		{"cgroup dir mounton for the launcher", "allow docker_helper_builder_launcher_t cgroup_t:dir mounton;"},
		{"cgroup dir mounton for the network helper", "allow docker_helper_slirp4netns_t cgroup_t:dir mounton;"},
		{"cgroup dir mounton for the daemon", "allow docker_helper_t cgroup_t:dir mounton;"},
	} {
		if len(cgroupMountonViolations(policy+"\n"+mut.rule)) == 0 {
			t.Errorf("mutation %q must trip the cgroup move-mount invariants", mut.name)
		}
	}
}

// TestSELinuxPolicyRootlesskitIsolation verifies the rootlesskit child
// domain receives no grant toward any forbidden surface (the same set the
// builder domain is denied), carries no plain capability grants, and — for
// both the manager and the child — holds no bin_t:file grant: the helper
// execs run through their dedicated exec types only (slirp4netns,
// newuidmap, newgidmap) and the bundled buildkitd stays a deliberate
// P5-S2 boundary.
func TestSELinuxPolicyRootlesskitIsolation(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		for _, subject := range []string{"docker_helper_builder_t", "docker_helper_rootlesskit_t"} {
			target := allowTargetToken(trimmed, "allow "+subject+" ")
			if target == "" {
				continue
			}
			if target == "bin_t" {
				t.Errorf("no bin_t grant for %s (helper execs stay a P5-S2 boundary): %s", subject, trimmed)
			}
			for _, forbidden := range forbiddenBuilderTargets {
				if target == forbidden {
					t.Errorf("%s must not receive a grant toward %s: %s", subject, forbidden, trimmed)
				}
			}
		}
		if strings.HasPrefix(trimmed, "allow docker_helper_rootlesskit_t self:capability") {
			t.Errorf("the rootlesskit child domain must hold no capability grants: %s", trimmed)
		}
	}
}

// buildkitdIdentityViolations scans the module's parsed rules against the
// 4C-57 identity + 4C-58/4C-59 source-exec + 4C-60 process-transition +
// 4C-61 target-entrypoint authority invariants and returns one
// human-readable violation per broken rule, empty when none. THREE distinct
// authority planes, each owned separately (never coalesced into one "exec
// bundle"):
//
//			A. the source executable surface: rootlesskit_t ->
//			   buildkitd_exec_t:file — exactly the { execute read open } rule;
//			B. the process transition surface: rootlesskit_t ->
//			   buildkitd_t:process — exactly the bare { transition } rule;
//	  C. the target executable surface: buildkitd_t ->
//	     buildkitd_exec_t:file — exactly the
//	     { entrypoint read execute getattr open execute_no_trans } rule
//	     (the 4C-61 entrypoint widened IN PLACE by the 4C-62 combined
//	     image-load boundary, the 4C-85 LookPath getattr, the R7
//	     exec-image open rung (run 39100507194) and the R7 no-transition
//	     exec rung (run 39113037607), ONE rule on one pair, never
//	     split; the conventional entry bundle is NOT copied);
//	  D. the shared state-root surface: buildkitd_t ->
//	     builder_state_root_t:dir — exactly the ONE { getattr search }
//	     rule (the 4C-63 getattr widened IN PLACE by the 4C-63 canonical
//	     run's own terminal search boundary, ONE rule on one pair, never
//	     split; the standing RootlessKit state-root search rule is a
//	     different subject and a different owner and stays untouched);
//	  E. the categorized operation-state dir surface: buildkitd_t ->
//	     builder_state_t:dir — exactly the { getattr search write add_name }
//	     rule (the 4C-65 getattr is the 4C-64 run's terminal-causal owner, the
//	     4C-66 search is the 4C-65 canonical run's own terminal boundary, the
//	     4C-67 write is the 4C-66 canonical run's own terminal boundary, the
//	     4C-68 add_name is the 4C-67 canonical run's own terminal boundary —
//	     the DENIED bit of the requested 0x24000000 { search add_name }
//	     decision, never the whole requested mask; ONE rule, never split; the
//	     other subjects' standing builder_state_t:dir rules are their own
//	     owners and never count as this owner's contribution);
//	  F. the categorized operation-state FILE surface: buildkitd_t ->
//	     builder_state_t:file — exactly the ONE { create read open lock }
//	     rule (the 4C-69 create is the 4C-68 canonical run's own terminal
//	     boundary — the class-aware pair (tclass=file, 0x8), the same bit
//	     number on the dir class being dir:create and a DIFFERENT
//	     authority, a NEW pair+class plane, NEVER a widening of the dir
//	     rule; the 4C-70 read+open is the 4C-69 canonical run's own
//	     terminal COMBINED 0x40002 decision widened IN PLACE — ONE rule,
//	     never split, never 4C-70a/4C-70b; the 4C-71 lock is the 4C-70
//	     canonical run's own terminal 0x40 decision — the fd-use hook on
//	     the just-opened state file, the authority proven by the kernel
//	     decision never by the buildkitd.lock path name; the grant is NOT
//	     a writable-file bundle — write/getattr/setattr/unlink/append/map/
//	     execute stay their own live-evidence phases, and the same-mask
//	     4C-59 rootlesskit_t -> buildkitd_exec_t:file { read open } plane
//	     is a DIFFERENT authority the anti-merge mutations pin; the
//	     companion init_t/builder_t/rootlesskit_t builder_state_t:file
//	     rules are their
//	     own owners and never count as this owner's contribution).
//			- any other allow rule naming a buildkitd type (any source, any
//			  target, any class, any permission set) violates;
//			- the rootlesskit child holds no bin_t:file grant; its exec/transition
//			  surfaces toward the standing sibling identities stay exactly the
//			  existing owners' rules (a re-granted subset line duplicates an
//			  existing owner);
//			- no range_transition may exist anywhere.
func buildkitdIdentityViolations(policy string) []string {
	const canonicalExec = "allow docker_helper_rootlesskit_t docker_helper_buildkitd_exec_t:file { execute read open };"
	const canonicalTransition = "allow docker_helper_rootlesskit_t docker_helper_buildkitd_t:process transition;"
	const canonicalEntry = "allow docker_helper_buildkitd_t docker_helper_buildkitd_exec_t:file { entrypoint read execute getattr open execute_no_trans };"
	const canonicalStateRoot = "allow docker_helper_buildkitd_t docker_helper_builder_state_root_t:dir { getattr search };"
	const canonicalStateTree = "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir { getattr search write add_name read open create remove_name rmdir setattr rename mounton };"
	const canonicalStateFile = "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { create read open lock write getattr rename setattr unlink append };"
	const canonicalRuntimeRoot = "allow docker_helper_buildkitd_t docker_helper_builder_runtime_root_t:dir search;"
	const canonicalRuntimeTree = "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir { getattr search write add_name create remove_name mounton setattr };"
	// The categorized runtime-tree sock_file plane (PLANE I, the 4C-77
	// NEW pair+class rule): exactly the ONE { create unlink } rule — the
	// AF_UNIX socket object's own inode-creation hook, the FIRST
	// builder_runtime_t sock_file authority of the buildkitd domain,
	// never a widening of the dir rule, never the daemon transport.
	const canonicalRuntimeSockFile = "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:sock_file { create unlink setattr };"
	// The R7 manager child-lifecycle authority (run 38944346311): the
	// manager's send-only { signull signal } toward the flow child — the
	// STOP escalation and the liveness probes are the manager's REQUIRED
	// operations (build_driver stage D runs on every build).
	const canonicalManagerLifecycle = "allow docker_helper_builder_t docker_helper_buildkitd_t:process { signull signal sigkill };"
	// The categorized state-tree dir surface's standing owners (the
	// exact module lines): the daemon does NOT own one; every other
	// subject's existing rule is its own owner and must stay unchanged —
	// any NEW or reshaped rule on the pair trips.
	standingStateTreeDirRules := map[string]bool{
		"allow init_t docker_helper_builder_state_t:dir { create rmdir write remove_name setattr };":                                                    true,
		"allow docker_helper_builder_t docker_helper_builder_state_t:dir { relabelto };":                                                                true,
		"allow docker_helper_builder_t docker_helper_builder_state_t:dir { getattr search read open write add_name remove_name create rmdir setattr };": true,
		"allow docker_helper_rootlesskit_t docker_helper_builder_state_t:dir { search getattr read open write add_name remove_name lock rmdir };":       true,
		canonicalStateTree: true,
	}
	// The categorized state-tree file surface's standing owners (the
	// exact module lines): the daemon's own ONE { create read open lock }
	// rule (the 4C-69/70/71 grants) plus the three other subjects'
	// standing rules — every other
	// subject's existing rule is its own owner and must stay unchanged
	// (the RootlessKit seven-perm shape is NOT a template for BuildKitd;
	// any NEW or reshaped rule on the pair trips).
	standingStateTreeFileRules := map[string]bool{
		"allow init_t docker_helper_builder_state_t:file { unlink };":                                                                  true,
		"allow docker_helper_builder_t docker_helper_builder_state_t:file { create read write open getattr setattr unlink };":          true,
		"allow docker_helper_rootlesskit_t docker_helper_builder_state_t:file { create open read write getattr setattr lock unlink };": true,
		canonicalStateFile: true,
		testSELinuxPolicyBuildkitdStateFileMountonSingleton: true,
	}
	standingRootlesskitExecRules := map[string]string{
		"docker_helper_rootlesskit_exec_t": "allow docker_helper_rootlesskit_t docker_helper_rootlesskit_exec_t:file { entrypoint read open execute execute_no_trans getattr map };",
		"docker_helper_slirp4netns_exec_t": "allow docker_helper_rootlesskit_t docker_helper_slirp4netns_exec_t:file { execute read open getattr };",
	}
	standingRootlesskitTransitionRules := map[string]string{
		"docker_helper_slirp4netns_t": "allow docker_helper_rootlesskit_t docker_helper_slirp4netns_t:process { transition };",
		"docker_helper_newuidmap_t":   "allow docker_helper_rootlesskit_t docker_helper_newuidmap_t:process { transition };",
		"docker_helper_newgidmap_t":   "allow docker_helper_rootlesskit_t docker_helper_newgidmap_t:process { transition };",
	}
	standingRootlesskitStateRoot := "allow docker_helper_rootlesskit_t docker_helper_builder_state_root_t:dir { search };"
	// The shared runtime-root dir surface's standing owners (the exact
	// module lines, the 4C-72 pair): the rootlesskit flow traversal, the
	// daemon transport, the init provisioning/mount rules, the manager's
	// relabel + own-runtime management, and the buildkitd's own ONE bare
	// search rule (PLANE G) — every other subject's existing rule is its
	// own owner and must stay unchanged; any NEW or reshaped rule on the
	// pair trips.
	standingRuntimeRootDirRules := map[string]bool{
		"allow init_t docker_helper_builder_runtime_root_t:dir { create rmdir write remove_name setattr };":                                            true,
		"allow init_t docker_helper_builder_runtime_root_t:dir { mounton };":                                                                           true,
		"allow docker_helper_builder_t docker_helper_builder_runtime_root_t:dir { relabelfrom };":                                                      true,
		"allow docker_helper_builder_t docker_helper_builder_runtime_root_t:dir { getattr search read open write add_name remove_name create rmdir };": true,
		"allow docker_helper_rootlesskit_t docker_helper_builder_runtime_root_t:dir { search };":                                                       true,
		"allow docker_helper_t docker_helper_builder_runtime_root_t:dir { search };":                                                                   true,
		canonicalRuntimeRoot: true,
	}
	// The categorized per-op runtime-tree dir surface's standing owners
	// (the exact module lines, the 4C-73 pair): init_t provisioning, the
	// manager's own runtime management + its relabel rule (CIL merges
	// the two source rules only in the LOADED policy — the module source
	// carries both), the daemon's transport search, and the buildkitd's
	// own ONE { getattr search write add_name create remove_name
	// mounton setattr } rule (PLANE
	// H, widened IN PLACE by the 4C-74 search, the 4C-75 write, the
	// 4C-76 add_name, the 4C-78 remove_name and the R7 setattr rung
	// (run 39133235511)) — every other subject's
	// existing rule is its own
	// owner and must stay unchanged; any NEW or reshaped rule on the
	// pair trips. The RootlessKit flow has NO
	// builder_runtime_t:dir rule at all (its runtime authority is the
	// runtime-root traversal only).
	standingRuntimeTreeDirRules := map[string]bool{
		"allow init_t docker_helper_builder_runtime_t:dir { create rmdir write remove_name setattr };":                                                    true,
		"allow docker_helper_builder_t docker_helper_builder_runtime_t:dir { getattr search read open write add_name remove_name create rmdir setattr };": true,
		"allow docker_helper_builder_t docker_helper_builder_runtime_t:dir { relabelto };":                                                                true,
		"allow docker_helper_t docker_helper_builder_runtime_t:dir { search };":                                                                           true,
		canonicalRuntimeTree: true,
	}
	// The categorized runtime-tree sock_file surface's standing owners
	// (the exact module lines, the 4C-77/79 plane): init_t provisioning
	// unlink, the manager's own socket management, the daemon's CLI/HTTP
	// transport read/write, and the buildkitd's own ONE { create unlink }
	// rule (PLANE I, widened IN PLACE by the 4C-79 unlink) — every other
	// subject's existing rule is its own
	// owner and must stay unchanged; any NEW or reshaped rule on the
	// pair (any source, including attribute/broad forms) trips.
	standingRuntimeSockFileRules := map[string]bool{
		"allow init_t docker_helper_builder_runtime_t:sock_file { unlink };":                                         true,
		"allow docker_helper_builder_t docker_helper_builder_runtime_t:sock_file { create getattr setattr unlink };": true,
		"allow docker_helper_t docker_helper_builder_runtime_t:sock_file { getattr open read write };":               true,
		canonicalRuntimeSockFile: true,
	}
	var violations []string
	canonicalCount := 0
	transitionCount := 0
	entryCount := 0
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if trimmed == canonicalExec {
			canonicalCount++
		}
		if trimmed == canonicalTransition {
			transitionCount++
		}
		if trimmed == canonicalEntry {
			entryCount++
		}
	}
	if canonicalCount != 1 {
		violations = append(violations, fmt.Sprintf("the buildkitd source-exec grant must exist exactly once in the exact canonical form, found %d: %s", canonicalCount, canonicalExec))
	}
	if transitionCount != 1 {
		violations = append(violations, fmt.Sprintf("the buildkitd process-transition grant must exist exactly once in the exact canonical form, found %d: %s", transitionCount, canonicalTransition))
	}
	if entryCount != 1 {
		violations = append(violations, fmt.Sprintf("the buildkitd target-entrypoint grant must exist exactly once in the exact canonical form, found %d: %s", entryCount, canonicalEntry))
	}
	stateRootCount := 0
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if trimmed == canonicalStateRoot {
			stateRootCount++
		}
	}
	if stateRootCount != 1 {
		violations = append(violations, fmt.Sprintf("the buildkitd state-root { getattr search } grant must exist exactly once in the exact canonical form, found %d: %s", stateRootCount, canonicalStateRoot))
	}
	stateTreeCount := 0
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if trimmed == canonicalStateTree {
			stateTreeCount++
		}
	}
	if stateTreeCount != 1 {
		violations = append(violations, fmt.Sprintf("the buildkitd categorized state-tree { getattr search write add_name read open create remove_name rmdir setattr rename mounton } grant must exist exactly once in the exact canonical form, found %d: %s", stateTreeCount, canonicalStateTree))
	}
	stateFileCount := 0
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if trimmed == canonicalStateFile {
			stateFileCount++
		}
	}
	if stateFileCount != 1 {
		violations = append(violations, fmt.Sprintf("the buildkitd categorized state-tree file { create read open lock write getattr rename setattr unlink append } grant must exist exactly once in the exact canonical form, found %d: %s", stateFileCount, canonicalStateFile))
	}
	runtimeRootCount := 0
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if trimmed == canonicalRuntimeRoot {
			runtimeRootCount++
		}
	}
	if runtimeRootCount != 1 {
		violations = append(violations, fmt.Sprintf("the buildkitd shared runtime-root dir { search } grant must exist exactly once in the exact bare canonical form, found %d: %s", runtimeRootCount, canonicalRuntimeRoot))
	}
	runtimeTreeCount := 0
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if trimmed == canonicalRuntimeTree {
			runtimeTreeCount++
		}
	}
	if runtimeTreeCount != 1 {
		violations = append(violations, fmt.Sprintf("the buildkitd categorized runtime-tree dir { getattr search write add_name create remove_name mounton setattr } grant must exist exactly once in the exact bare canonical form, found %d: %s", runtimeTreeCount, canonicalRuntimeTree))
	}
	runtimeSockFileCount := 0
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if trimmed == canonicalRuntimeSockFile {
			runtimeSockFileCount++
		}
	}
	if runtimeSockFileCount != 1 {
		violations = append(violations, fmt.Sprintf("the buildkitd categorized runtime-tree sock_file { create unlink setattr } grant must exist exactly once in the exact bare canonical form, found %d: %s", runtimeSockFileCount, canonicalRuntimeSockFile))
	}
	// The R7 OCI-worker process-group setup authority (UAT run
	// 39074498186, serials 1323/1324 + the S15 probe reproduction
	// 9089/9090): exactly the ONE self:process setpgid rule — the forked
	// child's pre-exec setpgid(2) on itself, the parent's exec.Cmd.Start
	// surfacing the child-side EACCES as the fatal fork/exec PathError.
	// No other domain, no other process permission.
	setpgidCount := 0
	for _, line := range strings.Split(policy, "\n") {
		if strings.TrimSpace(line) == "allow docker_helper_buildkitd_t self:process setpgid;" {
			setpgidCount++
		}
	}
	if setpgidCount != 1 {
		violations = append(violations, fmt.Sprintf("the buildkitd OCI-worker process-group setup grant must exist exactly once in the exact canonical form, found %d", setpgidCount))
	}
	// The exact module-borne allow-rule total naming a buildkitd type:
	// the ten evidenced planes only (A source-exec, B transition,
	// C target-side { entrypoint read execute getattr open
	// execute_no_trans }, D shared
	// state-root, E categorized state-tree dir
	// { getattr search write add_name read open create remove_name rmdir },
	// F categorized state-tree file { create read open lock write
	// getattr rename setattr unlink append },
	// G shared runtime-root dir { search }, H categorized runtime-tree dir
	// { getattr search write add_name create remove_name mounton setattr }, I categorized
	// runtime-tree sock_file { create unlink setattr }, and the R7-added
	// manager child-lifecycle authority, the daemon's per-op BuildKit
	// endpoint { connectto } peer edge, the rootlesskit parent's
	// buildkitd child-authority rule, the buildkitd temp-dir lifecycle
	// rule, the payload cap_userns sys_admin+chown rule, the
	// source-superblock remount/unmount rule, the /tmp file-create rule,
	// the outbound udp/tcp client pair, the registry port-class dial,
	// the trust-anchor read pair, the runtime-tree symlink-create, the
	// snapshot-tree symlink pair, the user-namespace probe getattr, the
	// unprivileged-mount-flags statfs getattr, the OCI-worker
	// process-group setup rule, the cgroup2 root traversal dir
	// { search } singleton, the cgroup2 statfs detection filesystem
	// getattr singleton, the runtime-tree exec.fifo fifo_file
	// { create setattr } singleton widened in place by the setattr
	// rung, the P1 runc-memfd file write corrective
	// (docker_helper_buildkitd_t -> docker_helper_runc_memfd_t:file
	// write), the P2 runc-memfd file setattr corrective
	// (docker_helper_buildkitd_t -> docker_helper_runc_memfd_t:file
	// setattr), the P3 runc-memfd file execute corrective, the P4
	// runc-memfd atomic { read open } corrective, the P5 runc-memfd
	// execute_no_trans corrective, the P6 runc-memfd file map
	// corrective (docker_helper_buildkitd_t ->
	// docker_helper_runc_memfd_t:file map), the P7 buildkitd
	// cgroup_t:file read singleton (docker_helper_buildkitd_t ->
	// cgroup_t:file read) and the P8 buildkitd cgroup_t:file open
	// singleton (docker_helper_buildkitd_t -> cgroup_t:file open)) —
	// never "at least".
	buildkitdNamedAllow := 0
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "allow ") {
			continue
		}
		if strings.Contains(trimmed, "docker_helper_buildkitd") {
			buildkitdNamedAllow++
		}
	}
	if buildkitdNamedAllow != 61 {
		violations = append(violations, fmt.Sprintf("the module must carry exactly the sixty-one buildkitd-named allow rules (the source-exec triple, the bare transition, the target-side { entrypoint read execute getattr open execute_no_trans }, the shared state-root { getattr search }, the categorized state-tree dir { getattr search write add_name read open create remove_name rmdir setattr }, the categorized state-tree file { create read open lock write getattr rename setattr unlink append }, the shared runtime-root dir bare search, the categorized runtime-tree dir { getattr search write add_name create remove_name mounton setattr }, the categorized runtime-tree sock_file { create unlink setattr }, and the R7 manager child-lifecycle { signull signal sigkill } authority, the daemon's per-op BuildKit endpoint { connectto } peer edge, the rootlesskit parent's buildkitd child-authority rule, the buildkitd temp-dir lifecycle rule, the payload cap_userns sys_admin+chown rule, the source-superblock remount/unmount rule, the /tmp file-create rule, the outbound udp/tcp client pair, the registry port-class dial, the trust-anchor read pair, the runtime-tree symlink-create, the snapshot-tree symlink pair, the user-namespace probe getattr, the unprivileged-mount-flags statfs getattr, the OCI-worker process-group setup rule, the cgroup2 root traversal dir { search } singleton, the cgroup2 statfs detection filesystem getattr singleton, the runtime-tree exec.fifo fifo_file { create setattr } singleton widened in place by the setattr rung, the P1 runc-memfd file write corrective, the P2 runc-memfd file setattr corrective and the P3 runc-memfd file execute corrective and the P4 runc-memfd atomic { read open } corrective and the P5 runc-memfd file execute_no_trans corrective and the P6 runc-memfd file map corrective and the P7 buildkitd cgroup_t:file read singleton and the P8 buildkitd cgroup_t:file open singleton and the P9 buildkitd nsfs_t:file read singleton and the P10 buildkitd nsfs_t:file open singleton, the P11 buildkitd self:cap_userns sys_chroot singleton, the P12 buildkitd self:key view singleton, the P13 buildkitd self:key setattr singleton, and the P14 buildkitd root_t:dir mounton singleton, and the P15 buildkitd proc_t:filesystem mount singleton, and the P16 buildkitd tmpfs_t:filesystem mount singleton, and the P17 buildkitd tmpfs_t:dir create singleton, and the P18 buildkitd tmpfs_t:dir mounton singleton, and the P19 buildkitd devpts_t:filesystem mount singleton, and the P20 buildkitd builder_state_t:file mounton singleton, and the P21-B devnode file-create singleton (docker_helper_buildkitd_t -> docker_helper_devnode_t:file create), and the P21-C devnode open-completion pair (docker_helper_buildkitd_t -> docker_helper_devnode_t:file { read open }), and the P21-D devnode bind-mount mounton singleton (docker_helper_buildkitd_t -> docker_helper_devnode_t:file mounton), and the P21-E-R3-P1 trusted dev-prep wrapper-inspection quartet (the state-root traversal singleton docker_helper_buildkitd_t -> docker_helper_state_t:dir search, and the prepared-tree metadata-inspection rows docker_helper_buildkitd_t -> docker_helper_devprep_t:dir { search getattr } and docker_helper_buildkitd_t -> docker_helper_devprep_t:chr_file getattr and docker_helper_buildkitd_t -> docker_helper_devprep_t:lnk_file getattr), and the R4-P3-P6-M3 wrapper destination dir mounton singleton (docker_helper_buildkitd_t docker_helper_devprep_t:dir mounton — the real-runc devpts overmount rung, M2 audit 1794575580.301:1231), and the MNB23 runc-state file-cycle rule (docker_helper_buildkitd_t -> docker_helper_builder_runc_state_t:file { create open read write rename getattr unlink }), and the MNB41 wrapper policy-check pair (docker_helper_buildkitd_t -> security_t:file { getattr open read write } and docker_helper_buildkitd_t -> security_t:security { check_context read_policy } — the MNB40a/MNB40b measured necessary-and-sufficient set; the measured-unnecessary dir search stays ungranted)), found %d", buildkitdNamedAllow))
	}
	// The shared runtime-root dir surface has exactly the standing
	// owners above; a NEW or reshaped rule on the pair (any source,
	// including attribute/broad forms) trips here.
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || !strings.HasPrefix(trimmed, "allow ") {
			continue
		}
		if strings.Contains(trimmed, " docker_helper_builder_runtime_root_t:dir ") && !standingRuntimeRootDirRules[trimmed] {
			violations = append(violations, "the shared runtime-root dir surface has exactly the standing owners (init_t provisioning/mount, the manager relabel + own-runtime management, the flow search, the daemon transport search, the buildkitd ONE bare search rule) — every other shape on the pair violates: "+trimmed)
		}
	}
	// The categorized per-op runtime-tree dir surface has exactly the
	// standing owners above (init_t provisioning, the manager's own
	// runtime management + relabel, the daemon transport, the buildkitd
	// PLANE H quadruple rule); a NEW or reshaped rule on the pair (any
	// source, including attribute/broad forms) trips here. The 4C-73
	// grant is the pair's FIRST BuildKitd authority, widened IN PLACE by
	// the 4C-74 search, the 4C-75 write and the 4C-76 add_name — ONE
	// rule, never split.
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || !strings.HasPrefix(trimmed, "allow ") {
			continue
		}
		if strings.Contains(trimmed, " docker_helper_builder_runtime_t:dir ") && !standingRuntimeTreeDirRules[trimmed] {
			violations = append(violations, "the categorized runtime-tree dir surface has exactly the standing owners (init_t, the manager x2, the daemon transport, the buildkitd ONE { getattr search write add_name create remove_name mounton setattr } rule) — every other shape on the pair violates: "+trimmed)
		}
	}
	// The categorized runtime-tree sock_file surface has exactly the
	// standing owners above (init_t, the manager, the daemon transport,
	// the buildkitd ONE { create unlink } rule); a NEW or reshaped rule on
	// the pair (any source, including attribute/broad forms) trips here.
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || !strings.HasPrefix(trimmed, "allow ") {
			continue
		}
		if strings.Contains(trimmed, " docker_helper_builder_runtime_t:sock_file ") && !standingRuntimeSockFileRules[trimmed] {
			violations = append(violations, "the categorized runtime-tree sock_file surface has exactly the standing owners (init_t unlink, the manager socket management, the daemon transport, the buildkitd ONE { create unlink } rule) — every other shape on the pair violates: "+trimmed)
		}
	}
	// The categorized per-op runtime-tree file and sock_file surfaces
	// stay UNGRANTED from the buildkitd domain: no file IO, no socket
	// transport — the daemon's sock_file transport is a DIFFERENT
	// subject and a DIFFERENT owner and must never leak into this plane.
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || !strings.HasPrefix(trimmed, "allow ") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) >= 3 && fields[1] == "docker_helper_buildkitd_t" && strings.Contains(fields[2], "docker_helper_builder_runtime_t:file") {
			violations = append(violations, "the buildkitd domain holds NO authority on the categorized runtime-tree file surface (the runtime tree is reached only on the kernel's own live hook): "+trimmed)
		}
		if len(fields) >= 3 && fields[1] == "docker_helper_buildkitd_t" && strings.Contains(fields[2], "docker_helper_builder_runtime_t:sock_file") && trimmed != canonicalRuntimeSockFile {
			violations = append(violations, "the buildkitd domain's ONLY runtime-tree sock_file authority is the exact { create unlink setattr } rule (the 4C-77 AF_UNIX socket inode-creation hook widened IN PLACE by the 4C-79 socket-file unlink hook and AGAIN by the 4C-82 socket-file setattr hook — the L1 lifecycle-proven chmod owner; write/open/getattr/read/rename/append/lock/map stay closed and the daemon transport is a different subject and a different owner): "+trimmed)
		}
	}
	// The categorized runtime-tree fifo_file surface has exactly the TWO
	// standing owners: the buildkitd's ONE { create setattr } singleton
	// (the R7 exec.fifo rung, UAT 39298755688 serial 1325, widened in
	// place by the setattr rung — UAT 39319486878 serials 1331/10311)
	// and the manager's ONE bare unlink singleton (the R7 recovery rung,
	// UAT 39307799540 — the analog of the state-tree lnk_file recovery
	// rung); every other shape on the class (any subject, any permission
	// set, the shared runtime root) trips here.
	standingRuntimeFifoRules := map[string]bool{
		"allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:fifo_file { create setattr };": true,
		"allow docker_helper_builder_t docker_helper_builder_runtime_t:fifo_file unlink;":               true,
	}
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || !strings.HasPrefix(trimmed, "allow ") {
			continue
		}
		if strings.Contains(trimmed, ":fifo_file") && strings.Contains(trimmed, "docker_helper_builder_runtime") && !standingRuntimeFifoRules[trimmed] {
			violations = append(violations, "the runtime-tree fifo_file surface has exactly the TWO standing owners (the buildkitd { create setattr } singleton and the manager's bare unlink singleton; no read/write/open/getattr/append/ioctl/unlink, no bare setattr, no second rule, no shared-root authority from any subject): "+trimmed)
		}
	}
	// The categorized state-tree dir surface has exactly the standing
	// owners above; a NEW or reshaped rule on the pair (any source,
	// including attribute/broad forms) trips here.
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || !strings.HasPrefix(trimmed, "allow ") {
			continue
		}
		if strings.Contains(trimmed, " docker_helper_builder_state_t:dir ") && !standingStateTreeDirRules[trimmed] {
			violations = append(violations, "the categorized state-tree dir surface has exactly the standing owners (init_t, the manager, the flow, the buildkitd { getattr search write add_name read open create remove_name rmdir setattr rename mounton } rule) — every other shape on the pair violates: "+trimmed)
		}
	}
	// The categorized state-tree file surface has exactly the standing
	// owners above (the daemon's ONE create rule + the three other
	// subjects' standing rules); a NEW or reshaped rule on the pair (any
	// source, including attribute/broad forms) trips here. The dir-class
	// check above never judges a file-class rule and vice versa — the
	// class is part of each rule's identity.
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || !strings.HasPrefix(trimmed, "allow ") {
			continue
		}
		if strings.Contains(trimmed, " docker_helper_builder_state_t:file ") && !standingStateTreeFileRules[trimmed] {
			violations = append(violations, "the categorized state-tree file surface has exactly the standing owners (init_t, the manager, the flow, the buildkitd { create read open lock write getattr rename setattr unlink append } rule and the R7 P20 bare file mounton singleton) — every other shape on the pair violates: "+trimmed)
		}
	}
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "allow ") {
			if strings.Contains(trimmed, "docker_helper_buildkitd_exec_t") && trimmed != canonicalExec && trimmed != canonicalEntry {
				violations = append(violations, "the only allow rules naming the buildkitd exec type are the exact source-exec grant { execute read open } and the exact target-side { entrypoint read execute getattr open execute_no_trans } grant: "+trimmed)
			}
			if strings.Contains(trimmed, "docker_helper_buildkitd_t") && trimmed != canonicalTransition && trimmed != canonicalEntry && trimmed != canonicalStateRoot && trimmed != canonicalStateTree && trimmed != canonicalStateFile && trimmed != canonicalRuntimeRoot && trimmed != canonicalRuntimeTree && trimmed != canonicalRuntimeSockFile && trimmed != canonicalManagerLifecycle && trimmed != "allow docker_helper_t docker_helper_buildkitd_t:unix_stream_socket { connectto };" && trimmed != "allow docker_helper_rootlesskit_t docker_helper_buildkitd_t:process { signal sigkill };" && trimmed != "allow docker_helper_buildkitd_t tmp_t:dir { write add_name create mounton remove_name read };" && trimmed != "allow docker_helper_buildkitd_t self:cap_userns { sys_admin chown };" && trimmed != "allow docker_helper_buildkitd_t fs_t:filesystem { remount unmount };" && trimmed != "allow docker_helper_buildkitd_t tmp_t:file { create };" && trimmed != "allow docker_helper_buildkitd_t self:udp_socket { create setopt connect getattr read write };" && trimmed != "allow docker_helper_buildkitd_t self:tcp_socket { create setopt connect getattr read write getopt };" && trimmed != "allow docker_helper_buildkitd_t http_port_t:tcp_socket { name_connect };" && trimmed != "allow docker_helper_buildkitd_t cert_t:dir { search };" && trimmed != "allow docker_helper_buildkitd_t cert_t:file { read open getattr };" && trimmed != "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:lnk_file { create };" && trimmed != "allow docker_helper_buildkitd_t docker_helper_builder_state_t:lnk_file { create setattr getattr read };" && trimmed != "allow docker_helper_buildkitd_t nsfs_t:file getattr;" && trimmed != "allow docker_helper_buildkitd_t fs_t:filesystem getattr;" && trimmed != "allow docker_helper_buildkitd_t self:process setpgid;" && trimmed != "allow docker_helper_buildkitd_t cgroup_t:dir { search };" && trimmed != "allow docker_helper_buildkitd_t cgroup_t:filesystem getattr;" && trimmed != "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:fifo_file { create setattr };" && trimmed != "allow docker_helper_buildkitd_t docker_helper_runc_memfd_t:file write;" && trimmed != "allow docker_helper_buildkitd_t docker_helper_runc_memfd_t:file setattr;" && trimmed != "allow docker_helper_buildkitd_t docker_helper_runc_memfd_t:file execute;" && trimmed != "allow docker_helper_buildkitd_t docker_helper_runc_memfd_t:file execute_no_trans;" && trimmed != "allow docker_helper_buildkitd_t docker_helper_runc_memfd_t:file { read open };" && trimmed != "allow docker_helper_buildkitd_t docker_helper_runc_memfd_t:file map;" && trimmed != "allow docker_helper_buildkitd_t cgroup_t:file read;" && trimmed != "allow docker_helper_buildkitd_t cgroup_t:file open;" && trimmed != "allow docker_helper_buildkitd_t nsfs_t:file read;" && trimmed != "allow docker_helper_buildkitd_t nsfs_t:file open;" && trimmed != "allow docker_helper_buildkitd_t self:cap_userns sys_chroot;" && trimmed != "allow docker_helper_buildkitd_t self:key view;" && trimmed != "allow docker_helper_buildkitd_t self:key setattr;" && trimmed != "allow docker_helper_buildkitd_t root_t:dir mounton;" && trimmed != testSELinuxPolicyBuildkitdProcfsMountSingleton && trimmed != testSELinuxPolicyBuildkitdTmpfsMountSingleton && trimmed != testSELinuxPolicyBuildkitdTmpfsDirCreateSingleton && trimmed != testSELinuxPolicyBuildkitdTmpfsDirMountonSingleton && trimmed != testSELinuxPolicyBuildkitdDevptsMountSingleton && trimmed != testSELinuxPolicyBuildkitdStateFileMountonSingleton && trimmed != "allow docker_helper_buildkitd_t docker_helper_devnode_t:file create;" && trimmed != "allow docker_helper_buildkitd_t docker_helper_devnode_t:file { read open };" && trimmed != "allow docker_helper_buildkitd_t docker_helper_devnode_t:file mounton;" && trimmed != "allow docker_helper_buildkitd_t docker_helper_state_t:dir search;" && trimmed != "allow docker_helper_buildkitd_t docker_helper_devprep_t:dir { search getattr };" && trimmed != "allow docker_helper_buildkitd_t docker_helper_devprep_t:chr_file getattr;" && trimmed != "allow docker_helper_buildkitd_t docker_helper_devprep_t:lnk_file getattr;" && trimmed != "allow docker_helper_buildkitd_t docker_helper_devprep_t:dir mounton;" && trimmed != "allow docker_helper_buildkitd_t docker_helper_builder_runc_state_t:file { create open read write rename getattr unlink };" && trimmed != "allow docker_helper_buildkitd_t docker_helper_builder_runc_dir_t:dir { getattr search write add_name create remove_name setattr };" && trimmed != "allow docker_helper_buildkitd_t security_t:file { getattr open read write };" && trimmed != "allow docker_helper_buildkitd_t security_t:security { check_context read_policy };" {
				violations = append(violations, "the only allow rules toward the buildkitd domain are the exact process transition grant, the exact target-entrypoint grant, and the exact state/runtime surfaces: "+trimmed)
			}
			fields := strings.Fields(trimmed)
			if len(fields) >= 3 && fields[1] == "docker_helper_rootlesskit_t" && strings.Contains(fields[2], ":file") {
				target := strings.SplitN(fields[2], ":", 2)[0]
				if target == "bin_t" {
					violations = append(violations, "the rootlesskit flow domain must hold no bin_t:file grant (the generic buildkitd boundary stays closed; a narrowed private identity, never a generic bundle): "+trimmed)
				}
				if standing, ok := standingRootlesskitExecRules[target]; ok && trimmed != standing {
					violations = append(violations, "no second permission sweep toward the standing sibling exec identity (the existing owner's rule must stay unchanged): "+trimmed)
				}
			}
			if len(fields) >= 3 && fields[1] == "docker_helper_rootlesskit_t" && strings.Contains(fields[2], ":dir") && strings.HasPrefix(fields[2], "docker_helper_builder_state_root_t") {
				if trimmed != standingRootlesskitStateRoot {
					violations = append(violations, "no second permission sweep toward the standing flow state-root dir rule (the existing owner's rule must stay unchanged): "+trimmed)
				}
			}
			if len(fields) >= 3 && fields[1] == "docker_helper_rootlesskit_t" && strings.Contains(fields[2], ":process") {
				target := strings.SplitN(fields[2], ":", 2)[0]
				if target == "docker_helper_buildkitd_t" {
					// The pointed transition edge stays bare { transition };
					// the R7 parent child-authority rule ({ signal sigkill },
					// the exit-cleanup kill of its own child, run
					// 38971500130) is the ONE admitted second rule on the
					// same pair — send-only, no other signal shape.
					if trimmed != canonicalTransition && trimmed != "allow docker_helper_rootlesskit_t docker_helper_buildkitd_t:process { signal sigkill };" {
						violations = append(violations, "the buildkitd process edges are the exact bare { transition } grant and the R7 parent child-authority { signal sigkill } rule: "+trimmed)
					}
				} else if target == "self" {
					// The R7-F12-P17 reference-environment roll
					// (run 50760878052): the stage-2 re-exec's ambient-
					// caps CAPSET — the ONE admitted self process rule,
					// the bare setcap singleton; no other self process
					// permission and no other spelling.
					if trimmed != "allow docker_helper_rootlesskit_t self:process setcap;" {
						violations = append(violations, "the rootlesskit child's self process surface is the ONE setcap singleton (the stage-2 re-exec ambient-caps CAPSET): "+trimmed)
					}
				} else if standing, ok := standingRootlesskitTransitionRules[target]; ok {
					// The R7 parent child-authority rule toward the flow's
					// own slirp4netns child ({ signal sigkill }, the exit-
					// cleanup kill, run 38971500130) is the ONE admitted
					// second rule on the slirp4netns pair.
					parentSlirp := "allow docker_helper_rootlesskit_t docker_helper_slirp4netns_t:process { signal sigkill };"
					if trimmed != standing && trimmed != parentSlirp {
						violations = append(violations, "no second permission sweep toward the standing helper transition (the existing owner's rule must stay unchanged): "+trimmed)
					}
				} else {
					violations = append(violations, "the rootlesskit child's process-transition surface is the pointed set (the three launch helpers + the buildkitd edge); a transition toward another domain is an escalation shape: "+trimmed)
				}
			}
		}
		if strings.HasPrefix(trimmed, "range_transition") {
			violations = append(violations, "no range_transition may be declared (category preservation is a live proof, not a pre-declared map): "+trimmed)
		}
	}
	return violations
}

// TestSELinuxPolicyBuildkitdExecIdentity verifies the Phase 4C-57
// identity-narrowing foundation plus the Phase 4C-58 source-execute
// authority: the bundled BuildKit daemon carries a dedicated executable
// type and the dedicated process domain exists, and the rootlesskit child
// domain holds EXACTLY ONE permission on the private exec type. The
// invariant set:
//   - the exact type declarations, each exactly once (the exec type with
//     file_type + exec_type, the domain, the system_r role membership);
//   - exactly ONE pointed type_transition declaration naming the pair
//     (rootlesskit_t + buildkitd_exec_t -> buildkitd_t, class process) —
//     the routing map only: no transition permission, no entrypoint, no
//     execute_no_trans/read/open/getattr/map on the exec type from ANY
//     domain, no permission toward the domain from ANY domain, no
//     capability/cap_userns surface, no range_transition (the MCS
//     category preservation is a live-transition-phase proof);
//   - the 4C-59 grant: allow docker_helper_rootlesskit_t
//     docker_helper_buildkitd_exec_t:file { execute read open }; — exactly
//     once, in the exact brace form (the source-exec authority for the
//     private buildkitd identity: the 4C-58 execute hook widened in place
//     by the 4C-59 executable-image read/open hooks; nothing else in the
//     exec chain is granted — the transition bundle is deliberately NOT
//     finished);
//   - the 4C-60 grant: allow docker_helper_rootlesskit_t
//     docker_helper_buildkitd_t:process transition; — exactly once, in
//     the exact bare form (the pointed routing edge's own authority; no
//     siginh/noatsecure/rlimitinh/dyntransition/setexec — the
//     conventional transition bundle is NOT copied; no process2
//     surface; the rootlesskit child's process-transition surface stays
//     the pointed set: the three launch helpers' standing brace rules +
//     this edge);
//   - the exact .fc entries label exactly the canonical buildkitd and
//     buildkit-runc paths — two rules, the `--` regular-file form, no
//     directory regex, no unrelated sibling (buildctl keeps its distro
//     label; the 4C-84 labeling fix joins the bundled worker runtime
//     binary to the same dedicated exec identity — never a generic
//     bin_t:file execute grant);
//   - the canonical path identity: the manager constant, the
//     RootlessKit argv target, the packaged payload destination, and the
//     .fc pattern are all exactly /usr/libexec/docker-helper/buildkit/
//     buildkitd;
//   - the generic bin_t execution boundary stays absent for the
//     rootlesskit child domain (any rootlesskit_t -> bin_t:file grant —
//     the compensating generic bundle the phase forbids — violates;
//     the narrowed private identity is never papered over with a
//     generic grant).
func TestSELinuxPolicyBuildkitdExecIdentity(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	fc := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.fc")

	// The exact structural declarations, each exactly once.
	declarations := []string{
		"type docker_helper_buildkitd_exec_t, file_type, exec_type;",
		"type docker_helper_buildkitd_t, domain;",
		"role system_r types docker_helper_buildkitd_t;",
		"type_transition docker_helper_rootlesskit_t docker_helper_buildkitd_exec_t:process docker_helper_buildkitd_t;",
	}
	for _, decl := range declarations {
		if got := strings.Count(policy, decl); got != 1 {
			t.Errorf("the buildkitd identity structure must declare %q exactly once, found %d", decl, got)
		}
	}

	// The pointed transition is the ONLY transition into the domain (the
	// exact rootlesskit edge; duplicates and parallel sources violate).
	_, transitions := parseSELinuxRules(policy)
	buildkitdTransitions := 0
	for _, tr := range transitions {
		if tr.dest != "docker_helper_buildkitd_t" {
			continue
		}
		buildkitdTransitions++
		if tr.source != "docker_helper_rootlesskit_t" || tr.entry != "docker_helper_buildkitd_exec_t" || tr.class != "process" {
			t.Errorf("the only transition into the buildkitd domain is the rootlesskit child's exec of its entry type, got: type_transition %s %s:%s %s", tr.source, tr.entry, tr.class, tr.dest)
		}
	}
	if buildkitdTransitions != 1 {
		t.Errorf("exactly one (structural) transition may name the buildkitd domain, found %d", buildkitdTransitions)
	}

	// The exact .fc entries: three rules, the exact canonical paths, the
	// `--` form; no rule other than the exact buildkitd, buildkit-runc,
	// and runtime/buildkit-runc paths may carry the type (no directory
	// regex, no unrelated sibling — buildctl keeps its distro label). The
	// 4C-84 labeling fix joins the bundled worker runtime binary to the
	// SAME dedicated exec identity, and R4-P3-P2 adds the relocated
	// original pinned runtime (the wrapper's fixed D-2 handoff target) as
	// its own exact-path row — never a generic subtree rule, no generic
	// bin_t:file execute grant.
	fcLines := 0
	for _, line := range strings.Split(fc, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || !strings.Contains(trimmed, "docker_helper_buildkitd_exec_t") {
			continue
		}
		fcLines++
		if trimmed != "/usr/libexec/docker-helper/buildkit/buildkitd  --  system_u:object_r:docker_helper_buildkitd_exec_t:s0" &&
			trimmed != "/usr/libexec/docker-helper/buildkit/buildkit-runc  --  system_u:object_r:docker_helper_buildkitd_exec_t:s0" &&
			trimmed != "/usr/libexec/docker-helper/buildkit/runtime/buildkit-runc  --  system_u:object_r:docker_helper_buildkitd_exec_t:s0" {
			t.Errorf("the buildkitd fc rules must be the exact canonical paths in the `--` form: %s", trimmed)
		}
	}
	if fcLines != 3 {
		t.Errorf("exactly three buildkitd fc rules must exist (the daemon, the wrapper payload name, and the relocated pinned runtime), found %d", fcLines)
	}

	// The canonical path identity (the phase's four-congruent-owners
	// proof): the manager constant, the RootlessKit argv target, the
	// packaged payload destination, and the .fc pattern are the SAME
	// path.
	if builderManagerBuildkitd != "/usr/libexec/docker-helper/buildkit/buildkitd" {
		t.Errorf("the canonical buildkitd constant drifted: %q", builderManagerBuildkitd)
	}
	argv := builderRootlessKitArgv("op_0123456789abcdef0123456789abcdef",
		opRuntimeDir("op_0123456789abcdef0123456789abcdef"),
		opStateDir("op_0123456789abcdef0123456789abcdef"))
	argvHits := 0
	for _, a := range argv {
		if a == builderManagerBuildkitd {
			argvHits++
		}
	}
	if argvHits != 1 {
		t.Errorf("the canonical RootlessKit argv must carry the canonical buildkitd target exactly once, found %d", argvHits)
	}
	nfpm, err := os.ReadFile("packaging/nfpm.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(nfpm), "dst: /usr/libexec/docker-helper/buildkit/buildkitd") != 1 {
		t.Error("the package payload destination must be exactly the canonical buildkitd path (nfpm.yaml)")
	}

	// The 4C-59 source-exec grant: exactly the canonical brace triple,
	// once (non-comment lines only — the provenance comment mentions the
	// rule).
	const canonicalExec = "allow docker_helper_rootlesskit_t docker_helper_buildkitd_exec_t:file { execute read open };"
	var withoutExec []string
	canonicalCount := 0
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == canonicalExec {
			canonicalCount++
			continue
		}
		withoutExec = append(withoutExec, line)
	}
	if canonicalCount != 1 {
		t.Errorf("the buildkitd source-exec grant must exist exactly once, found %d", canonicalCount)
	}

	// The committed policy violates nothing.
	if violations := buildkitdIdentityViolations(policy); len(violations) > 0 {
		t.Errorf("the committed policy violates the buildkitd authority invariants: %v", violations)
	}

	// Missing-rule mutation: removing the canonical grant must trip.
	if violations := buildkitdIdentityViolations(strings.Join(withoutExec, "\n")); len(violations) == 0 {
		t.Error("the missing-rule mutation must trip the buildkitd authority invariants")
	}

	// The 4C-60 process-transition grant: exactly the canonical bare
	// rule, once (non-comment lines only — the provenance comment
	// mentions the rule).
	const canonicalTransition = "allow docker_helper_rootlesskit_t docker_helper_buildkitd_t:process transition;"
	var withoutTransition []string
	transitionCount := 0
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == canonicalTransition {
			transitionCount++
			continue
		}
		withoutTransition = append(withoutTransition, line)
	}
	if transitionCount != 1 {
		t.Errorf("the buildkitd process-transition grant must exist exactly once, found %d", transitionCount)
	}

	// Missing-rule mutation: removing the canonical grant must trip.
	if violations := buildkitdIdentityViolations(strings.Join(withoutTransition, "\n")); len(violations) == 0 {
		t.Error("the missing-transition mutation must trip the buildkitd authority invariants")
	}

	// The 4C-61 target-entrypoint grant (widened IN PLACE by the 4C-62
	// image-load boundary, the 4C-85 LookPath getattr, the R7 exec-image
	// open rung and the R7 no-transition exec rung): exactly the
	// canonical widened rule, once (non-comment lines only).
	const canonicalEntry = "allow docker_helper_buildkitd_t docker_helper_buildkitd_exec_t:file { entrypoint read execute getattr open execute_no_trans };"
	var withoutEntry []string
	entryCount := 0
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == canonicalEntry {
			entryCount++
			continue
		}
		withoutEntry = append(withoutEntry, line)
	}
	if entryCount != 1 {
		t.Errorf("the buildkitd target-entrypoint grant must exist exactly once, found %d", entryCount)
	}

	// Missing-rule mutation: removing the canonical grant must trip.
	if violations := buildkitdIdentityViolations(strings.Join(withoutEntry, "\n")); len(violations) == 0 {
		t.Error("the missing-entrypoint mutation must trip the buildkitd authority invariants")
	}

	// The 4C-64 state-root plane: exactly the ONE { getattr search }
	// rule, once (the 4C-63 getattr widened IN PLACE by the 4C-63
	// canonical run's own terminal search boundary).
	const canonicalStateRoot = "allow docker_helper_buildkitd_t docker_helper_builder_state_root_t:dir { getattr search };"
	var withoutStateRoot []string
	stateRootCount := 0
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == canonicalStateRoot {
			stateRootCount++
			continue
		}
		withoutStateRoot = append(withoutStateRoot, line)
	}
	if stateRootCount != 1 {
		t.Errorf("the buildkitd state-root { getattr search } grant must exist exactly once, found %d", stateRootCount)
	}
	if violations := buildkitdIdentityViolations(strings.Join(withoutStateRoot, "\n")); len(violations) == 0 {
		t.Error("the missing-state-root mutation must trip the buildkitd authority invariants")
	}

	// The 4C-68/80/81/86/87 categorized state-tree plane: exactly the
	// { getattr search write add_name read open create remove_name }
	// octuple, once (the 4C-65 getattr is
	// the 4C-64 run's terminal-causal owner; the 4C-66 search is the
	// 4C-65 canonical run's own terminal boundary; the 4C-67 write is the
	// 4C-66 canonical run's own terminal boundary; the 4C-68 add_name is
	// the 4C-67 canonical run's own terminal boundary — the DENIED bit of
	// the requested 0x24000000 decision; the 4C-80 read is the 4C-79
	// canonical runs' own terminal boundary (the DENIED bit 0x2 of the
	// terminal failing production openat, AFTER the whole runtime-tree
	// socket lifecycle passed whole); the 4C-81 open is the 4C-80
	// canonical run's own terminal boundary (the DENIED bit 0x40000 of
	// the SAME openat — the read bit PASSED silently under the 4C-80
	// grant, the requested-vs-denied rule degrades to the exact delta);
	// the 4C-86 create is the 4C-85 canonical run's own terminal-causal
	// owner (the OCI worker's state-dir mkdirat, the lifecycle-proven
	// terminal); and the 4C-87 remove_name is the 4C-37R death-window
	// run 38181580505's own terminal causal record (the delayed runtime
	// self-maintenance stale-entry removal, the "Failed to remove" stderr
	// correlation, the whole tree's voluntary exit_group(1) after the
	// state-tree FILE write denial — ONE rule widened IN PLACE each
	// phase, never split).
	const canonicalStateTree = "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir { getattr search write add_name read open create remove_name rmdir setattr rename mounton };"
	var withoutStateTree []string
	stateTreeCount := 0
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == canonicalStateTree {
			stateTreeCount++
			continue
		}
		withoutStateTree = append(withoutStateTree, line)
	}
	if stateTreeCount != 1 {
		t.Errorf("the buildkitd categorized state-tree grant must exist exactly once, found %d", stateTreeCount)
	}
	if violations := buildkitdIdentityViolations(strings.Join(withoutStateTree, "\n")); len(violations) == 0 {
		t.Error("the missing-state-tree mutation must trip the buildkitd authority invariants")
	}

	// The 4C-70 categorized state-tree FILE plane: exactly the ONE
	// { create read open } rule, once — the 4C-69 bare create rule
	// WIDENED IN PLACE by the 4C-69 canonical run's own terminal combined
	// 0x40002 decision (ONE rule, never split, never 4C-70a/4C-70b; the
	// old bare form is now a mutation shape below).
	const canonicalStateFile = "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { create read open lock write getattr rename setattr unlink append };"
	var withoutStateFile []string
	stateFileCount := 0
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == canonicalStateFile {
			stateFileCount++
			continue
		}
		withoutStateFile = append(withoutStateFile, line)
	}
	if stateFileCount != 1 {
		t.Errorf("the buildkitd categorized state-tree file { create read open lock write getattr rename setattr unlink append } grant must exist exactly once, found %d", stateFileCount)
	}
	if violations := buildkitdIdentityViolations(strings.Join(withoutStateFile, "\n")); len(violations) == 0 {
		t.Error("the missing-state-file mutation must trip the buildkitd authority invariants")
	}

	// The 4C-72 shared runtime-root dir plane: exactly the ONE bare
	// search rule, once — a NEW pair/plane (PLANE G), never a widening of
	// the state-tree rules and never a copy of the RootlessKit/daemon
	// search owners.
	const canonicalRuntimeRoot = "allow docker_helper_buildkitd_t docker_helper_builder_runtime_root_t:dir search;"
	var withoutRuntimeRoot []string
	runtimeRootCount := 0
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == canonicalRuntimeRoot {
			runtimeRootCount++
			continue
		}
		withoutRuntimeRoot = append(withoutRuntimeRoot, line)
	}
	if runtimeRootCount != 1 {
		t.Errorf("the buildkitd shared runtime-root dir { search } grant must exist exactly once, found %d", runtimeRootCount)
	}
	if violations := buildkitdIdentityViolations(strings.Join(withoutRuntimeRoot, "\n")); len(violations) == 0 {
		t.Error("the missing-runtime-root mutation must trip the buildkitd authority invariants")
	}

	// The 4C-73/74/75/76/78 + R7 categorized runtime-tree dir plane: exactly the ONE
	// { getattr search write add_name create remove_name mounton setattr } rule, once — a NEW pair/plane (PLANE H),
	// the FIRST builder_runtime_t authority of the buildkitd domain; the
	// 4C-73 bare getattr rule WIDENED IN PLACE by the 4C-73 canonical
	// run 37660355610's own terminal search boundary (the stale-socket
	// unlinkat's path-walk component, requested=denied=0x20000000),
	// AGAIN by the 4C-74 correction-1 canonical run 37683155675's own
	// terminal write boundary (the AF_UNIX bind attempt's dir write
	// hook, requested=0x20000004 denied=0x4, the UNTRACED-OWNER),
	// ONCE MORE by the 4C-76 canonical run 37997013594's own terminal
	// add_name boundary (the AF_UNIX socket-path creation's dir add_name
	// hook inside the traced sys_bind window, requested=0x24000000
	// denied=0x4000000) and FINALLY by the 4C-77 canonical run
	// 38043216013's own terminal remove_name boundary (the post-bind
	// sys_unlinkat's dir remove_name hook — the bind itself SUCCEEDED
	// under the 4C-77 sock_file create grant, sys_bind -> 0x0 —
	// requested=0x28000000 denied=0x8000000) — ONE
	// rule, never split, never a widening of the state-tree rules, never
	// a copy of the RootlessKit/manager/daemon runtime owners, and never
	// a widening of the PLANE G root-plane search (the root getattr has
	// no live evidence).
	const canonicalRuntimeTree = "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir { getattr search write add_name create remove_name mounton setattr };"
	var withoutRuntimeTree []string
	runtimeTreeCount := 0
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == canonicalRuntimeTree {
			runtimeTreeCount++
			continue
		}
		withoutRuntimeTree = append(withoutRuntimeTree, line)
	}
	if runtimeTreeCount != 1 {
		t.Errorf("the buildkitd categorized runtime-tree dir { getattr search write add_name remove_name } grant must exist exactly once, found %d", runtimeTreeCount)
	}
	if violations := buildkitdIdentityViolations(strings.Join(withoutRuntimeTree, "\n")); len(violations) == 0 {
		t.Error("the missing-runtime-tree mutation must trip the buildkitd authority invariants")
	}

	// The 4C-77/79/82 categorized runtime-tree sock_file plane (PLANE I):
	// exactly the ONE { create unlink setattr } rule, once — a NEW pair+class
	// (the AF_UNIX socket object's own inode-creation hook, the 4C-76
	// canonical run 38027012897's own terminal record inside the traced
	// sys_bind window) WIDENED IN PLACE by the 4C-79 socket-file unlink
	// hook (the 4C-78 canonical run 38072642982's own terminal causal
	// record inside the failing post-bind sys_unlinkat, AFTER the
	// granted dir remove_name hook had passed in the same syscall) and
	// AGAIN by the 4C-82 socket-file setattr hook (the L1-lifecycle-proven
	// chmod owner: the chmod on the op socket path whose failure is the
	// logged error buildkitd reports and exits on — the old
	// HANDLED/NON-TERMINAL classification superseded), never a widening
	// of the dir rule, never the daemon transport, never a conventional
	// AF_UNIX bundle.
	const canonicalRuntimeSockFile = "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:sock_file { create unlink setattr };"
	var withoutRuntimeSockFile []string
	runtimeSockFileCount := 0
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == canonicalRuntimeSockFile {
			runtimeSockFileCount++
			continue
		}
		withoutRuntimeSockFile = append(withoutRuntimeSockFile, line)
	}
	if runtimeSockFileCount != 1 {
		t.Errorf("the buildkitd categorized runtime-tree sock_file { create unlink setattr } grant must exist exactly once, found %d", runtimeSockFileCount)
	}
	if violations := buildkitdIdentityViolations(strings.Join(withoutRuntimeSockFile, "\n")); len(violations) == 0 {
		t.Error("the missing-runtime-tree-sock_file mutation must trip the buildkitd authority invariants")
	}

	// Mutation guards: every forbidden authority shape appended to the
	// module must trip the authority invariants; transition mutations
	// must trip the exactly-one edge invariant.
	for _, mut := range []struct {
		name string
		rule string
	}{
		// the older, narrower shapes (missing read/open)
		{"the bare 4C-58 form (missing read+open)", "allow docker_helper_rootlesskit_t docker_helper_buildkitd_exec_t:file execute;"},
		{"execute + read (missing open)", "allow docker_helper_rootlesskit_t docker_helper_buildkitd_exec_t:file { execute read };"},
		{"execute + open (missing read)", "allow docker_helper_rootlesskit_t docker_helper_buildkitd_exec_t:file { execute open };"},
		// missing members of the quadruple
		{"missing execute (read+open only)", "allow docker_helper_rootlesskit_t docker_helper_buildkitd_exec_t:file { read open };"},
		// forbidden additions
		{"execute_no_trans instead", "allow docker_helper_rootlesskit_t docker_helper_buildkitd_exec_t:file execute_no_trans;"},
		{"execute_no_trans additionally", "allow docker_helper_rootlesskit_t docker_helper_buildkitd_exec_t:file { execute read open execute_no_trans };"},
		{"getattr addition", "allow docker_helper_rootlesskit_t docker_helper_buildkitd_exec_t:file { execute read open getattr };"},
		{"map addition", "allow docker_helper_rootlesskit_t docker_helper_buildkitd_exec_t:file { execute read open map };"},
		{"entrypoint addition", "allow docker_helper_rootlesskit_t docker_helper_buildkitd_exec_t:file { execute read open entrypoint };"},
		{"fourth permission sweep (full exec bundle)", "allow docker_helper_rootlesskit_t docker_helper_buildkitd_exec_t:file { execute read open getattr map };"},
		// the generic bin_t bundle
		{"generic bin_t execute for the flow", "allow docker_helper_rootlesskit_t bin_t:file { execute };"},
		{"generic bin_t read+open for the flow", "allow docker_helper_rootlesskit_t bin_t:file { read open };"},
		{"generic bin_t execute_no_trans for the flow", "allow docker_helper_rootlesskit_t bin_t:file execute_no_trans;"},
		{"generic bin_t full bundle for the flow", "allow docker_helper_rootlesskit_t bin_t:file { execute read open getattr map };"},
		// wrong sources on the exec type
		{"daemon execute on the exec type", "allow docker_helper_t docker_helper_buildkitd_exec_t:file execute;"},
		{"manager execute on the exec type", "allow docker_helper_builder_t docker_helper_buildkitd_exec_t:file execute;"},
		{"launcher execute on the exec type", "allow docker_helper_builder_launcher_t docker_helper_buildkitd_exec_t:file execute;"},
		{"slirp4netns execute on the exec type", "allow docker_helper_slirp4netns_t docker_helper_buildkitd_exec_t:file execute;"},
		{"buildkitd domain execute on its own exec type", "allow docker_helper_buildkitd_t docker_helper_buildkitd_exec_t:file execute;"},
		// wrong targets from the flow domain
		{"self re-exec re-grant", "allow docker_helper_rootlesskit_t docker_helper_rootlesskit_exec_t:file execute;"},
		{"slirp4netns exec re-grant", "allow docker_helper_rootlesskit_t docker_helper_slirp4netns_exec_t:file execute;"},
		// the transition bundle stays closed
		{"process transition toward the domain with the conventional bundle", "allow docker_helper_rootlesskit_t docker_helper_buildkitd_t:process { transition siginh };"},
		{"process transition + noatsecure", "allow docker_helper_rootlesskit_t docker_helper_buildkitd_t:process { transition noatsecure };"},
		{"process transition + rlimitinh", "allow docker_helper_rootlesskit_t docker_helper_buildkitd_t:process { transition rlimitinh };"},
		{"process transition + setexec", "allow docker_helper_rootlesskit_t docker_helper_buildkitd_t:process { transition setexec };"},
		{"fork instead of transition", "allow docker_helper_rootlesskit_t docker_helper_buildkitd_t:process fork;"},
		{"dyntransition instead of transition", "allow docker_helper_rootlesskit_t docker_helper_buildkitd_t:process dyntransition;"},
		{"process2 nnp_transition toward the domain", "allow docker_helper_rootlesskit_t docker_helper_buildkitd_t:process2 nnp_transition;"},
		{"wrong-class transition shape", "allow docker_helper_rootlesskit_t docker_helper_buildkitd_t:file transition;"},
		{"wrong-source transition from the manager", "allow docker_helper_builder_t docker_helper_buildkitd_t:process transition;"},
		{"wrong-source transition from the launcher", "allow docker_helper_builder_launcher_t docker_helper_buildkitd_t:process transition;"},
		{"wrong-source transition from the daemon", "allow docker_helper_t docker_helper_buildkitd_t:process transition;"},
		{"wrong-source transition from slirp4netns", "allow docker_helper_slirp4netns_t docker_helper_buildkitd_t:process transition;"},
		{"wrong-target transition into the daemon", "allow docker_helper_rootlesskit_t docker_helper_t:process transition;"},
		{"wrong-target transition into the container domain", "allow docker_helper_rootlesskit_t docker_helper_container_t:process transition;"},
		{"target entrypoint rule", "allow docker_helper_buildkitd_t docker_helper_buildkitd_exec_t:file { entrypoint execute read open getattr map };"},
		{"target capability grant", "allow docker_helper_buildkitd_t self:capability sys_admin;"},
		{"target cap_userns grant", "allow docker_helper_buildkitd_t self:cap_userns sys_admin;"},
		// the 4C-62 target-plane mutations (the conventional entry bundle is NOT copied)
		{"the old 4C-61 bare entrypoint form", "allow docker_helper_buildkitd_t docker_helper_buildkitd_exec_t:file entrypoint;"},
		{"entrypoint + read only", "allow docker_helper_buildkitd_t docker_helper_buildkitd_exec_t:file { entrypoint read };"},
		{"entrypoint + execute only", "allow docker_helper_buildkitd_t docker_helper_buildkitd_exec_t:file { entrypoint execute };"},
		{"missing entrypoint", "allow docker_helper_buildkitd_t docker_helper_buildkitd_exec_t:file { read execute };"},
		{"missing read", "allow docker_helper_buildkitd_t docker_helper_buildkitd_exec_t:file { entrypoint execute };"},
		{"missing execute", "allow docker_helper_buildkitd_t docker_helper_buildkitd_exec_t:file { entrypoint read };"},
		{"open instead of read", "allow docker_helper_buildkitd_t docker_helper_buildkitd_exec_t:file { entrypoint open execute };"},
		{"getattr instead of execute", "allow docker_helper_buildkitd_t docker_helper_buildkitd_exec_t:file { entrypoint read getattr };"},
		{"map instead of execute", "allow docker_helper_buildkitd_t docker_helper_buildkitd_exec_t:file { entrypoint read map };"},
		{"the old 4C-61/62 triple form (missing getattr)", "allow docker_helper_buildkitd_t docker_helper_buildkitd_exec_t:file { entrypoint read execute };"},
		{"the old 4C-61/62/85 quadruple form (missing open)", "allow docker_helper_buildkitd_t docker_helper_buildkitd_exec_t:file { entrypoint read execute getattr };"},
		{"the old R7 open-quintuple form (missing execute_no_trans)", "allow docker_helper_buildkitd_t docker_helper_buildkitd_exec_t:file { entrypoint read execute getattr open };"},
		{"the sextuple + write", "allow docker_helper_buildkitd_t docker_helper_buildkitd_exec_t:file { entrypoint read execute getattr open execute_no_trans write };"},
		{"the sextuple + append", "allow docker_helper_buildkitd_t docker_helper_buildkitd_exec_t:file { entrypoint read execute getattr open execute_no_trans append };"},
		{"the sextuple + map", "allow docker_helper_buildkitd_t docker_helper_buildkitd_exec_t:file { entrypoint read execute getattr open execute_no_trans map };"},
		{"the sextuple + lock", "allow docker_helper_buildkitd_t docker_helper_buildkitd_exec_t:file { entrypoint read execute getattr open execute_no_trans lock };"},
		{"the sextuple + execmod", "allow docker_helper_buildkitd_t docker_helper_buildkitd_exec_t:file { entrypoint read execute getattr open execute_no_trans execmod };"},
		{"the slirp-style entry bundle copied whole", "allow docker_helper_buildkitd_t docker_helper_buildkitd_exec_t:file { entrypoint read open execute getattr map };"},
		{"parallel bare open rule beside the canonical entry grant", "allow docker_helper_buildkitd_t docker_helper_buildkitd_exec_t:file open;"},
		{"parallel bare execute_no_trans rule beside the canonical entry grant", "allow docker_helper_buildkitd_t docker_helper_buildkitd_exec_t:file execute_no_trans;"},
		{"the open rung on the generic executable type", "allow docker_helper_buildkitd_t bin_t:file open;"},
		{"the execute_no_trans rung on the generic executable type", "allow docker_helper_buildkitd_t bin_t:file execute_no_trans;"},
		{"target grant from the wrong source (the flow)", "allow docker_helper_rootlesskit_t docker_helper_buildkitd_exec_t:file { entrypoint read execute getattr open execute_no_trans };"},
		{"target grant from the manager", "allow docker_helper_builder_t docker_helper_buildkitd_exec_t:file { entrypoint read execute getattr open execute_no_trans };"},
		{"target grant toward the wrong target", "allow docker_helper_buildkitd_t bin_t:file { entrypoint read execute };"},
		{"target grant toward the slirp4netns exec type", "allow docker_helper_buildkitd_t docker_helper_slirp4netns_exec_t:file { entrypoint read execute };"},
		{"target grant on the wrong class", "allow docker_helper_buildkitd_t docker_helper_buildkitd_exec_t:process { entrypoint read execute };"},
		{"brace equivalent of the target rule", "allow docker_helper_buildkitd_t docker_helper_buildkitd_exec_t:file { entrypoint };"},
		{"reordered brace form of the target rule", "allow docker_helper_buildkitd_t docker_helper_buildkitd_exec_t:file { execute entrypoint read };"},
		{"split target grant", "allow docker_helper_buildkitd_t docker_helper_buildkitd_exec_t:file entrypoint;\nallow docker_helper_buildkitd_t docker_helper_buildkitd_exec_t:file { read execute };"},
		{"duplicate of the target-side rule", canonicalEntry},
		// the 4C-64 state-root plane (the ONE { getattr search } rule; the
		// missing-rule case is covered by the withoutStateRoot removal above)
		{"the old 4C-63 bare getattr form (missing search)", "allow docker_helper_buildkitd_t docker_helper_builder_state_root_t:dir getattr;"},
		{"search-only (missing getattr)", "allow docker_helper_buildkitd_t docker_helper_builder_state_root_t:dir search;"},
		{"missing search (bare-getattr shape)", "allow docker_helper_buildkitd_t docker_helper_builder_state_root_t:dir { getattr };"},
		{"missing getattr (search-only shape)", "allow docker_helper_buildkitd_t docker_helper_builder_state_root_t:dir { search };"},
		{"read instead", "allow docker_helper_buildkitd_t docker_helper_builder_state_root_t:dir read;"},
		{"open instead", "allow docker_helper_buildkitd_t docker_helper_builder_state_root_t:dir open;"},
		{"write instead", "allow docker_helper_buildkitd_t docker_helper_builder_state_root_t:dir write;"},
		{"third permission read", "allow docker_helper_buildkitd_t docker_helper_builder_state_root_t:dir { getattr search read };"},
		{"third permission open", "allow docker_helper_buildkitd_t docker_helper_builder_state_root_t:dir { getattr search open };"},
		{"third permission write", "allow docker_helper_buildkitd_t docker_helper_builder_state_root_t:dir { getattr search write };"},
		{"third permission setattr", "allow docker_helper_buildkitd_t docker_helper_builder_state_root_t:dir { getattr search setattr };"},
		{"third permission add_name", "allow docker_helper_buildkitd_t docker_helper_builder_state_root_t:dir { getattr search add_name };"},
		{"third permission remove_name", "allow docker_helper_buildkitd_t docker_helper_builder_state_root_t:dir { getattr search remove_name };"},
		{"third permission create", "allow docker_helper_buildkitd_t docker_helper_builder_state_root_t:dir { getattr search create };"},
		{"third permission rmdir", "allow docker_helper_buildkitd_t docker_helper_builder_state_root_t:dir { getattr search rmdir };"},
		{"third permission mounton", "allow docker_helper_buildkitd_t docker_helper_builder_state_root_t:dir { getattr search mounton };"},
		{"third permission lock", "allow docker_helper_buildkitd_t docker_helper_builder_state_root_t:dir { getattr search lock };"},
		{"state-root grant from the wrong source", "allow docker_helper_rootlesskit_t docker_helper_builder_state_root_t:dir getattr;"},
		{"state-root grant from the wrong source (the pair form)", "allow docker_helper_rootlesskit_t docker_helper_builder_state_root_t:dir { getattr search };"},
		{"state-root grant toward the wrong target (builder_state_t)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir { getattr search };"},
		{"state-root grant toward the wrong target (builder_runtime_root_t)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_root_t:dir { getattr search };"},
		{"state-root grant toward the wrong target (builder_runtime_t)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir { getattr search };"},
		{"state-root grant on the wrong class", "allow docker_helper_buildkitd_t docker_helper_builder_state_root_t:file { getattr search };"},
		{"reordered brace form of the state-root rule", "allow docker_helper_buildkitd_t docker_helper_builder_state_root_t:dir { search getattr };"},
		{"parallel bare getattr rule beside the canonical pair", "allow docker_helper_buildkitd_t docker_helper_builder_state_root_t:dir getattr;"},
		{"parallel bare search rule beside the canonical pair", "allow docker_helper_buildkitd_t docker_helper_builder_state_root_t:dir search;"},
		{"split state-root grant", "allow docker_helper_buildkitd_t docker_helper_builder_state_root_t:dir getattr;\nallow docker_helper_buildkitd_t docker_helper_builder_state_root_t:dir search;"},
		{"duplicate of the state-root rule", canonicalStateRoot},
		// the 4C-68/80/81/86/87/88 categorized state-tree plane (exactly the
		// { getattr search write add_name read open create remove_name
		// rmdir } nonuple; the missing-rule case is covered by the
		// withoutStateTree removal above; the 4C-80 read, the 4C-81 open,
		// the 4C-86 create, the 4C-87 remove_name and the 4C-88 rmdir
		// widened IN PLACE — the old 4C-68 quadruple, 4C-80 quintuple,
		// 4C-81 sextuple, 4C-86 septuple and 4C-87 octuple forms are
		// pinned below)
		{"the old 4C-68 quadruple form (missing read+open)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir { getattr search write add_name };"},
		{"the old 4C-80 quintuple form (missing open)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir { getattr search write add_name read };"},
		{"the old 4C-67 triple form (missing add_name)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir { getattr search write };"},
		{"the old 4C-66 pair form (missing write+add_name)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir { getattr search };"},
		{"the brace search-write form (missing getattr+add_name)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir { search write };"},
		{"the brace getattr-write form (missing search+add_name)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir { getattr write };"},
		{"the brace search-add_name form (missing getattr+write)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir { search add_name };"},
		{"the old 4C-65 bare getattr form (missing search+write+add_name)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir getattr;"},
		{"the brace getattr-only form (missing search+write+add_name)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir { getattr };"},
		{"search-only (missing getattr+write+add_name)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir search;"},
		{"the brace search-only form (missing getattr+write+add_name)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir { search };"},
		{"write-only (missing getattr+search+add_name)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir write;"},
		{"the brace write-only form (missing getattr+search+add_name)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir { write };"},
		{"add_name-only (missing getattr+search+write)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir add_name;"},
		{"the brace add_name-only form (missing getattr+search+write)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir { add_name };"},
		{"create instead", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir create;"},
		{"remove_name instead", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir remove_name;"},
		{"read instead", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir read;"},
		{"open instead", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir open;"},
		{"setattr instead", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir setattr;"},
		{"rmdir instead", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir rmdir;"},
		{"mounton instead", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir mounton;"},
		{"lock instead", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir lock;"},
		// the seventh-permission sweep on the octuple: dir:open is
		// NOT a directory-IO bundle — the kernel emits each hook as
		// its own decision; none rides the open grant; dir-class and
		// file-class decisions are never combined (the remove_name
		// sibling is the 4C-87 GRANTED member — never a granted
		// neighbor re-granted)
		{"the old 4C-81 sextuple form (missing create)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir { getattr search write add_name read open };"},
		// the eighth-permission sweep on the octuple: dir:remove_name is
		// NOT a directory-removal bundle — the 4C-87 grant is the delayed
		// runtime self-maintenance stale-entry removal's own hook (the
		// 4C-37R death-window run 38181580505's terminal causal record,
		// the "Failed to remove" stderr correlation); rmdir/setattr/
		// rename/mounton/lock stay their own live-evidence phases and
		// the kernel emits each hook as its own decision; none rides
		// the remove_name grant; dir-class and file-class decisions are
		// never combined; the 4C-87 octuple (the nonuple MINUS rmdir) is
		// now the OLD shape, and the 4C-86 septuple is two generations old
		{"the old 4C-87 octuple form (missing rmdir)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir { getattr search write add_name read open create remove_name };"},
		{"the octuple + setattr", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir { getattr search write add_name read open create remove_name setattr };"},
		{"the octuple + rename", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir { getattr search write add_name read open create remove_name rename };"},
		{"the octuple + mounton", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir { getattr search write add_name read open create remove_name mounton };"},
		{"the octuple + lock", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir { getattr search write add_name read open create remove_name lock };"},
		// the ninth-permission sweep on the nonuple: dir:rmdir is
		// NOT a directory-removal bundle — the 4C-88 grant is the
		// 4C-87 canonical run 38277632228's own terminal causal
		// record (the stale-entry removal advanced one hook deeper
		// under the 4C-87 remove_name grant: requested==denied=
		// 0x40000000, the "Failed to remove" stderr correlation 94us
		// after the denial); setattr/rename/mounton/lock stay their
		// own live-evidence phases and the kernel emits each hook as
		// its own decision; none rides the rmdir grant; dir-class and
		// file-class decisions are never combined
		{"the nonuple + setattr", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir { getattr search write add_name read open create remove_name rmdir setattr };"},
		{"the nonuple + rename", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir { getattr search write add_name read open create remove_name rmdir rename };"},
		{"the nonuple + mounton", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir { getattr search write add_name read open create remove_name rmdir mounton };"},
		{"the nonuple + lock", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir { getattr search write add_name read open create remove_name rmdir lock };"},
		{"state-tree grant from the wrong source (the flow)", "allow docker_helper_rootlesskit_t docker_helper_builder_state_t:dir getattr;"},
		{"state-tree grant from the wrong source (the manager)", "allow docker_helper_builder_t docker_helper_builder_state_t:dir getattr;"},
		{"state-tree grant from the wrong source (the daemon)", "allow docker_helper_t docker_helper_builder_state_t:dir getattr;"},
		{"state-tree grant from the wrong source (the launcher)", "allow docker_helper_builder_launcher_t docker_helper_builder_state_t:dir getattr;"},
		{"state-tree grant toward the wrong target (builder_state_root_t)", "allow docker_helper_buildkitd_t docker_helper_builder_state_root_t:dir getattr;"},
		{"state-tree grant toward the wrong target (builder_t)", "allow docker_helper_buildkitd_t docker_helper_builder_t:dir getattr;"},
		{"state-tree grant toward the wrong target (builder_runtime_root_t)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_root_t:dir getattr;"},
		{"state-tree grant on the wrong class (file)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file getattr;"},
		{"state-tree grant on the wrong class (file, add_name shape)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file add_name;"},
		{"reordered brace of the state-tree sextuple", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir { search write add_name read open getattr };"},
		{"split state-tree grant (getattr+search rule + write add_name rule)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir { getattr search };\nallow docker_helper_buildkitd_t docker_helper_builder_state_t:dir { write add_name };"},
		{"split state-tree grant (getattr rule + search write add_name rule)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir getattr;\nallow docker_helper_buildkitd_t docker_helper_builder_state_t:dir { search write add_name };"},
		{"parallel bare write rule beside the canonical quadruple", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir write;"},
		{"parallel bare add_name rule beside the canonical quadruple", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir add_name;"},
		{"duplicate of the state-tree rule", canonicalStateTree},
		// the 4C-71/89/91 categorized state-tree FILE plane (exactly the
		// ONE { create read open lock write getattr } sextuple, widened IN
		// PLACE from the 4C-70 triple by the 4C-71 lock, the 4C-89 write
		// and the 4C-91 getattr; the missing-rule case is covered by the
		// withoutStateFile removal above; the dir rule above stays
		// byte-for-semantics the nonuple — a permission added to the dir
		// rule is a dir-plane mutation, never the file plane)
		// the old 4C-69 bare create form (missing read+open+lock)
		{"the old 4C-69 bare create form (missing read+open+lock)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file create;"},
		// the old 4C-70 triple form (missing lock)
		{"the old 4C-70 triple form (missing lock)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { create read open };"},
		// missing members of the triple
		{"the state-file { create read } (missing open+lock)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { create read };"},
		{"the state-file { create open } (missing read+lock)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { create open };"},
		{"the state-file { read open } (missing create+lock)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { read open };"},
		{"the state-file read/open-only without create", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { read open };"},
		{"the state-file lock-only (missing create+read+open)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file lock;"},
		// single-perm instead-of shapes
		{"the state-file read instead", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file read;"},
		{"the state-file write instead", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file write;"},
		{"the state-file open instead", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file open;"},
		{"the state-file getattr instead", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file getattr;"},
		{"the state-file setattr instead", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file setattr;"},
		{"the state-file lock instead", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file lock;"},
		{"the state-file unlink instead", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file unlink;"},
		{"the state-file append instead", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file append;"},
		{"the state-file map instead", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file map;"},
		{"the state-file execute instead", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file execute;"},
		// the seventh-permission sweep on the sextuple: file:getattr is
		// NOT a metadata bundle — the 4C-91 grant is the 4C-90
		// classification run 38297354828's own terminal causal record
		// (the containerdmeta.db openat SUCCEEDED under the granted
		// create/open and the POST-OPEN fstat denied; the fatal
		// "buildkitd: stat .../containerdmeta.db: permission denied"
		// line is the fstat error surfacing); ioctl/unlink/setattr/
		// append/map/execute stay their own live-evidence phases (ioctl
		// is the 4C-90 fs-verity probe WARNING sibling, non-fatal by
		// design; unlink is the cleanup/failure-response sibling) and
		// the kernel emits each hook as its own decision; none rides the
		// getattr grant; the old quintuple (the sextuple MINUS getattr)
		// is now the OLD shape and the old-triple/old-quartet shapes stay
		// covered as the without-write/without-lock regressions
		{"the old 4C-89 quintuple form (missing getattr)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { create read open lock write };"},
		{"the old 4C-71 quartet form (missing write and getattr)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { create read open lock };"},
		{"the sextuple + ioctl", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { create read open lock write getattr ioctl };"},
		{"the sextuple + setattr", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { create read open lock write getattr setattr };"},
		{"the sextuple + unlink", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { create read open lock write getattr unlink };"},
		{"the sextuple + append", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { create read open lock write getattr append };"},
		{"the sextuple + map", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { create read open lock write getattr map };"},
		{"the sextuple + execute", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { create read open lock write getattr execute };"},
		{"the old quintuple + ioctl (the forbidden paired grant)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { create read open lock write ioctl };"},
		{"the old triple + write (missing lock)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { create read open write };"},
		{"the old triple + getattr (missing lock)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { create read open getattr };"},
		{"the old triple + setattr (missing lock)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { create read open setattr };"},
		{"the old triple + unlink (missing lock)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { create read open unlink };"},
		{"the old triple + write (missing lock)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { create read open write };"},
		{"the old triple + getattr (missing lock)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { create read open getattr };"},
		{"the old triple + setattr (missing lock)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { create read open setattr };"},
		{"the old triple + unlink (missing lock)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { create read open unlink };"},
		// the conventional bundles copied whole stay forbidden
		{"the state-file triple { create open write }", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { create open write };"},
		{"the writable-file bundle { create open write getattr setattr }", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { create open write getattr setattr };"},
		{"the RootlessKit seven-perm shape copied whole", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { create open read write getattr setattr lock };"},
		{"the manager's writable-file shape copied whole", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { create read write open getattr setattr unlink };"},
		// the class boundary: the authority is the pair (tclass=file) —
		// the same permission names on the OTHER classes are DIFFERENT
		// authorities and stay forbidden (dir:create would widen the dir
		// rule's class plane; lnk_file/sock_file are other classes of the
		// per-op tree); the widened { read open } shape is pinned on the
		// wrong classes too
		{"the wrong class (dir:create)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir create;"},
		{"the wrong class (lnk_file:create)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:lnk_file create;"},
		{"the wrong class (sock_file:create)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:sock_file create;"},
		{"the wrong class (dir:{ read open })", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir { read open };"},
		{"the wrong class (lnk_file:{ read open })", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:lnk_file { read open };"},
		{"the wrong class (sock_file:{ read open })", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:sock_file { read open };"},
		// the snapshot-tree lnk_file pair's own shapes: the canonical rule
		// is { create setattr getattr read } — the read bit is the
		// snapshot-preparation readlink rung (UAT 39063033862 serial 826
		// + UAT 39066935506 serial 811, the fatal "failed to read link"
		// on .../snapshots/<n>/bin/arch); no parallel bare bit, no
		// unproven ride-along, no narrowed pre-rung shape, and the
		// manager's bare unlink shape stays manager-scoped
		{"parallel snapshot-tree bare read rule beside the canonical lnk_file set", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:lnk_file read;"},
		{"widened snapshot-tree lnk_file set +write", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:lnk_file { create setattr getattr read write };"},
		{"the pre-serial-826 shape appended (missing read)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:lnk_file { create setattr getattr };"},
		{"the manager's unlink shape copied into the buildkitd lnk_file rule", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:lnk_file unlink;"},
		// the OCI-worker process-group setup rule's own shapes: the
		// canonical rule is the bare self:process setpgid singleton (UAT
		// 39074498186 serials 1323/1324 + the S15 probe reproduction
		// 9089/9090, the fatal "fork/exec buildkit-runc" whose exec never
		// ran); no signal/capability ride-along, no explicit-target
		// parallel spelling, no other domain's process authority copied
		// into the worker domain
		{"widened process-group setup +signal ride-along", "allow docker_helper_buildkitd_t self:process { setpgid signal };"},
		{"the manager's process authority shape copied into the worker", "allow docker_helper_buildkitd_t self:process { signull signal sigkill };"},
		{"parallel explicit-target setpgid spelling beside the self form", "allow docker_helper_buildkitd_t docker_helper_buildkitd_t:process setpgid;"},
		{"split process-group setup (bare setpgid + parallel self rule)", "allow docker_helper_buildkitd_t self:process setpgid;\nallow docker_helper_buildkitd_t self:process setpgid;"},
		{"the wrong class (dir:lock)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir lock;"},
		{"the wrong class (dir:{ create read open lock })", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir { create read open lock };"},
		// wrong source/target on the create shape and on the widened shape
		{"state-file grant from the wrong source (the flow)", "allow docker_helper_rootlesskit_t docker_helper_builder_state_t:file create;"},
		{"state-file grant from the wrong source (the manager)", "allow docker_helper_builder_t docker_helper_builder_state_t:file create;"},
		{"state-file grant from the wrong source (the daemon)", "allow docker_helper_t docker_helper_builder_state_t:file create;"},
		{"state-file grant from the wrong source (the launcher)", "allow docker_helper_builder_launcher_t docker_helper_builder_state_t:file create;"},
		{"state-file triple from the wrong source (the flow)", "allow docker_helper_rootlesskit_t docker_helper_builder_state_t:file { create read open };"},
		{"state-file triple from the wrong source (the manager)", "allow docker_helper_builder_t docker_helper_builder_state_t:file { create read open };"},
		{"state-file triple from the wrong source (the daemon)", "allow docker_helper_t docker_helper_builder_state_t:file { create read open };"},
		{"state-file triple from the wrong source (the launcher)", "allow docker_helper_builder_launcher_t docker_helper_builder_state_t:file { create read open };"},
		{"state-file quadruple from the wrong source (the flow)", "allow docker_helper_rootlesskit_t docker_helper_builder_state_t:file { create read open lock };"},
		{"state-file quadruple from the wrong source (the manager)", "allow docker_helper_builder_t docker_helper_builder_state_t:file { create read open lock };"},
		{"state-file grant toward the wrong target (builder_state_root_t)", "allow docker_helper_buildkitd_t docker_helper_builder_state_root_t:file create;"},
		{"state-file grant toward the wrong target (builder_t)", "allow docker_helper_buildkitd_t docker_helper_builder_t:file create;"},
		{"state-file grant toward the wrong target (builder_runtime_t)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:file create;"},
		{"state-file grant toward the wrong target (builder_runtime_root_t)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_root_t:file create;"},
		{"state-file triple toward the wrong target (builder_state_root_t)", "allow docker_helper_buildkitd_t docker_helper_builder_state_root_t:file { create read open };"},
		{"state-file triple toward the wrong target (builder_t)", "allow docker_helper_buildkitd_t docker_helper_builder_t:file { create read open };"},
		{"state-file triple toward the wrong target (builder_runtime_t)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:file { create read open };"},
		{"state-file triple toward the wrong target (builder_runtime_root_t)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_root_t:file { create read open };"},
		{"state-file quadruple toward the wrong target (builder_state_root_t)", "allow docker_helper_buildkitd_t docker_helper_builder_state_root_t:file { create read open lock };"},
		{"state-file quadruple toward the wrong target (builder_t)", "allow docker_helper_buildkitd_t docker_helper_builder_t:file { create read open lock };"},
		// THE ANTI-MERGE BOUNDARY (the 4C-59 same-mask plane): the mask
		// 0x40002 also names the 4C-59 source-exec image-read grant
		// rootlesskit_t -> buildkitd_exec_t:file { read open } — same
		// mask, same tclass, a DIFFERENT subject/target/security
		// plane/semantic object; the exec pair must never carry the
		// state-file shape, the state-file plane must never widen the
		// quarantined exec pair, and buildkitd_t -> buildkitd_exec_t:file
		// open stays UNGRANTED
		{"anti-merge: the exec pair carrying the state-file shape", "allow docker_helper_buildkitd_t docker_helper_buildkitd_exec_t:file { create read open };"},
		{"anti-merge: the exec pair carrying the old state-file shape", "allow docker_helper_buildkitd_t docker_helper_buildkitd_exec_t:file { create read open };"},
		{"anti-merge: the quarantined exec open widened on the entry triple", "allow docker_helper_buildkitd_t docker_helper_buildkitd_exec_t:file { entrypoint read execute open };"},
		// order/brace/split/parallel/duplicate shapes
		{"order equivalent of the state-file rule", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { open read create };"},
		{"order equivalent of the state-file quadruple", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { lock open read create };"},
		{"old brace equivalent of the triple rule", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { create read open };"},
		{"split state-file grant (triple rule + lock rule)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { create read open };\nallow docker_helper_buildkitd_t docker_helper_builder_state_t:file lock;"},
		{"split state-file grant (create+lock rule + read open rule)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { create lock };\nallow docker_helper_buildkitd_t docker_helper_builder_state_t:file { read open };"},
		{"parallel bare lock rule beside the canonical quadruple", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file lock;"},
		{"old brace equivalent of the create-only rule", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { create };"},
		{"split state-file grant (create rule + read open rule)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file create;\nallow docker_helper_buildkitd_t docker_helper_builder_state_t:file { read open };"},
		{"split state-file grant (create open rule + read rule)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { create open };\nallow docker_helper_buildkitd_t docker_helper_builder_state_t:file read;"},
		{"parallel bare create rule beside the canonical triple", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file create;"},
		{"parallel bare read rule beside the canonical triple", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file read;"},
		{"duplicate of the state-file rule", canonicalStateFile},
		// the R7 append rung on the categorized state-tree FILE plane:
		// exactly the ONE widened decuple rule (the 4C-69/70/71 + R7
		// rule WIDENED IN PLACE by the R7 append rung, run 39137800162's
		// own terminal runc-log.json O_APPEND open — the file EXISTS,
		// the create/open grant held; write and append are DIFFERENT
		// permissions — ONE rule never split); the missing bit, every
		// parallel/duplicate shape, every forbidden ride-along, the
		// wrong targets and the wrong sources trip
		{"the old R7 pre-append form (missing append)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { create read open lock write getattr rename setattr unlink };"},
		{"parallel bare append rule beside the canonical state-file rule", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file append;"},
		{"the decuple + execute", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { create read open lock write getattr rename setattr unlink append execute };"},
		{"the decuple + map", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { create read open lock write getattr rename setattr unlink append map };"},
		{"the decuple + link", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { create read open lock write getattr rename setattr unlink append link };"},
		{"the decuple + relabelfrom", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { create read open lock write getattr rename setattr unlink append relabelfrom };"},
		{"the decuple + relabelto", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { create read open lock write getattr rename setattr unlink append relabelto };"},
		{"the decuple + execmod", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:file { create read open lock write getattr rename setattr unlink append execmod };"},
		{"the append rung on the shared state root (file class)", "allow docker_helper_buildkitd_t docker_helper_builder_state_root_t:file append;"},
		{"the append rung on the generic file type (attribute)", "allow docker_helper_buildkitd_t file_type:file append;"},
		{"the append rung on the generic tmp file type", "allow docker_helper_buildkitd_t tmp_t:file append;"},
		{"the append rung from the wrong source (the flow)", "allow docker_helper_rootlesskit_t docker_helper_builder_state_t:file append;"},
		{"the append rung from the wrong source (the manager)", "allow docker_helper_builder_t docker_helper_builder_state_t:file append;"},
		{"the append rung from the wrong source (the daemon)", "allow docker_helper_t docker_helper_builder_state_t:file append;"},
		// the 4C-72 shared runtime-root dir plane (exactly the ONE bare
		// search rule; the missing-rule case is covered by the
		// withoutRuntimeRoot removal above; the appended buildkitd-source
		// shapes trip the seven-rule count, the reshaped cross-subject
		// shapes trip the standing-owner map)
		{"the brace search form of the runtime-root rule", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_root_t:dir { search };"},
		{"runtime-root getattr instead", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_root_t:dir getattr;"},
		{"runtime-root read instead", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_root_t:dir read;"},
		{"runtime-root open instead", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_root_t:dir open;"},
		{"runtime-root write instead", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_root_t:dir write;"},
		{"runtime-root add_name instead", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_root_t:dir add_name;"},
		{"runtime-root remove_name instead", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_root_t:dir remove_name;"},
		{"runtime-root create instead", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_root_t:dir create;"},
		{"runtime-root rmdir instead", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_root_t:dir rmdir;"},
		{"runtime-root setattr instead", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_root_t:dir setattr;"},
		{"runtime-root lock instead", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_root_t:dir lock;"},
		{"runtime-root mounton instead", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_root_t:dir mounton;"},
		{"runtime-root pair { search getattr }", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_root_t:dir { search getattr };"},
		{"runtime-root pair { search read }", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_root_t:dir { search read };"},
		{"runtime-root pair { search open }", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_root_t:dir { search open };"},
		{"runtime-root pair { search write }", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_root_t:dir { search write };"},
		{"runtime-root pair { search add_name }", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_root_t:dir { search add_name };"},
		{"runtime-root pair { search create }", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_root_t:dir { search create };"},
		{"runtime-root reshaped grant from the flow", "allow docker_helper_rootlesskit_t docker_helper_builder_runtime_root_t:dir { search getattr };"},
		{"runtime-root reshaped grant from the manager", "allow docker_helper_builder_t docker_helper_builder_runtime_root_t:dir getattr;"},
		{"runtime-root reshaped grant from the daemon", "allow docker_helper_t docker_helper_builder_runtime_root_t:dir getattr;"},
		{"runtime-root grant toward the wrong target (builder_runtime_t)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir search;"},
		{"runtime-root grant toward the wrong target (builder_state_root_t)", "allow docker_helper_buildkitd_t docker_helper_builder_state_root_t:dir search;"},
		{"runtime-root grant toward the wrong target (builder_state_t)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir search;"},
		{"runtime-root grant on the wrong class (file)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_root_t:file search;"},
		{"runtime-root grant on the wrong class (sock_file)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_root_t:sock_file search;"},
		{"categorized runtime-tree authority (dir search)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir search;"},
		{"categorized runtime-tree authority (file read)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:file read;"},
		{"categorized runtime-tree authority (sock_file getattr)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:sock_file getattr;"},
		{"categorized runtime-tree sock_file transport shape", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:sock_file { getattr open read write };"},
		{"parallel bare getattr rule beside the canonical bare search", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_root_t:dir getattr;"},
		{"split runtime-root grant (search rule + getattr rule)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_root_t:dir search;\nallow docker_helper_buildkitd_t docker_helper_builder_runtime_root_t:dir getattr;"},
		{"split runtime-root grant (the daemon search copied for the buildkitd)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_root_t:dir { search };\nallow docker_helper_buildkitd_t docker_helper_builder_runtime_root_t:dir getattr;"},
		{"duplicate of the runtime-root rule", canonicalRuntimeRoot},
		// the 4C-73/74/75/76/78 + R7 categorized RUNTIME-TREE dir plane (exactly the
		// ONE { getattr search write add_name create remove_name mounton setattr } rule, the 4C-73 bare getattr
		// WIDENED IN PLACE by the 4C-74 search, the 4C-75 write, the
		// 4C-76 add_name and the 4C-78 remove_name; the
		// missing-rule case is covered by the withoutRuntimeTree removal
		// above; the appended buildkitd-source shapes trip the
		// nine-rule count, the reshaped cross-subject shapes trip the
		// standing-owner map; the traversal/entry/mutation sweep below
		// pins every forbidden dir-class permission on the quintuple)
		// the old 4C-73 forms (missing search+write+add_name)
		{"the old 4C-73 bare getattr form (missing search+write+add_name)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir getattr;"},
		{"the old 4C-73 brace getattr form (missing search+write+add_name)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir { getattr };"},
		// the old 4C-74 pair form (missing write+add_name)
		{"the old 4C-74 pair form (missing write+add_name)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir { getattr search };"},
		// the old 4C-75 triple form (missing add_name)
		{"the old 4C-75 triple form (missing add_name)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir { getattr search write };"},
		// the old 4C-76 quadruple form (missing remove_name)
		{"the old 4C-76 quadruple form (missing remove_name)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir { getattr search write add_name };"},
		// missing members of the triple
		{"the { getattr write } pair (missing search)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir { getattr write };"},
		{"the { search write } pair (missing getattr)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir { search write };"},
		{"search-only (missing getattr+write)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir search;"},
		{"the brace search-only form (missing getattr+write)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir { search };"},
		{"write-only (missing getattr+search)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir write;"},
		{"the brace write-only form (missing getattr+search)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir { write };"},
		// single-perm instead-of shapes
		{"runtime-tree read instead", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir read;"},
		{"runtime-tree open instead", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir open;"},
		{"runtime-tree add_name instead", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir add_name;"},
		{"runtime-tree remove_name instead", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir remove_name;"},
		{"runtime-tree create instead", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir create;"},
		{"runtime-tree rmdir instead", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir rmdir;"},
		{"runtime-tree setattr instead", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir setattr;"},
		{"runtime-tree lock instead", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir lock;"},
		{"runtime-tree mounton instead", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir mounton;"},
		// the pair+X partials (missing search)
		{"runtime-tree pair { getattr read }", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir { getattr read };"},
		{"runtime-tree pair { getattr open }", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir { getattr open };"},
		{"runtime-tree pair { getattr add_name }", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir { getattr add_name };"},
		{"runtime-tree pair { getattr create }", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir { getattr create };"},
		{"runtime-tree pair { getattr lock }", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir { getattr lock };"},
		// the sixth-permission sweep on the widened quintuple: the
		// { getattr search write add_name remove_name } grant is NOT an
		// unlink/creation bundle — every forbidden member rides nothing
		// and the socket object's own sock_file:unlink, the rmdir and
		// the setattr hooks stay their own live-evidence phases;
		// dir-class and sock_file-class decisions are never combined
		// into one phase (the 4C-77-era quadruple+remove_name
		// mutation withdrawn: the canonical shape is the accepted one
		// now)
		{"the quintuple + read", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir { getattr search write add_name remove_name read };"},
		{"the quintuple + open", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir { getattr search write add_name remove_name open };"},
		{"the quintuple + create", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir { getattr search write add_name remove_name create };"},
		{"the quintuple + rmdir", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir { getattr search write add_name remove_name rmdir };"},
		{"the quintuple + setattr", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir { getattr search write add_name remove_name setattr };"},
		{"the quintuple + lock", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir { getattr search write add_name remove_name lock };"},
		{"the quintuple + mounton", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir { getattr search write add_name remove_name mounton };"},
		{"runtime-tree grant from the wrong source (the flow)", "allow docker_helper_rootlesskit_t docker_helper_builder_runtime_t:dir { getattr search write add_name create remove_name mounton setattr };"},
		{"runtime-tree grant from the wrong source (the manager)", "allow docker_helper_builder_t docker_helper_builder_runtime_t:dir { getattr search write add_name create remove_name mounton setattr };"},
		{"runtime-tree grant from the wrong source (the launcher)", "allow docker_helper_builder_launcher_t docker_helper_builder_runtime_t:dir { getattr search write add_name create remove_name mounton setattr };"},
		{"runtime-tree grant toward the wrong target (builder_runtime_root_t)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_root_t:dir { getattr search write add_name remove_name };"},
		{"runtime-tree grant toward the wrong target (builder_state_t)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:dir { getattr search write add_name remove_name };"},
		{"runtime-tree grant toward the wrong target (builder_state_root_t)", "allow docker_helper_buildkitd_t docker_helper_builder_state_root_t:dir { getattr search write add_name remove_name };"},
		{"runtime-tree grant on the wrong class (file)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:file { getattr search write add_name remove_name };"},
		{"runtime-tree grant on the wrong class (sock_file)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:sock_file { getattr search write add_name remove_name };"},
		{"runtime-tree grant on the wrong class (lnk_file)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:lnk_file { getattr search write add_name remove_name };"},
		{"reordered brace of the runtime-tree quintuple", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir { search write add_name remove_name getattr };"},
		{"parallel bare write rule beside the canonical quintuple", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir write;"},
		{"split runtime-tree grant (the bare getattr + the search write pair)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir getattr;\nallow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir { search write };"},
		{"split runtime-tree grant (the getattr brace + the bare write)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir { getattr };\nallow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir write;"},
		{"split runtime-tree grant (the old canonical pair + the bare write)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir { getattr search };\nallow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir write;"},
		{"duplicate of the runtime-tree rule", canonicalRuntimeTree},
		// the R7 setattr rung on the categorized runtime-tree dir plane:
		// exactly the ONE widened septuple rule (the 4C-73..78 rule
		// WIDENED IN PLACE by the R7 setattr rung, run 39133235511's
		// own terminal runc $XDG_RUNTIME_DIR fixup — ONE rule never
		// split); the missing bit, every parallel/duplicate shape, every
		// ride-along, every wrong source and every wrong target trips
		{"the old R7 pre-setattr form (missing setattr)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir { getattr search write add_name create remove_name mounton };"},
		{"parallel bare setattr rule beside the canonical runtime-tree rule", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir setattr;"},
		{"the septuple + read", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir { getattr search write add_name create remove_name mounton setattr read };"},
		{"the septuple + open", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir { getattr search write add_name create remove_name mounton setattr open };"},
		{"the septuple + rename", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir { getattr search write add_name create remove_name mounton setattr rename };"},
		{"the septuple + rmdir", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir { getattr search write add_name create remove_name mounton setattr rmdir };"},
		{"the septuple + lock", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir { getattr search write add_name create remove_name mounton setattr lock };"},
		{"the septuple + relabelto", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir { getattr search write add_name create remove_name mounton setattr relabelto };"},
		{"the setattr rung on the uncategorized shared runtime root", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_root_t:dir { getattr search setattr };"},
		{"the setattr rung on the shared runtime root (bare)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_root_t:dir setattr;"},
		{"the setattr rung on tmpfs", "allow docker_helper_buildkitd_t tmpfs_t:dir setattr;"},
		// the 4C-77/79/82 categorized runtime-tree SOCK_FILE plane (PLANE I):
		// exactly the ONE { create unlink setattr } rule (the 4C-77 bare
		// create WIDENED IN PLACE by the 4C-79 unlink and AGAIN by the
		// 4C-82 setattr — the L1-lifecycle-proven chmod owner, ONE rule
		// never split); every other sock_file permission, every other
		// source, every other shape on the pair trips; the dir rule is
		// byte-for-semantics unchanged and never absorbs the sock_file
		// class; the missing-unlink and missing-setattr cases are pinned
		// below
		{"the old 4C-77 bare create form (missing unlink+setattr)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:sock_file create;"},
		{"the old 4C-79 pair form (missing setattr)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:sock_file { create unlink };"},
		{"runtime-tree sock_file write instead", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:sock_file write;"},
		{"runtime-tree sock_file open instead", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:sock_file open;"},
		{"runtime-tree sock_file getattr instead", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:sock_file getattr;"},
		{"runtime-tree sock_file setattr instead", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:sock_file setattr;"},
		{"runtime-tree sock_file rename instead", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:sock_file rename;"},
		{"runtime-tree sock_file append instead", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:sock_file append;"},
		{"runtime-tree sock_file lock instead", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:sock_file lock;"},
		{"runtime-tree sock_file map instead", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:sock_file map;"},
		// the fourth-permission sweep on the widened triple: the
		// { create unlink setattr } grant is NOT a writable-socket bundle
		// — every forbidden member rides nothing; the L1 reclassification
		// stands (the setattr record's owning chmod was the terminal
		// lifecycle owner, its failure the logged error and the voluntary
		// exit); dir-class and sock_file-class decisions are never
		// combined
		{"the triple + write", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:sock_file { create unlink setattr write };"},
		{"the triple + open", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:sock_file { create unlink setattr open };"},
		{"the triple + getattr", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:sock_file { create unlink setattr getattr };"},
		{"the triple + read", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:sock_file { create unlink setattr read };"},
		{"the triple + rename", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:sock_file { create unlink setattr rename };"},
		{"the triple + append", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:sock_file { create unlink setattr append };"},
		{"the triple + lock", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:sock_file { create unlink setattr lock };"},
		{"the triple + map", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:sock_file { create unlink setattr map };"},
		{"runtime-tree sock_file the conventional AF_UNIX pair { create write }", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:sock_file { create write };"},
		{"runtime-tree sock_file grant from the wrong source (the daemon transport)", "allow docker_helper_t docker_helper_builder_runtime_t:sock_file { create unlink setattr };"},
		{"runtime-tree sock_file grant from the wrong source (the manager)", "allow docker_helper_builder_t docker_helper_builder_runtime_t:sock_file { create unlink setattr };"},
		{"runtime-tree sock_file grant from the wrong source (the flow)", "allow docker_helper_rootlesskit_t docker_helper_builder_runtime_t:sock_file { create unlink setattr };"},
		{"runtime-tree sock_file grant on the wrong class (dir)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir create;"},
		{"runtime-tree sock_file grant on the wrong class (file)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:file create;"},
		{"runtime-tree sock_file grant toward the wrong target (state_tree)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:sock_file create;"},
		{"runtime-tree sock_file grant toward the wrong target (runtime_root)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_root_t:sock_file create;"},
		{"duplicate of the runtime-tree sock_file rule", canonicalRuntimeSockFile},
		{"split runtime-tree sock_file grant (bare create + getattr rule)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:sock_file create;\nallow docker_helper_buildkitd_t docker_helper_builder_runtime_t:sock_file getattr;"},
		{"broad attribute target on the file plane", "allow docker_helper_buildkitd_t file_type:file create;"},
		{"broad attribute source on the file plane", "allow domain docker_helper_builder_state_t:file create;"},
		{"broad attribute target", "allow docker_helper_buildkitd_t file_type:dir getattr;"},
		{"broad attribute source", "allow domain docker_helper_builder_state_t:dir getattr;"},
		{"multi-target brace form", "allow docker_helper_buildkitd_t { docker_helper_builder_state_t docker_helper_builder_state_root_t }:dir getattr;"},
		// parallel / split / duplicate / order shapes
		{"split grant (execute; then read open)", "allow docker_helper_rootlesskit_t docker_helper_buildkitd_exec_t:file execute;\nallow docker_helper_rootlesskit_t docker_helper_buildkitd_exec_t:file { read open };"},
		{"reordered brace equivalent", "allow docker_helper_rootlesskit_t docker_helper_buildkitd_exec_t:file { open read execute };"},
		{"duplicate of the canonical rule", canonicalExec},
		{"range_transition declaration", "range_transition docker_helper_rootlesskit_t docker_helper_buildkitd_exec_t:process s0:c1;"},
	} {
		if violations := buildkitdIdentityViolations(policy + "\n" + mut.rule); len(violations) == 0 {
			t.Errorf("mutation %q must trip the buildkitd authority invariants", mut.name)
		}
	}
	for _, mut := range []struct {
		name string
		rule string
	}{
		{"duplicate transition declaration", "type_transition docker_helper_rootlesskit_t docker_helper_buildkitd_exec_t:process docker_helper_buildkitd_t;"},
		{"parallel transition from the manager", "type_transition docker_helper_builder_t docker_helper_buildkitd_exec_t:process docker_helper_buildkitd_t;"},
		{"parallel transition from the launcher", "type_transition docker_helper_builder_launcher_t docker_helper_buildkitd_exec_t:process docker_helper_buildkitd_t;"},
		// the R7 no-transition exec rung keeps the domain-transition model
		// unchanged: the exec is the no-transition hook BECAUSE no
		// type_transition names the (buildkitd_t, buildkitd_exec_t) pair —
		// a self-transition declaration would flip the exec onto the
		// transition+entrypoint decision path and change the model
		{"self-transition on the exec pair (the transition-model change)", "type_transition docker_helper_buildkitd_t docker_helper_buildkitd_exec_t:process docker_helper_buildkitd_t;"},
	} {
		_, mutTransitions := parseSELinuxRules(policy + "\n" + mut.rule)
		count := 0
		for _, tr := range mutTransitions {
			if tr.dest == "docker_helper_buildkitd_t" {
				count++
			}
		}
		if count != 2 {
			t.Errorf("mutation %q must produce a second transition into the buildkitd domain (the exactly-one edge invariant), got %d", mut.name, count)
		}
	}
}

// TestSELinuxPolicyBuildkitdRuntimeFifo pins the R7 exec.fifo creation
// rung and its setattr rung: the buildkitd domain's ONLY runtime-tree
// fifo_file authority is the ONE fifo_file { create setattr } singleton
// — the runc createExecFifo's unix.Mkfifo hook (UAT run 39298755688
// serial 1325, op_1720ff7d...; the S15 repro serial 10301) widened IN
// PLACE by the chmod/chown setattr hook (UAT run 39319486878 serials
// 1331/10311; runc v1.4.3 container_linux.go:447-470: Mkfifo 0o622 ->
// Chmod 0o622 -> Chown rootuid/rootgid) — with NO further rider
// (read/write/open/getattr/unlink/append/ioctl: the parent's
// includeExecFifo open/read and the init child's write are separate
// future rungs; runc's failure-path unlink stays denied — the
// manager's recovery unlink owns the cleanup), no parallel rule, no
// bare setattr second rule, no regression to the bare create shape,
// no wrong source (the daemon transport, the manager, the launcher,
// the flow), no wrong target (the categorized state tree, the SHARED
// runtime root, a generic type), no wrong class, no manager-rights
// expansion, no generic FIFO authority, and the standing runtime-tree
// owners (the dir rule, the sock_file rule, the lnk_file rule) plus
// the shared runtime-root bare dir search stay byte-unchanged with the
// shared runtime root gaining NO fifo authority from any subject.
func TestSELinuxPolicyBuildkitdRuntimeFifo(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	const (
		canonicalFifo       = "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:fifo_file { create setattr };"
		canonicalFifoUnlink = "allow docker_helper_builder_t docker_helper_builder_runtime_t:fifo_file unlink;"
	)
	// checkPolicy recomputes the full invariant set over any policy text:
	// exactly ONE allow rule may name builder_runtime_t:fifo_file
	// { create setattr } (the canonical buildkitd singleton, the create
	// rung widened in place by the setattr rung), exactly ONE the
	// manager's bare unlink singleton (the R7 recovery rung's separate
	// owner), and no rule may name a fifo_file authority on the shared
	// runtime root from ANY subject.
	checkPolicy := func(text string) (failed bool, reason string) {
		count, unlinkCount := 0, 0
		for _, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			if !strings.HasPrefix(trimmed, "allow ") || !strings.Contains(trimmed, ":fifo_file ") {
				continue
			}
			if strings.Contains(trimmed, "docker_helper_builder_runtime_root_t") {
				return true, "the shared runtime root gains NO fifo authority from any subject: " + trimmed
			}
			if !strings.Contains(trimmed, "docker_helper_builder_runtime_t") {
				continue
			}
			switch trimmed {
			case canonicalFifo:
				count++
			case canonicalFifoUnlink:
				unlinkCount++
			default:
				return true, "non-canonical runtime-tree fifo_file rule: " + trimmed
			}
		}
		if count != 1 {
			return true, "the canonical runtime-tree fifo_file { create setattr } singleton count is not exactly one"
		}
		if unlinkCount != 1 {
			return true, "the manager's unlink singleton count is not exactly one"
		}
		return false, ""
	}
	if failed, reason := checkPolicy(policy); failed {
		t.Errorf("the committed policy violates the runtime-tree fifo invariants: %s", reason)
	}
	// The removal must actually remove the singleton, and its absence
	// must trip the buildkitd authority invariants (the count/whitelist
	// owners).
	withoutFifo := strings.Replace(policy, canonicalFifo+"\n", "", 1)
	if withoutFifo == policy {
		t.Fatal("the standing runtime-tree fifo line was not found for the removal mutation")
	}
	if violations := buildkitdIdentityViolations(withoutFifo); len(violations) == 0 {
		t.Error("the missing-runtime-tree-fifo mutation must trip the buildkitd authority invariants")
	}
	// Mutation guards: every forbidden shape must trip the invariant set
	// — either the fifo-surface scan or the buildkitd authority owners
	// (the whitelist, the state-tree and the runtime-tree file/sock_file
	// scans) for the shapes the fifo scan is blind to.
	for _, mut := range []struct {
		name string
		rule string
	}{
		{"parallel duplicate of the singleton", canonicalFifo + "\n"},
		{"missing setattr (the pre-setattr-rung bare create shape)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:fifo_file create;\n"},
		{"parallel bare setattr second rule", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:fifo_file setattr;\n"},
		{"setattr wrong source (the daemon transport)", "allow docker_helper_t docker_helper_builder_runtime_t:fifo_file setattr;\n"},
		{"setattr on the categorized state tree", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:fifo_file setattr;\n"},
		{"manager-rights expansion (the chmod rung's setattr on the manager's rule)", "allow docker_helper_builder_t docker_helper_builder_runtime_t:fifo_file { unlink setattr };\n"},
		{"read ride-along", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:fifo_file { create read };\n"},
		{"write ride-along", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:fifo_file { create write };\n"},
		{"open ride-along", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:fifo_file { create open };\n"},
		{"unlink ride-along", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:fifo_file { create unlink };\n"},
		{"ioctl ride-along", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:fifo_file { create ioctl };\n"},
		{"getattr ride-along", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:fifo_file { create getattr };\n"},
		{"bare read second rule", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:fifo_file read;\n"},
		{"bare write second rule", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:fifo_file write;\n"},
		{"bare unlink second rule (the failure-path os.Remove)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:fifo_file unlink;\n"},
		{"brace-single-perm alias of the bare rule", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:fifo_file { create };\n"},
		{"wrong source (the daemon transport)", "allow docker_helper_t docker_helper_builder_runtime_t:fifo_file create;\n"},
		{"wrong source (the manager)", "allow docker_helper_builder_t docker_helper_builder_runtime_t:fifo_file create;\n"},
		{"wrong source (the launcher)", "allow docker_helper_builder_launcher_t docker_helper_builder_runtime_t:fifo_file create;\n"},
		{"wrong source (the flow)", "allow docker_helper_rootlesskit_t docker_helper_builder_runtime_t:fifo_file create;\n"},
		{"wrong target (the categorized state tree)", "allow docker_helper_buildkitd_t docker_helper_builder_state_t:fifo_file create;\n"},
		{"wrong target (the SHARED runtime root)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_root_t:fifo_file create;\n"},
		{"wrong target (a generic type)", "allow docker_helper_buildkitd_t tmp_t:fifo_file create;\n"},
		{"wrong class (the file class)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:file create;\n"},
		{"wrong class (the sock_file class)", "allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:sock_file create;\n"},
		{"shared runtime root fifo from the daemon", "allow docker_helper_t docker_helper_builder_runtime_root_t:fifo_file create;\n"},
	} {
		tripped := false
		if failed, _ := checkPolicy(policy + mut.rule); failed {
			tripped = true
		}
		if !tripped && len(buildkitdIdentityViolations(policy+mut.rule)) > 0 {
			tripped = true
		}
		if !tripped {
			t.Errorf("mutation %q must trip the runtime-tree fifo invariants", mut.name)
		}
	}
	// The standing runtime-tree owners stay byte-unchanged, each exactly
	// once; the shared runtime root keeps exactly its bare dir search
	// and NO fifo authority.
	for _, want := range []string{
		"allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:dir { getattr search write add_name create remove_name mounton setattr };",
		"allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:sock_file { create unlink setattr };",
		"allow docker_helper_buildkitd_t docker_helper_builder_runtime_t:lnk_file { create };",
		"allow docker_helper_buildkitd_t docker_helper_builder_runtime_root_t:dir search;",
	} {
		count := 0
		for _, line := range strings.Split(policy, "\n") {
			if strings.TrimSpace(line) == want {
				count++
			}
		}
		if count != 1 {
			t.Errorf("the standing runtime-tree owner drifted (count %d): %s", count, want)
		}
	}
}

// TestSELinuxPolicyBuildkitdExecIdentitySiblingLabels verifies the negative
// sibling-label invariants of the 4C-57 .fc entry: the shipped rules must
// NOT label the payload siblings or the directory itself — buildctl,
// buildkit-runc, and an arbitrary sibling file under the buildkit tree keep
// their distro labels (each is a separate future executable boundary), and
// the /usr/bin rules stay unaffected.
func TestSELinuxPolicyBuildkitdExecIdentitySiblingLabels(t *testing.T) {
	fc := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.fc")
	for _, line := range strings.Split(fc, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || trimmed == "" {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) == 0 {
			continue
		}
		pattern := fields[0]
		for _, forbidden := range []string{
			"/usr/libexec/docker-helper/buildkit(/.*)?",
			"/usr/libexec/docker-helper(/.*)?",
		} {
			if pattern == forbidden {
				t.Errorf("no shipped fc rule may cover the buildkit payload tree by regex; every payload member is labeled by its own exact-path rule: %s", trimmed)
			}
		}
		if pattern == "/usr/libexec/docker-helper/buildkit/buildctl" &&
			!strings.Contains(trimmed, "system_u:object_r:docker_helper_buildctl_exec_t:s0") {
			t.Errorf("the shipped buildctl rule must carry its own R7-A exec identity exactly: %s", trimmed)
		}
		if pattern == "/usr/libexec/docker-helper/buildkit/buildkit-runc" &&
			!strings.Contains(trimmed, "system_u:object_r:docker_helper_buildkitd_exec_t:s0") {
			t.Errorf("the shipped buildkit-runc rule must carry the dedicated exec identity exactly: %s", trimmed)
		}
	}
	// The /usr/bin rules stay unaffected: the exact-label set is unchanged.
	for _, want := range []string{
		"/usr/bin/docker-helper              --  system_u:object_r:docker_helper_exec_t:s0",
		"/usr/bin/rootlesskit                --  system_u:object_r:docker_helper_rootlesskit_exec_t:s0",
		"/usr/bin/nsenter                    --  system_u:object_r:docker_helper_nsenter_exec_t:s0",
	} {
		if !strings.Contains(fc, want) {
			t.Errorf("the /usr/bin exec identity set must stay unchanged: %q", want)
		}
	}
}

// kernelCommonFilePerms mirrors the kernel's static file-family permission
// order (linux/security/selinux/include/classmap.h): COMMON_FILE_SOCK_PERMS
// (ioctl read write create getattr setattr lock relabelfrom relabelto
// append map), then COMMON_FILE_PERMS (unlink link rename execute quotaon
// mounton audit_access open execmod watch watch_mount watch_sb
// watch_with_perm watch_reads watch_mountns). The selinux_audited masks the
// harness's traces record are numbered by THIS kernel-side order; the loaded
// policy's perms files carry their own numbering and are NEVER the AVC-mask
// decoder (the recorded 4C-53/4C-58 distinction).
var kernelCommonFilePerms = []string{
	"ioctl", "read", "write", "create", "getattr", "setattr", "lock",
	"relabelfrom", "relabelto", "append", "map",
	"unlink", "link", "rename", "execute", "quotaon", "mounton",
	"audit_access", "open", "execmod",
	"watch", "watch_mount", "watch_sb", "watch_with_perm", "watch_reads",
	"watch_mountns",
}

// kernelFileOnlyPerms and kernelDirOnlyPerms mirror the class-specific
// tails: only file (and memfd_file) carry execute_no_trans/entrypoint; only
// dir carries add_name/remove_name/reparent/search/rmdir.
var kernelFileOnlyPerms = []string{"execute_no_trans", "entrypoint"}
var kernelDirOnlyPerms = []string{"add_name", "remove_name", "reparent", "search", "rmdir"}

// kernelFilesystemPerms mirrors the kernel's static filesystem-class
// permission order (linux/security/selinux/include/classmap.h: mount
// remount unmount getattr relabelfrom relabelto transition associate
// quotamod quotaget). The 4C-37R death-window record
// cgroup_t:filesystem denied=0x8 carries getattr at bit 3 — a
// DIFFERENT class from the dir/file planes, never merged with them.
var kernelFilesystemPerms = []string{
	"mount", "remount", "unmount", "getattr", "relabelfrom", "relabelto",
	"transition", "associate", "quotamod", "quotaget",
}

// kernelProcessPerms mirrors the kernel's static process-class permission
// order (linux/security/selinux/include/classmap.h: fork transition sigchld
// sigkill sigstop signull signal ptrace getsched setsched getsession getpgid
// setpgid getcap setcap share getattr setexec setfscreate noatsecure siginh
// setrlimit rlimitinh dyntransition setcurrent execmem execstack execheap
// setkeycreate setsockcreate getrlimit). The selinux_audited masks the
// harness's traces record for tclass=process are numbered by THIS order.
var kernelProcessPerms = []string{
	"fork", "transition", "sigchld", "sigkill", "sigstop", "signull",
	"signal", "ptrace", "getsched", "setsched", "getsession", "getpgid",
	"setpgid", "getcap", "setcap", "share", "getattr", "setexec",
	"setfscreate", "noatsecure", "siginh", "setrlimit", "rlimitinh",
	"dyntransition", "setcurrent", "execmem", "execstack", "execheap",
	"setkeycreate", "setsockcreate", "getrlimit",
}

// TestSELinuxPolicyKernelClassmapMaskPins pins the kernel-side AVC mask
// decode the staircase's gone-gates and boundary records depend on. The
// masks are derived from the kernel's static classmap order above and
// cross-checked against the values the live canonical runs recorded:
//   - the 4C-58 pins: file:rename=0x2000, file:execute=0x4000,
//     file:quotaon=0x8000 (the 4C-57 canonical run's boundary record
//     denied=0x4000 inside the canonical buildkitd execve window is
//     exactly file:execute);
//   - the live-proven members: read=0x2, write=0x4, create=0x8,
//     getattr=0x10, unlink=0x800, mounton=0x10000, audit_access=0x20000,
//     open=0x40000;
//   - the dir-class companions: add_name=0x4000000, search=0x20000000;
//   - the 4C-66 dir-class write pin: decode(dir, 0x4) == exactly {
//     write } (the tmp_t:dir quarantine records' own bit — the 4C-65
//     deliverable's getattr misdecode corrected in prose; the committed
//     machinery now pins the correct decode);
//   - the 4C-68 dir-class entry-mutation pins: decode(dir, 0x4000000)
//     == exactly { add_name }, decode(dir, 0x8000000) == exactly {
//     remove_name } (the neighbor bit — the next dir-entry boundary
//     must never collide with add_name), decode(dir, 0x24000000) ==
//     exactly { add_name search } (the 4C-67 canonical run's terminal
//     requested mask);
//   - the 4C-69 file-class hard pins + the CLASS-AWARE DECODE
//     REGRESSION: file:write=0x4, file:create=0x8, file:getattr=0x10,
//     file:open=0x40000; decode(file, 0x8) and decode(dir, 0x8) each
//     recover exactly { create }, but the decoder's output preserves
//     the (tclass, permission-set) TUPLE and the two tuples are
//     DISTINCT authorities — (class=file,0x8) != (class=dir,0x8) (the
//     4C-68 canonical run's terminal record is the FILE tuple; a
//     decoder that drops the class loses the security boundary);
//   - the 4C-70 combined file-class decode: decode(file, 0x40002) ==
//     exactly { read open } (the 4C-69 canonical run's terminal record
//     requested=denied=0x40002 — ONE kernel decision carrying both
//     bits, never split into 4C-70a/4C-70b); the anti-collision
//     neighbors 0x40004={ write open }, 0x40008={ create open },
//     0x40000={ open }, 0x2={ read } each decode to a DIFFERENT set
//     and never to { read open }; the dir tuple for the same mask stays
//     DISTINCT (the class-aware tuple), and the widening's delta pin —
//     the canonical { create read open } triple minus the
//     already-granted { create } — equals exactly the denied decode;
//   - the 4C-71 file-class lock pins: file:setattr=0x20,
//     file:lock=0x40, file:relabelfrom=0x80; decode(file, 0x40) ==
//     exactly the tuple (file, { lock }) — the 4C-70 canonical run's
//     terminal record requested=denied=0x40 (the fd-use hook on the
//     just-opened state file, the authority proven by the kernel
//     decision never by the buildkitd.lock path name); the
//     anti-collision neighbors 0x20={ setattr } and 0x80={
//     relabelfrom } each decode to their own sets and never to {
//     lock }; the delta pin: the canonical { create read open lock }
//     quadruple minus the already-granted { create read open } equals
//     exactly the denied decode;
//   - the 4C-72 grant relies on the STANDING dir-class search pin
//     decode(dir, 0x20000000) == exactly the tuple (dir, { search }) —
//     the 4C-71 correction-3 fresh canonical run 37627672074's own
//     terminal record requested=denied=0x20000000 tclass=dir; a NEW
//     pair/plane (never a widening of the state-tree rules), so there
//     is no delta to subtract and the class-aware tuple IS the new
//     authority's whole identity.
func TestSELinuxPolicyKernelClassmapMaskPins(t *testing.T) {
	fileIndex := func(perm string) int {
		for i, p := range append(append([]string{}, kernelCommonFilePerms...), kernelFileOnlyPerms...) {
			if p == perm {
				return i
			}
		}
		return -1
	}
	dirIndex := func(perm string) int {
		for i, p := range append(append([]string{}, kernelCommonFilePerms...), kernelDirOnlyPerms...) {
			if p == perm {
				return i
			}
		}
		return -1
	}
	processIndex := func(perm string) int {
		for i, p := range kernelProcessPerms {
			if p == perm {
				return i
			}
		}
		return -1
	}
	for _, pin := range []struct {
		perm  string
		want  uint
		index int
	}{
		// the 4C-58 decode pins
		{"rename", 0x2000, fileIndex("rename")},
		{"execute", 0x4000, fileIndex("execute")},
		{"quotaon", 0x8000, fileIndex("quotaon")},
		// the live-proven members
		{"read", 0x2, fileIndex("read")},
		{"write", 0x4, fileIndex("write")},
		{"create", 0x8, fileIndex("create")},
		{"getattr", 0x10, fileIndex("getattr")},
		{"setattr", 0x20, fileIndex("setattr")},
		{"lock", 0x40, fileIndex("lock")},
		{"relabelfrom", 0x80, fileIndex("relabelfrom")},
		{"unlink", 0x800, fileIndex("unlink")},
		{"mounton", 0x10000, fileIndex("mounton")},
		{"audit_access", 0x20000, fileIndex("audit_access")},
		{"open", 0x40000, fileIndex("open")},
		{"execute_no_trans", 0x4000000, fileIndex("execute_no_trans")},
		{"entrypoint", 0x8000000, fileIndex("entrypoint")},
		// the dir-class companions
		{"add_name", 0x4000000, dirIndex("add_name")},
		{"remove_name", 0x8000000, dirIndex("remove_name")},
		{"search", 0x20000000, dirIndex("search")},
		// the process-class companions (the 4C-60 boundary pin: the
		// transition stage's own denial is process:transition=0x2)
		{"fork", 0x1, processIndex("fork")},
		{"transition", 0x2, processIndex("transition")},
		{"sigchld", 0x4, processIndex("sigchld")},
		{"sigkill", 0x8, processIndex("sigkill")},
		{"signull", 0x20, processIndex("signull")},
		{"signal", 0x40, processIndex("signal")},
		{"getattr", 0x10000, processIndex("getattr")},
		{"setexec", 0x20000, processIndex("setexec")},
		{"dyntransition", 0x800000, processIndex("dyntransition")},
	} {
		if pin.index < 0 {
			t.Errorf("perm %q must exist in the kernel classmap mirror", pin.perm)
			continue
		}
		if got := uint(1) << uint(pin.index); got != pin.want {
			t.Errorf("kernel classmap pin: file-family %q must decode to %#x, mirror gives %#x (index %d)", pin.perm, pin.want, got, pin.index)
		}
	}
	// The combined-mask decode regression (the 4C-59 boundary): the
	// kernel's masks are BIT ORs of the per-perm values, and the decode
	// must recover EXACTLY the granted/denied permission set.
	decode := func(mask uint) []string {
		var out []string
		for i, perm := range append(append([]string{}, kernelCommonFilePerms...), kernelFileOnlyPerms...) {
			if mask&(uint(1)<<uint(i)) != 0 {
				out = append(out, perm)
			}
		}
		return out
	}
	samePerms := func(a, b []string) bool {
		if len(a) != len(b) {
			return false
		}
		for i := range a {
			if a[i] != b[i] {
				return false
			}
		}
		return true
	}
	// decode(file, 0x40002) == exactly { read open } (open=0x40000 |
	// read=0x2) — the 4C-58 canonical run's live boundary record.
	if got := decode(0x40002); !samePerms(got, []string{"read", "open"}) {
		t.Errorf("kernel classmap decode: file mask 0x40002 must decode to exactly { read open }, got %v", got)
	}
	// Negative discrimination: the neighboring combined masks decode to
	// DIFFERENT permission sets — never { read open }.
	if got := decode(0x40004); !samePerms(got, []string{"write", "open"}) {
		t.Errorf("kernel classmap decode: file mask 0x40004 must decode to { write open }, got %v", got)
	}
	if got := decode(0x40008); !samePerms(got, []string{"create", "open"}) {
		t.Errorf("kernel classmap decode: file mask 0x40008 must decode to { create open }, got %v", got)
	}
	if got := decode(0x40002); samePerms(got, []string{"write", "open"}) || samePerms(got, []string{"create", "open"}) {
		t.Errorf("kernel classmap decode: 0x40002 must not decode to a write/create-open set, got %v", got)
	}
	// The 4C-61 target-boundary decode: decode(file, 0x8000000) ==
	// exactly { entrypoint } — and the anti-shift discrimination: the
	// one-shift-down neighbor 0x80000 is execmod, NOT entrypoint.
	if got := decode(0x8000000); !samePerms(got, []string{"entrypoint"}) {
		t.Errorf("kernel classmap decode: file mask 0x8000000 must decode to exactly { entrypoint }, got %v", got)
	}
	if got := decode(0x4000000); !samePerms(got, []string{"execute_no_trans"}) {
		t.Errorf("kernel classmap decode: file mask 0x4000000 must decode to exactly { execute_no_trans }, got %v", got)
	}
	if got := decode(0x80000); !samePerms(got, []string{"execmod"}) {
		t.Errorf("kernel classmap decode: file mask 0x80000 must decode to exactly { execmod } (the anti-shift neighbor), got %v", got)
	}
	// The 4C-62 combined image-load decode: decode(file, 0x4002) ==
	// exactly { read execute } — one terminal decision, never split.
	// Negative discrimination: none of the neighboring/earlier masks
	// decodes to { read execute }: 0x40002={ read open }, 0x4000={
	// execute }, 0x2={ read }.
	if got := decode(0x4002); !samePerms(got, []string{"read", "execute"}) {
		t.Errorf("kernel classmap decode: file mask 0x4002 must decode to exactly { read execute }, got %v", got)
	}
	if got := decode(0x40002); samePerms(got, []string{"read", "execute"}) {
		t.Errorf("kernel classmap decode: 0x40002 must not decode to { read execute } (it is { read open }), got %v", got)
	}
	if got := decode(0x4000); samePerms(got, []string{"read", "execute"}) {
		t.Errorf("kernel classmap decode: 0x4000 must not decode to { read execute } (it is { execute }), got %v", got)
	}
	if got := decode(0x2); samePerms(got, []string{"read", "execute"}) {
		t.Errorf("kernel classmap decode: 0x2 must not decode to { read execute } (it is { read }), got %v", got)
	}
	// The 4C-63 dir-class decode: decode(dir, 0x10) == exactly { getattr
	// } and decode(dir, 0x20000000) == exactly { search } — the
	// terminal-causal getattr and the non-owning search must never
	// collide (0x10 != search, 0x20000000 != getattr).
	dirDecode := func(mask uint) []string {
		var out []string
		for i, perm := range append(append([]string{}, kernelCommonFilePerms...), kernelDirOnlyPerms...) {
			if mask&(uint(1)<<uint(i)) != 0 {
				out = append(out, perm)
			}
		}
		return out
	}
	if got := dirDecode(0x10); !samePerms(got, []string{"getattr"}) {
		t.Errorf("kernel classmap decode: dir mask 0x10 must decode to exactly { getattr }, got %v", got)
	}
	if got := dirDecode(0x20000000); !samePerms(got, []string{"search"}) {
		t.Errorf("kernel classmap decode: dir mask 0x20000000 must decode to exactly { search }, got %v", got)
	}
	if got := dirDecode(0x10); samePerms(got, []string{"search"}) {
		t.Errorf("kernel classmap decode: dir mask 0x10 must not decode to { search }, got %v", got)
	}
	if got := dirDecode(0x20000000); samePerms(got, []string{"getattr"}) {
		t.Errorf("kernel classmap decode: dir mask 0x20000000 must not decode to { getattr }, got %v", got)
	}
	// The 4C-64 combined dir-class decode: decode(dir, 0x20000010) ==
	// exactly { getattr search } — the ONE widened rule's two bits must
	// decode together, and neither single-bit shape may equal the pair
	// (0x20000010 != { search }, 0x20000010 != { getattr }).
	if got := dirDecode(0x20000010); !samePerms(got, []string{"getattr", "search"}) {
		t.Errorf("kernel classmap decode: dir mask 0x20000010 must decode to exactly { getattr search }, got %v", got)
	}
	if got := dirDecode(0x20000010); samePerms(got, []string{"search"}) {
		t.Errorf("kernel classmap decode: dir mask 0x20000010 must not decode to { search } alone, got %v", got)
	}
	if got := dirDecode(0x20000010); samePerms(got, []string{"getattr"}) {
		t.Errorf("kernel classmap decode: dir mask 0x20000010 must not decode to { getattr } alone, got %v", got)
	}
	// The 4C-66 dir-class write pin: decode(dir, 0x4) == exactly {
	// write } — the dir write bit pinned EXPLICITLY so the 4C-65
	// deliverable's tmp_t:dir 0x4 prose misdecode as getattr cannot
	// re-enter the machinery (the loaded-policy numbering stays
	// non-authoritative for AVC masks; the tmp_t:dir quarantine records
	// are write denials, never getattr).
	if got := dirDecode(0x4); !samePerms(got, []string{"write"}) {
		t.Errorf("kernel classmap decode: dir mask 0x4 must decode to exactly { write }, got %v", got)
	}
	if got := dirDecode(0x4); samePerms(got, []string{"getattr"}) {
		t.Errorf("kernel classmap decode: dir mask 0x4 must not decode to { getattr }, got %v", got)
	}
	if got := dirDecode(0x4); samePerms(got, []string{"search"}) {
		t.Errorf("kernel classmap decode: dir mask 0x4 must not decode to { search }, got %v", got)
	}
	if got := dirDecode(0x4); samePerms(got, []string{"getattr", "search"}) {
		t.Errorf("kernel classmap decode: dir mask 0x4 must not decode to { getattr search }, got %v", got)
	}
	if got := dirDecode(0x10); samePerms(got, []string{"write"}) {
		t.Errorf("kernel classmap decode: dir mask 0x10 must not decode to { write }, got %v", got)
	}
	if got := dirDecode(0x20000010); samePerms(got, []string{"write"}) {
		t.Errorf("kernel classmap decode: dir mask 0x20000010 must not decode to containing write, got %v", got)
	}
	// The 4C-67 combined dir-class decode: decode(dir, 0x20000004) ==
	// exactly { search write } — the 4C-66 terminal decision's requested
	// mask decodes to exactly its two members; no third bit rides.
	if got := dirDecode(0x20000004); !samePerms(got, []string{"write", "search"}) {
		t.Errorf("kernel classmap decode: dir mask 0x20000004 must decode to exactly { search write }, got %v", got)
	}
	if got := dirDecode(0x20000004); samePerms(got, []string{"search"}) {
		t.Errorf("kernel classmap decode: dir mask 0x20000004 must not decode to { search } alone, got %v", got)
	}
	if got := dirDecode(0x20000004); samePerms(got, []string{"write"}) {
		t.Errorf("kernel classmap decode: dir mask 0x20000004 must not decode to { write } alone, got %v", got)
	}
	if got := dirDecode(0x20000004); samePerms(got, []string{"getattr", "search"}) {
		t.Errorf("kernel classmap decode: dir mask 0x20000004 must not decode to { getattr search }, got %v", got)
	}
	if got := dirDecode(0x20000004); samePerms(got, []string{"getattr", "search", "write"}) {
		t.Errorf("kernel classmap decode: dir mask 0x20000004 must not decode to { getattr search write }, got %v", got)
	}
	// The 4C-67 requested-vs-denied boundary regression: the GRANT
	// CANDIDATE is decode(DENIED) — exactly { write } — and NEVER
	// decode(requested); granting the requested mask wholesale would
	// re-grant the standing search permission as if it were new
	// authority (the 4C-66 search stays the standing grant, not the
	// delta). The derivation pin: requested minus the standing granted
	// pair { getattr search } equals exactly the denied decode.
	requestedDecode := dirDecode(0x20000004)
	deniedDecode := dirDecode(0x4)
	if !samePerms(deniedDecode, []string{"write"}) {
		t.Errorf("kernel classmap decode: the 4C-66 terminal record's denied=0x4 must be the grant candidate, exactly { write }, got %v", deniedDecode)
	}
	if samePerms(requestedDecode, deniedDecode) {
		t.Error("kernel classmap decode: the requested mask 0x20000004 must never equal the grant candidate decode(denied)=0x4 (the grant-requested-mask error)")
	}
	standing := map[string]bool{"getattr": true, "search": true}
	var delta []string
	for _, p := range requestedDecode {
		if !standing[p] {
			delta = append(delta, p)
		}
	}
	if !samePerms(delta, deniedDecode) {
		t.Errorf("kernel classmap decode: requested(0x20000004) minus the standing { getattr search } must equal the denied decode exactly { write }, got %v (denied decode %v)", delta, deniedDecode)
	}
	// The 4C-68 dir-class add_name pin: decode(dir, 0x4000000) ==
	// exactly { add_name } — the 4C-67 canonical run's own terminal
	// denied bit (the first dir-only tail bit after the common file/sock
	// prefix); the neighbor remove_name=0x8000000 (bit 27) is the NEXT
	// dir-entry boundary and must never collide with it.
	if got := dirDecode(0x4000000); !samePerms(got, []string{"add_name"}) {
		t.Errorf("kernel classmap decode: dir mask 0x4000000 must decode to exactly { add_name }, got %v", got)
	}
	if got := dirDecode(0x4000000); samePerms(got, []string{"remove_name"}) {
		t.Errorf("kernel classmap decode: dir mask 0x4000000 must not decode to { remove_name }, got %v", got)
	}
	if got := dirDecode(0x4000000); samePerms(got, []string{"search"}) {
		t.Errorf("kernel classmap decode: dir mask 0x4000000 must not decode to { search }, got %v", got)
	}
	if got := dirDecode(0x4000000); samePerms(got, []string{"write"}) {
		t.Errorf("kernel classmap decode: dir mask 0x4000000 must not decode to { write }, got %v", got)
	}
	if got := dirDecode(0x8000000); !samePerms(got, []string{"remove_name"}) {
		t.Errorf("kernel classmap decode: dir mask 0x8000000 must decode to exactly { remove_name }, got %v", got)
	}
	if got := dirDecode(0x8000000); samePerms(got, []string{"add_name"}) {
		t.Errorf("kernel classmap decode: dir mask 0x8000000 must not decode to { add_name } (the anti-shift neighbor), got %v", got)
	}
	// The 4C-68 combined dir-class decode: decode(dir, 0x24000000) ==
	// exactly { add_name search } — the 4C-67 terminal decision's
	// requested mask decodes to exactly its two members; no third bit
	// rides.
	if got := dirDecode(0x24000000); !samePerms(got, []string{"add_name", "search"}) {
		t.Errorf("kernel classmap decode: dir mask 0x24000000 must decode to exactly { add_name search }, got %v", got)
	}
	if got := dirDecode(0x24000000); samePerms(got, []string{"add_name"}) {
		t.Errorf("kernel classmap decode: dir mask 0x24000000 must not decode to { add_name } alone, got %v", got)
	}
	if got := dirDecode(0x24000000); samePerms(got, []string{"search"}) {
		t.Errorf("kernel classmap decode: dir mask 0x24000000 must not decode to { search } alone, got %v", got)
	}
	if got := dirDecode(0x24000000); samePerms(got, []string{"getattr", "search"}) {
		t.Errorf("kernel classmap decode: dir mask 0x24000000 must not decode to { getattr search }, got %v", got)
	}
	// The 4C-68 requested-vs-denied boundary regression: the GRANT
	// CANDIDATE is decode(DENIED) — exactly { add_name } — and NEVER
	// decode(requested); granting the requested mask wholesale would
	// re-grant the standing search permission as if it were new
	// authority (the 4C-66 search stays the standing grant, not the
	// delta). The derivation pin: requested minus the standing granted
	// state-tree set { getattr search write } equals exactly the denied
	// decode.
	requestedDecode68 := dirDecode(0x24000000)
	deniedDecode68 := dirDecode(0x4000000)
	if !samePerms(deniedDecode68, []string{"add_name"}) {
		t.Errorf("kernel classmap decode: the 4C-67 terminal record's denied=0x4000000 must be the grant candidate, exactly { add_name }, got %v", deniedDecode68)
	}
	if samePerms(requestedDecode68, deniedDecode68) {
		t.Error("kernel classmap decode: the requested mask 0x24000000 must never equal the grant candidate decode(denied)=0x4000000 (the grant-requested-mask error)")
	}
	standing68 := map[string]bool{"getattr": true, "search": true, "write": true}
	var delta68 []string
	for _, p := range requestedDecode68 {
		if !standing68[p] {
			delta68 = append(delta68, p)
		}
	}
	if !samePerms(delta68, deniedDecode68) {
		t.Errorf("kernel classmap decode: requested(0x24000000) minus the standing { getattr search write } must equal the denied decode exactly { add_name }, got %v (denied decode %v)", delta68, deniedDecode68)
	}
	// The 4C-69 file-class hard pins + THE CLASS-AWARE DECODE
	// REGRESSION. The 4C-68 canonical run's terminal record carried
	// tclass=file requested=denied=0x8: the same bit NUMBER exists on
	// every file-family class (the common file/sock prefix bit 3), so a
	// decoder that drops the class and returns the permission set alone
	// LOSES the security boundary — the authority is the TUPLE
	// (tclass, permission-set), never the permission set alone. The
	// pins: file:write=0x4, file:create=0x8, file:getattr=0x10,
	// file:open=0x40000 (the kernel classmap's file-class numbering).
	// The class-aware decode: decode(file, mask) vs decode(dir, mask)
	// each recover exactly { create } for 0x8 — but the TUPLES differ,
	// and equating them is the tclass-loss error this regression pins.
	// The 4C-79 decoder correction (reproduced run 38072642982, BOTH
	// attempts): the 481201c-era short-prefix assumption (unlink=0x40)
	// is WRONG for the sock_file class — the live kernel emitted
	// sock_file unlink at 0x800 (bit 11, the COMMON-FILE-PERMS layout
	// the file and dir classes share), inside the failing post-bind
	// sys_unlinkat, AFTER the granted dir remove_name hook had passed in
	// the same syscall; the same record's sibling sock_file setattr=0x20
	// (bit 5, both layouts agree) corroborates the layout. sock_file
	// shares the kernel's common file perms list (bits 0..25) and adds
	// NOTHING class-specific; a mask outside the list is an unresolved
	// decode, never a guessed member.
	sockFileDecode := func(mask uint) []string {
		var out []string
		for i, perm := range kernelCommonFilePerms {
			if mask&(uint(1)<<uint(i)) != 0 {
				out = append(out, perm)
			}
		}
		return out
	}
	classDecode := func(class string, mask uint) string {
		var perms []string
		switch class {
		case "file":
			perms = decode(mask)
		case "dir":
			perms = dirDecode(mask)
		case "sock_file":
			perms = sockFileDecode(mask)
		case "lnk_file":
			// The lnk_file class shares the COMMON_FILE_PERMS list the
			// file class carries (the kernel classmap; the 4C-85
			// anti-merge pin decodes the /etc/localtime incidental
			// surface's own tuple).
			perms = decode(mask)
		case "filesystem":
			// The filesystem class carries its OWN permission list (the
			// kernel classmap; the 4C-87 anti-merge pin decodes the
			// 4C-37R death-window cgroup_t:filesystem record's own
			// tuple — getattr at bit 3, never the dir/file planes).
			for i, perm := range kernelFilesystemPerms {
				if mask&(uint(1)<<uint(i)) != 0 {
					perms = append(perms, perm)
				}
			}
		default:
			perms = nil
		}
		// The tuple's canonical form: (class, kernel-bit-order set).
		return "(" + class + ", " + strings.Join(perms, " ") + ")"
	}
	// The file-class hard pins decode to exactly their single members.
	if got := classDecode("file", 0x4); got != "(file, write)" {
		t.Errorf("kernel classmap decode: file mask 0x4 must decode to the tuple (file, { write }), got %s", got)
	}
	if got := classDecode("file", 0x8); got != "(file, create)" {
		t.Errorf("kernel classmap decode: file mask 0x8 must decode to the tuple (file, { create }), got %s", got)
	}
	if got := classDecode("file", 0x10); got != "(file, getattr)" {
		t.Errorf("kernel classmap decode: file mask 0x10 must decode to the tuple (file, { getattr }), got %s", got)
	}
	if got := classDecode("file", 0x40000); got != "(file, open)" {
		t.Errorf("kernel classmap decode: file mask 0x40000 must decode to the tuple (file, { open }), got %s", got)
	}
	// The 4C-85 grant-candidate pin + the anti-merge set: the widened
	// target-side rule's own delta is the tuple (file, { getattr }) —
	// the LookPath newfstatat's denied 0x10 on the found candidate (the
	// 4C-84 post-fix runs' terminal records: trace-ts=578.438806 and
	// the twin 587.238555, inside the TRACED newfstatat window, the
	// "skipping oci worker" warning immediately after). THE ANTI-MERGE:
	// the same bit number means DIFFERENT decisions on different
	// classes and DIFFERENT bits stay different decisions on the SAME
	// class — (file, 0x4000)={ execute } (the 4C-58-era pin) is the
	// EXEC hook, (file, 0x40000)={ open } is the STANDING QUARANTINED
	// buildkitd_exec_t:file open hook (never granted), (lnk_file,
	// 0x2)={ read } is the /etc/localtime incidental lnk_file surface
	// (a DIFFERENT class, never the exec resolution) — a same-bit or
	// same-class coincidence never merges two planes.
	if got := classDecode("file", 0x4000); got != "(file, execute)" {
		t.Errorf("kernel classmap decode: the 4C-85 anti-merge pin (file, 0x4000) must decode to { execute } (the EXEC hook, never the getattr), got %s", got)
	}
	if got := classDecode("lnk_file", 0x2); got != "(lnk_file, read)" {
		t.Errorf("kernel classmap decode: the 4C-85 anti-merge pin (lnk_file, 0x2) must decode to { read } (the DIFFERENT class — the /etc/localtime incidental surface, never the exec resolution), got %s", got)
	}
	if got := classDecode("file", 0x10); got != "(file, getattr)" {
		t.Errorf("kernel classmap decode: the 4C-85 grant candidate must be the tuple (file, { getattr }) — the LookPath newfstatat's denied bit on the found candidate, got %s", got)
	}
	// The 4C-86 grant-candidate pin + the lifecycle-owner provenance
	// (the 4C-85 canonical run 38152706541's own terminal records: the
	// OCI worker state-dir mkdirat inside the op state tree — the dir
	// CREATE hook denied requested=0x8 denied=0x8 result=-13
	// tcontext=builder_state_t:s0:c1 tclass=dir inside the TRACED
	// mkdirat window (the enter 581.390682, the exit -13), the fatal
	// stderr "buildkitd: mkdir /var/lib/docker-helper-builder/ops/op_..."
	// (0x7c) and the voluntary exit — the harness's conservative
	// HANDLED/NON-TERMINAL classification SUPERSEDED by the same
	// L1-class proof: the continuation after the denial was the
	// failure-response path, the stderr names the mkdir as fatal).
	//   (dir, 0x8) = { create } — the live-backed grant candidate;
	//   (dir, 0x8000000) = { remove_name } — the GRANTED PLANE E
	//     member, never the delta (a granted neighbor is never a
	//     candidate);
	//   (file, 0x8) = { create } — the 4C-69 state-tree FILE plane
	//     grant, a DIFFERENT class and decision;
	//   (sock_file, 0x8) = { create } — the PLANE I grant, a DIFFERENT
	//     plane;
	//   the widened septuple's own combined form decode(dir, 0x2404001e)
	//     = exactly { create getattr search write add_name read open }.
	if got := classDecode("dir", 0x2404001e); got != "(dir, read write create getattr open add_name search)" {
		t.Errorf("kernel classmap decode: the widened PLANE E septuple's own combined form (0x2404001e) must decode to exactly { read write create getattr open add_name search } in kernel-bit order, got %s", got)
	}
	if got := classDecode("sock_file", 0x8); got != "(sock_file, create)" {
		t.Errorf("kernel classmap decode: the 4C-86 anti-merge pin (sock_file, 0x8) must decode to { create } (the DIFFERENT plane — the PLANE I grant, never the state-tree dir plane), got %s", got)
	}
	// The dir-class same-bit companion: decode(dir, 0x8) also recovers
	// exactly { create } (the shared prefix bit), but as the DIR tuple.
	if got := classDecode("dir", 0x8); got != "(dir, create)" {
		t.Errorf("kernel classmap decode: dir mask 0x8 must decode to the tuple (dir, { create }), got %s", got)
	}
	// The 4C-87 grant-candidate pin + the death-window provenance (the
	// 4C-37R death-window run 38181580505's own records, buildkitd pid
	// 78050 — the FIRST state-tree self-maintenance denial of the
	// binder-window runtime death the post-TUN span gates structurally
	// cannot see): the delayed runtime self-maintenance stale-entry
	// removal inside the op state tree — the dir REMOVE_NAME hook
	// denied requested=0x28000000={ search remove_name } denied=0x8000000
	// result=-13 scontext=buildkitd_t:s0:c1 tcontext=builder_state_t:
	// s0:c1 tclass=dir trace-ts=477.495253 and the twin 477.495272,
	// correlated with buildkitd's own stderr warning level=warning
	// msg="Failed to remove" (0x158 bytes, 477.495445 — 173us after the
	// denial) and followed by the terminal chain (the state-tree FILE
	// write denial 0x40006/0x4 at 478.057069, the "failed check for"
	// warning, the fatal "buildkitd: open /var/lib/docker-helper-
	// builder/ops/op_..." (0x8d) and the voluntary exit_group(1) at
	// 478.063). The delta is decode(denied) = exactly { remove_name },
	// NEVER decode(requested) — the standing search bit is NOT the
	// delta and is NOT re-granted.
	//   (dir, 0x8000000) = { remove_name } — the live-backed grant
	//     candidate (the 4C-87 delta; on the state TREE the same mask
	//     was never granted before — the runtime-tree PLANE H rule
	//     carries it, a DIFFERENT target type);
	//   (file, 0x4) = { write } — the 4C-37R state-tree FILE write
	//     denial's own tuple (requested=0x40006 denied=0x4), a
	//     DIFFERENT class and surface, a LATER phase's own evidence,
	//     never bundled into this grant;
	//   (filesystem, 0x8) = { getattr } — the 4C-37R
	//     cgroup_t:filesystem getattr record's own tuple, a DIFFERENT
	//     class and surface, NOT this authority;
	//   the widened octuple's own combined form
	//     decode(dir, 0x2c04001e) = exactly { read write create
	//     getattr open add_name remove_name search }.
	if got := classDecode("dir", 0x8000000); got != "(dir, remove_name)" {
		t.Errorf("kernel classmap decode: the 4C-87 grant candidate must be the tuple (dir, { remove_name }) — the death-window stale-entry removal's denied bit, got %s", got)
	}
	if got := classDecode("dir", 0x28000000); got != "(dir, remove_name search)" {
		t.Errorf("kernel classmap decode: the 4C-87 canonical record's requested mask (0x28000000) must decode to exactly { remove_name search } — the delta is the denied subset, never the whole requested mask, got %s", got)
	}
	if got := classDecode("file", 0x4); got != "(file, write)" {
		t.Errorf("kernel classmap decode: the 4C-37R state-tree FILE write denial's own tuple must be (file, { write }) — a DIFFERENT class and surface from the 4C-87 dir grant, got %s", got)
	}
	if got := classDecode("filesystem", 0x8); got != "(filesystem, getattr)" {
		t.Errorf("kernel classmap decode: the 4C-37R cgroup_t:filesystem getattr record's own tuple must be (filesystem, { getattr }) — a DIFFERENT class from the 4C-87 dir grant, got %s", got)
	}
	if classDecode("filesystem", 0x8) == classDecode("dir", 0x8) {
		t.Error("kernel classmap decode: the (filesystem, 0x8) and (dir, 0x8) tuples must stay DISTINCT authorities (the tclass-loss error) — the cgroup filesystem getattr surface is never the state-tree dir plane")
	}
	if got := classDecode("dir", 0x2c04001e); got != "(dir, read write create getattr open add_name remove_name search)" {
		t.Errorf("kernel classmap decode: the widened PLANE E octuple's own combined form (0x2c04001e) must decode to exactly { read write create getattr open add_name remove_name search } in kernel-bit order, got %s", got)
	}
	if got := classDecode("dir", 0x2404001e); got != "(dir, read write create getattr open add_name search)" {
		t.Errorf("kernel classmap decode: the OLD 4C-86 septuple form (0x2404001e, missing remove_name) must still decode WITHOUT the remove_name member — the removed shape is the regression, got %s", got)
	}
	// The 4C-88 grant-candidate pin + the direct-successor provenance
	// (the 4C-87 canonical run 38277632228's own death-window records,
	// buildkitd pid 65003 — the DIRECT SUCCESSOR of the 4C-87
	// stale-entry-removal stage: the 4C-87 remove_name grant let the
	// stale-entry removal's path walk pass and the SAME stage's
	// directory-removal hook became the live boundary): the rmdir of
	// the stale state directory denied requested==denied=0x40000000
	// result=-13 scontext=buildkitd_t:s0:c1 tcontext=builder_state_t:
	// s0:c1 tclass=dir trace-ts=439.763130 and the twin 439.763157,
	// correlated with buildkitd's own stderr warning level=warning
	// msg="Failed to remove" (0x158 bytes, 439.763251 — 94us after the
	// denial — the SAME stage message the 4C-37R run 38181580505 showed
	// for the remove_name shape, now denying one hook deeper) and
	// followed by the terminal chain (the cgroup_t:filesystem getattr
	// 0x8 at 439.840822, the state-tree FILE write 0x40006/0x4 at
	// 439.844832, the state-tree FILE unlink 0x800 at 439.844964, the
	// fatal "buildkitd: open /var/lib/docker-helper-builder/ops/op_..."
	// (0x8d) and the voluntary exit_group(1) at 439.846).
	//   (dir, 0x40000000) = { rmdir } — the live-backed grant candidate
	//     (bit 30 of the dir class's own tail; requested==denied so the
	//     requested-vs-denied rule degrades to the exact delta);
	//   (dir, 0x8000000) = { remove_name } — the 4C-87 GRANTED member,
	//     never the delta (a granted neighbor is never a candidate);
	//   (file, 0x4) = { write } — the state-tree FILE write denial's
	//     own tuple, a DIFFERENT class and surface, a LATER phase's own
	//     evidence, never bundled into this grant;
	//   (file, 0x800) = { unlink } — the state-tree FILE unlink
	//     denial's own tuple (bit 11 of the COMMON_FILE_PERMS list),
	//     a DIFFERENT class and surface, a LATER phase's own evidence;
	//   (filesystem, 0x8) = { getattr } — the cgroup_t:filesystem
	//     getattr record's own tuple, a DIFFERENT class and surface;
	//   the widened nonuple's own combined form
	//     decode(dir, 0x6c04001e) = exactly { read write create
	//     getattr open add_name remove_name search rmdir }.
	if got := classDecode("dir", 0x40000000); got != "(dir, rmdir)" {
		t.Errorf("kernel classmap decode: the 4C-88 grant candidate must be the tuple (dir, { rmdir }) — the stale-entry removal's own hook, got %s", got)
	}
	if got := classDecode("dir", 0x8000000); got != "(dir, remove_name)" {
		t.Errorf("kernel classmap decode: the 4C-87 granted member must stay exactly (dir, { remove_name }) — never conflated with the 4C-88 rmdir delta, got %s", got)
	}
	if got := classDecode("file", 0x800); got != "(file, unlink)" {
		t.Errorf("kernel classmap decode: the 4C-87 death-window state-tree FILE unlink record's own tuple must be (file, { unlink }) — a DIFFERENT class and surface from the 4C-88 dir grant, got %s", got)
	}
	if got := classDecode("dir", 0x6c04001e); got != "(dir, read write create getattr open add_name remove_name search rmdir)" {
		t.Errorf("kernel classmap decode: the widened PLANE E nonuple's own combined form (0x6c04001e) must decode to exactly { read write create getattr open add_name remove_name rmdir search } in kernel-bit order, got %s", got)
	}
	if got := classDecode("dir", 0x2c04001e); got != "(dir, read write create getattr open add_name remove_name search)" {
		t.Errorf("kernel classmap decode: the OLD 4C-87 octuple form (0x2c04001e, missing rmdir) must still decode WITHOUT the rmdir member — the removed shape is the regression, got %s", got)
	}
	// The 4C-89 grant-candidate pin + the terminal-proximate provenance
	// (the 4C-88 canonical run 38283671136's own death-window records,
	// buildkitd pid 82843 — after the 4C-88 rmdir grant let the
	// stale-entry-removal stage complete silently, the runtime's startup
	// self-check open(O_RDWR) of its state file denied on the WRITE
	// hook): requested=0x40006={ read write open } denied=0x4 result=-13
	// scontext=buildkitd_t:s0:c1 tcontext=builder_state_t:s0:c1
	// tclass=file trace-ts=580.568712 and the twin 580.569000,
	// correlated with buildkitd's own stderr warning level=warning
	// msg="failed check for" (0x15c bytes, 580.568934 — between the
	// first write/unlink pair and the second write denial) and followed
	// by the terminal chain (the state-tree FILE unlink 0x800 at
	// 580.568793/580.573048/580.573100, the fatal "buildkitd: open
	// /var/lib/docker-helper-builder/ops/op_..." (0x8d) and the
	// voluntary exit_group(1) at 580.573).
	//   (file, 0x4) = { write } — the live-backed grant candidate
	//     (bit 2 of the COMMON_FILE_PERMS list; the standing read 0x2
	//     and open 0x40000 are NOT the delta and are NOT re-granted);
	//   (file, 0x800) = { unlink } — the interleaved sibling's own
	//     tuple (bit 11), a LATER phase's own evidence, never bundled;
	//   (dir, 0x10000) = { mounton } — the earlier state-tree dir
	//     mounton record's own tuple (the common-list bit 16), a
	//     DIFFERENT class and surface, classified non-terminal in the
	//     4C-88 run, never this authority;
	//   (filesystem, 0x8) = { getattr } — the cgroup_t:filesystem
	//     record's own tuple, a DIFFERENT class and surface;
	//   the widened quintuple's own combined form
	//     decode(file, 0x4004e) = exactly { read write create lock open }.
	if got := classDecode("file", 0x4004e); got != "(file, read write create lock open)" {
		t.Errorf("kernel classmap decode: the widened state-tree file quintuple's own combined form (0x4004e) must decode to exactly { read write create lock open } in kernel-bit order, got %s", got)
	}
	if got := classDecode("file", 0x4004a); got != "(file, read create lock open)" {
		t.Errorf("kernel classmap decode: the OLD 4C-71 quartet form (0x4004a, missing write) must still decode WITHOUT the write member — the removed shape is the regression, got %s", got)
	}
	if got := classDecode("dir", 0x10000); got != "(dir, mounton)" {
		t.Errorf("kernel classmap decode: the 4C-88 death-window state-tree dir mounton record's own tuple must be (dir, { mounton }) — a DIFFERENT class and surface from the 4C-89 file grant, got %s", got)
	}
	if classDecode("dir", 0x10000) == classDecode("file", 0x4) {
		t.Error("kernel classmap decode: the (dir, 0x10000) and (file, 0x4) tuples must stay DISTINCT authorities (the tclass-loss error) — the state-tree dir mounton surface is never the state-tree file write plane")
	}

	// The 4C-91 grant-candidate pin + the terminal-proximate provenance
	// (the 4C-90 classification run 38297354828's own full-fidelity
	// strace stderr tap, buildkitd leader pid 84066 — after the 4C-89
	// write grant let the runtime's startup self-check open(O_RDWR)
	// pass whole, the containerd/containerd metadata store opened its
	// db (create+open SUCCEEDED) and the POST-OPEN fstat on its fd
	// denied): fstat(12<.../root/runc-native/containerdmeta.db>) =
	// -1 EACCES, the SELinux record requested=0x10 denied=0x10
	// result=-13 scontext=buildkitd_t:s0:c1 tcontext=builder_state_t:
	// s0:c1 tclass=file (the tap's two fstat failures — the fs-verity
	// probe file's fstat and THIS containerdmeta.db fstat — correspond
	// 1:1 to the two 0x10 AVCs the tracefs window carried), and the
	// fatal stderr line CAPTURED WHOLE: "buildkitd: stat
	// /var/lib/docker-helper-builder/ops/op_09b7ce.../root/runc-native/
	// containerdmeta.db: permission denied" (0x8d) — Go's
	// os.PathError{Op:"stat"} format is the fstat-on-open-fd error
	// surfacing, the fatal line's path and the failing fstat's fd-path
	// the SAME object; the voluntary exit_group(1) followed.
	//   (file, 0x10) = { getattr } — the live-backed grant candidate
	//     (bit 4 of the COMMON_FILE_PERMS list; requested==denied so
	//     no subtraction of standing bits is needed);
	//   (file, 0x1) = { ioctl } — the 4C-90 fs-verity probe warning
	//     sibling's own tuple (bit 0), NON-FATAL by design (the
	//     "failed check for fsverity support" warning and the flow
	//     continued), never bundled;
	//   (file, 0x800) = { unlink } — the cleanup/failure-response
	//     sibling's own tuple (bit 11), never the owner;
	//   (dir, 0x10000) = { mounton } — the 4C-90 non-terminal overlay
	//     snapshotter probe's own tuple (the flow fell through to the
	//     fuse-overlayfs probing), a DIFFERENT class and surface;
	//   (filesystem, 0x8) = { getattr } — the cgroup statfs probe's
	//     own tuple, a DIFFERENT tclass/surface, still HOLD;
	//   the widened sextuple's own combined form
	//     decode(file, 0x4005e) = exactly { read write create getattr lock open }.
	if got := classDecode("file", 0x4005e); got != "(file, read write create getattr lock open)" {
		t.Errorf("kernel classmap decode: the widened state-tree file sextuple's own combined form (0x4005e) must decode to exactly { read write create getattr lock open } in kernel-bit order, got %s", got)
	}
	if got := classDecode("file", 0x4004e); got != "(file, read write create lock open)" {
		t.Errorf("kernel classmap decode: the OLD 4C-89 quintuple form (0x4004e, missing getattr) must still decode WITHOUT the getattr member — the removed shape is the regression, got %s", got)
	}
	if got := classDecode("file", 0x1); got != "(file, ioctl)" {
		t.Errorf("kernel classmap decode: the 4C-90 fs-verity probe ioctl record's own tuple must be (file, { ioctl }) — a DIFFERENT authority from the 4C-91 getattr grant, got %s", got)
	}
	if classDecode("file", 0x1) == classDecode("file", 0x10) {
		t.Error("kernel classmap decode: the (file, 0x1) and (file, 0x10) tuples must stay DISTINCT authorities (the tclass-loss error) — the fs-verity ioctl probe surface is never the metadata-db getattr plane")
	}
	if classDecode("filesystem", 0x8) == classDecode("file", 0x10) {
		t.Error("kernel classmap decode: the (filesystem, 0x8) and (file, 0x10) tuples must stay DISTINCT authorities (the tclass-loss error) — the cgroup_t filesystem getattr probe surface is never the state-tree file getattr plane")
	}
	// The 4C-91 grant-candidate pin + the terminal-proximate provenance
	// (the 4C-90 classification run 38297354828's own full-fidelity
	// strace stderr tap, buildkitd leader pid 84066 — after the 4C-89
	// write grant let the runtime's startup self-check open(O_RDWR)
	// pass whole, the containerd/containerd metadata store opened its
	// db (create+open SUCCEEDED) and the POST-OPEN fstat on its fd
	// denied): fstat(12<.../root/runc-native/containerdmeta.db>) =
	// -1 EACCES, the SELinux record requested=0x10 denied=0x10
	// result=-13 scontext=buildkitd_t:s0:c1 tcontext=builder_state_t:
	// s0:c1 tclass=file (the tap's two fstat failures — the fs-verity
	// probe file's fstat and THIS containerdmeta.db fstat — correspond
	// 1:1 to the two 0x10 AVCs the tracefs window carried), and the
	// fatal stderr line CAPTURED WHOLE: "buildkitd: stat
	// /var/lib/docker-helper-builder/ops/op_09b7ce.../root/runc-native/
	// containerdmeta.db: permission denied" (0x8d) — Go's
	// os.PathError{Op:"stat"} format is the fstat-on-open-fd error
	// surfacing, the fatal line's path and the failing fstat's fd-path
	// the SAME object; the voluntary exit_group(1) followed.
	//   (file, 0x10) = { getattr } — the live-backed grant candidate
	//     (bit 4 of the COMMON_FILE_PERMS list; requested==denied so
	//     no subtraction of standing bits is needed);
	//   (file, 0x1) = { ioctl } — the 4C-90 fs-verity probe warning
	//     sibling's own tuple (bit 0), NON-FATAL by design (the
	//     "failed check for fsverity support" warning and the flow
	//     continued), never bundled;
	//   (file, 0x800) = { unlink } — the cleanup/failure-response
	//     sibling's own tuple (bit 11), never the owner;
	//   (dir, 0x10000) = { mounton } — the 4C-90 non-terminal overlay
	//     snapshotter probe's own tuple (the flow fell through to the
	//     fuse-overlayfs probing), a DIFFERENT class and surface;
	//   (filesystem, 0x8) = { getattr } — the cgroup statfs probe's
	//     own tuple, a DIFFERENT tclass/surface, still HOLD;
	//   the widened sextuple's own combined form
	//     decode(file, 0x4005e) = exactly { read write create getattr lock open }.
	if got := classDecode("file", 0x4005e); got != "(file, read write create getattr lock open)" {
		t.Errorf("kernel classmap decode: the widened state-tree file sextuple's own combined form (0x4005e) must decode to exactly { read write create getattr lock open } in kernel-bit order, got %s", got)
	}
	if got := classDecode("file", 0x4004e); got != "(file, read write create lock open)" {
		t.Errorf("kernel classmap decode: the OLD 4C-89 quintuple form (0x4004e, missing getattr) must still decode WITHOUT the getattr member — the removed shape is the regression, got %s", got)
	}
	if got := classDecode("file", 0x1); got != "(file, ioctl)" {
		t.Errorf("kernel classmap decode: the 4C-90 fs-verity probe ioctl record's own tuple must be (file, { ioctl }) — a DIFFERENT authority from the 4C-91 getattr grant, got %s", got)
	}
	if classDecode("file", 0x1) == classDecode("file", 0x10) {
		t.Error("kernel classmap decode: the (file, 0x1) and (file, 0x10) tuples must stay DISTINCT authorities (the tclass-loss error) — the fs-verity ioctl probe surface is never the metadata-db getattr plane")
	}
	if classDecode("filesystem", 0x8) == classDecode("file", 0x10) {
		t.Error("kernel classmap decode: the (filesystem, 0x8) and (file, 0x10) tuples must stay DISTINCT authorities (the tclass-loss error) — the cgroup_t filesystem getattr probe surface is never the state-tree file getattr plane")
	}
	// THE CLASS BOUNDARY (the 4C-69 security regression): the two
	// tuples are DISTINCT authorities even though their permission
	// sets are identical — (class=file,0x8) != (class=dir,0x8). A
	// decoder output that preserved only the permission set would make
	// these two compare equal (the tclass-loss error).
	if classDecode("file", 0x8) == classDecode("dir", 0x8) {
		t.Error("kernel classmap decode: the tuples (file, 0x8) and (dir, 0x8) must stay DISTINCT authorities (the tclass-loss error) — the decoder output must preserve the (tclass, permission-set) tuple, never the permission set alone")
	}
	// The same tuple discipline on the other pinned bits: same set,
	// different class, never equal.
	for _, pair := range []struct{ mask uint }{{0x4}, {0x10}, {0x40000}} {
		if classDecode("file", pair.mask) == classDecode("dir", pair.mask) {
			t.Errorf("kernel classmap decode: the file/dir tuples for mask %#x must stay distinct authorities (the tclass-loss error)", pair.mask)
		}
	}
	// The 4C-69 grant-candidate pin: the 4C-68 canonical run's terminal
	// decision is the FILE tuple — decode(tclass=file, denied=0x8) ==
	// exactly { create } ON file — and never the dir tuple (granting
	// dir:create for a file-class denial is the wrong-class error).
	if got := classDecode("file", 0x8); got == "(dir, create)" {
		t.Error("kernel classmap decode: the 4C-69 grant candidate must be the file tuple (file, { create }), never the dir tuple (dir, { create }) (the wrong-class error)")
	}
	// The 4C-70 combined file-class decode: decode(file, 0x40002) ==
	// exactly { read open } — the 4C-69 canonical run's (37594876477)
	// terminal record requested=denied=0x40002 (read=0x2 the common-
	// prefix bit 1, open=0x40000 the COMMON_FILE_PERMS bit 18), ONE
	// kernel decision carrying both bits, never split into
	// 4C-70a/4C-70b. The class-aware tuple form stays mandatory (the
	// 4C-69 regression above).
	if got := classDecode("file", 0x40002); got != "(file, read open)" {
		t.Errorf("kernel classmap decode: file mask 0x40002 must decode to the tuple (file, { read open }), got %s", got)
	}
	// Negative discrimination: none of the neighboring/earlier masks
	// decodes to { read open }: 0x40004={ write open }, 0x40008={
	// create open }, 0x40000={ open }, 0x2={ read }.
	for _, neg := range []struct {
		mask uint
		want string
	}{{0x40004, "(file, write open)"}, {0x40008, "(file, create open)"}, {0x40000, "(file, open)"}, {0x2, "(file, read)"}} {
		if got := classDecode("file", neg.mask); got != neg.want {
			t.Errorf("kernel classmap decode: file mask %#x must decode to the tuple %s, got %s", neg.mask, neg.want, got)
		}
		if got := classDecode("file", neg.mask); got == "(file, read open)" {
			t.Errorf("kernel classmap decode: file mask %#x must not decode to { read open } (the anti-collision neighbor), got %s", neg.mask, got)
		}
	}
	// THE ANTI-MERGE BOUNDARY (the 4C-70 security regression): the SAME
	// mask 0x40002 named the 4C-59 source-exec image-read plane
	// (rootlesskit_t -> buildkitd_exec_t:file { read open }) — same
	// mask, same tclass, a DIFFERENT subject/target/security
	// plane/semantic object. The decoder is mask-shaped and stays
	// plane-blind BY DESIGN — the (scontext,tcontext) identity that
	// separates the planes is the owner test's authority (pinned by the
	// anti-merge mutations); the decoder's own duty is the exact bit
	// decode and the class-aware tuple, and the dir tuple for the same
	// mask must stay DISTINCT from the file tuple.
	if classDecode("file", 0x40002) == classDecode("dir", 0x40002) {
		t.Error("kernel classmap decode: the file/dir tuples for 0x40002 must stay distinct authorities (the tclass-loss error)")
	}
	// The 4C-70 delta pin: requested == denied == 0x40002 (the first
	// combined terminal record needing no standing-bit subtraction),
	// and the canonical { create read open } triple minus the
	// ALREADY-GRANTED create bit equals exactly the denied decode
	// { read open } — the widening's delta is exactly +{ read open },
	// never the whole requested mask of any earlier boundary and never
	// a re-grant of the standing create.
	standing70 := map[string]bool{"create": true}
	var delta70 []string
	for _, p := range []string{"create", "read", "open"} {
		if !standing70[p] {
			delta70 = append(delta70, p)
		}
	}
	if !samePerms(delta70, decode(0x40002)) {
		t.Errorf("kernel classmap decode: the canonical { create read open } triple minus the standing { create } must equal the denied decode exactly { read open }, got %v", delta70)
	}
	// The 4C-71 file-class lock pins: setattr=0x20, lock=0x40,
	// relabelfrom=0x80 (the COMMON_FILE_SOCK_PERMS bits 5/6/7) — and the
	// 4C-70 canonical run's (37606244308) terminal record decode:
	// decode(file, 0x40) == exactly the tuple (file, { lock }) — the
	// fd-use hook on the just-opened state file (the lock decision sat
	// between the openat whose exit returned 0x5 and the close(fd: 5) of
	// the same process), the authority proven by the KERNEL DECISION,
	// never by the buildkitd.lock path name.
	if got := classDecode("file", 0x20); got != "(file, setattr)" {
		t.Errorf("kernel classmap decode: file mask 0x20 must decode to the tuple (file, { setattr }), got %s", got)
	}
	if got := classDecode("file", 0x40); got != "(file, lock)" {
		t.Errorf("kernel classmap decode: file mask 0x40 must decode to the tuple (file, { lock }), got %s", got)
	}
	if got := classDecode("file", 0x80); got != "(file, relabelfrom)" {
		t.Errorf("kernel classmap decode: file mask 0x80 must decode to the tuple (file, { relabelfrom }), got %s", got)
	}
	// Negative discrimination: the anti-collision neighbors never decode
	// to { lock }: 0x20={ setattr }, 0x80={ relabelfrom }; and the
	// neighbors' own decodes stay exact.
	if got := classDecode("file", 0x20); got == "(file, lock)" {
		t.Error("kernel classmap decode: file mask 0x20 must not decode to { lock } (the anti-collision neighbor)")
	}
	if got := classDecode("file", 0x80); got == "(file, lock)" {
		t.Error("kernel classmap decode: file mask 0x80 must not decode to { lock } (the anti-collision neighbor)")
	}
	if got := classDecode("file", 0x40); got == "(file, setattr)" || got == "(file, relabelfrom)" {
		t.Errorf("kernel classmap decode: file mask 0x40 must not decode to a setattr/relabelfrom set, got %s", got)
	}
	// The class-aware tuple on the lock bit: the dir tuple for the same
	// mask stays DISTINCT from the file tuple (the tclass-loss error).
	if classDecode("file", 0x40) == classDecode("dir", 0x40) {
		t.Error("kernel classmap decode: the file/dir tuples for 0x40 must stay distinct authorities (the tclass-loss error)")
	}
	// The 4C-71 delta pin: requested == denied == 0x40 (a single-bit
	// terminal decision), and the canonical { create read open lock }
	// quadruple minus the ALREADY-GRANTED { create read open } equals
	// exactly the denied decode { lock } — the widening's delta is
	// exactly +{ lock }, never the whole earlier surface and never a
	// re-grant of the standing members.
	standing71 := map[string]bool{"create": true, "read": true, "open": true}
	var delta71 []string
	for _, p := range []string{"create", "read", "open", "lock"} {
		if !standing71[p] {
			delta71 = append(delta71, p)
		}
	}
	if !samePerms(delta71, decode(0x40)) {
		t.Errorf("kernel classmap decode: the canonical { create read open lock } quadruple minus the standing { create read open } must equal the denied decode exactly { lock }, got %v", delta71)
	}
	// The 4C-73 dir-class read pin: decode(dir, 0x2) == exactly { read }
	// — the kernel classmap's common-prefix bit 1, pinned EXPLICITLY on
	// the dir class so the 4C-72 deliverable's teardown-walk 0x2 prose
	// misdecode as write cannot re-enter the machinery (the canonical
	// 4C-72 run 37644134366's own span-terminal decision was
	// builder_state_t:dir requested=denied=0x2 — a READ denial, the
	// failure-response cleanup walk's own traversal — POST-FAILURE/
	// CLEANUP, never startup authority, never a write).
	if got := dirDecode(0x2); !samePerms(got, []string{"read"}) {
		t.Errorf("kernel classmap decode: dir mask 0x2 must decode to exactly { read }, got %v", got)
	}
	// Negative discrimination: 0x2 must never decode to { write } (the
	// corrected prose error), { getattr } (the 4C-73 grant's own bit —
	// 0x10), or { search } (0x20000000).
	if got := dirDecode(0x2); samePerms(got, []string{"write"}) {
		t.Errorf("kernel classmap decode: dir mask 0x2 must not decode to { write } (the 4C-72 deliverable's prose misdecode), got %v", got)
	}
	if got := dirDecode(0x2); samePerms(got, []string{"getattr"}) {
		t.Errorf("kernel classmap decode: dir mask 0x2 must not decode to { getattr }, got %v", got)
	}
	if got := dirDecode(0x2); samePerms(got, []string{"search"}) {
		t.Errorf("kernel classmap decode: dir mask 0x2 must not decode to { search }, got %v", got)
	}
	// The anti-collision direction: 0x10 (the 4C-73 grant candidate) must
	// never decode to { read } — the two bits stay distinct authorities.
	if got := dirDecode(0x10); samePerms(got, []string{"read"}) {
		t.Errorf("kernel classmap decode: dir mask 0x10 must not decode to { read }, got %v", got)
	}
	// The class-aware tuple on the pinned bits: (dir, { getattr }) and
	// (file, { getattr }) are distinct authorities (the tclass-loss
	// error); the same discipline for the read bit.
	if classDecode("dir", 0x10) == classDecode("file", 0x10) {
		t.Error("kernel classmap decode: the dir/file tuples for 0x10 must stay distinct authorities (the tclass-loss error)")
	}
	if classDecode("dir", 0x2) == classDecode("file", 0x2) {
		t.Error("kernel classmap decode: the dir/file tuples for 0x2 must stay distinct authorities (the tclass-loss error)")
	}
	// The 4C-73 grant-candidate pin: requested == denied == 0x10 on
	// tclass=dir (the 4C-72 canonical run's own terminal record
	// trace-ts=515.987102), so the requested-vs-denied rule degrades to
	// the exact delta — candidate = decode(denied) = exactly { getattr }
	// ON tclass=dir, never the mask without the class, never a
	// traversal/entry bundle.
	if got := classDecode("dir", 0x10); got != "(dir, getattr)" {
		t.Errorf("kernel classmap decode: the 4C-73 grant candidate must be the tuple (dir, { getattr }), got %s", got)
	}
	// The 4C-74 grant-candidate pin: requested == denied == 0x20000000 on
	// tclass=dir (the 4C-73 canonical run 37660355610's own terminal
	// record trace-ts=547.065089, inside the stale-socket unlinkat whose
	// exit 547.066700 is the anchor, ZONE2 starting only at 547.066726 —
	// genuine PRE-CLEANUP ownership), so the requested-vs-denied rule
	// degrades to the exact delta — candidate = decode(denied) = exactly
	// { search } ON tclass=dir, never the mask without the class, never
	// the whole requested mask of any later boundary.
	if got := classDecode("dir", 0x20000000); got != "(dir, search)" {
		t.Errorf("kernel classmap decode: the 4C-74 grant candidate must be the tuple (dir, { search }), got %s", got)
	}
	// Negative discrimination: the search bit never decodes to the
	// neighbors — 0x20000000 != { getattr } (0x10, the 4C-73 standing
	// grant), 0x20000000 != { read } (0x2, the corrected prose pin).
	if got := dirDecode(0x20000000); samePerms(got, []string{"getattr"}) {
		t.Errorf("kernel classmap decode: dir mask 0x20000000 must not decode to { getattr }, got %v", got)
	}
	if got := dirDecode(0x20000000); samePerms(got, []string{"read"}) {
		t.Errorf("kernel classmap decode: dir mask 0x20000000 must not decode to { read }, got %v", got)
	}
	// The widened PLANE H rule's own combined form: decode(dir,
	// 0x20000010) == exactly { getattr search } — the ONE widened rule's
	// two bits decode together (pinned standing since 4C-64); neither
	// single-bit shape may equal the pair, and the pair is NOT a
	// getattr-only or search-only authority.
	if got := dirDecode(0x20000010); !samePerms(got, []string{"getattr", "search"}) {
		t.Errorf("kernel classmap decode: dir mask 0x20000010 must decode to exactly { getattr search }, got %v", got)
	}
	if got := dirDecode(0x20000010); samePerms(got, []string{"getattr"}) {
		t.Errorf("kernel classmap decode: dir mask 0x20000010 must not decode to { getattr } alone, got %v", got)
	}
	if got := dirDecode(0x20000010); samePerms(got, []string{"search"}) {
		t.Errorf("kernel classmap decode: dir mask 0x20000010 must not decode to { search } alone, got %v", got)
	}
	// The 4C-75 grant-candidate pin: the 4C-74 correction-1 canonical
	// run 37683155675's own terminal record carried requested=0x20000004
	// denied=0x4 on tclass=dir (the AF_UNIX bind attempt's dir write
	// hook, trace-ts=543.896475, the UNTRACED-OWNER second-tier anchor)
	// — the standing { getattr search } grant is NOT the boundary; the
	// grant candidate is the tuple (dir, { write }) — never the whole
	// requested mask, never a traversal/creation bundle. The masks
	// themselves stay pinned in the 4C-66/4C-67-era decode regressions
	// (dir 0x4 = { write }, the combined 0x20000004 = { search write },
	// decode(requested) != decode(denied) and the standing-minus
	// derivation); the NEW authority here is the widened triple's own
	// combined form and its delta.
	if got := classDecode("dir", 0x4); got != "(dir, write)" {
		t.Errorf("kernel classmap decode: the 4C-75 grant candidate must be the tuple (dir, { write }), got %s", got)
	}
	// The canonical PLANE H triple's own combined form and the DELTA
	// pin: decode(dir, 0x20000014) == exactly { write getattr search }
	// (the ONE widened rule's three bits decode together; dirDecode
	// walks the classmap in index order), and the triple minus the
	// standing 4C-74 pair (0x20000010) leaves exactly the write bit —
	// the widening granted exactly the denied bit of the terminal
	// record's requested mask, never the whole mask.
	if got := dirDecode(0x20000014); !samePerms(got, []string{"write", "getattr", "search"}) {
		t.Errorf("kernel classmap decode: dir mask 0x20000014 must decode to exactly { getattr search write }, got %v", got)
	}
	if got := dirDecode(0x20000014); samePerms(got, []string{"getattr", "search"}) {
		t.Errorf("kernel classmap decode: dir mask 0x20000014 must not decode to the standing pair { getattr search } (the granted write bit is part of the rule), got %v", got)
	}
	if got := dirDecode(0x20000014 &^ 0x20000010); !samePerms(got, []string{"write"}) {
		t.Errorf("kernel classmap decode: the 4C-75 delta (the triple minus the standing pair) must be exactly { write }, got %v", got)
	}
	// The 4C-76 grant-candidate pin: the 4C-76 canonical run 37997013594's
	// own terminal record carried requested=0x24000000 denied=0x4000000 on
	// tclass=dir (the AF_UNIX socket-path creation's dir add_name hook
	// inside the traced sys_bind window, trace-ts=429.646505, the bind
	// exit anchor 429.646514) — the standing { getattr search write }
	// grant is NOT the boundary; the grant candidate is the tuple
	// (dir, { add_name }) — never the whole requested mask, never a
	// creation/unlink bundle. The masks themselves stay pinned in the
	// standing decode regressions (dir 0x4000000 = { add_name }, the
	// combined 0x24000000 = { add_name search }); the NEW authority here
	// is the widened quadruple's own combined form and its delta.
	if got := classDecode("dir", 0x4000000); got != "(dir, add_name)" {
		t.Errorf("kernel classmap decode: the 4C-76 grant candidate must be the tuple (dir, { add_name }), got %s", got)
	}
	// The canonical PLANE H quadruple's own combined form and the DELTA
	// pin: decode(dir, 0x24000014) == exactly { write getattr add_name
	// search } (the ONE widened rule's four bits decode together;
	// dirDecode walks the classmap in index order), and the quadruple
	// minus the standing 4C-75 triple (0x20000014) leaves exactly the
	// add_name bit — the widening granted exactly the denied bit of the
	// terminal record's own decision, never the whole requested mask.
	if got := dirDecode(0x24000014); !samePerms(got, []string{"write", "getattr", "add_name", "search"}) {
		t.Errorf("kernel classmap decode: dir mask 0x24000014 must decode to exactly { getattr search write add_name }, got %v", got)
	}
	if got := dirDecode(0x24000014); samePerms(got, []string{"getattr", "search", "write"}) {
		t.Errorf("kernel classmap decode: dir mask 0x24000014 must not decode to the standing triple { getattr search write } (the granted add_name bit is part of the rule), got %v", got)
	}
	if got := dirDecode(0x24000014 &^ 0x20000014); !samePerms(got, []string{"add_name"}) {
		t.Errorf("kernel classmap decode: the 4C-76 delta (the quadruple minus the standing triple) must be exactly { add_name }, got %v", got)
	}
	// The 4C-77 grant-candidate pin: the 4C-76 canonical run 38027012897's
	// own terminal record carried requested=0x8 denied=0x8 on
	// tclass=sock_file (the AF_UNIX socket object's own inode-creation
	// hook inside the traced sys_bind window, trace-ts=552.895275, the
	// bind exit anchor 552.895292) — requested==denied so no subtraction
	// of standing bits is needed; the grant candidate is the tuple
	// (sock_file, { create }) — THE CLASS MATTERS: the same bit 0x8 on
	// the dir class is dir:create and on the file class file:create, and
	// neither is this authority (the 4C-69 anti-merge contract verbatim;
	// the dir-quintuple misread was withdrawn by the task correction).
	if got := classDecode("sock_file", 0x8); got != "(sock_file, create)" {
		t.Errorf("kernel classmap decode: the 4C-77 grant candidate must be the tuple (sock_file, { create }), got %s", got)
	}
	if got := classDecode("dir", 0x8); got == "(sock_file, create)" {
		t.Error("kernel classmap decode: the class is part of the tuple — dir 0x8 must never be reported as the sock_file plane")
	}
	// The 4C-78 grant-candidate pin: the 4C-77 canonical run 38043216013's
	// own terminal causal record carried requested=0x28000000
	// denied=0x8000000 on tclass=dir (the post-bind sys_unlinkat's dir
	// remove_name hook — the bind itself SUCCEEDED under the 4C-77
	// sock_file create grant, sys_bind -> 0x0; trace-ts=579.033948, the
	// failing unlinkat exit 579.033967 the anchor; the attempt-2 twin
	// 472.072205 the same shape) — the standing search bit is NOT the
	// delta: the mask-delta pin (0x28000000 minus the standing
	// 0x20000000) must be exactly { remove_name }, the grant candidate
	// is the tuple (dir, { remove_name }) — THE CLASS MATTERS: the same
	// bit number 0x8000000 on the file class is file:entrypoint (the
	// 4C-61 target-side grant — a same-mask coincidence never merges two
	// planes) and on the sock_file class it is NOT this authority (the
	// 4C-79 decoder correction pins sock_file's layout to the shared
	// common-file-perms list — sock_file 0x8000000 is outside that list
	// and stays an unresolved decode, never a guessed member).
	if got := classDecode("dir", 0x8000000); got != "(dir, remove_name)" {
		t.Errorf("kernel classmap decode: the 4C-78 grant candidate must be the tuple (dir, { remove_name }), got %s", got)
	}
	if got := dirDecode(0x28000000 &^ 0x20000000); !samePerms(got, []string{"remove_name"}) {
		t.Errorf("kernel classmap decode: the 4C-78 delta (0x28000000 minus the standing 0x20000000 search) must be exactly { remove_name }, got %v", got)
	}
	if got := classDecode("file", 0x8000000); got == "(dir, remove_name)" {
		t.Error("kernel classmap decode: the class is part of the tuple — file 0x8000000 (the 4C-61 entrypoint) must never be reported as the dir remove_name plane")
	}
	// The 4C-79 grant-candidate pin + the decoder correction (the live
	// 4C-78 canonical run 38072642982's terminal causal record, BOTH
	// attempts of run 38072642982: requested=0x800 denied=0x800 on
	// tclass=sock_file, inside the failing post-bind sys_unlinkat, AFTER
	// the granted dir remove_name hook had passed in the same syscall —
	// the socket object's OWN unlink hook). THE DECODER CORRECTION: the
	// 481201c-era short-prefix pin (sock_file unlink=0x40) is WRONG —
	// the live kernel emitted unlink at 0x800 (bit 11, the
	// COMMON-FILE-PERMS layout the file and dir classes share); the
	// corrected sock_file decode pins:
	//   (sock_file, 0x800) = { unlink }  — the live-backed grant
	//     candidate, the tuple (sock_file, { unlink });
	//   (sock_file, 0x40)  = { lock }    — NEVER unlink (the short-
	//     prefix layout's unlink slot is the file-family lock bit);
	//   (sock_file, 0x8)   = { create }  — the 4C-77 grant, unchanged;
	//   (file, 0x800)      = { unlink }  — the same common list, the
	//     same bit, a DIFFERENT class/decision;
	//   (dir, 0x8000000)   = { remove_name } — the 4C-78 grant, never
	//     reported as the sock_file unlink plane;
	//   the widened pair's own combined form decode(sock_file, 0x808) =
	//     { create unlink } — ONE rule carrying exactly the pair.
	if got := classDecode("sock_file", 0x800); got != "(sock_file, unlink)" {
		t.Errorf("kernel classmap decode: the 4C-79 grant candidate must be the tuple (sock_file, { unlink }) — the live-backed common-file-perms layout pin (the 481201c short-prefix 0x40 pin was wrong), got %s", got)
	}
	if got := classDecode("sock_file", 0x40); got == "(sock_file, unlink)" {
		t.Error("kernel classmap decode: sock_file 0x40 must NEVER decode to { unlink } (it is { lock } in the corrected common-file-perms layout — the 481201c short-prefix assumption is dead)")
	}
	if got := classDecode("sock_file", 0x8); got != "(sock_file, create)" {
		t.Errorf("kernel classmap decode: the 4C-77 sock_file create pin must survive the 4C-79 decoder correction, got %s", got)
	}
	if got := classDecode("file", 0x800); got != "(file, unlink)" {
		t.Errorf("kernel classmap decode: file 0x800 must decode to { unlink } (the same common-file-perms bit 11 — a DIFFERENT class and decision from the sock_file plane), got %s", got)
	}
	if got := classDecode("dir", 0x8000000); got != "(dir, remove_name)" {
		t.Errorf("kernel classmap decode: dir 0x8000000 must stay the tuple (dir, { remove_name }) — the 4C-78 grant is never the sock_file unlink plane, got %s", got)
	}
	if got := classDecode("sock_file", 0x808); got != "(sock_file, create unlink)" {
		t.Errorf("kernel classmap decode: the widened PLANE I pair's own combined form (0x808) must decode to exactly { create unlink }, got %s", got)
	}
	// The 4C-80 grant-candidate pin (the 4C-79 canonical runs 38080262145
	// and 38081966935's own terminal causal records, FOUR independent
	// attempts: requested=0x2 denied=0x2 on tclass=dir toward
	// builder_state_t:s0:c1, inside the terminal failing production
	// sys_openat(the per-op state path, O_RDONLY|O_CLOEXEC) whose exit is
	// the anchor — the state-tree dir READ hook, the flow's next stage
	// after the whole runtime-tree socket lifecycle passed whole):
	//   (dir, 0x2) = { read } — the live-backed grant candidate, the
	//     tuple (dir, { read }), bit 1 of the COMMON_FILE_PERMS list the
	//     dir class shares (the directory-read hook);
	//   (file, 0x2) = { read } — the same bit on the file class is the
	//     GRANTED member of the state-tree file rule (the 4C-70/71
	//     authority), a DIFFERENT class and decision;
	//   (sock_file, 0x2) = { read } — the same bit on the sock_file
	//     class is the daemon transport's standing member, a DIFFERENT
	//     subject and a DIFFERENT owner;
	//   the widened quintuple's own combined form decode(dir,
	//     0x24000016) = { read write getattr search add_name } — ONE
	//     rule carrying exactly the quintuple.
	// requested==denied so no subtraction of standing bits is needed —
	// the standing invariant candidate=decode(tclass,denied) preserved.
	if got := classDecode("dir", 0x2); got != "(dir, read)" {
		t.Errorf("kernel classmap decode: the 4C-80 grant candidate must be the tuple (dir, { read }) — the live-backed directory-read pin (bit 1 of the common list the dir class shares), got %s", got)
	}
	if got := classDecode("file", 0x2); got != "(file, read)" {
		t.Errorf("kernel classmap decode: file 0x2 must decode to { read } (the same bit 1 — a DIFFERENT class and decision from the dir plane; the granted state-tree file rule member), got %s", got)
	}
	if got := classDecode("sock_file", 0x2); got != "(sock_file, read)" {
		t.Errorf("kernel classmap decode: sock_file 0x2 must decode to { read } (the same bit 1 — a DIFFERENT subject and a DIFFERENT owner from the dir plane), got %s", got)
	}
	if got := classDecode("dir", 0x24000016); got != "(dir, read write getattr add_name search)" {
		t.Errorf("kernel classmap decode: the widened state-tree quintuple's own combined form (0x24000016) must decode to exactly { read write getattr add_name search } in kernel-bit order, got %s", got)
	}
	// The 4C-81 grant-candidate pin (the 4C-80 canonical run
	// 38116950461's own terminal causal records, BOTH attempts:
	// requested=0x40002={read open} denied=0x40000 on tclass=dir toward
	// builder_state_t:s0:c1, inside the SAME terminal failing production
	// sys_openat(the per-op state path, O_RDONLY|O_CLOEXEC) whose exit
	// is the anchor — the state-tree dir OPEN hook, the read bit PASSED
	// silently under the 4C-80 grant and is NOT the delta):
	//   (dir, 0x40000) = { open } — the live-backed grant candidate,
	//     the tuple (dir, { open }), bit 18 of the COMMON_FILE_PERMS
	//     list the dir class shares (the directory-open hook);
	//   (file, 0x40000) = { open } — the same bit on the file class is
	//     the GRANTED member of the state-tree file rule (the 4C-70
	//     authority) AND the standing QUARANTINED buildkitd_exec_t:file
	//     open hook, a DIFFERENT class and decision;
	//   (sock_file, 0x40000) = { open } — the same bit on the sock_file
	//     class is the daemon transport's standing member, a DIFFERENT
	//     subject and a DIFFERENT owner;
	//   the widened sextuple's own combined form decode(dir,
	//     0x24040016) = { read write getattr open add_name search } —
	//     ONE rule carrying exactly the sextuple.
	// candidate = decode(denied) = exactly { open }, NEVER
	// decode(requested) = { read open } — the standing read bit is NOT
	// re-granted.
	if got := classDecode("dir", 0x40000); got != "(dir, open)" {
		t.Errorf("kernel classmap decode: the 4C-81 grant candidate must be the tuple (dir, { open }) — the live-backed directory-open pin (bit 18 of the common list the dir class shares), got %s", got)
	}
	if got := classDecode("file", 0x40000); got != "(file, open)" {
		t.Errorf("kernel classmap decode: file 0x40000 must decode to { open } (the same bit 18 — a DIFFERENT class and decision from the dir plane; the granted state-tree file rule member and the quarantined buildkitd_exec_t open), got %s", got)
	}
	if got := classDecode("sock_file", 0x40000); got != "(sock_file, open)" {
		t.Errorf("kernel classmap decode: sock_file 0x40000 must decode to { open } (the same bit 18 — a DIFFERENT subject and a DIFFERENT owner from the dir plane), got %s", got)
	}
	if got := classDecode("dir", 0x24040016); got != "(dir, read write getattr open add_name search)" {
		t.Errorf("kernel classmap decode: the widened state-tree sextuple's own combined form (0x24040016) must decode to exactly { read write getattr open add_name search } in kernel-bit order, got %s", got)
	}
	if got := classDecode("dir", 0x40002); got != "(dir, read open)" {
		t.Errorf("kernel classmap decode: dir 0x40002 must decode to { read open } — the requested mask's both members; only the denied bit 0x40000 = { open } is the grant candidate, never the whole requested mask, got %s", got)
	}
	// The 4C-82 grant-candidate pin + the L1 reclassification (the
	// 4C-L1 diagnostic runs 38122254846 and 38123176526's terminal
	// lifecycle evidence, corroborated by the 4C-81 canonical runs' own
	// traces: the sock_file setattr AVC requested=0x20 denied=0x20
	// result=-13 toward builder_runtime_t:s0:c1 inside the buildkitd's
	// own failing chmod(2) on the op socket path — the chmod failure is
	// the logged error ("buildkitd: chmod /run/docker-helper-builder/
	// ops/op_...") buildkitd reports to stderr and exits on
	// voluntarily (sys_exit_group(error_code: 1))). THE OLD
	// HANDLED/NON-TERMINAL CLASSIFICATION IS SUPERSEDED: the
	// continuation after the denial was the failure-response path —
	// the record is the TERMINAL LIFECYCLE OWNER.
	//   (sock_file, 0x20) = { setattr } — the live-backed grant
	//     candidate, the tuple (sock_file, { setattr }), bit 5 of the
	//     COMMON_FILE_PERMS list the corrected 4C-79 decoder layout
	//     shares (the L1 record corroborates both the class and the
	//     bit);
	//   (dir, 0x20) = { setattr } — the same bit on the dir class is
	//     NOT granted on any buildkitd pair (the dir-class setattr
	//     stays its own live-evidence phase), a DIFFERENT class and
	//     decision;
	//   (file, 0x20) = { setattr } — the same bit on the file class is
	//     the quarantined surface, a DIFFERENT class and decision;
	//   the widened triple's own combined form decode(sock_file,
	//     0x828) = { create unlink setattr } — ONE rule carrying
	//     exactly the triple.
	if got := classDecode("sock_file", 0x20); got != "(sock_file, setattr)" {
		t.Errorf("kernel classmap decode: the 4C-82 grant candidate must be the tuple (sock_file, { setattr }) — the L1-lifecycle-proven chmod owner pin (bit 5, the corrected common-file-perms layout), got %s", got)
	}
	if got := classDecode("dir", 0x20); got != "(dir, setattr)" {
		t.Errorf("kernel classmap decode: dir 0x20 must decode to { setattr } (the same bit 5 — a DIFFERENT class and decision from the sock_file plane; never granted on any buildkitd dir pair), got %s", got)
	}
	if got := classDecode("file", 0x20); got != "(file, setattr)" {
		t.Errorf("kernel classmap decode: file 0x20 must decode to { setattr } (the same bit 5 — a DIFFERENT class and decision from the sock_file plane; the quarantined surface), got %s", got)
	}
	if got := classDecode("sock_file", 0x828); got != "(sock_file, create setattr unlink)" {
		t.Errorf("kernel classmap decode: the widened PLANE I triple's own combined form (0x828) must decode to exactly { create setattr unlink } in kernel-bit order, got %s", got)
	}
}

// TestSELinuxFCBuilderTrees verifies the .fc labels the builder-owned trees
// with the G32 r3 split geometry: the tree roots AND the shared ops
// containers carry the dedicated root types, ONLY the children of ops/ carry
// the per-op tree types, and the shared binary keeps docker_helper_exec_t
// (the unit's SELinuxContext= binding never needs a second binary label).
func TestSELinuxFCBuilderTrees(t *testing.T) {
	fc := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.fc")
	for _, want := range []string{
		"/var/lib/docker-helper-builder/ops/.*   system_u:object_r:docker_helper_builder_state_t:s0",
		"/var/lib/docker-helper-builder(/.*)?    system_u:object_r:docker_helper_builder_state_root_t:s0",
		"/run/docker-helper-builder/ops/.*       system_u:object_r:docker_helper_builder_runtime_t:s0",
		"/run/docker-helper-builder(/.*)?        system_u:object_r:docker_helper_builder_runtime_root_t:s0",
		"/usr/bin/rootlesskit                --  system_u:object_r:docker_helper_rootlesskit_exec_t:s0",
		"/usr/bin/nsenter                    --  system_u:object_r:docker_helper_nsenter_exec_t:s0",
	} {
		if !strings.Contains(fc, want) {
			t.Errorf("file contexts must carry the builder rule: %q", want)
		}
	}
	// The nsenter file-context rule binds exactly the verified packaged
	// path (the 4C-3 stand probe: Tumbleweed ships nsenter only at
	// /usr/bin/nsenter): no wildcard, no alias form.
	nsenterFcLines := 0
	for _, line := range strings.Split(fc, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || !strings.Contains(trimmed, "docker_helper_nsenter_exec_t") {
			continue
		}
		nsenterFcLines++
		pattern := strings.Fields(trimmed)[0]
		if pattern != "/usr/bin/nsenter" {
			t.Errorf("the nsenter fc rule must bind exactly the verified packaged path, no wildcard: %s", trimmed)
		}
	}
	if nsenterFcLines != 1 {
		t.Errorf("exactly one nsenter fc rule must exist, found %d", nsenterFcLines)
	}
	// The shared binary keeps its single daemon-exec label.
	if !strings.Contains(fc, "/usr/bin/docker-helper              --  system_u:object_r:docker_helper_exec_t:s0") {
		t.Error("the shared binary must stay labeled docker_helper_exec_t")
	}
	// The per-op regex must require the /ops/ literal prefix: a bare
	// ops(/.*)? form would match the SHARED ops container and hand the flow
	// child create/add_name on it (the G32 r2 geometry bug; regression for
	// the shared container).
	for _, line := range strings.Split(fc, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.Contains(trimmed, "docker-helper-builder/ops") {
			continue
		}
		pattern := strings.Fields(trimmed)[0]
		if strings.Contains(pattern, "/ops(/.*)") || !strings.Contains(pattern, "/ops/") {
			t.Errorf("the per-op fc pattern must match children of ops only (require the /ops/ prefix): %s", pattern)
		}
	}
	// The builder-owned trees must never be labeled with daemon-owned types.
	for _, line := range strings.Split(fc, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !strings.Contains(trimmed, "docker-helper-builder") {
			continue
		}
		for _, daemonType := range []string{"docker_helper_state_t:", "docker_helper_runtime_t:"} {
			if strings.Contains(trimmed, "object_r:"+daemonType) {
				t.Errorf("builder tree must not carry the daemon-owned type: %s", trimmed)
			}
		}
	}
}

// TestSELinuxFCFirstMatchShape evaluates the shipped .fc rules over the
// representative path shapes of the G32 r3 geometry: roots and shared ops
// containers land on the root types, per-op children land on the per-op
// tree types, the daemon's ordinary staging tree keeps the pre-existing
// daemon runtime type (the context type is assigned by the Phase 5 runtime
// ingress relabel, never by fc), and foreign paths are untouched. The
// evaluation models the real file-context ranking (libselinux selabel_file:
// exact non-meta rules first, then regex rules by longest literal stem,
// file order within a stem) — a naive file-order first match is NOT the
// real semantics (the shipped trusted-ca rule outranks the generic daemon
// runtime rule by stem length). This is the static/textual shape gate; the
// real loaded-policy lookup (matchpathcon/selabel_lookup) stays the VM
// implementation gate (G32 r3 §9.5).
func TestSELinuxFCFirstMatchShape(t *testing.T) {
	fc := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.fc")
	type fcRule struct {
		pattern  string
		fileType string
		stem     string // literal prefix up to the first regex metacharacter
		exact    bool   // no metacharacters: exact-match rule
	}
	parse := func(pattern string) fcRule {
		stem := pattern
		for i, r := range stem {
			if strings.ContainsRune(`.+?[]()|^$\`, r) {
				stem = stem[:i]
				break
			}
		}
		return fcRule{
			pattern:  pattern,
			stem:     stem,
			exact:    stem == pattern,
			fileType: "",
		}
	}
	var rules []fcRule
	for _, line := range strings.Split(fc, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || trimmed == "" {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 2 {
			continue
		}
		typeToken := fields[1]
		if typeToken == "--" {
			if len(fields) < 3 {
				continue
			}
			typeToken = fields[2]
		}
		rule := parse(fields[0])
		rule.fileType = strings.TrimSuffix(strings.TrimPrefix(typeToken, "system_u:object_r:"), ":s0")
		rules = append(rules, rule)
	}
	if len(rules) == 0 {
		t.Fatal("no file-context rules parsed")
	}
	lookup := func(t *testing.T, path string) string {
		t.Helper()
		for _, rule := range rules {
			if rule.exact && rule.pattern == path {
				return rule.fileType
			}
		}
		best := -1
		bestRule := fcRule{}
		for i, rule := range rules {
			if rule.exact {
				continue
			}
			re, err := regexp.Compile("^" + rule.pattern + "$")
			if err != nil {
				t.Fatalf("unparseable fc pattern %q: %v", rule.pattern, err)
			}
			if !re.MatchString(path) {
				continue
			}
			if best == -1 || len(rule.stem) > len(bestRule.stem) {
				best, bestRule = i, rule
			}
		}
		return bestRule.fileType
	}
	for _, tc := range []struct {
		path string
		want string
	}{
		{"/var/lib/docker-helper-builder", "docker_helper_builder_state_root_t"},
		{"/var/lib/docker-helper-builder/ops", "docker_helper_builder_state_root_t"},
		{"/var/lib/docker-helper-builder/ops/op_ac4cbdc1ae4d4d3fa39943de5fcf2e6f", "docker_helper_builder_state_t"},
		{"/var/lib/docker-helper-builder/ops/op_ac4cbdc1ae4d4d3fa39943de5fcf2e6f/root", "docker_helper_builder_state_t"},
		{"/var/lib/docker-helper-builder/ops/op_ac4cbdc1ae4d4d3fa39943de5fcf2e6f/rootlesskit-state", "docker_helper_builder_state_t"},
		{"/var/lib/docker-helper-builder/.config/buildkit/buildkitd.toml", "docker_helper_builder_state_root_t"},
		{"/run/docker-helper-builder", "docker_helper_builder_runtime_root_t"},
		{"/run/docker-helper-builder/ops", "docker_helper_builder_runtime_root_t"},
		{"/run/docker-helper-builder/ops/op_ac4cbdc1ae4d4d3fa39943de5fcf2e6f", "docker_helper_builder_runtime_t"},
		{"/run/docker-helper-builder/ops/op_ac4cbdc1ae4d4d3fa39943de5fcf2e6f/buildkitd.sock", "docker_helper_builder_runtime_t"},
		{"/run/docker-helper-builder/manager.sock", "docker_helper_builder_runtime_root_t"},
		{"/run/docker-helper/builds/op_ac4cbdc1ae4d4d3fa39943de5fcf2e6f/context/Dockerfile", "docker_helper_runtime_t"},
		{"/run/docker-helper/builds/op_ac4cbdc1ae4d4d3fa39943de5fcf2e6f/context", "docker_helper_runtime_t"},
		{"/run/docker-helper/builds", "docker_helper_runtime_t"},
		{"/run/docker-helper/manager.sock", "docker_helper_runtime_t"},
		// 4C-57: the exact buildkitd exec identity; R7-A: buildctl's own
		// exec identity (run 38944346311 proved the distro label unusable
		// for the confined daemon). The remaining negative siblings — the
		// directory itself keeps no shipped rule, and the /usr/bin exec
		// identities stay unaffected.
		{"/usr/libexec/docker-helper/buildkit/buildkitd", "docker_helper_buildkitd_exec_t"},
		{"/usr/libexec/docker-helper/buildkit/buildctl", "docker_helper_buildctl_exec_t"},
		{"/usr/libexec/docker-helper/buildkit/buildkit-runc", "docker_helper_buildkitd_exec_t"},
		{"/usr/libexec/docker-helper/buildkit/sibling-arbitrary", ""},
		{"/usr/libexec/docker-helper/buildkit", ""},
		{"/usr/bin/docker-helper", "docker_helper_exec_t"},
		{"/usr/bin/rootlesskit", "docker_helper_rootlesskit_exec_t"},
	} {
		if got := lookup(t, tc.path); got != tc.want {
			t.Errorf("fc first-match for %q: got %q, want %q", tc.path, got, tc.want)
		}
	}
}

// TestBuilderUnitSELinuxContextBinding verifies the builder unit pins its
// dedicated domain through SELinuxContext= and that the main unit keeps the
// daemon domain (the binding is per-unit, never global).
func TestBuilderUnitSELinuxContextBinding(t *testing.T) {
	builderUnit := readSELinuxPolicyFile(t, "packaging/systemd/system/docker-helper-builder.service")
	if !strings.Contains(builderUnit, "SELinuxContext=system_u:system_r:docker_helper_builder_t:s0") {
		t.Error("builder unit must bind its dedicated domain via SELinuxContext=system_u:system_r:docker_helper_builder_t:s0")
	}

	mainUnit := readSELinuxPolicyFile(t, "packaging/systemd/system/docker-helper.service")
	if !strings.Contains(mainUnit, "SELinuxContext=system_u:system_r:docker_helper_t:s0") {
		t.Error("main unit must keep the daemon domain binding")
	}
	if strings.Contains(mainUnit, "docker_helper_builder_t") {
		t.Error("main unit must not reference the builder domain")
	}
}

// TestSELinuxPolicyProvisioningRelabelShape pins the Phase 3 provisioning
// relabel surface (G32 r3 §4.2): the manager holds the exact relabel pair —
// the source-side relabelfrom on the two root DIR types (the freshly
// created directories inherit them) and the target-side relabelto on the
// three per-op DIR types — and nothing else. Negative invariants: root types
// carry no relabelto, per-op types receive no manager relabelfrom, non-dir
// classes receive no provisioning relabel authority, the flow child gains
// neither permission, the daemon keeps zero grants on the operation state
// type, and the legacy direct-launch denial (I9) remains.
func TestSELinuxPolicyProvisioningRelabelShape(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	want := []string{
		// Source side: the old types (root types) relabeled FROM.
		"allow docker_helper_builder_t docker_helper_builder_runtime_root_t:dir { relabelfrom };",
		"allow docker_helper_builder_t docker_helper_builder_state_root_t:dir { relabelfrom };",
		// Target side: the new types (per-op types) relabeled TO.
		"allow docker_helper_builder_t docker_helper_builder_runtime_t:dir { relabelto };",
		"allow docker_helper_builder_t docker_helper_builder_runc_dir_t:dir { relabelto };",
		"allow docker_helper_builder_t docker_helper_builder_state_t:dir { relabelto };",
	}
	for _, line := range want {
		if !strings.Contains(policy, line) {
			t.Errorf("the provisioning relabel grant is missing: %q", line)
		}
	}
	// The manager's provisioning relabel surface is exactly the five
	// grants above; any other manager-subject relabelto/relabelfrom —
	// root-type relabelto, per-op relabelfrom, or any non-dir class — is a
	// violation. (The daemon's pre-existing trusted-CA relabelto rules are
	// a different, already-pinned owner and out of scope here.)
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || !strings.HasPrefix(trimmed, "allow docker_helper_builder_t ") {
			continue
		}
		relabelFrom := strings.Contains(trimmed, " relabelfrom")
		relabelTo := strings.Contains(trimmed, " relabelto")
		if !relabelFrom && !relabelTo {
			continue
		}
		permitted := false
		for _, w := range want {
			if trimmed == w {
				permitted = true
				break
			}
		}
		if !permitted {
			t.Errorf("unexpected manager relabel grant (the provisioning surface is exact): %s", trimmed)
		}
	}
	// No relabel authority may name a root type as its relabelto target,
	// and the flow child never gains either permission.
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || !strings.HasPrefix(trimmed, "allow ") {
			continue
		}
		if !strings.Contains(trimmed, "relabelto") && !strings.Contains(trimmed, "relabelfrom") {
			continue
		}
		if strings.Contains(trimmed, "relabelto") && strings.Contains(trimmed, "_root_t:") {
			t.Errorf("relabelto authority must not name a root type: %s", trimmed)
		}
		if strings.HasPrefix(trimmed, "allow docker_helper_rootlesskit_t") &&
			(strings.Contains(trimmed, "relabelto") || strings.Contains(trimmed, "relabelfrom")) {
			t.Errorf("the flow child must never gain relabel authority: %s", trimmed)
		}
	}
	// The daemon keeps zero grants on the operation state type.
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "allow docker_helper_t docker_helper_builder_state_t") {
			t.Errorf("the daemon must keep zero grants on the operation state type: %s", trimmed)
		}
	}
	// I9: the legacy direct launch rules stay gone.
	for _, gone := range []string{
		"type_transition docker_helper_builder_t docker_helper_rootlesskit_exec_t:process docker_helper_rootlesskit_t;",
		"allow docker_helper_builder_t docker_helper_rootlesskit_t:process { transition };",
		"allow docker_helper_builder_t docker_helper_rootlesskit_exec_t:file { execute read open };",
	} {
		if strings.Contains(policy, gone) {
			t.Errorf("the legacy direct launch rule must not exist: %q", gone)
		}
	}
}

// TestDeploymentLifecycleIsOnlyBuilderRelabelOwner verifies the builder-owned
// path relabels live ONLY in the existing deployment lifecycle (RPM %posttrans
// scriptlet + tarball install-system.sh) and in no other script (no parallel
// relabeling owner; the provisioning script and the DEB scriptlets carry none).
func TestDeploymentLifecycleIsOnlyBuilderRelabelOwner(t *testing.T) {
	// Each owner's exact invocation spelling.
	owners := map[string][]string{
		"packaging/scripts/rpm/posttrans.sh": {
			"restorecon -R /run/docker-helper-builder",
			"restorecon -R /var/lib/docker-helper-builder",
			"restorecon /usr/bin/rootlesskit",
			"restorecon /usr/bin/slirp4netns",
			"restorecon /usr/bin/newuidmap",
			"restorecon /usr/libexec/docker-helper/buildkit/buildkitd",
		},
		"packaging/install-system.sh": {
			"\"$RESTORECON\" -R /run/docker-helper-builder",
			"\"$RESTORECON\" -R /var/lib/docker-helper-builder",
			"\"$RESTORECON\" /usr/bin/rootlesskit",
			"\"$RESTORECON\" /usr/bin/slirp4netns",
			"\"$RESTORECON\" /usr/bin/newuidmap",
			"\"$RESTORECON\" /usr/libexec/docker-helper/buildkit/buildkitd",
		},
	}
	for path, wants := range owners {
		content := readSELinuxPolicyFile(t, path)
		for _, want := range wants {
			if !strings.Contains(content, want) {
				t.Errorf("%s must label builder-owned paths via restorecon: %q", path, want)
			}
		}
	}
	// Builder relabel patterns in both script spellings. These are
	// install-direction relabels: applying the builder-owned types to the
	// builder trees and the third-party binaries the deployment lifecycle
	// owns.
	builderRelabelPatterns := []string{
		"restorecon /run/docker-helper-builder",
		"restorecon -R /run/docker-helper-builder",
		"restorecon /var/lib/docker-helper-builder",
		"restorecon -R /var/lib/docker-helper-builder",
		"restorecon /usr/bin/rootlesskit",
		"restorecon /usr/bin/slirp4netns",
		"RESTORECON\" /run/docker-helper-builder",
		"RESTORECON\" -R /run/docker-helper-builder",
		"RESTORECON\" /var/lib/docker-helper-builder",
		"RESTORECON\" -R /var/lib/docker-helper-builder",
		"RESTORECON\" /usr/bin/rootlesskit",
		"RESTORECON\" /usr/bin/slirp4netns",
	}
	// The erase-direction cleanup is a different, documented operation: the
	// RPM preremove restores the third-party binaries' canonical labels
	// after the verified module removal (exact spelling checked positively
	// by the behavioral tests). The erase lifecycle still must never relabel
	// the builder TREES, so only the tree patterns apply there.
	builderTreeRelabelPatterns := []string{
		"restorecon /run/docker-helper-builder",
		"restorecon -R /run/docker-helper-builder",
		"restorecon /var/lib/docker-helper-builder",
		"restorecon -R /var/lib/docker-helper-builder",
	}
	for _, path := range []string{
		"packaging/scripts/lib/provision-builder.sh",
		"packaging/scripts/deb/postinstall.sh",
		"packaging/scripts/deb/preremove.sh",
		"packaging/scripts/deb/postremove.sh",
		"packaging/scripts/rpm/postinstall.sh",
		"packaging/scripts/rpm/preremove.sh",
		"packaging/scripts/rpm/postremove.sh",
	} {
		content := readSELinuxPolicyFile(t, path)
		patterns := builderRelabelPatterns
		if path == "packaging/scripts/rpm/preremove.sh" {
			patterns = builderTreeRelabelPatterns
		}
		for _, pattern := range patterns {
			if strings.Contains(content, pattern) {
				t.Errorf("%s must not carry a builder relabel (the deployment lifecycle owns it): %q", path, pattern)
			}
		}
	}
}

// TestSELinuxCheckCoversBuilderTrees verifies the installed-policy check
// validates the builder trees' file contexts (absent-till-first-run semantics
// unchanged).
func TestSELinuxCheckCoversBuilderTrees(t *testing.T) {
	found := map[string]bool{}
	for _, p := range selinuxCheckPaths {
		found[p] = true
	}
	for _, want := range []string{"/var/lib/docker-helper-builder", "/run/docker-helper-builder"} {
		if !found[want] {
			t.Errorf("selinux check must verify the builder tree %s", want)
		}
	}
}

// TestSELinuxPermsFilesArePolicyNumbering verifies the runtime interface
// form the harness's numeric permission map is built from: every
// /sys/fs/selinux/class/<class>/perms/<permission> file carries a decimal
// index of the LOADED POLICY's class definition, and the staircase's
// permission names exist as files. The perms files are the recorded
// interface fact — they are NOT the kernel's AVC-mask decode (the two
// numberings differ on the target kernel/policy pair; the kernel's own
// calibrated records pin that: dir:search = 0x20000000 and
// dir:mounton = 0x10000 as AVC masks while the perms files number search
// 31 and mounton 18, run 37099264752's preflight inventory). The test
// runs only where SELinuxfs exists; elsewhere there is no runtime
// interface to check.
func TestSELinuxPermsFilesArePolicyNumbering(t *testing.T) {
	permsRoot := "/sys/fs/selinux/class"
	if _, err := os.Stat(filepath.Join(permsRoot, "dir", "perms")); err != nil {
		t.Skipf("selinuxfs class perms unavailable on this host: %v", err)
	}
	for _, want := range []string{"mounton", "relabelto", "search"} {
		b, err := os.ReadFile(filepath.Join(permsRoot, "dir", "perms", want))
		if err != nil {
			t.Fatalf("the dir class's perms file for %s must exist: %v", want, err)
		}
		if _, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64); err != nil {
			t.Errorf("the dir class's perms file for %s must carry a decimal index, got %q: %v", want, strings.TrimSpace(string(b)), err)
		}
	}
	for _, want := range []string{"relabelfrom", "relabelto"} {
		if _, err := os.Stat(filepath.Join(permsRoot, "tun_socket", "perms", want)); err != nil {
			t.Fatalf("the tun_socket class's perms file for %s must exist: %v", want, err)
		}
	}
}

// TestSELinuxPermissionKernelClassmapDecode verifies the AVC-mask decode
// rule: the masks the kernel's access decisions and the selinux_audited
// tracepoint carry follow the KERNEL'S OWN STATIC class/perm numbering
// (security/selinux/include/classmap.h), and the staircase's decode facts
// are each pinned by the kernel's own records. The fixture carries the
// kernel's class lists for dir, file, and tun_socket; the asserted decodes
// are the calibrated facts: dir:relabelto = 0x100 and dir:mounton =
// 0x10000 (run 37050894858's audit slice names mounton for the
// rootlesskit child's mount("/") denial — the 4C-38 boundary pair), and
// tun_socket:relabelfrom = 0x80 / tun_socket:relabelto = 0x100 (the
// 4C-35/4C-36 co-captured pairs), with dir:search = 0x20000000 and
// file:getattr = 0x10 as the same-numbering cross-checks, and
// dir:add_name = 0x4000000 — the 4C-41 boundary of the canonical 4C-40
// run 37104707444 (denied 0x4000000 inside
// sys_mkdirat("/tmp/rootlesskit-b1515496009", 0700), the mkdir's
// name-creation mediation after the granted write), and dir:create =
// 0x8 — the 4C-42 boundary of the canonical 4C-41 run 37107847258
// (denied 0x8 in the same window, the new-directory-object hook with the
// target type live-proven as tmp_t — the inherited parent label, no type
// transition). The corrected
// direction must hold in BOTH directions: the 4C-38 listing-order misread
// (0x10000 as relabelto) and the policy's own perms-file numbering
// (mounton indexed 18 on the target's loaded policy; 1<<26 claimed as
// watch_reads for the add_name mask) must never come back as AVC decodes.
func TestSELinuxPermissionKernelClassmapDecode(t *testing.T) {
	fixtures := []struct {
		class string
		index map[string]int
	}{
		{
			// The kernel's dir class: COMMON_FILE_PERMS (11 common
			// file/sock perms + 15 file-only perms) + dir's own five.
			class: "dir",
			index: map[string]int{
				"ioctl": 0, "read": 1, "write": 2, "create": 3, "getattr": 4,
				"setattr": 5, "lock": 6, "relabelfrom": 7, "relabelto": 8,
				"append": 9, "map": 10, "unlink": 11, "link": 12, "rename": 13,
				"execute": 14, "quotaon": 15, "mounton": 16, "audit_access": 17,
				"open": 18, "execmod": 19, "watch": 20, "watch_mount": 21,
				"watch_sb": 22, "watch_with_perm": 23, "watch_reads": 24,
				"watch_mountns": 25, "add_name": 26, "remove_name": 27,
				"reparent": 28, "search": 29, "rmdir": 30,
			},
		},
		{
			// The kernel's file class: COMMON_FILE_PERMS +
			// execute_no_trans + entrypoint.
			class: "file",
			index: map[string]int{
				"ioctl": 0, "read": 1, "write": 2, "create": 3, "getattr": 4,
				"setattr": 5, "lock": 6, "relabelfrom": 7, "relabelto": 8,
				"append": 9, "map": 10, "unlink": 11, "link": 12, "rename": 13,
				"execute": 14, "quotaon": 15, "mounton": 16, "audit_access": 17,
				"open": 18, "execmod": 19, "watch": 20, "watch_mount": 21,
				"watch_sb": 22, "watch_with_perm": 23, "watch_reads": 24,
				"watch_mountns": 25, "execute_no_trans": 26, "entrypoint": 27,
			},
		},
		{
			// The kernel's lnk_file class: COMMON_FILE_PERMS (the
			// same common layout as the file class — symlinks carry
			// the full common perm set including read/write at the
			// shared indices, even when those perms are rarely
			// exercised on a symlink object). The 4C-48 asserted
			// decodes pin the common neighbors for anti-shift:
			// lnk_file:create = 0x8 — the canonical 4C-47 run
			// (37153317223) recorded requested=0x8 denied=0x8
			// tcontext=tmpfs_t:s0 tclass=lnk_file INSIDE the
			// symlinkat(".ro2286969802/.pwd.lock" -> "/etc/.pwd.lock")
			// window, 16µs before its failing exit — the symlink
			// object's own creation check on the inherited parent
			// label. The 4C-53 unlink decode pins the removal
			// neighbors: the canonical 4C-52 run's RemoveAll("/etc/
			// resolv.conf") boundary record named { unlink } on the
			// tmpfs_t:lnk_file pair.
			class: "lnk_file",
			index: map[string]int{
				"ioctl": 0, "read": 1, "write": 2, "create": 3, "getattr": 4,
				"setattr": 5, "lock": 6, "relabelfrom": 7, "relabelto": 8,
				"append": 9, "map": 10, "unlink": 11, "link": 12, "rename": 13,
				"execute": 14, "quotaon": 15, "mounton": 16, "audit_access": 17,
				"open": 18, "execmod": 19, "watch": 20, "watch_mount": 21,
				"watch_sb": 22, "watch_with_perm": 23, "watch_reads": 24,
				"watch_mountns": 25, "execute_no_trans": 26, "entrypoint": 27,
			},
		},
		{
			// The kernel's tun_socket class: COMMON_SOCK_PERMS +
			// attach_queue.
			class: "tun_socket",
			index: map[string]int{
				"ioctl": 0, "read": 1, "write": 2, "create": 3, "getattr": 4,
				"setattr": 5, "lock": 6, "relabelfrom": 7, "relabelto": 8,
				"append": 9, "map": 10, "bind": 11, "connect": 12, "listen": 13,
				"accept": 14, "getopt": 15, "setopt": 16, "shutdown": 17,
				"recvfrom": 18, "sendto": 19, "name_bind": 20, "attach_queue": 21,
			},
		},
	}
	classmap := map[string]map[string]uint64{}
	for _, f := range fixtures {
		m := make(map[string]uint64, len(f.index))
		for name, idx := range f.index {
			m[name] = uint64(1) << uint(idx)
		}
		classmap[f.class] = m
	}
	decode := func(class string, mask uint64) []string {
		var decoded []string
		for name, value := range classmap[class] {
			if mask&value != 0 {
				decoded = append(decoded, name)
			}
		}
		return decoded
	}
	one := func(class string, mask uint64, want string) {
		t.Helper()
		got := decode(class, mask)
		if len(got) != 1 || got[0] != want {
			t.Errorf("%s mask %#x must decode to exactly { %s } (the kernel's own static classmap), got %v", class, mask, want, got)
		}
	}
	one("dir", 0x10000, "mounton")
	one("dir", 0x100, "relabelto")
	one("dir", 0x20000000, "search")
	one("dir", 0x4000000, "add_name")
	one("dir", 0x8, "create")
	// The 4C-75 grant-candidate pin: the 4C-74 correction-1 canonical
	// run 37683155675's terminal record carried requested=0x20000004
	// denied=0x4 tclass=dir (the AF_UNIX bind attempt's dir write hook,
	// the UNTRACED-OWNER) — the grant candidate is decode(denied) =
	// exactly { write } on the dir class (the write bit 0x4; read is
	// 0x2).
	one("dir", 0x4, "write")
	one("tun_socket", 0x80, "relabelfrom")
	one("tun_socket", 0x100, "relabelto")
	one("file", 0x10, "getattr")
	one("file", 0x4000, "execute")
	// The 4C-54 file-class decodes — the DECODER CORRECTION's own
	// regression: the canonical 4C-53 run 37350350345's terminal
	// boundary carried requested=0x8 denied=0x8 tcontext=tmpfs_t:s0
	// tclass=file INSIDE the openat("/etc/resolv.conf",
	// O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC) window — and the 4C-53
	// deliverable decoded that mask as { write } from the loaded
	// policy's perms-file VALUES (the policy's own numbering, the
	// distro's swapon entry diverging from the kernel's file common).
	// The kernel's own AVC numbering — COMMON_FILE_PERMS — puts create
	// at bit 3 (0x8) and write at bit 2 (0x4); the granted permission is
	// therefore exactly create. These pins catch exactly that
	// value-as-bit error: a re-decode of 0x8 as write, or 0x4 as read,
	// must fail here.
	one("file", 0x2, "read")
	one("file", 0x4, "write")
	one("file", 0x8, "create")
	// The 4C-55 open decode: the combined write|open boundary's own
	// open bit — the canonical 4C-54 run 37370262779's terminal record
	// (requested=0x40004 denied=0x40004 tclass=file) decoded per
	// COMMON_FILE_PERMS puts open at bit 18 (0x40000); the 4C-54
	// harness's in-window decode line carried 0x80000 for the
	// open-completion hook (bit 19 — the file class's execmod, never
	// matched by the union mask and never exercised) and that wrong
	// value must not come back: open is 0x40000.
	one("file", 0x40000, "open")
	// The 4C-56 mounton decode and its neighbors: the canonical 4C-55
	// run 37414244341's terminal boundary carried requested=0x10000
	// denied=0x10000 tcontext=tmpfs_t:s0 tclass=file INSIDE the
	// sys_mount(<op-state>/resolv.conf, "/etc/resolv.conf", MS_BIND)
	// window — the mountpoint's own FILE__MOUNTON hook (bit 16). The
	// quotaon/audit_access neighbors are pinned alongside so no
	// listing-order or perms-file shift can move the decode (the
	// perms-file values are the recorded interface fact, never the AVC
	// decode).
	one("file", 0x8000, "quotaon")
	one("file", 0x10000, "mounton")
	one("file", 0x20000, "audit_access")
	// The 4C-48 lnk_file decodes: the common neighbors pinned for
	// anti-shift (the symlink object's own creation check was the
	// canonical 4C-47 run's boundary record). The 4C-50 read decode: the
	// canonical 4C-49 run's openat("/etc/hosts") boundary carried
	// denied=0x2 tclass=lnk_file — the link traversal's own read hook
	// (bit 1 of the static classmap's common layout).
	one("lnk_file", 0x2, "read")
	one("lnk_file", 0x4, "write")
	one("lnk_file", 0x8, "create")
	one("lnk_file", 0x10, "getattr")
	one("lnk_file", 0x20, "setattr")
	// The 4C-53 unlink decode and its anti-shift neighbors (bit 10..13
	// of the static classmap's common layout): the 4C-52 canonical run's
	// RemoveAll("/etc/resolv.conf") unlinkat boundary record named
	// { unlink } on the tmpfs_t:lnk_file pair — the removal hook the
	// 4C-53 widening carries. The map/link/rename neighbors are pinned
	// alongside so no listing-order or perms-file shift can move the
	// decode (the perms files' own numbering is the recorded interface
	// fact, never the AVC decode).
	one("lnk_file", 0x400, "map")
	one("lnk_file", 0x800, "unlink")
	one("lnk_file", 0x1000, "link")
	one("lnk_file", 0x2000, "rename")
	// The 4C-41 boundary's full requested mask: the canonical 4C-40 run
	// 37104707444's record (inside sys_mkdirat("/tmp/rootlesskit-b...",
	// 0700)) carried requested=0x24000000 denied=0x4000000 — the
	// requested pair is the standing search PASSED plus the denied
	// add_name, and the policy's own perms-file numbering would claim
	// 1<<26 for watch_reads (inotify family, impossible on a mkdir
	// path) — the exact add_name decode is pinned as the calibration.
	// (The decode walks a map, so the compared set is order-insensitive.)
	equalPermSet := func(got, want []string) bool {
		if len(got) != len(want) {
			return false
		}
		gotSorted := append([]string(nil), got...)
		wantSorted := append([]string(nil), want...)
		sort.Strings(gotSorted)
		sort.Strings(wantSorted)
		for i := range gotSorted {
			if gotSorted[i] != wantSorted[i] {
				return false
			}
		}
		return true
	}
	if got := decode("dir", 0x24000000); !equalPermSet(got, []string{"add_name", "search"}) {
		t.Errorf("dir mask %#x must decode to exactly { add_name search } (the kernel's own static classmap), got %v", uint64(0x24000000), got)
	}
	// The 4C-75 requested-vs-denied pins: the 4C-74 correction-1
	// canonical run 37683155675's terminal record carried
	// requested=0x20000004 denied=0x4 tclass=dir (the AF_UNIX bind
	// attempt's dir write hook) — decode(requested) = exactly
	// { search write } (the standing search grant visible in the mask),
	// the grant candidate is decode(denied) = exactly { write }, and
	// the requested decode is NEVER the grant candidate.
	if got := decode("dir", 0x20000004); !equalPermSet(got, []string{"search", "write"}) {
		t.Errorf("dir mask %#x must decode to exactly { search write } (the standing search grant plus the denied write), got %v", uint64(0x20000004), got)
	}
	if equalPermSet(decode("dir", 0x20000004), []string{"write"}) {
		t.Error("dir mask 0x20000004 is { search write }, not { write } — decode(requested) is never the grant candidate")
	}
	if got := decode("dir", 0x4); !equalPermSet(got, []string{"write"}) {
		t.Errorf("dir mask %#x must decode to exactly { write } (the grant candidate is decode(denied)), got %v", uint64(0x4), got)
	}
	if equalPermSet(decode("dir", 0x4), []string{"read"}) {
		t.Error("dir mask 0x4 is { write }, not { read } — the write/read bit discrimination must hold (the 4C-72 prose correction's own pin)")
	}
	// The 4C-76 requested-vs-denied pins: the 4C-76 canonical run
	// 37997013594's terminal record carried requested=0x24000000
	// denied=0x4000000 tclass=dir (the AF_UNIX socket-path creation's
	// dir add_name hook inside the traced sys_bind window) —
	// decode(requested) = exactly { add_name search } (the standing
	// search grant visible in the mask), the grant candidate is
	// decode(denied) = exactly { add_name }, and the requested decode is
	// NEVER the grant candidate.
	if equalPermSet(decode("dir", 0x24000000), []string{"add_name"}) {
		t.Error("dir mask 0x24000000 is { add_name search }, not { add_name } — decode(requested) is never the grant candidate (the 4C-76 pin)")
	}
	if got := decode("dir", 0x4000000); !equalPermSet(got, []string{"add_name"}) {
		t.Errorf("dir mask %#x must decode to exactly { add_name } (the 4C-76 grant candidate is decode(denied)), got %v", uint64(0x4000000), got)
	}
	if got := decode("dir", 0x10000); len(got) == 1 && got[0] == "relabelto" {
		t.Error("the 4C-38 listing-order misread must not come back: dir mask 0x10000 is mounton, not relabelto")
	}
	if got := decode("dir", 0x100); len(got) == 1 && got[0] == "mounton" {
		t.Error("dir mask 0x100 is relabelto, not mounton")
	}
	// The 4C-55 combined-mask regression: the canonical 4C-54 run
	// 37370262779's terminal boundary carried requested=0x40004
	// denied=0x40004 tclass=file INSIDE the same openat(O_CREAT) window
	// — ONE audited decision covering BOTH the open-completion hook's
	// FILE__OPEN and its f_mode-derived FILE__WRITE; the decoded set is
	// exactly { write open } — one evidenced boundary, not two phases.
	if got := decode("file", 0x40004); !equalPermSet(got, []string{"write", "open"}) {
		t.Errorf("file mask 0x40004 must decode to exactly { write open } (the kernel's own static classmap; one audited decision = one boundary), got %v", got)
	}
	// The negatives: the decoder discriminates create (0x8) from write
	// (0x4) at the bit level — the perms-file numbering must never
	// resurface here. 0x40008 = open|create, NOT { write open }; and
	// 0x40004 must never decode as { create open } (the 4C-53
	// deliverable's perms-file misread shape must not come back).
	if got := decode("file", 0x40008); !equalPermSet(got, []string{"create", "open"}) {
		t.Errorf("file mask 0x40008 must decode to exactly { create open } (the create/write bit discrimination), got %v", got)
	}
	if equalPermSet(decode("file", 0x40004), []string{"create", "open"}) {
		t.Error("file mask 0x40004 is { write open }, not { create open } — the perms-file misread must not come back")
	}
	if equalPermSet(decode("file", 0x40008), []string{"write", "open"}) {
		t.Error("file mask 0x40008 is { create open }, not { write open } — the create/write bit discrimination must hold")
	}
	// The 4C-56 exact decode regression: file mask 0x10000 is the
	// bind-mount mountpoint's own mounton hook — exactly { mounton }.
	if got := decode("file", 0x10000); !equalPermSet(got, []string{"mounton"}) {
		t.Errorf("file mask 0x10000 must decode to exactly { mounton } (the kernel's own static classmap), got %v", got)
	}
	if got := decode("file", 0x10000); equalPermSet(got, []string{"quotaon"}) || equalPermSet(got, []string{"audit_access"}) {
		t.Error("file mask 0x10000 is mounton, not quotaon/audit_access — the perms-file misread must not come back")
	}
}

// TestPhase4BVerdictBoundaryDecodeKernelSourced pins the phase-4B
// harness's boundary decode to the kernel's own symbolic statements: the
// verdict names a boundary only from a same-shape AVC record in the audit
// slice, records the loaded policy's numeric perms-file map as the
// policy-numbering interface fact, and the removed decode-from-listing
// order claim and the deleted perms-file mask decoder stay removed.
func TestPhase4BVerdictBoundaryDecodeKernelSourced(t *testing.T) {
	data, err := os.ReadFile("scripts/release-2.4-p5s2-phase4b-launcher-tw.sh")
	if err != nil {
		t.Fatalf("the phase-4B harness not found: %v", err)
	}
	script := string(data)
	for _, want := range []string{
		`"/sys/fs/selinux/class/$class/perms"`,
		"the kernel's own symbolic records for the same shape",
		"numeric_perms_map",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("the harness's boundary decode must carry the kernel-sourced decode machinery: %q", want)
		}
	}
	for _, gone := range []string{
		"the Nth listed perm",
		"bitmap-order",
		"numeric_decode",
	} {
		if strings.Contains(script, gone) {
			t.Errorf("the harness must not decode AVC masks from a listing order or from the policy's perms-file numbering (the 4C-38 misread and its perms-file twin): %q", gone)
		}
	}
}

// runcMemfdPolicyViolations scans the module text against the R7 B′ P0 +
// P1 + P2 + P3 + P4 + P5 + P6 memfd-type invariants (the BPRIME-VIABLE diag
// run 41035273700 and the P1–P6 enforcing UAT evidence) and returns one
// human-readable violation per broken rule, empty when none:
//   - the type docker_helper_runc_memfd_t is declared EXACTLY once, in the
//     bare attribute-free form "type docker_helper_runc_memfd_t;" (no
//     file_type/exec_type/domain/mcs membership: the memfd object type
//     gains authority only through explicitly reviewed allows, never
//     through attribute inheritance);
//   - no typeattribute statement names the type;
//   - EXACTLY ONE type_transition names the type, and its fields are the
//     canonical pointed triple (source docker_helper_buildkitd_t, entry
//     tmpfs_t, class file) — no alternate source/entry/class route to the
//     same destination, no duplicate;
//   - EXACTLY SIX allows name the type: the P1 canonical buildkitd_t ->
//     memfd_t:file write, the P2 canonical setattr, the P3 canonical
//     execute, the P5 canonical execute_no_trans, the P6 canonical map
//     (each a single-permission rule), and the P4 canonical ATOMIC
//     two-permission { read open } rule (ONE observed SELinux check inside
//     the same execve — the only sanctioned merged form on the type) —
//     each in its exact spelling, with ZERO other allow rules in either
//     direction and no additional permission on the pair;
//   - the canonical transition and allow spellings must exist verbatim
//     (parseSELinuxRules tolerates reformatted field layouts; the shipped
//     module pins the canonical spelling).
//
// The buildkitd allow-inventory pin (exactly 35 buildkitd-named allow
// rules: the 29 pre-P1 authorities plus the P1 memfd write, P2 memfd
// setattr, P3 memfd execute, P4 memfd { read open }, P5 memfd
// execute_no_trans, and P6 memfd map correctives) is owned by
// s15LauncherCgroupViolations and stays there; the scan below proves the
// memfd type itself gained nothing beyond the six reviewed grants.
func runcMemfdPolicyViolations(policy string) []string {
	const (
		memfdType                 = "docker_helper_runc_memfd_t"
		bareDeclaration           = "type " + memfdType + ";"
		transitionPrefix          = "type_transition docker_helper_buildkitd_t tmpfs_t:file " + memfdType + ";"
		canonicalWriteAllow       = "allow docker_helper_buildkitd_t " + memfdType + ":file write;"
		canonicalSetattrAllow     = "allow docker_helper_buildkitd_t " + memfdType + ":file setattr;"
		canonicalExecuteAllow     = "allow docker_helper_buildkitd_t " + memfdType + ":file execute;"
		canonicalExecNoTransAllow = "allow docker_helper_buildkitd_t " + memfdType + ":file execute_no_trans;"
		canonicalReadOpenAllow    = "allow docker_helper_buildkitd_t " + memfdType + ":file { read open };"
		canonicalMapAllow         = "allow docker_helper_buildkitd_t " + memfdType + ":file map;"
	)
	var violations []string
	declarations := 0
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if trimmed == bareDeclaration {
			declarations++
			continue
		}
		if strings.HasPrefix(trimmed, "type "+memfdType+",") || strings.HasPrefix(trimmed, "typeattribute "+memfdType) {
			violations = append(violations, fmt.Sprintf("the memfd object type must stay attribute-free (authority only through reviewed allows): %s", trimmed))
		}
		if strings.Contains(trimmed, " "+memfdType+",") || strings.Contains(trimmed, ", "+memfdType+",") || strings.Contains(trimmed, ", "+memfdType+";") {
			violations = append(violations, fmt.Sprintf("no attribute list may admit the memfd object type: %s", trimmed))
		}
	}
	if declarations != 1 {
		violations = append(violations, fmt.Sprintf("the memfd object type must be declared EXACTLY once in the bare form %q, found %d", bareDeclaration, declarations))
	}
	_, transitions := parseSELinuxRules(policy)
	memfdTransitions := 0
	for _, tr := range transitions {
		if tr.dest != memfdType {
			continue
		}
		memfdTransitions++
		if tr.source != "docker_helper_buildkitd_t" || tr.entry != "tmpfs_t" || tr.class != "file" {
			violations = append(violations, fmt.Sprintf("the only transition into the memfd type is the canonical pointed triple (buildkitd_t -> tmpfs_t:file), got: type_transition %s %s:%s %s", tr.source, tr.entry, tr.class, tr.dest))
		}
	}
	if memfdTransitions != 1 {
		violations = append(violations, fmt.Sprintf("exactly ONE type_transition may name the memfd object type, found %d", memfdTransitions))
	}
	allows, _ := parseSELinuxRules(policy)
	memfdAllows := 0
	for _, rule := range allows {
		if rule.source != memfdType && rule.target != memfdType {
			continue
		}
		memfdAllows++
		if rule.source != "docker_helper_buildkitd_t" || rule.target != memfdType || rule.class != "file" {
			violations = append(violations, fmt.Sprintf("the P6 memfd corrective set is the ONLY allow shape on the type (buildkitd_t -> memfd_t:file), got: allow %s %s:%s", rule.source, rule.target, rule.class))
		}
	}
	if memfdAllows != 6 {
		violations = append(violations, fmt.Sprintf("exactly SIX allow rules may name the memfd object type (the P1/P2/P3/P5/P6 single-permission correctives plus the P4 atomic { read open } corrective), found %d", memfdAllows))
	}
	if n := strings.Count(policy, canonicalWriteAllow); n != 1 {
		violations = append(violations, fmt.Sprintf("the canonical P1 write spelling must exist EXACTLY once verbatim: %q, found %d", canonicalWriteAllow, n))
	}
	if n := strings.Count(policy, canonicalSetattrAllow); n != 1 {
		violations = append(violations, fmt.Sprintf("the canonical P2 setattr spelling must exist EXACTLY once verbatim: %q, found %d", canonicalSetattrAllow, n))
	}
	if n := strings.Count(policy, canonicalExecuteAllow); n != 1 {
		violations = append(violations, fmt.Sprintf("the canonical P3 execute spelling must exist EXACTLY once verbatim: %q, found %d", canonicalExecuteAllow, n))
	}
	if n := strings.Count(policy, canonicalExecNoTransAllow); n != 1 {
		violations = append(violations, fmt.Sprintf("the canonical P5 execute_no_trans spelling must exist EXACTLY once verbatim: %q, found %d", canonicalExecNoTransAllow, n))
	}
	if n := strings.Count(policy, canonicalReadOpenAllow); n != 1 {
		violations = append(violations, fmt.Sprintf("the canonical P4 { read open } spelling must exist EXACTLY once verbatim: %q, found %d", canonicalReadOpenAllow, n))
	}
	if n := strings.Count(policy, canonicalMapAllow); n != 1 {
		violations = append(violations, fmt.Sprintf("the canonical P6 map spelling must exist EXACTLY once verbatim: %q, found %d", canonicalMapAllow, n))
	}
	if n := strings.Count(policy, transitionPrefix); n != 1 {
		violations = append(violations, fmt.Sprintf("the canonical transition spelling must exist EXACTLY once verbatim: %q, found %d", transitionPrefix, n))
	}
	return violations
}

// TestSELinuxPolicyRuncMemfdTypeAuthority pins the R7 B′ P0 + P1 + P2 +
// P3 + P4 + P5 + P6 policy shape: the new memfd object type exists exactly
// once without attributes, the single pointed type_transition routes
// buildkitd_t-created tmpfs file objects to it, and the five
// single-permission correctives (write/setattr/execute/execute_no_trans/
// map) plus the P4 atomic { read open } grant are the ONLY allow authority
// on the type — each exactly once in its canonical spelling, with every
// other permission — including entrypoint — staying denied. Negative
// mutations prove every tripwire: a missing transition (the pre-P0
// regression) or missing/extra write, setattr, execute, execute_no_trans,
// map, or { read open } allow, a duplicate transition or duplicate allow, a
// wrong source, a wrong entry type, a wrong class, the non-canonical
// merged single-rule forms (including the widened { read open execute } and
// { read open map } and the retired { execute execute_no_trans }), split
// read/open rules, an attribute-carrying declaration, a typeattribute
// statement, a direct non-granted allow in either direction for every
// forbidden permission (append getattr ioctl create unlink entrypoint) —
// as a rider on any of the six correctives, as a direct source allow, and
// as a direct target allow — and an attribute-targeted allow paired with
// the attribute membership it would exploit.
func TestSELinuxPolicyRuncMemfdTypeAuthority(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	if violations := runcMemfdPolicyViolations(policy); len(violations) > 0 {
		for _, v := range violations {
			t.Errorf("R7 B′ P0/P1/P2/P3/P4/P5 memfd-type invariant violated: %s", v)
		}
	}
	const (
		memfdType                 = "docker_helper_runc_memfd_t"
		canonicalDeclaration      = "type " + memfdType + ";"
		canonicalTransition       = "type_transition docker_helper_buildkitd_t tmpfs_t:file " + memfdType + ";"
		canonicalWriteAllow       = "allow docker_helper_buildkitd_t " + memfdType + ":file write;"
		canonicalSetattrAllow     = "allow docker_helper_buildkitd_t " + memfdType + ":file setattr;"
		canonicalExecuteAllow     = "allow docker_helper_buildkitd_t " + memfdType + ":file execute;"
		canonicalExecNoTransAllow = "allow docker_helper_buildkitd_t " + memfdType + ":file execute_no_trans;"
		canonicalReadOpenAllow    = "allow docker_helper_buildkitd_t " + memfdType + ":file { read open };"
		canonicalMapAllow         = "allow docker_helper_buildkitd_t " + memfdType + ":file map;"
	)
	mutations := []struct {
		name   string
		mutate func(string) string
	}{
		{"transition removed (the pre-P0 tmpfs_t:file write regression)", func(p string) string {
			return strings.Replace(p, canonicalTransition+"\n", "", 1)
		}},
		{"transition duplicated", func(p string) string {
			return p + "\n" + canonicalTransition
		}},
		{"wrong source (rootlesskit child instead of the buildkitd)", func(p string) string {
			return strings.Replace(p, canonicalTransition, "type_transition docker_helper_rootlesskit_t tmpfs_t:file "+memfdType+";", 1)
		}},
		{"wrong entry type (builder state tree instead of tmpfs)", func(p string) string {
			return strings.Replace(p, canonicalTransition, "type_transition docker_helper_buildkitd_t docker_helper_builder_state_t:file "+memfdType+";", 1)
		}},
		{"wrong class (dir instead of file)", func(p string) string {
			return strings.Replace(p, canonicalTransition, "type_transition docker_helper_buildkitd_t tmpfs_t:dir "+memfdType+";", 1)
		}},
		{"write allow removed (the pre-P1 deny regression)", func(p string) string {
			return strings.Replace(p, canonicalWriteAllow+"\n", "", 1)
		}},
		{"write allow duplicated", func(p string) string {
			return p + "\n" + canonicalWriteAllow
		}},
		{"write allow on a wrong source domain", func(p string) string {
			return strings.Replace(p, canonicalWriteAllow, "allow docker_helper_t "+memfdType+":file write;", 1)
		}},
		{"write allow on a wrong class", func(p string) string {
			return strings.Replace(p, canonicalWriteAllow, "allow docker_helper_buildkitd_t "+memfdType+":dir write;", 1)
		}},
		{"setattr allow removed (the pre-P2 fchmod deny regression)", func(p string) string {
			return strings.Replace(p, canonicalSetattrAllow+"\n", "", 1)
		}},
		{"setattr allow duplicated", func(p string) string {
			return p + "\n" + canonicalSetattrAllow
		}},
		{"setattr allow on a wrong source domain", func(p string) string {
			return strings.Replace(p, canonicalSetattrAllow, "allow docker_helper_t "+memfdType+":file setattr;", 1)
		}},
		{"setattr allow on a wrong class", func(p string) string {
			return strings.Replace(p, canonicalSetattrAllow, "allow docker_helper_buildkitd_t "+memfdType+":dir setattr;", 1)
		}},
		{"execute allow removed (the pre-P3 exec deny regression)", func(p string) string {
			return strings.Replace(p, canonicalExecuteAllow+"\n", "", 1)
		}},
		{"execute allow duplicated", func(p string) string {
			return p + "\n" + canonicalExecuteAllow
		}},
		{"execute allow on a wrong source domain", func(p string) string {
			return strings.Replace(p, canonicalExecuteAllow, "allow docker_helper_t "+memfdType+":file execute;", 1)
		}},
		{"execute allow on a wrong class", func(p string) string {
			return strings.Replace(p, canonicalExecuteAllow, "allow docker_helper_buildkitd_t "+memfdType+":dir execute;", 1)
		}},
		{"read-open allow removed (the pre-P4 exec-open deny regression)", func(p string) string {
			return strings.Replace(p, canonicalReadOpenAllow+"\n", "", 1)
		}},
		{"read-open allow duplicated", func(p string) string {
			return p + "\n" + canonicalReadOpenAllow
		}},
		{"read-open allow on a wrong source domain", func(p string) string {
			return strings.Replace(p, canonicalReadOpenAllow, "allow docker_helper_t "+memfdType+":file { read open };", 1)
		}},
		{"read-open allow on a wrong class", func(p string) string {
			return strings.Replace(p, canonicalReadOpenAllow, "allow docker_helper_buildkitd_t "+memfdType+":dir { read open };", 1)
		}},
		{"execute_no_trans allow removed (the pre-P5 bprm deny regression)", func(p string) string {
			return strings.Replace(p, canonicalExecNoTransAllow+"\n", "", 1)
		}},
		{"execute_no_trans allow duplicated", func(p string) string {
			return p + "\n" + canonicalExecNoTransAllow
		}},
		{"execute_no_trans allow on a wrong source domain", func(p string) string {
			return strings.Replace(p, canonicalExecNoTransAllow, "allow docker_helper_t "+memfdType+":file execute_no_trans;", 1)
		}},
		{"execute_no_trans allow on a wrong class", func(p string) string {
			return strings.Replace(p, canonicalExecNoTransAllow, "allow docker_helper_buildkitd_t "+memfdType+":dir execute_no_trans;", 1)
		}},
		{"map allow removed (the pre-P6 ELF-map deny regression)", func(p string) string {
			return strings.Replace(p, canonicalMapAllow+"\n", "", 1)
		}},
		{"map allow duplicated", func(p string) string {
			return p + "\n" + canonicalMapAllow
		}},
		{"map allow on a wrong source domain", func(p string) string {
			return strings.Replace(p, canonicalMapAllow, "allow docker_helper_t "+memfdType+":file map;", 1)
		}},
		{"map allow on a wrong class", func(p string) string {
			return strings.Replace(p, canonicalMapAllow, "allow docker_helper_buildkitd_t "+memfdType+":dir map;", 1)
		}},
		{"non-canonical merged single-rule form (write setattr in one allow)", func(p string) string {
			return strings.Replace(p, canonicalWriteAllow, "allow docker_helper_buildkitd_t "+memfdType+":file { write setattr };", 1)
		}},
		{"non-canonical retired merged form (execute execute_no_trans in one allow)", func(p string) string {
			return strings.Replace(p, canonicalExecuteAllow, "allow docker_helper_buildkitd_t "+memfdType+":file { execute execute_no_trans };", 1)
		}},
		{"non-canonical widened merged form (read open execute in one allow)", func(p string) string {
			return strings.Replace(p, canonicalReadOpenAllow, "allow docker_helper_buildkitd_t "+memfdType+":file { read open execute };", 1)
		}},
		{"non-canonical widened merged form (read open map in one allow)", func(p string) string {
			return strings.Replace(p, canonicalReadOpenAllow, "allow docker_helper_buildkitd_t "+memfdType+":file { read open map };", 1)
		}},
		{"non-canonical merged single-rule form (map execute_no_trans in one allow)", func(p string) string {
			return strings.Replace(p, canonicalMapAllow, "allow docker_helper_buildkitd_t "+memfdType+":file { map execute_no_trans };", 1)
		}},
		{"non-canonical split single-permission forms (read and open as separate rules)", func(p string) string {
			return strings.Replace(p, canonicalReadOpenAllow, "allow docker_helper_buildkitd_t "+memfdType+":file read;\nallow docker_helper_buildkitd_t "+memfdType+":file open;", 1)
		}},
		{"attribute membership added to the declaration (file_type)", func(p string) string {
			return strings.Replace(p, canonicalDeclaration, "type "+memfdType+", file_type;", 1)
		}},
		{"attribute membership added to the declaration (domain)", func(p string) string {
			return strings.Replace(p, canonicalDeclaration, "type "+memfdType+", domain;", 1)
		}},
		{"standalone typeattribute statement", func(p string) string {
			return p + "\ntypeattribute " + memfdType + " file_type;"
		}},
		{"attribute-targeted allow paired with the membership it exploits", func(p string) string {
			return strings.Replace(p, canonicalDeclaration, "type "+memfdType+", file_type;", 1) + "\nallow docker_helper_buildkitd_t file_type:file { write };"
		}},
	}
	for _, perm := range []string{"append", "getattr", "ioctl", "create", "unlink", "entrypoint"} {
		permName := perm
		mutations = append(mutations,
			struct {
				name   string
				mutate func(string) string
			}{"forbidden rider on the write allow (" + permName + ")", func(p string) string {
				return strings.Replace(p, canonicalWriteAllow, "allow docker_helper_buildkitd_t "+memfdType+":file { write "+permName+" };", 1)
			}},
			struct {
				name   string
				mutate func(string) string
			}{"forbidden rider on the setattr allow (" + permName + ")", func(p string) string {
				return strings.Replace(p, canonicalSetattrAllow, "allow docker_helper_buildkitd_t "+memfdType+":file { setattr "+permName+" };", 1)
			}},
			struct {
				name   string
				mutate func(string) string
			}{"forbidden rider on the execute allow (" + permName + ")", func(p string) string {
				return strings.Replace(p, canonicalExecuteAllow, "allow docker_helper_buildkitd_t "+memfdType+":file { execute "+permName+" };", 1)
			}},
			struct {
				name   string
				mutate func(string) string
			}{"forbidden rider on the execute_no_trans allow (" + permName + ")", func(p string) string {
				return strings.Replace(p, canonicalExecNoTransAllow, "allow docker_helper_buildkitd_t "+memfdType+":file { execute_no_trans "+permName+" };", 1)
			}},
			struct {
				name   string
				mutate func(string) string
			}{"forbidden rider on the read-open allow (" + permName + ")", func(p string) string {
				return strings.Replace(p, canonicalReadOpenAllow, "allow docker_helper_buildkitd_t "+memfdType+":file { read open "+permName+" };", 1)
			}},
			struct {
				name   string
				mutate func(string) string
			}{"forbidden rider on the map allow (" + permName + ")", func(p string) string {
				return strings.Replace(p, canonicalMapAllow, "allow docker_helper_buildkitd_t "+memfdType+":file { map "+permName+" };", 1)
			}},
			struct {
				name   string
				mutate func(string) string
			}{"direct source allow " + permName, func(p string) string {
				return p + "\nallow docker_helper_buildkitd_t " + memfdType + ":file { " + permName + " };"
			}},
			struct {
				name   string
				mutate func(string) string
			}{"direct target allow " + permName, func(p string) string {
				return p + "\nallow docker_helper_t " + memfdType + ":file { " + permName + " };"
			}},
		)
	}
	for _, mut := range mutations {
		if len(runcMemfdPolicyViolations(mut.mutate(policy))) == 0 {
			t.Errorf("mutation %q must trip the R7 B′ P0/P1/P2 memfd-type invariant", mut.name)
		}
	}
}

// TestSELinuxPolicyRuncMemfdCompiledParity compiles the shipped module with
// checkmodule and proves the COMPILED policy — the artifact the kernel
// actually loads — carries exactly the R7 B′ P0 + P1 + P2 + P3 + P4 + P5 +
// P6 memfd shape: the bare type declaration, the single pointed
// typetransition, and the five single-permission corrective allow rules
// plus the atomic { read open } grant, and NOTHING else that names the
// type (every allow rule, direct or attribute-expanded, would surface in
// the compiled CIL, so a source sweep alone cannot hide an effective
// grant). Skipped when checkmodule is unavailable (the plain go test run
// stays independent of the SELinux toolchain).
func TestSELinuxPolicyRuncMemfdCompiledParity(t *testing.T) {
	requirePackagingTool(t, "checkmodule")

	outDir := t.TempDir()
	cil := filepath.Join(outDir, "docker_helper.cil")
	cmd := exec.Command("checkmodule", "-M", "-m", "-C", "-o", cil, "packaging/selinux/docker-helper.te")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("checkmodule -C failed: %v\n%s", err, out)
	}
	compiled, err := os.ReadFile(cil)
	if err != nil {
		t.Fatal(err)
	}
	text := string(compiled)
	// The nine compiled occurrences are the mandatory structural set: the
	// bare type, its implicit object_r roletype binding, the single
	// typetransition, and the six corrective allows. Anything more (a
	// second transition, a seventh allow, an expanded attribute set) names
	// the type again.
	if n := strings.Count(text, "docker_helper_runc_memfd_t"); n != 9 {
		t.Fatalf("compiled policy must name the memfd type exactly nine times (the type, its object_r roletype binding, the single typetransition, and the write/setattr/execute/execute_no_trans/{ read open }/map allows), got %d occurrences", n)
	}
	for _, want := range []string{
		"(type docker_helper_runc_memfd_t)",
		"(roletype object_r docker_helper_runc_memfd_t)",
		"(typetransition docker_helper_buildkitd_t tmpfs_t file docker_helper_runc_memfd_t)",
		"(allow docker_helper_buildkitd_t docker_helper_runc_memfd_t (file (write)))",
		"(allow docker_helper_buildkitd_t docker_helper_runc_memfd_t (file (setattr)))",
		"(allow docker_helper_buildkitd_t docker_helper_runc_memfd_t (file (execute)))",
		"(allow docker_helper_buildkitd_t docker_helper_runc_memfd_t (file (execute_no_trans)))",
		"(allow docker_helper_buildkitd_t docker_helper_runc_memfd_t (file (open read)))",
		"(allow docker_helper_buildkitd_t docker_helper_runc_memfd_t (file (map)))",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("compiled policy must contain: %s", want)
		}
	}
	if strings.Contains(text, "(typeattributeset docker_helper_runc_memfd_t") {
		t.Errorf("compiled policy must carry NO attribute set for the memfd type (authority only through the six reviewed allows)")
	}
	if n := strings.Count(text, "(allow docker_helper_runc_memfd_t "); n != 0 {
		t.Errorf("compiled policy must carry NO allow rule with the memfd type as the subject, got %d", n)
	}
}

// devnodePolicyViolations scans the module text against the R7 P21-B
// device-node placeholder type invariants (the accepted P21-A option E1;
// the diagnostic run 41612846007 evidence) and returns one human-readable
// violation per broken rule, empty when none:
//   - the type docker_helper_devnode_t is declared EXACTLY once, in the
//     bare attribute-free form "type docker_helper_devnode_t;" (no
//     file_type membership: the base policy's attribute rules must never
//     silently apply to the placeholder type in either direction);
//   - EXACTLY SIX filename transitions name the type, each the canonical
//     exact-basename spelling (null, zero, full, random, urandom, tty —
//     the runc v1.4.3 AllowedDevices placeholders the userns flow
//     openat-O_CREATs before binding the host device nodes over them);
//   - no BARE (nameless) transition may name the type (a bare transition
//     would steal the whole unnamed tmpfs file population, including the
//     memfd lazy-labeling route, and recreate the P21-A conflict under a
//     different name);
//   - EXACTLY FOUR allow rules name the type in either direction: the
//     buildkitd_t -> devnode_t:file create singleton (the pathname
//     creation permission alone), the P21-C open-completion pair
//     buildkitd_t -> devnode_t:file { read open } (the MEASURED
//     open-completion check shape of the creating openat — ONE atomic
//     pair, never split, never widened), the P21-D bind-mount target
//     singleton buildkitd_t -> devnode_t:file mounton (the MEASURED
//     destination check of runc's host-device bind — its own rule, never
//     merged with the create singleton or the open-completion pair), and
//     the devnode_t -> tmpfs_t:filesystem associate singleton (the
//     may_create step-4 association pair, subject = the NEW object's SID).
//     Every other permission — write, append, map, execute,
//     execute_no_trans, setattr, getattr, unlink, rename, link, ioctl,
//     lock, entrypoint — stays denied in both directions, and the pair's
//     two permissions are the ONLY content-adjacent authority on the type
//     (every object of the type is a zero-length content-dead placeholder:
//     no subject holds any write-class authority).
func devnodePolicyViolations(policy string) []string {
	const (
		devnodeType               = "docker_helper_devnode_t"
		bareDeclaration           = "type " + devnodeType + ";"
		canonicalCreateAllow      = "allow docker_helper_buildkitd_t " + devnodeType + ":file create;"
		canonicalOpenPairAllow    = "allow docker_helper_buildkitd_t " + devnodeType + ":file { read open };"
		canonicalMountonAllow     = "allow docker_helper_buildkitd_t " + devnodeType + ":file mounton;"
		canonicalAssociateAllow   = "allow " + devnodeType + " tmpfs_t:filesystem associate;"
		canonicalAssociateRider   = "allow " + devnodeType + " tmpfs_t:filesystem { associate mounton };"
		canonicalOpenPairSplit    = "allow docker_helper_buildkitd_t " + devnodeType + ":file { read };"
		canonicalOpenPairRider    = "allow docker_helper_buildkitd_t " + devnodeType + ":file { read open write };"
		canonicalOpenPairMounton  = "allow docker_helper_buildkitd_t " + devnodeType + ":file { read open mounton };"
		canonicalCreateMounton    = "allow docker_helper_buildkitd_t " + devnodeType + ":file { create mounton };"
		canonicalCreateOpenMerged = "allow docker_helper_buildkitd_t " + devnodeType + ":file { create read open };"
	)
	var violations []string
	declarations := 0
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if trimmed == bareDeclaration {
			declarations++
			continue
		}
		if strings.HasPrefix(trimmed, "type "+devnodeType+",") || strings.HasPrefix(trimmed, "typeattribute "+devnodeType) {
			violations = append(violations, fmt.Sprintf("the device-node placeholder type must stay attribute-free (authority only through the three reviewed allows): %s", trimmed))
		}
		if strings.Contains(trimmed, " "+devnodeType+",") || strings.Contains(trimmed, ", "+devnodeType+",") || strings.Contains(trimmed, ", "+devnodeType+";") {
			violations = append(violations, fmt.Sprintf("no attribute list may admit the device-node placeholder type: %s", trimmed))
		}
	}
	if declarations != 1 {
		violations = append(violations, fmt.Sprintf("the device-node placeholder type must be declared EXACTLY once in the bare form %q, found %d", bareDeclaration, declarations))
	}
	basenames := []string{"null", "zero", "full", "random", "urandom", "tty"}
	for _, name := range basenames {
		spelling := "type_transition docker_helper_buildkitd_t tmpfs_t:file " + devnodeType + " \"" + name + "\";"
		if n := strings.Count(policy, spelling); n != 1 {
			violations = append(violations, fmt.Sprintf("the exact-basename filename transition for %q must exist EXACTLY once verbatim: %q, found %d", name, spelling, n))
		}
	}
	_, transitions := parseSELinuxRules(policy)
	devnodeTransitions := 0
	for _, tr := range transitions {
		if tr.dest != devnodeType {
			continue
		}
		devnodeTransitions++
		if tr.source != "docker_helper_buildkitd_t" || tr.entry != "tmpfs_t" || tr.class != "file" {
			violations = append(violations, fmt.Sprintf("the only transitions into the device-node placeholder type are the canonical filename transitions (buildkitd_t -> tmpfs_t:file), got: type_transition %s %s:%s %s", tr.source, tr.entry, tr.class, tr.dest))
		}
	}
	if devnodeTransitions != len(basenames) {
		violations = append(violations, fmt.Sprintf("exactly SIX type_transition rules may name the device-node placeholder type (the six exact basenames), found %d", devnodeTransitions))
	}
	allows, _ := parseSELinuxRules(policy)
	devnodeAllows := 0
	for _, rule := range allows {
		if rule.source != devnodeType && rule.target != devnodeType {
			continue
		}
		devnodeAllows++
		if rule.source == "docker_helper_buildkitd_t" && rule.target == devnodeType && rule.class == "file" {
			continue
		}
		if rule.source == devnodeType && rule.target == "tmpfs_t" && rule.class == "filesystem" {
			continue
		}
		violations = append(violations, fmt.Sprintf("the P21-B/P21-C authority set is the ONLY allow shape on the device-node placeholder type (create toward it, the { read open } open-completion pair toward it, associate from it), got: allow %s %s:%s", rule.source, rule.target, rule.class))
	}
	if devnodeAllows != 4 {
		violations = append(violations, fmt.Sprintf("exactly FOUR allow rules may name the device-node placeholder type (the create singleton, the P21-C { read open } open-completion pair, the P21-D bind-mount mounton singleton, and the associate singleton), found %d", devnodeAllows))
	}
	if n := strings.Count(policy, canonicalCreateAllow); n != 1 {
		violations = append(violations, fmt.Sprintf("the canonical create spelling must exist EXACTLY once verbatim: %q, found %d", canonicalCreateAllow, n))
	}
	if n := strings.Count(policy, canonicalOpenPairAllow); n != 1 {
		violations = append(violations, fmt.Sprintf("the canonical P21-C open-completion pair spelling must exist EXACTLY once verbatim: %q, found %d", canonicalOpenPairAllow, n))
	}
	if n := strings.Count(policy, canonicalMountonAllow); n != 1 {
		violations = append(violations, fmt.Sprintf("the canonical P21-D bind-mount mounton spelling must exist EXACTLY once verbatim: %q, found %d", canonicalMountonAllow, n))
	}
	if strings.Count(policy, canonicalOpenPairSplit) != 0 {
		violations = append(violations, "the open-completion pair must never be split into single-permission rules (one kernel check, ONE atomic pair): "+canonicalOpenPairSplit)
	}
	if strings.Count(policy, canonicalOpenPairRider) != 0 {
		violations = append(violations, "the open-completion pair must never carry a write-class rider (the placeholder stays content-dead): "+canonicalOpenPairRider)
	}
	if strings.Count(policy, canonicalOpenPairMounton) != 0 {
		violations = append(violations, "the open-completion pair must never carry a mounton rider (the bind mount is its OWN P21-D rule, never a widening of the pair): "+canonicalOpenPairMounton)
	}
	if strings.Count(policy, canonicalCreateMounton) != 0 {
		violations = append(violations, "the create singleton must never carry a mounton rider (ONE new rule, never a widening of the create singleton): "+canonicalCreateMounton)
	}
	if strings.Count(policy, canonicalCreateOpenMerged) != 0 {
		violations = append(violations, "the create singleton must never be merged with the open-completion pair (ONE new rule, never a widening of the create singleton): "+canonicalCreateOpenMerged)
	}
	if n := strings.Count(policy, canonicalAssociateAllow); n != 1 {
		violations = append(violations, fmt.Sprintf("the canonical associate spelling must exist EXACTLY once verbatim: %q, found %d", canonicalAssociateAllow, n))
	}
	if strings.Count(policy, canonicalAssociateRider) != 0 {
		violations = append(violations, "the associate singleton must never carry a mounton rider (the bind mount is its own future evidenced rung)")
	}
	return violations
}

// TestSELinuxPolicyDevnodeTypeAuthority pins the R7 P21-B device-node
// placeholder type shape (the accepted P21-A option E1) plus the P21-C
// open-completion rung: the bare attribute-free type, exactly six
// exact-basename filename transitions, the create singleton, the
// P21-C { read open } open-completion pair (ONE atomic rule — never
// split, never widened, never merged into the create singleton), and the
// associate singleton — with every other permission and every other
// route staying denied. Negative mutations prove every tripwire: a
// seventh filename transition, a renamed basename, a bare (nameless)
// transition stealing the unnamed population, a rider on the create
// allow for every permission (read/open included — the pair is its OWN
// rule), a widened or split open-completion pair, a pair merged into the
// create singleton, a removed pair, a rider on the associate singleton,
// an attribute-carrying declaration, a typeattribute statement, and a
// direct non-granted allow in either direction.
func TestSELinuxPolicyDevnodeTypeAuthority(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	if violations := devnodePolicyViolations(policy); len(violations) > 0 {
		for _, v := range violations {
			t.Errorf("R7 P21-B/P21-C devnode-type invariant violated: %s", v)
		}
	}
	const devnodeType = "docker_helper_devnode_t"
	canonicalCreate := "allow docker_helper_buildkitd_t " + devnodeType + ":file create;"
	canonicalOpenPair := "allow docker_helper_buildkitd_t " + devnodeType + ":file { read open };"
	canonicalMounton := "allow docker_helper_buildkitd_t " + devnodeType + ":file mounton;"
	canonicalAssociate := "allow " + devnodeType + " tmpfs_t:filesystem associate;"
	canonicalNull := "type_transition docker_helper_buildkitd_t tmpfs_t:file " + devnodeType + " \"null\";"
	canonicalTTY := "type_transition docker_helper_buildkitd_t tmpfs_t:file " + devnodeType + " \"tty\";"
	mutations := []struct {
		name   string
		mutate func(string) string
	}{
		{"seventh filename transition (stdin)", func(p string) string {
			return p + "\ntype_transition docker_helper_buildkitd_t tmpfs_t:file " + devnodeType + " \"stdin\";"
		}},
		{"renamed basename (null -> zero)", func(p string) string {
			return strings.Replace(p, canonicalNull, "type_transition docker_helper_buildkitd_t tmpfs_t:file "+devnodeType+" \"zero\";", 1)
		}},
		{"missing tty transition", func(p string) string {
			return strings.Replace(p, canonicalTTY+"\n", "", 1)
		}},
		{"bare nameless transition to the devnode type", func(p string) string {
			return p + "\ntype_transition docker_helper_buildkitd_t tmpfs_t:file " + devnodeType + ";"
		}},
		{"attribute-carrying declaration", func(p string) string {
			return strings.Replace(p, "type "+devnodeType+";", "type "+devnodeType+", file_type;", 1)
		}},
		{"standalone typeattribute statement", func(p string) string {
			return p + "\ntypeattribute " + devnodeType + " file_type;"
		}},
		{"open-completion pair widened with write", func(p string) string {
			return strings.Replace(p, canonicalOpenPair, "allow docker_helper_buildkitd_t "+devnodeType+":file { read open write };", 1)
		}},
		{"open-completion pair split to read-only", func(p string) string {
			return strings.Replace(p, canonicalOpenPair, "allow docker_helper_buildkitd_t "+devnodeType+":file read;", 1)
		}},
		{"open-completion pair removed", func(p string) string {
			return strings.Replace(p, canonicalOpenPair+"\n", "", 1)
		}},
		{"open-completion pair merged into the create singleton", func(p string) string {
			return strings.Replace(p, canonicalCreate, "allow docker_helper_buildkitd_t "+devnodeType+":file { create read open };", 1)
		}},
		{"P21-D mounton merged into the open-completion pair", func(p string) string {
			return strings.Replace(p, canonicalOpenPair, "allow docker_helper_buildkitd_t "+devnodeType+":file { read open mounton };", 1)
		}},
		{"P21-D mounton merged into the create singleton", func(p string) string {
			return strings.Replace(p, canonicalCreate, "allow docker_helper_buildkitd_t "+devnodeType+":file { create mounton };", 1)
		}},
		{"P21-D mounton singleton removed", func(p string) string {
			return strings.Replace(p, "allow docker_helper_buildkitd_t "+devnodeType+":file mounton;\n", "", 1)
		}},
		{"duplicated P21-D mounton singleton", func(p string) string {
			return strings.Replace(p, canonicalMounton, canonicalMounton+"\n"+canonicalMounton, 1)
		}},
	}
	for _, perm := range []string{"write", "append", "read", "open", "map", "execute", "execute_no_trans", "setattr", "getattr", "unlink", "rename", "link", "ioctl", "lock", "entrypoint", "mounton"} {
		permName := perm
		mutations = append(mutations,
			struct {
				name   string
				mutate func(string) string
			}{"forbidden rider on the create allow (" + permName + ")", func(p string) string {
				return strings.Replace(p, canonicalCreate, "allow docker_helper_buildkitd_t "+devnodeType+":file { create "+permName+" };", 1)
			}},
			struct {
				name   string
				mutate func(string) string
			}{"forbidden rider on the associate allow (" + permName + ")", func(p string) string {
				return strings.Replace(p, canonicalAssociate, "allow "+devnodeType+" tmpfs_t:filesystem { associate "+permName+" };", 1)
			}},
			struct {
				name   string
				mutate func(string) string
			}{"direct source allow " + permName, func(p string) string {
				return p + "\nallow " + devnodeType + " tmpfs_t:file { " + permName + " };"
			}},
			struct {
				name   string
				mutate func(string) string
			}{"direct target allow " + permName, func(p string) string {
				return p + "\nallow docker_helper_t " + devnodeType + ":file { " + permName + " };"
			}},
		)
	}
	for _, mut := range mutations {
		if len(devnodePolicyViolations(mut.mutate(policy))) == 0 {
			t.Errorf("mutation %q must trip the R7 P21-B devnode-type invariant", mut.name)
		}
	}
}

// TestSELinuxPolicyDevnodeCompiledParity compiles the shipped module with
// checkmodule and proves the COMPILED policy carries exactly the R7 P21-B
// device-node placeholder shape plus the P21-C open-completion rung and
// the P21-D bind-mount mounton rung: the bare type declaration, its
// object_r roletype binding, the six named typetransitions, the create
// singleton, the P21-C { read open } open-completion pair, the P21-D
// mounton singleton, and the associate singleton — twelve occurrences of
// the type name, nothing more (every allow, direct or attribute-expanded,
// would surface in the compiled CIL). Skipped when checkmodule is
// unavailable.
func TestSELinuxPolicyDevnodeCompiledParity(t *testing.T) {
	requirePackagingTool(t, "checkmodule")

	outDir := t.TempDir()
	cil := filepath.Join(outDir, "docker_helper.cil")
	cmd := exec.Command("checkmodule", "-M", "-m", "-C", "-o", cil, "packaging/selinux/docker-helper.te")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("checkmodule -C failed: %v\n%s", err, out)
	}
	compiled, err := os.ReadFile(cil)
	if err != nil {
		t.Fatal(err)
	}
	text := string(compiled)
	if n := strings.Count(text, "docker_helper_devnode_t"); n != 12 {
		t.Fatalf("compiled policy must name the device-node placeholder type exactly twelve times (the type, its object_r roletype binding, the six filename typetransitions, the create allow, the P21-C open-completion pair allow, the P21-D mounton allow, and the associate allow), got %d occurrences", n)
	}
	for _, want := range []string{
		"(type docker_helper_devnode_t)",
		"(roletype object_r docker_helper_devnode_t)",
		"(allow docker_helper_buildkitd_t docker_helper_devnode_t (file (create)))",
		"(allow docker_helper_buildkitd_t docker_helper_devnode_t (file (open read)))",
		"(allow docker_helper_buildkitd_t docker_helper_devnode_t (file (mounton)))",
		"(allow docker_helper_devnode_t tmpfs_t (filesystem (associate)))",
		"(typetransition docker_helper_buildkitd_t tmpfs_t file \"null\" docker_helper_devnode_t)",
		"(typetransition docker_helper_buildkitd_t tmpfs_t file \"zero\" docker_helper_devnode_t)",
		"(typetransition docker_helper_buildkitd_t tmpfs_t file \"full\" docker_helper_devnode_t)",
		"(typetransition docker_helper_buildkitd_t tmpfs_t file \"random\" docker_helper_devnode_t)",
		"(typetransition docker_helper_buildkitd_t tmpfs_t file \"urandom\" docker_helper_devnode_t)",
		"(typetransition docker_helper_buildkitd_t tmpfs_t file \"tty\" docker_helper_devnode_t)",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("compiled policy must contain: %s", want)
		}
	}
	if strings.Contains(text, "(typeattributeset docker_helper_devnode_t") {
		t.Errorf("compiled policy must carry NO attribute set for the device-node placeholder type (authority only through the two reviewed allows)")
	}
	if n := strings.Count(text, "(allow docker_helper_devnode_t "); n != 1 {
		t.Errorf("compiled policy must carry EXACTLY ONE allow rule with the device-node placeholder type as the subject (the associate singleton), got %d", n)
	}
}

// devprepPolicyViolations pins the R7 P21-E-R3-P1 trusted dev-prep
// authority shape (the accepted R3-P0 daemon matrix, the R3-P0-C1 corrected
// consumer matrix, and the R3-P0-E1 loaded-policy evidence):
//   - exactly ONE attribute-free `type docker_helper_devprep_t;` declaration
//     (no file_type membership, no typeattribute statement, no attribute
//     list mention — the live-proven devnode precedent: attribute-free
//     types get NO base associate by default, so the explicit singleton
//     row is the only associate authority);
//   - exactly EIGHT allow rules touching the type, each in its canonical
//     reviewed spelling: the daemon preparation triple (dir manage+relabel,
//     chr_file { create getattr setattr unlink }, lnk_file { create
//     getattr read unlink }), the associate singleton, and the wrapper
//     metadata-inspection rows (dir { search getattr }, chr_file getattr,
//     lnk_file getattr), plus the R4-P3-P6-M3 wrapper destination dir
//     mounton singleton (the real-runc devpts-newinstance overmount rung,
//     M2 audit 1794575580.301:1231);
//   - the two daemon state-tree singletons (setattr, relabelfrom) in their
//     exact separate bare forms (never merged, never riding the standing
//     state row);
//   - the capability mknod require declaration and the bare self:capability
//     mknod allow, exactly once each;
//   - the chr_file require declaration carries exactly setattr and unlink
//     beyond the standing set;
//   - every other route denied: no mounton on the type in any class, no
//     workload device content (chr_file open/read/write/ioctl/append),
//     no builder-side lnk_file read, no chr_file read for the wrapper, no
//     fs_t mount, no type_transition into the type, no merged/rider forms.
func devprepPolicyViolations(policy string) []string {
	const (
		devprepType            = "docker_helper_devprep_t"
		bareDeclaration        = "type " + devprepType + ";"
		daemonDirAllow         = "allow docker_helper_t " + devprepType + ":dir { getattr search read open write add_name remove_name create rmdir setattr relabelfrom relabelto };"
		daemonChrAllow         = "allow docker_helper_t " + devprepType + ":chr_file { create getattr setattr unlink };"
		daemonLnkAllow         = "allow docker_helper_t " + devprepType + ":lnk_file { create getattr read unlink };"
		daemonStateSetattr     = "allow docker_helper_t docker_helper_state_t:dir setattr;"
		daemonStateRelabelfrom = "allow docker_helper_t docker_helper_state_t:dir relabelfrom;"
		capabilityMknod        = "allow docker_helper_t self:capability mknod;"
		associateAllow         = "allow " + devprepType + " fs_t:filesystem associate;"
		wrapperStateSearch     = "allow docker_helper_buildkitd_t docker_helper_state_t:dir search;"
		wrapperDirAllow        = "allow docker_helper_buildkitd_t " + devprepType + ":dir { search getattr };"
		wrapperChrAllow        = "allow docker_helper_buildkitd_t " + devprepType + ":chr_file getattr;"
		wrapperLnkAllow        = "allow docker_helper_buildkitd_t " + devprepType + ":lnk_file getattr;"
		wrapperDirMounton      = "allow docker_helper_buildkitd_t " + devprepType + ":dir mounton;"
	)
	var violations []string
	declarations := 0
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if trimmed == bareDeclaration {
			declarations++
			continue
		}
		if strings.HasPrefix(trimmed, "type "+devprepType+",") || strings.HasPrefix(trimmed, "typeattribute "+devprepType) {
			violations = append(violations, fmt.Sprintf("the dev-prep type must stay attribute-free (the associate singleton is the ONLY associate authority; the attribute-free design is the live-proven devnode precedent): %s", trimmed))
		}
		if strings.Contains(trimmed, " "+devprepType+",") || strings.Contains(trimmed, ", "+devprepType+",") || strings.Contains(trimmed, ", "+devprepType+";") {
			violations = append(violations, fmt.Sprintf("no attribute list may admit the dev-prep type: %s", trimmed))
		}
	}
	if declarations != 1 {
		violations = append(violations, fmt.Sprintf("the dev-prep type must be declared EXACTLY once in the bare form %q, found %d", bareDeclaration, declarations))
	}
	for _, want := range []string{
		daemonDirAllow, daemonChrAllow, daemonLnkAllow,
		daemonStateSetattr, daemonStateRelabelfrom,
		capabilityMknod, associateAllow,
		wrapperStateSearch, wrapperDirAllow, wrapperChrAllow, wrapperLnkAllow,
		wrapperDirMounton,
	} {
		if n := strings.Count(policy, want); n != 1 {
			violations = append(violations, fmt.Sprintf("the canonical dev-prep spelling must exist EXACTLY once verbatim: %q, found %d", want, n))
		}
	}
	allows, transitions := parseSELinuxRules(policy)
	devprepAllows := 0
	for _, rule := range allows {
		if !strings.Contains(rule.source, devprepType) && !strings.Contains(rule.target, devprepType) {
			continue
		}
		devprepAllows++
		if rule.source == "docker_helper_t" && strings.Contains(rule.target, devprepType) {
			continue
		}
		if rule.source == devprepType && rule.target == "fs_t" && rule.class == "filesystem" {
			continue
		}
		if rule.source == "docker_helper_buildkitd_t" && strings.Contains(rule.target, devprepType) {
			continue
		}
		violations = append(violations, fmt.Sprintf("the reviewed dev-prep authority set is the ONLY allow shape touching the type, got: allow %s %s:%s", rule.source, rule.target, rule.class))
	}
	if devprepAllows != 8 {
		violations = append(violations, fmt.Sprintf("exactly EIGHT allow rules may touch the dev-prep type (the daemon preparation triple, the associate singleton, the three wrapper inspection rows, and the R4-P3-P6-M3 wrapper destination dir mounton singleton), found %d", devprepAllows))
	}
	// The state-tree singletons stay bare and separate: the standing state
	// row (te:299's manage set) is never widened, and the two new perms
	// never merge with each other or with any other rule.
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || !strings.HasPrefix(trimmed, "allow docker_helper_t docker_helper_state_t:dir") {
			continue
		}
		switch trimmed {
		case "allow docker_helper_t docker_helper_state_t:dir { getattr search read open write add_name remove_name create rmdir };",
			daemonStateSetattr, daemonStateRelabelfrom:
		default:
			violations = append(violations, fmt.Sprintf("the daemon's state_t:dir surface stays exactly the standing manage row plus the TWO bare R3-P1 singletons (never merged, never widened): %s", trimmed))
		}
	}
	if n := strings.Count(policy, "class capability {"); n != 1 || !strings.Contains(policy, "class capability { dac_read_search dac_override sys_admin fowner setuid setgid mknod };") {
		violations = append(violations, "the capability require declaration must be exactly the standing set plus mknod, exactly once")
	}
	// The capability allow surface stays exactly the four standing forms:
	// the merged three-perm row, the fowner singleton, the setuid
	// singleton, and the R3-P1 bare mknod singleton — a merged mknod
	// rider on any standing row is a widening, never reviewed.
	capabilityAllows := map[string]int{}
	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || !strings.HasPrefix(trimmed, "allow docker_helper_t self:capability") {
			continue
		}
		capabilityAllows[trimmed]++
	}
	for _, want := range []string{
		"allow docker_helper_t self:capability { dac_read_search dac_override sys_admin };",
		"allow docker_helper_t self:capability fowner;",
		"allow docker_helper_t self:capability setuid;",
		capabilityMknod,
	} {
		if capabilityAllows[want] != 1 {
			violations = append(violations, fmt.Sprintf("the daemon's capability allow surface must be exactly the four standing forms (the merged three-perm row, fowner, setuid, and the bare R3-P1 mknod singleton — a merged mknod rider is an unreviewed widening): %q, found %d", want, capabilityAllows[want]))
		}
	}
	if n := strings.Count(policy, "class chr_file {"); n != 1 || !strings.Contains(policy, "class chr_file { append create getattr ioctl read watch open write setattr unlink };") {
		violations = append(violations, "the chr_file require declaration must be exactly the standing set plus setattr and unlink, exactly once")
	}
	if len(transitions) != 0 {
		for _, tr := range transitions {
			if strings.Contains(tr.dest, devprepType) || strings.Contains(tr.source, devprepType) {
				violations = append(violations, fmt.Sprintf("NO type_transition may involve the dev-prep type (the labeling path is inheritance + the direct xattr; the .fc row matters only to restorecon): type_transition %s %s:%s %s", tr.source, tr.entry, tr.class, tr.dest))
			}
		}
	}
	return violations
}

// TestSELinuxPolicyDevprepAuthority pins the R7 P21-E-R3-P1 trusted
// dev-prep authority shape with negative mutations: every reviewed grant
// removed, duplicated, merged, widened, or ridden must trip; every
// forbidden surface (mounton in any class, workload device content,
// builder-side symlink read, fs_t mount, attribute membership, type
// transitions) must trip when added.
func TestSELinuxPolicyDevprepAuthority(t *testing.T) {
	policy := readSELinuxPolicyFile(t, "packaging/selinux/docker-helper.te")
	if violations := devprepPolicyViolations(policy); len(violations) > 0 {
		for _, v := range violations {
			t.Errorf("R7 P21-E-R3-P1 dev-prep invariant violated: %s", v)
		}
	}
	const (
		devprepType    = "docker_helper_devprep_t"
		daemonDirAllow = "allow docker_helper_t " + devprepType + ":dir { getattr search read open write add_name remove_name create rmdir setattr relabelfrom relabelto };"
		associateAllow = "allow " + devprepType + " fs_t:filesystem associate;"
		wrapperDirName = "search getattr"
	)
	mutations := []struct {
		name   string
		mutate func(string) string
	}{
		{"attribute-carrying declaration", func(p string) string {
			return strings.Replace(p, "type "+devprepType+";", "type "+devprepType+", file_type;", 1)
		}},
		{"standalone typeattribute statement", func(p string) string {
			return p + "\ntypeattribute " + devprepType + " file_type;"
		}},
		{"daemon dir manage allow removed", func(p string) string {
			return strings.Replace(p, daemonDirAllow+"\n", "", 1)
		}},
		{"daemon dir manage allow duplicated", func(p string) string {
			return strings.Replace(p, daemonDirAllow, daemonDirAllow+"\n"+daemonDirAllow, 1)
		}},
		{"associate singleton removed", func(p string) string {
			return strings.Replace(p, associateAllow+"\n", "", 1)
		}},
		{"state setattr merged into the standing state row", func(p string) string {
			return strings.Replace(p, "allow docker_helper_t docker_helper_state_t:dir { getattr search read open write add_name remove_name create rmdir };", "allow docker_helper_t docker_helper_state_t:dir { getattr search read open write add_name remove_name create rmdir setattr };", 1)
		}},
		{"state setattr and relabelfrom merged into one rule", func(p string) string {
			return strings.Replace(p, "allow docker_helper_t docker_helper_state_t:dir setattr;\nallow docker_helper_t docker_helper_state_t:dir relabelfrom;", "allow docker_helper_t docker_helper_state_t:dir { setattr relabelfrom };", 1)
		}},
		{"capability mknod merged into the standing capability row", func(p string) string {
			return strings.Replace(p, "allow docker_helper_t self:capability { dac_read_search dac_override sys_admin };", "allow docker_helper_t self:capability { dac_read_search dac_override sys_admin mknod };", 1)
		}},
		{"capability mknod removed", func(p string) string {
			return strings.Replace(p, "allow docker_helper_t self:capability mknod;\n", "", 1)
		}},
		{"daemon dir manage widened with mounton", func(p string) string {
			return strings.Replace(p, daemonDirAllow, "allow docker_helper_t "+devprepType+":dir { getattr search read open write add_name remove_name create rmdir setattr relabelfrom relabelto mounton };", 1)
		}},
		{"wrapper dir inspection widened with mounton", func(p string) string {
			return strings.Replace(p, "allow docker_helper_buildkitd_t "+devprepType+":dir { search getattr };", "allow docker_helper_buildkitd_t "+devprepType+":dir { search getattr mounton };", 1)
		}},
		{"wrapper chr inspection widened with read", func(p string) string {
			return strings.Replace(p, "allow docker_helper_buildkitd_t "+devprepType+":chr_file getattr;", "allow docker_helper_buildkitd_t "+devprepType+":chr_file { getattr read };", 1)
		}},
		{"wrapper lnk inspection widened with read (readlink)", func(p string) string {
			return strings.Replace(p, "allow docker_helper_buildkitd_t "+devprepType+":lnk_file getattr;", "allow docker_helper_buildkitd_t "+devprepType+":lnk_file { getattr read };", 1)
		}},
		{"workload device content surface added", func(p string) string {
			return p + "\nallow docker_helper_buildkitd_t " + devprepType + ":chr_file { open read write };"
		}},
		{"workload ptmx dereference surface added", func(p string) string {
			return p + "\nallow docker_helper_buildkitd_t " + devprepType + ":lnk_file read;"
		}},
		{"duplicate devprep dir mounton row rides the reviewed singleton", func(p string) string {
			return p + "\nallow docker_helper_buildkitd_t " + devprepType + ":dir mounton;"
		}},
		{"fs_t filesystem mount surface added", func(p string) string {
			return p + "\nallow docker_helper_devprep_t fs_t:filesystem mount;"
		}},
		{"daemon chr allow widened with open", func(p string) string {
			return strings.Replace(p, "allow docker_helper_t "+devprepType+":chr_file { create getattr setattr unlink };", "allow docker_helper_t "+devprepType+":chr_file { create getattr setattr unlink open };", 1)
		}},
		{"daemon lnk allow widened with write", func(p string) string {
			return strings.Replace(p, "allow docker_helper_t "+devprepType+":lnk_file { create getattr read unlink };", "allow docker_helper_t "+devprepType+":lnk_file { create getattr read unlink write };", 1)
		}},
		{"filename transition into the devprep type added", func(p string) string {
			return p + "\ntype_transition docker_helper_t docker_helper_state_t:dir " + devprepType + ";"
		}},
	}
	for _, mut := range mutations {
		if len(devprepPolicyViolations(mut.mutate(policy))) == 0 {
			t.Errorf("mutation %q must trip the R7 P21-E-R3-P1 dev-prep invariant", mut.name)
		}
	}
	_ = wrapperDirName
}

// TestSELinuxPolicyDevprepCompiledParity compiles the shipped module with
// checkmodule and proves the COMPILED policy carries exactly the reviewed
// dev-prep authority: the bare type declaration, its object_r roletype
// binding, the seven allows in the reviewed permission sets, the state
// singletons, and the capability mknod bit — nine occurrences of the type
// name, nothing more (every allow, direct or attribute-expanded, would
// surface in the compiled CIL). Skipped when checkmodule is unavailable.
func TestSELinuxPolicyDevprepCompiledParity(t *testing.T) {
	requirePackagingTool(t, "checkmodule")

	outDir := t.TempDir()
	cil := filepath.Join(outDir, "docker_helper.cil")
	cmd := exec.Command("checkmodule", "-M", "-m", "-C", "-o", cil, "packaging/selinux/docker-helper.te")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("checkmodule -C failed: %v\n%s", err, out)
	}
	compiled, err := os.ReadFile(cil)
	if err != nil {
		t.Fatal(err)
	}
	text := string(compiled)
	if n := strings.Count(text, "docker_helper_devprep_t"); n != 10 {
		t.Fatalf("compiled policy must name the dev-prep type exactly ten times (the type, its object_r roletype binding, the daemon preparation triple, the associate singleton, the three wrapper inspection rows, and the R4-P3-P6-M3 wrapper destination dir mounton singleton), got %d occurrences", n)
	}
	for _, want := range []string{
		"(type docker_helper_devprep_t)",
		"(roletype object_r docker_helper_devprep_t)",
		"(allow docker_helper_t docker_helper_devprep_t (dir (add_name create getattr open read remove_name rmdir search setattr write relabelfrom relabelto)))",
		"(allow docker_helper_t docker_helper_devprep_t (chr_file (create getattr setattr unlink)))",
		"(allow docker_helper_t docker_helper_devprep_t (lnk_file (create getattr read unlink)))",
		"(allow docker_helper_devprep_t fs_t (filesystem (associate)))",
		"(allow docker_helper_buildkitd_t docker_helper_devprep_t (dir (getattr search)))",
		"(allow docker_helper_buildkitd_t docker_helper_devprep_t (chr_file (getattr)))",
		"(allow docker_helper_buildkitd_t docker_helper_devprep_t (lnk_file (getattr)))",
		"(allow docker_helper_buildkitd_t docker_helper_devprep_t (dir (mounton)))",
		"(allow docker_helper_t docker_helper_state_t (dir (setattr)))",
		"(allow docker_helper_t docker_helper_state_t (dir (relabelfrom)))",
		"(allow docker_helper_t self (capability (mknod)))",
		"(allow docker_helper_buildkitd_t docker_helper_state_t (dir (search)))",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("compiled policy must contain: %s", want)
		}
	}
	if strings.Contains(text, "(typeattributeset docker_helper_devprep_t") {
		t.Errorf("compiled policy must carry NO attribute set for the dev-prep type (the associate singleton is the only associate authority)")
	}
	if n := strings.Count(text, "(allow docker_helper_devprep_t "); n != 1 {
		t.Errorf("compiled policy must carry EXACTLY ONE allow rule with the dev-prep type as the subject (the associate singleton), got %d", n)
	}
	if strings.Contains(text, "(allow docker_helper_t docker_helper_devprep_t (dir (mounton)))") {
		t.Errorf("compiled policy must carry NO daemon-side mounton authority on the dev-prep type (the reviewed M3 singleton covers only the buildkitd destination rung)")
	}
	if !strings.Contains(text, "(allow docker_helper_buildkitd_t docker_helper_devprep_t (dir (mounton)))") {
		t.Errorf("compiled policy must carry the exact R4-P3-P6-M3 wrapper destination dir mounton singleton")
	}
}
