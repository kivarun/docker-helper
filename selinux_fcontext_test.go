package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"
)

// newTestManager creates a selinuxFcontextManager with the given selinuxActive
// seam and a no-op lock (for single-threaded tests). readMountinfo defaults to
// an empty mount table (no mount points at or below any workspace), so the
// relabel-boundary guard passes by default; tests that exercise the guard
// override it.
func newTestManager(active func() (bool, bool, error)) *selinuxFcontextManager {
	return &selinuxFcontextManager{
		selinuxActive: active,
		acquireLock: func() (func() error, error) {
			return func() error { return nil }, nil
		},
		readMountinfo: func() ([]byte, error) { return []byte{}, nil },
		treeKind:      func(string) (macBoundaryKind, error) { return macBoundaryDirectory, nil },
		// Healthy-environment default: tests exercise the procfs-gated
		// fail-closed branch by overriding this seam, not by defaulting to
		// the failure.
		procfsUsable: func() error { return nil },
	}
}

// --- Policy/static tests ---

func TestSELinuxPolicyHasWorkspaceType(t *testing.T) {
	data, err := os.ReadFile("packaging/selinux/docker-helper.te")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "type docker_helper_workspace_t, file_type;") {
		t.Error("policy must define docker_helper_workspace_t as file_type")
	}
}

func TestSELinuxPolicyDaemonWorkspaceAccess(t *testing.T) {
	data, err := os.ReadFile("packaging/selinux/docker-helper.te")
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	for _, rule := range []string{
		"allow docker_helper_t docker_helper_workspace_t:dir",
		"allow docker_helper_t docker_helper_workspace_t:file",
		"allow docker_helper_t docker_helper_workspace_t:lnk_file",
	} {
		if !strings.Contains(content, rule) {
			t.Errorf("policy must grant: %s", rule)
		}
	}
}

// D1 (v2.2.0-rc.8 UAT): build-context staging preserves build-context
// symlinks themselves (the host-side target is never dereferenced). The
// shipped policy must grant exactly the two lnk_file permissions the staging
// walk consumes: getattr for the source-side fstat of a workspace symlink
// entry (the O_PATH fd fstat in copyEntry, staging_linux.go), and setattr
// for the staged symlink's own no-follow metadata operation
// (utimensat AT_SYMLINK_NOFOLLOW in setTimesFromStat). Without either, every
// build context containing a symlink fails staging before BuildKit starts.
func TestSELinuxPolicyBuildStagingSymlink(t *testing.T) {
	data, err := os.ReadFile("packaging/selinux/docker-helper.te")
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	if !strings.Contains(content, "allow docker_helper_t docker_helper_runtime_t:lnk_file { create read setattr unlink };") {
		t.Error("policy must grant docker_helper_t runtime_t lnk_file setattr (staged build-context symlink metadata)")
	}
	if !strings.Contains(content, "allow docker_helper_t user_home_type:lnk_file { getattr read };") {
		t.Error("policy must grant docker_helper_t user_home_type lnk_file getattr (fstat of workspace symlink entries)")
	}
}

func TestSELinuxPolicyContainerWorkspaceAccess(t *testing.T) {
	data, err := os.ReadFile("packaging/selinux/docker-helper.te")
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	for _, rule := range []string{
		"allow docker_helper_container_t docker_helper_workspace_t:dir",
		"allow docker_helper_container_t docker_helper_workspace_t:file",
		"allow docker_helper_container_t docker_helper_workspace_t:lnk_file",
	} {
		if !strings.Contains(content, rule) {
			t.Errorf("policy must grant: %s", rule)
		}
	}
}

func TestSELinuxPolicyCgroupSearch(t *testing.T) {
	data, err := os.ReadFile("packaging/selinux/docker-helper.te")
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	// Regression for the live enforcing AVC:
	//   scontext=docker_helper_t tcontext=cgroup_t tclass=dir denied { search } comm="docker"
	// The type must be required and only the minimal dir search granted.
	if !strings.Contains(content, "type cgroup_t;") {
		t.Error("policy must require type cgroup_t;")
	}
	if !strings.Contains(content, "allow docker_helper_t cgroup_t:dir { search };") {
		t.Error("policy must grant docker_helper_t cgroup_t:dir search")
	}
	// Regression for the live enforcing AVC:
	//   scontext=docker_helper_t tcontext=cgroup_t tclass=file denied { read } comm="docker" name=cpu.max
	//   scontext=docker_helper_t tcontext=cgroup_t tclass=file denied { open } path=.../docker-helper.service/cpu.max
	if !strings.Contains(content, "allow docker_helper_t cgroup_t:file { read open };") {
		t.Error("policy must grant docker_helper_t cgroup_t:file read open")
	}
}

func TestSELinuxPolicyContainerProcAndChrFile(t *testing.T) {
	data, err := os.ReadFile("packaging/selinux/docker-helper.te")
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	// Regression for the live enforcing AVC:
	//   scontext=docker_helper_container_t tcontext=proc_t tclass=file denied { read } name=filesystems
	//   scontext=docker_helper_container_t tcontext=proc_t tclass=file denied { open } path=/proc/filesystems
	if !strings.Contains(content, "type proc_t;") {
		t.Error("policy must require type proc_t;")
	}
	if !strings.Contains(content, "allow docker_helper_container_t proc_t:file { read open };") {
		t.Error("policy must grant docker_helper_container_t proc_t:file read open")
	}
	// Regression for the live enforcing AVC:
	//   scontext=docker_helper_container_t tcontext=container_file_t tclass=chr_file denied { open } paths /dev/tty, /dev/null, /dev/zero
	// The chr_file class declaration and the container_file_t rule must both carry
	// open and write so the container can open/write its character devices.
	// The declaration additionally carries setattr + unlink from the R7
	// P21-E-R3-P1 trusted dev-prep rung (the preparer's umask-correction
	// chmod and the own-residue cleanup unlink); the container's open/write
	// surface stays required by the regression above.
	if !strings.Contains(content, "class chr_file { append create getattr ioctl read watch open write setattr unlink };") {
		t.Error("chr_file class declaration must include open, write, setattr and unlink")
	}
	if !strings.Contains(content, "allow docker_helper_container_t container_file_t:chr_file { create getattr read append ioctl watch open write };") {
		t.Error("container_file_t:chr_file rule must include open and write")
	}
}

func TestSELinuxPolicyInitTAndSystemPermissions(t *testing.T) {
	data, err := os.ReadFile("packaging/selinux/docker-helper.te")
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	// Regression for the live enforcing AVC:
	//   scontext=init_t tcontext=docker_helper_runtime_t tclass=lnk_file denied { unlink } name=abba55a5.0
	// systemd RuntimeDirectory cleanup must be able to unlink its symlinks.
	if !strings.Contains(content, "allow init_t docker_helper_runtime_t:lnk_file { unlink };") {
		t.Error("policy must grant init_t docker_helper_runtime_t:lnk_file unlink")
	}
	// Regression for the live enforcing AVC:
	//   scontext=init_t tcontext=docker_helper_t tclass=process denied { siginh }
	// The process class declaration and the init_t -> docker_helper_t process
	// rule must both carry siginh. G32 r3 adds setexec: the launcher child's
	// own forced-context write is the only setexec surface (the manager
	// domain carries none).
	if !strings.Contains(content, "class process { transition siginh noatsecure rlimitinh sigkill setexec signull signal setpgid setcap };") {
		t.Error("process class declaration must include siginh (and the kernel-required noatsecure/rlimitinh/sigkill), the launcher's setexec, the R7 manager child-lifecycle signull/signal, the R7 OCI-worker setpgid, and the R7-F12-P17 rootlesskit stage-2 re-exec setcap")
	}
	if !strings.Contains(content, "allow init_t docker_helper_t:process { transition siginh };") {
		t.Error("init_t -> docker_helper_t process rule must include siginh")
	}
	// Regression for the live enforcing AVC:
	//   scontext=docker_helper_t tcontext=security_t tclass=file denied { getattr } path=/sys/fs/selinux/enforce
	if !strings.Contains(content, "allow docker_helper_t security_t:file { read open getattr };") {
		t.Error("policy must grant docker_helper_t security_t:file read open getattr")
	}
	// Regression for the live enforcing AVC:
	//   scontext=docker_helper_t tcontext=sysctl_net_t tclass=dir denied { search } name=net
	// The type must be required and directory search granted.
	if !strings.Contains(content, "type sysctl_net_t;") {
		t.Error("policy must require type sysctl_net_t;")
	}
	if !strings.Contains(content, "allow docker_helper_t sysctl_net_t:dir { search };") {
		t.Error("policy must grant docker_helper_t sysctl_net_t:dir search")
	}
	// sysctl_net_t file read/open for the Go listener (proven in enforcing UAT).
	if !strings.Contains(content, "allow docker_helper_t sysctl_net_t:file { read open };") {
		t.Error("policy must grant docker_helper_t sysctl_net_t:file read open")
	}
}

func TestSELinuxPolicyContainerNetAndEntrypoint(t *testing.T) {
	data, err := os.ReadFile("packaging/selinux/docker-helper.te")
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	// Container network egress must come from the standard container-selinux
	// container_net_domain attribute, not from custom per-socket allow rules.
	if !strings.Contains(content, "attribute container_net_domain;") {
		t.Error("policy must require attribute container_net_domain;")
	}
	if !strings.Contains(content, "typeattribute docker_helper_container_t container_net_domain;") {
		t.Error("docker_helper_container_t must be assigned container_net_domain")
	}
	// Workspace scripts must be executable as a container ENTRYPOINT.
	// Regression for: exec /qa/scripts/run_tests.sh: permission denied
	// The container workspace file rules must include entrypoint.
	if !strings.Contains(content, "allow docker_helper_container_t user_home_type:file {\n\tread write create getattr setattr lock open ioctl append\n\tunlink rename execute execute_no_trans map link entrypoint\n};") {
		t.Error("user_home_type:file rule must include entrypoint")
	}
	if !strings.Contains(content, "allow docker_helper_container_t docker_helper_workspace_t:file {\n\tread write create getattr setattr lock open ioctl append\n\tunlink rename execute execute_no_trans map link entrypoint\n};") {
		t.Error("docker_helper_workspace_t:file rule must include entrypoint")
	}
}

func TestSELinuxPolicyNoBroadHostTypeGrants(t *testing.T) {
	data, err := os.ReadFile("packaging/selinux/docker-helper.te")
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	// default_t and var_t must receive no docker_helper_t access at all.
	for _, typ := range []string{"default_t", "var_t"} {
		if strings.Contains(content, "allow docker_helper_t "+typ) {
			t.Errorf("policy must NOT grant docker_helper_t broad access to %s", typ)
		}
	}
	// docker_helper_container_t must never access host usr_t objects.
	if strings.Contains(content, "allow docker_helper_container_t usr_t") {
		t.Error("policy must NOT grant docker_helper_container_t access to usr_t")
	}
	// docker_helper_t may access usr_t only through the narrow workspace-relabel
	// rules proven by AVC evidence (relabelfrom/relabelto, plus getattr on
	// fifo_file for restorecon label reads). Any other class or any
	// read/write/open/execute-style permission on usr_t would expand daemon
	// reach into host user files and must fail.
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "allow docker_helper_t usr_t:") {
			continue
		}
		for _, broad := range []string{"read", "write", "open", "execute", "create", "unlink", "rename", "setattr", "mounton", "append", "ioctl", "lock", "link", "reparent", "add_name", "remove_name", "rmdir", "search"} {
			if strings.Contains(line, broad) {
				t.Errorf("policy must NOT grant docker_helper_t broad access to usr_t: %s", line)
			}
		}
	}
}

func TestSELinuxPolicyUserHomeTypeUnchanged(t *testing.T) {
	data, err := os.ReadFile("packaging/selinux/docker-helper.te")
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	for _, rule := range []string{
		"allow docker_helper_t user_home_type:dir",
		"allow docker_helper_t user_home_type:file",
		"allow docker_helper_container_t user_home_type:dir",
		"allow docker_helper_container_t user_home_type:file",
	} {
		if !strings.Contains(content, rule) {
			t.Errorf("policy must retain: %s", rule)
		}
	}
}

func TestSELinuxPolicySemanageTransition(t *testing.T) {
	data, err := os.ReadFile("packaging/selinux/docker-helper.te")
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	// The Session MAC preparation (ensureTreeFcontext) lists and adds
	// local fcontext rules by executing semanage. Regression for the standard
	// semanage domtrans pattern plus the live enforcing AVC deltas:
	//   avc: denied { noatsecure } scontext=docker_helper_t tcontext=semanage_t tclass=process
	//   avc: denied { execute } scontext=docker_helper_t tcontext=bin_t name=python3.13 tclass=file
	for _, rule := range []string{
		"type semanage_t;",
		"type semanage_exec_t;",
		"type bin_t;",
		"type_transition docker_helper_t semanage_exec_t:process semanage_t;",
		"allow docker_helper_t semanage_t:process { transition siginh noatsecure rlimitinh };",
		"allow docker_helper_t semanage_t:process2 { nnp_transition };",
		"allow docker_helper_t semanage_exec_t:file { execute read open getattr map };",
		"allow semanage_t semanage_exec_t:file { execute read open getattr map entrypoint };",
		// The bounded MAC-command execution must be able to kill a hung
		// semanage child at the fixed transition budget; the semanage frontend
		// runs in the semanage_t domain (the type transition above), so the
		// budget SIGKILL requires this signal grant (hostile-UAT evidence:
		// without it the kill is denied and the hung child survives).
		"allow docker_helper_t semanage_t:process sigkill;",
		// bin_t execution is only the source-domain interpreter permission
		// required by the semanage transition. Same-domain generic execution
		// stays forbidden; bindfs uses its dedicated exec type and projection
		// cleanup uses the kernel unmount API directly.
		"allow docker_helper_t bin_t:file { execute read open getattr map };",
	} {
		if !strings.Contains(content, rule) {
			t.Errorf("policy must grant: %s", rule)
		}
	}
	if strings.Contains(content, "allow docker_helper_t bin_t:file { execute read open getattr map execute_no_trans };") {
		t.Error("policy must not grant generic bin_t execute_no_trans")
	}
}

func TestSELinuxPolicySELinuxWorkspaceLock(t *testing.T) {
	data, err := os.ReadFile("packaging/selinux/docker-helper.te")
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	// ensureTreeFcontext acquires /run/lock/docker-helper-selinux.lock
	// (var_lock_t) before listing/adding fcontext rules. Regression for the
	// live enforcing AVC:
	//   avc: denied { write } scontext=docker_helper_t tcontext=var_lock_t name=lock tclass=dir
	if !strings.Contains(content, "type var_lock_t;") {
		t.Error("policy must require type var_lock_t;")
	}
	if !strings.Contains(content, "allow docker_helper_t var_lock_t:dir { write add_name };") {
		t.Error("policy must grant docker_helper_t var_lock_t:dir write add_name")
	}
	if !strings.Contains(content, "allow docker_helper_t var_lock_t:file { create open read write getattr lock };") {
		t.Error("policy must grant docker_helper_t var_lock_t:file create/open/read/write/getattr/lock")
	}
}

func TestSELinuxPolicyTrustedCARestartGetattr(t *testing.T) {
	data, err := os.ReadFile("packaging/selinux/docker-helper.te")
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	// The daemon-restart trusted-CA re-preparation runs
	// `restorecon -R -m /run/docker-helper/trusted-ca` as docker_helper_t
	// (execute_no_trans on setfiles_exec_t). The existing hash symlink is
	// already labeled docker_helper_trusted_ca_t, so restorecon only needs to
	// READ its current label. Regression for the live enforcing AVC:
	//   avc: denied { getattr } scontext=docker_helper_t
	//     tcontext=docker_helper_trusted_ca_t tclass=lnk_file comm="restorecon"
	// Without getattr the RPM-reinstall restart fails with
	//   trusted CA restorecon failed: ... Could not set context for
	//   .../<hash>.0: Permission denied
	if !strings.Contains(content, "allow docker_helper_t docker_helper_trusted_ca_t:lnk_file { create read unlink getattr };") {
		t.Error("policy must grant docker_helper_t getattr on the trusted-CA hash symlink for the restart restorecon")
	}
}

// --- Home-path classification tests ---

func TestIsUnderHome(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{"/home", true},
		{"/home/alice", true},
		{"/home/alice/work", true},
		{"/opt", false},
		{"/data", false},
		{"/projects/agents", false},
		{"/srv", false},
		{"/mnt/storage", false},
		{"/", false},
	}
	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			if got := isUnderHome(tc.path); got != tc.want {
				t.Errorf("isUnderHome(%q) = %v, want %v", tc.path, got, tc.want)
			}
		})
	}
}

// --- Manager: escaping and pattern tests ---

func TestEscapeFcontextPath(t *testing.T) {
	tests := []struct {
		path string
		want string
	}{
		{"/data", "/data"},
		{"/opt", "/opt"},
		{"/projects/agents", "/projects/agents"},
		{"/data.test", "/data\\.test"},
		{"/data[0]", "/data\\[0\\]"},
		{"/foo+bar", "/foo\\+bar"},
		{"/foo*bar", "/foo\\*bar"},
		{"/foo?bar", "/foo\\?bar"},
		{"/foo|bar", "/foo\\|bar"},
		{"/foo^bar", "/foo\\^bar"},
		{"/foo$bar", "/foo\\$bar"},
		{"/foo{bar}", "/foo\\{bar\\}"},
		{"/foo(bar)", "/foo\\(bar\\)"},
		{"/foo\\bar", "/foo\\\\bar"},
	}
	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			if got := escapeFcontextPath(tc.path); got != tc.want {
				t.Errorf("escapeFcontextPath(%q) = %q, want %q", tc.path, got, tc.want)
			}
		})
	}
}

func TestFcontextPatternForDirectory(t *testing.T) {
	tests := []struct {
		boundary string
		want     string
	}{
		{"/data", "/data(/.*)?"},
		{"/opt", "/opt(/.*)?"},
		{"/projects/agents", "/projects/agents(/.*)?"},
		{"/data.test", "/data\\.test(/.*)?"},
	}
	for _, tc := range tests {
		t.Run(tc.boundary, func(t *testing.T) {
			if got := fcontextPatternFor(tc.boundary, macBoundaryDirectory); got != tc.want {
				t.Errorf("fcontextPatternFor(%q, directory) = %q, want %q", tc.boundary, got, tc.want)
			}
		})
	}
}

func TestFcontextStem(t *testing.T) {
	tests := []struct {
		pattern string
		want    string
	}{
		{"/data(/.*)?", "/data"},
		{"/data\\.test(/.*)?", "/data.test"},
		{"/projects/agents(/.*)?", "/projects/agents"},
		{"/opt(/.*)?", "/opt"},
		{"something_else", ""},
	}
	for _, tc := range tests {
		t.Run(tc.pattern, func(t *testing.T) {
			if got := fcontextStem(tc.pattern); got != tc.want {
				t.Errorf("fcontextStem(%q) = %q, want %q", tc.pattern, got, tc.want)
			}
		})
	}
}

// --- Manager: ensureTreeFcontext tests ---

func TestEnsureWorkspaceFcontextNotEnforcing(t *testing.T) {
	mgr := newTestManager(func() (bool, bool, error) { return false, false, nil })
	created, err := mgr.ensureTreeFcontext(context.Background(), "/data", macBoundaryDirectory)
	if err != nil {
		t.Fatalf("expected nil, got: %v", err)
	}
	if created {
		t.Error("should not create mapping when SELinux not active")
	}
}

func TestEnsureWorkspaceFcontextPermissive(t *testing.T) {
	mgr := newTestManager(func() (bool, bool, error) { return true, false, nil })
	created, err := mgr.ensureTreeFcontext(context.Background(), "/data", macBoundaryDirectory)
	if err != nil {
		t.Fatalf("expected nil, got: %v", err)
	}
	if created {
		t.Error("should not create mapping in permissive mode")
	}
}

func TestEnsureWorkspaceFcontextNewRule(t *testing.T) {
	var calls [][]string
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		calls = append(calls, args)
		if len(args) > 0 && args[0] == "fcontext" {
			if args[1] == "-l" {
				return []byte{}, nil
			}
		}
		return []byte{}, nil
	}
	mgr.readPathCon = func(path string) (string, error) {
		return selinuxWorkspaceType, nil
	}
	created, err := mgr.ensureTreeFcontext(context.Background(), "/data", macBoundaryDirectory)
	if err != nil {
		t.Fatalf("expected nil, got: %v", err)
	}
	if !created {
		t.Error("expected newly created mapping")
	}
	var addCall []string
	for _, c := range calls {
		if len(c) > 0 && c[0] == "fcontext" && c[1] == "-a" {
			addCall = c
			break
		}
	}
	if len(addCall) == 0 {
		t.Fatal("no fcontext -a call found")
	}
	if !reflect.DeepEqual(addCall, []string{"fcontext", "-a", "-t", selinuxWorkspaceType, "/data(/.*)?"}) {
		t.Errorf("add argv = %v", addCall)
	}
}

// TestC3EnforcingManagerReachesRecursiveRestoreconWithoutAdmission is the
// defect demonstration: an enforcing manager walks a Principal-mutable
// workspace all the way to the recursive restorecon invocation, with no
// descriptor-safe-implementation admission proof anywhere on the path. The
// only commands between the SELinux status probe and the recursive relabel
// are the fcontext inventory/add calls — nothing establishes that the
// installed libselinux restorecon implementation is descriptor safe against
// the pathname-replacement race, and nothing establishes that the runtime has
// a real procfs for the descriptor-backed /proc/self/fd labeling the safe
// implementation depends on. After the descriptor-safe gate exists this demonstration
// stays green (the relabel legitimately proceeds once the procfs prerequisite
// holds), and the fail-closed refusal is proven by
// TestC3RecursiveWorkspaceRelabelFailsClosedWithoutRealProcfs.
func TestC3EnforcingManagerReachesRecursiveRestoreconWithoutAdmission(t *testing.T) {
	var trace [][]string
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.semanagePath = semanagePath
	mgr.restoreconPath = restoreconPath
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		trace = append(trace, append([]string{cmd}, args...))
		return []byte{}, nil
	}
	mgr.readPathCon = func(path string) (string, error) {
		return selinuxWorkspaceType, nil
	}

	created, err := mgr.ensureTreeFcontext(context.Background(), "/data", macBoundaryDirectory)
	if err != nil {
		t.Fatalf("expected the enforcing manager to reach the recursive relabel, got error: %v", err)
	}
	if !created {
		t.Error("expected newly created mapping")
	}

	restoreconIdx := -1
	for i, c := range trace {
		if strings.Contains(c[0], "restorecon") {
			restoreconIdx = i
			break
		}
	}
	if restoreconIdx < 0 {
		t.Fatal("recursive restorecon must be reached for a new workspace boundary")
	}
	if !reflect.DeepEqual(trace[restoreconIdx], append([]string{restoreconPath}, "-R", "-m", "-x", "/data")) {
		t.Errorf("recursive relabel argv = %v", trace[restoreconIdx])
	}
	// The commands before the relabel are exactly the fcontext lifecycle
	// calls: no admission command exists between the boundary guard and the
	// recursive walk.
	for _, c := range trace[:restoreconIdx] {
		if c[0] != semanagePath {
			t.Errorf("unexpected pre-relabel command %v; no admission step exists before the recursive relabel", c)
		}
	}
}

// TestC3RestoreconTreeInvokedForEveryWorkspaceRelabelShape proves the
// hostile surface is the one recursive relabel owner: the idempotent
// existing-boundary relabel and the removal rollback relabel both reach
// restoreconTree's recursive form for directory boundaries (the fresh-boundary
// relabel is covered by TestC3EnforcingManagerReachesRecursiveRestoreconWithoutAdmission),
// so the admission gate must live on that owner (never a per-call-site
// variant).
func TestC3RestoreconTreeInvokedForEveryWorkspaceRelabelShape(t *testing.T) {
	var restoreconArgv [][]string
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.semanagePath = semanagePath
	mgr.restoreconPath = restoreconPath
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if strings.Contains(cmd, "restorecon") {
			restoreconArgv = append(restoreconArgv, append([]string{cmd}, args...))
		}
		if len(args) > 0 && args[0] == "fcontext" {
			if args[1] == "-l" {
				return []byte("/data(/.*)?  gen_context(system_u:object_r:docker_helper_workspace_t:s0)"), nil
			}
		}
		return []byte{}, nil
	}
	mgr.readPathCon = func(path string) (string, error) {
		return selinuxWorkspaceType, nil
	}

	// Idempotent path: the exact workspace rule already exists, so the
	// relabel runs without a new rule.
	if _, err := mgr.ensureTreeFcontext(context.Background(), "/data", macBoundaryDirectory); err != nil {
		t.Fatalf("idempotent relabel failed: %v", err)
	}
	// Removal rollback path: a durable directory boundary releases its rule
	// and relabels the surviving tree back to the default types.
	if err := mgr.removeFcontextBoundary(context.Background(), "/data", macBoundaryDirectory); err != nil {
		t.Fatalf("removal relabel failed: %v", err)
	}
	if len(restoreconArgv) < 2 {
		t.Fatalf("expected both the idempotent and the removal relabel to reach the recursive form, got: %v", restoreconArgv)
	}
	for _, argv := range restoreconArgv {
		if !reflect.DeepEqual(argv, append([]string{restoreconPath}, "-R", "-m", "-x", "/data")) {
			t.Errorf("recursive relabel argv = %v", argv)
		}
	}
}

func TestEnsureWorkspaceFcontextIdempotent(t *testing.T) {
	var addCalled bool
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "fcontext" {
			if args[1] == "-l" {
				return []byte("/data(/.*)?  gen_context(system_u:object_r:docker_helper_workspace_t:s0)"), nil
			}
			if args[1] == "-a" {
				addCalled = true
			}
		}
		return []byte{}, nil
	}
	mgr.readPathCon = func(path string) (string, error) {
		return selinuxWorkspaceType, nil
	}
	created, err := mgr.ensureTreeFcontext(context.Background(), "/data", macBoundaryDirectory)
	if err != nil {
		t.Fatalf("expected nil, got: %v", err)
	}
	if created {
		t.Error("should not create new mapping when rule already exists")
	}
	if addCalled {
		t.Error("should not add rule when one already exists")
	}
}

func TestEnsureWorkspaceFcontextConflictingRule(t *testing.T) {
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "fcontext" && len(args) > 1 && args[1] == "-l" {
			return []byte("/data(/.*)?  gen_context(system_u:object_r:default_t:s0)"), nil
		}
		return []byte{}, nil
	}
	_, err := mgr.ensureTreeFcontext(context.Background(), "/data", macBoundaryDirectory)
	if err == nil {
		t.Fatal("expected error for conflicting rule")
	}
	if !strings.Contains(err.Error(), "conflicting") {
		t.Errorf("expected 'conflicting' in error, got: %v", err)
	}
}

func TestEnsureWorkspaceFcontextRestoreconFails(t *testing.T) {
	var deleteCalled bool
	var restoreconCalls int
	ruleAdded := false
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "fcontext" {
			if args[1] == "-l" {
				// The listing reflects the world: once ensure added the
				// rule, the rollback removal must discover it by stem.
				if ruleAdded {
					return []byte("/data(/.*)?  gen_context(system_u:object_r:docker_helper_workspace_t:s0)"), nil
				}
				return []byte{}, nil
			}
			if args[1] == "-a" {
				ruleAdded = true
				return []byte{}, nil
			}
			if args[1] == "-d" {
				deleteCalled = true
				ruleAdded = false
				return []byte{}, nil
			}
		}
		if len(args) > 0 && args[0] == "-R" {
			restoreconCalls++
			if restoreconCalls == 1 {
				return []byte{}, errors.New("restorecon failed")
			}
			return []byte{}, nil
		}
		return []byte{}, nil
	}
	mgr.readPathCon = func(path string) (string, error) {
		return selinuxWorkspaceType, nil
	}
	_, err := mgr.ensureTreeFcontext(context.Background(), "/data", macBoundaryDirectory)
	if err == nil {
		t.Fatal("expected error for restorecon failure")
	}
	if !deleteCalled {
		t.Error("fcontext rule should be removed on restorecon failure (internal rollback)")
	}
	if restoreconCalls != 2 {
		t.Errorf("expected 2 restorecon calls (original + rollback), got %d", restoreconCalls)
	}
}

func TestEnsureWorkspaceFcontextExistingMappingRunsRestorecon(t *testing.T) {
	var restoreconCalled bool
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "fcontext" {
			if args[1] == "-l" {
				return []byte("/data(/.*)?  gen_context(system_u:object_r:docker_helper_workspace_t:s0)"), nil
			}
		}
		if len(args) > 0 && args[0] == "-R" {
			restoreconCalled = true
		}
		return []byte{}, nil
	}
	mgr.readPathCon = func(path string) (string, error) {
		return selinuxWorkspaceType, nil
	}
	created, err := mgr.ensureTreeFcontext(context.Background(), "/data", macBoundaryDirectory)
	if err != nil {
		t.Fatalf("expected nil, got: %v", err)
	}
	if created {
		t.Error("should not create new mapping when rule already exists")
	}
	if !restoreconCalled {
		t.Error("restorecon should be called even for existing mapping")
	}
}

func TestEnsureWorkspaceFcontextExistingMappingVerifyFails(t *testing.T) {
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "fcontext" {
			if args[1] == "-l" {
				return []byte("/data(/.*)?  gen_context(system_u:object_r:docker_helper_workspace_t:s0)"), nil
			}
		}
		return []byte{}, nil
	}
	mgr.readPathCon = func(path string) (string, error) {
		return "default_t", nil
	}
	_, err := mgr.ensureTreeFcontext(context.Background(), "/data", macBoundaryDirectory)
	if err == nil {
		t.Fatal("expected error for type mismatch on existing mapping")
	}
	if strings.Contains(err.Error(), "rollback") {
		t.Error("pre-existing rule should not be removed on failure")
	}
}

// --- Overlap detection tests ---

func TestOverlapSiblingBoundaries(t *testing.T) {
	// /data vs /data2 should NOT conflict.
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "fcontext" && args[1] == "-l" {
			return []byte("/data2(/.*)?  gen_context(system_u:object_r:ssh_home_t:s0)"), nil
		}
		return []byte{}, nil
	}
	mgr.readPathCon = func(path string) (string, error) {
		return selinuxWorkspaceType, nil
	}
	created, err := mgr.ensureTreeFcontext(context.Background(), "/data", macBoundaryDirectory)
	if err != nil {
		t.Fatalf("sibling /data2 should not conflict with /data, got: %v", err)
	}
	if !created {
		t.Error("expected newly created mapping")
	}
}

func TestOverlapNestedOperatorRule(t *testing.T) {
	// /data/sub is inside /data: conflict.
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "fcontext" && args[1] == "-l" {
			return []byte("/data/sub(/.*)?  gen_context(system_u:object_r:ssh_home_t:s0)"), nil
		}
		return []byte{}, nil
	}
	_, err := mgr.ensureTreeFcontext(context.Background(), "/data", macBoundaryDirectory)
	if err == nil {
		t.Fatal("expected error for nested operator rule")
	}
	if !strings.Contains(err.Error(), "overridden") {
		t.Errorf("expected 'overridden' in error, got: %v", err)
	}
}

func TestOverlapAncestorLocalRule(t *testing.T) {
	// /data is inside /projects: ancestor rule conflicts.
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "fcontext" && args[1] == "-l" {
			return []byte("/projects(/.*)?  gen_context(system_u:object_r:usr_t:s0)"), nil
		}
		return []byte{}, nil
	}
	_, err := mgr.ensureTreeFcontext(context.Background(), "/projects/data", macBoundaryDirectory)
	if err == nil {
		t.Fatal("expected error for ancestor local rule")
	}
	if !strings.Contains(err.Error(), "ancestor") {
		t.Errorf("expected 'ancestor' in error, got: %v", err)
	}
}

func TestOverlapRegexUnclassifiable(t *testing.T) {
	// Arbitrary regex pattern: fail closed.
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "fcontext" && args[1] == "-l" {
			return []byte("/data[0-9]+(/.*)?  gen_context(system_u:object_r:usr_t:s0)"), nil
		}
		return []byte{}, nil
	}
	_, err := mgr.ensureTreeFcontext(context.Background(), "/data", macBoundaryDirectory)
	if err == nil {
		t.Fatal("expected error for unclassifiable regex")
	}
	if !strings.Contains(err.Error(), "unclassifiable") {
		t.Errorf("expected 'unclassifiable' in error, got: %v", err)
	}
}

func TestOverlapEquivalenceRecord(t *testing.T) {
	// Equivalence record: fail closed.
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "fcontext" && args[1] == "-l" {
			return []byte("/data(/.*)?  <<None>>"), nil
		}
		return []byte{}, nil
	}
	_, err := mgr.ensureTreeFcontext(context.Background(), "/data", macBoundaryDirectory)
	if err == nil {
		t.Fatal("expected error for equivalence record")
	}
	if !strings.Contains(err.Error(), "equivalence") {
		t.Errorf("expected 'equivalence' in error, got: %v", err)
	}
}

func TestOverlapUnparseableLocalCustomization(t *testing.T) {
	// Unparseable line: fail closed.
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "fcontext" && args[1] == "-l" {
			return []byte("this is not a valid fcontext line"), nil
		}
		return []byte{}, nil
	}
	_, err := mgr.ensureTreeFcontext(context.Background(), "/data", macBoundaryDirectory)
	if err == nil {
		t.Fatal("expected error for unparseable local customization")
	}
	if !strings.Contains(err.Error(), "unparseable") {
		t.Errorf("expected 'unparseable' in error, got: %v", err)
	}
}

// --- Overlap: escaped path names ---

func TestOverlapEscapedPathNested(t *testing.T) {
	// /data.test/sub inside /data.test => conflict.
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "fcontext" && args[1] == "-l" {
			return []byte("/data\\.test/sub(/.*)?  gen_context(system_u:object_r:ssh_home_t:s0)"), nil
		}
		return []byte{}, nil
	}
	_, err := mgr.ensureTreeFcontext(context.Background(), "/data.test", macBoundaryDirectory)
	if err == nil {
		t.Fatal("expected error for nested rule under /data.test")
	}
	if !strings.Contains(err.Error(), "overridden") {
		t.Errorf("expected 'overridden' in error, got: %v", err)
	}
}

func TestOverlapEscapedPathSibling(t *testing.T) {
	// /data.test2 vs /data.test => no conflict.
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "fcontext" && args[1] == "-l" {
			return []byte("/data\\.test2(/.*)?  gen_context(system_u:object_r:ssh_home_t:s0)"), nil
		}
		return []byte{}, nil
	}
	mgr.readPathCon = func(path string) (string, error) {
		return selinuxWorkspaceType, nil
	}
	created, err := mgr.ensureTreeFcontext(context.Background(), "/data.test", macBoundaryDirectory)
	if err != nil {
		t.Fatalf("sibling /data.test2 should not conflict, got: %v", err)
	}
	if !created {
		t.Error("expected newly created mapping")
	}
}

func TestOverlapEscapedPathBracket(t *testing.T) {
	// /project[1]/sub inside /project[1] => conflict.
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "fcontext" && args[1] == "-l" {
			return []byte("/project\\[1\\]/sub(/.*)?  gen_context(system_u:object_r:ssh_home_t:s0)"), nil
		}
		return []byte{}, nil
	}
	_, err := mgr.ensureTreeFcontext(context.Background(), "/project[1]", macBoundaryDirectory)
	if err == nil {
		t.Fatal("expected error for nested rule under /project[1]")
	}
	if !strings.Contains(err.Error(), "overridden") {
		t.Errorf("expected 'overridden' in error, got: %v", err)
	}
}

func TestOverlapEscapedPathPlusSibling(t *testing.T) {
	// /foo+bar2 vs /foo+bar => no conflict.
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "fcontext" && args[1] == "-l" {
			return []byte("/foo\\+bar2(/.*)?  gen_context(system_u:object_r:ssh_home_t:s0)"), nil
		}
		return []byte{}, nil
	}
	mgr.readPathCon = func(path string) (string, error) {
		return selinuxWorkspaceType, nil
	}
	created, err := mgr.ensureTreeFcontext(context.Background(), "/foo+bar", macBoundaryDirectory)
	if err != nil {
		t.Fatalf("sibling /foo+bar2 should not conflict with /foo+bar, got: %v", err)
	}
	if !created {
		t.Error("expected newly created mapping")
	}
}

// --- Item 2: always check other local rules even when our exact rule exists ---

func TestEnsureWorkspaceFcontextExistingRuleWithNestedConflict(t *testing.T) {
	// existing: /data(/.*)? -> docker_helper_workspace_t
	// existing: /data/secrets(/.*)? -> operator_type
	// ensureTreeFcontext("/data", macBoundaryDirectory) MUST fail before restorecon.
	var restoreconCalled bool
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "fcontext" && args[1] == "-l" {
			return []byte("/data(/.*)?  gen_context(system_u:object_r:docker_helper_workspace_t:s0)\n/data/secrets(/.*)?  gen_context(system_u:object_r:ssh_home_t:s0)"), nil
		}
		if len(args) > 0 && args[0] == "-R" {
			restoreconCalled = true
		}
		return []byte{}, nil
	}
	_, err := mgr.ensureTreeFcontext(context.Background(), "/data", macBoundaryDirectory)
	if err == nil {
		t.Fatal("expected error for nested operator rule alongside our exact rule")
	}
	if !strings.Contains(err.Error(), "overridden") {
		t.Errorf("expected 'overridden' in error, got: %v", err)
	}
	if restoreconCalled {
		t.Error("restorecon must NOT be called when overlap conflict is detected")
	}
}

func TestEnsureWorkspaceFcontextExistingRuleWithUnrelatedSibling(t *testing.T) {
	// existing: /data(/.*)? -> docker_helper_workspace_t
	// existing: /data2(/.*)? -> other_type
	// ensureTreeFcontext("/data", macBoundaryDirectory) => idempotent success.
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "fcontext" && args[1] == "-l" {
			return []byte("/data(/.*)?  gen_context(system_u:object_r:docker_helper_workspace_t:s0)\n/data2(/.*)?  gen_context(system_u:object_r:ssh_home_t:s0)"), nil
		}
		return []byte{}, nil
	}
	mgr.readPathCon = func(path string) (string, error) {
		return selinuxWorkspaceType, nil
	}
	created, err := mgr.ensureTreeFcontext(context.Background(), "/data", macBoundaryDirectory)
	if err != nil {
		t.Fatalf("unrelated sibling should not conflict, got: %v", err)
	}
	if created {
		t.Error("should not create new mapping when rule already exists")
	}
}

// --- Manager: removeFcontextBoundary tests ---

func TestRemoveFcontextBoundary(t *testing.T) {
	var deleteCalled bool
	var restoreconCalled bool
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "fcontext" {
			if args[1] == "-l" {
				// Removal discovers the boundary's own rules by stem.
				return []byte("/data(/.*)?  gen_context(system_u:object_r:docker_helper_workspace_t:s0)"), nil
			}
			if args[1] == "-d" {
				deleteCalled = true
			}
		}
		if len(args) > 0 && args[0] == "-R" {
			restoreconCalled = true
		}
		return []byte{}, nil
	}
	if err := mgr.removeFcontextBoundary(context.Background(), "/data", macBoundaryDirectory); err != nil {
		t.Fatalf("rollback failed: %v", err)
	}
	if !deleteCalled {
		t.Error("fcontext -d should be called")
	}
	if !restoreconCalled {
		t.Error("restorecon should be called during rollback")
	}
}

// --- Parse fcontext line tests ---

func TestParseFcontextLine(t *testing.T) {
	tests := []struct {
		line    string
		want    fcontextRule
		matched bool
	}{
		{
			"/data(/.*)?  gen_context(system_u:object_r:docker_helper_workspace_t:s0)",
			fcontextRule{pattern: "/data(/.*)?", fileType: "docker_helper_workspace_t"},
			true,
		},
		{
			"/opt(/.*)?  gen_context(system_u:object_r:default_t:s0)",
			fcontextRule{pattern: "/opt(/.*)?", fileType: "default_t"},
			true,
		},
		{
			"/data(/.*)?  system_u:object_r:default_t:s0",
			fcontextRule{pattern: "/data(/.*)?", fileType: "default_t"},
			true,
		},
		{
			"/data(/.*)?  gen_context(system_u:object_r:docker_helper_workspace_t:s0:c100.c200)",
			fcontextRule{pattern: "/data(/.*)?", fileType: "docker_helper_workspace_t"},
			true,
		},
		{
			"/data(/.*)?  <<None>>",
			fcontextRule{pattern: "/data(/.*)?", isEquivalence: true},
			true,
		},
		{
			"invalid line",
			fcontextRule{},
			false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.line[:min(40, len(tc.line))], func(t *testing.T) {
			got, matched := parseFcontextLine(tc.line)
			if matched != tc.matched {
				t.Errorf("matched = %v, want %v", matched, tc.matched)
			}
			if matched {
				if got.pattern != tc.want.pattern {
					t.Errorf("pattern = %q, want %q", got.pattern, tc.want.pattern)
				}
				if got.fileType != tc.want.fileType {
					t.Errorf("fileType = %q, want %q", got.fileType, tc.want.fileType)
				}
				if got.isEquivalence != tc.want.isEquivalence {
					t.Errorf("isEquivalence = %v, want %v", got.isEquivalence, tc.want.isEquivalence)
				}
			}
		})
	}
}

// --- the real semanage producer grammar (captured evidence) ---
//
// The producer-grammar tests parse the EXACT bytes of a real producer capture:
// `semanage fcontext -l -C -n` over local rules created through the real
// `semanage fcontext -a` on the supported Tumbleweed/SELinux UAT guest
// (policycoreutils 3.11-2.2, selinux-policy-targeted 20260910-1.1; capture
// machinery scripts/uat-semanage-grammar-evidence.sh, evidence run
// 34964280124, byte-verified against the run's od/base64 dumps). The fixture
// keeps the producer's exact whitespace: the pattern column is padded to a
// display width and the type column (e.g. "all files") is padded to
// another, so a pattern at or beyond the pattern column's width is followed
// by a SINGLE separator space while a short pattern carries a wide padding
// run. Ordinary records end with one trailing space before the newline; the
// <<None>> and equivalence records do not.
//
// The real producer refuses space-carrying file specifications at add time
// ("File specification can not include spaces", captured evidence), so the
// pattern column never contains an ordinary space and every interior
// whitespace run in a record is a column separator — including the
// padding-collapsed run after a long pattern.

// producerCaptureRecords loads the real producer capture fixture and proves
// the fixture identity has not drifted (8 records).
func producerCaptureRecords(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile("testdata/semanage-fcontext-producer-capture.txt")
	if err != nil {
		t.Fatalf("producer capture fixture unreadable: %v", err)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(lines) != 8 {
		t.Fatalf("producer capture fixture changed: %d records, want 8", len(lines))
	}
	return lines
}

// findCaptureRecord selects one captured record by a distinctive marker.
func findCaptureRecord(t *testing.T, lines []string, marker string) string {
	t.Helper()
	for _, line := range lines {
		if strings.Contains(line, marker) {
			return line
		}
	}
	t.Fatalf("capture record with marker %q not found", marker)
	return ""
}

// TestParseFcontextLineRealProducerRecords parses each captured producer
// record and asserts the semantic result: the EXACT pattern byte-for-byte
// and the EXACT SELinux type / equivalence identity — not merely a parser
// match. The long records go beyond the producer's pattern-column padding
// width, where the old double-space split misclassified the record by
// folding " all files" into the pattern.
func TestParseFcontextLineRealProducerRecords(t *testing.T) {
	const wsType = "docker_helper_workspace_t"
	long55 := "/m12-evidence/" + strings.Repeat("a", 55) + "(/.*)?"
	long200 := "/m12-evidence/" + strings.Repeat("b", 200) + "(/.*)?"
	long80 := "/m12-evidence/" + strings.Repeat("c", 80)

	tests := []struct {
		name   string
		marker string
		want   fcontextRule
	}{
		{
			name:   "short ordinary rule (padded columns)",
			marker: "/m12-evidence/short(",
			want:   fcontextRule{pattern: "/m12-evidence/short(/.*)?", fileType: wsType},
		},
		{
			name:   "long rule beyond the producer padding width",
			marker: "aaaa",
			want:   fcontextRule{pattern: long55, fileType: wsType},
		},
		{
			name:   "substantially longer rule",
			marker: "bbbb",
			want:   fcontextRule{pattern: long200, fileType: wsType},
		},
		{
			name:   "escaped regex metacharacters exactly as docker-helper emits",
			marker: "meta\\.",
			want:   fcontextRule{pattern: `/m12-evidence/meta\.test\+file\[1\](/.*)?`, fileType: wsType},
		},
		{
			name:   "long exact-file rule (regular-file shape)",
			marker: "cccc",
			want:   fcontextRule{pattern: long80, fileType: wsType},
		},
		{
			name:   "<<None>> record (real shape with the type column)",
			marker: "none-probe",
			want:   fcontextRule{pattern: "/m12-evidence/none-probe", fileType: "", isEquivalence: true},
		},
		{
			name:   "ordinary rule spelled with a trailing-space-resistant boundary",
			marker: "trail",
			want:   fcontextRule{pattern: "/m12-evidence/trail", fileType: wsType},
		},
	}
	lines := producerCaptureRecords(t)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			line := findCaptureRecord(t, lines, tc.marker)
			got, matched := parseFcontextLine(line)
			if !matched {
				t.Fatalf("parseFcontextLine(%q) did not match the real producer record", line)
			}
			if got.pattern != tc.want.pattern {
				t.Errorf("pattern = %q, want %q (byte-for-byte)", got.pattern, tc.want.pattern)
			}
			if got.fileType != tc.want.fileType {
				t.Errorf("fileType = %q, want %q", got.fileType, tc.want.fileType)
			}
			if got.isEquivalence != tc.want.isEquivalence {
				t.Errorf("isEquivalence = %v, want %v", got.isEquivalence, tc.want.isEquivalence)
			}
		})
	}

	// The equivalence redirect record keeps its exact identity.
	t.Run("equivalence redirect record", func(t *testing.T) {
		line := findCaptureRecord(t, lines, "eq-dest")
		got, matched := parseFcontextLine(line)
		if !matched {
			t.Fatalf("parseFcontextLine(%q) did not match the equivalence record", line)
		}
		if got.pattern != line {
			t.Errorf("pattern = %q, want the full record line %q", got.pattern, line)
		}
		if !got.isEquivalence {
			t.Errorf("isEquivalence = false, want true")
		}
		if got.equivalenceDest != "/m12-evidence/eq-dest" || got.equivalenceSource != "/m12-evidence/eq-src" {
			t.Errorf("equivalence identity = (%q, %q), want (/m12-evidence/eq-dest, /m12-evidence/eq-src)",
				got.equivalenceDest, got.equivalenceSource)
		}
	})
}

// TestParseFcontextLineFailClosedRealistic proves unrecognized non-empty
// records still fail closed under the real-producer grammar, including
// realistic malformed shapes (a type column without a context, a context
// that is not the final token, and a single-token line).
func TestParseFcontextLineFailClosedRealistic(t *testing.T) {
	tests := []string{
		"/m12-evidence/short(/.*)? all files",         // type column only, no context
		"/m12-evidence/short(/.*)? all files garbage", // context is not the final token
		"/m12-evidence/short(/.*)? all files ",        // trailing padding only
		"<<None>>",                                    // single token
		"/m12-evidence/x all",                         // no context column
	}
	for _, line := range tests {
		t.Run(line, func(t *testing.T) {
			if got, matched := parseFcontextLine(line); matched {
				t.Errorf("parseFcontextLine(%q) = matched (%+v), want fail closed", line, got)
			}
		})
	}
}

// TestListLocalFcontextRulesRealProducerCapture feeds the WHOLE real producer
// capture through listLocalFcontextRules and proves the semantic result: all
// eight records classified, in captured order, with exact patterns, exact
// types, and exact equivalence identities — and that a second inspection
// observes the SAME rules (no loss, no reordering, no width dependence).
func TestListLocalFcontextRulesRealProducerCapture(t *testing.T) {
	capture, err := os.ReadFile("testdata/semanage-fcontext-producer-capture.txt")
	if err != nil {
		t.Fatalf("producer capture fixture unreadable: %v", err)
	}
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		return capture, nil
	}

	long55 := "/m12-evidence/" + strings.Repeat("a", 55) + "(/.*)?"
	long200 := "/m12-evidence/" + strings.Repeat("b", 200) + "(/.*)?"
	long80 := "/m12-evidence/" + strings.Repeat("c", 80)
	want := []fcontextRule{
		{pattern: "/m12-evidence/short(/.*)?", fileType: "docker_helper_workspace_t"},
		{pattern: long55, fileType: "docker_helper_workspace_t"},
		{pattern: long200, fileType: "docker_helper_workspace_t"},
		{pattern: `/m12-evidence/meta\.test\+file\[1\](/.*)?`, fileType: "docker_helper_workspace_t"},
		{pattern: long80, fileType: "docker_helper_workspace_t"},
		{pattern: "/m12-evidence/none-probe", fileType: "", isEquivalence: true},
		{pattern: "/m12-evidence/trail", fileType: "docker_helper_workspace_t"},
		{pattern: "/m12-evidence/eq-dest = /m12-evidence/eq-src", isEquivalence: true,
			equivalenceDest: "/m12-evidence/eq-dest", equivalenceSource: "/m12-evidence/eq-src"},
	}

	for round := 1; round <= 2; round++ {
		rules, err := mgr.listLocalFcontextRules(context.Background())
		if err != nil {
			t.Fatalf("round %d: listLocalFcontextRules failed on the real producer capture: %v", round, err)
		}
		if len(rules) != len(want) {
			t.Fatalf("round %d: %d rules, want %d; got %+v", round, len(rules), len(want), rules)
		}
		for i, r := range rules {
			if r != want[i] {
				t.Errorf("round %d: rule %d = %+v, want %+v", round, i, r, want[i])
			}
		}
	}

	// The long rules feed the SAME ownership model: the exact long directory
	// pattern is present with the workspace type through the shared
	// fcontextRulePresent owner, and the long exact-file stem classifies
	// through the shared stem authority (no parallel long-rule path).
	if !fcontextRulePresent(want, long55, "docker_helper_workspace_t") {
		t.Errorf("the exact long rule must be present through the shared rule inventory")
	}
	if stem := fcontextStem(long55); stem != "/m12-evidence/"+strings.Repeat("a", 55) {
		t.Errorf("fcontextStem(long rule) = %q, want the exact literal boundary", stem)
	}
}

// --- Fcontext argv tests ---

func TestFcontextAddExactArgv(t *testing.T) {
	var lastArgs []string
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		lastArgs = args
		return []byte{}, nil
	}
	if err := mgr.addFcontextRule(context.Background(), "/data(/.*)?", selinuxWorkspaceType); err != nil {
		t.Fatal(err)
	}
	want := []string{"fcontext", "-a", "-t", selinuxWorkspaceType, "/data(/.*)?"}
	if !reflect.DeepEqual(lastArgs, want) {
		t.Errorf("argv = %v, want %v", lastArgs, want)
	}
}

func TestFcontextDeleteExactArgv(t *testing.T) {
	var lastArgs []string
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		lastArgs = args
		return []byte{}, nil
	}
	if err := mgr.removeFcontextRule(context.Background(), "/data(/.*)?"); err != nil {
		t.Fatal(err)
	}
	want := []string{"fcontext", "-d", "/data(/.*)?"}
	if !reflect.DeepEqual(lastArgs, want) {
		t.Errorf("argv = %v, want %v", lastArgs, want)
	}
}

func TestFcontextListLocalArgv(t *testing.T) {
	var lastArgs []string
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		lastArgs = args
		return []byte{}, nil
	}
	if _, err := mgr.listLocalFcontextRules(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := []string{"fcontext", "-l", "-C", "-n"}
	if !reflect.DeepEqual(lastArgs, want) {
		t.Errorf("argv = %v, want %v", lastArgs, want)
	}
}

// TestRestoreconRecursiveArgv pins the exact canonical recursive restorecon
// invocation for workspaces. Rationale (restorecon(8), Tumbleweed
// policycoreutils 3.11-2.2):
//
//	-R  recursive relabel of the workspace boundary.
//	-m  do not read /proc/mounts for non-seclabel mount exclusion. Without it
//	    selinux_restorecon(3) statvfs()es every mounted filesystem, which in the
//	    confined docker_helper_t context requires filesystem getattr on many
//	    mount-scan types that the policy intentionally does not grant.
//	-x  do not cross filesystem boundaries (SELINUX_RESTORECON_XDEV: skip
//	    directories whose st_dev differs from the walk root). Prevents the
//	    recursive relabel from touching a different filesystem mounted beneath
//	    the workspace. Note: -x does NOT protect against same-filesystem bind
//	    mounts (they share st_dev); that case is pre-existing and documented.
//
// -F must never be used (type-only restorecon).
func TestRestoreconRecursiveArgv(t *testing.T) {
	var lastArgs []string
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		lastArgs = args
		return []byte{}, nil
	}
	if err := mgr.restoreconTree(context.Background(), "/data", macBoundaryDirectory); err != nil {
		t.Fatal(err)
	}
	want := []string{"-R", "-m", "-x", "/data"}
	if !reflect.DeepEqual(lastArgs, want) {
		t.Errorf("argv = %v, want %v", lastArgs, want)
	}
	for _, a := range lastArgs {
		if a == "-F" {
			t.Error("restorecon must not use -F (type-only)")
		}
	}
}

// --- mountinfo parsing / workspace relabel-boundary guard tests ---

// mountinfoLine renders a single /proc/self/mountinfo line with the given
// mount point field (raw, kernel-escaped form) and mount source.
func mountinfoLine(mp, src string) string {
	return "36 35 98:0 / " + mp + " rw,relatime - ext4 " + src + " rw"
}

func TestUnescapeMountinfoPath(t *testing.T) {
	tests := []struct{ in, want string }{
		{"/opt/ws", "/opt/ws"},
		{"/opt/ws/with\\040space", "/opt/ws/with space"},
		{"/a\\011b", "/a\tb"},
		{"/a\\012b", "/a\nb"},
		{"/a\\134b", "/a\\b"},
		{"/opt/ws/with\\040space\\134dir", "/opt/ws/with space\\dir"},
	}
	for _, tc := range tests {
		if got := unescapeMountinfoPath(tc.in); got != tc.want {
			t.Errorf("unescapeMountinfoPath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestParseMountinfoMountPoints(t *testing.T) {
	data := []byte(
		mountinfoLine("/", "/dev/sda1") + "\n" +
			mountinfoLine("/opt/ws/with\\040space", "/dev/sda2") + "\n" +
			mountinfoLine("/opt/ws/mnt", "/dev/sda2") + "\n")
	mps, err := parseMountinfoMountPoints(data)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/", "/opt/ws/with space", "/opt/ws/mnt"}
	if !reflect.DeepEqual(mps, want) {
		t.Errorf("mount points = %v, want %v", mps, want)
	}
}

func TestParseMountinfoMountPointsMalformed(t *testing.T) {
	for _, line := range []string{
		"this line has no field separator",
		"1 2 3:4 /opt - ext4 /dev/sda1 rw",
	} {
		if _, err := parseMountinfoMountPoints([]byte(line + "\n")); err == nil {
			t.Errorf("expected error for malformed line %q", line)
		}
	}
}

// TestCheckWorkspaceRelabelBoundary pins the fail-closed boundary
// classification used before any recursive workspace restorecon. The guard is
// deliberately filesystem-agnostic: any mount point at or strictly beneath the
// workspace is rejected, which is exactly what also closes the same-filesystem
// bind-mount alias (a bind mount shares st_dev, so restorecon -x cannot see it;
// the guard does not rely on st_dev).
func TestCheckWorkspaceRelabelBoundary(t *testing.T) {
	tests := []struct {
		name      string
		workspace string
		mounts    []string // raw (kernel-escaped) mount point fields
		wantErr   bool
		wantSub   string
	}{
		{"no mounts below workspace allowed", "/opt/ws", []string{"/"}, false, ""},
		{"parent filesystem mount only allowed", "/opt/ws", []string{"/", "/opt"}, false, ""},
		{"workspace itself mountpoint rejected", "/opt/ws", []string{"/", "/opt", "/opt/ws"}, true, "itself a mount point"},
		{"nested different-fs mount rejected", "/opt/ws", []string{"/", "/opt", "/opt/ws/mnt"}, true, "beneath workspace"},
		{"nested same-fs bind mount rejected", "/opt/ws", []string{"/", "/opt", "/opt/ws/mnt"}, true, "beneath workspace"},
		{"sibling mount allowed", "/opt/ws", []string{"/", "/opt", "/opt/ws-other"}, false, ""},
		{"path-prefix collision allowed", "/opt/ws", []string{"/", "/opt", "/opt/ws-other"}, false, ""},
		{"escaped mountpoint parsed correctly", "/opt/ws", []string{"/", "/opt", "/opt/ws/with\\040space"}, true, "beneath workspace"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var lines []string
			for _, mp := range tc.mounts {
				lines = append(lines, mountinfoLine(mp, "/dev/sda2"))
			}
			mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
			mgr.readMountinfo = func() ([]byte, error) {
				return []byte(strings.Join(lines, "\n") + "\n"), nil
			}
			err := mgr.checkTreeRelabelBoundary(tc.workspace)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				if !strings.Contains(err.Error(), tc.wantSub) {
					t.Errorf("error %q does not contain %q", err, tc.wantSub)
				}
			} else if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
		})
	}
}

func TestRestoreconRecursiveRefusesNestedMount(t *testing.T) {
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.readMountinfo = func() ([]byte, error) {
		return []byte(mountinfoLine("/opt/ws/mnt", "/dev/sda2") + "\n"), nil
	}
	restoreconCalled := false
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		restoreconCalled = true
		return []byte{}, nil
	}
	err := mgr.restoreconTree(context.Background(), "/opt/ws", macBoundaryDirectory)
	if err == nil {
		t.Fatal("expected error for nested mount beneath workspace")
	}
	if !strings.Contains(err.Error(), "beneath workspace") {
		t.Errorf("expected 'beneath workspace' in error, got: %v", err)
	}
	if restoreconCalled {
		t.Error("restorecon must not run when a mount exists beneath the workspace")
	}
}

func TestEnsureWorkspaceFcontextUnsafeFailsClosed(t *testing.T) {
	// A workspace with a mount beneath it must be rejected BEFORE any
	// semanage/restorecon mutation: no fcontext rule is added, no restorecon
	// runs, and no creation is reported.
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.readMountinfo = func() ([]byte, error) {
		return []byte(mountinfoLine("/opt/ws/mnt", "/dev/sda2") + "\n"), nil
	}
	mutation := false
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		mutation = true
		return []byte{}, nil
	}
	created, err := mgr.ensureTreeFcontext(context.Background(), "/opt/ws", macBoundaryDirectory)
	if err == nil {
		t.Fatal("expected error for workspace with nested mount")
	}
	if !strings.Contains(err.Error(), "beneath workspace") {
		t.Errorf("expected 'beneath workspace' in error, got: %v", err)
	}
	if created {
		t.Error("must not report creation for an unsafe boundary")
	}
	if mutation {
		t.Error("no semanage/restorecon mutation must occur for an unsafe boundary")
	}
}

func TestRemoveFcontextBoundaryUnsafeKeepsRule(t *testing.T) {
	// Removal ordering contract: the mount-safety preflight must run BEFORE
	// deleting the persistent fcontext rule. When removal would be unsafe, the
	// rule and state must be left intact (fail closed).
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.readMountinfo = func() ([]byte, error) {
		return []byte(mountinfoLine("/opt/ws/mnt", "/dev/sda2") + "\n"), nil
	}
	deleteCalled := false
	restoreconCalled := false
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "fcontext" && len(args) > 1 && args[1] == "-d" {
			deleteCalled = true
		}
		if len(args) > 0 && args[0] == "-R" {
			restoreconCalled = true
		}
		return []byte{}, nil
	}
	err := mgr.removeFcontextBoundary(context.Background(), "/opt/ws", macBoundaryDirectory)
	if err == nil {
		t.Fatal("expected error for unsafe removal boundary")
	}
	if deleteCalled {
		t.Error("fcontext rule must NOT be removed when the boundary cannot be safely restored")
	}
	if restoreconCalled {
		t.Error("restorecon must not run for an unsafe removal boundary")
	}
}

// --- Lock serialization test ---

func TestSELinuxWorkspaceLockSerializes(t *testing.T) {
	// Prove that two manager transitions cannot enter the mutation section
	// concurrently. Use a shared injected lock to serialize deterministically.
	var sharedMutex sync.Mutex
	var order []string

	// Per-caller "attempting" signal: closed immediately before calling
	// sharedMutex.Lock(), proving the caller has reached the lock acquisition
	// point but has not yet entered the critical section.
	firstAcquiring := make(chan struct{})
	secondAcquiring := make(chan struct{})

	// Shared lock used by both managers.
	firstAcquire := func() (func() error, error) {
		close(firstAcquiring)
		sharedMutex.Lock()
		return func() error {
			sharedMutex.Unlock()
			return nil
		}, nil
	}
	secondAcquire := func() (func() error, error) {
		close(secondAcquiring)
		sharedMutex.Lock()
		return func() error {
			sharedMutex.Unlock()
			return nil
		}, nil
	}

	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.acquireLock = firstAcquire

	// firstInCritical signals that first has entered the list/mutation section.
	firstInCritical := make(chan struct{})
	// firstRelease signals first to release the lock.
	firstRelease := make(chan struct{})

	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "fcontext" && args[1] == "-l" {
			order = append(order, "first-list")
			close(firstInCritical)
			return []byte{}, nil
		}
		if len(args) > 0 && args[0] == "-R" {
			<-firstRelease
			return []byte{}, nil
		}
		return []byte{}, nil
	}
	mgr.readPathCon = func(path string) (string, error) {
		return selinuxWorkspaceType, nil
	}

	firstDone := make(chan struct{})
	go func() {
		_, _ = mgr.ensureTreeFcontext(context.Background(), "/data", macBoundaryDirectory)
		close(firstDone)
	}()

	// Wait for first to signal it is acquiring the lock.
	<-firstAcquiring
	// Wait for first to enter the critical section.
	<-firstInCritical

	// Start second caller.
	mgr2 := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr2.acquireLock = secondAcquire

	secondInCritical := make(chan struct{})
	secondDone := make(chan struct{})

	mgr2.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "fcontext" && args[1] == "-l" {
			order = append(order, "second-list")
			close(secondInCritical)
			return []byte{}, nil
		}
		return []byte{}, nil
	}
	mgr2.readPathCon = func(path string) (string, error) {
		return selinuxWorkspaceType, nil
	}

	go func() {
		_, _ = mgr2.ensureTreeFcontext(context.Background(), "/data", macBoundaryDirectory)
		close(secondDone)
	}()

	// Wait for second to signal it is acquiring the lock.
	<-secondAcquiring
	// Now prove second has NOT entered the critical section yet.
	select {
	case <-secondInCritical:
		t.Fatal("second should not enter critical section while first holds the lock")
	default:
		// Expected: second is blocked on sharedMutex.Lock().
	}

	// Release first.
	close(firstRelease)
	<-firstDone
	<-secondDone

	// Verify ordering: first-list before second-list.
	if len(order) != 2 || order[0] != "first-list" || order[1] != "second-list" {
		t.Errorf("expected [first-list, second-list], got %v", order)
	}
}

func TestSELinuxWorkspaceLockAcquisitionFailure(t *testing.T) {
	// Lock acquisition failure: ensureTreeFcontext returns error.
	// No semanage/restorecon mutation occurs after lock acquisition failure.
	var mutationOccurred bool

	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.acquireLock = func() (func() error, error) {
		return nil, errors.New("lock acquisition failed")
	}
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		mutationOccurred = true
		return []byte{}, nil
	}

	_, err := mgr.ensureTreeFcontext(context.Background(), "/data", macBoundaryDirectory)
	if err == nil {
		t.Fatal("expected error for lock acquisition failure")
	}
	if !strings.Contains(err.Error(), "lock") {
		t.Errorf("expected 'lock' in error, got: %v", err)
	}
	if mutationOccurred {
		t.Error("no semanage/restorecon mutation should occur after lock acquisition failure")
	}
}

// --- Constant tests ---

// --- Item 1: canonical round-trip classification ---

func TestRoundTripBareDot(t *testing.T) {
	// Bare "." is a regex metacharacter, not escaped.
	// fcontextStem should return "" (unclassifiable).
	stem := fcontextStem("/data.test(/.*)?")
	if stem != "" {
		t.Errorf("bare '.' should be unclassifiable, got stem %q", stem)
	}
}

func TestRoundTripBareCaret(t *testing.T) {
	// Bare "^" is a regex metacharacter, not escaped.
	stem := fcontextStem("/data^test(/.*)?")
	if stem != "" {
		t.Errorf("bare '^' should be unclassifiable, got stem %q", stem)
	}
}

func TestRoundTripBareDollar(t *testing.T) {
	// Bare "$" is a regex metacharacter, not escaped.
	stem := fcontextStem("/data$test(/.*)?")
	if stem != "" {
		t.Errorf("bare '$' should be unclassifiable, got stem %q", stem)
	}
}

func TestRoundTripBarePipe(t *testing.T) {
	// Bare "|" is a regex metacharacter, not escaped.
	stem := fcontextStem("/data|test(/.*)?")
	if stem != "" {
		t.Errorf("bare '|' should be unclassifiable, got stem %q", stem)
	}
}

func TestRoundTripTrailingBackslash(t *testing.T) {
	// Trailing single "\" is malformed.
	stem := fcontextStem("/data\\(/.*)?")
	if stem != "" {
		t.Errorf("trailing backslash should be unclassifiable, got stem %q", stem)
	}
}

func TestRoundTripEscapedDot(t *testing.T) {
	// Escaped "." generated by escapeFcontextPath => accepted.
	stem := fcontextStem("/data\\.test(/.*)?")
	if stem != "/data.test" {
		t.Errorf("escaped '.' should be accepted, got stem %q", stem)
	}
}

func TestRoundTripEscapedBracket(t *testing.T) {
	// Escaped "[]" generated by escapeFcontextPath => accepted.
	stem := fcontextStem("/data\\[0\\](/.*)?")
	if stem != "/data[0]" {
		t.Errorf("escaped '[]' should be accepted, got stem %q", stem)
	}
}

func TestRoundTripEscapedPlus(t *testing.T) {
	// Escaped "+" generated by escapeFcontextPath => accepted.
	stem := fcontextStem("/data\\+test(/.*)?")
	if stem != "/data+test" {
		t.Errorf("escaped '+' should be accepted, got stem %q", stem)
	}
}

// --- Item 2: malformed/regex equivalence regressions ---

func TestEquivalenceRegexDestRejected(t *testing.T) {
	// Regex in DEST => fail closed (unparseable).
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "fcontext" && args[1] == "-l" {
			return []byte("/data[0-9]+ = /other"), nil
		}
		return []byte{}, nil
	}
	_, err := mgr.ensureTreeFcontext(context.Background(), "/data", macBoundaryDirectory)
	if err == nil {
		t.Fatal("expected error for regex in equivalence DEST")
	}
	if !strings.Contains(err.Error(), "unparseable") {
		t.Errorf("expected 'unparseable' in error, got: %v", err)
	}
}

func TestEquivalenceRegexSourceRejected(t *testing.T) {
	// Regex in SOURCE => fail closed (unparseable).
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "fcontext" && args[1] == "-l" {
			return []byte("/other = /data[0-9]+"), nil
		}
		return []byte{}, nil
	}
	_, err := mgr.ensureTreeFcontext(context.Background(), "/data", macBoundaryDirectory)
	if err == nil {
		t.Fatal("expected error for regex in equivalence SOURCE")
	}
	if !strings.Contains(err.Error(), "unparseable") {
		t.Errorf("expected 'unparseable' in error, got: %v", err)
	}
}

func TestEquivalenceNonAbsDestRejected(t *testing.T) {
	// Non-absolute DEST => fail closed (unparseable).
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "fcontext" && args[1] == "-l" {
			return []byte("relative/path = /other"), nil
		}
		return []byte{}, nil
	}
	_, err := mgr.ensureTreeFcontext(context.Background(), "/data", macBoundaryDirectory)
	if err == nil {
		t.Fatal("expected error for non-absolute equivalence DEST")
	}
	if !strings.Contains(err.Error(), "unparseable") {
		t.Errorf("expected 'unparseable' in error, got: %v", err)
	}
}

func TestEquivalenceEscapedDestRejected(t *testing.T) {
	// Escaped regex in DEST => fail closed (not a literal path).
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "fcontext" && args[1] == "-l" {
			return []byte("/data\\.test = /other"), nil
		}
		return []byte{}, nil
	}
	_, err := mgr.ensureTreeFcontext(context.Background(), "/data", macBoundaryDirectory)
	if err == nil {
		t.Fatal("expected error for escaped regex in equivalence DEST")
	}
	if !strings.Contains(err.Error(), "unparseable") {
		t.Errorf("expected 'unparseable' in error, got: %v", err)
	}
}

// --- Item 1: strict backslash escape validation ---

func TestUnknownEscapeBackslashD(t *testing.T) {
	// \d is a PCRE escape, not generated by escapeFcontextPath.
	// Pattern should be unclassifiable.
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "fcontext" && args[1] == "-l" {
			return []byte("/data\\dtest(/.*)?  gen_context(system_u:object_r:usr_t:s0)"), nil
		}
		return []byte{}, nil
	}
	_, err := mgr.ensureTreeFcontext(context.Background(), "/data", macBoundaryDirectory)
	if err == nil {
		t.Fatal("expected error for unknown escape \\d")
	}
	if !strings.Contains(err.Error(), "unclassifiable") {
		t.Errorf("expected 'unclassifiable' in error, got: %v", err)
	}
}

func TestUnknownEscapeBackslashW(t *testing.T) {
	// \w is a PCRE escape, not generated by escapeFcontextPath.
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "fcontext" && args[1] == "-l" {
			return []byte("/data\\wtest(/.*)?  gen_context(system_u:object_r:usr_t:s0)"), nil
		}
		return []byte{}, nil
	}
	_, err := mgr.ensureTreeFcontext(context.Background(), "/data", macBoundaryDirectory)
	if err == nil {
		t.Fatal("expected error for unknown escape \\w")
	}
	if !strings.Contains(err.Error(), "unclassifiable") {
		t.Errorf("expected 'unclassifiable' in error, got: %v", err)
	}
}

func TestUnknownEscapeBackslashS(t *testing.T) {
	// \s is a PCRE escape, not generated by escapeFcontextPath.
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "fcontext" && args[1] == "-l" {
			return []byte("/data\\stest(/.*)?  gen_context(system_u:object_r:usr_t:s0)"), nil
		}
		return []byte{}, nil
	}
	_, err := mgr.ensureTreeFcontext(context.Background(), "/data", macBoundaryDirectory)
	if err == nil {
		t.Fatal("expected error for unknown escape \\s")
	}
	if !strings.Contains(err.Error(), "unclassifiable") {
		t.Errorf("expected 'unclassifiable' in error, got: %v", err)
	}
}

func TestUnknownEscapeBackslashX2f(t *testing.T) {
	// \x2f is a PCRE hex escape, not generated by escapeFcontextPath.
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "fcontext" && args[1] == "-l" {
			return []byte("/data\\x2ftest(/.*)?  gen_context(system_u:object_r:usr_t:s0)"), nil
		}
		return []byte{}, nil
	}
	_, err := mgr.ensureTreeFcontext(context.Background(), "/data", macBoundaryDirectory)
	if err == nil {
		t.Fatal("expected error for unknown escape \\x2f")
	}
	if !strings.Contains(err.Error(), "unclassifiable") {
		t.Errorf("expected 'unclassifiable' in error, got: %v", err)
	}
}

func TestUnknownEscapeBackslashQ(t *testing.T) {
	// \Q is a PCRE quoting escape, not generated by escapeFcontextPath.
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "fcontext" && args[1] == "-l" {
			return []byte("/data\\Qtest\\E(/.*)?  gen_context(system_u:object_r:usr_t:s0)"), nil
		}
		return []byte{}, nil
	}
	_, err := mgr.ensureTreeFcontext(context.Background(), "/data", macBoundaryDirectory)
	if err == nil {
		t.Fatal("expected error for unknown escape \\Q")
	}
	if !strings.Contains(err.Error(), "unclassifiable") {
		t.Errorf("expected 'unclassifiable' in error, got: %v", err)
	}
}

// --- Item 2: equivalence record parsing and overlap ---

func TestParseEquivalenceRedirect(t *testing.T) {
	tests := []struct {
		line            string
		wantDest        string
		wantSource      string
		wantEquivalence bool
	}{
		{
			"/unrelated = /other",
			"/unrelated",
			"/other",
			true,
		},
		{
			"/data/sub = /other",
			"/data/sub",
			"/other",
			true,
		},
		{
			"/data = /other",
			"/data",
			"/other",
			true,
		},
		{
			"/other = /data",
			"/other",
			"/data",
			true,
		},
		{
			"not-an-equivalence",
			"",
			"",
			false,
		},
		{
			"/data(/.*)?  gen_context(system_u:object_r:usr_t:s0)",
			"",
			"",
			false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.line, func(t *testing.T) {
			got, ok := parseFcontextLine(tc.line)
			if tc.wantEquivalence {
				if !ok {
					t.Fatalf("expected parse success for %q", tc.line)
				}
				if !got.isEquivalence {
					t.Errorf("expected equivalence for %q", tc.line)
				}
				if got.equivalenceDest != tc.wantDest {
					t.Errorf("dest = %q, want %q", got.equivalenceDest, tc.wantDest)
				}
				if got.equivalenceSource != tc.wantSource {
					t.Errorf("source = %q, want %q", got.equivalenceSource, tc.wantSource)
				}
			} else {
				// Should not be parsed as equivalence redirect.
				if ok && got.isEquivalence && got.equivalenceDest != "" {
					t.Errorf("should not be equivalence redirect for %q", tc.line)
				}
			}
		})
	}
}

func TestEquivalenceDisjointAllowed(t *testing.T) {
	// /unrelated = /other with boundary=/data => allowed.
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "fcontext" && args[1] == "-l" {
			return []byte("/unrelated = /other"), nil
		}
		return []byte{}, nil
	}
	mgr.readPathCon = func(path string) (string, error) {
		return selinuxWorkspaceType, nil
	}
	created, err := mgr.ensureTreeFcontext(context.Background(), "/data", macBoundaryDirectory)
	if err != nil {
		t.Fatalf("disjoint equivalence should be allowed, got: %v", err)
	}
	if !created {
		t.Error("expected newly created mapping")
	}
}

func TestEquivalenceDestEqualsBoundary(t *testing.T) {
	// /data = /other => reject (DEST equals boundary).
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "fcontext" && args[1] == "-l" {
			return []byte("/data = /other"), nil
		}
		return []byte{}, nil
	}
	_, err := mgr.ensureTreeFcontext(context.Background(), "/data", macBoundaryDirectory)
	if err == nil {
		t.Fatal("expected error for equivalence DEST equals boundary")
	}
	if !strings.Contains(err.Error(), "equivalence") {
		t.Errorf("expected 'equivalence' in error, got: %v", err)
	}
}

func TestEquivalenceDestDescendantOfBoundary(t *testing.T) {
	// /data/sub = /other => reject (DEST is descendant of boundary).
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "fcontext" && args[1] == "-l" {
			return []byte("/data/sub = /other"), nil
		}
		return []byte{}, nil
	}
	_, err := mgr.ensureTreeFcontext(context.Background(), "/data", macBoundaryDirectory)
	if err == nil {
		t.Fatal("expected error for equivalence DEST descendant of boundary")
	}
	if !strings.Contains(err.Error(), "equivalence") {
		t.Errorf("expected 'equivalence' in error, got: %v", err)
	}
}

func TestEquivalenceSourceEqualsBoundary(t *testing.T) {
	// /other = /data => reject (SOURCE equals boundary).
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "fcontext" && args[1] == "-l" {
			return []byte("/other = /data"), nil
		}
		return []byte{}, nil
	}
	_, err := mgr.ensureTreeFcontext(context.Background(), "/data", macBoundaryDirectory)
	if err == nil {
		t.Fatal("expected error for equivalence SOURCE equals boundary")
	}
	if !strings.Contains(err.Error(), "equivalence") {
		t.Errorf("expected 'equivalence' in error, got: %v", err)
	}
}

func TestEquivalenceSourceDescendantOfBoundary(t *testing.T) {
	// /other = /data/sub => reject (SOURCE is descendant of boundary).
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "fcontext" && args[1] == "-l" {
			return []byte("/other = /data/sub"), nil
		}
		return []byte{}, nil
	}
	_, err := mgr.ensureTreeFcontext(context.Background(), "/data", macBoundaryDirectory)
	if err == nil {
		t.Fatal("expected error for equivalence SOURCE descendant of boundary")
	}
	if !strings.Contains(err.Error(), "equivalence") {
		t.Errorf("expected 'equivalence' in error, got: %v", err)
	}
}

func TestEquivalenceDestAncestorOfBoundary(t *testing.T) {
	// /parent = /other with boundary=/parent/data => reject (DEST is ancestor of boundary).
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "fcontext" && args[1] == "-l" {
			return []byte("/parent = /other"), nil
		}
		return []byte{}, nil
	}
	_, err := mgr.ensureTreeFcontext(context.Background(), "/parent/data", macBoundaryDirectory)
	if err == nil {
		t.Fatal("expected error for equivalence DEST ancestor of boundary")
	}
	if !strings.Contains(err.Error(), "equivalence") {
		t.Errorf("expected 'equivalence' in error, got: %v", err)
	}
}

func TestEquivalenceSourceAncestorOfBoundary(t *testing.T) {
	// /other = /parent with boundary=/parent/data => reject (SOURCE is ancestor of boundary).
	mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
	mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "fcontext" && args[1] == "-l" {
			return []byte("/other = /parent"), nil
		}
		return []byte{}, nil
	}
	_, err := mgr.ensureTreeFcontext(context.Background(), "/parent/data", macBoundaryDirectory)
	if err == nil {
		t.Fatal("expected error for equivalence SOURCE ancestor of boundary")
	}
	if !strings.Contains(err.Error(), "equivalence") {
		t.Errorf("expected 'equivalence' in error, got: %v", err)
	}
}

func TestSELinuxWorkspaceTypeConstant(t *testing.T) {
	if selinuxWorkspaceType != "docker_helper_workspace_t" {
		t.Errorf("selinuxWorkspaceType = %q, want %q", selinuxWorkspaceType, "docker_helper_workspace_t")
	}
}

// --- Fcontext regex no over-match ---

func TestFcontextRegexNoOverMatch(t *testing.T) {
	if pattern := fcontextPatternFor("/data", macBoundaryDirectory); pattern != "/data(/.*)?" {
		t.Errorf("pattern = %q, want %q", pattern, "/data(/.*)?")
	}
	if pattern := fcontextPatternFor("/data.test", macBoundaryDirectory); pattern != "/data\\.test(/.*)?" {
		t.Errorf("pattern = %q, want %q", pattern, "/data\\.test(/.*)?")
	}
}

// --- Packaging: semanage dependency ---

func TestRPMRequiresSemanageProvider(t *testing.T) {
	data, err := os.ReadFile("packaging/nfpm.yaml")
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	if !strings.Contains(content, "policycoreutils-python-utils") {
		t.Error("RPM must depend on policycoreutils-python-utils (provides semanage)")
	}
}

// =============================================================================
// SELinux "/" root-boundary regression tests
//
// These tests prove fail-closed behavior when an operator-local resource
// rooted at "/" overlaps a requested workspace. The canonical root-first
// containment API (pathStrictlyWithin) correctly treats "/" as an ancestor
// of every path.
// =============================================================================

func TestSELinuxRootSlashConflictingFcontext(t *testing.T) {
	// An operator-local fcontext rule at "/" must conflict with any workspace.
	// pathStrictlyWithin treats "/" as an ancestor of "/data".
	mgr := &selinuxFcontextManager{
		semanagePath:   "/usr/sbin/semanage",
		restoreconPath: "/usr/sbin/restorecon",
		runCommand: func(_ context.Context, cmd string, args ...string) ([]byte, error) {
			if args[0] == "fcontext" {
				// Simulate an existing rule at "/" that maps to a different type.
				return []byte("/(/.*)?  gen_context(system_u:object_r:default_t:s0)"), nil
			}
			return nil, nil
		},
		readPathCon: func(path string) (string, error) {
			return "docker_helper_workspace_t", nil
		},
		selinuxActive: func() (bool, bool, error) {
			return true, true, nil
		},
		readMountinfo: func() ([]byte, error) { return []byte{}, nil },
		acquireLock: func() (func() error, error) {
			return func() error { return nil }, nil
		},
		procfsUsable: func() error { return nil },
	}

	// /data is a proper descendant of "/". The "/" rule must conflict.
	_, err := mgr.ensureTreeFcontext(context.Background(), "/data", macBoundaryDirectory)
	if err == nil {
		t.Fatal("ensureTreeFcontext must fail when operator-local rule at / overlaps /data")
	}
	if !strings.Contains(err.Error(), "ancestor") {
		t.Errorf("expected ancestor error, got: %v", err)
	}
}

func TestSELinuxRootSlashEquivalenceOverlap(t *testing.T) {
	// A redirect-style equivalence at "/" must overlap any workspace.
	mgr := &selinuxFcontextManager{
		semanagePath:   "/usr/sbin/semanage",
		restoreconPath: "/usr/sbin/restorecon",
		runCommand: func(_ context.Context, cmd string, args ...string) ([]byte, error) {
			if args[0] == "fcontext" {
				// Simulate a redirect-style equivalence: / = /some/other/path
				return []byte("/ = /var/lib/some-namespace\n"), nil
			}
			return nil, nil
		},
		readPathCon: func(path string) (string, error) {
			return "docker_helper_workspace_t", nil
		},
		selinuxActive: func() (bool, bool, error) {
			return true, true, nil
		},
		readMountinfo: func() ([]byte, error) { return []byte{}, nil },
		acquireLock: func() (func() error, error) {
			return func() error { return nil }, nil
		},
		procfsUsable: func() error { return nil },
	}

	// /data must conflict with the equivalence at "/".
	_, err := mgr.ensureTreeFcontext(context.Background(), "/data", macBoundaryDirectory)
	if err == nil {
		t.Fatal("ensureTreeFcontext must fail when equivalence at / overlaps /data")
	}
	if !strings.Contains(err.Error(), "overlaps") {
		t.Errorf("expected overlap error, got: %v", err)
	}
}

func TestSELinuxRootSlashEquivalenceSourceOverlap(t *testing.T) {
	// An equivalence where SOURCE is "/" must overlap any workspace.
	mgr := &selinuxFcontextManager{
		semanagePath:   "/usr/sbin/semanage",
		restoreconPath: "/usr/sbin/restorecon",
		runCommand: func(_ context.Context, cmd string, args ...string) ([]byte, error) {
			if args[0] == "fcontext" {
				// /some/dest = /
				return []byte("/some/dest = /\n"), nil
			}
			return nil, nil
		},
		readPathCon: func(path string) (string, error) {
			return "docker_helper_workspace_t", nil
		},
		selinuxActive: func() (bool, bool, error) {
			return true, true, nil
		},
		readMountinfo: func() ([]byte, error) { return []byte{}, nil },
		acquireLock: func() (func() error, error) {
			return func() error { return nil }, nil
		},
		procfsUsable: func() error { return nil },
	}

	_, err := mgr.ensureTreeFcontext(context.Background(), "/data", macBoundaryDirectory)
	if err == nil {
		t.Fatal("ensureTreeFcontext must fail when equivalence source / overlaps /data")
	}
	if !strings.Contains(err.Error(), "overlaps") {
		t.Errorf("expected overlap error, got: %v", err)
	}
}

// TestSELinuxPolicyWorkloadMACStateAccess verifies the SELinux policy grants
// the confined daemon the durable workload-MAC state lifecycle on
// /var/lib/docker-helper (docker_helper_state_t): directory create/rmdir for
// the workload-mac state root and per-operation directories, and file rename
// for the crash-safe ownership-record commit. Without the dir create grant
// the daemon fails startup on the enforcing guest with
// "mkdir /var/lib/docker-helper/workload-mac: permission denied".
func TestSELinuxPolicyWorkloadMACStateAccess(t *testing.T) {
	data, err := os.ReadFile("packaging/selinux/docker-helper.te")
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	if !strings.Contains(content, "allow docker_helper_t docker_helper_state_t:dir { getattr search read open write add_name remove_name create rmdir };") {
		t.Error("SELinux policy must grant dir create/rmdir on docker_helper_state_t for the durable workload-MAC state lifecycle")
	}
	if !strings.Contains(content, "allow docker_helper_t docker_helper_state_t:file { create read write open getattr setattr lock unlink rename };") {
		t.Error("SELinux policy must grant file rename on docker_helper_state_t for the crash-safe ownership-record commit")
	}
}

// TestSELinuxPolicyBindfsProjectionMount proves the shipped SELinux mount
// mechanics of the bindfs read-only projection backend. With the fixed
// context= mount option the mounted superblock carries the projection
// context itself (docker_helper_ro_projection_t), so mount/unmount/getattr
// must be granted for that type in addition to the fuse filesystem type;
// without it the FUSE mount fails closed with EACCES under enforcing
// SELinux and the read-only projection backend is unreachable.
func TestSELinuxPolicyBindfsProjectionMount(t *testing.T) {
	data, err := os.ReadFile("packaging/selinux/docker-helper.te")
	if err != nil {
		t.Fatal(err)
	}
	content := strings.Join(strings.Fields(string(data)), " ")
	for _, rule := range []string{
		"allow docker_helper_t docker_helper_bindfs_exec_t:file { getattr open read execute execute_no_trans map };",
		"allow docker_helper_t fuse_device_t:chr_file { getattr open read write ioctl };",
		"allow docker_helper_t fusefs_t:filesystem { mount unmount getattr relabelfrom };",
		"allow docker_helper_t docker_helper_ro_projection_t:filesystem { mount unmount getattr relabelto relabelfrom };",
		"class filesystem { mount remount unmount getattr associate mounton relabelfrom relabelto };",
		"allow docker_helper_ro_projection_t fusefs_t:filesystem associate;",
		"allow docker_helper_t docker_helper_runtime_t:dir { mounton };",
		"allow docker_helper_t self:capability { dac_read_search dac_override sys_admin };",
		"allow docker_helper_t self:capability fowner;",
		"allow docker_helper_t self:capability setuid;",
		"allow docker_helper_t mount_exec_t:file { execute execute_no_trans read open };",
		"allow docker_helper_t mount_var_run_t:dir { search };",
		"allow docker_helper_t mount_var_run_t:file { getattr read open };",
		"class capability { dac_read_search dac_override sys_admin fowner setuid setgid mknod };",
	} {
		if !strings.Contains(content, rule) {
			t.Errorf("SELinux policy must grant: %s", rule)
		}
	}
	if strings.Contains(content, "domain_auto_trans docker_helper_t docker_helper_bindfs_exec_t") ||
		strings.Contains(content, "type_transition docker_helper_t docker_helper_bindfs_exec_t") {
		t.Error("bindfs must stay in the daemon domain (execute_no_trans), not transition to its own domain")
	}
	// The libfuse mtab/utab bookkeeping grants are exact and evidence-bounded
	// (runs 37764641564, 37778527524 and 37784360967): the setuid capability
	// is for the forked mtab-bookkeeping child of the bindfs worker,
	// mount_exec_t:file carries exactly the same-domain execution set
	// (execute/execute_no_trans plus the kernel's ELF read/open), and
	// mount_var_run_t:file carries exactly the read set. The utab
	// writability probe of that child is SUPPRESSED, not granted (Step-7
	// experiment, run 37832314572: with file write granted the utab record
	// still never appears — the mount has no userspace options, so libmount
	// never writes an entry): the dontaudit removes the recurring probe AVC
	// while the write check stays denied. Nothing broader is granted: no
	// distro mount domain, no new type transitions, no further mount_exec_t
	// or mount_var_run_t permissions (in particular no write/create/unlink/
	// rename allow on the utab file), no directory write (mount_var_run_t:dir
	// stays the bare search singleton), no bin_t same-domain execution, and
	// no unproven capabilities such as setgid.
	if strings.Contains(content, "mount_t") {
		t.Error("the helper must not reference the distro mount domain (no transition into a more privileged domain for the setuid /bin/mount)")
	}
	if strings.Contains(content, "type_transition docker_helper_t mount_exec_t") {
		t.Error("the mtab bookkeeping must not add a type_transition on mount_exec_t")
	}
	lines := strings.Split(string(data), "\n")
	capPerms := map[string]bool{}
	mountExecRules := 0
	mountVarRunAllowRules := 0
	mountVarRunDontauditRules := 0
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "allow docker_helper_t self:capability") {
			rest := strings.TrimSpace(strings.TrimPrefix(line, "allow docker_helper_t self:capability"))
			rest = strings.TrimSuffix(rest, ";")
			if strings.HasPrefix(rest, "{") {
				rest = strings.TrimSpace(strings.Trim(rest, "{}"))
				for _, p := range strings.Fields(rest) {
					capPerms[p] = true
				}
				continue
			}
			capPerms[rest] = true
			continue
		}
		if strings.HasPrefix(line, "allow docker_helper_t mount_exec_t:file") {
			mountExecRules++
			if line != "allow docker_helper_t mount_exec_t:file { execute execute_no_trans read open };" {
				t.Errorf("mount_exec_t:file must be granted exactly for the evidenced execution set, got: %s", line)
			}
		}
		// The mount_var_run_t boundary: exactly the two canonical allow rules
		// (the bare dir search singleton and the utab read set) plus the one
		// dontaudit probe suppression — any other allow (write, directory
		// write, create, unlink, rename, any other class) or any other
		// dontaudit is a boundary break, not a variation.
		if strings.HasPrefix(line, "allow docker_helper_t mount_var_run_t:") {
			mountVarRunAllowRules++
			if line != "allow docker_helper_t mount_var_run_t:dir { search };" &&
				line != "allow docker_helper_t mount_var_run_t:file { getattr read open };" {
				t.Errorf("mount_var_run_t allow rules must stay exactly the bare dir search singleton and the utab read set (no write, directory write, create, unlink or rename), got: %s", line)
			}
		}
		if strings.HasPrefix(line, "dontaudit docker_helper_t mount_var_run_t:") {
			mountVarRunDontauditRules++
			if line != "dontaudit docker_helper_t mount_var_run_t:file write;" {
				t.Errorf("the utab writability probe must be suppressed by exactly the one dontaudit rule, got: %s", line)
			}
		}
		if strings.HasPrefix(line, "allow docker_helper_t bin_t:file") && strings.Contains(line, "execute_no_trans") {
			t.Errorf("same-domain execution of generic bin_t binaries must stay forbidden, got: %s", line)
		}
	}
	if mountExecRules != 1 {
		t.Errorf("there must be exactly one mount_exec_t:file allow rule, got %d", mountExecRules)
	}
	if mountVarRunAllowRules != 2 {
		t.Errorf("there must be exactly two mount_var_run_t allow rules (dir search singleton + file read set), got %d", mountVarRunAllowRules)
	}
	if mountVarRunDontauditRules != 1 {
		t.Errorf("there must be exactly one mount_var_run_t dontaudit rule (the writability probe suppression), got %d", mountVarRunDontauditRules)
	}
	if strings.Contains(content, "docker_helper_container_t mount_var_run_t") {
		t.Error("docker_helper_container_t must have no mount_var_run_t access (the utab bookkeeping is daemon-domain only)")
	}
	wantCaps := map[string]bool{"dac_read_search": true, "dac_override": true, "sys_admin": true, "fowner": true, "setuid": true, "mknod": true}
	for p := range wantCaps {
		if !capPerms[p] {
			t.Errorf("docker_helper_t capability grants must include %s", p)
		}
	}
	for p := range capPerms {
		if !wantCaps[p] {
			t.Errorf("unexpected docker_helper_t capability grant (unproven): %s", p)
		}
	}
}

// TestSELinuxPolicyCompiledUtabBoundaryParity compiles the shipped module with
// checkmodule and proves the COMPILED policy carries exactly the source-pinned
// utab boundary — both directions of the parity:
//   - every pinned rule is present in the compiled CIL (the compiled module is
//     what the kernel enforces, so a source pin without a compiled counterpart
//     proves nothing);
//   - the compiled CIL contains NO other allow rule toward mount_var_run_t and
//     no other dontaudit rule toward it (an effective permission that the
//     source sweep would miss cannot hide in the compiled output).
//
// Skipped when checkmodule is unavailable (the plain go test run stays
// independent of the SELinux toolchain; the packaging-integration mode requires
// it).
func TestSELinuxPolicyCompiledUtabBoundaryParity(t *testing.T) {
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
		"(allow docker_helper_t mount_var_run_t (dir (search)))",
		"(allow docker_helper_t mount_var_run_t (file (getattr open read)))",
		"(dontaudit docker_helper_t mount_var_run_t (file (write)))",
		"(allow docker_helper_t mount_exec_t (file (execute execute_no_trans open read)))",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("compiled policy must contain: %s", want)
		}
	}
	if n := strings.Count(text, "(allow docker_helper_t mount_var_run_t "); n != 2 {
		t.Errorf("compiled policy must carry exactly two allow rules toward mount_var_run_t, got %d", n)
	}
	if n := strings.Count(text, "(dontaudit docker_helper_t mount_var_run_t "); n != 1 {
		t.Errorf("compiled policy must carry exactly one dontaudit rule toward mount_var_run_t, got %d", n)
	}
}

func TestSELinuxPolicyTrustedCATypeAndPermissions(t *testing.T) {
	data, err := os.ReadFile("packaging/selinux/docker-helper.te")
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	// Dedicated CA type declaration.
	if !strings.Contains(content, "type docker_helper_trusted_ca_t, file_type;") {
		t.Error("policy must declare type docker_helper_trusted_ca_t")
	}
	// Type transitions for dynamic creation.
	if !strings.Contains(content, "type_transition docker_helper_t docker_helper_trusted_ca_t:dir docker_helper_trusted_ca_t;") {
		t.Error("policy must have type_transition for dir")
	}
	if !strings.Contains(content, "type_transition docker_helper_t docker_helper_trusted_ca_t:file docker_helper_trusted_ca_t;") {
		t.Error("policy must have type_transition for file")
	}
	if !strings.Contains(content, "type_transition docker_helper_t docker_helper_trusted_ca_t:lnk_file docker_helper_trusted_ca_t;") {
		t.Error("policy must have type_transition for lnk_file")
	}
	// docker_helper_t management perms.
	if !strings.Contains(content, "allow docker_helper_t docker_helper_trusted_ca_t:dir { create getattr search read open write add_name remove_name setattr };") {
		t.Error("policy must grant docker_helper_t trusted_ca_t dir management")
	}
	if !strings.Contains(content, "allow docker_helper_t docker_helper_trusted_ca_t:file { create read write open getattr setattr rename unlink };") {
		t.Error("policy must grant docker_helper_t trusted_ca_t file management")
	}
	if !strings.Contains(content, "allow docker_helper_t docker_helper_trusted_ca_t:lnk_file { create read unlink getattr };") {
		t.Error("policy must grant docker_helper_t trusted_ca_t lnk_file management (incl. getattr for restorecon on restart)")
	}
	// Container read-only perms.
	if !strings.Contains(content, "allow docker_helper_container_t docker_helper_trusted_ca_t:dir { getattr search read open };") {
		t.Error("policy must grant container trusted_ca_t dir read-only")
	}
	if !strings.Contains(content, "allow docker_helper_container_t docker_helper_trusted_ca_t:file { getattr read open };") {
		t.Error("policy must grant container trusted_ca_t file read-only")
	}
	if !strings.Contains(content, "allow docker_helper_container_t docker_helper_trusted_ca_t:lnk_file { getattr read };") {
		t.Error("policy must grant container trusted_ca_t lnk_file read-only")
	}
	// .fc file-context mapping.
	fcData, err := os.ReadFile("packaging/selinux/docker-helper.fc")
	if err != nil {
		t.Fatal(err)
	}
	fcContent := string(fcData)
	if !strings.Contains(fcContent, "/run/docker-helper/trusted-ca(/.*)?") {
		t.Error("fc file must contain trusted-ca mapping")
	}
	if !strings.Contains(fcContent, "docker_helper_trusted_ca_t") {
		t.Error("fc file must map trusted-ca to docker_helper_trusted_ca_t")
	}
	// The container may reach the helper socket through the injected
	// read-only runtime directory bind (helper_socket capability), but only
	// through the exact narrow transport grants: directory traversal and
	// socket connection. No runtime file content access and no directory
	// listing/mutation is permitted.
	if !strings.Contains(content, "allow docker_helper_container_t docker_helper_runtime_t:dir { getattr search };") {
		t.Error("policy must grant container only traversal/getattr of runtime_t for the helper socket path")
	}
	if !strings.Contains(content, "allow docker_helper_container_t docker_helper_runtime_t:sock_file { getattr open read write };") {
		t.Error("policy must grant container the helper socket connect permissions")
	}
	if !strings.Contains(content, "allow docker_helper_container_t docker_helper_t:unix_stream_socket { connectto };") {
		t.Error("policy must grant container connectto to the helper daemon domain")
	}
	// No runtime file (lock/cid/mount machinery) access for the container.
	if strings.Contains(content, "allow docker_helper_container_t docker_helper_runtime_t:file") {
		t.Error("policy must NOT grant container access to runtime_t files")
	}
	// No directory listing, mutation, or broader dir access for the container.
	for _, denied := range []string{
		"allow docker_helper_container_t docker_helper_runtime_t:dir { read",
		"allow docker_helper_container_t docker_helper_runtime_t:dir { write",
		"allow docker_helper_container_t docker_helper_runtime_t:dir { open",
		"allow docker_helper_container_t docker_helper_runtime_t:dir { add_name",
		"allow docker_helper_container_t docker_helper_runtime_t:dir { remove_name",
		"allow docker_helper_container_t docker_helper_runtime_t:dir { create",
		"allow docker_helper_container_t docker_helper_runtime_t:dir { rmdir",
	} {
		if strings.Contains(content, denied) {
			t.Errorf("policy must NOT grant container %q", denied)
		}
	}
	// No other sock_file permission classes beyond the connect set.
	if strings.Contains(content, "allow docker_helper_container_t docker_helper_runtime_t:sock_file { create") ||
		strings.Contains(content, "allow docker_helper_container_t docker_helper_runtime_t:sock_file { unlink") ||
		strings.Contains(content, "allow docker_helper_container_t docker_helper_runtime_t:sock_file { setattr") {
		t.Error("policy must NOT grant container sock_file lifecycle permissions on runtime_t")
	}
	// setfiles_exec_t for restorecon without transition.
	if !strings.Contains(content, "type setfiles_exec_t;") {
		t.Error("policy must require type setfiles_exec_t")
	}
	if !strings.Contains(content, "allow docker_helper_t setfiles_exec_t:file { getattr read open execute execute_no_trans map };") {
		t.Error("policy must grant docker_helper_t setfiles_exec_t execute_no_trans")
	}
	// init_t cleanup of trusted CA tree.
	if !strings.Contains(content, "allow init_t docker_helper_trusted_ca_t:dir { write remove_name rmdir };") {
		t.Error("policy must grant init_t trusted_ca_t dir cleanup")
	}
	if !strings.Contains(content, "allow init_t docker_helper_trusted_ca_t:file { unlink };") {
		t.Error("policy must grant init_t trusted_ca_t file unlink")
	}
	if !strings.Contains(content, "allow init_t docker_helper_trusted_ca_t:lnk_file { unlink };") {
		t.Error("policy must grant init_t trusted_ca_t lnk_file unlink")
	}
	// SELinux configuration access for restorecon (with -m, no mount scan).
	if !strings.Contains(content, "type selinux_config_t;") {
		t.Error("policy must require type selinux_config_t")
	}
	if !strings.Contains(content, "type default_context_t;") {
		t.Error("policy must require type default_context_t")
	}
	if !strings.Contains(content, "type file_context_t;") {
		t.Error("policy must require type file_context_t")
	}
	if !strings.Contains(content, "allow docker_helper_t selinux_config_t:file { read open getattr };") {
		t.Error("policy must grant docker_helper_t selinux_config_t read open getattr")
	}
	if !strings.Contains(content, "allow docker_helper_t default_context_t:dir { search };") {
		t.Error("policy must grant docker_helper_t default_context_t dir search")
	}
	if !strings.Contains(content, "allow docker_helper_t default_context_t:file { read open getattr };") {
		t.Error("policy must grant docker_helper_t default_context_t file read open getattr")
	}
	if !strings.Contains(content, "allow docker_helper_t file_context_t:dir { search };") {
		t.Error("policy must grant docker_helper_t file_context_t dir search")
	}
	if !strings.Contains(content, "allow docker_helper_t file_context_t:file { read open getattr };") {
		t.Error("policy must grant docker_helper_t file_context_t file read open getattr")
	}
	// restorecon relabel grants for the trusted CA tree.
	if !strings.Contains(content, "allow docker_helper_t docker_helper_runtime_t:dir { relabelfrom };") {
		t.Error("policy must grant docker_helper_t runtime_t dir relabelfrom")
	}
	if !strings.Contains(content, "allow docker_helper_t docker_helper_trusted_ca_t:dir { relabelto };") {
		t.Error("policy must grant docker_helper_t trusted_ca_t dir relabelto")
	}
	if !strings.Contains(content, "allow docker_helper_t docker_helper_runtime_t:lnk_file { getattr relabelfrom };") {
		t.Error("policy must grant docker_helper_t runtime_t lnk_file getattr relabelfrom")
	}
	if !strings.Contains(content, "allow docker_helper_t docker_helper_trusted_ca_t:lnk_file { relabelto };") {
		t.Error("policy must grant docker_helper_t trusted_ca_t lnk_file relabelto")
	}
	if !strings.Contains(content, "allow docker_helper_t docker_helper_runtime_t:file { relabelfrom };") {
		t.Error("policy must grant docker_helper_t runtime_t file relabelfrom")
	}
	if !strings.Contains(content, "allow docker_helper_t docker_helper_trusted_ca_t:file { relabelto };") {
		t.Error("policy must grant docker_helper_t trusted_ca_t file relabelto")
	}
	// sysctl_net_t file read/open for the Go listener (proven in enforcing UAT).
	if !strings.Contains(content, "allow docker_helper_t sysctl_net_t:file { read open };") {
		t.Error("policy must grant docker_helper_t sysctl_net_t file read open")
	}
	// tmpfs_t filesystem getattr is required for restorecon -R -m to statfs()
	// the target filesystem (trusted-ca lives on tmpfs). It is NOT a mount-scan
	// permission. Proven necessary by enforcing UAT:
	//   restorecon: statfs(/run/docker-helper/trusted-ca) failed: Permission denied
	if !strings.Contains(content, "allow docker_helper_t tmpfs_t:filesystem { getattr };") {
		t.Error("policy must grant docker_helper_t tmpfs_t:filesystem getattr for restorecon statfs")
	}
	// Absence of the temporary mount-scan grants that were only needed when
	// restorecon was run without -m. Assert the exact unwanted allow rules so
	// unrelated legitimate references to these types do not cause false
	// failures. fs_t:filesystem getattr is intentionally NOT in this list: it
	// is required (and asserted separately) for the workspace recursive
	// restorecon's target-path fstatfs, mirroring the tmpfs_t rule.
	for _, absent := range []string{
		"allow docker_helper_t device_t:filesystem { getattr };",
		"allow docker_helper_t devpts_t:filesystem { getattr };",
		"allow docker_helper_t cgroup_t:filesystem { getattr };",
		"allow docker_helper_t pstore_t:filesystem { getattr };",
		"allow docker_helper_t tracefs_t:filesystem { getattr };",
		"allow docker_helper_t hugetlbfs_t:filesystem { getattr };",
		"allow docker_helper_t debugfs_t:filesystem { getattr };",
		"allow docker_helper_t debugfs_t:dir { search };",
		"allow docker_helper_t container_var_lib_t:dir { search };",
	} {
		if strings.Contains(content, absent) {
			t.Errorf("policy must NOT contain temporary mount-scan grant %s", absent)
		}
	}
}

// TestSELinuxPolicyWorkspaceRestoreconFstatfs guards the single
// filesystem:getattr grant the confined workspace restorecon requires. The
// recursive restorecon (-R -m -x) unconditionally fstatfs()es its explicit
// target path (selinux_restorecon_common), and a non-home workspace lives on
// the root filesystem (fs_t). This mirrors the trusted-CA tmpfs_t rule; it is
// a target-path statfs grant, not a mount-scan grant. Proven necessary by the
// bounded scope=selinux run AFTER the invocation was corrected to -m -x:
//
//	restorecon -R -m -x: ...: statfs(/opt/uat-ws-*) failed: Permission denied
func TestSELinuxPolicyWorkspaceRestoreconFstatfs(t *testing.T) {
	data, err := os.ReadFile("packaging/selinux/docker-helper.te")
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	if !strings.Contains(content, "allow docker_helper_t fs_t:filesystem { getattr };") {
		t.Error("policy must grant docker_helper_t fs_t:filesystem getattr for the workspace recursive restorecon target-path statfs")
	}
	if strings.Contains(content, "allow docker_helper_t fs_t:filesystem { unmount getattr };") {
		t.Error("fs_t filesystem grant must keep the mount-pin unmount and the target-path getattr as distinct narrow rules")
	}
}

// selinuxAllowRule is a parsed single-line allow rule from the shipped policy.
type selinuxAllowRule struct {
	target string
	class  string
	perms  string
}

// dockerHelperRelabelRules returns every allow rule from docker_helper_t that
// grants relabelfrom or relabelto on any class. The policy is written with one
// rule per line in the form:
//
//	allow docker_helper_t <target>:<class> { perms };
//
// so a line-based parse is sufficient and stays aligned with the shipped
// artifact. A rule not parsed this way would fail the positive assertions below
// rather than silently pass.
func dockerHelperRelabelRules(content string) []selinuxAllowRule {
	var rules []selinuxAllowRule
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "allow docker_helper_t ") {
			continue
		}
		if !strings.Contains(line, "relabelfrom") && !strings.Contains(line, "relabelto") {
			continue
		}
		rest := strings.TrimSpace(strings.TrimPrefix(line, "allow docker_helper_t "))
		colon := strings.Index(rest, ":")
		brace := strings.Index(rest, "{")
		closeBrace := strings.LastIndex(rest, "}")
		if colon < 0 || brace < 0 || brace < colon || closeBrace < brace {
			rules = append(rules, selinuxAllowRule{target: "UNPARSEABLE", class: "UNPARSEABLE", perms: rest})
			continue
		}
		rules = append(rules, selinuxAllowRule{
			target: strings.TrimSpace(rest[:colon]),
			class:  strings.TrimSpace(rest[colon+1 : brace]),
			perms:  strings.TrimSpace(rest[brace+1 : closeBrace]),
		})
	}
	return rules
}

func findRelabelRule(rules []selinuxAllowRule, target, class string) (selinuxAllowRule, bool) {
	for _, r := range rules {
		if r.target == target && r.class == class {
			return r, true
		}
	}
	return selinuxAllowRule{}, false
}

// TestSELinuxPolicyWorkspaceRelabelRules asserts the exact AVC-proven relabel
// grants for the non-home workspace lifecycle: initial usr_t ->
// docker_helper_workspace_t and teardown docker_helper_workspace_t -> usr_t.
// Each rule must grant exactly the proven permissions (getattr only where
// restorecon must read an already-labeled object's current label before
// relabeling it).
// TestSELinuxPolicyWorkspaceRelabelRules verifies the AVC-proven workspace
// relabel grants (exact source/target/class/perms).
func TestSELinuxPolicyWorkspaceRelabelRules(t *testing.T) {
	data, err := os.ReadFile("packaging/selinux/docker-helper.te")
	if err != nil {
		t.Fatal(err)
	}
	rules := dockerHelperRelabelRules(string(data))

	want := []struct {
		target, class, perms string
	}{
		{target: "usr_t", class: "dir", perms: "relabelfrom relabelto"},
		{target: "usr_t", class: "file", perms: "relabelfrom relabelto"},
		{target: "usr_t", class: "lnk_file", perms: "relabelfrom relabelto"},
		{target: "usr_t", class: "fifo_file", perms: "getattr relabelfrom relabelto"},
		{target: "docker_helper_workspace_t", class: "dir", perms: "relabelfrom relabelto"},
		{target: "docker_helper_workspace_t", class: "file", perms: "relabelfrom relabelto"},
		{target: "docker_helper_workspace_t", class: "lnk_file", perms: "getattr relabelfrom relabelto"},
		{target: "docker_helper_workspace_t", class: "fifo_file", perms: "getattr relabelfrom relabelto"},
	}
	for _, w := range want {
		got, ok := findRelabelRule(rules, w.target, w.class)
		if !ok {
			t.Errorf("policy must grant docker_helper_t %s:%s relabelfrom/relabelto", w.target, w.class)
			continue
		}
		if got.perms != w.perms {
			t.Errorf("docker_helper_t %s:%s perms = %q, want exactly %q", w.target, w.class, got.perms, w.perms)
		}
	}
}

// TestSELinuxPolicyWorkspaceRelabelObjectIdentity guards that docker_helper_t
// carries can_change_object_identity. The base policy constrains
// { create relabelfrom relabelto } on file classes to u1 == u2 unless the
// relabeling domain has that attribute; workspace objects keep the
// unconfined_u identity (restorecon without -F) while the daemon runs as
// system_u, so without the attribute the relabel is denied by the constraint
// even though the allow rules are present (proven by enforcing UAT AVCs).
func TestSELinuxPolicyWorkspaceRelabelObjectIdentity(t *testing.T) {
	data, err := os.ReadFile("packaging/selinux/docker-helper.te")
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	if !strings.Contains(content, "attribute can_change_object_identity;") {
		t.Error("policy must require attribute can_change_object_identity in its require block")
	}
	if !strings.Contains(content, "typeattribute docker_helper_t can_change_object_identity;") {
		t.Error("docker_helper_t must carry the can_change_object_identity attribute so the workspace relabel is not blocked by the base u1 == u2 constraint")
	}
}

// TestSELinuxPolicyNoFileTypeRelabel guards against granting relabelfrom or
// relabelto through the file_type attribute instead of the concrete types.
// A file_type-attribute relabel would be broader than the AVC-proven grant.
func TestSELinuxPolicyNoFileTypeRelabel(t *testing.T) {
	data, err := os.ReadFile("packaging/selinux/docker-helper.te")
	if err != nil {
		t.Fatal(err)
	}
	rules := dockerHelperRelabelRules(string(data))
	for _, r := range rules {
		if r.target == "file_type" {
			t.Errorf("policy must NOT grant relabel permissions via the file_type attribute: %s:%s {%s}", r.target, r.class, r.perms)
		}
	}
}

// TestSELinuxPolicyNoUnprovenClassRelabel guards that the workspace relabel
// grants stay confined to the AVC-proven object classes (dir/file/lnk_file/
// fifo_file). sock_file/chr_file/blk_file relabel on usr_t or
// docker_helper_workspace_t is not evidenced and must not be granted.
// It also guards that usr_t:lnk_file getattr is not added (not denied in the
// permissive evidence run; must be proven by an enforcing run before shipping).
func TestSELinuxPolicyNoUnprovenClassRelabel(t *testing.T) {
	data, err := os.ReadFile("packaging/selinux/docker-helper.te")
	if err != nil {
		t.Fatal(err)
	}
	rules := dockerHelperRelabelRules(string(data))
	for _, r := range rules {
		if r.target != "usr_t" && r.target != "docker_helper_workspace_t" {
			continue
		}
		switch r.class {
		case "sock_file", "chr_file", "blk_file":
			t.Errorf("policy must NOT grant relabel permissions on unproven class %s (target %s): {%s}", r.class, r.target, r.perms)
		}
		if r.target == "usr_t" && r.class == "lnk_file" && strings.Contains(r.perms, "getattr") {
			t.Error("policy must NOT grant usr_t:lnk_file getattr (not proven needed by an enforcing run)")
		}
	}
}

// TestSELinuxAdminTokenFileContexts proves the exact admin-token replacement
// labeling contract: only the canonical admin.token and the ONE fixed
// staging pathname carry docker_helper_admin_token_t, both exact rules
// precede the generic config-tree rule (file_contexts match first), and the
// generic rule keeps every other config path — config.json included — on
// docker_helper_config_t.
func TestSELinuxAdminTokenFileContexts(t *testing.T) {
	data, err := os.ReadFile("packaging/selinux/docker-helper.fc")
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)

	genericRule := "/etc/docker-helper(/.*)?"
	genericIndex := strings.Index(content, genericRule)
	if genericIndex < 0 {
		t.Fatalf("generic config-tree rule missing from %s", "packaging/selinux/docker-helper.fc")
	}
	exactRe := map[string]*regexp.Regexp{
		"/etc/docker-helper/admin.token":      regexp.MustCompile(`(?m)^/etc/docker-helper/admin\.token\s+--\s+system_u:object_r:docker_helper_admin_token_t:s0$`),
		"/etc/docker-helper/.admin-token.new": regexp.MustCompile(`(?m)^/etc/docker-helper/\.admin-token\.new\s+--\s+system_u:object_r:docker_helper_admin_token_t:s0$`),
	}
	for _, exact := range []string{"/etc/docker-helper/admin.token", "/etc/docker-helper/.admin-token.new"} {
		loc := exactRe[exact].FindStringIndex(content)
		if loc == nil {
			t.Fatalf("exact admin-token file-context rule missing: %s", exact)
		}
		if loc[0] > genericIndex {
			t.Errorf("exact admin-token rule must precede the generic config-tree rule: %s", exact)
		}
	}

	// The exact rules must be the ONLY admin_token_t file-context rules.
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.Contains(line, "docker_helper_admin_token_t") &&
			!strings.Contains(line, "/etc/docker-helper/admin.token") &&
			!strings.Contains(line, "/etc/docker-helper/.admin-token.new") {
			t.Errorf("unexpected admin-token file-context rule beyond the exact pathnames: %s", line)
		}
	}
}

// TestSELinuxPolicyAdminTokenReplacement proves the SC1/H6 policy contract
// on the daemon domain: the token replacement lifecycle is expressed as
// permissions on the dedicated docker_helper_admin_token_t type plus the
// exact filename transition for the fixed staging pathname, while
// docker_helper_config_t:file stays strictly read-only and the config
// directory receives only the namespace operations the staged replacement
// requires.
func TestSELinuxPolicyAdminTokenReplacement(t *testing.T) {
	data, err := os.ReadFile("packaging/selinux/docker-helper.te")
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)

	if !strings.Contains(content, "type docker_helper_admin_token_t, file_type;") {
		t.Error("policy must define docker_helper_admin_token_t as file_type")
	}

	// The token type carries the full replacement lifecycle.
	wantAllow := "allow docker_helper_t docker_helper_admin_token_t:file { create open read write getattr setattr rename unlink };"
	if !strings.Contains(content, wantAllow) {
		t.Errorf("policy must grant the token replacement lifecycle: %s", wantAllow)
	}

	// The staging object is labeled through the exact filename transition only.
	wantTransition := `type_transition docker_helper_t docker_helper_config_t:file docker_helper_admin_token_t ".admin-token.new";`
	if !strings.Contains(content, wantTransition) {
		t.Errorf("policy must use the exact filename transition: %s", wantTransition)
	}
	if strings.Contains(content, `type_transition docker_helper_t docker_helper_config_t:file docker_helper_admin_token_t;`) {
		t.Error("policy must not add a generic (unnamed) transition of config-dir files to the token type")
	}

	// docker_helper_config_t:file stays strictly read-only: no create,
	// write, rename, unlink, or append on config_t files.
	for _, fileLine := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(fileLine)
		if !strings.HasPrefix(trimmed, "allow docker_helper_t docker_helper_config_t:file ") {
			continue
		}
		if strings.Contains(trimmed, "create") || strings.Contains(trimmed, "write") ||
			strings.Contains(trimmed, "rename") || strings.Contains(trimmed, "unlink") ||
			strings.Contains(trimmed, "append") {
			t.Errorf("docker_helper_config_t:file must stay read-only, got: %s", trimmed)
		}
	}

	// The config directory receives only the namespace operations the staged
	// replacement requires: the pre-existing search plus exactly
	// write/add_name/remove_name, and nothing beyond that.
	foundDirOps := ""
	for _, dirLine := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(dirLine)
		if strings.HasPrefix(trimmed, "allow docker_helper_t docker_helper_config_t:dir ") {
			foundDirOps += " " + trimmed
		}
	}
	if !strings.Contains(foundDirOps, "{ search }") {
		t.Error("policy must keep the config directory search permission")
	}
	if !strings.Contains(foundDirOps, "{ write add_name remove_name };") {
		t.Errorf("policy must grant exactly the config-directory namespace operations, got: %s", foundDirOps)
	}
	for _, extra := range []string{"create", "rmdir", "rename", "relabelto", "relabelfrom"} {
		if strings.Contains(foundDirOps, extra) {
			t.Errorf("config directory must not receive %q beyond the token replacement namespace operations", extra)
		}
	}
}

// TestC3RecursiveWorkspaceRelabelFailsClosedWithoutRealProcfs is the
// fail-closed proof for the runtime prerequisite: when /proc is not provably
// real procfs (the filesystem-identity seam refuses), the recursive workspace
// relabel is refused BEFORE the restorecon command — zero restorecon
// invocations — no workspace label transition is reported successful, and the
// fresh-boundary path never adds an fcontext rule (no half-applied ownership
// state). The refusal error is bounded and actionable. The idempotent
// existing-rule path and the removal rollback path are refused at the same
// owner without touching any state.
func TestC3RecursiveWorkspaceRelabelFailsClosedWithoutRealProcfs(t *testing.T) {
	procfsErr := errors.New("/proc is not procfs (filesystem type 0x9fa2)")

	t.Run("fresh boundary: zero restorecon calls, no rule added", func(t *testing.T) {
		var runCalls [][]string
		mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
		mgr.semanagePath = semanagePath
		mgr.restoreconPath = restoreconPath
		mgr.procfsUsable = func() error { return procfsErr }
		mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
			runCalls = append(runCalls, append([]string{cmd}, args...))
			return []byte{}, nil
		}
		mgr.readPathCon = func(path string) (string, error) {
			t.Error("verifyActualType must not run when the relabel is refused")
			return selinuxWorkspaceType, nil
		}

		created, err := mgr.ensureTreeFcontext(context.Background(), "/data", macBoundaryDirectory)
		if err == nil {
			t.Fatal("workspace label transition must not succeed without real procfs")
		}
		if created {
			t.Error("no successful transition may be reported")
		}
		for _, c := range runCalls {
			if strings.Contains(c[0], "restorecon") {
				t.Errorf("recursive restorecon must not be invoked, got: %v", c)
			}
			if c[0] == semanagePath && len(c) > 2 && c[2] == "-a" {
				t.Errorf("no fcontext rule may be added without real procfs (no half-applied state), got: %v", c)
			}
		}
		if !strings.Contains(err.Error(), "procfs") || !strings.Contains(err.Error(), "/data") {
			t.Errorf("refusal must be bounded and actionable (procfs + the tree), got: %v", err)
		}
	})

	t.Run("existing rule: refusal leaves the rule untouched", func(t *testing.T) {
		var runCalls [][]string
		mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
		mgr.semanagePath = semanagePath
		mgr.restoreconPath = restoreconPath
		mgr.procfsUsable = func() error { return procfsErr }
		mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
			runCalls = append(runCalls, append([]string{cmd}, args...))
			if len(args) > 0 && args[0] == "fcontext" && args[1] == "-l" {
				return []byte("/data(/.*)?  gen_context(system_u:object_r:docker_helper_workspace_t:s0)"), nil
			}
			return []byte{}, nil
		}
		mgr.readPathCon = func(path string) (string, error) {
			return selinuxWorkspaceType, nil
		}

		created, err := mgr.ensureTreeFcontext(context.Background(), "/data", macBoundaryDirectory)
		if err == nil {
			t.Fatal("idempotent relabel must be refused without real procfs")
		}
		if created {
			t.Error("no successful transition may be reported")
		}
		for _, c := range runCalls {
			if strings.Contains(c[0], "restorecon") {
				t.Errorf("recursive restorecon must not be invoked, got: %v", c)
			}
		}
	})

	t.Run("removal rollback relabel: refusal without relabel", func(t *testing.T) {
		var runCalls [][]string
		mgr := newTestManager(func() (bool, bool, error) { return true, true, nil })
		mgr.semanagePath = semanagePath
		mgr.restoreconPath = restoreconPath
		mgr.procfsUsable = func() error { return procfsErr }
		mgr.runCommand = func(_ context.Context, cmd string, args ...string) ([]byte, error) {
			runCalls = append(runCalls, append([]string{cmd}, args...))
			return []byte{}, nil
		}

		err := mgr.removeFcontextBoundary(context.Background(), "/data", macBoundaryDirectory)
		if err == nil {
			t.Fatal("removal rollback relabel must be refused without real procfs")
		}
		for _, c := range runCalls {
			if strings.Contains(c[0], "restorecon") {
				t.Errorf("recursive restorecon must not be invoked, got: %v", c)
			}
		}
		if !strings.Contains(err.Error(), "procfs") {
			t.Errorf("refusal must be bounded and actionable, got: %v", err)
		}
	})
}

// TestC3ProcfsUsableForRestoreconAcceptsRealProcfs proves the real procfs
// owner accepts the normal Linux runtime (statfs filesystem identity
// PROC_SUPER_MAGIC) and is the single function the workspace relabel owner
// consumes.
func TestC3ProcfsUsableForRestoreconAcceptsRealProcfs(t *testing.T) {
	if err := procfsUsableForRestorecon(); err != nil {
		t.Fatalf("real procfs must be accepted, got: %v", err)
	}
}

// TestReadPathSELinuxTypeCanonicalNULForms drives the production reader
// through the shared xattr decoder: the no-NUL and one-terminal-NUL raw
// forms extract the identical type, while empty, NUL-only, embedded-NUL,
// and multi-NUL raw values are refused instead of silently decoded.
func TestReadPathSELinuxTypeCanonicalNULForms(t *testing.T) {
	orig := lgetxattrSELinuxRaw
	t.Cleanup(func() { lgetxattrSELinuxRaw = orig })

	const fullContext = "system_u:object_r:docker_helper_workspace_t:s0:c1"
	cases := []struct {
		name    string
		raw     string
		want    string
		wantErr bool
	}{
		{"canonical without NUL", fullContext, "docker_helper_workspace_t", false},
		{"one terminal NUL", fullContext + "\x00", "docker_helper_workspace_t", false},
		{"empty", "", "", true},
		{"only NUL", "\x00", "", true},
		{"embedded NUL", "system_u\x00:object_r:docker_helper_workspace_t:s0:c1", "", true},
		{"two trailing NULs", fullContext + "\x00\x00", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lgetxattrSELinuxRaw = func(string) ([]byte, error) { return []byte(tc.raw), nil }
			got, err := readPathSELinuxType("/labeled")
			if tc.wantErr {
				if err == nil {
					t.Fatalf("readPathSELinuxType(raw %q) = %q, want an error", tc.raw, got)
				}
				if !errors.Is(err, errSELinuxXattrEncoding) {
					t.Fatalf("readPathSELinuxType(raw %q) error = %v, want errSELinuxXattrEncoding", tc.raw, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("readPathSELinuxType(raw %q): unexpected error: %v", tc.raw, err)
			}
			if got != tc.want {
				t.Errorf("readPathSELinuxType(raw %q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

// TestSELinuxPolicyDevprepFileContext pins the R7 P21-E-R3-P1 dev-prep
// file-context row: the exact more-specific spelling for the dev-prep
// subtree, the devprep type at the uncategorized level, and its placement
// relative to the generic state row (the specific stem must exist exactly
// once; the generic state row must remain — restorecon's longest-stem
// match selects the devprep row for dev-prep paths and the state row for
// everything else).
func TestSELinuxPolicyDevprepFileContext(t *testing.T) {
	content, err := os.ReadFile("packaging/selinux/docker-helper.fc")
	if err != nil {
		t.Fatal(err)
	}
	text := string(content)
	const devPrepRow = "/var/lib/docker-helper/dev-prep(/.*)?   system_u:object_r:docker_helper_devprep_t:s0"
	if n := strings.Count(text, devPrepRow); n != 1 {
		t.Fatalf("the dev-prep fc row must exist EXACTLY once verbatim, found %d", n)
	}
	const genericStateRow = "/var/lib/docker-helper(/.*)?            system_u:object_r:docker_helper_state_t:s0"
	if n := strings.Count(text, genericStateRow); n != 1 {
		t.Fatalf("the generic state fc row must remain exactly once, found %d", n)
	}
	if strings.Contains(text, "docker_helper_devprep_t:s0:") {
		t.Error("the devprep fc row must stay at the uncategorized level (per-operation categories come only from the preparer's direct xattr write)")
	}
	if strings.Index(text, devPrepRow) < strings.Index(text, genericStateRow) {
		t.Error("the dev-prep fc row must sit after (more specific than) the generic state row, matching the shipped ops/.*-vs-root ordering discipline")
	}
}
