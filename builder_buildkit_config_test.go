package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

func TestBuilderBuildkitConfigExactContentAndPlacement(t *testing.T) {
	base := t.TempDir()
	opID := "op_0123456789abcdef0123456789abcdef"
	stDir := filepath.Join(base, "ops", opID)
	if err := os.MkdirAll(stDir, 0o700); err != nil {
		t.Fatalf("mkdir state dir: %v", err)
	}
	if err := writeBuilderBuildkitConfig(stDir); err != nil {
		t.Fatalf("write config: %v", err)
	}
	path := builderBuildkitConfigPath(stDir)
	want := []byte("[history]\nmaxEntries = 0\n")
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("config bytes = %q, want %q", got, want)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("lstat config: %v", err)
	}
	if !info.Mode().IsRegular() {
		t.Fatalf("config is not a regular file: %v", info.Mode())
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("config mode = %#o, want 0600", info.Mode().Perm())
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid != uint32(os.Geteuid()) {
		t.Fatalf("config owner = %d, want %d", st.Uid, os.Geteuid())
	}
}

func TestBuilderBuildkitConfigRefusesSymlinkOrExistingFile(t *testing.T) {
	base := t.TempDir()
	opID := "op_0123456789abcdef0123456789abcdef"
	stDir := filepath.Join(base, "ops", opID)
	if err := os.MkdirAll(stDir, 0o700); err != nil {
		t.Fatalf("mkdir state dir: %v", err)
	}
	path := builderBuildkitConfigPath(stDir)
	target := filepath.Join(base, "other")
	if err := os.WriteFile(target, []byte("unchanged"), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatalf("symlink config: %v", err)
	}
	if err := writeBuilderBuildkitConfig(stDir); err == nil {
		t.Fatal("config creation accepted a symlink at the canonical path")
	}
	data, err := os.ReadFile(target)
	if err != nil || string(data) != "unchanged" {
		t.Fatalf("symlink target changed: data=%q err=%v", data, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove symlink: %v", err)
	}
	if err := os.WriteFile(path, []byte("preexisting"), 0o600); err != nil {
		t.Fatalf("write preexisting config: %v", err)
	}
	if err := writeBuilderBuildkitConfig(stDir); err == nil {
		t.Fatal("config creation overwrote an existing file")
	}
}

func TestBuilderRootlessKitArgvConfigIsCanonical(t *testing.T) {
	_, _, _ = processTestManager(t)
	opID := "op_0123456789abcdef0123456789abcdef"
	stDir := opStateDir(opID)
	argv := builderRootlessKitArgv(opID, opRuntimeDir(opID), stDir)
	wantConfig := "--config=" + builderBuildkitConfigPath(stDir)
	n := 0
	pos := -1
	for i, a := range argv {
		if strings.HasPrefix(a, "--config=") {
			n++
			pos = i
			if a != wantConfig {
				t.Fatalf("config argv = %q, want %q", a, wantConfig)
			}
		}
	}
	if n != 1 || pos < 0 {
		t.Fatalf("config argv count = %d, want exactly one canonical --config", n)
	}
	if _, err := builderValidateLaunchArgv(argv); err != nil {
		t.Fatalf("canonical argv rejected: %v", err)
	}
	wrongPath := slices.Clone(argv)
	wrongPath[pos] = "--config=/tmp/other-buildkitd.toml"
	duplicate := append(slices.Clone(argv), wantConfig)
	extra := append(slices.Clone(argv), "--config=/tmp/other")
	for _, tc := range []struct {
		name string
		argv []string
	}{
		{"wrong config path", wrongPath},
		{"duplicate config flag", duplicate},
		{"extra config flag", extra},
	} {
		if _, err := builderValidateLaunchArgv(tc.argv); err == nil {
			t.Errorf("%s: noncanonical config argv accepted", tc.name)
		}
	}
}

func TestBuilderBuildkitConfigCreationFailureFailsClosed(t *testing.T) {
	m, _, _ := processTestManager(t)
	seamCA(t)
	seamLSMBackend(t, LSMNone)
	origWrite := builderWriteBuildkitConfig
	builderWriteBuildkitConfig = func(string) error { return errors.New("config creation refused") }
	t.Cleanup(func() { builderWriteBuildkitConfig = origWrite })
	origCmd := builderNewRootlessKitCommand
	builderNewRootlessKitCommand = func(string, builderCategory, string, string, []string, bool) *exec.Cmd {
		t.Fatal("spawn reached after config creation failure")
		return nil
	}
	t.Cleanup(func() { builderNewRootlessKitCommand = origCmd })

	opID := "op_0123456789abcdef0123456789abcdef"
	if resp := m.start(opID, builderCategorySet{}, nil); resp != builderManagerRespInternal {
		t.Fatalf("START = %q, want internal config failure", resp)
	}
	if !waitInstance(t, m, opID, false) {
		t.Fatal("failed config START retained the record")
	}
	assertDirsAbsentAt(t, opID)
}

func TestBuilderBuildkitConfigContextMismatchFailsClosed(t *testing.T) {
	m, _, _ := processTestManager(t)
	seamCA(t)
	seamLSMBackend(t, LSMSELinux)
	f := newProvisionFixture(t)
	opID := "op_0123456789abcdef0123456789abcdef"
	configPath := builderBuildkitConfigPath(opStateDir(opID))
	f.getOverride[configPath] = builderObjectContext(builderStateObjectType, builderCategory(2))
	origCmd := builderNewRootlessKitCommand
	builderNewRootlessKitCommand = func(string, builderCategory, string, string, []string, bool) *exec.Cmd {
		t.Fatal("spawn reached after config context mismatch")
		return nil
	}
	t.Cleanup(func() { builderNewRootlessKitCommand = origCmd })

	if resp := m.start(opID, builderCategorySet{}, nil); resp != builderManagerRespInternal {
		t.Fatalf("START = %q, want internal context mismatch", resp)
	}
	if !waitInstance(t, m, opID, false) {
		t.Fatal("context-mismatch START retained the record")
	}
	assertDirsAbsentAt(t, opID)
}

func TestBuilderBuildkitConfigLifecycleCleanup(t *testing.T) {
	m, _, _ := processTestManager(t)
	seamCA(t)
	seamLSMBackend(t, LSMNone)
	fakeLeaderSeam(t, true)
	opID := "op_0123456789abcdef0123456789abcdef"
	respCh := make(chan string, 1)
	go func() { respCh <- m.start(opID, builderCategorySet{}, nil) }()
	if !waitInstance(t, m, opID, true) {
		t.Fatal("START did not reserve")
	}
	bindFakeBuildkitdSocket(t, opID)
	assertStartSuccessResponse(t, m, opID, <-respCh)
	configPath := builderBuildkitConfigPath(opStateDir(opID))
	if _, err := os.Lstat(configPath); err != nil {
		t.Fatalf("config missing while instance running: %v", err)
	}
	if resp := m.stop(opID, 0); resp != builderManagerRespOK {
		t.Fatalf("STOP = %q, want OK", resp)
	}
	if !waitInstance(t, m, opID, false) {
		t.Fatal("STOP did not remove instance")
	}
	if _, err := os.Lstat(configPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("config survived normal STOP: %v", err)
	}
}

func TestBuilderBuildkitConfigCleanupOnInterruptedLaunch(t *testing.T) {
	m, _, _ := processTestManager(t)
	seamCA(t)
	seamLSMBackend(t, LSMNone)
	fakeLeaderSeam(t, false)
	opID := "op_0123456789abcdef0123456789abcdef"
	respCh := make(chan string, 1)
	go func() { respCh <- m.start(opID, builderCategorySet{}, nil) }()
	if !waitInstance(t, m, opID, true) {
		t.Fatal("START did not reserve")
	}
	if resp := m.stop(opID, 0); resp != builderManagerRespOK {
		t.Fatalf("STOP during launch = %q, want OK", resp)
	}
	if !waitInstance(t, m, opID, false) {
		t.Fatal("interrupted launch did not converge")
	}
	if _, err := os.Lstat(opStateDir(opID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state dir survived interrupted launch: %v", err)
	}
}
