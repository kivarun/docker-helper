package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// builderBuildkitConfigName and builderBuildkitConfigContent are the single
// owner of the per-operation BuildKit configuration. History persistence is
// disabled; this does not disable all provenance, telemetry, progress, or
// procfs sampling.
const (
	builderBuildkitConfigName    = "buildkitd.toml"
	builderBuildkitConfigContent = "[history]\nmaxEntries = 0\n"
)

func builderBuildkitConfigPath(stDir string) string {
	return filepath.Join(stDir, builderBuildkitConfigName)
}

// builderWriteBuildkitConfig is the manager-side creation owner and its test
// seam. Production refuses pre-existing paths, opens through a no-follow
// trusted-state directory descriptor, verifies regular-file ownership/mode
// and exact bytes, and fails closed on any error.
var builderWriteBuildkitConfig = writeBuilderBuildkitConfig

func builderOpenTrustedStateDir(stDir string) (int, error) {
	fd, err := unix.Open(stDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("open trusted operation state dir %q: %w", stDir, err)
	}
	return fd, nil
}

func builderConfigFileIdentity(info os.FileInfo) error {
	if info == nil {
		return errors.New("config file stat returned no info")
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("BuildKit config is not a regular file: mode %s", info.Mode())
	}
	if info.Mode().Perm() != 0o600 {
		return fmt.Errorf("BuildKit config mode = %#o, want 0600", info.Mode().Perm())
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		if st.Uid != uint32(os.Geteuid()) {
			return fmt.Errorf("BuildKit config owner uid = %d, want %d", st.Uid, os.Geteuid())
		}
		if st.Nlink != 1 {
			return fmt.Errorf("BuildKit config link count = %d, want 1", st.Nlink)
		}
	}
	return nil
}

func writeBuilderBuildkitConfig(stDir string) error {
	dirFD, err := builderOpenTrustedStateDir(stDir)
	if err != nil {
		return err
	}
	defer unix.Close(dirFD)

	var existing unix.Stat_t
	err = unix.Fstatat(dirFD, builderBuildkitConfigName, &existing, unix.AT_SYMLINK_NOFOLLOW)
	if err == nil {
		return fmt.Errorf("refusing pre-existing BuildKit config %q", builderBuildkitConfigPath(stDir))
	}
	if !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("lstat BuildKit config %q: %w", builderBuildkitConfigPath(stDir), err)
	}

	fd, err := unix.Openat(dirFD, builderBuildkitConfigName,
		unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return fmt.Errorf("create BuildKit config %q: %w", builderBuildkitConfigPath(stDir), err)
	}
	f := os.NewFile(uintptr(fd), builderBuildkitConfigPath(stDir))
	if f == nil {
		_ = unix.Close(fd)
		return fmt.Errorf("wrap BuildKit config fd %q", builderBuildkitConfigPath(stDir))
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return fmt.Errorf("stat created BuildKit config %q: %w", builderBuildkitConfigPath(stDir), err)
	}
	if err := builderConfigFileIdentity(info); err != nil {
		_ = f.Close()
		return err
	}
	n, err := f.WriteString(builderBuildkitConfigContent)
	if err != nil {
		_ = f.Close()
		return fmt.Errorf("write BuildKit config %q: %w", builderBuildkitConfigPath(stDir), err)
	}
	if n != len(builderBuildkitConfigContent) {
		_ = f.Close()
		return fmt.Errorf("short write of BuildKit config %q: wrote %d, want %d",
			builderBuildkitConfigPath(stDir), n, len(builderBuildkitConfigContent))
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync BuildKit config %q: %w", builderBuildkitConfigPath(stDir), err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close BuildKit config %q: %w", builderBuildkitConfigPath(stDir), err)
	}
	return verifyBuilderBuildkitConfig(stDir)
}

func readBuilderBuildkitConfig(stDir string) ([]byte, error) {
	dirFD, err := builderOpenTrustedStateDir(stDir)
	if err != nil {
		return nil, err
	}
	defer unix.Close(dirFD)
	fd, err := unix.Openat(dirFD, builderBuildkitConfigName,
		unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open BuildKit config %q: %w", builderBuildkitConfigPath(stDir), err)
	}
	f := os.NewFile(uintptr(fd), builderBuildkitConfigPath(stDir))
	if f == nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("wrap BuildKit config fd %q", builderBuildkitConfigPath(stDir))
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat BuildKit config %q: %w", builderBuildkitConfigPath(stDir), err)
	}
	if err := builderConfigFileIdentity(info); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(len(builderBuildkitConfigContent)+1)))
	if err != nil {
		return nil, fmt.Errorf("read BuildKit config %q: %w", builderBuildkitConfigPath(stDir), err)
	}
	if string(data) != builderBuildkitConfigContent {
		return nil, fmt.Errorf("BuildKit config %q content mismatch", builderBuildkitConfigPath(stDir))
	}
	return data, nil
}

func verifyBuilderBuildkitConfig(stDir string) error {
	data, err := readBuilderBuildkitConfig(stDir)
	if err != nil {
		return err
	}
	if string(data) != builderBuildkitConfigContent {
		return fmt.Errorf("BuildKit config %q read-back mismatch", builderBuildkitConfigPath(stDir))
	}
	return nil
}
