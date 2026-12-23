// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build unix

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

var (
	profileStoreLocksMu sync.Mutex
	profileStoreLocks   = make(map[string]*sync.Mutex)
)

func processProfileStoreLock(path string) *sync.Mutex {
	cleaned := filepath.Clean(path)
	profileStoreLocksMu.Lock()
	defer profileStoreLocksMu.Unlock()
	lock, exists := profileStoreLocks[cleaned]
	if !exists {
		lock = &sync.Mutex{}
		profileStoreLocks[cleaned] = lock
	}
	return lock
}

func lockProfileStoreFile(storePath string) (func(), error) {
	lockPath := storePath + ".lock"
	procLock := processProfileStoreLock(lockPath)
	procLock.Lock()

	directory := filepath.Dir(lockPath)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		procLock.Unlock()
		return nil, fmt.Errorf("create profile store directory %q: %w", directory, err)
	}

	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		procLock.Unlock()
		return nil, fmt.Errorf("open profile store lock %q: %w", lockPath, err)
	}
	_ = lockFile.Chmod(0o600)

	for {
		err = unix.Flock(int(lockFile.Fd()), unix.LOCK_EX)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		_ = lockFile.Close()
		procLock.Unlock()
		return nil, fmt.Errorf("acquire profile store lock %q: %w", lockPath, err)
	}

	return func() {
		_ = unix.Flock(int(lockFile.Fd()), unix.LOCK_UN)
		_ = lockFile.Close()
		procLock.Unlock()
	}, nil
}

func preflightProtectedCredentialFile(absPath string) (string, error) {
	dirFD, baseName, err := openValidatedCredentialParentDir(absPath)
	if err != nil {
		return "", err
	}
	defer func() { _ = unix.Close(dirFD) }()

	if err := verifyDestinationAbsentInDir(dirFD, baseName, absPath); err != nil {
		return "", err
	}
	if err := checkCredentialPathNotGitTracked(absPath); err != nil {
		return "", err
	}
	return absPath, nil
}

func publishProtectedCredentialFile(absPath string, payload []byte, hooks credentialFileHooks) (string, error) {
	dirFD, baseName, err := openValidatedCredentialParentDir(absPath)
	if err != nil {
		return "", err
	}
	defer func() { _ = unix.Close(dirFD) }()

	if err := verifyDestinationAbsentInDir(dirFD, baseName, absPath); err != nil {
		return "", err
	}
	if err := checkCredentialPathNotGitTracked(absPath); err != nil {
		return "", err
	}

	tempName, err := generateCredentialTempName()
	if err != nil {
		return "", err
	}

	tempFD, err := unix.Openat(
		dirFD,
		tempName,
		unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC,
		0o600,
	)
	if err != nil {
		return "", fmt.Errorf("create temporary credential file in %q: %w", filepath.Dir(absPath), err)
	}

	tempExists := true
	cleanupTemp := func() {
		if tempExists {
			_ = unix.Unlinkat(dirFD, tempName, 0)
			tempExists = false
		}
	}
	defer cleanupTemp()

	if err := unix.Fchmod(tempFD, 0o600); err != nil {
		_ = unix.Close(tempFD)
		return "", fmt.Errorf("enforce 0600 permissions on temporary credential file: %w", err)
	}

	var tempStat unix.Stat_t
	if err := unix.Fstat(tempFD, &tempStat); err != nil {
		_ = unix.Close(tempFD)
		return "", fmt.Errorf("stat temporary credential file: %w", err)
	}
	if tempStat.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(tempFD)
		return "", fmt.Errorf("refusing non-regular temporary credential file for %q", absPath)
	}
	if tempStat.Uid != uint32(os.Geteuid()) {
		_ = unix.Close(tempFD)
		return "", fmt.Errorf("temporary credential file in %q is not owned by current user", filepath.Dir(absPath))
	}
	if perm := tempStat.Mode & 0o777; perm != 0o600 {
		_ = unix.Close(tempFD)
		return "", fmt.Errorf("filesystem at %q does not enforce 0600 file permissions (got %04o)", filepath.Dir(absPath), perm)
	}

	if err := writeAllFD(tempFD, payload, hooks.writeErr); err != nil {
		_ = unix.Close(tempFD)
		return "", fmt.Errorf("write credential payload: %w", err)
	}

	if hooks.syncErr != nil {
		_ = unix.Close(tempFD)
		return "", fmt.Errorf("sync credential file: %w", hooks.syncErr)
	}
	if err := unix.Fsync(tempFD); err != nil {
		_ = unix.Close(tempFD)
		return "", fmt.Errorf("sync credential file: %w", err)
	}
	if err := unix.Close(tempFD); err != nil {
		return "", fmt.Errorf("close temporary credential file: %w", err)
	}

	if hooks.beforePublish != nil {
		if err := hooks.beforePublish(absPath); err != nil {
			return "", err
		}
	}

	// Re-check git tracking right before atomic no-replace publication.
	if err := checkCredentialPathNotGitTracked(absPath); err != nil {
		return "", err
	}

	// Verify the parent path still refers to the same open directory inode immediately
	// before Linkat so no intervening subprocess window allows a rename race.
	if err := verifyParentDirStillMatchesFD(filepath.Dir(absPath), dirFD); err != nil {
		return "", err
	}

	// Atomic no-replace publication: Linkat fails with EEXIST if baseName was created concurrently.
	if err := unix.Linkat(dirFD, tempName, dirFD, baseName, 0); err != nil {
		if errors.Is(err, unix.EEXIST) {
			return "", fmt.Errorf("destination %q already exists; refusing to overwrite: %w", absPath, os.ErrExist)
		}
		return "", fmt.Errorf("publish credential file %q atomically: %w", absPath, err)
	}

	// Remove the temporary hard-link name so only baseName remains.
	if err := unix.Unlinkat(dirFD, tempName, 0); err == nil {
		tempExists = false
	}

	// Flush parent directory metadata (ignore EINVAL/ENOTSUP on filesystems without dir fsync).
	if err := unix.Fsync(dirFD); err != nil && !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.ENOTSUP) && !errors.Is(err, unix.EOPNOTSUPP) {
		var publishedStat unix.Stat_t
		if statErr := unix.Fstatat(dirFD, baseName, &publishedStat, unix.AT_SYMLINK_NOFOLLOW); statErr == nil &&
			publishedStat.Dev == tempStat.Dev && publishedStat.Ino == tempStat.Ino {
			_ = unix.Unlinkat(dirFD, baseName, 0)
		}
		return "", fmt.Errorf("sync parent directory for %q: %w", absPath, err)
	}

	return absPath, nil
}

func openValidatedCredentialParentDir(absPath string) (int, string, error) {
	parentDir := filepath.Dir(absPath)
	baseName := filepath.Base(absPath)

	if err := validateAncestorPathNoUserSymlinks(parentDir); err != nil {
		return -1, "", err
	}

	dirFD, err := unix.Open(parentDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		switch {
		case errors.Is(err, unix.ENOENT):
			return -1, "", fmt.Errorf("parent directory %q does not exist; create a private (0700) directory first", parentDir)
		case errors.Is(err, unix.ELOOP):
			return -1, "", fmt.Errorf("refusing to write credential into symlink parent directory %q", parentDir)
		case errors.Is(err, unix.ENOTDIR):
			return -1, "", fmt.Errorf("parent path %q is not a directory", parentDir)
		default:
			return -1, "", fmt.Errorf("open parent directory %q: %w", parentDir, err)
		}
	}

	var dirStat unix.Stat_t
	if err := unix.Fstat(dirFD, &dirStat); err != nil {
		_ = unix.Close(dirFD)
		return -1, "", fmt.Errorf("inspect parent directory %q: %w", parentDir, err)
	}
	if dirStat.Mode&unix.S_IFMT != unix.S_IFDIR {
		_ = unix.Close(dirFD)
		return -1, "", fmt.Errorf("parent path %q is not a directory", parentDir)
	}
	if dirStat.Uid != uint32(os.Geteuid()) {
		_ = unix.Close(dirFD)
		return -1, "", fmt.Errorf("refusing insecure parent directory %q: directory must be owned by current user", parentDir)
	}
	perm := dirStat.Mode & 0o777
	if perm&0o077 != 0 {
		_ = unix.Close(dirFD)
		return -1, "", fmt.Errorf("refusing insecure parent directory %q (mode %04o): parent directory must be owner-only (0700)", parentDir, perm)
	}
	if perm&0o700 != 0o700 {
		_ = unix.Close(dirFD)
		return -1, "", fmt.Errorf("refusing parent directory %q (mode %04o): owner read/write/execute (0700) permissions are required", parentDir, perm)
	}

	return dirFD, baseName, nil
}

func verifyParentDirStillMatchesFD(parentDir string, dirFD int) error {
	var openStat unix.Stat_t
	if err := unix.Fstat(dirFD, &openStat); err != nil {
		return fmt.Errorf("inspect open parent directory %q: %w", parentDir, err)
	}
	info, err := os.Lstat(parentDir)
	if err != nil {
		return fmt.Errorf("parent directory %q is no longer accessible before publication: %w", parentDir, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to publish credential: parent directory %q became a symlink", parentDir)
	}
	pathStat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || uint64(pathStat.Dev) != uint64(openStat.Dev) || uint64(pathStat.Ino) != uint64(openStat.Ino) {
		return fmt.Errorf("refusing to publish credential: parent directory %q changed during write", parentDir)
	}
	return nil
}

func validateAncestorPathNoUserSymlinks(parentDir string) error {
	cleaned := filepath.Clean(parentDir)
	if cleaned == "/" {
		return nil
	}
	// Check proper ancestors of parentDir (parentDir itself is checked with O_NOFOLLOW).
	var ancestors []string
	current := filepath.Dir(cleaned)
	for current != "/" && current != "." {
		ancestors = append(ancestors, current)
		next := filepath.Dir(current)
		if next == current {
			break
		}
		current = next
	}
	for index := len(ancestors) - 1; index >= 0; index-- {
		ancestor := ancestors[index]
		info, err := os.Lstat(ancestor)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("parent directory %q does not exist; create a private (0700) directory first", parentDir)
			}
			return fmt.Errorf("inspect ancestor path %q: %w", ancestor, err)
		}
		if info.Mode()&os.ModeSymlink != 0 && !isAllowedSystemSymlink(ancestor, info) {
			return fmt.Errorf("refusing destination under symlink path %q", ancestor)
		}
	}
	return nil
}

func isAllowedSystemSymlink(path string, info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 {
		return false
	}
	cleaned := filepath.Clean(path)
	if runtime.GOOS == "darwin" {
		switch cleaned {
		case "/var", "/tmp", "/etc":
			return true
		}
	}
	return cleaned == "/var/run"
}

func verifyDestinationAbsentInDir(dirFD int, baseName, absPath string) error {
	var targetStat unix.Stat_t
	err := unix.Fstatat(dirFD, baseName, &targetStat, unix.AT_SYMLINK_NOFOLLOW)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return fmt.Errorf("inspect destination %q: %w", absPath, err)
	}
	switch targetStat.Mode & unix.S_IFMT {
	case unix.S_IFLNK:
		return fmt.Errorf("refusing to write credential to symlink %q", absPath)
	case unix.S_IFREG:
		return fmt.Errorf("destination %q already exists; refusing to overwrite: %w", absPath, os.ErrExist)
	default:
		return fmt.Errorf("refusing to write credential to non-regular destination %q", absPath)
	}
}

func writeAllFD(fd int, data []byte, injectedErr error) error {
	if injectedErr != nil {
		// Write a small partial prefix when data is non-empty to exercise interrupted-write cleanup.
		if len(data) > 0 {
			prefixLen := min(len(data), 8)
			_, _ = unix.Write(fd, data[:prefixLen])
		}
		return injectedErr
	}
	remaining := data
	for len(remaining) > 0 {
		written, err := unix.Write(fd, remaining)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return err
		}
		if written <= 0 {
			return errors.New("short write to temporary credential file")
		}
		remaining = remaining[written:]
	}
	return nil
}
