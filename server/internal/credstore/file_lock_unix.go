// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build unix

package credstore

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/sys/unix"
)

var (
	vaultFileLocksMu sync.Mutex
	vaultFileLocks   = make(map[string]*sync.Mutex)
)

func processLockForPath(path string) *sync.Mutex {
	cleaned := filepath.Clean(path)
	vaultFileLocksMu.Lock()
	defer vaultFileLocksMu.Unlock()
	lock, exists := vaultFileLocks[cleaned]
	if !exists {
		lock = &sync.Mutex{}
		vaultFileLocks[cleaned] = lock
	}
	return lock
}

func lockVaultFile(vaultPath string) (func(), error) {
	lockPath := vaultPath + ".lock"
	procLock := processLockForPath(lockPath)
	procLock.Lock()

	directory := filepath.Dir(lockPath)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		procLock.Unlock()
		return nil, fmt.Errorf("create vault lock directory %q: %w", directory, err)
	}
	_ = os.Chmod(directory, 0o700)

	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		procLock.Unlock()
		return nil, fmt.Errorf("open vault lock file %q: %w", lockPath, err)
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
		return nil, fmt.Errorf("acquire vault file lock %q: %w", lockPath, err)
	}

	return func() {
		_ = unix.Flock(int(lockFile.Fd()), unix.LOCK_UN)
		_ = lockFile.Close()
		procLock.Unlock()
	}, nil
}
