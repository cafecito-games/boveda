// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build !unix && !windows

package credstore

import (
	"path/filepath"
	"sync"
)

var (
	vaultFileLocksMu sync.Mutex
	vaultFileLocks   = make(map[string]*sync.Mutex)
)

func lockVaultFile(vaultPath string) (func(), error) {
	cleaned := filepath.Clean(vaultPath + ".lock")
	vaultFileLocksMu.Lock()
	lock, exists := vaultFileLocks[cleaned]
	if !exists {
		lock = &sync.Mutex{}
		vaultFileLocks[cleaned] = lock
	}
	vaultFileLocksMu.Unlock()

	lock.Lock()
	return lock.Unlock, nil
}
