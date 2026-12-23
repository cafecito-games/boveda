// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build !unix && !windows

package credstore

import (
	"errors"
	"os"
)

const maxProbeVaultFileBytes = 4 << 20

func readVaultFileForProbe(path string) ([]byte, bool, string) {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, ""
		}
		return nil, true, "file_vault_unreadable"
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, true, "file_vault_symlink"
	}
	if !info.Mode().IsRegular() {
		return nil, true, "file_vault_non_regular"
	}
	if info.Size() > maxProbeVaultFileBytes {
		return nil, true, "file_vault_malformed"
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, true, "file_vault_unreadable"
	}
	return data, true, ""
}
