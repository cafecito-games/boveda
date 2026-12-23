// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build windows

package credstore

import (
	"errors"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

const maxProbeVaultFileBytes = 4 << 20

func validateProbeAncestors(absPath string) string {
	cleaned := filepath.Clean(filepath.Dir(absPath))
	volume := filepath.VolumeName(cleaned)
	var ancestors []string
	current := cleaned
	for current != "" && current != volume && current != volume+string(os.PathSeparator) {
		ancestors = append(ancestors, current)
		next := filepath.Dir(current)
		if next == current {
			break
		}
		current = next
	}
	for index := len(ancestors) - 1; index >= 0; index-- {
		ancestor := ancestors[index]
		ptr, err := windows.UTF16PtrFromString(ancestor)
		if err != nil {
			return "file_vault_unreadable"
		}
		attrs, err := windows.GetFileAttributes(ptr)
		if err != nil {
			if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
				return ""
			}
			return "file_vault_unreadable"
		}
		if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return "file_vault_symlink"
		}
	}
	return ""
}

func readVaultFileForProbe(path string) ([]byte, bool, string) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		absPath = filepath.Clean(path)
	}
	if ancestorReason := validateProbeAncestors(absPath); ancestorReason != "" {
		return nil, true, ancestorReason
	}

	ptr, err := windows.UTF16PtrFromString(absPath)
	if err != nil {
		return nil, true, "file_vault_unreadable"
	}
	attrs, err := windows.GetFileAttributes(ptr)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil, false, ""
		}
		return nil, true, "file_vault_unreadable"
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return nil, true, "file_vault_symlink"
	}
	if attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0 || attrs&windows.FILE_ATTRIBUTE_DEVICE != 0 {
		return nil, true, "file_vault_non_regular"
	}

	handle, err := windows.CreateFile(
		ptr,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil, false, ""
		}
		return nil, true, "file_vault_unreadable"
	}
	file := os.NewFile(uintptr(handle), "vault-probe")
	defer func() {
		_ = file.Close()
	}()

	data, err := io.ReadAll(io.LimitReader(file, maxProbeVaultFileBytes+1))
	if err != nil {
		return nil, true, "file_vault_unreadable"
	}
	if int64(len(data)) > maxProbeVaultFileBytes {
		return nil, true, "file_vault_malformed"
	}
	return data, true, ""
}
