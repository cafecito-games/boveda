// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build unix

package credstore

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"syscall"

	"golang.org/x/sys/unix"
)

const maxProbeVaultFileBytes = 4 << 20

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

func validateProbeAncestors(absPath string) string {
	cleaned := filepath.Clean(absPath)
	if cleaned == "/" || cleaned == "." {
		return ""
	}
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
				return ""
			}
			return "file_vault_unreadable"
		}
		if info.Mode()&os.ModeSymlink != 0 && !isAllowedSystemSymlink(ancestor, info) {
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

	info, err := os.Lstat(absPath)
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

	fd, err := unix.Open(absPath, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		switch {
		case errors.Is(err, unix.ENOENT):
			return nil, false, ""
		case errors.Is(err, unix.ELOOP):
			return nil, true, "file_vault_symlink"
		default:
			return nil, true, "file_vault_unreadable"
		}
	}
	file := os.NewFile(uintptr(fd), "vault-probe")
	defer func() {
		_ = file.Close()
	}()

	var fileStat unix.Stat_t
	if err := unix.Fstat(fd, &fileStat); err != nil {
		return nil, true, "file_vault_unreadable"
	}
	if fileStat.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, true, "file_vault_non_regular"
	}

	data, err := io.ReadAll(io.LimitReader(file, maxProbeVaultFileBytes+1))
	if err != nil {
		return nil, true, "file_vault_unreadable"
	}
	if int64(len(data)) > maxProbeVaultFileBytes {
		return nil, true, "file_vault_malformed"
	}
	return data, true, ""
}
