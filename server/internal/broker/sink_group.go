// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package broker

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

type sinkGroupOps struct {
	geteuid func() int
	getegid func() int
	statUID func(path string) (uid int, gid int, exists bool, err error)
	lchown  func(path string, uid, gid int) error
}

// mkdirAllTracked creates any missing directories along dir one by one using os.Mkdir
// and returns ONLY the directories atomically created by this call (outermost first).
// Directories that already existed (or were created concurrently) are never returned.
func mkdirAllTracked(dir string, perm os.FileMode) ([]string, error) {
	cleaned := filepath.Clean(dir)
	if cleaned == "" || cleaned == "." {
		return nil, nil
	}

	info, err := os.Stat(cleaned)
	if err == nil {
		if !info.IsDir() {
			return nil, fmt.Errorf("mkdir %q: path exists and is not a directory", cleaned)
		}
		return nil, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	parent := filepath.Dir(cleaned)
	var created []string
	if parent != cleaned {
		parentCreated, parentErr := mkdirAllTracked(parent, perm)
		if parentErr != nil {
			return nil, parentErr
		}
		created = append(created, parentCreated...)
	}

	mkdirErr := os.Mkdir(cleaned, perm)
	if mkdirErr == nil {
		return append(created, cleaned), nil
	}
	if errors.Is(mkdirErr, os.ErrExist) {
		existing, statErr := os.Stat(cleaned)
		if statErr == nil && existing.IsDir() {
			return created, nil
		}
	}
	return nil, mkdirErr
}

func isProtectedSystemDirectory(dir string) bool {
	cleaned := filepath.Clean(dir)
	if abs, err := filepath.Abs(cleaned); err == nil {
		cleaned = abs
	}
	if resolved, err := filepath.EvalSymlinks(cleaned); err == nil {
		cleaned = resolved
	}
	switch cleaned {
	case "/", "/tmp", "/private/tmp", "/var", "/private/var", "/var/run", "/private/var/run", "/run", "/etc", "/private/etc", "/Volumes":
		return true
	default:
		return false
	}
}

// alignDarwinSinkDirectories aligns group ownership ONLY on directories newly created
// by mkdirAllTracked so macOS BSD parent-directory GID inheritance (e.g. wheel from /var/run)
// does not block the broker's effective reader group. Pre-existing directories are NEVER
// chowned to avoid widening group access to unrelated files; instead, a clear warning
// message is returned when a pre-existing non-system sink directory has a different GID.
func alignDarwinSinkDirectories(sinkDirectory string, createdDirs []string, ops sinkGroupOps) (string, error) {
	euid := ops.geteuid()
	egid := ops.getegid()
	if egid <= 0 {
		// Never overwrite an existing reader group back to wheel (gid 0), e.g. under `sudo --once`.
		return "", nil
	}

	strict := euid == 0
	cleanedSinkDir := filepath.Clean(sinkDirectory)
	createdSinkDir := false
	for _, dir := range createdDirs {
		if isProtectedSystemDirectory(dir) {
			continue
		}
		if err := ops.lchown(dir, -1, egid); err != nil && strict {
			return "", fmt.Errorf("set group on sink directory %q: %w", dir, err)
		}
		if filepath.Clean(dir) == cleanedSinkDir {
			createdSinkDir = true
		}
	}

	if strict && !createdSinkDir && !isProtectedSystemDirectory(sinkDirectory) {
		_, gid, exists, err := ops.statUID(sinkDirectory)
		if err == nil && exists && gid != egid {
			return fmt.Sprintf(
				"pre-existing sink directory %q has gid %d (expected broker reader gid %d); leaving existing directory ownership unchanged — verify reader-group permissions (e.g. `sudo chown root:<reader-group> %s`)",
				sinkDirectory,
				gid,
				egid,
				sinkDirectory,
			), nil
		}
	}

	return "", nil
}

// alignDarwinTempSinkFile aligns a newly created temp sink file's group to the broker's
// effective reader group on macOS when BSD parent-directory GID inheritance assigned a
// different group (for example, wheel).
func alignDarwinTempSinkFile(euid, egid int, currentGID int, chownFile func(uid, gid int) error) error {
	if egid <= 0 || currentGID == egid {
		return nil
	}
	err := chownFile(-1, egid)
	if err != nil && euid == 0 {
		return fmt.Errorf("set group on temp sink file: %w", err)
	}
	return nil
}
