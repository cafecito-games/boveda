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
	chown   func(path string, uid, gid int) error
}

// collectMissingDirectories returns the directory paths from dir upward that do not yet exist,
// ordered from outermost missing ancestor down to dir.
func collectMissingDirectories(dir string) []string {
	cleaned := filepath.Clean(dir)
	var missing []string
	candidate := cleaned
	for {
		_, err := os.Stat(candidate)
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			break
		}
		missing = append(missing, candidate)
		parent := filepath.Dir(candidate)
		if parent == candidate {
			break
		}
		candidate = parent
	}
	// Reverse so outermost newly created directory comes first.
	for left, right := 0, len(missing)-1; left < right; left, right = left+1, right-1 {
		missing[left], missing[right] = missing[right], missing[left]
	}
	return missing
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

// alignDarwinSinkDirectories ensures newly created sink directories (and an existing
// non-system sink directory left behind as root:wheel) inherit the broker's effective
// reader group on macOS, where BSD mkdir/open semantics otherwise inherit the parent
// directory's GID (e.g. wheel from /var/run).
func alignDarwinSinkDirectories(sinkDirectory string, createdDirs []string, ops sinkGroupOps) error {
	euid := ops.geteuid()
	egid := ops.getegid()
	if egid <= 0 {
		// Never overwrite an existing reader group back to wheel (gid 0), e.g. under `sudo --once`.
		return nil
	}

	strict := euid == 0
	cleanedSinkDir := filepath.Clean(sinkDirectory)
	alignedSinkDir := false
	for _, dir := range createdDirs {
		if isProtectedSystemDirectory(dir) {
			continue
		}
		if err := ops.chown(dir, -1, egid); err != nil && strict {
			return fmt.Errorf("set group on sink directory %q: %w", dir, err)
		}
		if filepath.Clean(dir) == cleanedSinkDir {
			alignedSinkDir = true
		}
	}

	// If sinkDirectory already existed before MkdirAll (for example, created earlier as
	// root:wheel by `sudo boveda agent --once`), self-heal its group to the daemon's
	// reader group when running as root on a non-system directory.
	if strict && !alignedSinkDir && !isProtectedSystemDirectory(sinkDirectory) {
		uid, gid, exists, err := ops.statUID(sinkDirectory)
		if err == nil && exists && uid == 0 && gid == 0 {
			if err := ops.chown(sinkDirectory, -1, egid); err != nil {
				return fmt.Errorf("align group on existing sink directory %q: %w", sinkDirectory, err)
			}
		}
	}

	return nil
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
