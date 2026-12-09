// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build linux

package broker

import (
	"fmt"
	"syscall"
)

func inspectSinkFilesystemOS(sinkPath, inspectedPath string) (SinkFilesystemInfo, error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(inspectedPath, &stat); err != nil {
		return SinkFilesystemInfo{
			Path:          sinkPath,
			InspectedPath: inspectedPath,
			Filesystem:    "unknown",
			StorageClass:  SinkStorageUnknown,
			Volatile:      false,
			Warning:       "could not inspect token sink backing filesystem; unable to confirm whether short-lived tokens are stored in volatile memory",
		}, fmt.Errorf("statfs %q: %w", inspectedPath, err)
	}
	return classifyLinuxFilesystem(sinkPath, inspectedPath, int64(stat.Type)), nil
}
