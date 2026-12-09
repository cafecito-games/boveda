// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build darwin

package broker

import (
	"context"
	"fmt"
	"os/exec"
	"syscall"
	"time"
)

const darwinCommandTimeout = 2 * time.Second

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

	fsTypeName := cStringFromInt8(stat.Fstypename[:])
	mountPoint := cStringFromInt8(stat.Mntonname[:])
	mountSource := cStringFromInt8(stat.Mntfromname[:])

	hdiutilPlist, _ := runDarwinPlistCommand("/usr/bin/hdiutil", "info", "-plist")
	fetchDiskutil := func(source string) ([]byte, error) {
		return runDarwinPlistCommand("/usr/sbin/diskutil", "info", "-plist", source)
	}

	return classifyDarwinFilesystem(
		sinkPath,
		inspectedPath,
		fsTypeName,
		mountPoint,
		mountSource,
		hdiutilPlist,
		fetchDiskutil,
	), nil
}

func runDarwinPlistCommand(binary string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), darwinCommandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, args...)
	return cmd.Output()
}

func cStringFromInt8(buf []int8) string {
	out := make([]byte, 0, len(buf))
	for _, value := range buf {
		if value == 0 {
			break
		}
		out = append(out, byte(value))
	}
	return string(out)
}
