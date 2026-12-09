// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build !linux && !darwin

package broker

func inspectSinkFilesystemOS(sinkPath, inspectedPath string) (SinkFilesystemInfo, error) {
	return SinkFilesystemInfo{
		Path:          sinkPath,
		InspectedPath: inspectedPath,
		Filesystem:    "unknown",
		StorageClass:  SinkStorageUnknown,
		Volatile:      false,
		Warning:       "token sink backing filesystem inspection is not supported on this platform; short-lived tokens may persist on disk across crashes or backups",
	}, nil
}
