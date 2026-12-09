// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build darwin

package broker

import (
	"errors"
	"os"
	"syscall"
)

func prepareSinkDirectoryOS(sinkDirectory string) ([]string, error) {
	missing := collectMissingDirectories(sinkDirectory)
	if err := os.MkdirAll(sinkDirectory, 0o750); err != nil {
		return nil, err
	}
	return missing, nil
}

func alignSinkDirectoryGroupOS(sinkDirectory string, createdDirs []string) error {
	return alignDarwinSinkDirectories(sinkDirectory, createdDirs, sinkGroupOps{
		geteuid: os.Geteuid,
		getegid: os.Getegid,
		statUID: func(path string) (int, int, bool, error) {
			info, err := os.Stat(path)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					return 0, 0, false, nil
				}
				return 0, 0, false, err
			}
			stat, ok := info.Sys().(*syscall.Stat_t)
			if !ok {
				return 0, 0, true, nil
			}
			return int(stat.Uid), int(stat.Gid), true, nil
		},
		chown: os.Chown,
	})
}

func alignTempSinkFileGroupOS(tempFile *os.File) error {
	info, err := tempFile.Stat()
	if err != nil {
		return nil
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	return alignDarwinTempSinkFile(os.Geteuid(), os.Getegid(), int(stat.Gid), tempFile.Chown)
}
