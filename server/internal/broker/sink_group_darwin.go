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
	return mkdirAllTracked(sinkDirectory, 0o750)
}

func alignSinkDirectoryGroupOS(sinkDirectory string, createdDirs []string) (string, error) {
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
		lchown: os.Lchown,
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
