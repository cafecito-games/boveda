// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build !darwin

package broker

import "os"

func prepareSinkDirectoryOS(sinkDirectory string) ([]string, error) {
	if err := os.MkdirAll(sinkDirectory, 0o750); err != nil {
		return nil, err
	}
	return nil, nil
}

func alignSinkDirectoryGroupOS(_ string, _ []string) (string, error) {
	return "", nil
}

func alignTempSinkFileGroupOS(_ *os.File) error {
	return nil
}
