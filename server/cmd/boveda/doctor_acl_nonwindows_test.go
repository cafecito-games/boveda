// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build !windows

package main

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

func setPrivateTestPathACL(t *testing.T, path string, isDir bool) {
	t.Helper()
	mode := os.FileMode(0o600)
	if isDir {
		mode = 0o700
	}
	require.NoError(t, os.Chmod(path, mode))
}
