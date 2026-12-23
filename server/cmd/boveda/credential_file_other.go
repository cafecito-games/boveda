// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build !unix && !windows

package main

import (
	"fmt"
	"runtime"
)

func lockProfileStoreFile(string) (func(), error) {
	return nil, fmt.Errorf("profile store locking is not supported on %s", runtime.GOOS)
}

func preflightProtectedCredentialFile(string) (string, error) {
	return "", fmt.Errorf("protected owner-only credential file permissions are not supported on %s", runtime.GOOS)
}

func publishProtectedCredentialFile(string, []byte, credentialFileHooks) (string, error) {
	return "", fmt.Errorf("protected owner-only credential file permissions are not supported on %s", runtime.GOOS)
}
