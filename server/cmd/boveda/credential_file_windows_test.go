// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build windows

package main

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func TestWindowsProtectedCredentialFileACLs(t *testing.T) {
	userSID, err := currentWindowsUserSID()
	require.NoError(t, err)

	// 1. Owner-only protected parent directory succeeds and published file has owner-only DACL.
	privateDir := t.TempDir()
	ownerSD, err := buildOwnerOnlySecurityDescriptor(userSID)
	require.NoError(t, err)
	dacl, _, err := ownerSD.DACL()
	require.NoError(t, err)
	require.NoError(t, windows.SetNamedSecurityInfo(
		privateDir,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	))

	target := filepath.Join(privateDir, "credential.json")
	published, err := publishProtectedCredentialFile(target, []byte(`{"ok":true}`), credentialFileHooks{})
	require.NoError(t, err)
	assert.Equal(t, target, published)
	require.NoError(t, verifyWindowsOwnerOnlyFileACL(target, userSID))

	// 2. Directory granting access to Everyone is rejected at preflight.
	sharedDir := t.TempDir()
	sharedSD, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + userSID.String() + ")(A;;FR;;;WD)")
	require.NoError(t, err)
	sharedDACL, _, err := sharedSD.DACL()
	require.NoError(t, err)
	require.NoError(t, windows.SetNamedSecurityInfo(
		sharedDir,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		sharedDACL,
		nil,
	))

	_, err = preflightProtectedCredentialFile(filepath.Join(sharedDir, "credential.json"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "insecure parent directory")
}
