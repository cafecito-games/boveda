// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func setPrivateTestPathACL(t *testing.T, path string, _ bool) {
	t.Helper()
	userSID, err := currentWindowsUserSID()
	require.NoError(t, err)
	ownerSD, err := buildOwnerOnlySecurityDescriptor(userSID)
	require.NoError(t, err)
	dacl, _, err := ownerSD.DACL()
	require.NoError(t, err)
	require.NoError(t, windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	))
}

func TestDoctorNativeWindowsACLInspection(t *testing.T) {
	userSID, err := currentWindowsUserSID()
	require.NoError(t, err)

	dir := filepath.Join(t.TempDir(), "private")
	require.NoError(t, os.MkdirAll(dir, 0o700))
	filePath := filepath.Join(dir, "profiles.json")
	require.NoError(t, os.WriteFile(filePath, []byte(`{"profiles":{}}`), 0o600))

	ownerSD, err := buildOwnerOnlySecurityDescriptor(userSID)
	require.NoError(t, err)
	dacl, _, err := ownerSD.DACL()
	require.NoError(t, err)
	require.NoError(t, windows.SetNamedSecurityInfo(
		filePath,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	))

	clean := inspectDoctorPath(filePath, doctorPathPrivateFile, "", nil)
	assert.Equal(t, doctorStatusPass, clean.Status)
	assert.True(t, clean.ACLChecked)

	// Grant Everyone read access (S-1-1-0) and confirm doctor rejects the DACL.
	wideSD, err := windows.SecurityDescriptorFromString(fmt.Sprintf("D:P(A;;FA;;;%s)(A;;FR;;;WD)", userSID.String()))
	require.NoError(t, err)
	wideDACL, _, err := wideSD.DACL()
	require.NoError(t, err)
	require.NoError(t, windows.SetNamedSecurityInfo(
		filePath,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		wideDACL,
		nil,
	))

	unsafe := inspectDoctorPath(filePath, doctorPathPrivateFile, "", nil)
	assert.Equal(t, doctorStatusFail, unsafe.Status)
	assert.Equal(t, "unsafe_acl", unsafe.ReasonCode)
}
