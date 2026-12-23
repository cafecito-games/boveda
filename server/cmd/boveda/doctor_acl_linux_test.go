// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build linux

package main

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestDoctorNativeLinuxPOSIXACLInspection(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	require.NoError(t, os.MkdirAll(dir, 0o700))
	filePath := filepath.Join(dir, "profiles.json")
	require.NoError(t, os.WriteFile(filePath, []byte(`{"profiles":{}}`), 0o600))

	clean := inspectDoctorPath(filePath, doctorPathPrivateFile, "", nil)
	assert.Equal(t, doctorStatusPass, clean.Status)
	assert.True(t, clean.ACLChecked)

	// Build a valid Linux POSIX ACL granting read access to an extra user UID.
	entries := []posixACLEntry{
		{Tag: posixACLTagUserObj, Perm: 0x06, ID: ^uint32(0)},
		{Tag: posixACLTagUser, Perm: 0x04, ID: uint32(os.Geteuid()) + 1},
		{Tag: posixACLTagGroupObj, Perm: 0x00, ID: ^uint32(0)},
		{Tag: posixACLTagMask, Perm: 0x04, ID: ^uint32(0)},
		{Tag: posixACLTagOther, Perm: 0x00, ID: ^uint32(0)},
	}
	payload := make([]byte, 4+len(entries)*8)
	binary.NativeEndian.PutUint32(payload[:4], posixACLXattrVersion2)
	for index, entry := range entries {
		off := 4 + index*8
		binary.NativeEndian.PutUint16(payload[off:off+2], entry.Tag)
		binary.NativeEndian.PutUint16(payload[off+2:off+4], entry.Perm)
		binary.NativeEndian.PutUint32(payload[off+4:off+8], entry.ID)
	}

	if err := unix.Lsetxattr(filePath, linuxPOSIXACLXattr, payload, 0); err != nil {
		if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EPERM) {
			t.Skipf("filesystem does not support setting POSIX ACL xattrs: %v", err)
		}
		require.NoError(t, err)
	}

	unsafe := inspectDoctorPath(filePath, doctorPathPrivateFile, "", nil)
	assert.Equal(t, doctorStatusFail, unsafe.Status)
	assert.Equal(t, "unsafe_acl", unsafe.ReasonCode)
}
