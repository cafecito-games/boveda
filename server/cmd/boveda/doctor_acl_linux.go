// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build linux

package main

import (
	"encoding/binary"
	"errors"

	"golang.org/x/sys/unix"
)

const linuxPOSIXACLXattr = "system.posix_acl_access"

func inspectUnixExtendedACL(path string, ownerUID uint32, expectedGID *uint32, _ []string, isDir bool) (doctorCheckStatus, string) {
	size, err := unix.Lgetxattr(path, linuxPOSIXACLXattr, nil)
	if err != nil {
		switch {
		case errors.Is(err, unix.ENODATA), errors.Is(err, unix.ENOENT):
			return doctorStatusPass, ""
		case errors.Is(err, unix.EOPNOTSUPP), errors.Is(err, unix.ENOSYS):
			return doctorStatusUnknown, "acl_inspection_unavailable"
		default:
			return doctorStatusUnknown, "acl_inspection_unavailable"
		}
	}
	if size <= 0 {
		return doctorStatusPass, ""
	}
	buffer := make([]byte, size)
	readSize, err := unix.Lgetxattr(path, linuxPOSIXACLXattr, buffer)
	if err != nil {
		if errors.Is(err, unix.ENODATA) || errors.Is(err, unix.ENOENT) {
			return doctorStatusPass, ""
		}
		return doctorStatusUnknown, "acl_inspection_unavailable"
	}
	return validateLinuxPOSIXACL(buffer[:readSize], binary.NativeEndian, ownerUID, expectedGID, isDir)
}
