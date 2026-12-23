// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build linux

package main

import (
	"encoding/binary"
	"errors"

	"golang.org/x/sys/unix"
)

func inspectAgentSafeUnixWriteACL(path string, trustedUID uint32) (bool, string) {
	size, err := unix.Lgetxattr(path, linuxPOSIXACLXattr, nil)
	if err != nil {
		switch {
		case errors.Is(err, unix.ENODATA), errors.Is(err, unix.ENOENT):
			return true, ""
		default:
			return false, reasonPolicyACLUnavailable
		}
	}
	if size <= 0 {
		return true, ""
	}
	buffer := make([]byte, size)
	readSize, err := unix.Lgetxattr(path, linuxPOSIXACLXattr, buffer)
	if err != nil {
		if errors.Is(err, unix.ENODATA) || errors.Is(err, unix.ENOENT) {
			return true, ""
		}
		return false, reasonPolicyACLUnavailable
	}
	return validateAgentSafeLinuxWriteACL(buffer[:readSize], binary.NativeEndian, trustedUID)
}
