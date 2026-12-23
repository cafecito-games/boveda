// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build unix && !linux && !darwin

package main

func inspectUnixExtendedACL(string, uint32, *uint32, []string, bool) (doctorCheckStatus, string) {
	return doctorStatusUnknown, "acl_inspection_unavailable"
}
