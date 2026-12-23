// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build unix && !linux && !darwin

package main

func inspectAgentSafeUnixWriteACL(_ string, _ uint32) (bool, string) {
	return false, reasonPolicyACLUnavailable
}
