// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"encoding/binary"
	"strings"
)

const (
	posixACLXattrVersion2 uint32 = 0x0002

	posixACLTagUserObj  uint16 = 0x01
	posixACLTagUser     uint16 = 0x02
	posixACLTagGroupObj uint16 = 0x04
	posixACLTagGroup    uint16 = 0x08
	posixACLTagMask     uint16 = 0x10
	posixACLTagOther    uint16 = 0x20

	posixACLPermRead  uint16 = 0x04
	posixACLPermWrite uint16 = 0x02
	posixACLPermExec  uint16 = 0x01
)

type posixACLEntry struct {
	Tag  uint16
	Perm uint16
	ID   uint32
}

// validateLinuxPOSIXACL parses a raw Linux system.posix_acl_access xattr payload
// and verifies that no unauthorized principals or write permissions are granted.
func validateLinuxPOSIXACL(raw []byte, byteOrder binary.ByteOrder, ownerUID uint32, expectedGID *uint32, isDir bool) (doctorCheckStatus, string) {
	if len(raw) < 4 || (len(raw)-4)%8 != 0 {
		return doctorStatusUnknown, "acl_inspection_unavailable"
	}
	version := byteOrder.Uint32(raw[:4])
	if version != posixACLXattrVersion2 {
		return doctorStatusUnknown, "acl_inspection_unavailable"
	}

	entryCount := (len(raw) - 4) / 8
	entries := make([]posixACLEntry, 0, entryCount)
	var (
		hasMask  bool
		maskPerm uint16 = 0x07
	)

	for index := range entryCount {
		offset := 4 + index*8
		entry := posixACLEntry{
			Tag:  byteOrder.Uint16(raw[offset : offset+2]),
			Perm: byteOrder.Uint16(raw[offset+2 : offset+4]),
			ID:   byteOrder.Uint32(raw[offset+4 : offset+8]),
		}
		if entry.Tag == posixACLTagMask {
			hasMask = true
			maskPerm = entry.Perm
		}
		entries = append(entries, entry)
	}

	for _, entry := range entries {
		effective := entry.Perm
		switch entry.Tag {
		case posixACLTagUserObj, posixACLTagMask:
			continue

		case posixACLTagUser:
			if hasMask {
				effective &= maskPerm
			}
			if effective == 0 {
				continue
			}
			if entry.ID == ownerUID {
				continue
			}
			if expectedGID != nil && entry.ID == 0 {
				continue
			}
			return doctorStatusFail, "unsafe_acl"

		case posixACLTagGroupObj:
			if hasMask {
				effective &= maskPerm
			}
			if effective == 0 {
				continue
			}
			if expectedGID == nil {
				return doctorStatusFail, "unsafe_acl"
			}
			if !isAllowedBrokerGroupACLPerm(effective, isDir) {
				return doctorStatusFail, "unsafe_acl"
			}

		case posixACLTagGroup:
			if hasMask {
				effective &= maskPerm
			}
			if effective == 0 {
				continue
			}
			if expectedGID == nil || entry.ID != *expectedGID {
				return doctorStatusFail, "unsafe_acl"
			}
			if !isAllowedBrokerGroupACLPerm(effective, isDir) {
				return doctorStatusFail, "unsafe_acl"
			}

		case posixACLTagOther:
			if effective != 0 {
				return doctorStatusFail, "unsafe_acl"
			}

		default:
			return doctorStatusUnknown, "acl_inspection_unavailable"
		}
	}

	return doctorStatusPass, ""
}

func isAllowedBrokerGroupACLPerm(perm uint16, isDir bool) bool {
	if perm&posixACLPermWrite != 0 {
		return false
	}
	if !isDir && perm&posixACLPermExec != 0 {
		return false
	}
	return perm&(posixACLPermRead|posixACLPermExec) != 0
}

// validateDarwinLSOutput parses `ls -led -- <path>` output on macOS and evaluates
// any extended ACL lines against owner-only or expected-broker-group read-only rules.
func validateDarwinLSOutput(output string, ownerNames []string, expectedGroupNames []string, isDir bool) (doctorCheckStatus, string) {
	trimmed := strings.TrimRight(output, "\r\n")
	if trimmed == "" {
		return doctorStatusUnknown, "acl_inspection_unavailable"
	}
	lines := strings.Split(trimmed, "\n")
	if len(lines) <= 1 {
		return doctorStatusPass, ""
	}

	ownerSet := make(map[string]struct{}, len(ownerNames))
	for _, name := range ownerNames {
		if normalized := strings.ToLower(strings.TrimSpace(name)); normalized != "" {
			ownerSet[normalized] = struct{}{}
		}
	}
	groupSet := make(map[string]struct{}, len(expectedGroupNames))
	for _, name := range expectedGroupNames {
		if normalized := strings.ToLower(strings.TrimSpace(name)); normalized != "" {
			groupSet[normalized] = struct{}{}
		}
	}

	for _, rawLine := range lines[1:] {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		_, rest, found := strings.Cut(line, ":")
		if !found {
			return doctorStatusUnknown, "acl_inspection_unavailable"
		}
		fields := strings.Fields(strings.TrimSpace(rest))
		if len(fields) < 3 {
			return doctorStatusUnknown, "acl_inspection_unavailable"
		}
		principal := strings.ToLower(fields[0])
		actionIndex := 1
		if fields[actionIndex] == "inherited" {
			actionIndex++
		}
		if len(fields) < actionIndex+2 {
			return doctorStatusUnknown, "acl_inspection_unavailable"
		}
		action := strings.ToLower(fields[actionIndex])
		permsRaw := strings.ToLower(fields[actionIndex+1])

		switch action {
		case "deny":
			// Deny entries only restrict access.
			continue
		case "allow":
			if userName, isUser := strings.CutPrefix(principal, "user:"); isUser {
				if _, ok := ownerSet[userName]; ok {
					continue
				}
				if len(groupSet) > 0 && userName == "root" {
					continue
				}
				return doctorStatusFail, "unsafe_acl"
			}
			if groupName, isGroup := strings.CutPrefix(principal, "group:"); isGroup {
				if _, ok := groupSet[groupName]; !ok {
					return doctorStatusFail, "unsafe_acl"
				}
				if !isAllowedDarwinBrokerGroupPerms(permsRaw, isDir) {
					return doctorStatusFail, "unsafe_acl"
				}
				continue
			}
			// Unknown principal type (e.g. raw UUID or everyone): fail closed.
			return doctorStatusFail, "unsafe_acl"
		default:
			return doctorStatusUnknown, "acl_inspection_unavailable"
		}
	}

	return doctorStatusPass, ""
}

func isAllowedDarwinBrokerGroupPerms(permsRaw string, isDir bool) bool {
	tokens := strings.Split(permsRaw, ",")
	if len(tokens) == 0 {
		return false
	}
	for _, token := range tokens {
		perm := strings.TrimSpace(token)
		if perm == "" {
			continue
		}
		if isDir {
			switch perm {
			case "list", "search", "read", "execute", "readattr", "readextattr", "readsecurity":
				continue
			default:
				return false
			}
		} else {
			switch perm {
			case "read", "readattr", "readextattr", "readsecurity":
				continue
			default:
				return false
			}
		}
	}
	return true
}
