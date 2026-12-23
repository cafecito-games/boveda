// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"encoding/binary"
	"strings"
)

func validateAgentSafeLinuxWriteACL(raw []byte, byteOrder binary.ByteOrder, trustedUID uint32) (bool, string) {
	if len(raw) < 4 || (len(raw)-4)%8 != 0 {
		return false, reasonPolicyACLUnavailable
	}
	if byteOrder.Uint32(raw[:4]) != posixACLXattrVersion2 {
		return false, reasonPolicyACLUnavailable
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
			if effective&posixACLPermWrite != 0 && entry.ID != trustedUID {
				return false, reasonPolicyUnsafeACL
			}
		case posixACLTagGroupObj, posixACLTagGroup:
			if hasMask {
				effective &= maskPerm
			}
			if effective&posixACLPermWrite != 0 {
				return false, reasonPolicyUnsafeACL
			}
		case posixACLTagOther:
			if effective&posixACLPermWrite != 0 {
				return false, reasonPolicyUnsafeACL
			}
		default:
			return false, reasonPolicyACLUnavailable
		}
	}
	return true, ""
}

func validateAgentSafeDarwinWriteACL(output string, trustedOwnerNames []string) (bool, string) {
	trimmed := strings.TrimRight(output, "\r\n")
	if trimmed == "" {
		return false, reasonPolicyACLUnavailable
	}
	lines := strings.Split(trimmed, "\n")
	if len(lines) <= 1 {
		return true, ""
	}

	trustedSet := make(map[string]struct{}, len(trustedOwnerNames))
	for _, name := range trustedOwnerNames {
		if normalized := strings.ToLower(strings.TrimSpace(name)); normalized != "" {
			trustedSet[normalized] = struct{}{}
		}
	}

	for _, rawLine := range lines[1:] {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		_, rest, found := strings.Cut(line, ":")
		if !found {
			return false, reasonPolicyACLUnavailable
		}
		fields := strings.Fields(strings.TrimSpace(rest))
		if len(fields) < 3 {
			return false, reasonPolicyACLUnavailable
		}
		principal := strings.ToLower(fields[0])
		actionIndex := 1
		if fields[actionIndex] == "inherited" {
			actionIndex++
		}
		if len(fields) < actionIndex+2 {
			return false, reasonPolicyACLUnavailable
		}
		action := strings.ToLower(fields[actionIndex])
		permsRaw := strings.ToLower(fields[actionIndex+1])

		switch action {
		case "deny":
			continue
		case "allow":
			if userName, isUser := strings.CutPrefix(principal, "user:"); isUser {
				if _, ok := trustedSet[userName]; ok {
					continue
				}
			}
			if darwinACLGrantsModification(permsRaw) {
				return false, reasonPolicyUnsafeACL
			}
		default:
			return false, reasonPolicyACLUnavailable
		}
	}
	return true, ""
}

func darwinACLGrantsModification(permsRaw string) bool {
	for token := range strings.SplitSeq(permsRaw, ",") {
		perm := strings.TrimSpace(token)
		if perm == "" {
			continue
		}
		switch perm {
		case "read", "list", "search", "execute", "readattr", "readextattr", "readsecurity":
			continue
		default:
			return true
		}
	}
	return false
}
