// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build unix

package main

import (
	"errors"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

type doctorPathRequirement int

const (
	doctorPathPrivateFile doctorPathRequirement = iota
	doctorPathConfigFile
	doctorPathPrivateDir
	doctorPathBrokerSinkFile
	doctorPathBrokerSinkDir
)

type doctorPathInspection struct {
	Exists         bool
	Status         doctorCheckStatus
	ReasonCode     string
	UID            uint32
	GID            uint32
	HasOwnerIDs    bool
	Mode           os.FileMode
	ACLChecked     bool
	ACLUnavailable bool
}

func resolveUnixBrokerGroup(spec string) (uint32, []string, bool) {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return 0, nil, false
	}
	if grp, err := user.LookupGroup(trimmed); err == nil {
		if gid, parseErr := strconv.ParseUint(grp.Gid, 10, 32); parseErr == nil {
			names := []string{grp.Name, grp.Gid}
			return uint32(gid), names, true
		}
	}
	if gid, err := strconv.ParseUint(trimmed, 10, 32); err == nil {
		names := []string{trimmed}
		if grp, lookupErr := user.LookupGroupId(trimmed); lookupErr == nil && strings.TrimSpace(grp.Name) != "" {
			names = append(names, grp.Name)
		}
		return uint32(gid), names, true
	}
	return 0, nil, false
}

func validateDoctorAncestorsUnix(targetPath string) (doctorCheckStatus, string) {
	cleaned := filepath.Clean(targetPath)
	if cleaned == "/" || cleaned == "." {
		return doctorStatusPass, ""
	}
	var ancestors []string
	current := filepath.Dir(cleaned)
	for current != "/" && current != "." {
		ancestors = append(ancestors, current)
		next := filepath.Dir(current)
		if next == current {
			break
		}
		current = next
	}
	for index := len(ancestors) - 1; index >= 0; index-- {
		ancestor := ancestors[index]
		info, err := os.Lstat(ancestor)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				// Target itself does not exist yet; let target inspection report missing/absent.
				return doctorStatusPass, ""
			}
			return doctorStatusUnknown, "file_inspection_unavailable"
		}
		if info.Mode()&os.ModeSymlink != 0 && !isAllowedSystemSymlink(ancestor, info) {
			return doctorStatusFail, "unsafe_symlink"
		}
	}
	return doctorStatusPass, ""
}

func inspectDoctorPath(
	path string,
	requirement doctorPathRequirement,
	expectedGroup string,
	brokerCompanionUID *uint32,
) doctorPathInspection {
	if strings.TrimSpace(path) == "" {
		return doctorPathInspection{
			Status:     doctorStatusUnknown,
			ReasonCode: "file_inspection_unavailable",
		}
	}

	absPath, err := filepath.Abs(path)
	if err != nil {
		absPath = filepath.Clean(path)
	}

	if ancestorStatus, ancestorReason := validateDoctorAncestorsUnix(absPath); ancestorStatus != doctorStatusPass {
		return doctorPathInspection{
			Exists:     true,
			Status:     ancestorStatus,
			ReasonCode: ancestorReason,
		}
	}

	info, err := os.Lstat(absPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return doctorPathInspection{
				Exists:     false,
				Status:     doctorStatusPass,
				ReasonCode: "path_absent",
			}
		}
		return doctorPathInspection{
			Status:     doctorStatusUnknown,
			ReasonCode: "file_inspection_unavailable",
		}
	}

	result := doctorPathInspection{
		Exists: true,
		Status: doctorStatusPass,
		Mode:   info.Mode(),
	}

	if info.Mode()&os.ModeSymlink != 0 {
		result.Status = doctorStatusFail
		result.ReasonCode = "unsafe_symlink"
		return result
	}

	isDirReq := requirement == doctorPathPrivateDir || requirement == doctorPathBrokerSinkDir
	if isDirReq {
		if !info.IsDir() {
			result.Status = doctorStatusFail
			result.ReasonCode = "unsafe_file_type"
			return result
		}
	} else {
		if !info.Mode().IsRegular() {
			result.Status = doctorStatusFail
			result.ReasonCode = "unsafe_file_type"
			return result
		}
	}

	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat == nil {
		result.Status = doctorStatusUnknown
		result.ReasonCode = "ownership_inspection_unavailable"
		return result
	}
	result.UID = stat.Uid
	result.GID = stat.Gid
	result.HasOwnerIDs = true

	currentEUID := uint32(os.Geteuid())
	perm := info.Mode().Perm()

	switch requirement {
	case doctorPathPrivateFile, doctorPathPrivateDir:
		if stat.Uid != currentEUID {
			result.Status = doctorStatusFail
			result.ReasonCode = "unsafe_owner"
			return result
		}
		if perm&0o077 != 0 {
			result.Status = doctorStatusFail
			result.ReasonCode = "unsafe_permissions"
			return result
		}
		aclStatus, aclReason := inspectUnixExtendedACL(absPath, stat.Uid, nil, nil, isDirReq)
		if aclStatus == doctorStatusFail {
			result.Status = doctorStatusFail
			result.ReasonCode = aclReason
			return result
		}
		if aclStatus == doctorStatusUnknown {
			result.Status = doctorStatusUnknown
			result.ReasonCode = aclReason
			result.ACLUnavailable = true
			return result
		}
		result.ACLChecked = true
		return result

	case doctorPathConfigFile:
		if stat.Uid != currentEUID {
			result.Status = doctorStatusFail
			result.ReasonCode = "unsafe_owner"
			return result
		}
		if perm&0o022 != 0 {
			result.Status = doctorStatusFail
			result.ReasonCode = "unsafe_permissions"
			return result
		}
		aclStatus, aclReason := inspectUnixExtendedACL(absPath, stat.Uid, nil, nil, false)
		if aclStatus == doctorStatusFail {
			result.Status = doctorStatusFail
			result.ReasonCode = aclReason
			return result
		}
		if aclStatus == doctorStatusUnknown {
			result.Status = doctorStatusUnknown
			result.ReasonCode = aclReason
			result.ACLUnavailable = true
			return result
		}
		result.ACLChecked = true
		if perm&0o055 != 0 {
			result.Status = doctorStatusWarn
			result.ReasonCode = "config_group_or_world_readable"
			return result
		}
		return result

	case doctorPathBrokerSinkFile:
		if perm&0o007 != 0 {
			result.Status = doctorStatusFail
			result.ReasonCode = "broker_sink_world_accessible"
			return result
		}
		if perm&0o030 != 0 {
			result.Status = doctorStatusFail
			result.ReasonCode = "broker_sink_group_writable"
			return result
		}
		var (
			expectedGID        *uint32
			expectedGroupNames []string
		)
		if strings.TrimSpace(expectedGroup) != "" {
			resolvedGID, names, resolved := resolveUnixBrokerGroup(expectedGroup)
			if !resolved {
				result.Status = doctorStatusFail
				result.ReasonCode = "broker_group_unresolvable"
				return result
			}
			expectedGID = &resolvedGID
			expectedGroupNames = names
		}

		if perm&0o040 != 0 {
			if expectedGID == nil {
				result.Status = doctorStatusFail
				result.ReasonCode = "broker_sink_unexpected_group_access"
				return result
			}
			if stat.Gid != *expectedGID {
				result.Status = doctorStatusFail
				result.ReasonCode = "broker_sink_wrong_group"
				return result
			}
			ownerAllowed := stat.Uid == currentEUID || stat.Uid == 0 ||
				(brokerCompanionUID != nil && stat.Uid == *brokerCompanionUID)
			if !ownerAllowed {
				result.Status = doctorStatusFail
				result.ReasonCode = "broker_sink_unsafe_owner"
				return result
			}
		} else if stat.Uid != currentEUID {
			result.Status = doctorStatusFail
			result.ReasonCode = "broker_sink_unsafe_owner"
			return result
		}

		aclStatus, aclReason := inspectUnixExtendedACL(absPath, stat.Uid, expectedGID, expectedGroupNames, false)
		if aclStatus == doctorStatusFail {
			result.Status = doctorStatusFail
			result.ReasonCode = "broker_sink_unsafe_acl"
			return result
		}
		if aclStatus == doctorStatusUnknown {
			result.Status = doctorStatusUnknown
			result.ReasonCode = aclReason
			result.ACLUnavailable = true
			return result
		}
		result.ACLChecked = true
		return result

	case doctorPathBrokerSinkDir:
		if perm&0o007 != 0 {
			result.Status = doctorStatusFail
			result.ReasonCode = "broker_sink_dir_unsafe_permissions"
			return result
		}
		if perm&0o020 != 0 {
			result.Status = doctorStatusFail
			result.ReasonCode = "broker_sink_dir_group_writable"
			return result
		}
		var (
			expectedGID        *uint32
			expectedGroupNames []string
		)
		if strings.TrimSpace(expectedGroup) != "" {
			resolvedGID, names, resolved := resolveUnixBrokerGroup(expectedGroup)
			if !resolved {
				result.Status = doctorStatusFail
				result.ReasonCode = "broker_group_unresolvable"
				return result
			}
			expectedGID = &resolvedGID
			expectedGroupNames = names
		}

		if perm&0o050 != 0 {
			if expectedGID == nil {
				result.Status = doctorStatusFail
				result.ReasonCode = "broker_sink_dir_unexpected_group_access"
				return result
			}
			if stat.Gid != *expectedGID {
				result.Status = doctorStatusFail
				result.ReasonCode = "broker_sink_dir_wrong_group"
				return result
			}
			ownerAllowed := stat.Uid == currentEUID || stat.Uid == 0 ||
				(brokerCompanionUID != nil && stat.Uid == *brokerCompanionUID)
			if !ownerAllowed {
				result.Status = doctorStatusFail
				result.ReasonCode = "broker_sink_dir_unsafe_owner"
				return result
			}
		} else if stat.Uid != currentEUID {
			result.Status = doctorStatusFail
			result.ReasonCode = "broker_sink_dir_unsafe_owner"
			return result
		}

		aclStatus, aclReason := inspectUnixExtendedACL(absPath, stat.Uid, expectedGID, expectedGroupNames, true)
		if aclStatus == doctorStatusFail {
			result.Status = doctorStatusFail
			result.ReasonCode = "broker_sink_unsafe_acl"
			return result
		}
		if aclStatus == doctorStatusUnknown {
			result.Status = doctorStatusUnknown
			result.ReasonCode = aclReason
			result.ACLUnavailable = true
			return result
		}
		result.ACLChecked = true
		return result
	}

	return result
}

func readDoctorRegularFileNoFollow(path string, maxBytes int64) ([]byte, bool, string) {
	if strings.TrimSpace(path) == "" {
		return nil, false, "file_inspection_unavailable"
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		absPath = filepath.Clean(path)
	}
	if ancestorStatus, ancestorReason := validateDoctorAncestorsUnix(absPath); ancestorStatus != doctorStatusPass {
		return nil, true, ancestorReason
	}

	info, err := os.Lstat(absPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, "path_absent"
		}
		return nil, true, "file_unreadable"
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, true, "unsafe_symlink"
	}
	if !info.Mode().IsRegular() {
		return nil, true, "unsafe_file_type"
	}

	fd, err := unix.Open(absPath, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		switch {
		case errors.Is(err, unix.ENOENT):
			return nil, false, "path_absent"
		case errors.Is(err, unix.ELOOP):
			return nil, true, "unsafe_symlink"
		default:
			return nil, true, "file_unreadable"
		}
	}
	file := os.NewFile(uintptr(fd), "doctor-file")
	defer func() {
		_ = file.Close()
	}()

	var fileStat unix.Stat_t
	if err := unix.Fstat(fd, &fileStat); err != nil {
		return nil, true, "file_unreadable"
	}
	if fileStat.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, true, "unsafe_file_type"
	}

	limited := io.LimitReader(file, maxBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, true, "file_unreadable"
	}
	if int64(len(data)) > maxBytes {
		return nil, true, "file_too_large"
	}
	return data, true, ""
}
