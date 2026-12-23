// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build windows

package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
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

const (
	windowsFileWriteData       uint32 = 0x0002
	windowsFileAppendData      uint32 = 0x0004
	windowsFileWriteEA         uint32 = 0x0010
	windowsFileDeleteChild     uint32 = 0x0040
	windowsFileWriteAttributes uint32 = 0x0100
	windowsStandardDelete      uint32 = 0x00010000
	windowsStandardWriteDAC    uint32 = 0x00040000
	windowsStandardWriteOwner  uint32 = 0x00080000
	windowsGenericAll          uint32 = 0x10000000
	windowsGenericWrite        uint32 = 0x40000000

	windowsWriteMask = windowsFileWriteData |
		windowsFileAppendData |
		windowsFileWriteEA |
		windowsFileDeleteChild |
		windowsFileWriteAttributes |
		windowsStandardDelete |
		windowsStandardWriteDAC |
		windowsStandardWriteOwner |
		windowsGenericAll |
		windowsGenericWrite
)

func resolveWindowsBrokerGroupSID(spec string) (*windows.SID, bool) {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return nil, false
	}
	if sid, err := windows.StringToSid(trimmed); err == nil && sid != nil {
		return sid, true
	}
	sid, _, _, err := windows.LookupSID("", trimmed)
	if err != nil || sid == nil {
		return nil, false
	}
	return sid, true
}

func validateDoctorWindowsAncestors(absPath string) (doctorCheckStatus, string) {
	cleaned := filepath.Clean(filepath.Dir(absPath))
	volume := filepath.VolumeName(cleaned)
	var ancestors []string
	current := cleaned
	for current != "" && current != volume && current != volume+string(os.PathSeparator) {
		ancestors = append(ancestors, current)
		next := filepath.Dir(current)
		if next == current {
			break
		}
		current = next
	}
	for index := len(ancestors) - 1; index >= 0; index-- {
		ancestor := ancestors[index]
		ptr, err := windows.UTF16PtrFromString(ancestor)
		if err != nil {
			return doctorStatusUnknown, "file_inspection_unavailable"
		}
		attrs, err := windows.GetFileAttributes(ptr)
		if err != nil {
			if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
				return doctorStatusPass, ""
			}
			return doctorStatusUnknown, "file_inspection_unavailable"
		}
		if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return doctorStatusFail, "unsafe_symlink"
		}
	}
	return doctorStatusPass, ""
}

func inspectDoctorPath(
	path string,
	requirement doctorPathRequirement,
	expectedGroup string,
	_ *uint32,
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

	if ancestorStatus, ancestorReason := validateDoctorWindowsAncestors(absPath); ancestorStatus != doctorStatusPass {
		return doctorPathInspection{
			Exists:     true,
			Status:     ancestorStatus,
			ReasonCode: ancestorReason,
		}
	}

	ptr, err := windows.UTF16PtrFromString(absPath)
	if err != nil {
		return doctorPathInspection{
			Status:     doctorStatusUnknown,
			ReasonCode: "file_inspection_unavailable",
		}
	}
	attrs, err := windows.GetFileAttributes(ptr)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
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
	}

	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		result.Status = doctorStatusFail
		result.ReasonCode = "unsafe_symlink"
		return result
	}

	isDirReq := requirement == doctorPathPrivateDir || requirement == doctorPathBrokerSinkDir
	if isDirReq {
		if attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
			result.Status = doctorStatusFail
			result.ReasonCode = "unsafe_file_type"
			return result
		}
	} else {
		if attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0 || attrs&windows.FILE_ATTRIBUTE_DEVICE != 0 {
			result.Status = doctorStatusFail
			result.ReasonCode = "unsafe_file_type"
			return result
		}
	}

	userSID, err := currentWindowsUserSID()
	if err != nil {
		result.Status = doctorStatusUnknown
		result.ReasonCode = "ownership_inspection_unavailable"
		return result
	}

	sd, err := windows.GetNamedSecurityInfo(
		absPath,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		result.Status = doctorStatusUnknown
		result.ReasonCode = "acl_inspection_unavailable"
		result.ACLUnavailable = true
		return result
	}

	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		result.Status = doctorStatusUnknown
		result.ReasonCode = "ownership_inspection_unavailable"
		return result
	}

	systemSID, _ := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	adminsSID, _ := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	isBroker := requirement == doctorPathBrokerSinkFile || requirement == doctorPathBrokerSinkDir

	ownerOK := owner.Equals(userSID) ||
		(adminsSID != nil && owner.Equals(adminsSID) && windows.GetCurrentProcessToken().IsElevated()) ||
		(isBroker && ((systemSID != nil && owner.Equals(systemSID)) || (adminsSID != nil && owner.Equals(adminsSID))))
	if !ownerOK {
		result.Status = doctorStatusFail
		if isBroker {
			result.ReasonCode = "broker_sink_unsafe_owner"
		} else {
			result.ReasonCode = "unsafe_owner"
		}
		return result
	}

	var expectedGroupSID *windows.SID
	if isBroker && strings.TrimSpace(expectedGroup) != "" {
		resolvedSID, ok := resolveWindowsBrokerGroupSID(expectedGroup)
		if !ok {
			result.Status = doctorStatusFail
			result.ReasonCode = "broker_group_unresolvable"
			return result
		}
		expectedGroupSID = resolvedSID
	}

	dacl, _, err := sd.DACL()
	if err != nil {
		result.Status = doctorStatusUnknown
		result.ReasonCode = "acl_inspection_unavailable"
		result.ACLUnavailable = true
		return result
	}
	if dacl == nil {
		result.Status = doctorStatusFail
		if isBroker {
			result.ReasonCode = "broker_sink_unsafe_acl"
		} else {
			result.ReasonCode = "unsafe_acl"
		}
		return result
	}

	configReadableByOther := false
	for index := uint32(0); index < uint32(dacl.AceCount); index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, index, &ace); err != nil {
			result.Status = doctorStatusUnknown
			result.ReasonCode = "acl_inspection_unavailable"
			result.ACLUnavailable = true
			return result
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		trustee := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if trustee.Equals(userSID) {
			continue
		}
		if systemSID != nil && trustee.Equals(systemSID) {
			continue
		}
		if adminsSID != nil && trustee.Equals(adminsSID) {
			continue
		}
		if isBroker && expectedGroupSID != nil && trustee.Equals(expectedGroupSID) {
			if uint32(ace.Mask)&windowsWriteMask != 0 {
				result.Status = doctorStatusFail
				result.ReasonCode = "broker_sink_unsafe_acl"
				return result
			}
			continue
		}
		if requirement == doctorPathConfigFile {
			if uint32(ace.Mask)&windowsWriteMask != 0 {
				result.Status = doctorStatusFail
				result.ReasonCode = "unsafe_acl"
				return result
			}
			configReadableByOther = true
			continue
		}
		result.Status = doctorStatusFail
		if isBroker {
			result.ReasonCode = "broker_sink_unsafe_acl"
		} else {
			result.ReasonCode = "unsafe_acl"
		}
		return result
	}

	result.ACLChecked = true
	if requirement == doctorPathConfigFile && configReadableByOther {
		result.Status = doctorStatusWarn
		result.ReasonCode = "config_group_or_world_readable"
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
	if ancestorStatus, ancestorReason := validateDoctorWindowsAncestors(absPath); ancestorStatus != doctorStatusPass {
		return nil, true, ancestorReason
	}

	ptr, err := windows.UTF16PtrFromString(absPath)
	if err != nil {
		return nil, true, "file_unreadable"
	}
	attrs, err := windows.GetFileAttributes(ptr)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil, false, "path_absent"
		}
		return nil, true, "file_unreadable"
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return nil, true, "unsafe_symlink"
	}
	if attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0 || attrs&windows.FILE_ATTRIBUTE_DEVICE != 0 {
		return nil, true, "unsafe_file_type"
	}

	handle, err := windows.CreateFile(
		ptr,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil, false, "path_absent"
		}
		return nil, true, "file_unreadable"
	}
	file := os.NewFile(uintptr(handle), "doctor-file")
	defer func() {
		_ = file.Close()
	}()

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
