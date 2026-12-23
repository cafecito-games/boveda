// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build windows

package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const windowsTrustedInstallerSIDString = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

type verifiedAgentSafeExecutable struct {
	path   string
	handle windows.Handle
	volSer uint32
	idxHi  uint32
	idxLo  uint32
	fsCfg  *agentSafeFSConfig
	closed bool
}

func (v *verifiedAgentSafeExecutable) Close() {
	if v == nil || v.closed {
		return
	}
	v.closed = true
	if v.handle != 0 && v.handle != windows.InvalidHandle {
		_ = windows.CloseHandle(v.handle)
		v.handle = 0
	}
}

func (v *verifiedAgentSafeExecutable) reverifyBeforeExec() error {
	if v == nil || v.closed || v.handle == 0 || v.handle == windows.InvalidHandle {
		return newAgentSafeError(exitCodeAuth, reasonExecutableIntegrity, "approved executable handle is unavailable")
	}
	// On Windows the executable handle is held open with FILE_SHARE_READ only (no write/delete share),
	// preventing modification or rename while open. Re-verify ancestors for reparse points as well.
	if err := validateAgentSafeWindowsAncestors(v.path, v.fsCfg, false); err != nil {
		return newAgentSafeError(exitCodeAuth, reasonExecutableIntegrity, "approved executable ancestors failed re-verification")
	}
	return nil
}

func defaultAgentSafePolicyPath() (string, error) {
	programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil || strings.TrimSpace(programData) == "" {
		return "", errors.New("resolve ProgramData known folder")
	}
	return filepath.Join(programData, "Boveda", "agent-safe.json"), nil
}

func withinTestRootBoundaryWindows(absPath string, cfg *agentSafeFSConfig) bool {
	if cfg == nil || cfg.allowCurrentUserWithin == "" {
		return false
	}
	boundary := strings.ToLower(filepath.Clean(cfg.allowCurrentUserWithin))
	cleaned := strings.ToLower(filepath.Clean(absPath))
	return cleaned == boundary || strings.HasPrefix(cleaned, boundary+string(os.PathSeparator))
}

func trustedWindowsSIDs(absPath string, cfg *agentSafeFSConfig) ([]*windows.SID, *windows.SID, bool, error) {
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return nil, nil, false, err
	}
	adminsSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return nil, nil, false, err
	}
	trusted := []*windows.SID{systemSID, adminsSID}
	if tiSID, err := windows.StringToSid(windowsTrustedInstallerSIDString); err == nil && tiSID != nil {
		trusted = append(trusted, tiSID)
	}
	userSID, err := currentWindowsUserSID()
	if err != nil {
		return nil, nil, false, err
	}
	allowCurrent := withinTestRootBoundaryWindows(absPath, cfg)
	if allowCurrent {
		trusted = append(trusted, userSID)
	}
	return trusted, userSID, allowCurrent, nil
}

func sidInList(candidate *windows.SID, allowed []*windows.SID) bool {
	if candidate == nil {
		return false
	}
	for _, entry := range allowed {
		if entry != nil && candidate.Equals(entry) {
			return true
		}
	}
	return false
}

func verifyWindowsSecurityDescriptorTrusted(sd *windows.SECURITY_DESCRIPTOR, absPath string, cfg *agentSafeFSConfig) error {
	if sd == nil {
		return newAgentSafeError(exitCodeAuth, reasonPolicyUnverifiable, "security descriptor unavailable")
	}
	trusted, userSID, allowCurrent, err := trustedWindowsSIDs(absPath, cfg)
	if err != nil {
		return newAgentSafeError(exitCodeAuth, reasonPolicyUnverifiable, "trusted Windows principals could not be resolved")
	}

	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return newAgentSafeError(exitCodeAuth, reasonPolicyUntrustedOwner, "path owner unavailable")
	}
	if !sidInList(owner, trusted) {
		return newAgentSafeError(exitCodeAuth, reasonPolicyUntrustedOwner, "path is not owned by a trusted operator account")
	}
	if !allowCurrent && !windows.GetCurrentProcessToken().IsElevated() && owner.Equals(userSID) {
		return newAgentSafeError(exitCodeAuth, reasonPolicyUntrustedOwner, "path must not be owned by the unprivileged caller")
	}

	dacl, _, err := sd.DACL()
	if err != nil {
		return newAgentSafeError(exitCodeAuth, reasonPolicyACLUnavailable, "path DACL unavailable")
	}
	if dacl == nil {
		return newAgentSafeError(exitCodeAuth, reasonPolicyUnsafeACL, "null DACL grants unrestricted write access")
	}

	for index := uint32(0); index < uint32(dacl.AceCount); index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, index, &ace); err != nil {
			return newAgentSafeError(exitCodeAuth, reasonPolicyACLUnavailable, "path DACL entry unreadable")
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		if uint32(ace.Mask)&windowsWriteMask == 0 {
			continue
		}
		trustee := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sidInList(trustee, trusted) {
			return newAgentSafeError(exitCodeAuth, reasonPolicyWritable, "path grants write access to untrusted principal")
		}
		if !allowCurrent && !windows.GetCurrentProcessToken().IsElevated() && trustee.Equals(userSID) {
			return newAgentSafeError(exitCodeAuth, reasonPolicyWritable, "path grants write access to the caller")
		}
	}
	return nil
}

var errAgentSafePathMissing = errors.New("path does not exist")

func validateAgentSafeWindowsAncestors(absPath string, cfg *agentSafeFSConfig, allowMissing bool) error {
	cleaned := filepath.Clean(filepath.Dir(absPath))
	volume := filepath.VolumeName(cleaned)
	var ancestors []string
	current := cleaned
	for current != "" {
		if cfg != nil && cfg.allowCurrentUserWithin != "" {
			if !withinTestRootBoundaryWindows(current, cfg) {
				break
			}
			ancestors = append(ancestors, current)
			if strings.EqualFold(current, filepath.Clean(cfg.allowCurrentUserWithin)) {
				break
			}
		} else {
			ancestors = append(ancestors, current)
			if current == volume || current == volume+string(os.PathSeparator) {
				break
			}
		}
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
			return newAgentSafeError(exitCodeAuth, reasonUntrustedPath, "ancestor directory path invalid")
		}
		attrs, err := windows.GetFileAttributes(ptr)
		if err != nil {
			if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
				if allowMissing {
					return errAgentSafePathMissing
				}
				return newAgentSafeError(exitCodeAuth, reasonUntrustedPath, "ancestor directory does not exist")
			}
			return newAgentSafeError(exitCodeAuth, reasonUntrustedPath, "ancestor directory could not be inspected")
		}
		if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return newAgentSafeError(exitCodeAuth, reasonPolicySymlink, "reparse point ancestor directory is forbidden")
		}
		if attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
			return newAgentSafeError(exitCodeAuth, reasonUntrustedPath, "ancestor path is not a directory")
		}

		// Volume root (e.g. C:\) can carry installer/Users read ACEs; still verify no untrusted write ACEs.
		sd, err := windows.GetNamedSecurityInfo(
			ancestor,
			windows.SE_FILE_OBJECT,
			windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
		)
		if err != nil {
			return newAgentSafeError(exitCodeAuth, reasonPolicyACLUnavailable, "ancestor directory ACL unavailable")
		}
		if err := verifyWindowsSecurityDescriptorTrusted(sd, ancestor, cfg); err != nil {
			return err
		}
	}
	return nil
}

func readAgentSafePolicyFile(cfg *agentSafeFSConfig) ([]byte, bool, error) {
	policyPath, err := defaultAgentSafePolicyPath()
	if err != nil {
		return nil, false, newAgentSafeError(exitCodeAuth, reasonPolicyUnverifiable, "operator policy path unavailable")
	}
	if cfg != nil && strings.TrimSpace(cfg.policyPath) != "" {
		policyPath = cfg.policyPath
	}

	absPath, err := validateAbsoluteCleanPolicyPath(policyPath)
	if err != nil {
		return nil, false, newAgentSafeError(exitCodeAuth, reasonPolicyUnverifiable, "operator policy path is invalid")
	}

	if err := validateAgentSafeWindowsAncestors(absPath, cfg, true); err != nil {
		if errors.Is(err, errAgentSafePathMissing) {
			return nil, false, nil
		}
		return nil, true, err
	}

	ptr, err := windows.UTF16PtrFromString(absPath)
	if err != nil {
		return nil, true, newAgentSafeError(exitCodeAuth, reasonPolicyUnreadable, "operator policy path invalid")
	}
	attrs, err := windows.GetFileAttributes(ptr)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil, false, nil
		}
		return nil, true, newAgentSafeError(exitCodeAuth, reasonPolicyUnreadable, "operator policy file could not be inspected")
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return nil, true, newAgentSafeError(exitCodeAuth, reasonPolicySymlink, "operator policy file must not be a symlink or reparse point")
	}
	if attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0 || attrs&windows.FILE_ATTRIBUTE_DEVICE != 0 {
		return nil, true, newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy path must be a regular file")
	}

	handle, err := windows.CreateFile(
		ptr,
		windows.GENERIC_READ|windows.READ_CONTROL,
		windows.FILE_SHARE_READ,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil, false, nil
		}
		return nil, true, newAgentSafeError(exitCodeAuth, reasonPolicyUnreadable, "operator policy file could not be opened")
	}
	file := os.NewFile(uintptr(handle), "agent-safe-policy")
	defer func() { _ = file.Close() }()

	sd, err := windows.GetSecurityInfo(
		handle,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return nil, true, newAgentSafeError(exitCodeAuth, reasonPolicyACLUnavailable, "operator policy ACL unavailable")
	}
	if err := verifyWindowsSecurityDescriptorTrusted(sd, absPath, cfg); err != nil {
		return nil, true, err
	}

	data, err := io.ReadAll(io.LimitReader(file, maxAgentSafePolicyBytes+1))
	if err != nil {
		return nil, true, newAgentSafeError(exitCodeAuth, reasonPolicyUnreadable, "operator policy file could not be read")
	}
	if len(data) > maxAgentSafePolicyBytes {
		return nil, true, newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy file exceeds maximum allowed size")
	}
	return data, true, nil
}

func verifyAgentSafeWorkingDir(workDir string, cfg *agentSafeFSConfig) error {
	absDir, err := validateAbsoluteCleanPolicyPath(workDir)
	if err != nil {
		return newAgentSafeError(exitCodeAuth, reasonWorkingDirMismatch, "approved working directory path is invalid")
	}

	if err := validateAgentSafeWindowsAncestors(absDir, cfg, false); err != nil {
		return newAgentSafeError(exitCodeAuth, reasonWorkingDirUntrusted, "approved working directory failed trust validation")
	}

	ptr, err := windows.UTF16PtrFromString(absDir)
	if err != nil {
		return newAgentSafeError(exitCodeAuth, reasonWorkingDirUntrusted, "approved working directory path invalid")
	}
	attrs, err := windows.GetFileAttributes(ptr)
	if err != nil {
		return newAgentSafeError(exitCodeAuth, reasonWorkingDirUntrusted, "approved working directory could not be inspected")
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return newAgentSafeError(exitCodeAuth, reasonWorkingDirUntrusted, "approved working directory must be a real directory")
	}

	dirHandle, err := windows.CreateFile(
		ptr,
		windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return newAgentSafeError(exitCodeAuth, reasonWorkingDirUntrusted, "approved working directory could not be opened")
	}
	defer func() { _ = windows.CloseHandle(dirHandle) }()

	sd, err := windows.GetSecurityInfo(
		dirHandle,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return newAgentSafeError(exitCodeAuth, reasonWorkingDirUntrusted, "approved working directory ACL unavailable")
	}
	if err := verifyWindowsSecurityDescriptorTrusted(sd, absDir, cfg); err != nil {
		return newAgentSafeError(exitCodeAuth, reasonWorkingDirUntrusted, "approved working directory failed trust validation")
	}

	var expectedInfo windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(dirHandle, &expectedInfo); err != nil {
		return newAgentSafeError(exitCodeAuth, reasonWorkingDirUntrusted, "approved working directory identity unavailable")
	}

	cwdPtr, err := windows.UTF16PtrFromString(".")
	if err != nil {
		return newAgentSafeError(exitCodeAuth, reasonWorkingDirMismatch, "current working directory unavailable")
	}
	cwdHandle, err := windows.CreateFile(
		cwdPtr,
		windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	if err != nil {
		return newAgentSafeError(exitCodeAuth, reasonWorkingDirMismatch, "current working directory could not be opened")
	}
	defer func() { _ = windows.CloseHandle(cwdHandle) }()

	var cwdInfo windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(cwdHandle, &cwdInfo); err != nil {
		return newAgentSafeError(exitCodeAuth, reasonWorkingDirMismatch, "current working directory identity unavailable")
	}

	if cwdInfo.VolumeSerialNumber != expectedInfo.VolumeSerialNumber ||
		cwdInfo.FileIndexHigh != expectedInfo.FileIndexHigh ||
		cwdInfo.FileIndexLow != expectedInfo.FileIndexLow {
		return newAgentSafeError(exitCodeAuth, reasonWorkingDirMismatch, "current working directory does not match operator policy")
	}
	return nil
}

func openVerifiedAgentSafeExecutable(execPath, expectedSHA256 string, cfg *agentSafeFSConfig) (*verifiedAgentSafeExecutable, error) {
	absPath, err := validateAbsoluteCleanPolicyPath(execPath)
	if err != nil {
		return nil, newAgentSafeError(exitCodeAuth, reasonExecutableIntegrity, "executable path must be absolute and clean")
	}
	if isForbiddenShellWrapper(absPath) {
		return nil, newAgentSafeError(exitCodeAuth, reasonShellWrapperDenied, "shell wrappers are forbidden in agent-safe run")
	}

	if err := validateAgentSafeWindowsAncestors(absPath, cfg, false); err != nil {
		return nil, newAgentSafeError(exitCodeAuth, reasonExecutableIntegrity, "executable ancestor directory failed integrity verification")
	}

	ptr, err := windows.UTF16PtrFromString(absPath)
	if err != nil {
		return nil, newAgentSafeError(exitCodeAuth, reasonExecutableIntegrity, "executable path invalid")
	}
	attrs, err := windows.GetFileAttributes(ptr)
	if err != nil {
		return nil, newAgentSafeError(exitCodeAuth, reasonExecutableIntegrity, "approved executable could not be inspected")
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return nil, newAgentSafeError(exitCodeAuth, reasonExecutableSymlink, "approved executable must not be a symlink or reparse point")
	}
	if attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0 || attrs&windows.FILE_ATTRIBUTE_DEVICE != 0 {
		return nil, newAgentSafeError(exitCodeAuth, reasonExecutableIntegrity, "approved executable must be a regular file")
	}

	// Open with FILE_SHARE_READ only (omitting FILE_SHARE_WRITE and FILE_SHARE_DELETE)
	// so Windows prevents concurrent modification, rename, or deletion while open.
	handle, err := windows.CreateFile(
		ptr,
		windows.GENERIC_READ|windows.READ_CONTROL,
		windows.FILE_SHARE_READ,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return nil, newAgentSafeError(exitCodeAuth, reasonExecutableIntegrity, "approved executable could not be opened")
	}

	closeOnErr := true
	defer func() {
		if closeOnErr {
			_ = windows.CloseHandle(handle)
		}
	}()

	sd, err := windows.GetSecurityInfo(
		handle,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return nil, newAgentSafeError(exitCodeAuth, reasonExecutableIntegrity, "approved executable ACL unavailable")
	}
	if err := verifyWindowsSecurityDescriptorTrusted(sd, absPath, cfg); err != nil {
		return nil, newAgentSafeError(exitCodeAuth, reasonExecutableIntegrity, "approved executable failed trust validation")
	}

	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return nil, newAgentSafeError(exitCodeAuth, reasonExecutableIntegrity, "approved executable metadata unavailable")
	}

	hasher := sha256.New()
	var header [2]byte
	headerLen := 0
	buf := make([]byte, 32*1024)
	for {
		var read uint32
		readErr := windows.ReadFile(handle, buf, &read, nil)
		if read > 0 {
			if headerLen < 2 {
				need := min(2-headerLen, int(read))
				copy(header[headerLen:], buf[:need])
				headerLen += need
			}
			_, _ = hasher.Write(buf[:read])
		}
		if readErr != nil {
			if errors.Is(readErr, windows.ERROR_HANDLE_EOF) {
				break
			}
			return nil, newAgentSafeError(exitCodeAuth, reasonExecutableIntegrity, "approved executable could not be hashed")
		}
		if read == 0 {
			break
		}
	}

	if headerLen >= 2 && header[0] == '#' && header[1] == '!' {
		return nil, newAgentSafeError(exitCodeAuth, reasonShellWrapperDenied, "interpreted shebang scripts are forbidden in agent-safe run")
	}

	actualDigest := hex.EncodeToString(hasher.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(actualDigest), []byte(strings.ToLower(expectedSHA256))) != 1 {
		return nil, newAgentSafeError(exitCodeAuth, reasonExecutableHashMismatch, "approved executable SHA-256 digest mismatch")
	}

	closeOnErr = false
	return &verifiedAgentSafeExecutable{
		path:   absPath,
		handle: handle,
		volSer: info.VolumeSerialNumber,
		idxHi:  info.FileIndexHigh,
		idxLo:  info.FileIndexLow,
		fsCfg:  cfg,
	}, nil
}
