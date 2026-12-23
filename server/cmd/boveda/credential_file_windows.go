// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	profileStoreLocksMu sync.Mutex
	profileStoreLocks   = make(map[string]*sync.Mutex)
)

func processProfileStoreLock(path string) *sync.Mutex {
	cleaned := filepath.Clean(path)
	profileStoreLocksMu.Lock()
	defer profileStoreLocksMu.Unlock()
	lock, exists := profileStoreLocks[cleaned]
	if !exists {
		lock = &sync.Mutex{}
		profileStoreLocks[cleaned] = lock
	}
	return lock
}

func lockProfileStoreFile(storePath string) (func(), error) {
	lockPath := storePath + ".lock"
	procLock := processProfileStoreLock(lockPath)
	procLock.Lock()

	directory := filepath.Dir(lockPath)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		procLock.Unlock()
		return nil, fmt.Errorf("create profile store directory %q: %w", directory, err)
	}

	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		procLock.Unlock()
		return nil, fmt.Errorf("open profile store lock %q: %w", lockPath, err)
	}

	var overlapped windows.Overlapped
	if err := windows.LockFileEx(
		windows.Handle(lockFile.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK,
		0,
		1,
		0,
		&overlapped,
	); err != nil {
		_ = lockFile.Close()
		procLock.Unlock()
		return nil, fmt.Errorf("acquire profile store lock %q: %w", lockPath, err)
	}

	return func() {
		var unlockOverlapped windows.Overlapped
		_ = windows.UnlockFileEx(windows.Handle(lockFile.Fd()), 0, 1, 0, &unlockOverlapped)
		_ = lockFile.Close()
		procLock.Unlock()
	}, nil
}

func preflightProtectedCredentialFile(absPath string) (string, error) {
	if _, err := validateWindowsCredentialParent(absPath); err != nil {
		return "", err
	}
	if err := verifyWindowsDestinationAbsent(absPath); err != nil {
		return "", err
	}
	if err := checkCredentialPathNotGitTracked(absPath); err != nil {
		return "", err
	}
	return absPath, nil
}

func publishProtectedCredentialFile(absPath string, payload []byte, hooks credentialFileHooks) (string, error) {
	userSID, err := validateWindowsCredentialParent(absPath)
	if err != nil {
		return "", err
	}
	if err := verifyWindowsDestinationAbsent(absPath); err != nil {
		return "", err
	}
	if err := checkCredentialPathNotGitTracked(absPath); err != nil {
		return "", err
	}

	ownerSD, err := buildOwnerOnlySecurityDescriptor(userSID)
	if err != nil {
		return "", err
	}

	tempName, err := generateCredentialTempName()
	if err != nil {
		return "", err
	}
	tempPath := filepath.Join(filepath.Dir(absPath), tempName)
	tempPtr, err := windows.UTF16PtrFromString(tempPath)
	if err != nil {
		return "", fmt.Errorf("encode temporary path: %w", err)
	}

	securityAttrs := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: ownerSD,
	}
	handle, err := windows.CreateFile(
		tempPtr,
		windows.GENERIC_WRITE|windows.READ_CONTROL,
		0,
		securityAttrs,
		windows.CREATE_NEW,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return "", fmt.Errorf("create temporary credential file in %q: %w", filepath.Dir(absPath), err)
	}

	tempExists := true
	defer func() {
		if tempExists {
			_ = os.Remove(tempPath)
		}
	}()

	if err := verifyWindowsOwnerOnlyFileACL(tempPath, userSID); err != nil {
		_ = windows.CloseHandle(handle)
		return "", err
	}

	if err := writeAllWindowsHandle(handle, payload, hooks.writeErr); err != nil {
		_ = windows.CloseHandle(handle)
		return "", fmt.Errorf("write credential payload: %w", err)
	}

	if hooks.syncErr != nil {
		_ = windows.CloseHandle(handle)
		return "", fmt.Errorf("sync credential file: %w", hooks.syncErr)
	}
	if err := windows.FlushFileBuffers(handle); err != nil {
		_ = windows.CloseHandle(handle)
		return "", fmt.Errorf("sync credential file: %w", err)
	}
	if err := windows.CloseHandle(handle); err != nil {
		return "", fmt.Errorf("close temporary credential file: %w", err)
	}

	if hooks.beforePublish != nil {
		if err := hooks.beforePublish(absPath); err != nil {
			return "", err
		}
	}

	if err := checkCredentialPathNotGitTracked(absPath); err != nil {
		return "", err
	}

	targetPtr, err := windows.UTF16PtrFromString(absPath)
	if err != nil {
		return "", fmt.Errorf("encode destination path: %w", err)
	}
	// Atomic no-replace publication: omit MOVEFILE_REPLACE_EXISTING so concurrent writers cannot overwrite.
	if err := windows.MoveFileEx(tempPtr, targetPtr, windows.MOVEFILE_WRITE_THROUGH); err != nil {
		if errors.Is(err, windows.ERROR_ALREADY_EXISTS) || errors.Is(err, windows.ERROR_FILE_EXISTS) {
			return "", fmt.Errorf("destination %q already exists; refusing to overwrite: %w", absPath, os.ErrExist)
		}
		return "", fmt.Errorf("publish credential file %q atomically: %w", absPath, err)
	}
	tempExists = false
	return absPath, nil
}

func currentWindowsUserSID() (*windows.SID, error) {
	tokenUser, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("resolve current Windows user SID: %w", err)
	}
	if tokenUser == nil || tokenUser.User.Sid == nil {
		return nil, errors.New("current Windows user SID is empty")
	}
	return tokenUser.User.Sid, nil
}

func buildOwnerOnlySecurityDescriptor(userSID *windows.SID) (*windows.SECURITY_DESCRIPTOR, error) {
	sddl := fmt.Sprintf("D:P(A;;FA;;;%s)", userSID.String())
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, fmt.Errorf("build owner-only Windows security descriptor: %w", err)
	}
	return sd, nil
}

func validateWindowsCredentialParent(absPath string) (*windows.SID, error) {
	userSID, err := currentWindowsUserSID()
	if err != nil {
		return nil, err
	}

	parentDir := filepath.Dir(absPath)
	if err := validateWindowsNoReparsePoints(parentDir); err != nil {
		return nil, err
	}

	parentPtr, err := windows.UTF16PtrFromString(parentDir)
	if err != nil {
		return nil, fmt.Errorf("encode parent directory path: %w", err)
	}
	attrs, err := windows.GetFileAttributes(parentPtr)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil, fmt.Errorf("parent directory %q does not exist; create a private owner-only directory first", parentDir)
		}
		return nil, fmt.Errorf("inspect parent directory %q: %w", parentDir, err)
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return nil, fmt.Errorf("refusing to write credential into symlink/junction parent directory %q", parentDir)
	}
	if attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return nil, fmt.Errorf("parent path %q is not a directory", parentDir)
	}

	if err := verifyWindowsPrivateDirectoryACL(parentDir, userSID); err != nil {
		return nil, err
	}
	return userSID, nil
}

func validateWindowsNoReparsePoints(parentDir string) error {
	cleaned := filepath.Clean(parentDir)
	volume := filepath.VolumeName(cleaned)
	current := cleaned
	for current != "" && current != volume && current != volume+string(os.PathSeparator) {
		ptr, err := windows.UTF16PtrFromString(current)
		if err != nil {
			return fmt.Errorf("encode ancestor path %q: %w", current, err)
		}
		attrs, err := windows.GetFileAttributes(ptr)
		if err != nil {
			if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
				return fmt.Errorf("parent directory %q does not exist; create a private owner-only directory first", parentDir)
			}
			return fmt.Errorf("inspect ancestor path %q: %w", current, err)
		}
		if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return fmt.Errorf("refusing destination under symlink/junction path %q", current)
		}
		next := filepath.Dir(current)
		if next == current {
			break
		}
		current = next
	}
	return nil
}

func verifyWindowsDestinationAbsent(absPath string) error {
	ptr, err := windows.UTF16PtrFromString(absPath)
	if err != nil {
		return fmt.Errorf("encode destination path: %w", err)
	}
	attrs, err := windows.GetFileAttributes(ptr)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return nil
		}
		return fmt.Errorf("inspect destination %q: %w", absPath, err)
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("refusing to write credential to symlink/reparse point %q", absPath)
	}
	if attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0 || attrs&windows.FILE_ATTRIBUTE_DEVICE != 0 {
		return fmt.Errorf("refusing to write credential to non-regular destination %q", absPath)
	}
	return fmt.Errorf("destination %q already exists; refusing to overwrite: %w", absPath, os.ErrExist)
}

func verifyWindowsPrivateDirectoryACL(parentDir string, userSID *windows.SID) error {
	sd, err := windows.GetNamedSecurityInfo(
		parentDir,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return fmt.Errorf("inspect Windows ACL on parent directory %q (filesystem may not support ACL guarantees): %w", parentDir, err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return fmt.Errorf("inspect owner on parent directory %q: %v", parentDir, err)
	}
	systemSID, _ := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	adminsSID, _ := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if !owner.Equals(userSID) && !(adminsSID != nil && owner.Equals(adminsSID) && windows.GetCurrentProcessToken().IsElevated()) {
		return fmt.Errorf("refusing insecure parent directory %q: directory must be owned by current user", parentDir)
	}

	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("inspect DACL on parent directory %q: %w", parentDir, err)
	}
	if dacl == nil {
		return fmt.Errorf("refusing insecure parent directory %q: null DACL allows unrestricted access", parentDir)
	}
	for index := uint32(0); index < uint32(dacl.AceCount); index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, index, &ace); err != nil {
			return fmt.Errorf("read ACE %d on parent directory %q: %w", index, parentDir, err)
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
		return fmt.Errorf("refusing insecure parent directory %q: ACL grants access to non-owner principal %s", parentDir, trustee.String())
	}
	return nil
}

func verifyWindowsOwnerOnlyFileACL(filePath string, userSID *windows.SID) error {
	sd, err := windows.GetNamedSecurityInfo(
		filePath,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return fmt.Errorf("verify owner-only Windows ACL on %q (filesystem may not support ACL guarantees): %w", filePath, err)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return fmt.Errorf("filesystem at %q does not enforce owner-only Windows ACLs", filepath.Dir(filePath))
	}
	foundOwner := false
	for index := uint32(0); index < uint32(dacl.AceCount); index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, index, &ace); err != nil {
			return fmt.Errorf("read ACE %d on %q: %w", index, filePath, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		trustee := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !trustee.Equals(userSID) {
			return fmt.Errorf("filesystem at %q did not enforce owner-only ACL (unexpected principal %s)", filepath.Dir(filePath), trustee.String())
		}
		foundOwner = true
	}
	if !foundOwner {
		return fmt.Errorf("filesystem at %q did not apply owner ACL entry", filepath.Dir(filePath))
	}
	return nil
}

func writeAllWindowsHandle(handle windows.Handle, data []byte, injectedErr error) error {
	if injectedErr != nil {
		if len(data) > 0 {
			prefixLen := min(len(data), 8)
			var written uint32
			_ = windows.WriteFile(handle, data[:prefixLen], &written, nil)
		}
		return injectedErr
	}
	remaining := data
	for len(remaining) > 0 {
		var written uint32
		if err := windows.WriteFile(handle, remaining, &written, nil); err != nil {
			return err
		}
		if written == 0 {
			return errors.New("short write to temporary credential file")
		}
		remaining = remaining[written:]
	}
	return nil
}
