// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build windows

package credstore

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	credTypeGeneric         uint32 = 1
	credPersistLocalMachine uint32 = 2
)

type winCredential struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        windows.Filetime
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

type nativeWinCredAPI struct {
	credWriteW  *windows.LazyProc
	credReadW   *windows.LazyProc
	credDeleteW *windows.LazyProc
	credFree    *windows.LazyProc
}

func defaultWinCredAPI() winCredAPI {
	advapi32 := windows.NewLazySystemDLL("advapi32.dll")
	return &nativeWinCredAPI{
		credWriteW:  advapi32.NewProc("CredWriteW"),
		credReadW:   advapi32.NewProc("CredReadW"),
		credDeleteW: advapi32.NewProc("CredDeleteW"),
		credFree:    advapi32.NewProc("CredFree"),
	}
}

func (n *nativeWinCredAPI) Available() (bool, string) {
	for _, proc := range []*windows.LazyProc{n.credWriteW, n.credReadW, n.credDeleteW, n.credFree} {
		if err := proc.Find(); err != nil {
			return false, fmt.Sprintf("Windows Credential Manager API unavailable: %v", err)
		}
	}
	return true, "Windows Credential Manager (advapi32.dll)"
}

func (n *nativeWinCredAPI) Write(target, username, comment string, blob []byte) error {
	targetPtr, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return fmt.Errorf("encode credential target name: %w", err)
	}
	userPtr, err := windows.UTF16PtrFromString(username)
	if err != nil {
		return fmt.Errorf("encode credential user name: %w", err)
	}
	commentPtr, err := windows.UTF16PtrFromString(comment)
	if err != nil {
		return fmt.Errorf("encode credential comment: %w", err)
	}

	var blobPtr *byte
	if len(blob) > 0 {
		blobPtr = &blob[0]
	}
	cred := winCredential{
		Type:               credTypeGeneric,
		TargetName:         targetPtr,
		Comment:            commentPtr,
		CredentialBlobSize: uint32(len(blob)),
		CredentialBlob:     blobPtr,
		Persist:            credPersistLocalMachine,
		UserName:           userPtr,
	}

	ret, _, callErr := n.credWriteW.Call(uintptr(unsafe.Pointer(&cred)), 0)
	if ret == 0 {
		return fmt.Errorf("CredWriteW failed: %w", callErr)
	}
	return nil
}

func (n *nativeWinCredAPI) Read(target string) ([]byte, error) {
	targetPtr, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return nil, fmt.Errorf("encode credential target name: %w", err)
	}

	var credPtr *winCredential
	ret, _, callErr := n.credReadW.Call(
		uintptr(unsafe.Pointer(targetPtr)),
		uintptr(credTypeGeneric),
		0,
		uintptr(unsafe.Pointer(&credPtr)),
	)
	if ret == 0 {
		if errors.Is(callErr, windows.ERROR_NOT_FOUND) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("CredReadW failed: %w", callErr)
	}
	defer func() {
		_, _, _ = n.credFree.Call(uintptr(unsafe.Pointer(credPtr)))
	}()

	if credPtr == nil || credPtr.CredentialBlobSize == 0 || credPtr.CredentialBlob == nil {
		return []byte{}, nil
	}
	raw := unsafe.Slice(credPtr.CredentialBlob, credPtr.CredentialBlobSize)
	copied := make([]byte, len(raw))
	copy(copied, raw)
	return copied, nil
}

func (n *nativeWinCredAPI) Delete(target string) error {
	targetPtr, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return fmt.Errorf("encode credential target name: %w", err)
	}

	ret, _, callErr := n.credDeleteW.Call(
		uintptr(unsafe.Pointer(targetPtr)),
		uintptr(credTypeGeneric),
		0,
	)
	if ret == 0 {
		if errors.Is(callErr, windows.ERROR_NOT_FOUND) {
			return ErrNotFound
		}
		return fmt.Errorf("CredDeleteW failed: %w", callErr)
	}
	return nil
}
