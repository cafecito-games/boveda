// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package credstore

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

const (
	// Windows Credential Manager limits CREDENTIAL.CredentialBlobSize to 5 * 512 = 2560 bytes.
	maxWinCredBlobBytes = 2560
)

type winCredAPI interface {
	Available() (bool, string)
	Read(target string) ([]byte, error)
	Write(target, username, comment string, blob []byte) error
	Delete(target string) error
}

// WinCredBackend stores credentials in Windows Credential Manager via advapi32.dll.
type WinCredBackend struct {
	ServiceName string
	API         winCredAPI
}

// NewWinCredBackend constructs a Windows Credential Manager backend with the platform API.
func NewWinCredBackend(serviceName string) *WinCredBackend {
	if strings.TrimSpace(serviceName) == "" {
		serviceName = DefaultServiceName
	}
	return &WinCredBackend{
		ServiceName: serviceName,
		API:         defaultWinCredAPI(),
	}
}

func (w *WinCredBackend) Name() BackendName {
	return BackendWinCred
}

func (w *WinCredBackend) Description() string {
	return "Windows Credential Manager (DPAPI-protected advapi32.dll generic credentials)"
}

func (w *WinCredBackend) api() winCredAPI {
	if w.API != nil {
		return w.API
	}
	return defaultWinCredAPI()
}

func (w *WinCredBackend) service() string {
	if strings.TrimSpace(w.ServiceName) == "" {
		return DefaultServiceName
	}
	return strings.TrimSpace(w.ServiceName)
}

func (w *WinCredBackend) targetName(account string) (string, error) {
	trimmed := strings.TrimSpace(account)
	if trimmed == "" {
		return "", errors.New("windows credential account name cannot be empty")
	}
	return w.service() + ":" + trimmed, nil
}

// Available reports whether Windows Credential Manager APIs are accessible.
func (w *WinCredBackend) Available(_ context.Context) (bool, string) {
	return w.api().Available()
}

// ProbeMetadata inspects Windows Credential Manager availability without accessing
// stored credentials or returning raw error details.
func (w *WinCredBackend) ProbeMetadata(_ context.Context) BackendProbe {
	if available, _ := w.api().Available(); available {
		return BackendProbe{
			Name:       w.Name(),
			State:      ProbeStateReady,
			ReasonCode: "wincred_ready",
		}
	}
	return BackendProbe{
		Name:       w.Name(),
		State:      ProbeStateUnavailable,
		ReasonCode: "wincred_unavailable",
	}
}

// Set writes a secret to Windows Credential Manager.
func (w *WinCredBackend) Set(_ context.Context, account, secret string) error {
	target, err := w.targetName(account)
	if err != nil {
		return err
	}
	blob := []byte(secret)
	defer clear(blob)
	if len(blob) > maxWinCredBlobBytes {
		return fmt.Errorf("credential exceeds Windows Credential Manager limit of %d bytes", maxWinCredBlobBytes)
	}
	return w.api().Write(target, strings.TrimSpace(account), "Boveda CLI credential", blob)
}

// Get reads a secret from Windows Credential Manager.
func (w *WinCredBackend) Get(_ context.Context, account string) (string, error) {
	target, err := w.targetName(account)
	if err != nil {
		return "", err
	}
	blob, err := w.api().Read(target)
	if err != nil {
		return "", err
	}
	defer clear(blob)
	return string(blob), nil
}

// Delete removes a secret from Windows Credential Manager.
func (w *WinCredBackend) Delete(_ context.Context, account string) error {
	target, err := w.targetName(account)
	if err != nil {
		return err
	}
	return w.api().Delete(target)
}
