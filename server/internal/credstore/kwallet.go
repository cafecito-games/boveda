// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package credstore

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

const (
	defaultKWalletName   = "kdewallet"
	defaultKWalletFolder = "boveda-cli"
	kwalletProbeTimeout  = 2 * time.Second
)

// KWalletBackend stores credentials in KDE Wallet via kwallet-query.
type KWalletBackend struct {
	WalletName    string
	FolderName    string
	Runner        commandRunner
	LookPath      func(string) (string, error)
	HasSessionBus func() bool
}

// NewKWalletBackend constructs a KDE Wallet backend with default OS hooks.
func NewKWalletBackend() *KWalletBackend {
	return &KWalletBackend{
		WalletName:    defaultKWalletName,
		FolderName:    defaultKWalletFolder,
		Runner:        execCommandRunner{},
		LookPath:      exec.LookPath,
		HasSessionBus: defaultHasDBusSession,
	}
}

func (w *KWalletBackend) Name() BackendName {
	return BackendKWallet
}

func (w *KWalletBackend) Description() string {
	return "KDE Wallet (kwallet-query)"
}

func (w *KWalletBackend) runner() commandRunner {
	if w.Runner != nil {
		return w.Runner
	}
	return execCommandRunner{}
}

func (w *KWalletBackend) lookPath(binary string) (string, error) {
	if w.LookPath != nil {
		return w.LookPath(binary)
	}
	return exec.LookPath(binary)
}

func (w *KWalletBackend) hasSessionBus() bool {
	if w.HasSessionBus != nil {
		return w.HasSessionBus()
	}
	return defaultHasDBusSession()
}

func (w *KWalletBackend) wallet() string {
	if strings.TrimSpace(w.WalletName) == "" {
		return defaultKWalletName
	}
	return strings.TrimSpace(w.WalletName)
}

func (w *KWalletBackend) folder() string {
	if strings.TrimSpace(w.FolderName) == "" {
		return defaultKWalletFolder
	}
	return strings.TrimSpace(w.FolderName)
}

// Available reports whether kwallet-query and an unlocked KDE Wallet session are reachable.
func (w *KWalletBackend) Available(ctx context.Context) (bool, string) {
	if _, err := w.lookPath("kwallet-query"); err != nil {
		return false, "kwallet-query binary not found"
	}
	if !w.hasSessionBus() {
		return false, "no D-Bus session bus detected (headless environment)"
	}

	probeCtx, cancel := context.WithTimeout(ctx, kwalletProbeTimeout)
	defer cancel()

	result := w.runner().Run(probeCtx, commandSpec{
		Name: "kwallet-query",
		Args: []string{"-l", w.wallet()},
	})
	if result.Err != nil {
		return false, fmt.Sprintf("KDE Wallet unavailable: %s", sanitizeCommandStderr(result))
	}
	return true, fmt.Sprintf("KDE Wallet active (%s)", w.wallet())
}

// ProbeMetadata checks local KWallet prerequisites without invoking kwallet-query,
// which can trigger an interactive KDE Wallet unlock dialog.
func (w *KWalletBackend) ProbeMetadata(_ context.Context) BackendProbe {
	if _, err := w.lookPath("kwallet-query"); err != nil {
		return BackendProbe{
			Name:       w.Name(),
			State:      ProbeStateUnavailable,
			ReasonCode: "kwallet_cli_missing",
		}
	}
	if !w.hasSessionBus() {
		return BackendProbe{
			Name:       w.Name(),
			State:      ProbeStateUnavailable,
			ReasonCode: "dbus_session_missing",
		}
	}
	return BackendProbe{
		Name:       w.Name(),
		State:      ProbeStateUnknown,
		ReasonCode: "kwallet_probe_non_interactive",
	}
}

// Set writes an encoded secret to KDE Wallet via stdin.
func (w *KWalletBackend) Set(ctx context.Context, account, secret string) error {
	trimmedAccount := strings.TrimSpace(account)
	if trimmedAccount == "" {
		return errors.New("kwallet account name cannot be empty")
	}
	if !w.hasSessionBus() {
		return fmt.Errorf("%w: no D-Bus session bus detected", ErrUnavailable)
	}

	result := w.runner().Run(ctx, commandSpec{
		Name:  "kwallet-query",
		Args:  []string{"-f", w.folder(), "-w", trimmedAccount, w.wallet()},
		Stdin: encodeStoredSecret(secret),
	})
	if result.Err != nil {
		return classifyKWalletError("store KDE Wallet item", result)
	}
	return nil
}

// Get reads a secret from KDE Wallet.
func (w *KWalletBackend) Get(ctx context.Context, account string) (string, error) {
	trimmedAccount := strings.TrimSpace(account)
	if trimmedAccount == "" {
		return "", errors.New("kwallet account name cannot be empty")
	}
	if !w.hasSessionBus() {
		return "", fmt.Errorf("%w: no D-Bus session bus detected", ErrUnavailable)
	}

	result := w.runner().Run(ctx, commandSpec{
		Name: "kwallet-query",
		Args: []string{"-f", w.folder(), "-r", trimmedAccount, w.wallet()},
	})
	if result.Err != nil {
		return "", classifyKWalletError("read KDE Wallet item", result)
	}
	if strings.TrimSpace(result.Stdout) == "" {
		return "", ErrNotFound
	}
	return decodeStoredSecret(result.Stdout)
}

// Delete clears a KDE Wallet entry by overwriting its bytes with an empty value.
func (w *KWalletBackend) Delete(ctx context.Context, account string) error {
	trimmedAccount := strings.TrimSpace(account)
	if trimmedAccount == "" {
		return errors.New("kwallet account name cannot be empty")
	}
	if !w.hasSessionBus() {
		return fmt.Errorf("%w: no D-Bus session bus detected", ErrUnavailable)
	}

	if _, err := w.Get(ctx, trimmedAccount); err != nil {
		return err
	}

	result := w.runner().Run(ctx, commandSpec{
		Name:  "kwallet-query",
		Args:  []string{"-f", w.folder(), "-w", trimmedAccount, w.wallet()},
		Stdin: "",
	})
	if result.Err != nil {
		return classifyKWalletError("clear KDE Wallet item", result)
	}
	return nil
}

func classifyKWalletError(action string, result commandResult) error {
	lower := strings.ToLower(result.Stderr)
	if strings.Contains(lower, "failed to read entry") || strings.Contains(lower, "does not exist") {
		return ErrNotFound
	}
	if strings.Contains(lower, "wallet is closed") || strings.Contains(lower, "locked") || strings.Contains(lower, "denied") {
		return fmt.Errorf("%w: %s", ErrLocked, sanitizeCommandStderr(result))
	}
	return fmt.Errorf("%s: %s", action, sanitizeCommandStderr(result))
}
