// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package credstore

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	keychainExitInteractionNotAllowed = 36
	keychainExitItemNotFound          = 44
	keychainExitAuthFailed            = 51
	keychainProbeTimeout              = 3 * time.Second
)

// KeychainBackend stores credentials in the macOS Keychain via /usr/bin/security
// with an explicit per-binary ACL (-T <resolved-boveda-executable>) and never uses -A.
type KeychainBackend struct {
	ServiceName       string
	Runner            commandRunner
	LookPath          func(string) (string, error)
	ResolveExecutable func() (string, error)
}

// NewKeychainBackend constructs a macOS Keychain backend with default OS hooks.
func NewKeychainBackend(serviceName string) *KeychainBackend {
	if strings.TrimSpace(serviceName) == "" {
		serviceName = DefaultServiceName
	}
	return &KeychainBackend{
		ServiceName:       serviceName,
		Runner:            execCommandRunner{},
		LookPath:          exec.LookPath,
		ResolveExecutable: resolveCurrentExecutable,
	}
}

func (k *KeychainBackend) Name() BackendName {
	return BackendKeychain
}

func (k *KeychainBackend) Description() string {
	return "macOS Keychain (per-binary ACL restricted to the boveda executable)"
}

func (k *KeychainBackend) runner() commandRunner {
	if k.Runner != nil {
		return k.Runner
	}
	return execCommandRunner{}
}

func (k *KeychainBackend) lookPath(binary string) (string, error) {
	if k.LookPath != nil {
		return k.LookPath(binary)
	}
	return exec.LookPath(binary)
}

func (k *KeychainBackend) resolveExecutable() (string, error) {
	resolver := k.ResolveExecutable
	if resolver == nil {
		resolver = resolveCurrentExecutable
	}
	exePath, err := resolver()
	if err != nil {
		return "", fmt.Errorf("resolve boveda executable path for macOS Keychain ACL: %w", err)
	}
	trimmed := strings.TrimSpace(exePath)
	if trimmed == "" || !filepath.IsAbs(trimmed) {
		return "", fmt.Errorf("resolved boveda executable path %q must be an absolute path", exePath)
	}
	if strings.ContainsAny(trimmed, "\r\n") {
		return "", errors.New("resolved boveda executable path contains control characters")
	}
	return trimmed, nil
}

func resolveCurrentExecutable() (string, error) {
	exePath, err := os.Executable()
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(exePath)
	if err != nil {
		return "", err
	}
	return filepath.Clean(resolved), nil
}

func (k *KeychainBackend) service() string {
	if strings.TrimSpace(k.ServiceName) == "" {
		return DefaultServiceName
	}
	return strings.TrimSpace(k.ServiceName)
}

// Available reports whether the macOS security CLI, executable path, and unlocked user keychain are usable.
func (k *KeychainBackend) Available(ctx context.Context) (bool, string) {
	if _, err := k.lookPath("security"); err != nil {
		return false, "macOS security CLI not found"
	}
	if _, err := k.resolveExecutable(); err != nil {
		return false, err.Error()
	}

	probeCtx, cancel := context.WithTimeout(ctx, keychainProbeTimeout)
	defer cancel()

	keychainPath, err := k.defaultKeychain(probeCtx)
	if err != nil {
		return false, err.Error()
	}
	if err := k.requireUnlockedKeychain(probeCtx, keychainPath); err != nil {
		return false, err.Error()
	}
	return true, fmt.Sprintf("unlocked login keychain (%s)", keychainPath)
}

// Set stores a secret in the default macOS user keychain with an ACL explicitly naming
// the resolved boveda binary (-T <executable>) and never using -A.
func (k *KeychainBackend) Set(ctx context.Context, account, secret string) error {
	trimmedAccount := strings.TrimSpace(account)
	if trimmedAccount == "" {
		return errors.New("keychain account name cannot be empty")
	}
	if strings.ContainsAny(trimmedAccount, "\r\n") {
		return errors.New("keychain account name cannot contain newlines")
	}

	exePath, err := k.resolveExecutable()
	if err != nil {
		return err
	}

	keychainPath, err := k.defaultKeychain(ctx)
	if err != nil {
		return err
	}
	if err := k.requireUnlockedKeychain(ctx, keychainPath); err != nil {
		return err
	}

	// Delete any pre-existing entry first so macOS creates a fresh item with the
	// strict -T <boveda-executable> ACL instead of retaining an older ACL.
	if err := k.deleteFromKeychain(ctx, keychainPath, trimmedAccount); err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}

	// Pass add-generic-password over stdin to `security -i` so the secret never
	// appears in process arguments (ps). Encode the secret as URL-safe base64 with
	// a prefix so arbitrary characters round-trip without quoting ambiguity.
	stdinCommand, err := buildKeychainAddCommand(k.service(), trimmedAccount, exePath, encodeStoredSecret(secret), keychainPath)
	if err != nil {
		return err
	}

	result := k.runner().Run(ctx, commandSpec{
		Name:  "security",
		Args:  []string{"-i"},
		Stdin: stdinCommand,
	})
	if err := classifyKeychainWriteResult(result); err != nil {
		return err
	}
	return nil
}

// Get retrieves a secret from the default macOS user keychain.
func (k *KeychainBackend) Get(ctx context.Context, account string) (string, error) {
	trimmedAccount := strings.TrimSpace(account)
	if trimmedAccount == "" {
		return "", errors.New("keychain account name cannot be empty")
	}

	keychainPath, err := k.defaultKeychain(ctx)
	if err != nil {
		return "", err
	}
	if err := k.requireUnlockedKeychain(ctx, keychainPath); err != nil {
		return "", err
	}

	args := []string{
		"find-generic-password",
		"-s", k.service(),
		"-a", trimmedAccount,
		"-w",
	}
	if keychainPath != "" {
		args = append(args, keychainPath)
	}

	result := k.runner().Run(ctx, commandSpec{
		Name: "security",
		Args: args,
	})
	if result.Err != nil {
		return "", classifyKeychainError("read macOS Keychain item", result)
	}
	return decodeStoredSecret(result.Stdout)
}

// Delete removes a secret from the default macOS user keychain.
func (k *KeychainBackend) Delete(ctx context.Context, account string) error {
	trimmedAccount := strings.TrimSpace(account)
	if trimmedAccount == "" {
		return errors.New("keychain account name cannot be empty")
	}

	keychainPath, err := k.defaultKeychain(ctx)
	if err != nil {
		return err
	}
	if err := k.requireUnlockedKeychain(ctx, keychainPath); err != nil {
		return err
	}
	return k.deleteFromKeychain(ctx, keychainPath, trimmedAccount)
}

func (k *KeychainBackend) deleteFromKeychain(ctx context.Context, keychainPath, account string) error {
	args := []string{
		"delete-generic-password",
		"-s", k.service(),
		"-a", account,
	}
	if keychainPath != "" {
		args = append(args, keychainPath)
	}

	result := k.runner().Run(ctx, commandSpec{
		Name: "security",
		Args: args,
	})
	if result.Err != nil {
		return classifyKeychainError("delete macOS Keychain item", result)
	}
	return nil
}

func (k *KeychainBackend) defaultKeychain(ctx context.Context) (string, error) {
	result := k.runner().Run(ctx, commandSpec{
		Name: "security",
		Args: []string{"default-keychain", "-d", "user"},
	})
	if result.Err != nil {
		return "", fmt.Errorf("%w: locate default macOS keychain: %s", ErrUnavailable, sanitizeCommandStderr(result))
	}
	trimmed := strings.TrimSpace(result.Stdout)
	trimmed = strings.Trim(trimmed, "\"")
	if trimmed == "" || strings.ContainsAny(trimmed, "\r\n") {
		return "", fmt.Errorf("%w: default macOS keychain path is empty", ErrUnavailable)
	}
	return trimmed, nil
}

func (k *KeychainBackend) requireUnlockedKeychain(ctx context.Context, keychainPath string) error {
	args := []string{"show-keychain-info"}
	if keychainPath != "" {
		args = append(args, keychainPath)
	}
	result := k.runner().Run(ctx, commandSpec{
		Name: "security",
		Args: args,
	})
	if result.Err != nil {
		if isKeychainLocked(result) {
			return fmt.Errorf("%w: macOS Keychain is locked; unlock it with 'security unlock-keychain' and retry", ErrLocked)
		}
		return fmt.Errorf("%w: inspect macOS Keychain status: %s", ErrUnavailable, sanitizeCommandStderr(result))
	}
	combined := strings.ToLower(result.Stdout + "\n" + result.Stderr)
	if strings.Contains(combined, "is locked") || strings.Contains(combined, "interaction is not allowed") {
		return fmt.Errorf("%w: macOS Keychain is locked; unlock it with 'security unlock-keychain' and retry", ErrLocked)
	}
	return nil
}

// buildKeychainAddCommand builds the stdin line for `security -i`.
// It explicitly binds the ACL to executablePath via `-T` and never emits `-A`.
func buildKeychainAddCommand(service, account, executablePath, encodedSecret, keychainPath string) (string, error) {
	if strings.TrimSpace(executablePath) == "" {
		return "", errors.New("executable path is required for macOS Keychain ACL")
	}
	label := fmt.Sprintf("Boveda CLI (%s)", account)
	parts := []string{
		"add-generic-password",
		"-s", quoteSecurityArg(service),
		"-a", quoteSecurityArg(account),
		"-l", quoteSecurityArg(label),
		"-T", quoteSecurityArg(executablePath),
		"-w", quoteSecurityArg(encodedSecret),
	}
	if strings.TrimSpace(keychainPath) != "" {
		parts = append(parts, quoteSecurityArg(keychainPath))
	}
	return strings.Join(parts, " ") + "\n", nil
}

func quoteSecurityArg(value string) string {
	replacer := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	return `"` + replacer.Replace(value) + `"`
}

func classifyKeychainWriteResult(result commandResult) error {
	stderr := strings.TrimSpace(result.Stderr)
	if result.Err == nil && stderr == "" {
		return nil
	}
	if isKeychainLocked(result) {
		return fmt.Errorf("%w: macOS Keychain is locked; unlock it with 'security unlock-keychain' and retry", ErrLocked)
	}
	detail := sanitizeCommandStderr(result)
	if detail == "" {
		detail = "unknown security CLI failure"
	}
	return fmt.Errorf("store macOS Keychain item: %s", detail)
}

func classifyKeychainError(action string, result commandResult) error {
	lower := strings.ToLower(result.Stderr)
	if result.ExitCode == keychainExitItemNotFound || strings.Contains(lower, "could not be found") {
		return ErrNotFound
	}
	if isKeychainLocked(result) {
		return fmt.Errorf("%w: macOS Keychain is locked or denied access; unlock it with 'security unlock-keychain' and retry", ErrLocked)
	}
	return fmt.Errorf("%s: %s", action, sanitizeCommandStderr(result))
}

func isKeychainLocked(result commandResult) bool {
	if result.ExitCode == keychainExitInteractionNotAllowed || result.ExitCode == keychainExitAuthFailed {
		return true
	}
	lower := strings.ToLower(result.Stderr)
	return strings.Contains(lower, "interaction is not allowed") ||
		strings.Contains(lower, "is locked") ||
		strings.Contains(lower, "user canceled") ||
		strings.Contains(lower, "authorization failed")
}

func sanitizeCommandStderr(result commandResult) string {
	trimmed := strings.TrimSpace(result.Stderr)
	if trimmed != "" {
		return trimmed
	}
	if result.Err != nil {
		return result.Err.Error()
	}
	return ""
}
