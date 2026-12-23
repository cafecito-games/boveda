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
	secretServiceProbeAccount = "__boveda_probe__"
	secretServiceProbeTimeout = 2 * time.Second
)

// SecretServiceBackend stores credentials in the freedesktop.org Secret Service
// (GNOME Keyring, KDE Secret Service portal, KeePassXC) via secret-tool.
type SecretServiceBackend struct {
	ServiceName   string
	Runner        commandRunner
	LookPath      func(string) (string, error)
	HasSessionBus func() bool
}

// NewSecretServiceBackend constructs a Linux Secret Service backend with default OS hooks.
func NewSecretServiceBackend(serviceName string) *SecretServiceBackend {
	if strings.TrimSpace(serviceName) == "" {
		serviceName = DefaultServiceName
	}
	return &SecretServiceBackend{
		ServiceName:   serviceName,
		Runner:        execCommandRunner{},
		LookPath:      exec.LookPath,
		HasSessionBus: defaultHasDBusSession,
	}
}

func (s *SecretServiceBackend) Name() BackendName {
	return BackendSecretService
}

func (s *SecretServiceBackend) Description() string {
	return "Linux Secret Service (libsecret / GNOME Keyring via secret-tool)"
}

func (s *SecretServiceBackend) runner() commandRunner {
	if s.Runner != nil {
		return s.Runner
	}
	return execCommandRunner{}
}

func (s *SecretServiceBackend) lookPath(binary string) (string, error) {
	if s.LookPath != nil {
		return s.LookPath(binary)
	}
	return exec.LookPath(binary)
}

func (s *SecretServiceBackend) hasSessionBus() bool {
	if s.HasSessionBus != nil {
		return s.HasSessionBus()
	}
	return defaultHasDBusSession()
}

func (s *SecretServiceBackend) service() string {
	if strings.TrimSpace(s.ServiceName) == "" {
		return DefaultServiceName
	}
	return strings.TrimSpace(s.ServiceName)
}

func defaultHasDBusSession() bool {
	if strings.TrimSpace(os.Getenv("DBUS_SESSION_BUS_ADDRESS")) != "" {
		return true
	}
	if runtimeDir := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR")); runtimeDir != "" {
		if _, err := os.Stat(filepath.Join(runtimeDir, "bus")); err == nil {
			return true
		}
	}
	return false
}

// Available probes whether secret-tool and an active Secret Service D-Bus daemon are reachable.
func (s *SecretServiceBackend) Available(ctx context.Context) (bool, string) {
	if _, err := s.lookPath("secret-tool"); err != nil {
		return false, "secret-tool binary not found"
	}
	if !s.hasSessionBus() {
		return false, "no D-Bus session bus detected (headless environment)"
	}

	probeCtx, cancel := context.WithTimeout(ctx, secretServiceProbeTimeout)
	defer cancel()

	result := s.runner().Run(probeCtx, commandSpec{
		Name: "secret-tool",
		Args: []string{"lookup", "service", s.service(), "account", secretServiceProbeAccount},
	})
	if result.Err == nil {
		return true, "freedesktop Secret Service active"
	}
	if result.ExitCode == 1 && strings.TrimSpace(result.Stderr) == "" {
		return true, "freedesktop Secret Service active"
	}
	return false, fmt.Sprintf("Secret Service unavailable: %s", sanitizeCommandStderr(result))
}

// ProbeMetadata checks local Secret Service prerequisites without invoking secret-tool
// lookup, which could trigger an interactive keyring unlock prompt.
func (s *SecretServiceBackend) ProbeMetadata(_ context.Context) BackendProbe {
	if _, err := s.lookPath("secret-tool"); err != nil {
		return BackendProbe{
			Name:       s.Name(),
			State:      ProbeStateUnavailable,
			ReasonCode: "secret_service_cli_missing",
		}
	}
	if !s.hasSessionBus() {
		return BackendProbe{
			Name:       s.Name(),
			State:      ProbeStateUnavailable,
			ReasonCode: "dbus_session_missing",
		}
	}
	return BackendProbe{
		Name:       s.Name(),
		State:      ProbeStateUnknown,
		ReasonCode: "secret_service_probe_non_interactive",
	}
}

// Set stores a secret via secret-tool reading the secret value strictly from stdin.
func (s *SecretServiceBackend) Set(ctx context.Context, account, secret string) error {
	trimmedAccount := strings.TrimSpace(account)
	if trimmedAccount == "" {
		return errors.New("secret-service account name cannot be empty")
	}
	if !s.hasSessionBus() {
		return fmt.Errorf("%w: no D-Bus session bus detected", ErrUnavailable)
	}

	label := fmt.Sprintf("Boveda CLI (%s)", trimmedAccount)
	result := s.runner().Run(ctx, commandSpec{
		Name: "secret-tool",
		Args: []string{
			"store",
			"--label=" + label,
			"service", s.service(),
			"account", trimmedAccount,
		},
		Stdin: encodeStoredSecret(secret),
	})
	if result.Err != nil {
		return classifySecretServiceError("store Secret Service item", result)
	}
	return nil
}

// Get retrieves a secret from Secret Service via secret-tool lookup.
func (s *SecretServiceBackend) Get(ctx context.Context, account string) (string, error) {
	trimmedAccount := strings.TrimSpace(account)
	if trimmedAccount == "" {
		return "", errors.New("secret-service account name cannot be empty")
	}
	if !s.hasSessionBus() {
		return "", fmt.Errorf("%w: no D-Bus session bus detected", ErrUnavailable)
	}

	result := s.runner().Run(ctx, commandSpec{
		Name: "secret-tool",
		Args: []string{"lookup", "service", s.service(), "account", trimmedAccount},
	})
	if result.Err != nil {
		if result.ExitCode == 1 && strings.TrimSpace(result.Stderr) == "" {
			return "", ErrNotFound
		}
		return "", classifySecretServiceError("read Secret Service item", result)
	}
	return decodeStoredSecret(result.Stdout)
}

// Delete removes a secret from Secret Service via secret-tool clear.
func (s *SecretServiceBackend) Delete(ctx context.Context, account string) error {
	trimmedAccount := strings.TrimSpace(account)
	if trimmedAccount == "" {
		return errors.New("secret-service account name cannot be empty")
	}
	if !s.hasSessionBus() {
		return fmt.Errorf("%w: no D-Bus session bus detected", ErrUnavailable)
	}

	if _, err := s.Get(ctx, trimmedAccount); err != nil {
		return err
	}

	result := s.runner().Run(ctx, commandSpec{
		Name: "secret-tool",
		Args: []string{"clear", "service", s.service(), "account", trimmedAccount},
	})
	if result.Err != nil {
		return classifySecretServiceError("delete Secret Service item", result)
	}
	return nil
}

func classifySecretServiceError(action string, result commandResult) error {
	lower := strings.ToLower(result.Stderr)
	if strings.Contains(lower, "locked") || strings.Contains(lower, "dismissed") || strings.Contains(lower, "prompt") {
		return fmt.Errorf("%w: %s", ErrLocked, sanitizeCommandStderr(result))
	}
	if strings.Contains(lower, "cannot autolaunch") || strings.Contains(lower, "org.freedesktop.secrets") || strings.Contains(lower, "dbus") {
		return fmt.Errorf("%w: %s", ErrUnavailable, sanitizeCommandStderr(result))
	}
	return fmt.Errorf("%s: %s", action, sanitizeCommandStderr(result))
}
