// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package credstore

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
)

const (
	// DefaultServiceName scopes all CLI credentials stored in OS keyrings.
	DefaultServiceName = "com.cafecito-games.boveda.cli"

	// DefaultFileName is the encrypted-file vault filename inside the CLI config directory.
	DefaultFileName = "credentials.enc.json"

	encodedSecretPrefix = "bvd1:"
)

// Mode controls how the credential manager selects a backend for new writes.
type Mode string

const (
	// ModeAuto selects an available OS keyring backend and falls back to the encrypted-file vault.
	ModeAuto Mode = "auto"
	// ModeKeyring requires an available OS keyring backend and refuses to fall back.
	ModeKeyring Mode = "keyring"
	// ModeFile always uses the encrypted-file vault.
	ModeFile Mode = "file"
)

// BackendName identifies a concrete credential storage backend.
type BackendName string

const (
	BackendKeychain      BackendName = "keychain"
	BackendSecretService BackendName = "secret-service"
	BackendKWallet       BackendName = "kwallet"
	BackendWinCred       BackendName = "wincred"
	BackendFile          BackendName = "file"
)

var (
	// ErrNotFound indicates the requested credential entry does not exist in the backend.
	ErrNotFound = errors.New("credential not found")
	// ErrUnavailable indicates a credential backend is unavailable in the current environment.
	ErrUnavailable = errors.New("credential backend unavailable")
	// ErrLocked indicates the credential store is locked or the provided key/passphrase is invalid.
	ErrLocked = errors.New("credential store is locked")
)

// Backend is a local secure credential storage implementation.
type Backend interface {
	Name() BackendName
	Description() string
	Available(ctx context.Context) (bool, string)
	Get(ctx context.Context, account string) (string, error)
	Set(ctx context.Context, account string, secret string) error
	Delete(ctx context.Context, account string) error
}

// BackendStatus describes a single backend's availability and selection state.
type BackendStatus struct {
	Name        BackendName `json:"name"`
	Description string      `json:"description"`
	Available   bool        `json:"available"`
	Reason      string      `json:"reason,omitempty"`
	Active      bool        `json:"active,omitempty"`
}

// StatusReport summarizes the configured vault mode and backend availability.
type StatusReport struct {
	Mode              Mode            `json:"mode"`
	ActiveBackend     BackendName     `json:"active_backend,omitempty"`
	ActiveError       string          `json:"active_error,omitempty"`
	OSKeyringAvail    bool            `json:"os_keyring_available"`
	EncryptedFilePath string          `json:"encrypted_file_path,omitempty"`
	Backends          []BackendStatus `json:"backends"`
}

// BackendProbeState classifies a credential backend's status discovered via
// side-effect-free metadata inspection without unlocking or prompting.
type BackendProbeState string

const (
	ProbeStateReady       BackendProbeState = "ready"
	ProbeStateLocked      BackendProbeState = "locked"
	ProbeStateUnavailable BackendProbeState = "unavailable"
	ProbeStateUnknown     BackendProbeState = "unknown"
	ProbeStateMalformed   BackendProbeState = "malformed"
)

// BackendProbe is the sanitized, side-effect-free probe result for one backend.
type BackendProbe struct {
	Name       BackendName       `json:"name"`
	State      BackendProbeState `json:"state"`
	ReasonCode string            `json:"reason_code"`
	Active     bool              `json:"active,omitempty"`
}

// MetadataProbeReport summarizes configured mode and side-effect-free backend probes
// without exposing raw filesystem paths or backend error strings.
type MetadataProbeReport struct {
	Mode             Mode              `json:"mode"`
	ActiveBackend    BackendName       `json:"active_backend,omitempty"`
	ActiveState      BackendProbeState `json:"active_state"`
	ActiveReasonCode string            `json:"active_reason_code"`
	OSKeyringState   BackendProbeState `json:"os_keyring_state"`
	FileVaultExists  bool              `json:"file_vault_exists"`
	Backends         []BackendProbe    `json:"backends"`
}

// MetadataProber is an optional interface implemented by backends that support
// non-interactive, side-effect-free metadata inspection without triggering unlock prompts.
type MetadataProber interface {
	ProbeMetadata(ctx context.Context) BackendProbe
}

// Options configures a credential store Manager.
type Options struct {
	Mode               Mode
	ServiceName        string
	FilePath           string
	Passphrase         string
	PassphraseFilePath string
	KeyFilePath        string
	Stdin              io.Reader
	Stderr             io.Writer
	Prompt             PassphrasePrompter
	OSBackends         []Backend
	FileBackend        Backend
}

// ParseMode validates and normalizes a vault backend mode string.
func ParseMode(raw string) (Mode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", string(ModeAuto):
		return ModeAuto, nil
	case string(ModeKeyring):
		return ModeKeyring, nil
	case string(ModeFile):
		return ModeFile, nil
	default:
		return "", fmt.Errorf("invalid vault backend mode %q: expected auto, keyring, or file", raw)
	}
}

// ParseBackendName validates a concrete backend name.
func ParseBackendName(raw string) (BackendName, error) {
	switch BackendName(strings.ToLower(strings.TrimSpace(raw))) {
	case BackendKeychain:
		return BackendKeychain, nil
	case BackendSecretService:
		return BackendSecretService, nil
	case BackendKWallet:
		return BackendKWallet, nil
	case BackendWinCred:
		return BackendWinCred, nil
	case BackendFile:
		return BackendFile, nil
	default:
		return "", fmt.Errorf("unknown credential backend %q", raw)
	}
}

// ProfileClientSecretAccount returns the credential store account key for a profile's client secret.
func ProfileClientSecretAccount(profileName string) string {
	return "profile:" + strings.TrimSpace(profileName) + ":client_secret"
}

// ProfileTokenAccount returns the credential store account key for a profile's bearer/session token.
func ProfileTokenAccount(profileName string) string {
	return "profile:" + strings.TrimSpace(profileName) + ":token"
}

// Manager coordinates OS keyring backends and the encrypted-file fallback backend.
type Manager struct {
	mode        Mode
	filePath    string
	osBackends  []Backend
	fileBackend Backend
	byName      map[BackendName]Backend
}

// NewManager constructs a credential store Manager for the current platform and options.
func NewManager(options Options) (*Manager, error) {
	mode, err := ParseMode(string(options.Mode))
	if err != nil {
		return nil, err
	}

	if strings.TrimSpace(options.ServiceName) == "" {
		options.ServiceName = DefaultServiceName
	}

	osBackends := options.OSBackends
	if osBackends == nil {
		osBackends = defaultOSBackends(options)
	}

	fileBackend := options.FileBackend
	if fileBackend == nil {
		fileBackend = NewFileBackend(FileOptions{
			Path:               options.FilePath,
			Passphrase:         options.Passphrase,
			PassphraseFilePath: options.PassphraseFilePath,
			KeyFilePath:        options.KeyFilePath,
			Stdin:              options.Stdin,
			Stderr:             options.Stderr,
			Prompt:             options.Prompt,
		})
	}

	byName := make(map[BackendName]Backend, len(osBackends)+1)
	for _, backend := range osBackends {
		if backend != nil {
			byName[backend.Name()] = backend
		}
	}
	if fileBackend != nil {
		byName[fileBackend.Name()] = fileBackend
	}

	return &Manager{
		mode:        mode,
		filePath:    options.FilePath,
		osBackends:  osBackends,
		fileBackend: fileBackend,
		byName:      byName,
	}, nil
}

// Mode returns the configured backend selection mode.
func (m *Manager) Mode() Mode {
	return m.mode
}

// Backend looks up a concrete backend by name.
func (m *Manager) Backend(name BackendName) (Backend, error) {
	backend, exists := m.byName[name]
	if !exists || backend == nil {
		return nil, fmt.Errorf("%w: backend %q is not supported on this platform", ErrUnavailable, name)
	}
	return backend, nil
}

// ResolveWriteBackend picks the active backend according to the configured mode.
// ModeAuto prefers an available OS keyring and falls back to the encrypted-file vault,
// never falling back to plaintext storage.
func (m *Manager) ResolveWriteBackend(ctx context.Context) (Backend, error) {
	switch m.mode {
	case ModeFile:
		if m.fileBackend == nil {
			return nil, fmt.Errorf("%w: encrypted file backend is not configured", ErrUnavailable)
		}
		return m.fileBackend, nil

	case ModeKeyring:
		var reasons []string
		for _, backend := range m.osBackends {
			if backend == nil {
				continue
			}
			available, reason := backend.Available(ctx)
			if available {
				return backend, nil
			}
			if reason != "" {
				reasons = append(reasons, fmt.Sprintf("%s: %s", backend.Name(), reason))
			}
		}
		if len(reasons) == 0 {
			return nil, fmt.Errorf("%w: no OS keyring backend is supported on this platform", ErrUnavailable)
		}
		return nil, fmt.Errorf("%w: no OS keyring is available (%s)", ErrUnavailable, strings.Join(reasons, "; "))

	case ModeAuto:
		for _, backend := range m.osBackends {
			if backend == nil {
				continue
			}
			if available, _ := backend.Available(ctx); available {
				return backend, nil
			}
		}
		if m.fileBackend == nil {
			return nil, fmt.Errorf("%w: no OS keyring available and encrypted file backend is not configured", ErrUnavailable)
		}
		return m.fileBackend, nil

	default:
		return nil, fmt.Errorf("invalid vault backend mode %q", m.mode)
	}
}

// PreflightWrite validates that the active write backend is available and ready to accept
// writes without mutating stored credentials.
func (m *Manager) PreflightWrite(ctx context.Context) (Backend, error) {
	backend, err := m.ResolveWriteBackend(ctx)
	if err != nil {
		return nil, err
	}
	type writePreflighter interface {
		PreflightWrite(ctx context.Context) error
	}
	if preflighter, ok := backend.(writePreflighter); ok {
		if err := preflighter.PreflightWrite(ctx); err != nil {
			return nil, err
		}
	}
	return backend, nil
}

// GetFrom reads a secret from a specific named backend.
func (m *Manager) GetFrom(ctx context.Context, backendName BackendName, account string) (string, error) {
	backend, err := m.Backend(backendName)
	if err != nil {
		return "", err
	}
	return backend.Get(ctx, account)
}

// SetActive writes a secret using the resolved active backend and returns the backend name used.
func (m *Manager) SetActive(ctx context.Context, account, secret string) (BackendName, error) {
	backend, err := m.ResolveWriteBackend(ctx)
	if err != nil {
		return "", err
	}
	if err := backend.Set(ctx, account, secret); err != nil {
		return "", redactSecretFromError(err, secret)
	}
	return backend.Name(), nil
}

// SetIn writes a secret into a specific named backend.
func (m *Manager) SetIn(ctx context.Context, backendName BackendName, account, secret string) error {
	backend, err := m.Backend(backendName)
	if err != nil {
		return err
	}
	if err := backend.Set(ctx, account, secret); err != nil {
		return redactSecretFromError(err, secret)
	}
	return nil
}

type redactedBackendError struct {
	message   string
	sentinels []error
}

func (e *redactedBackendError) Error() string {
	return e.message
}

func (e *redactedBackendError) Is(target error) bool {
	for _, sentinel := range e.sentinels {
		if errors.Is(sentinel, target) {
			return true
		}
	}
	return false
}

func redactSecretFromError(err error, secret string) error {
	if err == nil {
		return nil
	}
	trimmed := strings.TrimSpace(secret)
	if trimmed == "" {
		return err
	}
	encoded := encodeStoredSecret(secret)
	message := err.Error()
	redacted := strings.ReplaceAll(message, secret, "[REDACTED]")
	if trimmed != secret {
		redacted = strings.ReplaceAll(redacted, trimmed, "[REDACTED]")
	}
	redacted = strings.ReplaceAll(redacted, encoded, "[REDACTED]")
	if redacted == message {
		return err
	}
	var sentinels []error
	for _, candidate := range []error{ErrLocked, ErrUnavailable, ErrNotFound} {
		if errors.Is(err, candidate) {
			sentinels = append(sentinels, candidate)
		}
	}
	return &redactedBackendError{
		message:   redacted,
		sentinels: sentinels,
	}
}

// DeleteFrom deletes a secret from a specific named backend.
func (m *Manager) DeleteFrom(ctx context.Context, backendName BackendName, account string) error {
	backend, err := m.Backend(backendName)
	if err != nil {
		return err
	}
	return backend.Delete(ctx, account)
}

// Status inspects all backends and reports which backend is active for the configured mode.
func (m *Manager) Status(ctx context.Context) StatusReport {
	report := StatusReport{
		Mode:              m.mode,
		EncryptedFilePath: m.filePath,
	}

	var firstOS Backend
	statuses := make([]BackendStatus, 0, len(m.osBackends)+1)
	for _, backend := range m.osBackends {
		if backend == nil {
			continue
		}
		available, reason := backend.Available(ctx)
		if available && firstOS == nil {
			firstOS = backend
			report.OSKeyringAvail = true
		}
		statuses = append(statuses, BackendStatus{
			Name:        backend.Name(),
			Description: backend.Description(),
			Available:   available,
			Reason:      reason,
		})
	}

	if m.fileBackend != nil {
		available, reason := m.fileBackend.Available(ctx)
		statuses = append(statuses, BackendStatus{
			Name:        m.fileBackend.Name(),
			Description: m.fileBackend.Description(),
			Available:   available,
			Reason:      reason,
		})
	}

	var active BackendName
	switch m.mode {
	case ModeFile:
		if m.fileBackend != nil {
			active = m.fileBackend.Name()
		} else {
			report.ActiveError = "encrypted file backend is not configured"
		}
	case ModeKeyring:
		if firstOS != nil {
			active = firstOS.Name()
		} else {
			report.ActiveError = "no OS keyring backend is available"
		}
	case ModeAuto:
		if firstOS != nil {
			active = firstOS.Name()
		} else if m.fileBackend != nil {
			active = m.fileBackend.Name()
		} else {
			report.ActiveError = "no credential backend is available"
		}
	}

	report.ActiveBackend = active
	for index := range statuses {
		if statuses[index].Name == active {
			statuses[index].Active = true
		}
	}
	report.Backends = statuses
	return report
}

// ProbeMetadata inspects all configured backends without triggering keyring unlock
// prompts, mutating disk state, or returning raw filesystem paths or stderr output.
func (m *Manager) ProbeMetadata(ctx context.Context) MetadataProbeReport {
	report := MetadataProbeReport{
		Mode:           m.mode,
		OSKeyringState: ProbeStateUnavailable,
	}

	if trimmedPath := strings.TrimSpace(m.filePath); trimmedPath != "" {
		if _, exists, _ := readVaultFileForProbe(trimmedPath); exists {
			report.FileVaultExists = true
		}
	}

	probes := make([]BackendProbe, 0, len(m.osBackends)+1)
	var (
		readyOS       *BackendProbe
		lockedOS      *BackendProbe
		unknownOS     *BackendProbe
		unavailableOS *BackendProbe
	)

	for _, backend := range m.osBackends {
		if backend == nil {
			continue
		}
		probe := probeSingleBackend(ctx, backend)
		probes = append(probes, probe)
		copied := probes[len(probes)-1]
		switch probe.State {
		case ProbeStateReady:
			if readyOS == nil {
				readyOS = &copied
			}
		case ProbeStateLocked:
			if lockedOS == nil {
				lockedOS = &copied
			}
		case ProbeStateUnknown:
			if unknownOS == nil {
				unknownOS = &copied
			}
		default:
			if unavailableOS == nil {
				unavailableOS = &copied
			}
		}
	}

	switch {
	case readyOS != nil:
		report.OSKeyringState = ProbeStateReady
	case lockedOS != nil:
		report.OSKeyringState = ProbeStateLocked
	case unknownOS != nil:
		report.OSKeyringState = ProbeStateUnknown
	default:
		report.OSKeyringState = ProbeStateUnavailable
	}

	var fileProbe *BackendProbe
	if m.fileBackend != nil {
		probe := probeSingleBackend(ctx, m.fileBackend)
		probes = append(probes, probe)
		copied := probes[len(probes)-1]
		fileProbe = &copied
	}

	switch m.mode {
	case ModeFile:
		if fileProbe != nil {
			report.ActiveBackend = fileProbe.Name
			report.ActiveState = fileProbe.State
			report.ActiveReasonCode = fileProbe.ReasonCode
		} else {
			report.ActiveState = ProbeStateUnavailable
			report.ActiveReasonCode = "file_vault_unconfigured"
		}

	case ModeKeyring:
		switch {
		case readyOS != nil:
			report.ActiveBackend = readyOS.Name
			report.ActiveState = ProbeStateReady
			report.ActiveReasonCode = readyOS.ReasonCode
		case lockedOS != nil:
			report.ActiveBackend = lockedOS.Name
			report.ActiveState = ProbeStateLocked
			report.ActiveReasonCode = lockedOS.ReasonCode
		case unknownOS != nil:
			report.ActiveBackend = unknownOS.Name
			report.ActiveState = ProbeStateUnknown
			report.ActiveReasonCode = unknownOS.ReasonCode
		case unavailableOS != nil:
			report.ActiveState = ProbeStateUnavailable
			report.ActiveReasonCode = unavailableOS.ReasonCode
		default:
			report.ActiveState = ProbeStateUnavailable
			report.ActiveReasonCode = "no_os_keyring_supported"
		}

	case ModeAuto:
		switch {
		case readyOS != nil:
			report.ActiveBackend = readyOS.Name
			report.ActiveState = ProbeStateReady
			report.ActiveReasonCode = readyOS.ReasonCode
		case unknownOS != nil:
			report.ActiveState = ProbeStateUnknown
			report.ActiveReasonCode = unknownOS.ReasonCode
		case fileProbe != nil:
			report.ActiveBackend = fileProbe.Name
			report.ActiveState = fileProbe.State
			report.ActiveReasonCode = fileProbe.ReasonCode
		case lockedOS != nil:
			report.ActiveBackend = lockedOS.Name
			report.ActiveState = ProbeStateLocked
			report.ActiveReasonCode = lockedOS.ReasonCode
		default:
			report.ActiveState = ProbeStateUnavailable
			report.ActiveReasonCode = "no_backend_available"
		}
	}

	for index := range probes {
		if report.ActiveBackend != "" && probes[index].Name == report.ActiveBackend {
			probes[index].Active = true
		}
	}
	report.Backends = probes
	return report
}

func probeSingleBackend(ctx context.Context, backend Backend) BackendProbe {
	if prober, ok := backend.(MetadataProber); ok {
		return prober.ProbeMetadata(ctx)
	}
	if available, _ := backend.Available(ctx); available {
		return BackendProbe{
			Name:       backend.Name(),
			State:      ProbeStateReady,
			ReasonCode: "backend_ready",
		}
	}
	return BackendProbe{
		Name:       backend.Name(),
		State:      ProbeStateUnavailable,
		ReasonCode: "backend_unavailable",
	}
}

func encodeStoredSecret(secret string) string {
	return encodedSecretPrefix + base64.RawURLEncoding.EncodeToString([]byte(secret))
}

func decodeStoredSecret(raw string) (string, error) {
	trimmed := strings.TrimRight(raw, "\r\n")
	if encoded, hasPrefix := strings.CutPrefix(trimmed, encodedSecretPrefix); hasPrefix {
		decoded, err := base64.RawURLEncoding.DecodeString(encoded)
		if err != nil {
			return "", fmt.Errorf("decode stored credential: %w", err)
		}
		return string(decoded), nil
	}
	return trimmed, nil
}

type commandSpec struct {
	Name  string
	Args  []string
	Stdin string
}

type commandResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
	Err      error
}

type commandRunner interface {
	Run(ctx context.Context, spec commandSpec) commandResult
}

type execCommandRunner struct{}

func (execCommandRunner) Run(ctx context.Context, spec commandSpec) commandResult {
	cmd := exec.CommandContext(ctx, spec.Name, spec.Args...)
	if spec.Stdin != "" {
		cmd.Stdin = strings.NewReader(spec.Stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
	}
	return commandResult{
		Stdout:   stdout.String(),
		Stderr:   stderr.String(),
		ExitCode: exitCode,
		Err:      err,
	}
}
