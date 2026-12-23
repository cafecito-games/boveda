// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package credstore

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cafecito-games/boveda/server/internal/crypto"
)

type fakeBackend struct {
	name        BackendName
	description string
	available   bool
	reason      string
	items       map[string]string
}

func newFakeBackend(name BackendName, available bool, reason string) *fakeBackend {
	return &fakeBackend{
		name:        name,
		description: "fake " + string(name),
		available:   available,
		reason:      reason,
		items:       make(map[string]string),
	}
}

func (f *fakeBackend) Name() BackendName                        { return f.name }
func (f *fakeBackend) Description() string                      { return f.description }
func (f *fakeBackend) Available(context.Context) (bool, string) { return f.available, f.reason }

func (f *fakeBackend) Get(_ context.Context, account string) (string, error) {
	value, ok := f.items[account]
	if !ok {
		return "", ErrNotFound
	}
	return value, nil
}

func (f *fakeBackend) Set(_ context.Context, account, secret string) error {
	f.items[account] = secret
	return nil
}

func (f *fakeBackend) Delete(_ context.Context, account string) error {
	if _, ok := f.items[account]; !ok {
		return ErrNotFound
	}
	delete(f.items, account)
	return nil
}

func TestManagerModeSelection(t *testing.T) {
	ctx := context.Background()

	t.Run("auto selects first available OS keyring", func(t *testing.T) {
		unavailableOS := newFakeBackend(BackendSecretService, false, "no dbus")
		availableOS := newFakeBackend(BackendKWallet, true, "kwallet active")
		fileBackend := newFakeBackend(BackendFile, true, "file ready")

		manager, err := NewManager(Options{
			Mode:        ModeAuto,
			OSBackends:  []Backend{unavailableOS, availableOS},
			FileBackend: fileBackend,
		})
		require.NoError(t, err)

		backend, err := manager.ResolveWriteBackend(ctx)
		require.NoError(t, err)
		assert.Equal(t, BackendKWallet, backend.Name())

		status := manager.Status(ctx)
		assert.Equal(t, ModeAuto, status.Mode)
		assert.Equal(t, BackendKWallet, status.ActiveBackend)
		assert.True(t, status.OSKeyringAvail)
	})

	t.Run("auto falls back to encrypted file when OS keyring unavailable", func(t *testing.T) {
		unavailableOS := newFakeBackend(BackendKeychain, false, "keychain locked")
		fileBackend := newFakeBackend(BackendFile, true, "file ready")

		manager, err := NewManager(Options{
			Mode:        ModeAuto,
			OSBackends:  []Backend{unavailableOS},
			FileBackend: fileBackend,
		})
		require.NoError(t, err)

		backend, err := manager.ResolveWriteBackend(ctx)
		require.NoError(t, err)
		assert.Equal(t, BackendFile, backend.Name())

		status := manager.Status(ctx)
		assert.Equal(t, BackendFile, status.ActiveBackend)
		assert.False(t, status.OSKeyringAvail)
	})

	t.Run("keyring mode fails closed when OS keyring unavailable", func(t *testing.T) {
		unavailableOS := newFakeBackend(BackendSecretService, false, "headless")
		fileBackend := newFakeBackend(BackendFile, true, "file ready")

		manager, err := NewManager(Options{
			Mode:        ModeKeyring,
			OSBackends:  []Backend{unavailableOS},
			FileBackend: fileBackend,
		})
		require.NoError(t, err)

		_, err = manager.ResolveWriteBackend(ctx)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrUnavailable)
		assert.Contains(t, err.Error(), "headless")
	})

	t.Run("file mode always selects encrypted file backend", func(t *testing.T) {
		availableOS := newFakeBackend(BackendKeychain, true, "unlocked")
		fileBackend := newFakeBackend(BackendFile, true, "file ready")

		manager, err := NewManager(Options{
			Mode:        ModeFile,
			OSBackends:  []Backend{availableOS},
			FileBackend: fileBackend,
		})
		require.NoError(t, err)

		backend, err := manager.ResolveWriteBackend(ctx)
		require.NoError(t, err)
		assert.Equal(t, BackendFile, backend.Name())
	})
}

type recordedCommandRunner struct {
	calls   []commandSpec
	handler func(spec commandSpec) commandResult
}

func (r *recordedCommandRunner) Run(_ context.Context, spec commandSpec) commandResult {
	r.calls = append(r.calls, spec)
	return r.handler(spec)
}

func TestKeychainBackendACLAndRoundTrip(t *testing.T) {
	ctx := context.Background()
	stored := make(map[string]string)
	const resolvedBinary = `/opt/homebrew/Cellar/boveda/1.0.0/bin/boveda`
	const loginKeychain = `/Users/operator/Library/Keychains/login.keychain-db`

	runner := &recordedCommandRunner{}
	runner.handler = func(spec commandSpec) commandResult {
		require.Equal(t, "security", spec.Name)
		require.NotEmpty(t, spec.Args)
		switch spec.Args[0] {
		case "default-keychain":
			return commandResult{Stdout: `    "` + loginKeychain + "\"\n"}
		case "show-keychain-info":
			return commandResult{Stderr: `Keychain "` + loginKeychain + `" lock-on-sleep timeout=300s`}
		case "delete-generic-password":
			account := flagValue(spec.Args, "-a")
			if _, exists := stored[account]; !exists {
				return commandResult{
					ExitCode: keychainExitItemNotFound,
					Stderr:   "security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.",
					Err:      errors.New("exit status 44"),
				}
			}
			delete(stored, account)
			return commandResult{}
		case "-i":
			// Ensure secret was passed via stdin, NEVER via argv.
			for _, arg := range spec.Args {
				assert.NotContains(t, arg, "bvd_sec_")
				assert.NotEqual(t, "-A", arg)
			}
			// Verify the stdin command contains -T with the resolved binary path and NEVER -A.
			assert.Contains(t, spec.Stdin, "add-generic-password")
			assert.Contains(t, spec.Stdin, `-T "`+resolvedBinary+`"`)
			assert.NotContains(t, spec.Stdin, " -A ")
			assert.NotContains(t, spec.Stdin, " -A\n")
			assert.Contains(t, spec.Stdin, `"`+loginKeychain+`"`)

			account := extractQuotedFlag(t, spec.Stdin, "-a")
			encodedSecret := extractQuotedFlag(t, spec.Stdin, "-w")
			if _, exists := stored[account]; exists {
				return commandResult{
					ExitCode: keychainExitDuplicateItem,
					Stderr:   "security: SecKeychainItemCreateFromContent (<NULL>): The specified item already exists in the keychain.\n",
					Err:      errors.New("exit status 45"),
				}
			}
			stored[account] = encodedSecret
			return commandResult{}
		case "find-generic-password":
			account := flagValue(spec.Args, "-a")
			value, exists := stored[account]
			if !exists {
				return commandResult{
					ExitCode: keychainExitItemNotFound,
					Stderr:   "security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.",
					Err:      errors.New("exit status 44"),
				}
			}
			return commandResult{Stdout: value + "\n"}
		default:
			t.Fatalf("unexpected security subcommand: %v", spec.Args)
			return commandResult{}
		}
	}

	backend := &KeychainBackend{
		ServiceName:       DefaultServiceName,
		Runner:            runner,
		LookPath:          func(string) (string, error) { return "/usr/bin/security", nil },
		ResolveExecutable: func() (string, error) { return resolvedBinary, nil },
	}

	available, detail := backend.Available(ctx)
	assert.True(t, available)
	assert.Contains(t, detail, loginKeychain)

	secretValue := "bvd_sec_quote\"space line1\nline2\\end"
	account := ProfileClientSecretAccount("workstation")
	require.NoError(t, backend.Set(ctx, account, secretValue))

	got, err := backend.Get(ctx, account)
	require.NoError(t, err)
	assert.Equal(t, secretValue, got)

	require.NoError(t, backend.Delete(ctx, account))
	_, err = backend.Get(ctx, account)
	require.ErrorIs(t, err, ErrNotFound)
}

func TestKeychainBackendUpdateAndRollbackPreservesExistingCredential(t *testing.T) {
	ctx := context.Background()
	const resolvedBinary = `/opt/homebrew/Cellar/boveda/1.0.0/bin/boveda`
	const loginKeychain = `/Users/operator/Library/Keychains/login.keychain-db`
	account := ProfileClientSecretAccount("workstation")

	t.Run("updating existing item replaces with ACL cleanly", func(t *testing.T) {
		stored := map[string]string{
			account: encodeStoredSecret("bvd_sec_original"),
		}
		runner := &recordedCommandRunner{}
		runner.handler = func(spec commandSpec) commandResult {
			switch spec.Args[0] {
			case "default-keychain":
				return commandResult{Stdout: `"` + loginKeychain + `"`}
			case "show-keychain-info":
				return commandResult{Stderr: `Keychain "` + loginKeychain + `" no-timeout`}
			case "find-generic-password":
				acct := flagValue(spec.Args, "-a")
				val, ok := stored[acct]
				if !ok {
					return commandResult{ExitCode: keychainExitItemNotFound, Err: errors.New("exit status 44")}
				}
				return commandResult{Stdout: val + "\n"}
			case "delete-generic-password":
				delete(stored, flagValue(spec.Args, "-a"))
				return commandResult{}
			case "-i":
				assert.Contains(t, spec.Stdin, `-T "`+resolvedBinary+`"`)
				assert.NotContains(t, spec.Stdin, " -A")
				acct := extractQuotedFlag(t, spec.Stdin, "-a")
				if _, exists := stored[acct]; exists {
					return commandResult{
						ExitCode: 0,
						Stderr:   "security: SecKeychainItemCreateFromContent (<NULL>): The specified item already exists in the keychain.\n",
					}
				}
				stored[acct] = extractQuotedFlag(t, spec.Stdin, "-w")
				return commandResult{}
			default:
				t.Fatalf("unexpected command: %v", spec.Args)
				return commandResult{}
			}
		}
		backend := &KeychainBackend{
			Runner:            runner,
			LookPath:          func(string) (string, error) { return "/usr/bin/security", nil },
			ResolveExecutable: func() (string, error) { return resolvedBinary, nil },
		}

		require.NoError(t, backend.Set(ctx, account, "bvd_sec_rotated"))
		got, err := backend.Get(ctx, account)
		require.NoError(t, err)
		assert.Equal(t, "bvd_sec_rotated", got)
	})

	t.Run("failed replacement add restores previous credential", func(t *testing.T) {
		stored := map[string]string{
			account: encodeStoredSecret("bvd_sec_original"),
		}
		addAttempts := 0
		runner := &recordedCommandRunner{}
		runner.handler = func(spec commandSpec) commandResult {
			switch spec.Args[0] {
			case "default-keychain":
				return commandResult{Stdout: `"` + loginKeychain + `"`}
			case "show-keychain-info":
				return commandResult{Stderr: `Keychain "` + loginKeychain + `" no-timeout`}
			case "find-generic-password":
				acct := flagValue(spec.Args, "-a")
				val, ok := stored[acct]
				if !ok {
					return commandResult{ExitCode: keychainExitItemNotFound, Err: errors.New("exit status 44")}
				}
				return commandResult{Stdout: val + "\n"}
			case "delete-generic-password":
				delete(stored, flagValue(spec.Args, "-a"))
				return commandResult{}
			case "-i":
				addAttempts++
				acct := extractQuotedFlag(t, spec.Stdin, "-a")
				switch addAttempts {
				case 1:
					return commandResult{
						ExitCode: 0,
						Stderr:   "security: SecKeychainItemCreateFromContent (<NULL>): The specified item already exists in the keychain.\n",
					}
				case 2:
					// Simulate replacement write failing after delete.
					return commandResult{
						ExitCode: 0,
						Stderr:   "security: SecKeychainItemCreateFromContent (<NULL>): transient write failure\n",
					}
				default:
					// Rollback add restores the snapshotted original secret.
					assert.Contains(t, spec.Stdin, `-T "`+resolvedBinary+`"`)
					assert.NotContains(t, spec.Stdin, " -A")
					stored[acct] = extractQuotedFlag(t, spec.Stdin, "-w")
					return commandResult{}
				}
			default:
				t.Fatalf("unexpected command: %v", spec.Args)
				return commandResult{}
			}
		}
		backend := &KeychainBackend{
			Runner:            runner,
			LookPath:          func(string) (string, error) { return "/usr/bin/security", nil },
			ResolveExecutable: func() (string, error) { return resolvedBinary, nil },
		}

		err := backend.Set(ctx, account, "bvd_sec_failed_new")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "restored")
		assert.NotContains(t, err.Error(), "bvd_sec_failed_new")
		assert.NotContains(t, err.Error(), "bvd_sec_original")

		got, err := backend.Get(ctx, account)
		require.NoError(t, err)
		assert.Equal(t, "bvd_sec_original", got, "failed update must preserve the previous credential")
	})

	t.Run("failed snapshot read aborts before deleting existing item", func(t *testing.T) {
		deleteCalled := false
		runner := &recordedCommandRunner{}
		runner.handler = func(spec commandSpec) commandResult {
			switch spec.Args[0] {
			case "default-keychain":
				return commandResult{Stdout: `"` + loginKeychain + `"`}
			case "show-keychain-info":
				return commandResult{Stderr: `Keychain "` + loginKeychain + `" no-timeout`}
			case "-i":
				return commandResult{
					ExitCode: 0,
					Stderr:   "security: SecKeychainItemCreateFromContent (<NULL>): The specified item already exists in the keychain.\n",
				}
			case "find-generic-password":
				return commandResult{
					ExitCode: keychainExitInteractionNotAllowed,
					Stderr:   "security: SecKeychainSearchCopyNext: User interaction is not allowed.",
					Err:      errors.New("exit status 36"),
				}
			case "delete-generic-password":
				deleteCalled = true
				return commandResult{}
			default:
				return commandResult{}
			}
		}
		backend := &KeychainBackend{
			Runner:            runner,
			LookPath:          func(string) (string, error) { return "/usr/bin/security", nil },
			ResolveExecutable: func() (string, error) { return resolvedBinary, nil },
		}

		err := backend.Set(ctx, account, "bvd_sec_new")
		require.ErrorIs(t, err, ErrLocked)
		assert.False(t, deleteCalled, "delete must never run when snapshot read fails")
	})

	t.Run("non-duplicate add error never deletes existing item", func(t *testing.T) {
		deleteCalled := false
		runner := &recordedCommandRunner{}
		runner.handler = func(spec commandSpec) commandResult {
			switch spec.Args[0] {
			case "default-keychain":
				return commandResult{Stdout: `"` + loginKeychain + `"`}
			case "show-keychain-info":
				return commandResult{Stderr: `Keychain "` + loginKeychain + `" no-timeout`}
			case "-i":
				return commandResult{
					ExitCode: 0,
					Stderr:   "security: SecKeychainItemCreateFromContent (<NULL>): User interaction is not allowed.\n",
				}
			case "delete-generic-password":
				deleteCalled = true
				return commandResult{}
			default:
				return commandResult{}
			}
		}
		backend := &KeychainBackend{
			Runner:            runner,
			LookPath:          func(string) (string, error) { return "/usr/bin/security", nil },
			ResolveExecutable: func() (string, error) { return resolvedBinary, nil },
		}

		err := backend.Set(ctx, account, "bvd_sec_new")
		require.ErrorIs(t, err, ErrLocked)
		assert.False(t, deleteCalled, "delete must never run on non-duplicate add error")
	})
}

func TestKeychainBackendRequiresUnlockedAndExecutablePath(t *testing.T) {
	ctx := context.Background()

	t.Run("locked keychain returns ErrLocked and marks unavailable", func(t *testing.T) {
		runner := &recordedCommandRunner{
			handler: func(spec commandSpec) commandResult {
				if spec.Args[0] == "default-keychain" {
					return commandResult{Stdout: `"/Users/operator/Library/Keychains/login.keychain-db"`}
				}
				return commandResult{
					ExitCode: keychainExitInteractionNotAllowed,
					Stderr:   "security: SecKeychainCopySettings: User interaction is not allowed.",
					Err:      errors.New("exit status 36"),
				}
			},
		}
		backend := &KeychainBackend{
			Runner:            runner,
			LookPath:          func(string) (string, error) { return "/usr/bin/security", nil },
			ResolveExecutable: func() (string, error) { return "/usr/local/bin/boveda", nil },
		}

		available, reason := backend.Available(ctx)
		assert.False(t, available)
		assert.Contains(t, strings.ToLower(reason), "locked")

		err := backend.Set(ctx, "profile:work:client_secret", "bvd_sec_test")
		require.ErrorIs(t, err, ErrLocked)

		_, err = backend.Get(ctx, "profile:work:client_secret")
		require.ErrorIs(t, err, ErrLocked)
	})

	t.Run("security -i zero exit with stderr error fails cleanly", func(t *testing.T) {
		runner := &recordedCommandRunner{
			handler: func(spec commandSpec) commandResult {
				switch spec.Args[0] {
				case "default-keychain":
					return commandResult{Stdout: `"/Users/operator/Library/Keychains/login.keychain-db"`}
				case "show-keychain-info":
					return commandResult{Stderr: `Keychain "/Users/operator/Library/Keychains/login.keychain-db" no-timeout`}
				case "delete-generic-password":
					return commandResult{ExitCode: keychainExitItemNotFound, Err: errors.New("exit status 44")}
				case "-i":
					return commandResult{
						ExitCode: 0,
						Stderr:   "security: SecKeychainItemCreateFromContent (<NULL>): User interaction is not allowed.\n",
					}
				default:
					return commandResult{}
				}
			},
		}
		backend := &KeychainBackend{
			Runner:            runner,
			LookPath:          func(string) (string, error) { return "/usr/bin/security", nil },
			ResolveExecutable: func() (string, error) { return "/usr/local/bin/boveda", nil },
		}

		err := backend.Set(ctx, "profile:work:client_secret", "bvd_sec_never_leak")
		require.Error(t, err)
		require.ErrorIs(t, err, ErrLocked)
		assert.NotContains(t, err.Error(), "bvd_sec_never_leak")
	})

	t.Run("missing executable path refuses to store without ACL", func(t *testing.T) {
		backend := &KeychainBackend{
			Runner: &recordedCommandRunner{
				handler: func(commandSpec) commandResult {
					t.Fatal("security must not be invoked when executable path resolution fails")
					return commandResult{}
				},
			},
			LookPath:          func(string) (string, error) { return "/usr/bin/security", nil },
			ResolveExecutable: func() (string, error) { return "", errors.New("cannot resolve binary") },
		}

		err := backend.Set(ctx, "profile:work:client_secret", "bvd_sec_test")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "executable path")
	})

	t.Run("executable path with spaces and quotes is safely escaped", func(t *testing.T) {
		cmd, err := buildKeychainAddCommand(
			DefaultServiceName,
			"profile:my work:client_secret",
			`/Applications/My "Tools"/boveda`,
			encodeStoredSecret("bvd_sec_123"),
			`/Users/Jane Doe/Library/Keychains/login.keychain-db`,
		)
		require.NoError(t, err)
		assert.Contains(t, cmd, `-T "/Applications/My \"Tools\"/boveda"`)
		assert.Contains(t, cmd, `"/Users/Jane Doe/Library/Keychains/login.keychain-db"`)
		assert.NotContains(t, cmd, " -A")
		assert.NotContains(t, cmd, "bvd_sec_123")
	})
}

func TestSecretServiceBackend(t *testing.T) {
	ctx := context.Background()

	t.Run("headless environment reports unavailable without spawning secret-tool", func(t *testing.T) {
		backend := &SecretServiceBackend{
			Runner: &recordedCommandRunner{
				handler: func(commandSpec) commandResult {
					t.Fatal("secret-tool must not run when no D-Bus session bus exists")
					return commandResult{}
				},
			},
			LookPath:      func(string) (string, error) { return "/usr/bin/secret-tool", nil },
			HasSessionBus: func() bool { return false },
		}

		available, reason := backend.Available(ctx)
		assert.False(t, available)
		assert.Contains(t, reason, "D-Bus")
	})

	t.Run("round trip via stdin", func(t *testing.T) {
		stored := make(map[string]string)
		runner := &recordedCommandRunner{
			handler: func(spec commandSpec) commandResult {
				require.Equal(t, "secret-tool", spec.Name)
				for _, arg := range spec.Args {
					assert.NotContains(t, arg, "bvd_sec_secret_payload")
				}
				switch spec.Args[0] {
				case "lookup":
					account := spec.Args[len(spec.Args)-1]
					value, ok := stored[account]
					if !ok {
						return commandResult{ExitCode: 1, Err: errors.New("exit status 1")}
					}
					return commandResult{Stdout: value + "\n"}
				case "store":
					account := spec.Args[len(spec.Args)-1]
					stored[account] = spec.Stdin
					return commandResult{}
				case "clear":
					account := spec.Args[len(spec.Args)-1]
					delete(stored, account)
					return commandResult{}
				default:
					t.Fatalf("unexpected secret-tool command: %v", spec.Args)
					return commandResult{}
				}
			},
		}

		backend := &SecretServiceBackend{
			ServiceName:   DefaultServiceName,
			Runner:        runner,
			LookPath:      func(string) (string, error) { return "/usr/bin/secret-tool", nil },
			HasSessionBus: func() bool { return true },
		}

		available, _ := backend.Available(ctx)
		assert.True(t, available)

		account := ProfileClientSecretAccount("linux-dev")
		require.NoError(t, backend.Set(ctx, account, "bvd_sec_secret_payload"))

		got, err := backend.Get(ctx, account)
		require.NoError(t, err)
		assert.Equal(t, "bvd_sec_secret_payload", got)

		require.NoError(t, backend.Delete(ctx, account))
		_, err = backend.Get(ctx, account)
		require.ErrorIs(t, err, ErrNotFound)
	})
}

func TestKWalletBackend(t *testing.T) {
	ctx := context.Background()
	stored := make(map[string]string)

	runner := &recordedCommandRunner{
		handler: func(spec commandSpec) commandResult {
			require.Equal(t, "kwallet-query", spec.Name)
			switch {
			case len(spec.Args) == 2 && spec.Args[0] == "-l":
				return commandResult{Stdout: "Passwords\n"}
			case len(spec.Args) == 5 && spec.Args[2] == "-w":
				stored[spec.Args[3]] = spec.Stdin
				return commandResult{}
			case len(spec.Args) == 5 && spec.Args[2] == "-r":
				value, ok := stored[spec.Args[3]]
				if !ok {
					return commandResult{ExitCode: 1, Stderr: "Failed to read entry", Err: errors.New("exit status 1")}
				}
				return commandResult{Stdout: value}
			default:
				t.Fatalf("unexpected kwallet-query args: %v", spec.Args)
				return commandResult{}
			}
		},
	}

	backend := &KWalletBackend{
		Runner:        runner,
		LookPath:      func(string) (string, error) { return "/usr/bin/kwallet-query", nil },
		HasSessionBus: func() bool { return true },
	}

	available, _ := backend.Available(ctx)
	assert.True(t, available)

	account := ProfileClientSecretAccount("kde-box")
	require.NoError(t, backend.Set(ctx, account, "bvd_sec_kwallet_secret"))

	got, err := backend.Get(ctx, account)
	require.NoError(t, err)
	assert.Equal(t, "bvd_sec_kwallet_secret", got)

	require.NoError(t, backend.Delete(ctx, account))
	assert.Empty(t, stored[account], "delete must overwrite secret bytes with empty string")
	_, err = backend.Get(ctx, account)
	require.ErrorIs(t, err, ErrNotFound)
}

type fakeWinCredAPI struct {
	available bool
	entries   map[string][]byte
}

func (f *fakeWinCredAPI) Available() (bool, string) {
	if !f.available {
		return false, "unavailable"
	}
	return true, "mock wincred"
}

func (f *fakeWinCredAPI) Read(target string) ([]byte, error) {
	blob, ok := f.entries[target]
	if !ok {
		return nil, ErrNotFound
	}
	copied := make([]byte, len(blob))
	copy(copied, blob)
	return copied, nil
}

func (f *fakeWinCredAPI) Write(target, _, _ string, blob []byte) error {
	copied := make([]byte, len(blob))
	copy(copied, blob)
	f.entries[target] = copied
	return nil
}

func (f *fakeWinCredAPI) Delete(target string) error {
	if _, ok := f.entries[target]; !ok {
		return ErrNotFound
	}
	delete(f.entries, target)
	return nil
}

func TestWinCredBackend(t *testing.T) {
	ctx := context.Background()
	api := &fakeWinCredAPI{
		available: true,
		entries:   make(map[string][]byte),
	}
	backend := &WinCredBackend{
		ServiceName: DefaultServiceName,
		API:         api,
	}

	available, _ := backend.Available(ctx)
	assert.True(t, available)

	account := ProfileClientSecretAccount("win-host")
	require.NoError(t, backend.Set(ctx, account, "bvd_sec_win_secret"))
	assert.Contains(t, api.entries, DefaultServiceName+":"+account)

	got, err := backend.Get(ctx, account)
	require.NoError(t, err)
	assert.Equal(t, "bvd_sec_win_secret", got)

	oversized := strings.Repeat("x", maxWinCredBlobBytes+1)
	err = backend.Set(ctx, account, oversized)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "exceeds")

	require.NoError(t, backend.Delete(ctx, account))
	_, err = backend.Get(ctx, account)
	require.ErrorIs(t, err, ErrNotFound)
}

func TestFileBackendArgon2idRoundTripWrongKeyAndTamper(t *testing.T) {
	ctx := context.Background()
	vaultDir := t.TempDir()
	vaultPath := filepath.Join(vaultDir, "nested", DefaultFileName)

	backend := NewFileBackend(FileOptions{
		Path:            vaultPath,
		Passphrase:      "correct-horse-battery-staple",
		Argon2MemoryKiB: minVaultArgon2MemoryKiB,
		Argon2Time:      1,
		Argon2Threads:   1,
	})

	accountA := ProfileClientSecretAccount("prod")
	accountB := ProfileClientSecretAccount("staging")
	require.NoError(t, backend.Set(ctx, accountA, "bvd_sec_prod_secret_123"))
	require.NoError(t, backend.Set(ctx, accountB, "bvd_sec_staging_secret_456"))

	// Verify file permissions and absence of plaintext on disk.
	rawBytes, err := os.ReadFile(vaultPath)
	require.NoError(t, err)
	assert.NotContains(t, string(rawBytes), "bvd_sec_prod_secret_123")
	assert.NotContains(t, string(rawBytes), "bvd_sec_staging_secret_456")
	assert.NotContains(t, string(rawBytes), "correct-horse-battery-staple")

	if runtime.GOOS != "windows" {
		fileInfo, statErr := os.Stat(vaultPath)
		require.NoError(t, statErr)
		assert.Equal(t, os.FileMode(0o600), fileInfo.Mode().Perm())

		dirInfo, dirErr := os.Stat(filepath.Dir(vaultPath))
		require.NoError(t, dirErr)
		assert.Equal(t, os.FileMode(0o700), dirInfo.Mode().Perm())
	}

	// Round-trip reads succeed.
	gotA, err := backend.Get(ctx, accountA)
	require.NoError(t, err)
	assert.Equal(t, "bvd_sec_prod_secret_123", gotA)

	gotB, err := backend.Get(ctx, accountB)
	require.NoError(t, err)
	assert.Equal(t, "bvd_sec_staging_secret_456", gotB)

	// Wrong passphrase fails closed on Get, Set, and Delete (cannot corrupt existing vault).
	wrongPass := NewFileBackend(FileOptions{
		Path:       vaultPath,
		Passphrase: "wrong-passphrase",
	})
	_, err = wrongPass.Get(ctx, accountA)
	require.ErrorIs(t, err, ErrLocked)
	err = wrongPass.Set(ctx, "profile:other:client_secret", "bvd_sec_other")
	require.ErrorIs(t, err, ErrLocked)
	err = wrongPass.Delete(ctx, accountA)
	require.ErrorIs(t, err, ErrLocked)

	// Swapping an encrypted entry from accountA into accountB must fail AAD verification.
	var tampered encryptedVaultFile
	require.NoError(t, json.Unmarshal(rawBytes, &tampered))
	tampered.Entries[accountB] = tampered.Entries[accountA]
	tamperedBytes, err := json.MarshalIndent(tampered, "", "  ")
	require.NoError(t, err)
	tamperedPath := filepath.Join(vaultDir, "tampered-aad.enc.json")
	require.NoError(t, os.WriteFile(tamperedPath, tamperedBytes, 0o600))

	tamperedBackend := NewFileBackend(FileOptions{
		Path:       tamperedPath,
		Passphrase: "correct-horse-battery-staple",
	})
	_, err = tamperedBackend.Get(ctx, accountB)
	require.Error(t, err, "swapping ciphertext across accounts must fail AAD authentication")

	// Tampering with ciphertext bytes must fail decryption.
	var bitFlip encryptedVaultFile
	require.NoError(t, json.Unmarshal(rawBytes, &bitFlip))
	entry := bitFlip.Entries[accountA]
	ctBytes, err := base64.StdEncoding.DecodeString(entry.Ciphertext)
	require.NoError(t, err)
	ctBytes[0] ^= 0xff
	entry.Ciphertext = base64.StdEncoding.EncodeToString(ctBytes)
	bitFlip.Entries[accountA] = entry
	bitFlipBytes, err := json.MarshalIndent(bitFlip, "", "  ")
	require.NoError(t, err)
	bitFlipPath := filepath.Join(vaultDir, "bitflip.enc.json")
	require.NoError(t, os.WriteFile(bitFlipPath, bitFlipBytes, 0o600))

	bitFlipBackend := NewFileBackend(FileOptions{
		Path:       bitFlipPath,
		Passphrase: "correct-horse-battery-staple",
	})
	_, err = bitFlipBackend.Get(ctx, accountA)
	require.Error(t, err, "tampered ciphertext must fail Poly1305 verification")

	// Hostile Argon2id memory parameter in vault header must be rejected before allocation.
	var hostile encryptedVaultFile
	require.NoError(t, json.Unmarshal(rawBytes, &hostile))
	hostile.KDF.MemoryKiB = maxVaultArgon2MemoryKiB + 1
	hostileBytes, err := json.MarshalIndent(hostile, "", "  ")
	require.NoError(t, err)
	hostilePath := filepath.Join(vaultDir, "hostile.enc.json")
	require.NoError(t, os.WriteFile(hostilePath, hostileBytes, 0o600))

	hostileBackend := NewFileBackend(FileOptions{
		Path:       hostilePath,
		Passphrase: "correct-horse-battery-staple",
	})
	_, err = hostileBackend.Get(ctx, accountA)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "memory")

	// Delete removes entry cleanly.
	require.NoError(t, backend.Delete(ctx, accountA))
	_, err = backend.Get(ctx, accountA)
	require.ErrorIs(t, err, ErrNotFound)
	gotB, err = backend.Get(ctx, accountB)
	require.NoError(t, err)
	assert.Equal(t, "bvd_sec_staging_secret_456", gotB)
}

func TestFileBackendKeyFilePassphraseFileAndPrompt(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	t.Run("hex keyfile round trip and insecure permission rejection", func(t *testing.T) {
		keyBytes, err := crypto.GenerateKey()
		require.NoError(t, err)
		keyPath := filepath.Join(dir, "vault.key")
		require.NoError(t, os.WriteFile(keyPath, []byte(hex.EncodeToString(keyBytes)+"\n"), 0o600))

		vaultPath := filepath.Join(dir, "keyfile.enc.json")
		backend := NewFileBackend(FileOptions{
			Path:        vaultPath,
			KeyFilePath: keyPath,
		})
		require.NoError(t, backend.Set(ctx, "profile:ci:client_secret", "bvd_sec_keyfile_value"))
		got, err := backend.Get(ctx, "profile:ci:client_secret")
		require.NoError(t, err)
		assert.Equal(t, "bvd_sec_keyfile_value", got)

		if runtime.GOOS != "windows" {
			require.NoError(t, os.Chmod(keyPath, 0o644))
			_, err = backend.Get(ctx, "profile:ci:client_secret")
			require.Error(t, err)
			require.ErrorIs(t, err, ErrLocked)
			assert.Contains(t, err.Error(), "insecure permissions")
		}
	})

	t.Run("passphrase file round trip", func(t *testing.T) {
		passPath := filepath.Join(dir, "vault.pass")
		require.NoError(t, os.WriteFile(passPath, []byte("file-passphrase-value\n"), 0o600))

		vaultPath := filepath.Join(dir, "passfile.enc.json")
		backend := NewFileBackend(FileOptions{
			Path:               vaultPath,
			PassphraseFilePath: passPath,
			Argon2MemoryKiB:    minVaultArgon2MemoryKiB,
			Argon2Time:         1,
			Argon2Threads:      1,
		})
		require.NoError(t, backend.Set(ctx, "profile:ops:client_secret", "bvd_sec_passfile_value"))
		got, err := backend.Get(ctx, "profile:ops:client_secret")
		require.NoError(t, err)
		assert.Equal(t, "bvd_sec_passfile_value", got)
	})

	t.Run("interactive prompt asks confirmation on creation only", func(t *testing.T) {
		var confirmCalls []bool
		vaultPath := filepath.Join(dir, "prompt.enc.json")
		backend := NewFileBackend(FileOptions{
			Path: vaultPath,
			Prompt: func(confirm bool) (string, error) {
				confirmCalls = append(confirmCalls, confirm)
				return "interactive-pass", nil
			},
			Argon2MemoryKiB: minVaultArgon2MemoryKiB,
			Argon2Time:      1,
			Argon2Threads:   1,
		})

		require.NoError(t, backend.Set(ctx, "profile:tty:client_secret", "bvd_sec_tty_value"))
		got, err := backend.Get(ctx, "profile:tty:client_secret")
		require.NoError(t, err)
		assert.Equal(t, "bvd_sec_tty_value", got)
		assert.Equal(t, []bool{true, false}, confirmCalls)
	})

	t.Run("headless without credentials fails closed with ErrLocked", func(t *testing.T) {
		backend := NewFileBackend(FileOptions{
			Path:  filepath.Join(dir, "headless.enc.json"),
			Stdin: strings.NewReader(""),
		})
		err := backend.Set(ctx, "profile:headless:client_secret", "bvd_sec_headless")
		require.Error(t, err)
		require.ErrorIs(t, err, ErrLocked)
		assert.Contains(t, err.Error(), "BOVEDA_VAULT_PASSPHRASE")
	})
}

func TestFileBackendConcurrentWritesPreserveAllEntries(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	keyBytes, err := crypto.GenerateKey()
	require.NoError(t, err)
	keyPath := filepath.Join(dir, "vault.key")
	require.NoError(t, os.WriteFile(keyPath, []byte(hex.EncodeToString(keyBytes)+"\n"), 0o600))
	vaultPath := filepath.Join(dir, DefaultFileName)

	const workers = 16
	var waitGroup sync.WaitGroup
	errCh := make(chan error, workers)

	for index := range workers {
		waitGroup.Add(1)
		go func(id int) {
			defer waitGroup.Done()
			// Construct a separate FileBackend instance per goroutine to exercise shared locking.
			backend := NewFileBackend(FileOptions{
				Path:        vaultPath,
				KeyFilePath: keyPath,
			})
			account := ProfileClientSecretAccount(fmt.Sprintf("worker-%02d", id))
			secret := fmt.Sprintf("bvd_sec_concurrent_%02d", id)
			if setErr := backend.Set(ctx, account, secret); setErr != nil {
				errCh <- setErr
			}
		}(index)
	}
	waitGroup.Wait()
	close(errCh)
	for setErr := range errCh {
		require.NoError(t, setErr)
	}

	reader := NewFileBackend(FileOptions{
		Path:        vaultPath,
		KeyFilePath: keyPath,
	})
	for index := range workers {
		account := ProfileClientSecretAccount(fmt.Sprintf("worker-%02d", index))
		got, err := reader.Get(ctx, account)
		require.NoError(t, err, "missing concurrent entry for %s", account)
		assert.Equal(t, fmt.Sprintf("bvd_sec_concurrent_%02d", index), got)
	}

	// Concurrently delete even entries while updating odd entries; zero surviving entries may be lost.
	var phase2 sync.WaitGroup
	errCh2 := make(chan error, workers)
	for index := range workers {
		phase2.Add(1)
		go func(id int) {
			defer phase2.Done()
			backend := NewFileBackend(FileOptions{
				Path:        vaultPath,
				KeyFilePath: keyPath,
			})
			account := ProfileClientSecretAccount(fmt.Sprintf("worker-%02d", id))
			if id%2 == 0 {
				if delErr := backend.Delete(ctx, account); delErr != nil {
					errCh2 <- delErr
				}
			} else {
				if setErr := backend.Set(ctx, account, fmt.Sprintf("bvd_sec_updated_%02d", id)); setErr != nil {
					errCh2 <- setErr
				}
			}
		}(index)
	}
	phase2.Wait()
	close(errCh2)
	for opErr := range errCh2 {
		require.NoError(t, opErr)
	}

	for index := range workers {
		account := ProfileClientSecretAccount(fmt.Sprintf("worker-%02d", index))
		got, err := reader.Get(ctx, account)
		if index%2 == 0 {
			require.ErrorIs(t, err, ErrNotFound, "deleted entry %s must stay deleted", account)
		} else {
			require.NoError(t, err, "updated entry %s must survive concurrent deletes", account)
			assert.Equal(t, fmt.Sprintf("bvd_sec_updated_%02d", index), got)
		}
	}
}

func TestFileBackendPreservesPreExistingParentDirectoryMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX directory permissions do not apply on Windows")
	}

	ctx := context.Background()
	sharedDir := filepath.Join(t.TempDir(), "shared-config")
	require.NoError(t, os.Mkdir(sharedDir, 0o750))
	require.NoError(t, os.Chmod(sharedDir, 0o750))

	keyBytes, err := crypto.GenerateKey()
	require.NoError(t, err)
	keyPath := filepath.Join(t.TempDir(), "vault.key")
	require.NoError(t, os.WriteFile(keyPath, []byte(hex.EncodeToString(keyBytes)+"\n"), 0o600))

	vaultPath := filepath.Join(sharedDir, DefaultFileName)
	backend := NewFileBackend(FileOptions{
		Path:        vaultPath,
		KeyFilePath: keyPath,
	})

	account := ProfileClientSecretAccount("shared-dir")
	require.NoError(t, backend.Set(ctx, account, "bvd_sec_keep_dir_mode"))

	dirInfo, err := os.Stat(sharedDir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o750), dirInfo.Mode().Perm(), "Set must not alter pre-existing parent directory permissions")

	vaultInfo, err := os.Stat(vaultPath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), vaultInfo.Mode().Perm())

	lockInfo, err := os.Stat(vaultPath + ".lock")
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), lockInfo.Mode().Perm())

	require.NoError(t, backend.Delete(ctx, account))
	dirInfo, err = os.Stat(sharedDir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o750), dirInfo.Mode().Perm(), "Delete must not alter pre-existing parent directory permissions")
}

type errorEchoingBackend struct {
	name BackendName
	err  error
}

func (b *errorEchoingBackend) Name() BackendName                        { return b.name }
func (b *errorEchoingBackend) Description() string                      { return "echoing mock" }
func (b *errorEchoingBackend) Available(context.Context) (bool, string) { return true, "ok" }
func (b *errorEchoingBackend) Get(context.Context, string) (string, error) {
	return "", ErrNotFound
}
func (b *errorEchoingBackend) Set(_ context.Context, _, secret string) error {
	return fmt.Errorf("%w: failed to store %s (%s)", b.err, secret, encodeStoredSecret(secret))
}
func (b *errorEchoingBackend) Delete(context.Context, string) error { return ErrNotFound }

func TestManagerPreflightWriteAndSecretErrorRedaction(t *testing.T) {
	ctx := context.Background()

	keyBytes, err := crypto.GenerateKey()
	require.NoError(t, err)
	keyPath := filepath.Join(t.TempDir(), "vault.key")
	require.NoError(t, os.WriteFile(keyPath, []byte(hex.EncodeToString(keyBytes)+"\n"), 0o600))

	vaultPath := filepath.Join(t.TempDir(), DefaultFileName)

	// New vault with missing key/passphrase fails preflight with ErrLocked without creating file.
	lockedManager, err := NewManager(Options{
		Mode:     ModeFile,
		FilePath: vaultPath,
		Stdin:    strings.NewReader(""),
	})
	require.NoError(t, err)
	_, err = lockedManager.PreflightWrite(ctx)
	require.ErrorIs(t, err, ErrLocked)
	_, statErr := os.Stat(vaultPath)
	require.ErrorIs(t, statErr, os.ErrNotExist)

	// New vault with valid keyfile passes preflight without creating file.
	readyManager, err := NewManager(Options{
		Mode:        ModeFile,
		FilePath:    vaultPath,
		KeyFilePath: keyPath,
	})
	require.NoError(t, err)
	backend, err := readyManager.PreflightWrite(ctx)
	require.NoError(t, err)
	assert.Equal(t, BackendFile, backend.Name())
	_, statErr = os.Stat(vaultPath)
	require.ErrorIs(t, statErr, os.ErrNotExist)

	// Create vault, then verify wrong keyfile fails preflight with ErrLocked.
	_, err = readyManager.SetActive(ctx, ProfileClientSecretAccount("init"), "bvd_sec_init")
	require.NoError(t, err)

	wrongKey, err := crypto.GenerateKey()
	require.NoError(t, err)
	wrongKeyPath := filepath.Join(t.TempDir(), "wrong.key")
	require.NoError(t, os.WriteFile(wrongKeyPath, []byte(hex.EncodeToString(wrongKey)+"\n"), 0o600))

	wrongKeyManager, err := NewManager(Options{
		Mode:        ModeFile,
		FilePath:    vaultPath,
		KeyFilePath: wrongKeyPath,
	})
	require.NoError(t, err)
	_, err = wrongKeyManager.PreflightWrite(ctx)
	require.ErrorIs(t, err, ErrLocked)

	// Secret redaction scrubs raw and encoded secret from backend errors while preserving sentinels.
	const sentinel = "bvd_sec_NEVER_ECHO_IN_ERROR"
	echoManager, err := NewManager(Options{
		Mode:       ModeKeyring,
		OSBackends: []Backend{&errorEchoingBackend{name: BackendKeychain, err: ErrLocked}},
	})
	require.NoError(t, err)
	_, err = echoManager.SetActive(ctx, ProfileClientSecretAccount("x"), sentinel)
	require.ErrorIs(t, err, ErrLocked)
	assert.NotContains(t, err.Error(), sentinel)
	assert.NotContains(t, err.Error(), encodeStoredSecret(sentinel))
	assert.Contains(t, err.Error(), "[REDACTED]")
}

func flagValue(args []string, flag string) string {
	for index := 0; index < len(args)-1; index++ {
		if args[index] == flag {
			return args[index+1]
		}
	}
	return ""
}

func extractQuotedFlag(t *testing.T, line, flag string) string {
	t.Helper()
	marker := flag + ` "`
	start := strings.Index(line, marker)
	require.NotEqual(t, -1, start, "flag %s not found in %q", flag, line)
	rest := line[start+len(marker):]
	end := strings.Index(rest, `"`)
	require.NotEqual(t, -1, end, "closing quote for %s not found in %q", flag, line)
	return rest[:end]
}

type fakeProbingBackend struct {
	fakeBackend
	probe BackendProbe
}

func (f *fakeProbingBackend) ProbeMetadata(context.Context) BackendProbe {
	return f.probe
}

func TestProbeMetadataNonInteractiveAndSanitized(t *testing.T) {
	ctx := context.Background()

	t.Run("secret-service and kwallet never invoke unlock-prone commands", func(t *testing.T) {
		secretRunner := &recordedCommandRunner{
			handler: func(commandSpec) commandResult {
				t.Fatal("secret-tool must not be invoked during ProbeMetadata")
				return commandResult{}
			},
		}
		secretService := &SecretServiceBackend{
			Runner:        secretRunner,
			LookPath:      func(string) (string, error) { return "/usr/bin/secret-tool", nil },
			HasSessionBus: func() bool { return true },
		}
		probe := secretService.ProbeMetadata(ctx)
		assert.Equal(t, ProbeStateUnknown, probe.State)
		assert.Equal(t, "secret_service_probe_non_interactive", probe.ReasonCode)
		assert.Empty(t, secretRunner.calls)

		headlessSecretService := &SecretServiceBackend{
			Runner:        secretRunner,
			LookPath:      func(string) (string, error) { return "/usr/bin/secret-tool", nil },
			HasSessionBus: func() bool { return false },
		}
		probe = headlessSecretService.ProbeMetadata(ctx)
		assert.Equal(t, ProbeStateUnavailable, probe.State)
		assert.Equal(t, "dbus_session_missing", probe.ReasonCode)

		kwalletRunner := &recordedCommandRunner{
			handler: func(commandSpec) commandResult {
				t.Fatal("kwallet-query must not be invoked during ProbeMetadata")
				return commandResult{}
			},
		}
		kwallet := &KWalletBackend{
			Runner:        kwalletRunner,
			LookPath:      func(string) (string, error) { return "/usr/bin/kwallet-query", nil },
			HasSessionBus: func() bool { return true },
		}
		probe = kwallet.ProbeMetadata(ctx)
		assert.Equal(t, ProbeStateUnknown, probe.State)
		assert.Equal(t, "kwallet_probe_non_interactive", probe.ReasonCode)
		assert.Empty(t, kwalletRunner.calls)
	})

	t.Run("keychain locked probe returns locked without leaking path or raw stderr", func(t *testing.T) {
		const secretSentinelPath = "/Users/secret-sentinel-user/Library/Keychains/login.keychain-db"
		const rawStderrSentinel = "RAW_KEYCHAIN_ERR_SENTINEL"
		runner := &recordedCommandRunner{
			handler: func(spec commandSpec) commandResult {
				switch spec.Args[0] {
				case "default-keychain":
					return commandResult{Stdout: `"` + secretSentinelPath + "\"\n"}
				case "show-keychain-info":
					return commandResult{
						ExitCode: keychainExitInteractionNotAllowed,
						Stderr:   "security: User interaction is not allowed. " + rawStderrSentinel,
						Err:      errors.New("exit status 36"),
					}
				default:
					t.Fatalf("unexpected security subcommand: %v", spec.Args)
					return commandResult{}
				}
			},
		}
		keychain := &KeychainBackend{
			Runner:            runner,
			LookPath:          func(string) (string, error) { return "/usr/bin/security", nil },
			ResolveExecutable: func() (string, error) { return "/usr/local/bin/boveda", nil },
		}
		probe := keychain.ProbeMetadata(ctx)
		assert.Equal(t, ProbeStateLocked, probe.State)
		assert.Equal(t, "keychain_locked", probe.ReasonCode)
		assert.NotContains(t, probe.ReasonCode, secretSentinelPath)
		assert.NotContains(t, probe.ReasonCode, rawStderrSentinel)
	})

	t.Run("file backend inspects header without prompting or following symlinks", func(t *testing.T) {
		tempDir := t.TempDir()
		vaultPath := filepath.Join(tempDir, DefaultFileName)

		promptCalled := false
		failPrompt := func(bool) (string, error) {
			promptCalled = true
			return "", errors.New("prompt must not be called")
		}

		// Uninitialized vault file.
		uninitBackend := NewFileBackend(FileOptions{
			Path:   vaultPath,
			Prompt: failPrompt,
		})
		probe := uninitBackend.ProbeMetadata(ctx)
		assert.Equal(t, ProbeStateReady, probe.State)
		assert.Equal(t, "file_vault_uninitialized", probe.ReasonCode)
		assert.False(t, promptCalled)

		// Create a real Argon2id encrypted vault file.
		writerBackend := NewFileBackend(FileOptions{
			Path:            vaultPath,
			Passphrase:      "test-passphrase-for-probe",
			Argon2MemoryKiB: minVaultArgon2MemoryKiB,
			Argon2Time:      1,
			Argon2Threads:   1,
		})
		require.NoError(t, writerBackend.Set(ctx, ProfileTokenAccount("work"), "bvd_tok_probe_secret"))

		// Probing without passphrase reports locked and never calls prompt.
		lockedBackend := NewFileBackend(FileOptions{
			Path:   vaultPath,
			Prompt: failPrompt,
		})
		probe = lockedBackend.ProbeMetadata(ctx)
		assert.Equal(t, ProbeStateLocked, probe.State)
		assert.Equal(t, "file_vault_locked", probe.ReasonCode)
		assert.False(t, promptCalled)

		// Probing with passphrase configured reports ready without decrypting or prompting.
		readyBackend := NewFileBackend(FileOptions{
			Path:       vaultPath,
			Passphrase: "configured",
			Prompt:     failPrompt,
		})
		probe = readyBackend.ProbeMetadata(ctx)
		assert.Equal(t, ProbeStateReady, probe.State)
		assert.Equal(t, "file_vault_passphrase_configured", probe.ReasonCode)
		assert.False(t, promptCalled)

		// Malformed vault file reports malformed.
		malformedPath := filepath.Join(tempDir, "malformed.enc.json")
		require.NoError(t, os.WriteFile(malformedPath, []byte(`{"version":999}`), 0o600))
		malformedBackend := NewFileBackend(FileOptions{Path: malformedPath, Prompt: failPrompt})
		probe = malformedBackend.ProbeMetadata(ctx)
		assert.Equal(t, ProbeStateMalformed, probe.State)
		assert.Equal(t, "file_vault_malformed", probe.ReasonCode)

		// Symlinked vault file reports malformed without following it.
		if runtime.GOOS != "windows" {
			symlinkPath := filepath.Join(tempDir, "symlink.enc.json")
			require.NoError(t, os.Symlink(vaultPath, symlinkPath))
			symlinkBackend := NewFileBackend(FileOptions{Path: symlinkPath, Prompt: failPrompt})
			probe = symlinkBackend.ProbeMetadata(ctx)
			assert.Equal(t, ProbeStateMalformed, probe.State)
			assert.Equal(t, "file_vault_symlink", probe.ReasonCode)

			// Symlinked ancestor directory containing a regular vault file reports malformed without reading through it.
			symlinkDir := filepath.Join(tempDir, "linked-config-dir")
			require.NoError(t, os.Symlink(tempDir, symlinkDir))
			ancestorSymlinkBackend := NewFileBackend(FileOptions{
				Path:   filepath.Join(symlinkDir, DefaultFileName),
				Prompt: failPrompt,
			})
			probe = ancestorSymlinkBackend.ProbeMetadata(ctx)
			assert.Equal(t, ProbeStateMalformed, probe.State)
			assert.Equal(t, "file_vault_symlink", probe.ReasonCode)
		}
	})

	t.Run("manager auto mode reports unknown when OS keyring probe is non-interactive", func(t *testing.T) {
		unknownOS := &fakeProbingBackend{
			fakeBackend: *newFakeBackend(BackendSecretService, false, "unknown"),
			probe: BackendProbe{
				Name:       BackendSecretService,
				State:      ProbeStateUnknown,
				ReasonCode: "secret_service_probe_non_interactive",
			},
		}
		readyFile := &fakeProbingBackend{
			fakeBackend: *newFakeBackend(BackendFile, true, "ready"),
			probe: BackendProbe{
				Name:       BackendFile,
				State:      ProbeStateReady,
				ReasonCode: "file_vault_uninitialized",
			},
		}
		manager, err := NewManager(Options{
			Mode:        ModeAuto,
			OSBackends:  []Backend{unknownOS},
			FileBackend: readyFile,
		})
		require.NoError(t, err)

		report := manager.ProbeMetadata(ctx)
		assert.Equal(t, ModeAuto, report.Mode)
		assert.Equal(t, ProbeStateUnknown, report.OSKeyringState)
		assert.Equal(t, ProbeStateUnknown, report.ActiveState)
		assert.Equal(t, "secret_service_probe_non_interactive", report.ActiveReasonCode)
	})
}
