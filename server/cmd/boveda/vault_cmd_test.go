// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cafecito-games/boveda/server/internal/credstore"
	"github.com/cafecito-games/boveda/server/internal/crypto"
)

type memoryKeyringBackend struct {
	name      credstore.BackendName
	available bool
	reason    string
	items     map[string]string
}

func newMemoryKeyringBackend(name credstore.BackendName, available bool, reason string) *memoryKeyringBackend {
	return &memoryKeyringBackend{
		name:      name,
		available: available,
		reason:    reason,
		items:     make(map[string]string),
	}
}

func (m *memoryKeyringBackend) Name() credstore.BackendName { return m.name }
func (m *memoryKeyringBackend) Description() string         { return "mock " + string(m.name) }
func (m *memoryKeyringBackend) Available(context.Context) (bool, string) {
	return m.available, m.reason
}
func (m *memoryKeyringBackend) Set(_ context.Context, k, v string) error { m.items[k] = v; return nil }
func (m *memoryKeyringBackend) Get(_ context.Context, k string) (string, error) {
	v, ok := m.items[k]
	if !ok {
		return "", credstore.ErrNotFound
	}
	return v, nil
}
func (m *memoryKeyringBackend) Delete(_ context.Context, k string) error {
	if _, ok := m.items[k]; !ok {
		return credstore.ErrNotFound
	}
	delete(m.items, k)
	return nil
}

func runCLIWithManager(t *testing.T, manager *credstore.Manager, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	app := newCLIApp(strings.NewReader(""), &stdout, &stderr)
	app.credManager = manager
	code := app.execute(t.Context(), args)
	return code, stdout.String(), stderr.String()
}

func TestAuthProfileAndEnrollNeverStorePlaintextSecrets(t *testing.T) {
	harness := newTestHarness(t)

	// Provision an enrollment file directly via --out-file without printing secrets.
	enrollFile := filepath.Join(newPrivateTempDir(t), "enrollment.json")
	provisionReceiptOut := harness.mustAdmin("", "identity", "provision", "dev-laptop",
		"--public-url", harness.adminURL, "--out-file", enrollFile, "--json")
	enrollmentBytes, err := os.ReadFile(enrollFile)
	require.NoError(t, err)
	var payload enrollmentPayload
	require.NoError(t, json.Unmarshal(enrollmentBytes, &payload))
	assert.NotContains(t, provisionReceiptOut, payload.ClientSecret)

	code, stdout, stderr := harness.run("", "auth", "enroll", "--from-file", enrollFile, "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Empty(t, stderr)
	assert.NotContains(t, stdout, payload.ClientSecret)

	var enrolled sanitizedProfile
	require.NoError(t, json.Unmarshal([]byte(stdout), &enrolled))
	assert.Equal(t, payload.IdentityID, enrolled.Name)
	assert.True(t, enrolled.HasClientSecret)
	assert.Equal(t, string(credstore.BackendFile), enrolled.ClientSecretBackend)
	assert.Empty(t, enrolled.Warnings)

	// Verify profiles.json on disk contains zero plaintext client_secret.
	profilesPath, err := userConfigPath("profiles.json")
	require.NoError(t, err)
	rawProfiles, err := os.ReadFile(profilesPath)
	require.NoError(t, err)
	assert.NotContains(t, string(rawProfiles), payload.ClientSecret)

	// Verify encrypted vault file exists with 0600 permissions and contains no plaintext secret.
	vaultPath, err := userConfigPath(credstore.DefaultFileName)
	require.NoError(t, err)
	rawVault, err := os.ReadFile(vaultPath)
	require.NoError(t, err)
	assert.NotContains(t, string(rawVault), payload.ClientSecret)
	if runtime.GOOS != "windows" {
		info, statErr := os.Stat(vaultPath)
		require.NoError(t, statErr)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	}

	// Enrolling the exact same file again succeeds idempotently.
	code, _, stderr = harness.run("", "auth", "enroll", "--from-file", enrollFile, "--json")
	require.Equal(t, exitCodeOK, code, "idempotent re-enroll failed: %s", stderr)

	// Authentication resolves the secret from the vault and succeeds.
	code, stdout, stderr = harness.run("", "auth", "whoami", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Contains(t, stdout, `"dev-laptop"`)

	// Removing the profile deletes the secret from the encrypted vault as well.
	code, _, stderr = harness.run("", "auth", "profile", "remove", payload.IdentityID, "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)

	fileBackend := credstore.NewFileBackend(credstore.FileOptions{
		Path:        vaultPath,
		KeyFilePath: os.Getenv(envBovedaVaultKeyFile),
	})
	_, err = fileBackend.Get(t.Context(), credstore.ProfileClientSecretAccount(payload.IdentityID))
	require.ErrorIs(t, err, credstore.ErrNotFound)
}

func TestAuthVaultStatusSetAndMigrateLegacyPlaintext(t *testing.T) {
	harness := newTestHarness(t)
	creds := provisionUniversalIdentity(t, harness, "legacy-operator", true)

	// Write a legacy plaintext profiles.json directly to disk.
	legacyStore := profileStore{
		DefaultProfile: "legacy-uni",
		Profiles: map[string]clientProfile{
			"legacy-uni": {
				Name:         "legacy-uni",
				URL:          harness.adminURL,
				ClientID:     creds.ClientID,
				ClientSecret: creds.ClientSecret,
			},
			"legacy-tok": {
				Name:  "legacy-tok",
				URL:   harness.adminURL,
				Token: harness.bootstrapToken,
			},
		},
	}
	require.NoError(t, saveProfileStore(legacyStore))

	// Legacy plaintext profile still works before migration.
	code, stdout, stderr := harness.run("", "auth", "whoami", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Contains(t, stdout, `"legacy-operator"`)

	// `auth profile list` surfaces plaintext warnings without printing secrets.
	code, stdout, stderr = harness.run("", "auth", "profile", "list")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.NotContains(t, stdout, creds.ClientSecret)
	assert.NotContains(t, stderr, creds.ClientSecret)
	assert.Contains(t, stderr, "boveda auth vault migrate")

	// `auth vault status --json` reports legacy plaintext profiles.
	code, stdout, stderr = harness.run("", "auth", "vault", "status", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	var status vaultStatusPayload
	require.NoError(t, json.Unmarshal([]byte(stdout), &status))
	assert.Equal(t, credstore.ModeFile, status.Mode)
	assert.Equal(t, credstore.BackendFile, status.ActiveBackend)
	assert.Equal(t, 2, status.Profiles.LegacyPlaintext)
	assert.ElementsMatch(t, []string{"legacy-uni", "legacy-tok"}, status.Profiles.PlaintextProfiles)

	// Migrate legacy plaintext credentials into the encrypted vault.
	code, stdout, stderr = harness.run("", "auth", "vault", "migrate", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Empty(t, stderr)
	assert.NotContains(t, stdout, creds.ClientSecret)
	assert.NotContains(t, stdout, harness.bootstrapToken)

	var migrated vaultMigratePayload
	require.NoError(t, json.Unmarshal([]byte(stdout), &migrated))
	assert.Equal(t, credstore.BackendFile, migrated.TargetBackend)
	assert.Len(t, migrated.Migrated, 2)

	// Verify profiles.json no longer contains any plaintext secrets.
	profilesPath, err := userConfigPath("profiles.json")
	require.NoError(t, err)
	rawProfiles, err := os.ReadFile(profilesPath)
	require.NoError(t, err)
	assert.NotContains(t, string(rawProfiles), creds.ClientSecret)
	assert.NotContains(t, string(rawProfiles), harness.bootstrapToken)

	// Both profiles still authenticate seamlessly after migration.
	code, stdout, stderr = harness.run("", "--profile", "legacy-uni", "auth", "whoami", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Contains(t, stdout, `"legacy-operator"`)

	code, stdout, stderr = harness.run("", "--profile", "legacy-tok", "auth", "whoami", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Contains(t, stdout, `"bootstrap-admin"`)

	// Re-running migrate is a no-op and vault status reports zero legacy plaintext profiles.
	code, stdout, stderr = harness.run("", "auth", "vault", "migrate", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	require.NoError(t, json.Unmarshal([]byte(stdout), &migrated))
	assert.Empty(t, migrated.Migrated)

	code, stdout, stderr = harness.run("", "auth", "vault", "status", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	require.NoError(t, json.Unmarshal([]byte(stdout), &status))
	assert.Equal(t, 0, status.Profiles.LegacyPlaintext)
	assert.Equal(t, 2, status.Profiles.VaultBacked)
}

func TestAuthVaultCrossBackendMigrationAndKeyringFailClosed(t *testing.T) {
	isolateProfileEnv(t)

	vaultPath, err := userConfigPath(credstore.DefaultFileName)
	require.NoError(t, err)
	fileBackend := credstore.NewFileBackend(credstore.FileOptions{
		Path:        vaultPath,
		KeyFilePath: os.Getenv(envBovedaVaultKeyFile),
	})
	mockKeychain := newMemoryKeyringBackend(credstore.BackendKeychain, true, "unlocked mock keychain")

	autoManager, err := credstore.NewManager(credstore.Options{
		Mode:        credstore.ModeAuto,
		OSBackends:  []credstore.Backend{mockKeychain},
		FileBackend: fileBackend,
	})
	require.NoError(t, err)

	// In auto mode with OS keyring available, profile set writes to keychain.
	code, stdout, stderr := runCLIWithManager(
		t,
		autoManager,
		"auth", "profile", "set", "mac-op",
		"--url", "https://boveda.example.com",
		"--client-id", "cid-mac",
		"--client-secret", "bvd_sec_mac_secret",
		"--json",
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.NotContains(t, stdout, "bvd_sec_mac_secret")

	store, err := loadProfileStore()
	require.NoError(t, err)
	assert.Equal(t, string(credstore.BackendKeychain), store.Profiles["mac-op"].ClientSecretBackend)
	assert.Empty(t, store.Profiles["mac-op"].ClientSecret)
	assert.Equal(t, "bvd_sec_mac_secret", mockKeychain.items[credstore.ProfileClientSecretAccount("mac-op")])

	// Switching to file mode and migrating --all moves secret from keychain -> encrypted file and deletes from keychain.
	fileManager, err := credstore.NewManager(credstore.Options{
		Mode:        credstore.ModeFile,
		OSBackends:  []credstore.Backend{mockKeychain},
		FileBackend: fileBackend,
	})
	require.NoError(t, err)

	code, stdout, stderr = runCLIWithManager(t, fileManager, "auth", "vault", "migrate", "--all", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	var migrated vaultMigratePayload
	require.NoError(t, json.Unmarshal([]byte(stdout), &migrated))
	require.Len(t, migrated.Migrated, 1)
	assert.Equal(t, "keychain", migrated.Migrated[0].From)
	assert.Equal(t, "file", migrated.Migrated[0].To)

	_, existsInKeychain := mockKeychain.items[credstore.ProfileClientSecretAccount("mac-op")]
	assert.False(t, existsInKeychain, "old backend secret must be deleted after cross-backend migration")

	gotFromFile, err := fileBackend.Get(t.Context(), credstore.ProfileClientSecretAccount("mac-op"))
	require.NoError(t, err)
	assert.Equal(t, "bvd_sec_mac_secret", gotFromFile)

	// Requiring keyring when OS keyring is unavailable fails closed.
	unavailableKeychain := newMemoryKeyringBackend(credstore.BackendKeychain, false, "keychain locked")
	keyringOnlyManager, err := credstore.NewManager(credstore.Options{
		Mode:        credstore.ModeKeyring,
		OSBackends:  []credstore.Backend{unavailableKeychain},
		FileBackend: fileBackend,
	})
	require.NoError(t, err)

	code, _, stderr = runCLIWithManager(t, keyringOnlyManager, "auth", "vault", "set", "keyring")
	assert.Equal(t, exitCodeFailure, code)
	assert.Contains(t, stderr, "keychain locked")
}

func TestAuthEnrollAndProfileSetSessionOnly(t *testing.T) {
	harness := newRateLimitedHarness(t, 20, 15*time.Minute)

	// 1. Test `auth enroll --session-only`.
	enrollFile := filepath.Join(newPrivateTempDir(t), "session-enroll.json")
	provisionOut := harness.mustAdmin("", "identity", "provision", "session-laptop",
		"--public-url", harness.adminURL, "--out-file", enrollFile, "--json")
	enrollmentBytes, err := os.ReadFile(enrollFile)
	require.NoError(t, err)
	var payload enrollmentPayload
	require.NoError(t, json.Unmarshal(enrollmentBytes, &payload))
	assert.NotContains(t, provisionOut, payload.ClientSecret)

	code, stdout, stderr := harness.run("", "auth", "enroll", "--from-file", enrollFile, "--session-only", "--default", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Empty(t, stderr)
	assert.NotContains(t, stdout, payload.ClientSecret)

	var enrolled sanitizedProfile
	require.NoError(t, json.Unmarshal([]byte(stdout), &enrolled))
	assert.True(t, enrolled.SessionOnly)
	assert.True(t, enrolled.HasToken)
	assert.False(t, enrolled.HasClientSecret)
	assert.Empty(t, enrolled.ClientID)
	assert.Equal(t, string(credstore.BackendFile), enrolled.TokenBackend)
	require.NotNil(t, enrolled.TokenExpiresAt)
	assert.Equal(t, int64(1), harness.universalLogins.Load())

	// Neither profiles.json nor credentials.enc.json contains the client secret.
	profilesPath, err := userConfigPath("profiles.json")
	require.NoError(t, err)
	rawProfiles, err := os.ReadFile(profilesPath)
	require.NoError(t, err)
	assert.NotContains(t, string(rawProfiles), payload.ClientSecret)

	vaultPath, err := userConfigPath(credstore.DefaultFileName)
	require.NoError(t, err)
	fileBackend := credstore.NewFileBackend(credstore.FileOptions{
		Path:        vaultPath,
		KeyFilePath: os.Getenv(envBovedaVaultKeyFile),
	})
	_, err = fileBackend.Get(t.Context(), credstore.ProfileClientSecretAccount(payload.IdentityID))
	require.ErrorIs(t, err, credstore.ErrNotFound, "session-only enroll must never persist the long-lived client secret")

	// Subsequent whoami uses the vaulted session token with zero new Universal Auth logins.
	code, stdout, stderr = harness.run("", "auth", "whoami", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Contains(t, stdout, `"session-laptop"`)
	assert.Equal(t, int64(1), harness.universalLogins.Load())

	// `auth revoke` revokes on server and clears the vaulted session token.
	code, _, stderr = harness.run("", "auth", "revoke", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)

	_, err = fileBackend.Get(t.Context(), credstore.ProfileTokenAccount(payload.IdentityID))
	require.ErrorIs(t, err, credstore.ErrNotFound, "auth revoke must clear vaulted session-only token")

	code, _, stderr = harness.run("", "auth", "whoami", "--json")
	assert.Equal(t, exitCodeAuth, code)
	assert.Contains(t, stderr, "no active session token")

	// 2. Test `auth profile set --session-only` converting an existing Universal Auth profile.
	creds := provisionUniversalIdentity(t, harness.testHarness, "session-profile-user", true)
	code, _, stderr = harness.run(
		"",
		"auth", "profile", "set", "work-session",
		"--url", harness.adminURL,
		"--client-id", creds.ClientID,
		"--client-secret", creds.ClientSecret,
		"--default",
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)

	// Convert to --session-only: must delete old client secret and store only the minted session token.
	code, stdout, stderr = harness.run(
		"",
		"auth", "profile", "set", "work-session",
		"--client-id", creds.ClientID,
		"--client-secret", creds.ClientSecret,
		"--session-only",
		"--json",
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.NotContains(t, stdout, creds.ClientSecret)

	_, err = fileBackend.Get(t.Context(), credstore.ProfileClientSecretAccount("work-session"))
	require.ErrorIs(t, err, credstore.ErrNotFound, "converting to --session-only must delete previously vaulted client secret")

	code, stdout, stderr = harness.run("", "auth", "whoami", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Contains(t, stdout, `"session-profile-user"`)

	// Simulate an expired session token and confirm fail-closed auth error.
	store, err := loadProfileStore()
	require.NoError(t, err)
	expired := time.Now().UTC().Add(-1 * time.Minute)
	entry := store.Profiles["work-session"]
	entry.TokenExpiresAt = &expired
	store.Profiles["work-session"] = entry
	require.NoError(t, saveProfileStore(store))

	code, _, stderr = harness.run("", "auth", "whoami", "--json")
	assert.Equal(t, exitCodeAuth, code)
	assert.Contains(t, stderr, "expired")

	// Invalid --session-only flag combinations return usage errors.
	code, _, stderr = harness.run("", "auth", "profile", "set", "bad-session", "--url", harness.adminURL, "--token-file", "/tmp/tok", "--session-only")
	assert.Equal(t, exitCodeUsage, code)
	assert.Contains(t, stderr, "--session-only requires --client-id and --client-secret")
}

func TestAuthVaultLockedReturnsAuthExitCodeAndDoesNotBlockExplicitLogin(t *testing.T) {
	harness := newTestHarness(t)
	creds := provisionUniversalIdentity(t, harness, "locked-user", true)

	code, _, stderr := harness.run(
		"",
		"auth", "profile", "set", "locked-prof",
		"--url", harness.adminURL,
		"--client-id", creds.ClientID,
		"--client-secret", creds.ClientSecret,
		"--default",
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)

	// Switch to a different vault keyfile so the encrypted vault cannot be unlocked.
	wrongKey, err := crypto.GenerateKey()
	require.NoError(t, err)
	wrongKeyPath := filepath.Join(t.TempDir(), "wrong.key")
	require.NoError(t, os.WriteFile(wrongKeyPath, []byte(hex.EncodeToString(wrongKey)+"\n"), 0o600))
	t.Setenv(envBovedaVaultKeyFile, wrongKeyPath)

	code, stdout, stderr := harness.run("", "auth", "whoami", "--json")
	assert.Equal(t, exitCodeAuth, code)
	assert.Empty(t, stdout)
	assert.NotContains(t, stderr, creds.ClientSecret)
	assert.Contains(t, stderr, "unable to unlock encrypted file vault")

	// Explicit `auth login` with flags bypasses the locked default profile secret and succeeds.
	code, rawToken, stderr := harness.run(
		"",
		"--url", harness.adminURL,
		"auth", "login", "--universal",
		"--client-id", creds.ClientID,
		"--client-secret", creds.ClientSecret,
		"--raw",
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.True(t, strings.HasPrefix(strings.TrimSpace(rawToken), "bvd_tok_"))
}

func TestAuthProfileSetSessionOnlyFailsClosedWhenOldVaultLocked(t *testing.T) {
	harness := newTestHarness(t)
	creds := provisionUniversalIdentity(t, harness, "session-convert-user", true)

	// Store initial Universal Auth profile in the encrypted file backend.
	code, _, stderr := harness.run(
		"",
		"auth", "profile", "set", "convert-me",
		"--url", harness.adminURL,
		"--client-id", creds.ClientID,
		"--client-secret", creds.ClientSecret,
		"--default",
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)

	vaultPath, err := userConfigPath(credstore.DefaultFileName)
	require.NoError(t, err)
	validKeyFile := os.Getenv(envBovedaVaultKeyFile)

	// Prepare a wrong keyfile so the old `file` vault is locked while `keychain` is active.
	wrongKey, err := crypto.GenerateKey()
	require.NoError(t, err)
	wrongKeyPath := filepath.Join(t.TempDir(), "wrong.key")
	require.NoError(t, os.WriteFile(wrongKeyPath, []byte(hex.EncodeToString(wrongKey)+"\n"), 0o600))

	lockedFileBackend := credstore.NewFileBackend(credstore.FileOptions{
		Path:        vaultPath,
		KeyFilePath: wrongKeyPath,
	})
	mockKeychain := newMemoryKeyringBackend(credstore.BackendKeychain, true, "unlocked mock keychain")
	lockedManager, err := credstore.NewManager(credstore.Options{
		Mode:        credstore.ModeAuto,
		OSBackends:  []credstore.Backend{mockKeychain},
		FileBackend: lockedFileBackend,
	})
	require.NoError(t, err)

	// Converting to --session-only MUST fail closed because the previous client secret
	// in the locked `file` vault cannot be deleted.
	code, stdout, stderr := runCLIWithManager(
		t,
		lockedManager,
		"auth", "profile", "set", "convert-me",
		"--client-id", creds.ClientID,
		"--client-secret", creds.ClientSecret,
		"--session-only",
		"--json",
	)
	assert.Equal(t, exitCodeAuth, code, "stdout=%s stderr=%s", stdout, stderr)
	assert.Empty(t, stdout)
	assert.Contains(t, stderr, "previous client secret in file vault could not be deleted")
	assert.NotContains(t, stderr, creds.ClientSecret)

	// Verify profiles.json retained ClientSecretBackend="file" and was NOT overwritten.
	store, err := loadProfileStore()
	require.NoError(t, err)
	assert.Equal(t, string(credstore.BackendFile), store.Profiles["convert-me"].ClientSecretBackend)
	assert.False(t, store.Profiles["convert-me"].SessionOnly)
	assert.Empty(t, store.Profiles["convert-me"].TokenBackend)

	// Verify the newly minted session token was rolled back from keychain.
	_, danglingInKeychain := mockKeychain.items[credstore.ProfileTokenAccount("convert-me")]
	assert.False(t, danglingInKeychain, "failed conversion must not leave a dangling session token in keychain")

	// Once the old `file` vault is unlocked, retrying --session-only succeeds and deletes the old secret.
	unlockedFileBackend := credstore.NewFileBackend(credstore.FileOptions{
		Path:        vaultPath,
		KeyFilePath: validKeyFile,
	})
	unlockedManager, err := credstore.NewManager(credstore.Options{
		Mode:        credstore.ModeAuto,
		OSBackends:  []credstore.Backend{mockKeychain},
		FileBackend: unlockedFileBackend,
	})
	require.NoError(t, err)

	code, stdout, stderr = runCLIWithManager(
		t,
		unlockedManager,
		"auth", "profile", "set", "convert-me",
		"--client-id", creds.ClientID,
		"--client-secret", creds.ClientSecret,
		"--session-only",
		"--json",
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.NotContains(t, stdout, creds.ClientSecret)

	// Old client secret is confirmed gone from `file` vault; session token is active in `keychain`.
	_, err = unlockedFileBackend.Get(t.Context(), credstore.ProfileClientSecretAccount("convert-me"))
	require.ErrorIs(t, err, credstore.ErrNotFound)

	store, err = loadProfileStore()
	require.NoError(t, err)
	assert.True(t, store.Profiles["convert-me"].SessionOnly)
	assert.Empty(t, store.Profiles["convert-me"].ClientSecretBackend)
	assert.Equal(t, string(credstore.BackendKeychain), store.Profiles["convert-me"].TokenBackend)

	code, whoamiOut, stderr := runCLIWithManager(t, unlockedManager, "auth", "whoami", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Contains(t, whoamiOut, `"session-convert-user"`)
}

func TestAuthProfileSetSessionOnlyRollsBackOnSaveProfileStoreFailure(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("requires non-root POSIX directory permissions to force saveProfileStore failure")
	}

	harness := newTestHarness(t)
	creds := provisionUniversalIdentity(t, harness, "session-rollback-user", true)

	// Place the encrypted file vault in a separate writable directory so making the
	// profiles.json directory read-only fails only saveProfileStore.
	vaultPath := filepath.Join(t.TempDir(), credstore.DefaultFileName)
	fileBackend := credstore.NewFileBackend(credstore.FileOptions{
		Path:        vaultPath,
		KeyFilePath: os.Getenv(envBovedaVaultKeyFile),
	})
	mockKeychain := newMemoryKeyringBackend(credstore.BackendKeychain, true, "unlocked mock keychain")

	fileOnlyManager, err := credstore.NewManager(credstore.Options{
		Mode:        credstore.ModeFile,
		OSBackends:  []credstore.Backend{mockKeychain},
		FileBackend: fileBackend,
	})
	require.NoError(t, err)

	code, _, stderr := runCLIWithManager(
		t,
		fileOnlyManager,
		"auth", "profile", "set", "rollback-prof",
		"--url", harness.adminURL,
		"--client-id", creds.ClientID,
		"--client-secret", creds.ClientSecret,
		"--default",
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)

	// Make the profiles.json directory read-only so saveProfileStore fails atomically.
	profilesPath, err := userConfigPath("profiles.json")
	require.NoError(t, err)
	profilesDir := filepath.Dir(profilesPath)
	require.NoError(t, os.Chmod(profilesDir, 0o500))
	t.Cleanup(func() {
		_ = os.Chmod(profilesDir, 0o700)
	})

	autoManager, err := credstore.NewManager(credstore.Options{
		Mode:        credstore.ModeAuto,
		OSBackends:  []credstore.Backend{mockKeychain},
		FileBackend: fileBackend,
	})
	require.NoError(t, err)

	code, stdout, stderr := runCLIWithManager(
		t,
		autoManager,
		"auth", "profile", "set", "rollback-prof",
		"--client-id", creds.ClientID,
		"--client-secret", creds.ClientSecret,
		"--session-only",
		"--json",
	)
	assert.Equal(t, exitCodeFailure, code, "stdout=%s stderr=%s", stdout, stderr)
	assert.Empty(t, stdout)
	assert.NotContains(t, stderr, creds.ClientSecret)

	// Restore directory permissions and verify the profile and original client secret remain intact.
	require.NoError(t, os.Chmod(profilesDir, 0o700))

	store, err := loadProfileStore()
	require.NoError(t, err)
	assert.Equal(t, string(credstore.BackendFile), store.Profiles["rollback-prof"].ClientSecretBackend)
	assert.False(t, store.Profiles["rollback-prof"].SessionOnly)

	restoredSecret, err := fileBackend.Get(t.Context(), credstore.ProfileClientSecretAccount("rollback-prof"))
	require.NoError(t, err, "original client secret must be restored when saveProfileStore fails")
	assert.Equal(t, creds.ClientSecret, restoredSecret)

	_, danglingToken := mockKeychain.items[credstore.ProfileTokenAccount("rollback-prof")]
	assert.False(t, danglingToken, "newly written session token must be rolled back on saveProfileStore failure")

	// Existing profile continues to authenticate cleanly.
	code, whoamiOut, stderr := runCLIWithManager(t, autoManager, "auth", "whoami", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Contains(t, whoamiOut, `"session-rollback-user"`)
}

func TestAuthProfileSetSessionOnlySameBackendRollbackOnSaveFailure(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("requires non-root POSIX directory permissions to force saveProfileStore failure")
	}

	harness := newTestHarness(t)
	credsA := provisionUniversalIdentity(t, harness, "session-user-a", true)
	credsB := provisionUniversalIdentity(t, harness, "session-user-b", true)

	mockKeychain := newMemoryKeyringBackend(credstore.BackendKeychain, true, "unlocked mock keychain")
	manager, err := credstore.NewManager(credstore.Options{
		Mode:       credstore.ModeAuto,
		OSBackends: []credstore.Backend{mockKeychain},
	})
	require.NoError(t, err)

	// Create an initial session-only profile for session-user-a in keychain.
	code, _, stderr := runCLIWithManager(
		t,
		manager,
		"auth", "profile", "set", "same-backend-prof",
		"--url", harness.adminURL,
		"--client-id", credsA.ClientID,
		"--client-secret", credsA.ClientSecret,
		"--session-only",
		"--default",
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)

	originalToken := mockKeychain.items[credstore.ProfileTokenAccount("same-backend-prof")]
	require.NotEmpty(t, originalToken)

	// Make the profiles.json directory read-only so saveProfileStore fails during update.
	profilesPath, err := userConfigPath("profiles.json")
	require.NoError(t, err)
	profilesDir := filepath.Dir(profilesPath)
	require.NoError(t, os.Chmod(profilesDir, 0o500))
	t.Cleanup(func() {
		_ = os.Chmod(profilesDir, 0o700)
	})

	// Attempt to update the same profile on the same backend with session-user-b's credentials.
	code, stdout, stderr := runCLIWithManager(
		t,
		manager,
		"auth", "profile", "set", "same-backend-prof",
		"--client-id", credsB.ClientID,
		"--client-secret", credsB.ClientSecret,
		"--session-only",
		"--json",
	)
	assert.Equal(t, exitCodeFailure, code, "stdout=%s stderr=%s", stdout, stderr)
	assert.Empty(t, stdout)
	assert.NotContains(t, stderr, credsB.ClientSecret)

	// Restore permissions and confirm the original token for session-user-a was restored.
	require.NoError(t, os.Chmod(profilesDir, 0o700))
	assert.Equal(t, originalToken, mockKeychain.items[credstore.ProfileTokenAccount("same-backend-prof")])

	code, whoamiOut, stderr := runCLIWithManager(t, manager, "auth", "whoami", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Contains(t, whoamiOut, `"session-user-a"`)
	assert.NotContains(t, whoamiOut, `"session-user-b"`)
}

func TestAuthEnrollSessionOnlyRejectsDifferentIdentityAndRollsBackOnSaveFailure(t *testing.T) {
	harness := newTestHarness(t)

	dir := newPrivateTempDir(t)
	fileA := filepath.Join(dir, "enroll-a.json")
	fileB := filepath.Join(dir, "enroll-b.json")
	harness.mustAdmin("", "identity", "provision", "enroll-session-a",
		"--public-url", harness.adminURL, "--out-file", fileA, "--json")
	harness.mustAdmin("", "identity", "provision", "enroll-session-b",
		"--public-url", harness.adminURL, "--out-file", fileB, "--json")

	mockKeychain := newMemoryKeyringBackend(credstore.BackendKeychain, true, "unlocked mock keychain")
	manager, err := credstore.NewManager(credstore.Options{
		Mode:       credstore.ModeAuto,
		OSBackends: []credstore.Backend{mockKeychain},
	})
	require.NoError(t, err)

	// Enroll identity A as named --session-only profile "work".
	code, stdout, stderr := runCLIWithManager(
		t,
		manager,
		"auth", "enroll", "--from-file", fileA, "--name", "work", "--session-only", "--default", "--json",
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	var enrolled sanitizedProfile
	require.NoError(t, json.Unmarshal([]byte(stdout), &enrolled))
	assert.Equal(t, "enroll-session-a", enrolled.SessionIdentityID)

	originalToken := mockKeychain.items[credstore.ProfileTokenAccount("work")]
	require.NotEmpty(t, originalToken)

	// Enrolling a DIFFERENT identity B under the same profile name "work" must be rejected.
	code, stdout, stderr = runCLIWithManager(
		t,
		manager,
		"auth", "enroll", "--from-file", fileB, "--name", "work", "--session-only", "--json",
	)
	assert.Equal(t, exitCodeUsage, code, "stdout=%s stderr=%s", stdout, stderr)
	assert.Empty(t, stdout)
	assert.Contains(t, stderr, "already exists with different settings")
	assert.Equal(t, originalToken, mockKeychain.items[credstore.ProfileTokenAccount("work")])

	code, whoamiOut, stderr := runCLIWithManager(t, manager, "auth", "whoami", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Contains(t, whoamiOut, `"enroll-session-a"`)

	// Re-enrolling the SAME identity A under "work" refreshes the session token cleanly.
	code, _, stderr = runCLIWithManager(
		t,
		manager,
		"auth", "enroll", "--from-file", fileA, "--name", "work", "--session-only", "--json",
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	refreshedToken := mockKeychain.items[credstore.ProfileTokenAccount("work")]
	require.NotEmpty(t, refreshedToken)

	// Failed saveProfileStore during session-only re-enrollment must roll back the overwritten token.
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		return
	}
	profilesPath, err := userConfigPath("profiles.json")
	require.NoError(t, err)
	profilesDir := filepath.Dir(profilesPath)
	require.NoError(t, os.Chmod(profilesDir, 0o500))
	t.Cleanup(func() {
		_ = os.Chmod(profilesDir, 0o700)
	})

	code, stdout, stderr = runCLIWithManager(
		t,
		manager,
		"auth", "enroll", "--from-file", fileA, "--name", "work", "--session-only", "--json",
	)
	assert.Equal(t, exitCodeFailure, code, "stdout=%s stderr=%s", stdout, stderr)
	assert.Empty(t, stdout)

	require.NoError(t, os.Chmod(profilesDir, 0o700))
	assert.Equal(t, refreshedToken, mockKeychain.items[credstore.ProfileTokenAccount("work")],
		"failed session-only re-enrollment must restore the previous active token")

	code, whoamiOut, stderr = runCLIWithManager(t, manager, "auth", "whoami", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Contains(t, whoamiOut, `"enroll-session-a"`)
}
