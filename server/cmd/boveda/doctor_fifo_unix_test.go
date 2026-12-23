// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build unix

package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/cafecito-games/boveda/server/internal/credstore"
)

func TestDoctorSecurityFIFODoesNotHang(t *testing.T) {
	clearBovedaTestEnv(t)
	fixedNow := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	xdg := t.TempDir()
	setPrivateTestPathACL(t, xdg, true)
	t.Setenv("XDG_CONFIG_HOME", xdg)
	configDir := filepath.Join(xdg, "boveda")
	require.NoError(t, os.MkdirAll(configDir, 0o700))

	fifoProfiles := filepath.Join(configDir, "profiles.json")
	require.NoError(t, unix.Mkfifo(fifoProfiles, 0o600))

	fifoToken := filepath.Join(configDir, "token.fifo")
	require.NoError(t, unix.Mkfifo(fifoToken, 0o600))

	app := newCLIApp(strings.NewReader(""), nil, nil)
	app.nowFunc = func() time.Time { return fixedNow }
	app.credManager = newDoctorReadyManager(
		t,
		credstore.ModeAuto,
		credstore.BackendProbe{Name: credstore.BackendKeychain, State: credstore.ProbeStateReady, ReasonCode: "keychain_ready"},
		credstore.BackendProbe{Name: credstore.BackendFile, State: credstore.ProbeStateReady, ReasonCode: "file_vault_uninitialized"},
		nil,
	)

	done := make(chan struct{})
	var (
		code   int
		stdout string
		stderr string
	)
	go func() {
		defer close(done)
		code, stdout, stderr = runDoctorApp(app, "--token-file", fifoToken, "doctor", "security", "--json")
	}()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("doctor security hung while inspecting FIFO credential files")
	}

	assert.Equal(t, exitCodeFailure, code)
	assert.Empty(t, stderr)
	var report doctorSecurityReport
	require.NoError(t, json.Unmarshal([]byte(stdout), &report))
	assert.Equal(t, "profiles_store_unsafe_path", findDoctorCheck(t, report, "storage.legacy_plaintext").ReasonCode)
	assert.Equal(t, "broker_sink_non_regular", findDoctorCheck(t, report, "broker.sink").ReasonCode)
	assert.Equal(t, "token_file_unsafe_path", findDoctorCheck(t, report, "auth.session_expiry").ReasonCode)
	// Independent checks still completed.
	assert.Equal(t, doctorStatusPass, findDoctorCheck(t, report, "auth.credential_overrides").Status)
}

func TestDoctorSecurityOnlineVaultKeyFileFIFODoesNotHang(t *testing.T) {
	clearBovedaTestEnv(t)
	fixedNow := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	xdg := t.TempDir()
	setPrivateTestPathACL(t, xdg, true)
	t.Setenv("XDG_CONFIG_HOME", xdg)
	configDir := filepath.Join(xdg, "boveda")
	require.NoError(t, os.MkdirAll(configDir, 0o700))

	// Create a valid keyfile-backed encrypted vault using a real keyfile first.
	realKeyFile := filepath.Join(t.TempDir(), "real.key")
	require.NoError(t, os.WriteFile(realKeyFile, []byte(strings.Repeat("ab", 32)), 0o600))
	vaultPath := filepath.Join(configDir, credstore.DefaultFileName)
	fileBackend := credstore.NewFileBackend(credstore.FileOptions{
		Path:        vaultPath,
		KeyFilePath: realKeyFile,
	})
	require.NoError(t, fileBackend.Set(context.Background(), credstore.ProfileClientSecretAccount("work"), "bvd_sec_fifo_test"))

	profilesRaw := `{"default_profile":"work","vault_backend":"file","profiles":{"work":{"name":"work","url":"https://boveda.example.com","client_id":"cid","client_secret_backend":"file"}}}`
	require.NoError(t, os.WriteFile(filepath.Join(configDir, "profiles.json"), []byte(profilesRaw), 0o600))

	// Point BOVEDA_VAULT_KEY_FILE at a 0600 FIFO with no writer and run --online.
	fifoKeyFile := filepath.Join(configDir, "vault-key.fifo")
	require.NoError(t, unix.Mkfifo(fifoKeyFile, 0o600))
	t.Setenv(envBovedaVaultKeyFile, fifoKeyFile)

	app := newCLIApp(strings.NewReader(""), nil, nil)
	app.nowFunc = func() time.Time { return fixedNow }

	done := make(chan struct{})
	var (
		code   int
		stdout string
		stderr string
	)
	go func() {
		defer close(done)
		code, stdout, stderr = runDoctorApp(app, "doctor", "security", "--online", "--json")
	}()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("doctor security --online hung while inspecting FIFO vault key file")
	}

	assert.Equal(t, exitCodeFailure, code)
	assert.Empty(t, stderr)
	var report doctorSecurityReport
	require.NoError(t, json.Unmarshal([]byte(stdout), &report))
	assert.Equal(t, "online_incomplete_backend_unavailable", findDoctorCheck(t, report, "online.whoami").ReasonCode)
	assert.Equal(t, doctorStatusFail, findDoctorCheck(t, report, "storage.local_files").Status)
}
