// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	client "github.com/cafecito-games/boveda/sdk/go"
	"github.com/cafecito-games/boveda/server/internal/broker"
	"github.com/cafecito-games/boveda/server/internal/credstore"
	"github.com/cafecito-games/boveda/server/internal/releaseverify"
)

type doctorStaticBackend struct {
	name  credstore.BackendName
	probe credstore.BackendProbe
	items map[string]string
}

func (b *doctorStaticBackend) Name() credstore.BackendName { return b.name }
func (b *doctorStaticBackend) Description() string         { return string(b.name) }
func (b *doctorStaticBackend) Available(context.Context) (bool, string) {
	return b.probe.State == credstore.ProbeStateReady, b.probe.ReasonCode
}
func (b *doctorStaticBackend) ProbeMetadata(context.Context) credstore.BackendProbe {
	return b.probe
}
func (b *doctorStaticBackend) Get(_ context.Context, account string) (string, error) {
	if value, ok := b.items[account]; ok {
		return value, nil
	}
	return "", credstore.ErrNotFound
}
func (b *doctorStaticBackend) Set(context.Context, string, string) error {
	return fmt.Errorf("read-only doctor test backend must not be mutated")
}
func (b *doctorStaticBackend) Delete(context.Context, string) error {
	return fmt.Errorf("read-only doctor test backend must not be mutated")
}

func newDoctorReadyManager(t *testing.T, mode credstore.Mode, osProbe, fileProbe credstore.BackendProbe, fileItems map[string]string) *credstore.Manager {
	t.Helper()
	osBackend := &doctorStaticBackend{name: osProbe.Name, probe: osProbe}
	fileBackend := &doctorStaticBackend{name: fileProbe.Name, probe: fileProbe, items: fileItems}
	manager, err := credstore.NewManager(credstore.Options{
		Mode:        mode,
		OSBackends:  []credstore.Backend{osBackend},
		FileBackend: fileBackend,
	})
	require.NoError(t, err)
	return manager
}

func clearBovedaTestEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		envBovedaURL,
		envBovedaToken,
		envBovedaTokenFile,
		envBovedaProfile,
		envBovedaClientID,
		envBovedaClientSecret,
		envBovedaIdentityID,
		envBovedaOIDCIdentityID,
		envBovedaOIDCAudience,
		envBovedaOIDCJWT,
		envBovedaKEK,
		envBootstrapAdminToken,
		envBovedaVaultBackend,
		envBovedaVaultPassphrase,
		envBovedaVaultPassphraseFile,
		envBovedaVaultKeyFile,
	} {
		t.Setenv(key, "")
	}
}

func makeDoctorTestToken(t *testing.T, exp, maxExp time.Time) string {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"exp":     exp.UTC().Unix(),
		"max_exp": maxExp.UTC().Unix(),
	})
	require.NoError(t, err)
	return bovedaTokenPrefix + base64.RawURLEncoding.EncodeToString(payload) + ".fakesig"
}

func writeDoctorValidReceipt(t *testing.T, binaryPath, receiptPath string, verifiedAt time.Time) {
	t.Helper()
	policy := releaseverify.DefaultPolicy()
	platform, err := policy.LookupPlatform("linux", "amd64")
	require.NoError(t, err)
	binDigest, err := releaseverify.SHA256File(binaryPath)
	require.NoError(t, err)

	receipt := releaseverify.Receipt{
		SchemaVersion:       policy.ReceiptSchemaVersion,
		EvidenceKind:        releaseverify.EvidenceKindCachedReceipt,
		PolicySchemaVersion: policy.SchemaVersion,
		Tool:                "install-verified.sh",
		BinaryName:          platform.BinaryName,
		BinaryPath:          binaryPath,
		BinarySHA256:        binDigest,
		ArchiveName:         policy.ArchiveName("0.5.0", platform),
		ArchiveSHA256:       strings.Repeat("a", 64),
		SBOMName:            policy.SBOMName("0.5.0", platform),
		SBOMSHA256:          strings.Repeat("b", 64),
		ChecksumsSHA256:     strings.Repeat("c", 64),
		OS:                  platform.GOOS,
		Arch:                platform.GOARCH,
		Repository:          policy.Repository,
		Workflow:            policy.ReleaseWorkflow,
		OIDCIssuer:          policy.OIDCIssuer,
		CertificateIdentity: "https://github.com/cafecito-games/boveda/.github/workflows/release.yml@refs/tags/server/v0.5.0",
		Tag:                 "v0.5.0",
		ServerTag:           "server/v0.5.0",
		Version:             "0.5.0",
		Commit:              strings.Repeat("1", 40),
		VerifiedAt:          verifiedAt.UTC(),
	}
	require.NoError(t, releaseverify.WriteReceiptAtomic(receiptPath, receipt, policy))
}

type fileSnapshotEntry struct {
	IsDir   bool
	Size    int64
	Mode    fs.FileMode
	ModTime int64
}

func captureDirSnapshot(t *testing.T, root string) map[string]fileSnapshotEntry {
	t.Helper()
	snapshot := make(map[string]fileSnapshotEntry)
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		snapshot[rel] = fileSnapshotEntry{
			IsDir:   info.IsDir(),
			Size:    info.Size(),
			Mode:    info.Mode(),
			ModTime: info.ModTime().UnixNano(),
		}
		return nil
	})
	require.NoError(t, err)
	return snapshot
}

func findDoctorCheck(t *testing.T, report doctorSecurityReport, id string) doctorCheckResult {
	t.Helper()
	for _, check := range report.Checks {
		if check.ID == id {
			return check
		}
	}
	t.Fatalf("doctor check %q not found in report", id)
	return doctorCheckResult{}
}

func runDoctorApp(app *cliApp, args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	app.stdout = &stdout
	app.stderr = &stderr
	code := app.execute(context.Background(), args)
	return code, stdout.String(), stderr.String()
}

func assertOrUpdateGolden(t *testing.T, goldenPath, actual string) {
	t.Helper()
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		require.NoError(t, os.MkdirAll(filepath.Dir(goldenPath), 0o755))
		require.NoError(t, os.WriteFile(goldenPath, []byte(actual), 0o644))
		return
	}
	expectedBytes, err := os.ReadFile(goldenPath)
	require.NoError(t, err, "read golden fixture %s (run with UPDATE_GOLDEN=1 to generate)", goldenPath)
	assert.Equal(t, string(expectedBytes), actual)
}

func TestDoctorSecurityHealthyOfflineGoldenAndIdempotency(t *testing.T) {
	clearBovedaTestEnv(t)
	fixedNow := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	xdgDir := t.TempDir()
	setPrivateTestPathACL(t, xdgDir, true)
	t.Setenv("XDG_CONFIG_HOME", xdgDir)

	configDir := filepath.Join(xdgDir, "boveda")
	require.NoError(t, os.MkdirAll(configDir, 0o700))
	setPrivateTestPathACL(t, configDir, true)

	sinkDir := filepath.Join(t.TempDir(), "run-boveda")
	require.NoError(t, os.MkdirAll(sinkDir, 0o700))
	setPrivateTestPathACL(t, sinkDir, true)
	sinkFile := filepath.Join(sinkDir, "token")
	validToken := makeDoctorTestToken(t, fixedNow.Add(15*time.Minute), fixedNow.Add(1*time.Hour))
	require.NoError(t, os.WriteFile(sinkFile, []byte(validToken+"\n"), 0o600))
	setPrivateTestPathACL(t, sinkFile, false)

	store := profileStore{
		DefaultProfile: "work",
		VaultBackend:   "auto",
		Profiles: map[string]clientProfile{
			"work": {
				Name:      "work",
				URL:       "https://boveda.example.com",
				TokenFile: sinkFile,
			},
		},
	}
	encodedStore, err := json.MarshalIndent(store, "", "  ")
	require.NoError(t, err)
	profilesFile := filepath.Join(configDir, "profiles.json")
	require.NoError(t, os.WriteFile(profilesFile, encodedStore, 0o600))
	setPrivateTestPathACL(t, profilesFile, false)

	binaryFile := filepath.Join(t.TempDir(), "boveda-bin")
	require.NoError(t, os.WriteFile(binaryFile, []byte("fake-boveda-release-binary"), 0o755))
	receiptPath := filepath.Join(configDir, releaseverify.DefaultReceiptFilename)
	writeDoctorValidReceipt(t, binaryFile, receiptPath, fixedNow.Add(-24*time.Hour))

	beforeConfig := captureDirSnapshot(t, xdgDir)
	beforeSink := captureDirSnapshot(t, sinkDir)

	newTestApp := func() *cliApp {
		app := newCLIApp(strings.NewReader(""), nil, nil)
		app.nowFunc = func() time.Time { return fixedNow }
		app.executablePathFunc = func() (string, error) { return binaryFile, nil }
		app.inspectSinkFSFunc = func(path string) (broker.SinkFilesystemInfo, error) {
			return broker.SinkFilesystemInfo{
				Path:         path,
				Filesystem:   "tmpfs",
				StorageClass: broker.SinkStorageVolatile,
				Volatile:     true,
			}, nil
		}
		app.credManager = newDoctorReadyManager(
			t,
			credstore.ModeAuto,
			credstore.BackendProbe{Name: credstore.BackendKeychain, State: credstore.ProbeStateReady, ReasonCode: "keychain_ready"},
			credstore.BackendProbe{Name: credstore.BackendFile, State: credstore.ProbeStateReady, ReasonCode: "file_vault_uninitialized"},
			nil,
		)
		return app
	}

	// Run twice in JSON mode (including --strict) and once in text mode.
	code1, jsonOut1, stderr1 := runDoctorApp(newTestApp(), "doctor", "security", "--strict", "--json")
	assert.Equal(t, exitCodeOK, code1)
	assert.Empty(t, stderr1)

	code2, jsonOut2, stderr2 := runDoctorApp(newTestApp(), "doctor", "security", "--strict", "--json")
	assert.Equal(t, exitCodeOK, code2)
	assert.Empty(t, stderr2)
	assert.JSONEq(t, jsonOut1, jsonOut2, "repeated runs with one clock must produce identical output")
	if jsonOut1 != jsonOut2 {
		t.Fatalf("repeated runs with one clock must produce byte-for-byte identical output")
	}

	codeText, textOut, stderrText := runDoctorApp(newTestApp(), "doctor", "security", "--strict")
	assert.Equal(t, exitCodeOK, codeText)
	assert.Empty(t, stderrText)

	var report doctorSecurityReport
	require.NoError(t, json.Unmarshal([]byte(jsonOut1), &report))
	assert.Equal(t, doctorSecuritySchemaVersion, report.SchemaVersion)
	assert.Equal(t, doctorStatusPass, report.Overall)
	assert.Equal(t, 8, report.Summary.Pass)
	assert.Equal(t, 0, report.Summary.Warn)
	assert.Equal(t, 0, report.Summary.Fail)
	assert.Equal(t, 0, report.Summary.Unknown)
	assert.Equal(t, 2, report.Summary.Skipped)

	prov := findDoctorCheck(t, report, "binary.provenance")
	assert.Equal(t, doctorStatusPass, prov.Status)
	assert.Equal(t, "cached_receipt_match", prov.ReasonCode)
	assert.Equal(t, releaseverify.EvidenceKindCachedReceipt, prov.Details["evidence_kind"])
	assert.Contains(t, prov.Summary, "cached local evidence")

	// Verify filesystem snapshots (files and mtimes) are completely unchanged.
	assert.Equal(t, beforeConfig, captureDirSnapshot(t, xdgDir))
	assert.Equal(t, beforeSink, captureDirSnapshot(t, sinkDir))

	// Golden fixtures for text and JSON output.
	assertOrUpdateGolden(t, filepath.Join("testdata", "doctor-security-healthy-offline.golden.json"), jsonOut1)
	assertOrUpdateGolden(t, filepath.Join("testdata", "doctor-security-healthy-offline.golden.txt"), textOut)
}

func TestDoctorSecurityEmptyIsolatedProfileDirAndGolden(t *testing.T) {
	clearBovedaTestEnv(t)
	fixedNow := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	emptyXDG := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", emptyXDG)
	beforeSnapshot := captureDirSnapshot(t, emptyXDG)

	newTestApp := func() *cliApp {
		app := newCLIApp(strings.NewReader(""), nil, nil)
		app.nowFunc = func() time.Time { return fixedNow }
		app.executablePathFunc = func() (string, error) { return "/nonexistent/test-boveda", nil }
		app.credManager = newDoctorReadyManager(
			t,
			credstore.ModeAuto,
			credstore.BackendProbe{Name: credstore.BackendKeychain, State: credstore.ProbeStateReady, ReasonCode: "keychain_ready"},
			credstore.BackendProbe{Name: credstore.BackendFile, State: credstore.ProbeStateReady, ReasonCode: "file_vault_uninitialized"},
			nil,
		)
		return app
	}

	codeNormal, jsonOut, stderrNormal := runDoctorApp(newTestApp(), "doctor", "security", "--json")
	assert.Equal(t, exitCodeOK, codeNormal)
	assert.Empty(t, stderrNormal)

	codeStrict, _, stderrStrict := runDoctorApp(newTestApp(), "doctor", "security", "--strict", "--json")
	assert.Equal(t, exitCodeFailure, codeStrict, "--strict must fail when provenance evidence is unknown")
	assert.Empty(t, stderrStrict)

	codeText, textOut, stderrText := runDoctorApp(newTestApp(), "doctor", "security")
	assert.Equal(t, exitCodeOK, codeText)
	assert.Empty(t, stderrText)

	var report doctorSecurityReport
	require.NoError(t, json.Unmarshal([]byte(jsonOut), &report))
	assert.Equal(t, doctorStatusUnknown, report.Overall, "unavailable provenance must never count as pass")
	assert.Equal(t, doctorStatusUnknown, findDoctorCheck(t, report, "binary.provenance").Status)
	assert.Equal(t, "receipt_missing", findDoctorCheck(t, report, "binary.provenance").ReasonCode)
	assert.Equal(t, doctorStatusSkipped, findDoctorCheck(t, report, "broker.sink").Status)
	assert.Equal(t, doctorStatusSkipped, findDoctorCheck(t, report, "auth.session_expiry").Status)
	assert.Equal(t, doctorStatusSkipped, findDoctorCheck(t, report, "online.whoami").Status)

	// Empty directory must remain completely empty (zero side effects).
	assert.Equal(t, beforeSnapshot, captureDirSnapshot(t, emptyXDG))

	assertOrUpdateGolden(t, filepath.Join("testdata", "doctor-security-empty-offline.golden.json"), jsonOut)
	assertOrUpdateGolden(t, filepath.Join("testdata", "doctor-security-empty-offline.golden.txt"), textOut)
}

func TestDoctorSecurityLegacyPlaintextMalformedSymlinksAndPermissions(t *testing.T) {
	clearBovedaTestEnv(t)
	fixedNow := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	newBaseApp := func() *cliApp {
		app := newCLIApp(strings.NewReader(""), nil, nil)
		app.nowFunc = func() time.Time { return fixedNow }
		app.credManager = newDoctorReadyManager(
			t,
			credstore.ModeAuto,
			credstore.BackendProbe{Name: credstore.BackendKeychain, State: credstore.ProbeStateReady, ReasonCode: "keychain_ready"},
			credstore.BackendProbe{Name: credstore.BackendFile, State: credstore.ProbeStateReady, ReasonCode: "file_vault_uninitialized"},
			nil,
		)
		return app
	}

	t.Run("legacy plaintext fails", func(t *testing.T) {
		xdg := t.TempDir()
		t.Setenv("XDG_CONFIG_HOME", xdg)
		configDir := filepath.Join(xdg, "boveda")
		require.NoError(t, os.MkdirAll(configDir, 0o700))
		raw := `{"default_profile":"legacy","profiles":{"legacy":{"name":"legacy","url":"https://boveda.example.com","client_id":"cid","client_secret":"bvd_sec_plaintext_value"}}}`
		require.NoError(t, os.WriteFile(filepath.Join(configDir, "profiles.json"), []byte(raw), 0o600))

		code, stdout, stderr := runDoctorApp(newBaseApp(), "doctor", "security", "--json")
		assert.Equal(t, exitCodeFailure, code)
		assert.Empty(t, stderr)
		assert.NotContains(t, stdout, "bvd_sec_plaintext_value")

		var report doctorSecurityReport
		require.NoError(t, json.Unmarshal([]byte(stdout), &report))
		check := findDoctorCheck(t, report, "storage.legacy_plaintext")
		assert.Equal(t, doctorStatusFail, check.Status)
		assert.Equal(t, "legacy_plaintext_credentials", check.ReasonCode)
	})

	t.Run("malformed stores fail affected checks while independent checks continue", func(t *testing.T) {
		xdg := t.TempDir()
		t.Setenv("XDG_CONFIG_HOME", xdg)
		configDir := filepath.Join(xdg, "boveda")
		require.NoError(t, os.MkdirAll(configDir, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(configDir, "profiles.json"), []byte("{not-json"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(configDir, "token-cache.json"), []byte("{not-json"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(configDir, "config.yaml"), []byte("unknown_field: true\n"), 0o600))

		code, stdout, stderr := runDoctorApp(newBaseApp(), "doctor", "security", "--json")
		assert.Equal(t, exitCodeFailure, code)
		assert.Empty(t, stderr)

		var report doctorSecurityReport
		require.NoError(t, json.Unmarshal([]byte(stdout), &report))
		assert.Equal(t, doctorStatusFail, findDoctorCheck(t, report, "storage.legacy_plaintext").Status)
		assert.Equal(t, "profiles_store_malformed", findDoctorCheck(t, report, "storage.legacy_plaintext").ReasonCode)
		assert.Equal(t, doctorStatusFail, findDoctorCheck(t, report, "storage.local_files").Status)
		assert.Equal(t, doctorStatusFail, findDoctorCheck(t, report, "auth.session_expiry").Status)
		// Independent checks still ran and passed.
		assert.Equal(t, doctorStatusPass, findDoctorCheck(t, report, "network.endpoint_transport").Status)
		assert.Equal(t, doctorStatusPass, findDoctorCheck(t, report, "auth.credential_overrides").Status)
	})

	if runtime.GOOS != "windows" {
		t.Run("excessive permissions fail local_files", func(t *testing.T) {
			xdg := t.TempDir()
			t.Setenv("XDG_CONFIG_HOME", xdg)
			configDir := filepath.Join(xdg, "boveda")
			require.NoError(t, os.MkdirAll(configDir, 0o700))
			profilesPath := filepath.Join(configDir, "profiles.json")
			require.NoError(t, os.WriteFile(profilesPath, []byte(`{"profiles":{}}`), 0o644))
			require.NoError(t, os.Chmod(profilesPath, 0o644))

			code, stdout, _ := runDoctorApp(newBaseApp(), "doctor", "security", "--json")
			assert.Equal(t, exitCodeFailure, code)
			var report doctorSecurityReport
			require.NoError(t, json.Unmarshal([]byte(stdout), &report))
			localFiles := findDoctorCheck(t, report, "storage.local_files")
			assert.Equal(t, doctorStatusFail, localFiles.Status)
			assert.Equal(t, "unsafe_permissions", localFiles.ReasonCode)
		})

		t.Run("symlinked credential files fail without following", func(t *testing.T) {
			xdg := t.TempDir()
			t.Setenv("XDG_CONFIG_HOME", xdg)
			configDir := filepath.Join(xdg, "boveda")
			require.NoError(t, os.MkdirAll(configDir, 0o700))

			targetFile := filepath.Join(t.TempDir(), "real-profiles.json")
			require.NoError(t, os.WriteFile(targetFile, []byte(`{"profiles":{"p":{"token":"bvd_tok_symlink_sentinel"}}}`), 0o600))
			require.NoError(t, os.Symlink(targetFile, filepath.Join(configDir, "profiles.json")))

			code, stdout, stderr := runDoctorApp(newBaseApp(), "doctor", "security", "--json")
			assert.Equal(t, exitCodeFailure, code)
			assert.Empty(t, stderr)
			assert.NotContains(t, stdout, "bvd_tok_symlink_sentinel")

			var report doctorSecurityReport
			require.NoError(t, json.Unmarshal([]byte(stdout), &report))
			assert.Equal(t, "profiles_store_unsafe_path", findDoctorCheck(t, report, "storage.legacy_plaintext").ReasonCode)
			assert.Equal(t, "unsafe_symlink", findDoctorCheck(t, report, "storage.local_files").ReasonCode)
			// Independent checks still ran.
			assert.Equal(t, doctorStatusPass, findDoctorCheck(t, report, "auth.credential_overrides").Status)
		})
	}
}

func TestDoctorSecurityBrokerSinkAndBrokerGroup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX mode-bit broker group tests run on Unix")
	}
	clearBovedaTestEnv(t)
	fixedNow := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	currentGID := os.Getegid()
	currentGIDText := strconv.Itoa(currentGID)
	currentGroupName := currentGIDText
	if grp, err := user.LookupGroupId(currentGIDText); err == nil && grp.Name != "" {
		currentGroupName = grp.Name
	}

	makeApp := func(storageClass broker.SinkStorageClass) *cliApp {
		app := newCLIApp(strings.NewReader(""), nil, nil)
		app.nowFunc = func() time.Time { return fixedNow }
		app.inspectSinkFSFunc = func(path string) (broker.SinkFilesystemInfo, error) {
			return broker.SinkFilesystemInfo{
				Path:         path,
				Filesystem:   "tmpfs",
				StorageClass: storageClass,
				Volatile:     storageClass == broker.SinkStorageVolatile,
			}, nil
		}
		app.credManager = newDoctorReadyManager(
			t,
			credstore.ModeAuto,
			credstore.BackendProbe{Name: credstore.BackendKeychain, State: credstore.ProbeStateReady, ReasonCode: "keychain_ready"},
			credstore.BackendProbe{Name: credstore.BackendFile, State: credstore.ProbeStateReady, ReasonCode: "file_vault_uninitialized"},
			nil,
		)
		return app
	}

	validTok := makeDoctorTestToken(t, fixedNow.Add(15*time.Minute), fixedNow.Add(1*time.Hour))

	t.Run("group-readable sink rejected without --broker-group and allowed with matching --broker-group", func(t *testing.T) {
		sinkDir := filepath.Join(t.TempDir(), "broker")
		require.NoError(t, os.MkdirAll(sinkDir, 0o750))
		require.NoError(t, os.Chmod(sinkDir, 0o750))
		sinkFile := filepath.Join(sinkDir, "token")
		require.NoError(t, os.WriteFile(sinkFile, []byte(validTok), 0o640))
		require.NoError(t, os.Chmod(sinkFile, 0o640))

		// Without --broker-group -> fail.
		code, stdout, _ := runDoctorApp(makeApp(broker.SinkStorageVolatile), "--token-file", sinkFile, "doctor", "security", "--json")
		assert.Equal(t, exitCodeFailure, code)
		var report doctorSecurityReport
		require.NoError(t, json.Unmarshal([]byte(stdout), &report))
		sinkCheck := findDoctorCheck(t, report, "broker.sink")
		assert.Equal(t, doctorStatusFail, sinkCheck.Status)
		assert.Equal(t, "broker_sink_unexpected_group_access", sinkCheck.ReasonCode)

		// With matching --broker-group -> pass.
		code, stdout, _ = runDoctorApp(makeApp(broker.SinkStorageVolatile), "--token-file", sinkFile, "doctor", "security", "--broker-group", currentGroupName, "--json")
		assert.Equal(t, exitCodeOK, code)
		require.NoError(t, json.Unmarshal([]byte(stdout), &report))
		sinkCheck = findDoctorCheck(t, report, "broker.sink")
		assert.Equal(t, doctorStatusPass, sinkCheck.Status)
		assert.Equal(t, "broker_sink_secure", sinkCheck.ReasonCode)

		// With mismatched numeric --broker-group -> fail.
		wrongGID := strconv.Itoa(currentGID + 9999)
		code, stdout, _ = runDoctorApp(makeApp(broker.SinkStorageVolatile), "--token-file", sinkFile, "doctor", "security", "--broker-group", wrongGID, "--json")
		assert.Equal(t, exitCodeFailure, code)
		require.NoError(t, json.Unmarshal([]byte(stdout), &report))
		sinkCheck = findDoctorCheck(t, report, "broker.sink")
		assert.Equal(t, doctorStatusFail, sinkCheck.Status)
		assert.Equal(t, "broker_sink_wrong_group", sinkCheck.ReasonCode)

		// Group-writable 0660 -> fail even with matching --broker-group.
		require.NoError(t, os.Chmod(sinkFile, 0o660))
		code, stdout, _ = runDoctorApp(makeApp(broker.SinkStorageVolatile), "--token-file", sinkFile, "doctor", "security", "--broker-group", currentGroupName, "--json")
		assert.Equal(t, exitCodeFailure, code)
		require.NoError(t, json.Unmarshal([]byte(stdout), &report))
		sinkCheck = findDoctorCheck(t, report, "broker.sink")
		assert.Equal(t, doctorStatusFail, sinkCheck.Status)
		assert.Equal(t, "broker_sink_group_writable", sinkCheck.ReasonCode)
	})

	t.Run("persistent storage warns and symlink sink fails", func(t *testing.T) {
		sinkDir := filepath.Join(t.TempDir(), "broker")
		require.NoError(t, os.MkdirAll(sinkDir, 0o700))
		sinkFile := filepath.Join(sinkDir, "token")
		require.NoError(t, os.WriteFile(sinkFile, []byte(validTok), 0o600))

		code, stdout, _ := runDoctorApp(makeApp(broker.SinkStoragePersistent), "--token-file", sinkFile, "doctor", "security", "--json")
		assert.Equal(t, exitCodeOK, code)
		var report doctorSecurityReport
		require.NoError(t, json.Unmarshal([]byte(stdout), &report))
		sinkCheck := findDoctorCheck(t, report, "broker.sink")
		assert.Equal(t, doctorStatusWarn, sinkCheck.Status)
		assert.Equal(t, "broker_sink_persistent_storage", sinkCheck.ReasonCode)

		symlinkSink := filepath.Join(sinkDir, "token-link")
		require.NoError(t, os.Symlink(sinkFile, symlinkSink))
		code, stdout, _ = runDoctorApp(makeApp(broker.SinkStorageVolatile), "--token-file", symlinkSink, "doctor", "security", "--json")
		assert.Equal(t, exitCodeFailure, code)
		require.NoError(t, json.Unmarshal([]byte(stdout), &report))
		sinkCheck = findDoctorCheck(t, report, "broker.sink")
		assert.Equal(t, doctorStatusFail, sinkCheck.Status)
		assert.Equal(t, "broker_sink_symlink", sinkCheck.ReasonCode)
	})
}

func TestDoctorSecuritySessionExpiryFakeClockAndTransportAndProvenance(t *testing.T) {
	clearBovedaTestEnv(t)
	fixedNow := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	newTestApp := func(binaryPath string) *cliApp {
		app := newCLIApp(strings.NewReader(""), nil, nil)
		app.nowFunc = func() time.Time { return fixedNow }
		app.executablePathFunc = func() (string, error) { return binaryPath, nil }
		app.inspectSinkFSFunc = func(path string) (broker.SinkFilesystemInfo, error) {
			return broker.SinkFilesystemInfo{Path: path, Filesystem: "tmpfs", StorageClass: broker.SinkStorageVolatile, Volatile: true}, nil
		}
		app.credManager = newDoctorReadyManager(
			t,
			credstore.ModeAuto,
			credstore.BackendProbe{Name: credstore.BackendKeychain, State: credstore.ProbeStateReady, ReasonCode: "keychain_ready"},
			credstore.BackendProbe{Name: credstore.BackendFile, State: credstore.ProbeStateReady, ReasonCode: "file_vault_uninitialized"},
			nil,
		)
		return app
	}

	binFile := filepath.Join(t.TempDir(), "boveda-test")
	require.NoError(t, os.WriteFile(binFile, []byte("original-binary-bytes"), 0o755))

	t.Run("fake clock expiry boundaries: expired, 5m warn, >5m pass", func(t *testing.T) {
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())
		sinkDir := filepath.Join(t.TempDir(), "sink")
		require.NoError(t, os.MkdirAll(sinkDir, 0o700))
		sinkFile := filepath.Join(sinkDir, "token")

		// Expired (at exact now).
		require.NoError(t, os.WriteFile(sinkFile, []byte(makeDoctorTestToken(t, fixedNow, fixedNow.Add(time.Hour))), 0o600))
		code, stdout, _ := runDoctorApp(newTestApp(binFile), "--token-file", sinkFile, "doctor", "security", "--json")
		assert.Equal(t, exitCodeFailure, code)
		var report doctorSecurityReport
		require.NoError(t, json.Unmarshal([]byte(stdout), &report))
		assert.Equal(t, doctorStatusFail, findDoctorCheck(t, report, "auth.session_expiry").Status)
		assert.Equal(t, "session_expired", findDoctorCheck(t, report, "auth.session_expiry").ReasonCode)

		// Exactly 5 minutes remaining -> warn.
		require.NoError(t, os.WriteFile(sinkFile, []byte(makeDoctorTestToken(t, fixedNow.Add(5*time.Minute), fixedNow.Add(time.Hour))), 0o600))
		code, stdout, _ = runDoctorApp(newTestApp(binFile), "--token-file", sinkFile, "doctor", "security", "--json")
		assert.Equal(t, exitCodeOK, code)
		require.NoError(t, json.Unmarshal([]byte(stdout), &report))
		assert.Equal(t, doctorStatusWarn, findDoctorCheck(t, report, "auth.session_expiry").Status)
		assert.Equal(t, "session_expiring_soon", findDoctorCheck(t, report, "auth.session_expiry").ReasonCode)

		// 5m01s remaining -> pass.
		require.NoError(t, os.WriteFile(sinkFile, []byte(makeDoctorTestToken(t, fixedNow.Add(5*time.Minute+time.Second), fixedNow.Add(time.Hour))), 0o600))
		code, stdout, _ = runDoctorApp(newTestApp(binFile), "--token-file", sinkFile, "doctor", "security", "--json")
		assert.Equal(t, exitCodeOK, code)
		require.NoError(t, json.Unmarshal([]byte(stdout), &report))
		assert.Equal(t, doctorStatusPass, findDoctorCheck(t, report, "auth.session_expiry").Status)
		assert.Equal(t, "session_valid", findDoctorCheck(t, report, "auth.session_expiry").ReasonCode)
	})

	t.Run("non-loopback HTTP fails and provenance mismatch fails", func(t *testing.T) {
		xdg := t.TempDir()
		t.Setenv("XDG_CONFIG_HOME", xdg)
		receiptPath := filepath.Join(xdg, "boveda", releaseverify.DefaultReceiptFilename)
		writeDoctorValidReceipt(t, binFile, receiptPath, fixedNow.Add(-time.Hour))

		// Modify binary to trigger digest mismatch.
		tamperedBin := filepath.Join(t.TempDir(), "tampered")
		require.NoError(t, os.WriteFile(tamperedBin, []byte("tampered-binary-bytes"), 0o755))

		code, stdout, _ := runDoctorApp(newTestApp(tamperedBin), "--url", "http://boveda.example.com:8443", "doctor", "security", "--json")
		assert.Equal(t, exitCodeFailure, code)
		var report doctorSecurityReport
		require.NoError(t, json.Unmarshal([]byte(stdout), &report))

		netCheck := findDoctorCheck(t, report, "network.endpoint_transport")
		assert.Equal(t, doctorStatusFail, netCheck.Status)
		assert.Equal(t, "endpoint_nonloopback_http", netCheck.ReasonCode)

		provCheck := findDoctorCheck(t, report, "binary.provenance")
		assert.Equal(t, doctorStatusFail, provCheck.Status)
		assert.Equal(t, "binary_digest_mismatch", provCheck.ReasonCode)
	})
}

func TestDoctorSecurityHTTPRequestCountersAndOnlineChecks(t *testing.T) {
	clearBovedaTestEnv(t)
	fixedNow := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	binFile := filepath.Join(t.TempDir(), "boveda-bin")
	require.NoError(t, os.WriteFile(binFile, []byte("boveda-release-binary"), 0o755))

	setupEnv := func(t *testing.T, token string) (string, string) {
		t.Helper()
		xdg := t.TempDir()
		setPrivateTestPathACL(t, xdg, true)
		t.Setenv("XDG_CONFIG_HOME", xdg)
		receiptPath := filepath.Join(xdg, "boveda", releaseverify.DefaultReceiptFilename)
		writeDoctorValidReceipt(t, binFile, receiptPath, fixedNow.Add(-time.Hour))
		setPrivateTestPathACL(t, filepath.Join(xdg, "boveda"), true)

		sinkDir := filepath.Join(t.TempDir(), "sink")
		require.NoError(t, os.MkdirAll(sinkDir, 0o700))
		setPrivateTestPathACL(t, sinkDir, true)
		sinkFile := filepath.Join(sinkDir, "token")
		if token != "" {
			require.NoError(t, os.WriteFile(sinkFile, []byte(token), 0o600))
			setPrivateTestPathACL(t, sinkFile, false)
		}
		return xdg, sinkFile
	}

	newOnlineApp := func(httpClient *http.Client) *cliApp {
		app := newCLIApp(strings.NewReader(""), nil, nil)
		app.httpClient = httpClient
		app.nowFunc = func() time.Time { return fixedNow }
		app.executablePathFunc = func() (string, error) { return binFile, nil }
		app.inspectSinkFSFunc = func(path string) (broker.SinkFilesystemInfo, error) {
			return broker.SinkFilesystemInfo{Path: path, Filesystem: "tmpfs", StorageClass: broker.SinkStorageVolatile, Volatile: true}, nil
		}
		app.credManager = newDoctorReadyManager(
			t,
			credstore.ModeAuto,
			credstore.BackendProbe{Name: credstore.BackendKeychain, State: credstore.ProbeStateReady, ReasonCode: "keychain_ready"},
			credstore.BackendProbe{Name: credstore.BackendFile, State: credstore.ProbeStateReady, ReasonCode: "file_vault_uninitialized"},
			nil,
		)
		return app
	}

	validTok := makeDoctorTestToken(t, fixedNow.Add(30*time.Minute), fixedNow.Add(2*time.Hour))

	t.Run("offline makes zero HTTP requests", func(t *testing.T) {
		var requestCount atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			requestCount.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		_, sinkFile := setupEnv(t, validTok)
		code, stdout, stderr := runDoctorApp(newOnlineApp(srv.Client()), "--url", srv.URL, "--token-file", sinkFile, "doctor", "security", "--strict", "--json")
		assert.Equal(t, exitCodeOK, code)
		assert.Empty(t, stderr)
		assert.Equal(t, int32(0), requestCount.Load(), "offline mode must make zero HTTP requests")

		var report doctorSecurityReport
		require.NoError(t, json.Unmarshal([]byte(stdout), &report))
		assert.Equal(t, doctorStatusSkipped, findDoctorCheck(t, report, "online.whoami").Status)
		assert.Equal(t, doctorStatusSkipped, findDoctorCheck(t, report, "online.policy_scope").Status)
	})

	t.Run("online makes exactly one whoami request and reports #87 agent_access restrictions", func(t *testing.T) {
		var requestCount atomic.Int32
		exp := fixedNow.Add(30 * time.Minute)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requestCount.Add(1)
			assert.Equal(t, http.MethodGet, r.Method)
			assert.Equal(t, "/v1/auth/whoami", r.URL.Path)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(client.WhoAmIResponse{
				IdentityID:   "id-agent-1",
				IdentityName: "agent-metadata",
				AuthType:     client.AuthTypeUniversal,
				AuthMethod:   "token",
				IsAdmin:      false,
				AgentAccess:  client.AgentAccessMetadata,
				NetworkScope: client.NetworkScopePrivateOnly,
				Listener:     client.ListenerWorkload,
				ExpiresAt:    &exp,
				Policies: []client.PolicyRule{
					{
						Effect:       client.PolicyEffectAllow,
						Projects:     []string{"app"},
						Environments: []string{"prod"},
						Paths:        []string{"/config"},
						Actions:      []string{client.ActionList},
					},
					{
						// Deny wildcards must NOT trigger broad_wildcard_grants warning.
						Effect:       client.PolicyEffectDeny,
						Projects:     []string{"*"},
						Environments: []string{"*"},
						Paths:        []string{"/**"},
						Actions:      []string{client.ActionAll},
					},
				},
			})
		}))
		defer srv.Close()

		_, sinkFile := setupEnv(t, validTok)
		code, stdout, stderr := runDoctorApp(
			newOnlineApp(srv.Client()),
			"--url", srv.URL,
			"--token-file", sinkFile,
			"doctor", "security", "--online", "--strict", "--expected-listener", "workload", "--json",
		)
		assert.Equal(t, exitCodeOK, code)
		assert.Empty(t, stderr)
		assert.Equal(t, int32(1), requestCount.Load())

		var report doctorSecurityReport
		require.NoError(t, json.Unmarshal([]byte(stdout), &report))
		assert.Equal(t, doctorStatusPass, report.Overall)

		whoami := findDoctorCheck(t, report, "online.whoami")
		assert.Equal(t, doctorStatusPass, whoami.Status)
		assert.Equal(t, "metadata", whoami.Details["agent_access"])
		assert.Equal(t, true, whoami.Details["agent_restricted"])

		policyScope := findDoctorCheck(t, report, "online.policy_scope")
		assert.Equal(t, doctorStatusPass, policyScope.Status)
		assert.Equal(t, "policy_scope_agent_restricted", policyScope.ReasonCode)
		assert.Equal(t, "metadata", policyScope.Details["agent_access"])
	})

	t.Run("online flags wrong listener, admin scope, broad wildcards, and public writes", func(t *testing.T) {
		var requestCount atomic.Int32
		exp := fixedNow.Add(30 * time.Minute)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			requestCount.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(client.WhoAmIResponse{
				IdentityID:   "id-broad",
				IdentityName: "overprivileged",
				AuthType:     client.AuthTypeAdmin,
				IsAdmin:      true,
				NetworkScope: client.NetworkScopeAny,
				Listener:     client.ListenerWorkload,
				ExpiresAt:    &exp,
				Policies: []client.PolicyRule{
					{
						Effect:       client.PolicyEffectAllow,
						Projects:     []string{"*"},
						Environments: []string{"prod"},
						Paths:        []string{"/**"},
						Actions:      []string{client.ActionWrite, client.ActionAll},
					},
				},
			})
		}))
		defer srv.Close()

		_, sinkFile := setupEnv(t, validTok)
		codeNormal, stdout, _ := runDoctorApp(
			newOnlineApp(srv.Client()),
			"--url", srv.URL,
			"--token-file", sinkFile,
			"doctor", "security", "--online", "--expected-listener", "admin", "--json",
		)
		assert.Equal(t, exitCodeOK, codeNormal, "warnings alone exit 0 in normal mode")
		assert.Equal(t, int32(1), requestCount.Load())

		var report doctorSecurityReport
		require.NoError(t, json.Unmarshal([]byte(stdout), &report))
		assert.Equal(t, doctorStatusWarn, report.Overall)

		whoami := findDoctorCheck(t, report, "online.whoami")
		assert.Equal(t, doctorStatusWarn, whoami.Status)
		assert.Equal(t, "unexpected_listener", whoami.ReasonCode)

		policyScope := findDoctorCheck(t, report, "online.policy_scope")
		assert.Equal(t, doctorStatusWarn, policyScope.Status)
		assert.Equal(t, "policy_scope_broad", policyScope.ReasonCode)
		assert.ElementsMatch(t, []any{"admin_scope", "broad_wildcard_grants", "public_write_scope"}, policyScope.Details["findings"])

		// Same fixture with --strict exits 1.
		codeStrict, _, _ := runDoctorApp(
			newOnlineApp(srv.Client()),
			"--url", srv.URL,
			"--token-file", sinkFile,
			"doctor", "security", "--online", "--strict", "--expected-listener", "admin", "--json",
		)
		assert.Equal(t, exitCodeFailure, codeStrict)
	})

	t.Run("online incomplete: no session, unauthorized, redirect blocked, 500 no retry", func(t *testing.T) {
		// 1. No session -> 0 requests, exit 1.
		var count atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			count.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer srv.Close()

		setupEnv(t, "")
		code, stdout, _ := runDoctorApp(newOnlineApp(srv.Client()), "--url", srv.URL, "doctor", "security", "--online", "--json")
		assert.Equal(t, exitCodeFailure, code)
		assert.Equal(t, int32(0), count.Load())
		var report doctorSecurityReport
		require.NoError(t, json.Unmarshal([]byte(stdout), &report))
		assert.Equal(t, "online_incomplete_no_session", findDoctorCheck(t, report, "online.whoami").ReasonCode)
		assert.Equal(t, true, findDoctorCheck(t, report, "online.whoami").Details["incomplete"])
		assert.Equal(t, doctorStatusSkipped, findDoctorCheck(t, report, "online.policy_scope").Status)

		// 2. Unauthorized -> 1 request (no login fallback), exit 1.
		_, sinkFile := setupEnv(t, validTok)
		code, stdout, _ = runDoctorApp(newOnlineApp(srv.Client()), "--url", srv.URL, "--token-file", sinkFile, "doctor", "security", "--online", "--json")
		assert.Equal(t, exitCodeFailure, code)
		assert.Equal(t, int32(1), count.Load())
		require.NoError(t, json.Unmarshal([]byte(stdout), &report))
		assert.Equal(t, "online_incomplete_unauthorized", findDoctorCheck(t, report, "online.whoami").ReasonCode)

		// 3. Redirect blocked -> target never hit, at most 1 request, exit 1.
		var redirectCount, targetCount atomic.Int32
		targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			targetCount.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer targetSrv.Close()
		redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			redirectCount.Add(1)
			http.Redirect(w, r, targetSrv.URL+"/v1/auth/whoami", http.StatusFound)
		}))
		defer redirectSrv.Close()

		code, stdout, _ = runDoctorApp(newOnlineApp(redirectSrv.Client()), "--url", redirectSrv.URL, "--token-file", sinkFile, "doctor", "security", "--online", "--json")
		assert.Equal(t, exitCodeFailure, code)
		assert.Equal(t, int32(1), redirectCount.Load())
		assert.Equal(t, int32(0), targetCount.Load(), "redirects must never be followed")
		require.NoError(t, json.Unmarshal([]byte(stdout), &report))
		assert.Equal(t, "online_incomplete_redirect_blocked", findDoctorCheck(t, report, "online.whoami").ReasonCode)

		// 4. HTTP 500 -> strictly 1 attempt (no retry), exit 1.
		var errCount atomic.Int32
		errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			errCount.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer errSrv.Close()

		code, stdout, _ = runDoctorApp(newOnlineApp(errSrv.Client()), "--url", errSrv.URL, "--token-file", sinkFile, "doctor", "security", "--online", "--json")
		assert.Equal(t, exitCodeFailure, code)
		assert.Equal(t, int32(1), errCount.Load(), "doctor online must make at most one request without retries")
		require.NoError(t, json.Unmarshal([]byte(stdout), &report))
		assert.Equal(t, "online_incomplete_api_error", findDoctorCheck(t, report, "online.whoami").ReasonCode)

		// 5. Expired local token -> 0 requests (no refresh!), exit 1.
		var expiredCount atomic.Int32
		expiredSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			expiredCount.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer expiredSrv.Close()
		expiredTok := makeDoctorTestToken(t, fixedNow.Add(-time.Minute), fixedNow.Add(time.Hour))
		_, expiredSink := setupEnv(t, expiredTok)
		code, stdout, _ = runDoctorApp(newOnlineApp(expiredSrv.Client()), "--url", expiredSrv.URL, "--token-file", expiredSink, "doctor", "security", "--online", "--json")
		assert.Equal(t, exitCodeFailure, code)
		assert.Equal(t, int32(0), expiredCount.Load(), "expired token must not trigger network refresh or whoami")
		require.NoError(t, json.Unmarshal([]byte(stdout), &report))
		assert.Equal(t, "online_incomplete_session_expired", findDoctorCheck(t, report, "online.whoami").ReasonCode)

		// 6. Request timeout -> 1 request, sanitized online_incomplete_timeout, exit 1.
		var timeoutCount atomic.Int32
		slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			timeoutCount.Add(1)
			select {
			case <-time.After(500 * time.Millisecond):
				w.WriteHeader(http.StatusOK)
			case <-r.Context().Done():
			}
		}))
		defer slowSrv.Close()
		shortClient := &http.Client{
			Transport: slowSrv.Client().Transport,
			Timeout:   40 * time.Millisecond,
		}
		code, stdout, _ = runDoctorApp(newOnlineApp(shortClient), "--url", slowSrv.URL, "--token-file", sinkFile, "doctor", "security", "--online", "--json")
		assert.Equal(t, exitCodeFailure, code)
		assert.Equal(t, int32(1), timeoutCount.Load())
		require.NoError(t, json.Unmarshal([]byte(stdout), &report))
		assert.Equal(t, "online_incomplete_timeout", findDoctorCheck(t, report, "online.whoami").ReasonCode)

		// 7. Locked backend -> offline unknown (never pass), online incomplete with 0 HTTP requests.
		xdgLocked := t.TempDir()
		setPrivateTestPathACL(t, xdgLocked, true)
		t.Setenv("XDG_CONFIG_HOME", xdgLocked)
		lockedCfgDir := filepath.Join(xdgLocked, "boveda")
		require.NoError(t, os.MkdirAll(lockedCfgDir, 0o700))
		setPrivateTestPathACL(t, lockedCfgDir, true)
		lockedProfiles := filepath.Join(lockedCfgDir, "profiles.json")
		require.NoError(t, os.WriteFile(lockedProfiles, fmt.Appendf(nil,
			`{"default_profile":"locked","profiles":{"locked":{"name":"locked","url":%q,"token_backend":"file","session_only":true}}}`,
			expiredSrv.URL,
		), 0o600))
		setPrivateTestPathACL(t, lockedProfiles, false)

		lockedApp := newOnlineApp(expiredSrv.Client())
		lockedApp.credManager = newDoctorReadyManager(
			t,
			credstore.ModeFile,
			credstore.BackendProbe{Name: credstore.BackendKeychain, State: credstore.ProbeStateUnavailable, ReasonCode: "keychain_unavailable"},
			credstore.BackendProbe{Name: credstore.BackendFile, State: credstore.ProbeStateLocked, ReasonCode: "file_vault_locked"},
			nil,
		)
		code, stdout, _ = runDoctorApp(lockedApp, "doctor", "security", "--online", "--json")
		assert.Equal(t, exitCodeFailure, code)
		assert.Equal(t, int32(0), expiredCount.Load())
		require.NoError(t, json.Unmarshal([]byte(stdout), &report))
		assert.Equal(t, doctorStatusUnknown, findDoctorCheck(t, report, "storage.vault_backend").Status)
		assert.Equal(t, "vault_backend_locked", findDoctorCheck(t, report, "storage.vault_backend").ReasonCode)
		assert.Equal(t, "online_incomplete_backend_locked", findDoctorCheck(t, report, "online.whoami").ReasonCode)
	})
}

func TestDoctorSecurityUsageErrors(t *testing.T) {
	clearBovedaTestEnv(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	cases := []struct {
		name string
		args []string
	}{
		{name: "invalid expected-listener", args: []string{"doctor", "security", "--online", "--expected-listener", "bogus"}},
		{name: "expected-listener without online", args: []string{"doctor", "security", "--expected-listener", "workload"}},
		{name: "empty broker-group", args: []string{"doctor", "security", "--broker-group", ""}},
		{name: "empty receipt", args: []string{"doctor", "security", "--receipt", ""}},
		{name: "empty agent-config", args: []string{"doctor", "security", "--agent-config", ""}},
		{name: "unexpected positional arg", args: []string{"doctor", "security", "extra"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			app := newCLIApp(strings.NewReader(""), nil, nil)
			code, _, _ := runDoctorApp(app, tc.args...)
			assert.Equal(t, exitCodeUsage, code)
		})
	}
}

func TestDoctorSecuritySentinelRedactionAcrossStreamsAndErrorPaths(t *testing.T) {
	clearBovedaTestEnv(t)
	fixedNow := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	const (
		sentinelToken         = "bvd_tok_SENTINEL_RAW_TOKEN_9911"
		sentinelClientSecret  = "bvd_sec_SENTINEL_CLIENT_SECRET_8822"
		sentinelPassphrase    = "SENTINEL_VAULT_PASSPHRASE_7733"
		sentinelURLPassword   = "SENTINEL_URL_PASSWORD_6644"
		sentinelPolicyProject = "SENTINEL_POLICY_PROJECT_5555"
		sentinelPolicyPath    = "/SENTINEL_SECRET_SUBTREE_4466/db"
		sentinelIdentityName  = "SENTINEL_IDENTITY_NAME_3377"
		sentinelPathSegment   = "SENTINEL_FS_DIR_2288"
		sentinelBackendErr    = "SENTINEL_RAW_BACKEND_ERR_1199"
		sentinelFlagInput     = "SENTINEL_FLAG_INPUT_0011"
	)

	sentinels := []string{
		sentinelToken,
		sentinelClientSecret,
		sentinelPassphrase,
		sentinelURLPassword,
		sentinelPolicyProject,
		sentinelPolicyPath,
		sentinelIdentityName,
		sentinelPathSegment,
		sentinelBackendErr,
		sentinelFlagInput,
	}

	xdgBase := filepath.Join(t.TempDir(), sentinelPathSegment)
	configDir := filepath.Join(xdgBase, "boveda")
	require.NoError(t, os.MkdirAll(configDir, 0o700))
	t.Setenv("XDG_CONFIG_HOME", xdgBase)
	t.Setenv(envBovedaClientSecret, sentinelClientSecret)
	t.Setenv(envBovedaVaultPassphrase, sentinelPassphrase)

	profileJSON := fmt.Sprintf(
		`{"default_profile":"s","profiles":{"s":{"name":"s","url":"https://alice:%s@boveda.example.com","client_id":"cid","client_secret":"%s","token":"%s"}}}`,
		sentinelURLPassword,
		sentinelClientSecret,
		sentinelToken,
	)
	require.NoError(t, os.WriteFile(filepath.Join(configDir, "profiles.json"), []byte(profileJSON), 0o644))

	exp := fixedNow.Add(30 * time.Minute)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(client.WhoAmIResponse{
			IdentityID:   "id-" + sentinelIdentityName,
			IdentityName: sentinelIdentityName,
			AuthType:     client.AuthTypeAdmin,
			IsAdmin:      true,
			NetworkScope: client.NetworkScopeAny,
			Listener:     client.ListenerWorkload,
			ExpiresAt:    &exp,
			Policies: []client.PolicyRule{
				{
					Effect:       client.PolicyEffectAllow,
					Projects:     []string{sentinelPolicyProject, "*"},
					Environments: []string{"prod"},
					Paths:        []string{sentinelPolicyPath, "/**"},
					Actions:      []string{client.ActionAll},
				},
			},
		})
	}))
	defer srv.Close()

	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = fmt.Fprintf(w, `{"error":"%s","code":"unauthorized"}`, sentinelBackendErr)
	}))
	defer errSrv.Close()

	makeApp := func(httpClient *http.Client) *cliApp {
		app := newCLIApp(strings.NewReader(""), nil, nil)
		app.httpClient = httpClient
		app.nowFunc = func() time.Time { return fixedNow }
		app.credManager = newDoctorReadyManager(
			t,
			credstore.ModeAuto,
			credstore.BackendProbe{Name: credstore.BackendKeychain, State: credstore.ProbeStateLocked, ReasonCode: "keychain_locked"},
			credstore.BackendProbe{Name: credstore.BackendFile, State: credstore.ProbeStateLocked, ReasonCode: "file_vault_locked"},
			nil,
		)
		return app
	}

	invocations := []struct {
		name   string
		client *http.Client
		args   []string
	}{
		{name: "offline json", args: []string{"--token", sentinelToken, "doctor", "security", "--json"}},
		{name: "offline text", args: []string{"--token", sentinelToken, "doctor", "security"}},
		{name: "online whoami json", client: srv.Client(), args: []string{"--url", srv.URL, "--token", sentinelToken, "doctor", "security", "--online", "--json"}},
		{name: "online whoami text", client: srv.Client(), args: []string{"--url", srv.URL, "--token", sentinelToken, "doctor", "security", "--online"}},
		{name: "online 401 error json", client: errSrv.Client(), args: []string{"--url", errSrv.URL, "--token", sentinelToken, "doctor", "security", "--online", "--json"}},
		{name: "usage error json", args: []string{"--token", sentinelToken, "doctor", "security", "--online", "--expected-listener", sentinelFlagInput, "--json"}},
		{name: "usage error text", args: []string{"--token", sentinelToken, "doctor", "security", "--online", "--expected-listener", sentinelFlagInput}},
	}

	for _, inv := range invocations {
		t.Run(inv.name, func(t *testing.T) {
			_, stdout, stderr := runDoctorApp(makeApp(inv.client), inv.args...)
			combined := stdout + "\n" + stderr
			for _, sentinel := range sentinels {
				assert.NotContains(t, combined, sentinel, "sentinel %q leaked in %s", sentinel, inv.name)
			}
		})
	}
}

func TestDoctorSecurityACLValidatorsCrossPlatform(t *testing.T) {
	buildPOSIXACL := func(entries ...posixACLEntry) []byte {
		buf := make([]byte, 4+len(entries)*8)
		binary.LittleEndian.PutUint32(buf[:4], posixACLXattrVersion2)
		for idx, entry := range entries {
			off := 4 + idx*8
			binary.LittleEndian.PutUint16(buf[off:off+2], entry.Tag)
			binary.LittleEndian.PutUint16(buf[off+2:off+4], entry.Perm)
			binary.LittleEndian.PutUint32(buf[off+4:off+8], entry.ID)
		}
		return buf
	}

	t.Run("linux posix ACL parser", func(t *testing.T) {
		ownerUID := uint32(1000)
		brokerGID := uint32(2000)

		// Owner-only ACL passes.
		clean := buildPOSIXACL(
			posixACLEntry{Tag: posixACLTagUserObj, Perm: 0x06, ID: ^uint32(0)},
			posixACLEntry{Tag: posixACLTagGroupObj, Perm: 0x00, ID: ^uint32(0)},
			posixACLEntry{Tag: posixACLTagOther, Perm: 0x00, ID: ^uint32(0)},
		)
		status, _ := validateLinuxPOSIXACL(clean, binary.LittleEndian, ownerUID, nil, false)
		assert.Equal(t, doctorStatusPass, status)

		// Extra named user fails.
		extraUser := buildPOSIXACL(
			posixACLEntry{Tag: posixACLTagUserObj, Perm: 0x06, ID: ^uint32(0)},
			posixACLEntry{Tag: posixACLTagUser, Perm: 0x04, ID: 1001},
			posixACLEntry{Tag: posixACLTagMask, Perm: 0x04, ID: ^uint32(0)},
			posixACLEntry{Tag: posixACLTagOther, Perm: 0x00, ID: ^uint32(0)},
		)
		status, code := validateLinuxPOSIXACL(extraUser, binary.LittleEndian, ownerUID, nil, false)
		assert.Equal(t, doctorStatusFail, status)
		assert.Equal(t, "unsafe_acl", code)

		// Expected broker group read-only passes; write fails; wrong group fails.
		brokerRO := buildPOSIXACL(
			posixACLEntry{Tag: posixACLTagUserObj, Perm: 0x06, ID: ^uint32(0)},
			posixACLEntry{Tag: posixACLTagGroup, Perm: 0x04, ID: brokerGID},
			posixACLEntry{Tag: posixACLTagMask, Perm: 0x04, ID: ^uint32(0)},
			posixACLEntry{Tag: posixACLTagOther, Perm: 0x00, ID: ^uint32(0)},
		)
		status, _ = validateLinuxPOSIXACL(brokerRO, binary.LittleEndian, ownerUID, &brokerGID, false)
		assert.Equal(t, doctorStatusPass, status)

		wrongGID := uint32(2001)
		status, _ = validateLinuxPOSIXACL(brokerRO, binary.LittleEndian, ownerUID, &wrongGID, false)
		assert.Equal(t, doctorStatusFail, status)

		brokerRW := buildPOSIXACL(
			posixACLEntry{Tag: posixACLTagUserObj, Perm: 0x06, ID: ^uint32(0)},
			posixACLEntry{Tag: posixACLTagGroup, Perm: 0x06, ID: brokerGID},
			posixACLEntry{Tag: posixACLTagMask, Perm: 0x06, ID: ^uint32(0)},
			posixACLEntry{Tag: posixACLTagOther, Perm: 0x00, ID: ^uint32(0)},
		)
		status, _ = validateLinuxPOSIXACL(brokerRW, binary.LittleEndian, ownerUID, &brokerGID, false)
		assert.Equal(t, doctorStatusFail, status)

		// Malformed xattr reports unknown (never pass).
		status, code = validateLinuxPOSIXACL([]byte{1, 2}, binary.LittleEndian, ownerUID, nil, false)
		assert.Equal(t, doctorStatusUnknown, status)
		assert.Equal(t, "acl_inspection_unavailable", code)
	})

	t.Run("darwin ls -led ACL parser", func(t *testing.T) {
		noACL := "-rw-------  1 alice  staff  0 May  1 12:00 /tmp/f\n"
		status, _ := validateDarwinLSOutput(noACL, []string{"alice"}, nil, false)
		assert.Equal(t, doctorStatusPass, status)

		unsafeACL := "-rw-------+ 1 alice  staff  0 May  1 12:00 /tmp/f\n 0: group:everyone allow read\n"
		status, code := validateDarwinLSOutput(unsafeACL, []string{"alice"}, nil, false)
		assert.Equal(t, doctorStatusFail, status)
		assert.Equal(t, "unsafe_acl", code)

		brokerRO := "-rw-r-----+ 1 root  boveda-readers  0 May  1 12:00 /var/run/boveda/token\n 0: group:boveda-readers allow read\n"
		status, _ = validateDarwinLSOutput(brokerRO, []string{"root"}, []string{"boveda-readers"}, false)
		assert.Equal(t, doctorStatusPass, status)

		brokerWrite := "-rw-r-----+ 1 root  boveda-readers  0 May  1 12:00 /var/run/boveda/token\n 0: group:boveda-readers allow read,write\n"
		status, _ = validateDarwinLSOutput(brokerWrite, []string{"root"}, []string{"boveda-readers"}, false)
		assert.Equal(t, doctorStatusFail, status)

		malformed := "-rw-------+ 1 alice staff 0 May 1 12:00 /tmp/f\n garbage line\n"
		status, code = validateDarwinLSOutput(malformed, []string{"alice"}, nil, false)
		assert.Equal(t, doctorStatusUnknown, status)
		assert.Equal(t, "acl_inspection_unavailable", code)
	})
}

func TestDoctorSecurityReviewRegressions(t *testing.T) {
	clearBovedaTestEnv(t)
	fixedNow := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	binFile := filepath.Join(t.TempDir(), "boveda-bin")
	require.NoError(t, os.WriteFile(binFile, []byte("boveda-release-binary"), 0o755))

	newTestApp := func(httpClient *http.Client, manager *credstore.Manager) *cliApp {
		app := newCLIApp(strings.NewReader(""), nil, nil)
		app.httpClient = httpClient
		app.nowFunc = func() time.Time { return fixedNow }
		app.executablePathFunc = func() (string, error) { return binFile, nil }
		app.inspectSinkFSFunc = func(path string) (broker.SinkFilesystemInfo, error) {
			return broker.SinkFilesystemInfo{Path: path, Filesystem: "tmpfs", StorageClass: broker.SinkStorageVolatile, Volatile: true}, nil
		}
		if manager != nil {
			app.credManager = manager
		} else {
			app.credManager = newDoctorReadyManager(
				t,
				credstore.ModeAuto,
				credstore.BackendProbe{Name: credstore.BackendKeychain, State: credstore.ProbeStateReady, ReasonCode: "keychain_ready"},
				credstore.BackendProbe{Name: credstore.BackendFile, State: credstore.ProbeStateReady, ReasonCode: "file_vault_uninitialized"},
				nil,
			)
		}
		return app
	}

	t.Run("explicit --token-file takes precedence over BOVEDA_TOKEN for offline expiry", func(t *testing.T) {
		xdg := t.TempDir()
		setPrivateTestPathACL(t, xdg, true)
		t.Setenv("XDG_CONFIG_HOME", xdg)
		t.Setenv(envBovedaToken, makeDoctorTestToken(t, fixedNow.Add(30*time.Minute), fixedNow.Add(2*time.Hour)))

		sinkDir := filepath.Join(t.TempDir(), "sink")
		require.NoError(t, os.MkdirAll(sinkDir, 0o700))
		setPrivateTestPathACL(t, sinkDir, true)
		expiredSink := filepath.Join(sinkDir, "token")
		require.NoError(t, os.WriteFile(expiredSink, []byte(makeDoctorTestToken(t, fixedNow.Add(-time.Minute), fixedNow.Add(time.Hour))), 0o600))
		setPrivateTestPathACL(t, expiredSink, false)

		code, stdout, stderr := runDoctorApp(newTestApp(nil, nil), "--token-file", expiredSink, "doctor", "security", "--json")
		assert.Equal(t, exitCodeFailure, code)
		assert.Empty(t, stderr)
		var report doctorSecurityReport
		require.NoError(t, json.Unmarshal([]byte(stdout), &report))
		expCheck := findDoctorCheck(t, report, "auth.session_expiry")
		assert.Equal(t, doctorStatusFail, expCheck.Status)
		assert.Equal(t, "session_expired", expCheck.ReasonCode)
		assert.Equal(t, "token_file", expCheck.Details["source"])
	})

	t.Run("cached profile session is never sent to overridden endpoint", func(t *testing.T) {
		var stagingHits atomic.Int32
		stagingSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			stagingHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer stagingSrv.Close()

		xdg := t.TempDir()
		setPrivateTestPathACL(t, xdg, true)
		t.Setenv("XDG_CONFIG_HOME", xdg)
		configDir := filepath.Join(xdg, "boveda")
		require.NoError(t, os.MkdirAll(configDir, 0o700))
		setPrivateTestPathACL(t, configDir, true)

		const prodURL = "https://prod.boveda.example.com"
		const clientID = "cid-prod"
		const clientSecret = "bvd_sec_prod_secret"
		prodToken := makeDoctorTestToken(t, fixedNow.Add(30*time.Minute), fixedNow.Add(2*time.Hour))

		profiles := profileStore{
			DefaultProfile: "prod",
			VaultBackend:   "file",
			Profiles: map[string]clientProfile{
				"prod": {
					Name:                "prod",
					URL:                 prodURL,
					ClientID:            clientID,
					ClientSecretBackend: string(credstore.BackendFile),
				},
			},
		}
		profilesRaw, err := json.Marshal(profiles)
		require.NoError(t, err)
		profilesPath := filepath.Join(configDir, "profiles.json")
		require.NoError(t, os.WriteFile(profilesPath, profilesRaw, 0o600))
		setPrivateTestPathACL(t, profilesPath, false)

		cacheStore := emptyTokenCacheStore()
		cacheStore.Entries[tokenCacheKey(prodURL, "prod", clientID, clientSecret)] = cachedTokenEntry{
			AccessToken:  prodToken,
			ExpiresAt:    fixedNow.Add(30 * time.Minute),
			MaxExpiresAt: fixedNow.Add(2 * time.Hour),
			Profile:      "prod",
			UpdatedAt:    fixedNow,
		}
		cacheRaw, err := json.Marshal(cacheStore)
		require.NoError(t, err)
		cachePath := filepath.Join(configDir, tokenCacheFilename)
		require.NoError(t, os.WriteFile(cachePath, cacheRaw, 0o600))
		setPrivateTestPathACL(t, cachePath, false)

		manager := newDoctorReadyManager(
			t,
			credstore.ModeFile,
			credstore.BackendProbe{Name: credstore.BackendKeychain, State: credstore.ProbeStateUnavailable, ReasonCode: "keychain_unavailable"},
			credstore.BackendProbe{Name: credstore.BackendFile, State: credstore.ProbeStateReady, ReasonCode: "file_vault_keyfile_configured"},
			map[string]string{
				credstore.ProfileClientSecretAccount("prod"): clientSecret,
			},
		)

		code, stdout, _ := runDoctorApp(newTestApp(stagingSrv.Client(), manager), "--url", stagingSrv.URL, "doctor", "security", "--online", "--json")
		assert.Equal(t, exitCodeFailure, code)
		assert.Equal(t, int32(0), stagingHits.Load(), "production cached token must never be sent to overridden staging endpoint")
		var report doctorSecurityReport
		require.NoError(t, json.Unmarshal([]byte(stdout), &report))
		assert.Equal(t, "online_incomplete_no_session", findDoctorCheck(t, report, "online.whoami").ReasonCode)
	})

	t.Run("empty HTTP 200 and unrecognized remote enum values fail closed and never echo untrusted strings", func(t *testing.T) {
		const untrustedPathSentinel = "/home/operator/private/SENTINEL_REMOTE_ENUM_PATH"
		validTok := makeDoctorTestToken(t, fixedNow.Add(30*time.Minute), fixedNow.Add(2*time.Hour))

		cases := []struct {
			name string
			body string
		}{
			{name: "empty body", body: ""},
			{name: "empty json object", body: "{}"},
			{name: "untrusted listener path", body: fmt.Sprintf(`{"identity_id":"id-1","auth_type":"universal","network_scope":"private_only","listener":%q}`, untrustedPathSentinel)},
			{name: "untrusted auth_type", body: fmt.Sprintf(`{"identity_id":"id-1","auth_type":%q,"network_scope":"private_only","listener":"workload"}`, untrustedPathSentinel)},
			{name: "untrusted agent_access", body: fmt.Sprintf(`{"identity_id":"id-1","auth_type":"universal","network_scope":"private_only","listener":"workload","agent_access":%q}`, untrustedPathSentinel)},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(tc.body))
				}))
				defer srv.Close()

				xdg := t.TempDir()
				setPrivateTestPathACL(t, xdg, true)
				t.Setenv("XDG_CONFIG_HOME", xdg)
				sinkDir := filepath.Join(t.TempDir(), "sink")
				require.NoError(t, os.MkdirAll(sinkDir, 0o700))
				setPrivateTestPathACL(t, sinkDir, true)
				sinkFile := filepath.Join(sinkDir, "token")
				require.NoError(t, os.WriteFile(sinkFile, []byte(validTok), 0o600))
				setPrivateTestPathACL(t, sinkFile, false)

				code, stdout, stderr := runDoctorApp(newTestApp(srv.Client(), nil), "--url", srv.URL, "--token-file", sinkFile, "doctor", "security", "--online", "--json")
				assert.Equal(t, exitCodeFailure, code)
				assert.Empty(t, stderr)
				assert.NotContains(t, stdout+stderr, untrustedPathSentinel)

				var report doctorSecurityReport
				require.NoError(t, json.Unmarshal([]byte(stdout), &report))
				whoami := findDoctorCheck(t, report, "online.whoami")
				assert.Equal(t, doctorStatusUnknown, whoami.Status)
				assert.Equal(t, "online_incomplete_invalid_response", whoami.ReasonCode)
				assert.Equal(t, true, whoami.Details["incomplete"])
				assert.Equal(t, doctorStatusSkipped, findDoctorCheck(t, report, "online.policy_scope").Status)
			})
		}
	})
}
