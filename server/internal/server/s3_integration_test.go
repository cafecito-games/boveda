// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build integration

package server_test

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	client "github.com/cafecito-games/boveda/sdk/go"
	"github.com/cafecito-games/boveda/server/internal/broker"
	"github.com/cafecito-games/boveda/server/internal/config"
	"github.com/cafecito-games/boveda/server/internal/crypto"
	"github.com/cafecito-games/boveda/server/internal/model"
	"github.com/cafecito-games/boveda/server/internal/server"
	"github.com/cafecito-games/boveda/server/internal/storage"
	"github.com/cafecito-games/boveda/server/internal/testutil"
	"github.com/cafecito-games/boveda/server/internal/vault"
)

const integrationBootstrapToken = "bvd_adm_integration_bootstrap_token"

var localStackEnv *testutil.LocalStackEnv

func TestMain(m *testing.M) {
	var err error
	localStackEnv, err = testutil.StartSharedLocalStack()
	if err != nil {
		fmt.Fprintf(os.Stderr, "start localstack for vault/server integration tests: %v\n", err)
		os.Exit(1)
	}
	code := m.Run()
	testutil.StopSharedLocalStack()
	os.Exit(code)
}

func generateTestKEKHex(t *testing.T) string {
	t.Helper()
	key, err := crypto.GenerateKey()
	require.NoError(t, err)
	return hex.EncodeToString(key)
}

func newLocalStackConfig(bucket, prefix, kekHex string) config.Config {
	return config.Config{
		Server: config.ServerConfig{
			WorkloadListen:      "127.0.0.1:8443",
			AdminListen:         "127.0.0.1:8444",
			PublicURL:           "https://boveda.integration.test",
			RateLimitPerMin:     600,
			MaxBodyBytes:        4 << 20,
			DefaultVersionLimit: 5,
			ShutdownTimeout:     5 * time.Second,
		},
		Storage: config.StorageConfig{
			Driver:    "s3",
			Endpoint:  localStackEnv.Endpoint,
			Region:    localStackEnv.Region,
			Bucket:    bucket,
			Prefix:    prefix,
			AccessKey: localStackEnv.AccessKey,
			SecretKey: localStackEnv.SecretKey,
			KEK:       kekHex,
			KEKID:     "kek-v1",
		},
		Auth: config.AuthConfig{
			BootstrapAdminToken: integrationBootstrapToken,
			DefaultTokenTTL:     15 * time.Minute,
			DefaultMaxTTL:       2 * time.Hour,
		},
		Audit: config.AuditConfig{
			RingSize:       500,
			FlushInterval:  time.Hour,
			FlushBatchSize: 500,
		},
	}
}

func openLocalStackVault(t *testing.T, cfg config.Config) (*vault.Vault, *vault.Caller) {
	t.Helper()
	ctx := context.Background()

	vaultEngine, err := vault.Open(ctx, vault.Options{
		Config:  cfg,
		Version: "integration-test",
	})
	require.NoError(t, err)

	adminCaller, err := vaultEngine.AuthenticateBearer(ctx, cfg.Auth.BootstrapAdminToken, model.ListenerAdmin, "127.0.0.1")
	require.NoError(t, err)
	adminCaller.RequestID = "req-integration-admin"
	return vaultEngine, adminCaller
}

func TestLocalStackVaultDurabilityEncryptionAndAuditAcrossRestart(t *testing.T) {
	ctx := context.Background()
	bucket := localStackEnv.CreateTestBucket(t, "boveda-vault")
	kekHex := generateTestKEKHex(t)
	cfg := newLocalStackConfig(bucket, "prod-cluster", kekHex)

	firstVault, admin := openLocalStackVault(t, cfg)

	_, err := firstVault.CreateProject(ctx, admin, model.CreateProjectRequest{
		Slug:         "payments",
		DisplayName:  "Payments",
		Environments: []string{"prod", "dev"},
	})
	require.NoError(t, err)

	trailingValue := "  super-secret-db-password-v1   \n\n"
	updatedValue := "super-secret-db-password-v2\n"
	binaryPayload := []byte{0x00, 0x01, 0xff, 0xfe, 0x80, 0x20, '\n', 0x00}

	_, err = firstVault.PutSecret(ctx, admin, "payments", "prod", "db_password", model.PutSecretRequest{
		Path:          "/db",
		Value:         trailingValue,
		Notes:         "v1 initial",
		CreateFolders: true,
	})
	require.NoError(t, err)

	_, err = firstVault.PutSecret(ctx, admin, "payments", "prod", "db_password", model.PutSecretRequest{
		Path:  "/db",
		Value: updatedValue,
		Notes: "v2 rotated",
	})
	require.NoError(t, err)

	rolledBack, err := firstVault.RollbackSecret(ctx, admin, "payments", "prod", "db_password", model.RollbackSecretRequest{
		Path:          "/db",
		TargetVersion: 1,
		Notes:         "rollback to v1",
	})
	require.NoError(t, err)
	assert.Equal(t, 3, rolledBack.Version)

	_, err = firstVault.PutSecret(ctx, admin, "payments", "prod", "signing_key", model.PutSecretRequest{
		Path:          "/release-signing",
		Value:         base64.StdEncoding.EncodeToString(binaryPayload),
		Encoding:      "base64",
		ContentType:   "application/octet-stream",
		CreateFolders: true,
	})
	require.NoError(t, err)

	_, err = firstVault.CreateIdentity(ctx, admin, model.CreateIdentityRequest{
		ID:           "payments-svc",
		Name:         "payments-svc",
		AuthType:     model.AuthTypeUniversal,
		NetworkScope: model.NetworkScopeAny,
		Policies: []model.PolicyRule{
			{
				Effect:       model.PolicyEffectAllow,
				Projects:     []string{"payments"},
				Environments: []string{"prod"},
				Paths:        []string{"/db/**"},
				Actions:      []model.Action{model.ActionList, model.ActionRead},
			},
		},
	})
	require.NoError(t, err)

	secretResp, err := firstVault.CreateClientSecret(ctx, admin, "payments-svc", model.CreateClientSecretRequest{
		Description: "integration secret",
	})
	require.NoError(t, err)

	loginResp, err := firstVault.LoginUniversal(ctx, model.LoginUniversalRequest{
		ClientID:     "payments-svc",
		ClientSecret: secretResp.ClientSecret,
	}, model.ListenerWorkload, "198.51.100.10", "req-login-1")
	require.NoError(t, err)

	svcCaller, err := firstVault.AuthenticateBearer(ctx, loginResp.AccessToken, model.ListenerWorkload, "198.51.100.10")
	require.NoError(t, err)
	require.NoError(t, firstVault.RevokeCurrentToken(ctx, svcCaller))

	// Close flushes all pending audit events as zstd-compressed JSONL archives to LocalStack S3.
	require.NoError(t, firstVault.Close(ctx))

	// Inspect raw S3 objects directly to verify encryption envelopes, hashed secret keys, and zstd audit archives.
	rawStore, err := storage.NewS3Store(cfg.Storage)
	require.NoError(t, err)

	vaultObjects, err := rawStore.List(ctx, "vault/")
	require.NoError(t, err)

	objectKeys := make([]string, 0, len(vaultObjects))
	for _, object := range vaultObjects {
		objectKeys = append(objectKeys, object.Key)
		assert.NotContains(t, object.Key, "db_password", "secret names must be hashed in S3 keys")
		assert.NotContains(t, object.Key, "signing_key", "secret names must be hashed in S3 keys")

		rawBlob, getErr := rawStore.Get(ctx, object.Key)
		require.NoError(t, getErr)

		var envelope crypto.Envelope
		require.NoError(t, json.Unmarshal(rawBlob, &envelope), "object %q must be a JSON envelope", object.Key)
		assert.Equal(t, crypto.EnvelopeVersion, envelope.Version)
		assert.NotEmpty(t, envelope.KeyID)
		assert.NotEmpty(t, envelope.Nonce)
		assert.NotEmpty(t, envelope.Ciphertext)

		rawText := string(rawBlob)
		assert.NotContains(t, rawText, "super-secret-db-password")
		assert.NotContains(t, rawText, secretResp.ClientSecret)
		assert.NotContains(t, rawText, loginResp.AccessToken)
	}
	assert.Contains(t, objectKeys, model.KeyringObjectKey)
	assert.Contains(t, objectKeys, model.RevocationsObjectKey)
	assert.Contains(t, objectKeys, model.ProjectMetaObjectKey("payments"))
	assert.Contains(t, objectKeys, model.IdentityObjectKey("payments-svc"))
	assert.Contains(t, objectKeys, model.SecretObjectKey("payments", "prod", "/db", "db_password"))
	assert.Contains(t, objectKeys, model.SecretObjectKey("payments", "prod", "/release-signing", "signing_key"))

	auditObjects, err := rawStore.List(ctx, "audit/")
	require.NoError(t, err)
	require.NotEmpty(t, auditObjects, "closing vault must flush audit batches to S3")

	decoder, err := zstd.NewReader(nil)
	require.NoError(t, err)
	defer decoder.Close()
	for _, archive := range auditObjects {
		assert.True(t, strings.HasSuffix(archive.Key, ".jsonl.zst.enc"), "unexpected audit key %q", archive.Key)
		sealed, getErr := rawStore.Get(ctx, archive.Key)
		require.NoError(t, getErr)

		// A sealed archive is opaque in the bucket: it does not decode as a zstd
		// stream, and it exposes neither secret values nor the event metadata that
		// says who touched which path.
		_, decErr := decoder.DecodeAll(sealed, nil)
		require.Error(t, decErr, "archive %q must not be readable as plaintext zstd", archive.Key)

		rawText := string(sealed)
		assert.NotContains(t, rawText, "super-secret-db-password")
		assert.NotContains(t, rawText, secretResp.ClientSecret)
		assert.NotContains(t, rawText, loginResp.AccessToken)
		assert.NotContains(t, rawText, "payments-svc")
		assert.NotContains(t, rawText, "db_password")
		assert.NotContains(t, rawText, "secret.read")
	}

	// Cold-start a brand-new Vault against the same LocalStack S3 bucket and verify full hydration.
	restartedVault, restartedAdmin := openLocalStackVault(t, cfg)
	t.Cleanup(func() {
		assert.NoError(t, restartedVault.Close(context.Background()))
	})

	dbSecret, err := restartedVault.GetSecret(ctx, restartedAdmin, "payments", "prod", "/db", "db_password", "latest")
	require.NoError(t, err)
	assert.Equal(t, 3, dbSecret.Version)
	assert.Equal(t, trailingValue, dbSecret.Value)

	versions, err := restartedVault.ListSecretVersions(ctx, restartedAdmin, "payments", "prod", "/db", "db_password", false)
	require.NoError(t, err)
	require.Len(t, versions.Versions, 3)

	binSecret, err := restartedVault.GetSecret(ctx, restartedAdmin, "payments", "prod", "/release-signing", "signing_key", "latest")
	require.NoError(t, err)
	decodedBin, err := model.DecodeSecretBytes(binSecret.Value, binSecret.Encoding)
	require.NoError(t, err)
	assert.Equal(t, binaryPayload, decodedBin)

	// Revoked token must remain rejected after cold restart.
	_, err = restartedVault.AuthenticateBearer(ctx, loginResp.AccessToken, model.ListenerWorkload, "198.51.100.10")
	require.ErrorIs(t, err, model.ErrUnauthorized)

	// Querying audit events on the freshly restarted vault (empty in-memory ring) must load from S3 archives.
	archivedPage, err := restartedVault.QueryAudit(ctx, restartedAdmin, model.AuditFilter{
		Project: "payments",
		Limit:   50,
	})
	require.NoError(t, err)
	require.NotEmpty(t, archivedPage.Events)
	actions := make([]string, 0, len(archivedPage.Events))
	for _, event := range archivedPage.Events {
		actions = append(actions, event.Action)
	}
	assert.Contains(t, actions, "project.create")
	assert.Contains(t, actions, "secret.write")
	assert.Contains(t, actions, "secret.rollback")
}

func TestLocalStackVaultRekeyBackupAndRestore(t *testing.T) {
	ctx := context.Background()
	bucket := localStackEnv.CreateTestBucket(t, "boveda-dr")
	oldKEKHex := generateTestKEKHex(t)
	newKEKHex := generateTestKEKHex(t)

	sourceCfg := newLocalStackConfig(bucket, "primary", oldKEKHex)
	sourceVault, admin := openLocalStackVault(t, sourceCfg)

	_, err := sourceVault.CreateProject(ctx, admin, model.CreateProjectRequest{
		Slug:         "core",
		DisplayName:  "Core",
		Environments: []string{"prod"},
	})
	require.NoError(t, err)

	_, err = sourceVault.PutSecret(ctx, admin, "core", "prod", "api_key", model.PutSecretRequest{
		Path:          "/api",
		Value:         "sk_live_rekey_me",
		CreateFolders: true,
	})
	require.NoError(t, err)

	rekeyResp, err := sourceVault.Rekey(ctx, admin, model.RekeyRequest{
		NewKEK:    newKEKHex,
		NewKEKID:  "kek-v2",
		RewrapAll: true,
	})
	require.NoError(t, err)
	assert.Equal(t, "kek-v1", rekeyResp.PreviousKEKID)
	assert.Equal(t, "kek-v2", rekeyResp.ActiveKEKID)
	assert.GreaterOrEqual(t, rekeyResp.RewrappedCount, 2)

	backupBundle, err := sourceVault.ExportBackup(ctx, admin)
	require.NoError(t, err)
	require.NotEmpty(t, backupBundle)
	require.NoError(t, sourceVault.Close(ctx))

	// Old KEK must no longer open the rekeyed vault in LocalStack S3.
	_, err = vault.Open(ctx, vault.Options{Config: sourceCfg, Version: "integration-test"})
	require.Error(t, err)

	// New KEK opens the rekeyed vault and decrypts the secret cleanly.
	rotatedCfg := newLocalStackConfig(bucket, "primary", newKEKHex)
	rotatedCfg.Storage.KEKID = "kek-v2"
	reopenedVault, reopenedAdmin := openLocalStackVault(t, rotatedCfg)
	t.Cleanup(func() {
		assert.NoError(t, reopenedVault.Close(context.Background()))
	})
	gotSecret, err := reopenedVault.GetSecret(ctx, reopenedAdmin, "core", "prod", "/api", "api_key", "latest")
	require.NoError(t, err)
	assert.Equal(t, "sk_live_rekey_me", gotSecret.Value)

	// Restore backup into a separate prefix in LocalStack S3 that has a stale pre-existing secret.
	targetCfg := newLocalStackConfig(bucket, "restored", newKEKHex)
	targetCfg.Storage.KEKID = "kek-v2"
	targetVault, targetAdmin := openLocalStackVault(t, targetCfg)

	_, err = targetVault.CreateProject(ctx, targetAdmin, model.CreateProjectRequest{
		Slug:         "stale-project",
		Environments: []string{"dev"},
	})
	require.NoError(t, err)
	staleKey := model.ProjectMetaObjectKey("stale-project")

	require.NoError(t, targetVault.RestoreBackup(ctx, targetAdmin, backupBundle))
	require.NoError(t, targetVault.Close(ctx))

	// Confirm the stale object was deleted from LocalStack S3 during restore.
	targetStore, err := storage.NewS3Store(targetCfg.Storage)
	require.NoError(t, err)
	_, err = targetStore.Get(ctx, staleKey)
	require.ErrorIs(t, err, storage.ErrObjectNotFound)

	// Cold-start the restored prefix and verify the restored secret is intact.
	verifiedVault, verifiedAdmin := openLocalStackVault(t, targetCfg)
	t.Cleanup(func() {
		assert.NoError(t, verifiedVault.Close(context.Background()))
	})
	restoredSecret, err := verifiedVault.GetSecret(ctx, verifiedAdmin, "core", "prod", "/api", "api_key", "latest")
	require.NoError(t, err)
	assert.Equal(t, "sk_live_rekey_me", restoredSecret.Value)
}

func TestLocalStackFullStackSplitListenersBrokerAndClient(t *testing.T) {
	ctx := context.Background()
	bucket := localStackEnv.CreateTestBucket(t, "boveda-stack")
	kekHex := generateTestKEKHex(t)
	cfg := newLocalStackConfig(bucket, "fullstack", kekHex)

	vaultEngine, err := vault.Open(ctx, vault.Options{
		Config:  cfg,
		Version: "v1.0.0-integration",
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		assert.NoError(t, vaultEngine.Close(context.Background()))
	})

	discardLogger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv, err := server.New(vaultEngine, cfg, discardLogger)
	require.NoError(t, err)

	workloadHTTP := httptest.NewServer(srv.WorkloadHandler())
	t.Cleanup(workloadHTTP.Close)
	adminHTTP := httptest.NewServer(srv.AdminHandler())
	t.Cleanup(adminHTTP.Close)

	adminClient, err := client.New(adminHTTP.URL, client.WithToken(integrationBootstrapToken))
	require.NoError(t, err)

	// Readiness probe pings LocalStack S3.
	ready, err := adminClient.Ready(ctx)
	require.NoError(t, err)
	assert.Equal(t, "ready", ready.Status)

	// Admin routes must be completely unmounted (404) on the Workload listener.
	workloadStatusReq, err := http.NewRequestWithContext(ctx, http.MethodGet, workloadHTTP.URL+"/v1/admin/status", nil)
	require.NoError(t, err)
	workloadStatusReq.Header.Set("Authorization", "Bearer "+integrationBootstrapToken)
	workloadStatusResp, err := workloadHTTP.Client().Do(workloadStatusReq)
	require.NoError(t, err)
	_ = workloadStatusResp.Body.Close()
	assert.Equal(t, http.StatusNotFound, workloadStatusResp.StatusCode)

	// Admin status on Admin listener reports LocalStack S3 backend details.
	status, err := adminClient.Status(ctx)
	require.NoError(t, err)
	assert.Equal(t, "s3", status.StorageDriver)
	assert.Equal(t, bucket, status.StorageBucket)
	assert.Equal(t, "fullstack", status.StoragePrefix)

	// Seed project, secrets, and both `any` (workload) and `private_only` (operator) identities.
	_, err = adminClient.CreateProject(ctx, client.CreateProjectRequest{
		Slug:         "demo-app",
		DisplayName:  "Demo App",
		Environments: []string{"prod"},
	})
	require.NoError(t, err)

	_, err = adminClient.PutSecret(ctx, "demo-app", "prod", "database_url", client.PutSecretRequest{
		Path:          "/db",
		Value:         "postgres://boveda:secret@db.internal/app",
		CreateFolders: true,
	})
	require.NoError(t, err)

	_, err = adminClient.PutSecret(ctx, "demo-app", "prod", "gpg_private_key", client.PutSecretRequest{
		Path:          "/release-signing",
		Value:         "PRIVATE-SIGNING-KEY",
		CreateFolders: true,
	})
	require.NoError(t, err)

	_, err = adminClient.CreateIdentity(ctx, client.CreateIdentityRequest{
		ID:           "demo-agent",
		Name:         "demo-agent",
		AuthType:     "universal",
		NetworkScope: "any",
		Policies: []client.PolicyRule{
			{
				Effect:       "allow",
				Projects:     []string{"demo-app"},
				Environments: []string{"prod"},
				Paths:        []string{"/**"},
				Actions:      []string{"list", "read"},
			},
			{
				Effect:       "deny",
				Projects:     []string{"demo-app"},
				Environments: []string{"prod"},
				Paths:        []string{"/release-signing/**"},
				Actions:      []string{"*"},
			},
		},
	})
	require.NoError(t, err)

	agentSecret, err := adminClient.CreateClientSecret(ctx, "demo-agent", client.CreateClientSecretRequest{
		Description: "broker credential",
	})
	require.NoError(t, err)

	_, err = adminClient.CreateIdentity(ctx, client.CreateIdentityRequest{
		ID:           "demo-private-ops",
		Name:         "demo-private-ops",
		AuthType:     "universal",
		NetworkScope: "private_only",
		IsAdmin:      true,
	})
	require.NoError(t, err)

	privateSecret, err := adminClient.CreateClientSecret(ctx, "demo-private-ops", client.CreateClientSecretRequest{
		Description: "private operator credential",
	})
	require.NoError(t, err)

	// private_only identity must be rejected (403) on Workload listener but allowed on Admin listener.
	privateOnWorkload, err := client.New(workloadHTTP.URL)
	require.NoError(t, err)
	_, err = privateOnWorkload.LoginUniversal(ctx, "demo-private-ops", privateSecret.ClientSecret)
	require.Error(t, err)
	var apiErr *client.APIError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, http.StatusForbidden, apiErr.StatusCode)

	privateOnAdmin, err := client.New(adminHTTP.URL)
	require.NoError(t, err)
	privateTok, err := privateOnAdmin.LoginUniversal(ctx, "demo-private-ops", privateSecret.ClientSecret)
	require.NoError(t, err)
	assert.NotEmpty(t, privateTok.AccessToken)

	// Run the token broker (`boveda agent`) writing a short-lived token to a local sink file.
	sinkPath := filepath.Join(t.TempDir(), "demo-agent-token")
	tokenBroker, err := broker.New(config.AgentConfig{
		URL:            workloadHTTP.URL,
		ClientID:       "demo-agent",
		ClientSecret:   agentSecret.ClientSecret,
		SinkPath:       sinkPath,
		SinkMode:       0o600,
		RenewRatio:     0.7,
		RetryInterval:  time.Second,
		RequestTimeout: 10 * time.Second,
	}, discardLogger)
	require.NoError(t, err)

	brokerResult, err := tokenBroker.RunOnce(ctx)
	require.NoError(t, err)
	assert.Equal(t, "demo-agent", brokerResult.IdentityID)

	// Workload consumer reads ONLY from the token sink file (never holds client_secret).
	consumerClient, err := client.New(workloadHTTP.URL, client.WithTokenFile(sinkPath))
	require.NoError(t, err)

	who, err := consumerClient.WhoAmI(ctx)
	require.NoError(t, err)
	assert.Equal(t, "demo-agent", who.IdentityID)
	assert.Equal(t, "workload", who.Listener)

	dbSecret, err := consumerClient.GetSecret(ctx, "demo-app", "prod", "/db", "database_url", 0)
	require.NoError(t, err)
	assert.Equal(t, "postgres://boveda:secret@db.internal/app", dbSecret.Value)

	// Denied path must return 403 Forbidden.
	_, err = consumerClient.GetSecret(ctx, "demo-app", "prod", "/release-signing", "gpg_private_key", 0)
	require.Error(t, err)
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, http.StatusForbidden, apiErr.StatusCode)
}
