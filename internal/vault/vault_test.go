// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cafecito-games/boveda/internal/auth"
	"github.com/cafecito-games/boveda/internal/config"
	"github.com/cafecito-games/boveda/internal/crypto"
	"github.com/cafecito-games/boveda/internal/model"
	"github.com/cafecito-games/boveda/internal/storage"
)

func testKEKHex(t *testing.T) string {
	t.Helper()
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("generate KEK: %v", err)
	}
	return hex.EncodeToString(key)
}

func openTestVault(t *testing.T, store storage.Store, kekHex string, mutateConfig func(*config.Config)) (*Vault, *Caller) {
	t.Helper()
	if store == nil {
		store = storage.NewMemoryStore("test-prefix")
	}
	if kekHex == "" {
		kekHex = testKEKHex(t)
	}
	cfg := config.Config{
		Server: config.ServerConfig{
			WorkloadListen:      "127.0.0.1:8443",
			AdminListen:         "127.0.0.1:8444",
			PublicURL:           "https://boveda.example.com",
			DefaultVersionLimit: 5,
		},
		Storage: config.StorageConfig{
			Driver: "memory",
			KEK:    kekHex,
			KEKID:  "kek-initial",
		},
		Auth: config.AuthConfig{
			BootstrapAdminToken: "bootstrap-secret-token-value",
			DefaultTokenTTL:     15 * time.Minute,
			DefaultMaxTTL:       2 * time.Hour,
		},
		Audit: config.AuditConfig{
			RingSize:       200,
			FlushInterval:  time.Hour,
			FlushBatchSize: 500,
		},
	}
	if mutateConfig != nil {
		mutateConfig(&cfg)
	}

	vaultEngine, err := Open(context.Background(), Options{
		Config:  cfg,
		Store:   store,
		Version: "test-1.0.0",
	})
	if err != nil {
		t.Fatalf("Open vault failed: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := vaultEngine.Close(context.Background()); closeErr != nil {
			t.Errorf("Close vault failed: %v", closeErr)
		}
	})

	adminCaller, err := vaultEngine.AuthenticateBearer(context.Background(), cfg.Auth.BootstrapAdminToken, model.ListenerAdmin, "127.0.0.1")
	if err != nil {
		t.Fatalf("AuthenticateBearer bootstrap admin failed: %v", err)
	}
	adminCaller.RequestID = "req-admin-test"
	return vaultEngine, adminCaller
}

func TestExactByteFidelityVersionsRollbackAndConcurrency(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	vaultEngine, admin := openTestVault(t, nil, "", func(cfg *config.Config) {
		cfg.Server.DefaultVersionLimit = 3
	})

	if _, err := vaultEngine.CreateProject(ctx, admin, model.CreateProjectRequest{
		Slug:         "uzirctl",
		DisplayName:  "Uzir Control",
		Environments: []string{"prod"},
	}); err != nil {
		t.Fatalf("CreateProject: %v", err)
	}

	rawBinary := []byte{0x00, 0x01, 0xff, 0xfe, 0x80, 0x20, '\n', '\r', 0x00}
	trailingSpaceAndNewline := "  keep leading and trailing spaces   \n\n"
	pemBlock := "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ==\n-----END PRIVATE KEY-----\n"

	// Missing folder should fail when create_folders=false
	_, err := vaultEngine.PutSecret(ctx, admin, "uzirctl", "prod", "pem_key", model.PutSecretRequest{
		Path:          "/keys/tls",
		Value:         pemBlock,
		CreateFolders: false,
	})
	if !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing folder, got %v", err)
	}

	// Put with create_folders=true creates ancestor folders atomically
	created, err := vaultEngine.PutSecret(ctx, admin, "uzirctl", "prod", "pem_key", model.PutSecretRequest{
		Path:          "/keys/tls",
		Value:         pemBlock,
		ContentType:   "application/x-pem-file",
		Notes:         "initial cert",
		CreateFolders: true,
	})
	if err != nil {
		t.Fatalf("PutSecret pem_key: %v", err)
	}
	if created.Version != 1 || created.ByteLength != len(pemBlock) || created.SHA256 != model.DigestBytes([]byte(pemBlock)) {
		t.Fatalf("unexpected created metadata: %+v", created)
	}
	if created.HasValue || created.Value != "" {
		t.Fatalf("PutSecret should not echo secret value back")
	}

	// Verify exact-byte PEM retrieval
	fetchedPEM, err := vaultEngine.GetSecret(ctx, admin, "uzirctl", "prod", "/keys/tls", "pem_key", "latest")
	if err != nil {
		t.Fatalf("GetSecret pem_key: %v", err)
	}
	if fetchedPEM.Value != pemBlock || fetchedPEM.Encoding != model.EncodingUTF8 {
		t.Fatalf("PEM value mismatch: got %q (%s), want %q", fetchedPEM.Value, fetchedPEM.Encoding, pemBlock)
	}

	// Verify trailing spaces & newlines preserved verbatim
	if _, err := vaultEngine.PutSecret(ctx, admin, "uzirctl", "prod", "spaced", model.PutSecretRequest{
		Path:  "/",
		Value: trailingSpaceAndNewline,
	}); err != nil {
		t.Fatalf("PutSecret spaced: %v", err)
	}
	fetchedSpaced, err := vaultEngine.GetSecret(ctx, admin, "uzirctl", "prod", "/", "spaced", "latest")
	if err != nil {
		t.Fatalf("GetSecret spaced: %v", err)
	}
	if fetchedSpaced.Value != trailingSpaceAndNewline {
		t.Fatalf("trailing spaces/newlines mutated: got %q, want %q", fetchedSpaced.Value, trailingSpaceAndNewline)
	}

	// Verify raw non-UTF-8 binary fidelity via base64
	if _, err := vaultEngine.PutSecret(ctx, admin, "uzirctl", "prod", "raw_bin", model.PutSecretRequest{
		Path:     "/",
		Value:    base64.StdEncoding.EncodeToString(rawBinary),
		Encoding: model.EncodingBase64,
	}); err != nil {
		t.Fatalf("PutSecret raw_bin: %v", err)
	}
	fetchedBin, err := vaultEngine.GetSecret(ctx, admin, "uzirctl", "prod", "/", "raw_bin", "latest")
	if err != nil {
		t.Fatalf("GetSecret raw_bin: %v", err)
	}
	if fetchedBin.Encoding != model.EncodingBase64 {
		t.Fatalf("expected base64 encoding for binary payload, got %q", fetchedBin.Encoding)
	}
	decodedBin, err := model.DecodeSecretBytes(fetchedBin.Value, fetchedBin.Encoding)
	if err != nil {
		t.Fatalf("DecodeSecretBytes: %v", err)
	}
	if !bytes.Equal(decodedBin, rawBinary) {
		t.Fatalf("binary bytes mismatch: got %x, want %x", decodedBin, rawBinary)
	}

	// Optimistic concurrency conflict check
	wrongExpected := 99
	_, err = vaultEngine.PutSecret(ctx, admin, "uzirctl", "prod", "spaced", model.PutSecretRequest{
		Path:            "/",
		Value:           "v2",
		ExpectedVersion: &wrongExpected,
	})
	if !errors.Is(err, model.ErrVersionConflict) {
		t.Fatalf("expected ErrVersionConflict, got %v", err)
	}

	// Write versions 2, 3, 4 (version limit is 3 -> versions retained should be [2, 3, 4])
	for versionIndex := 2; versionIndex <= 4; versionIndex++ {
		expected := versionIndex - 1
		item, putErr := vaultEngine.PutSecret(ctx, admin, "uzirctl", "prod", "spaced", model.PutSecretRequest{
			Path:            "/",
			Value:           "value-" + string(rune('0'+versionIndex)),
			ExpectedVersion: &expected,
		})
		if putErr != nil {
			t.Fatalf("PutSecret version %d: %v", versionIndex, putErr)
		}
		if item.Version != versionIndex {
			t.Fatalf("got version %d, want %d", item.Version, versionIndex)
		}
	}

	versionsResp, err := vaultEngine.ListSecretVersions(ctx, admin, "uzirctl", "prod", "/", "spaced", false)
	if err != nil {
		t.Fatalf("ListSecretVersions: %v", err)
	}
	if versionsResp.CurrentVersion != 4 || len(versionsResp.Versions) != 3 {
		t.Fatalf("unexpected version history: current=%d count=%d", versionsResp.CurrentVersion, len(versionsResp.Versions))
	}
	if versionsResp.Versions[0].Version != 2 || versionsResp.Versions[2].Version != 4 {
		t.Fatalf("expected retained versions [2,3,4], got %+v", versionsResp.Versions)
	}
	if versionsResp.Versions[0].Value != "" {
		t.Fatalf("expected empty value when includeValues=false")
	}

	// Rollback to version 2 creates version 5 with version 2's value
	rolled, err := vaultEngine.RollbackSecret(ctx, admin, "uzirctl", "prod", "spaced", model.RollbackSecretRequest{
		Path:          "/",
		TargetVersion: 2,
	})
	if err != nil {
		t.Fatalf("RollbackSecret: %v", err)
	}
	if rolled.Version != 5 {
		t.Fatalf("expected rollback version 5, got %d", rolled.Version)
	}
	afterRollback, err := vaultEngine.GetSecret(ctx, admin, "uzirctl", "prod", "/", "spaced", "latest")
	if err != nil {
		t.Fatalf("GetSecret after rollback: %v", err)
	}
	if afterRollback.Value != "value-2" {
		t.Fatalf("expected value-2 after rollback, got %q", afterRollback.Value)
	}

	// Non-empty folder deletion fails without recursive=true
	if err := vaultEngine.DeleteFolder(ctx, admin, "uzirctl", "prod", "/keys", false); !errors.Is(err, model.ErrFolderNotEmpty) {
		t.Fatalf("expected ErrFolderNotEmpty, got %v", err)
	}
	if err := vaultEngine.DeleteFolder(ctx, admin, "uzirctl", "prod", "/keys", true); err != nil {
		t.Fatalf("DeleteFolder recursive: %v", err)
	}
	if _, err := vaultEngine.GetSecret(ctx, admin, "uzirctl", "prod", "/keys/tls", "pem_key", "latest"); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after recursive folder delete, got %v", err)
	}
}

func TestPolicyAllowDenyAndNetworkScope(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	vaultEngine, admin := openTestVault(t, nil, "", nil)

	if _, err := vaultEngine.CreateProject(ctx, admin, model.CreateProjectRequest{
		Slug:         "uzirctl",
		Environments: []string{"prod"},
	}); err != nil {
		t.Fatalf("CreateProject: %v", err)
	}

	secretsToSeed := []struct {
		path  string
		name  string
		value string
	}{
		{"/deploy", "ghcr_token", "ghp_deploy_token"},
		{"/uziredit", "api_key", "uziredit_secret"},
		{"/client/ios", "signing_cert", "ios_cert_secret"},
	}
	for _, seed := range secretsToSeed {
		if _, err := vaultEngine.PutSecret(ctx, admin, "uzirctl", "prod", seed.name, model.PutSecretRequest{
			Path:          seed.path,
			Value:         seed.value,
			CreateFolders: true,
		}); err != nil {
			t.Fatalf("seed secret %s/%s: %v", seed.path, seed.name, err)
		}
	}

	// Create uzir-ci identity (network_scope=any, allow /** read/list, deny /uziredit/** & /client/** *)
	ciIdentity, err := vaultEngine.CreateIdentity(ctx, admin, model.CreateIdentityRequest{
		ID:           "uzir-ci",
		Name:         "Uzir CI",
		AuthType:     model.AuthTypeUniversal,
		NetworkScope: model.NetworkScopeAny,
		Policies: []model.PolicyRule{
			{
				Effect:       model.PolicyEffectAllow,
				Projects:     []string{"uzirctl"},
				Environments: []string{"prod"},
				Paths:        []string{"/**"},
				Actions:      []model.Action{model.ActionRead, model.ActionList},
			},
			{
				Effect:       model.PolicyEffectDeny,
				Projects:     []string{"uzirctl"},
				Environments: []string{"prod"},
				Paths:        []string{"/uziredit/**", "/client/**"},
				Actions:      []model.Action{model.ActionAll},
			},
		},
	})
	if err != nil {
		t.Fatalf("CreateIdentity uzir-ci: %v", err)
	}
	ciSecret, err := vaultEngine.CreateClientSecret(ctx, admin, ciIdentity.ID, model.CreateClientSecretRequest{Description: "ci"})
	if err != nil {
		t.Fatalf("CreateClientSecret uzir-ci: %v", err)
	}

	// Create private-only identity (defaults to private_only for universal)
	privateIdentity, err := vaultEngine.CreateIdentity(ctx, admin, model.CreateIdentityRequest{
		ID:       "workstation-agent",
		Name:     "Workstation Agent",
		AuthType: model.AuthTypeUniversal,
		Policies: []model.PolicyRule{
			{
				Effect:       model.PolicyEffectAllow,
				Projects:     []string{"uzirctl"},
				Environments: []string{"prod"},
				Paths:        []string{"/**"},
				Actions:      []model.Action{model.ActionRead, model.ActionList},
			},
		},
	})
	if err != nil {
		t.Fatalf("CreateIdentity private: %v", err)
	}
	if privateIdentity.NetworkScope != model.NetworkScopePrivateOnly {
		t.Fatalf("expected default private_only network scope, got %q", privateIdentity.NetworkScope)
	}
	privateSecret, err := vaultEngine.CreateClientSecret(ctx, admin, privateIdentity.ID, model.CreateClientSecretRequest{})
	if err != nil {
		t.Fatalf("CreateClientSecret private: %v", err)
	}

	// private_only rejected on workload listener, allowed on admin listener
	if _, err := vaultEngine.LoginUniversal(ctx, model.LoginUniversalRequest{
		ClientID:     privateIdentity.ID,
		ClientSecret: privateSecret.ClientSecret,
	}, model.ListenerWorkload, "203.0.113.10", "req-priv-workload"); !errors.Is(err, model.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for private_only on workload listener, got %v", err)
	}
	if _, err := vaultEngine.LoginUniversal(ctx, model.LoginUniversalRequest{
		ClientID:     privateIdentity.ID,
		ClientSecret: privateSecret.ClientSecret,
	}, model.ListenerAdmin, "100.64.0.10", "req-priv-admin"); err != nil {
		t.Fatalf("expected private_only login to succeed on admin listener, got %v", err)
	}

	// uzir-ci logs in on workload listener
	ciToken, err := vaultEngine.LoginUniversal(ctx, model.LoginUniversalRequest{
		ClientID:     ciIdentity.ID,
		ClientSecret: ciSecret.ClientSecret,
	}, model.ListenerWorkload, "198.51.100.20", "req-ci-login")
	if err != nil {
		t.Fatalf("LoginUniversal uzir-ci: %v", err)
	}
	ciCaller, err := vaultEngine.AuthenticateBearer(ctx, ciToken.AccessToken, model.ListenerWorkload, "198.51.100.20")
	if err != nil {
		t.Fatalf("AuthenticateBearer uzir-ci: %v", err)
	}

	// ListSecrets recursive from / filters out /uziredit and /client secrets
	listed, err := vaultEngine.ListSecrets(ctx, ciCaller, "uzirctl", "prod", "/", true, true)
	if err != nil {
		t.Fatalf("ListSecrets uzir-ci: %v", err)
	}
	if len(listed.Secrets) != 1 || listed.Secrets[0].Path != "/deploy" || listed.Secrets[0].Name != "ghcr_token" || listed.Secrets[0].Value != "ghp_deploy_token" {
		t.Fatalf("expected only /deploy/ghcr_token, got %+v", listed.Secrets)
	}

	// Direct read of denied paths returns ErrForbidden
	if _, err := vaultEngine.GetSecret(ctx, ciCaller, "uzirctl", "prod", "/uziredit", "api_key", "latest"); !errors.Is(err, model.ErrForbidden) {
		t.Fatalf("expected ErrForbidden on /uziredit/api_key, got %v", err)
	}
	if _, err := vaultEngine.GetSecret(ctx, ciCaller, "uzirctl", "prod", "/client/ios", "signing_cert", "latest"); !errors.Is(err, model.ErrForbidden) {
		t.Fatalf("expected ErrForbidden on /client/ios/signing_cert, got %v", err)
	}

	// Write denied for read/list identity
	if _, err := vaultEngine.PutSecret(ctx, ciCaller, "uzirctl", "prod", "ghcr_token", model.PutSecretRequest{
		Path:  "/deploy",
		Value: "tampered",
	}); !errors.Is(err, model.ErrForbidden) {
		t.Fatalf("expected ErrForbidden on write, got %v", err)
	}
}

func TestRestartHydrationTokenSurvivalRekeyAndBackupRestore(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	sharedStore := storage.NewMemoryStore("prod")
	kek1Hex := testKEKHex(t)
	kek2Hex := testKEKHex(t)

	vault1, admin1 := openTestVault(t, sharedStore, kek1Hex, nil)

	if _, err := vault1.CreateProject(ctx, admin1, model.CreateProjectRequest{
		Slug:         "control",
		Environments: []string{"prod"},
	}); err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	if _, err := vault1.PutSecret(ctx, admin1, "control", "prod", "db_url", model.PutSecretRequest{
		Path:          "/db",
		Value:         "postgres://secret-value",
		CreateFolders: true,
	}); err != nil {
		t.Fatalf("PutSecret: %v", err)
	}

	agentIdentity, err := vault1.CreateIdentity(ctx, admin1, model.CreateIdentityRequest{
		ID:           "agent-one",
		Name:         "Agent One",
		AuthType:     model.AuthTypeUniversal,
		NetworkScope: model.NetworkScopeAny,
		Policies: []model.PolicyRule{
			{
				Effect:       model.PolicyEffectAllow,
				Projects:     []string{"control"},
				Environments: []string{"prod"},
				Paths:        []string{"/**"},
				Actions:      []model.Action{model.ActionRead, model.ActionList},
			},
		},
	})
	if err != nil {
		t.Fatalf("CreateIdentity: %v", err)
	}
	agentCreds, err := vault1.CreateClientSecret(ctx, admin1, agentIdentity.ID, model.CreateClientSecretRequest{})
	if err != nil {
		t.Fatalf("CreateClientSecret: %v", err)
	}
	tokenResp, err := vault1.LoginUniversal(ctx, model.LoginUniversalRequest{
		ClientID:     agentIdentity.ID,
		ClientSecret: agentCreds.ClientSecret,
	}, model.ListenerWorkload, "198.51.100.1", "req-login")
	if err != nil {
		t.Fatalf("LoginUniversal: %v", err)
	}

	// Export backup before restart and mutations
	backupBundle, err := vault1.ExportBackup(ctx, admin1)
	if err != nil {
		t.Fatalf("ExportBackup: %v", err)
	}

	// Simulate server restart by opening a fresh Vault over the same storage.Store
	vault2, admin2 := openTestVault(t, sharedStore, kek1Hex, nil)

	// Active token minted before restart MUST still validate and read decrypted secret!
	restartedCaller, err := vault2.AuthenticateBearer(ctx, tokenResp.AccessToken, model.ListenerWorkload, "198.51.100.1")
	if err != nil {
		t.Fatalf("token did not survive restart: %v", err)
	}
	secretAfterRestart, err := vault2.GetSecret(ctx, restartedCaller, "control", "prod", "/db", "db_url", "latest")
	if err != nil {
		t.Fatalf("GetSecret after restart: %v", err)
	}
	if secretAfterRestart.Value != "postgres://secret-value" {
		t.Fatalf("unexpected secret value after restart: %q", secretAfterRestart.Value)
	}

	// Renew and revoke token; revoked token must stay rejected even after restart
	renewedResp, err := vault2.RenewToken(ctx, restartedCaller)
	if err != nil {
		t.Fatalf("RenewToken: %v", err)
	}
	if renewedResp.AccessToken == tokenResp.AccessToken {
		t.Fatalf("expected renewed token to have a fresh JTI")
	}
	if err := vault2.RevokeCurrentToken(ctx, restartedCaller); err != nil {
		t.Fatalf("RevokeCurrentToken: %v", err)
	}
	if _, err := vault2.AuthenticateBearer(ctx, tokenResp.AccessToken, model.ListenerWorkload, "198.51.100.1"); !errors.Is(err, model.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for revoked token, got %v", err)
	}

	// Mutate state (delete secret + add extra project) then restore backup
	if err := vault2.DeleteSecret(ctx, admin2, "control", "prod", "/db", "db_url"); err != nil {
		t.Fatalf("DeleteSecret: %v", err)
	}
	if _, err := vault2.CreateProject(ctx, admin2, model.CreateProjectRequest{Slug: "temp-project"}); err != nil {
		t.Fatalf("CreateProject temp-project: %v", err)
	}
	if err := vault2.RestoreBackup(ctx, admin2, backupBundle); err != nil {
		t.Fatalf("RestoreBackup: %v", err)
	}
	restoredSecret, err := vault2.GetSecret(ctx, admin2, "control", "prod", "/db", "db_url", "latest")
	if err != nil || restoredSecret.Value != "postgres://secret-value" {
		t.Fatalf("expected restored secret after RestoreBackup, got %+v err=%v", restoredSecret, err)
	}
	if _, err := vault2.GetProject(ctx, admin2, "temp-project"); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("expected stale temp-project to be removed by restore, got %v", err)
	}

	// Rekey without rewrap_all (KEK rotation only)
	rekey1, err := vault2.Rekey(ctx, admin2, model.RekeyRequest{
		NewKEK:    kek2Hex,
		NewKEKID:  "kek-v2",
		RewrapAll: false,
	})
	if err != nil {
		t.Fatalf("Rekey without rewrap_all: %v", err)
	}
	if rekey1.PreviousKEKID != "kek-initial" || rekey1.ActiveKEKID != "kek-v2" || rekey1.RewrappedCount != 0 {
		t.Fatalf("unexpected rekey1 response: %+v", rekey1)
	}

	// Reopen with old KEK must fail; reopen with kek2 must succeed
	_, oldKEKErr := Open(ctx, Options{
		Config: config.Config{
			Storage: config.StorageConfig{Driver: "memory", KEK: kek1Hex},
		},
		Store: sharedStore,
	})
	if oldKEKErr == nil {
		t.Fatalf("expected Open with old KEK to fail after rekey")
	}

	vault3, admin3 := openTestVault(t, sharedStore, kek2Hex, nil)
	kek3Hex := testKEKHex(t)
	rekey2, err := vault3.Rekey(ctx, admin3, model.RekeyRequest{
		NewKEK:    kek3Hex,
		NewKEKID:  "kek-v3",
		RewrapAll: true,
	})
	if err != nil {
		t.Fatalf("Rekey with rewrap_all: %v", err)
	}
	if rekey2.ActiveKEKID != "kek-v3" || rekey2.RewrappedCount < 3 {
		t.Fatalf("expected rewrapped_count >= 3 (project + secret + identity), got %+v", rekey2)
	}

	// Verify fresh restart with kek3 decrypts everything cleanly
	vault4, admin4 := openTestVault(t, sharedStore, kek3Hex, nil)
	secretAfterRewrap, err := vault4.GetSecret(ctx, admin4, "control", "prod", "/db", "db_url", "latest")
	if err != nil || secretAfterRewrap.Value != "postgres://secret-value" {
		t.Fatalf("secret failed to decrypt after rewrap_all: %+v err=%v", secretAfterRewrap, err)
	}

	// Old backup encrypted under kek1 must fail restore on kek3 vault
	if err := vault4.RestoreBackup(ctx, admin4, backupBundle); !errors.Is(err, model.ErrInvalidInput) {
		t.Fatalf("expected backup encrypted under old KEK to fail restore, got %v", err)
	}
}

func TestOIDCLoginAndActionableAuditFailure(t *testing.T) {
	t.Parallel()

	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate Ed25519 keypair: %v", err)
	}

	var issuerServer *httptest.Server
	issuerServer = httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(writer).Encode(map[string]string{
				"issuer":   issuerServer.URL,
				"jwks_uri": issuerServer.URL + "/jwks",
			})
		case "/jwks":
			_ = json.NewEncoder(writer).Encode(map[string]any{
				"keys": []map[string]string{
					{
						"kty": "OKP",
						"crv": "Ed25519",
						"use": "sig",
						"alg": "EdDSA",
						"kid": "test-kid-1",
						"x":   base64.RawURLEncoding.EncodeToString(publicKey),
					},
				},
			})
		default:
			http.NotFound(writer, request)
		}
	}))
	defer issuerServer.Close()

	signJWT := func(claims map[string]any) string {
		headerJSON, _ := json.Marshal(map[string]string{"alg": "EdDSA", "kid": "test-kid-1", "typ": "JWT"})
		payloadJSON, _ := json.Marshal(claims)
		signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." + base64.RawURLEncoding.EncodeToString(payloadJSON)
		signature := ed25519.Sign(privateKey, []byte(signingInput))
		return signingInput + "." + base64.RawURLEncoding.EncodeToString(signature)
	}

	ctx := context.Background()
	store := storage.NewMemoryStore("oidc-test")
	kekHex := testKEKHex(t)
	cfg := config.Config{
		Server: config.ServerConfig{
			PublicURL: "https://boveda.cafecito.games",
		},
		Storage: config.StorageConfig{
			Driver: "memory",
			KEK:    kekHex,
		},
		Auth: config.AuthConfig{
			BootstrapAdminToken: "admin-bootstrap-token",
		},
	}

	vaultEngine, err := Open(ctx, Options{
		Config:       cfg,
		Store:        store,
		OIDCVerifier: auth.NewOIDCVerifier(issuerServer.Client()),
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = vaultEngine.Close(ctx) }()

	admin, err := vaultEngine.AuthenticateBearer(ctx, "admin-bootstrap-token", model.ListenerAdmin, "127.0.0.1")
	if err != nil {
		t.Fatalf("AuthenticateBearer admin: %v", err)
	}

	// Create OIDC identity without specifying audience or network_scope:
	// should default audience -> PublicURL and network_scope -> any!
	oidcIdentity, err := vaultEngine.CreateIdentity(ctx, admin, model.CreateIdentityRequest{
		ID:       "github-uzir-ci",
		Name:     "GitHub Uzir CI",
		AuthType: model.AuthTypeOIDC,
		OIDC: &model.OIDCConfig{
			Provider: "github",
			Issuer:   issuerServer.URL,
			Claims: map[string][]string{
				"repository": {"cafecito-games/uzir"},
				"ref":        {"refs/heads/main"},
			},
		},
	})
	if err != nil {
		t.Fatalf("CreateIdentity OIDC: %v", err)
	}
	if oidcIdentity.NetworkScope != model.NetworkScopeAny {
		t.Fatalf("expected OIDC identity network_scope default 'any', got %q", oidcIdentity.NetworkScope)
	}
	if oidcIdentity.OIDC == nil || oidcIdentity.OIDC.Audience != "https://boveda.cafecito.games" {
		t.Fatalf("expected OIDC audience default PublicURL, got %+v", oidcIdentity.OIDC)
	}

	nowUnix := time.Now().UTC().Unix()
	validJWT := signJWT(map[string]any{
		"iss":        issuerServer.URL,
		"aud":        "https://boveda.cafecito.games",
		"sub":        "repo:cafecito-games/uzir:ref:refs/heads/main",
		"repository": "cafecito-games/uzir",
		"ref":        "refs/heads/main",
		"iat":        nowUnix - 5,
		"exp":        nowUnix + 300,
	})
	tokenResp, err := vaultEngine.LoginOIDC(ctx, model.LoginOIDCRequest{
		IdentityID: "github-uzir-ci",
		JWT:        validJWT,
	}, model.ListenerWorkload, "198.51.100.42", "req-oidc-ok")
	if err != nil {
		t.Fatalf("LoginOIDC valid JWT failed: %v", err)
	}
	if !strings.HasPrefix(tokenResp.AccessToken, auth.TokenPrefix) {
		t.Fatalf("unexpected token format: %q", tokenResp.AccessToken)
	}

	// Mismatched repository JWT must return safely opaque ErrUnauthorized to caller
	// while recording actionable failure detail in Admin Audit Log!
	badRepoJWT := signJWT(map[string]any{
		"iss":        issuerServer.URL,
		"aud":        "https://boveda.cafecito.games",
		"sub":        "repo:evil/fork:ref:refs/heads/main",
		"repository": "evil/fork",
		"ref":        "refs/heads/main",
		"iat":        nowUnix - 5,
		"exp":        nowUnix + 300,
	})
	_, loginErr := vaultEngine.LoginOIDC(ctx, model.LoginOIDCRequest{
		IdentityID: "github-uzir-ci",
		JWT:        badRepoJWT,
	}, model.ListenerWorkload, "198.51.100.42", "req-oidc-bad")
	if !errors.Is(loginErr, model.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for bad repo JWT, got %v", loginErr)
	}
	if strings.Contains(loginErr.Error(), "evil/fork") || strings.Contains(loginErr.Error(), "cafecito-games/uzir") {
		t.Fatalf("public OIDC error leaked claim expectations: %q", loginErr.Error())
	}

	auditEvents, err := vaultEngine.QueryAudit(ctx, admin, model.AuditFilter{
		Action:  "auth.oidc.login",
		Outcome: "denied",
	})
	if err != nil {
		t.Fatalf("QueryAudit: %v", err)
	}
	if len(auditEvents) == 0 || !strings.Contains(auditEvents[0].Detail, "repository") || !strings.Contains(auditEvents[0].Detail, "evil/fork") {
		t.Fatalf("expected actionable mismatch detail in admin audit log, got %+v", auditEvents)
	}

	// SimulateOIDC with synthetic claims
	simResp, err := vaultEngine.SimulateOIDC(ctx, admin, model.OIDCSimulateRequest{
		IdentityID: "github-uzir-ci",
		Claims: map[string]any{
			"iss":        issuerServer.URL,
			"aud":        "https://boveda.cafecito.games",
			"repository": "cafecito-games/uzir",
			"ref":        "refs/heads/feature",
		},
	})
	if err != nil {
		t.Fatalf("SimulateOIDC: %v", err)
	}
	if simResp.Allowed {
		t.Fatalf("expected SimulateOIDC to reject non-main ref")
	}
}

func TestIdentityRevocationDisabledCIDRsAndListOnlyPermissions(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	vaultEngine, admin := openTestVault(t, nil, "", nil)

	if _, err := vaultEngine.CreateProject(ctx, admin, model.CreateProjectRequest{
		Slug:         "demo",
		Environments: []string{"prod"},
	}); err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	if _, err := vaultEngine.PutSecret(ctx, admin, "demo", "prod", "api_key", model.PutSecretRequest{
		Path:          "/app",
		Value:         "secret-value-123",
		CreateFolders: true,
	}); err != nil {
		t.Fatalf("PutSecret: %v", err)
	}

	identity, err := vaultEngine.CreateIdentity(ctx, admin, model.CreateIdentityRequest{
		ID:           "list-only-svc",
		Name:         "List Only Service",
		AuthType:     model.AuthTypeUniversal,
		NetworkScope: model.NetworkScopeAny,
		AllowedCIDRs: []string{"198.51.100.0/24"},
		Policies: []model.PolicyRule{
			{
				Effect:       model.PolicyEffectAllow,
				Projects:     []string{"demo"},
				Environments: []string{"prod"},
				Paths:        []string{"/**"},
				Actions:      []model.Action{model.ActionList},
			},
		},
	})
	if err != nil {
		t.Fatalf("CreateIdentity: %v", err)
	}

	clientSecret, err := vaultEngine.CreateClientSecret(ctx, admin, identity.ID, model.CreateClientSecretRequest{Description: "primary"})
	if err != nil {
		t.Fatalf("CreateClientSecret: %v", err)
	}

	// Disallowed IP rejected on login
	if _, err := vaultEngine.LoginUniversal(ctx, model.LoginUniversalRequest{
		ClientID:     identity.ID,
		ClientSecret: clientSecret.ClientSecret,
	}, model.ListenerWorkload, "203.0.113.5", "req-cidr-bad"); !errors.Is(err, model.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for disallowed CIDR, got %v", err)
	}

	// Allowed IP succeeds
	tokenResp, err := vaultEngine.LoginUniversal(ctx, model.LoginUniversalRequest{
		ClientID:     identity.ID,
		ClientSecret: clientSecret.ClientSecret,
	}, model.ListenerWorkload, "198.51.100.12", "req-cidr-ok")
	if err != nil {
		t.Fatalf("LoginUniversal allowed CIDR: %v", err)
	}

	caller, err := vaultEngine.AuthenticateBearer(ctx, tokenResp.AccessToken, model.ListenerWorkload, "198.51.100.12")
	if err != nil {
		t.Fatalf("AuthenticateBearer: %v", err)
	}

	// includeValues=false succeeds with ActionList and omits value
	listedMeta, err := vaultEngine.ListSecrets(ctx, caller, "demo", "prod", "/app", false, false)
	if err != nil {
		t.Fatalf("ListSecrets includeValues=false: %v", err)
	}
	if len(listedMeta.Secrets) != 1 || listedMeta.Secrets[0].Value != "" || listedMeta.Secrets[0].HasValue {
		t.Fatalf("expected metadata-only secret item, got %+v", listedMeta.Secrets)
	}

	// includeValues=true requires ActionRead and must be denied
	if _, err := vaultEngine.ListSecrets(ctx, caller, "demo", "prod", "/app", false, true); !errors.Is(err, model.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for includeValues=true with list-only policy, got %v", err)
	}

	// RevokeIdentityTokens immediately invalidates the active token
	if err := vaultEngine.RevokeIdentityTokens(ctx, admin, identity.ID); err != nil {
		t.Fatalf("RevokeIdentityTokens: %v", err)
	}
	if _, err := vaultEngine.AuthenticateBearer(ctx, tokenResp.AccessToken, model.ListenerWorkload, "198.51.100.12"); !errors.Is(err, model.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized after RevokeIdentityTokens, got %v", err)
	}

	// RevokeClientSecret invalidates Universal Auth login
	if err := vaultEngine.RevokeClientSecret(ctx, admin, identity.ID, clientSecret.SecretID); err != nil {
		t.Fatalf("RevokeClientSecret: %v", err)
	}
	if _, err := vaultEngine.LoginUniversal(ctx, model.LoginUniversalRequest{
		ClientID:     identity.ID,
		ClientSecret: clientSecret.ClientSecret,
	}, model.ListenerWorkload, "198.51.100.12", "req-revoked-secret"); !errors.Is(err, model.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized after RevokeClientSecret, got %v", err)
	}

	// Mint fresh secret, disable identity -> login fails
	secondSecret, err := vaultEngine.CreateClientSecret(ctx, admin, identity.ID, model.CreateClientSecretRequest{Description: "second"})
	if err != nil {
		t.Fatalf("CreateClientSecret second: %v", err)
	}
	disabled := true
	if _, err := vaultEngine.UpdateIdentity(ctx, admin, identity.ID, model.UpdateIdentityRequest{Disabled: &disabled}); err != nil {
		t.Fatalf("UpdateIdentity disabled: %v", err)
	}
	if _, err := vaultEngine.LoginUniversal(ctx, model.LoginUniversalRequest{
		ClientID:     identity.ID,
		ClientSecret: secondSecret.ClientSecret,
	}, model.ListenerWorkload, "198.51.100.12", "req-disabled"); !errors.Is(err, model.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for disabled identity, got %v", err)
	}
}
