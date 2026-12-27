// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package vault

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cafecito-games/boveda/server/internal/auth"
	"github.com/cafecito-games/boveda/server/internal/config"
	"github.com/cafecito-games/boveda/server/internal/crypto"
	"github.com/cafecito-games/boveda/server/internal/model"
	"github.com/cafecito-games/boveda/server/internal/storage"
)

func testKEKHex(t *testing.T) string {
	t.Helper()
	key, err := crypto.GenerateKey()
	require.NoError(t, err, "generate KEK")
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
	require.NoError(t, err, "Open vault failed")
	t.Cleanup(func() {
		assert.NoError(t, vaultEngine.Close(context.Background()), "Close vault failed")
	})

	adminCaller, err := vaultEngine.AuthenticateBearer(context.Background(), cfg.Auth.BootstrapAdminToken, model.ListenerAdmin, "127.0.0.1")
	require.NoError(t, err, "AuthenticateBearer bootstrap admin failed")
	adminCaller.RequestID = "req-admin-test"
	return vaultEngine, adminCaller
}

func TestExactByteFidelityVersionsRollbackAndConcurrency(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	vaultEngine, admin := openTestVault(t, nil, "", func(cfg *config.Config) {
		cfg.Server.DefaultVersionLimit = 3
	})

	_, err := vaultEngine.CreateProject(ctx, admin, model.CreateProjectRequest{
		Slug:         "uzirctl",
		DisplayName:  "Uzir Control",
		Environments: []string{"prod"},
	})
	require.NoError(t, err, "CreateProject")

	rawBinary := []byte{0x00, 0x01, 0xff, 0xfe, 0x80, 0x20, '\n', '\r', 0x00}
	trailingSpaceAndNewline := "  keep leading and trailing spaces   \n\n"
	pemBlock := "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ==\n-----END PRIVATE KEY-----\n"

	// Missing folder should fail when create_folders=false
	_, err = vaultEngine.PutSecret(ctx, admin, "uzirctl", "prod", "pem_key", model.PutSecretRequest{
		Path:          "/keys/tls",
		Value:         pemBlock,
		CreateFolders: false,
	})
	require.ErrorIs(t, err, model.ErrNotFound, "expected ErrNotFound for missing folder")

	// Put with create_folders=true creates ancestor folders atomically
	created, err := vaultEngine.PutSecret(ctx, admin, "uzirctl", "prod", "pem_key", model.PutSecretRequest{
		Path:          "/keys/tls",
		Value:         pemBlock,
		ContentType:   "application/x-pem-file",
		Notes:         "initial cert",
		CreateFolders: true,
	})
	require.NoError(t, err, "PutSecret pem_key")
	assert.Equal(t, 1, created.Version)
	assert.Equal(t, len(pemBlock), created.ByteLength)
	assert.Equal(t, model.DigestBytes([]byte(pemBlock)), created.SHA256)
	assert.False(t, created.HasValue, "PutSecret should not echo secret value back")
	assert.Empty(t, created.Value, "PutSecret should not echo secret value back")

	// Verify exact-byte PEM retrieval
	fetchedPEM, err := vaultEngine.GetSecret(ctx, admin, "uzirctl", "prod", "/keys/tls", "pem_key", "latest")
	require.NoError(t, err, "GetSecret pem_key")
	assert.Equal(t, pemBlock, fetchedPEM.Value)
	assert.Equal(t, model.EncodingUTF8, fetchedPEM.Encoding)

	// Verify trailing spaces & newlines preserved verbatim
	_, err = vaultEngine.PutSecret(ctx, admin, "uzirctl", "prod", "spaced", model.PutSecretRequest{
		Path:  "/",
		Value: trailingSpaceAndNewline,
	})
	require.NoError(t, err, "PutSecret spaced")
	fetchedSpaced, err := vaultEngine.GetSecret(ctx, admin, "uzirctl", "prod", "/", "spaced", "latest")
	require.NoError(t, err, "GetSecret spaced")
	assert.Equal(t, trailingSpaceAndNewline, fetchedSpaced.Value)

	// Verify raw non-UTF-8 binary fidelity via base64
	_, err = vaultEngine.PutSecret(ctx, admin, "uzirctl", "prod", "raw_bin", model.PutSecretRequest{
		Path:     "/",
		Value:    base64.StdEncoding.EncodeToString(rawBinary),
		Encoding: model.EncodingBase64,
	})
	require.NoError(t, err, "PutSecret raw_bin")
	fetchedBin, err := vaultEngine.GetSecret(ctx, admin, "uzirctl", "prod", "/", "raw_bin", "latest")
	require.NoError(t, err, "GetSecret raw_bin")
	require.Equal(t, model.EncodingBase64, fetchedBin.Encoding)
	decodedBin, err := model.DecodeSecretBytes(fetchedBin.Value, fetchedBin.Encoding)
	require.NoError(t, err, "DecodeSecretBytes")
	assert.Equal(t, rawBinary, decodedBin)

	// Optimistic concurrency conflict check
	wrongExpected := 99
	_, err = vaultEngine.PutSecret(ctx, admin, "uzirctl", "prod", "spaced", model.PutSecretRequest{
		Path:            "/",
		Value:           "v2",
		ExpectedVersion: &wrongExpected,
	})
	require.ErrorIs(t, err, model.ErrVersionConflict)

	// Write versions 2, 3, 4 (version limit is 3 -> versions retained should be [2, 3, 4])
	for versionIndex := 2; versionIndex <= 4; versionIndex++ {
		expected := versionIndex - 1
		item, putErr := vaultEngine.PutSecret(ctx, admin, "uzirctl", "prod", "spaced", model.PutSecretRequest{
			Path:            "/",
			Value:           "value-" + string(rune('0'+versionIndex)),
			ExpectedVersion: &expected,
		})
		require.NoError(t, putErr, "PutSecret version %d", versionIndex)
		assert.Equal(t, versionIndex, item.Version)
	}

	versionsResp, err := vaultEngine.ListSecretVersions(ctx, admin, "uzirctl", "prod", "/", "spaced", false)
	require.NoError(t, err, "ListSecretVersions")
	assert.Equal(t, 4, versionsResp.CurrentVersion)
	require.Len(t, versionsResp.Versions, 3)
	assert.Equal(t, 2, versionsResp.Versions[0].Version)
	assert.Equal(t, 4, versionsResp.Versions[2].Version)
	assert.Empty(t, versionsResp.Versions[0].Value, "expected empty value when includeValues=false")

	// Rollback to version 2 creates version 5 with version 2's value
	rolled, err := vaultEngine.RollbackSecret(ctx, admin, "uzirctl", "prod", "spaced", model.RollbackSecretRequest{
		Path:          "/",
		TargetVersion: 2,
	})
	require.NoError(t, err, "RollbackSecret")
	assert.Equal(t, 5, rolled.Version)
	afterRollback, err := vaultEngine.GetSecret(ctx, admin, "uzirctl", "prod", "/", "spaced", "latest")
	require.NoError(t, err, "GetSecret after rollback")
	assert.Equal(t, "value-2", afterRollback.Value)

	// Non-empty folder deletion fails without recursive=true
	err = vaultEngine.DeleteFolder(ctx, admin, "uzirctl", "prod", "/keys", false)
	require.ErrorIs(t, err, model.ErrFolderNotEmpty)
	err = vaultEngine.DeleteFolder(ctx, admin, "uzirctl", "prod", "/keys", true)
	require.NoError(t, err, "DeleteFolder recursive")
	_, err = vaultEngine.GetSecret(ctx, admin, "uzirctl", "prod", "/keys/tls", "pem_key", "latest")
	require.ErrorIs(t, err, model.ErrNotFound, "expected ErrNotFound after recursive folder delete")
}

func TestPolicyAllowDenyAndNetworkScope(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	vaultEngine, admin := openTestVault(t, nil, "", nil)

	_, err := vaultEngine.CreateProject(ctx, admin, model.CreateProjectRequest{
		Slug:         "uzirctl",
		Environments: []string{"prod"},
	})
	require.NoError(t, err, "CreateProject")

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
		_, err := vaultEngine.PutSecret(ctx, admin, "uzirctl", "prod", seed.name, model.PutSecretRequest{
			Path:          seed.path,
			Value:         seed.value,
			CreateFolders: true,
		})
		require.NoError(t, err, "seed secret %s/%s", seed.path, seed.name)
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
	require.NoError(t, err, "CreateIdentity uzir-ci")
	ciSecret, err := vaultEngine.CreateClientSecret(ctx, admin, ciIdentity.ID, model.CreateClientSecretRequest{Description: "ci"})
	require.NoError(t, err, "CreateClientSecret uzir-ci")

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
	require.NoError(t, err, "CreateIdentity private")
	assert.Equal(t, model.NetworkScopePrivateOnly, privateIdentity.NetworkScope)
	privateSecret, err := vaultEngine.CreateClientSecret(ctx, admin, privateIdentity.ID, model.CreateClientSecretRequest{})
	require.NoError(t, err, "CreateClientSecret private")

	// private_only rejected on workload listener, allowed on admin listener
	_, err = vaultEngine.LoginUniversal(ctx, model.LoginUniversalRequest{
		ClientID:     privateIdentity.ID,
		ClientSecret: privateSecret.ClientSecret,
	}, model.ListenerWorkload, "203.0.113.10", "req-priv-workload")
	require.ErrorIs(t, err, model.ErrForbidden, "expected ErrForbidden for private_only on workload listener")

	_, err = vaultEngine.LoginUniversal(ctx, model.LoginUniversalRequest{
		ClientID:     privateIdentity.ID,
		ClientSecret: privateSecret.ClientSecret,
	}, model.ListenerAdmin, "100.64.0.10", "req-priv-admin")
	require.NoError(t, err, "expected private_only login to succeed on admin listener")

	// uzir-ci logs in on workload listener
	ciToken, err := vaultEngine.LoginUniversal(ctx, model.LoginUniversalRequest{
		ClientID:     ciIdentity.ID,
		ClientSecret: ciSecret.ClientSecret,
	}, model.ListenerWorkload, "198.51.100.20", "req-ci-login")
	require.NoError(t, err, "LoginUniversal uzir-ci")
	ciCaller, err := vaultEngine.AuthenticateBearer(ctx, ciToken.AccessToken, model.ListenerWorkload, "198.51.100.20")
	require.NoError(t, err, "AuthenticateBearer uzir-ci")

	// ListSecrets recursive from / filters out /uziredit and /client secrets
	listed, err := vaultEngine.ListSecrets(ctx, ciCaller, "uzirctl", "prod", "/", true, true)
	require.NoError(t, err, "ListSecrets uzir-ci")
	require.Len(t, listed.Secrets, 1)
	assert.Equal(t, "/deploy", listed.Secrets[0].Path)
	assert.Equal(t, "ghcr_token", listed.Secrets[0].Name)
	assert.Equal(t, "ghp_deploy_token", listed.Secrets[0].Value)

	// Direct read of denied paths returns ErrForbidden
	_, err = vaultEngine.GetSecret(ctx, ciCaller, "uzirctl", "prod", "/uziredit", "api_key", "latest")
	require.ErrorIs(t, err, model.ErrForbidden)
	_, err = vaultEngine.GetSecret(ctx, ciCaller, "uzirctl", "prod", "/client/ios", "signing_cert", "latest")
	require.ErrorIs(t, err, model.ErrForbidden)

	// Write denied for read/list identity
	_, err = vaultEngine.PutSecret(ctx, ciCaller, "uzirctl", "prod", "ghcr_token", model.PutSecretRequest{
		Path:  "/deploy",
		Value: "tampered",
	})
	require.ErrorIs(t, err, model.ErrForbidden)
}

func TestRestartHydrationTokenSurvivalRekeyAndBackupRestore(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	sharedStore := storage.NewMemoryStore("prod")
	kek1Hex := testKEKHex(t)
	kek2Hex := testKEKHex(t)

	vault1, admin1 := openTestVault(t, sharedStore, kek1Hex, nil)

	_, err := vault1.CreateProject(ctx, admin1, model.CreateProjectRequest{
		Slug:         "control",
		Environments: []string{"prod"},
	})
	require.NoError(t, err, "CreateProject")
	_, err = vault1.PutSecret(ctx, admin1, "control", "prod", "db_url", model.PutSecretRequest{
		Path:          "/db",
		Value:         "postgres://secret-value",
		CreateFolders: true,
	})
	require.NoError(t, err, "PutSecret")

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
	require.NoError(t, err, "CreateIdentity")
	agentCreds, err := vault1.CreateClientSecret(ctx, admin1, agentIdentity.ID, model.CreateClientSecretRequest{})
	require.NoError(t, err, "CreateClientSecret")
	tokenResp, err := vault1.LoginUniversal(ctx, model.LoginUniversalRequest{
		ClientID:     agentIdentity.ID,
		ClientSecret: agentCreds.ClientSecret,
	}, model.ListenerWorkload, "198.51.100.1", "req-login")
	require.NoError(t, err, "LoginUniversal")

	// Export backup before restart and mutations
	backupBundle, err := vault1.ExportBackup(ctx, admin1)
	require.NoError(t, err, "ExportBackup")

	// Simulate server restart by opening a fresh Vault over the same storage.Store
	vault2, admin2 := openTestVault(t, sharedStore, kek1Hex, nil)

	// Active token minted before restart MUST still validate and read decrypted secret!
	restartedCaller, err := vault2.AuthenticateBearer(ctx, tokenResp.AccessToken, model.ListenerWorkload, "198.51.100.1")
	require.NoError(t, err, "token did not survive restart")
	secretAfterRestart, err := vault2.GetSecret(ctx, restartedCaller, "control", "prod", "/db", "db_url", "latest")
	require.NoError(t, err, "GetSecret after restart")
	assert.Equal(t, "postgres://secret-value", secretAfterRestart.Value)

	// Renew and revoke token; revoked token must stay rejected even after restart
	renewedResp, err := vault2.RenewToken(ctx, restartedCaller)
	require.NoError(t, err, "RenewToken")
	assert.NotEqual(t, tokenResp.AccessToken, renewedResp.AccessToken, "expected renewed token to have a fresh JTI")
	require.NoError(t, vault2.RevokeCurrentToken(ctx, restartedCaller), "RevokeCurrentToken")
	_, err = vault2.AuthenticateBearer(ctx, tokenResp.AccessToken, model.ListenerWorkload, "198.51.100.1")
	require.ErrorIs(t, err, model.ErrUnauthorized, "expected ErrUnauthorized for revoked token")

	// Mutate state (delete secret + add extra project) then restore backup
	require.NoError(t, vault2.DeleteSecret(ctx, admin2, "control", "prod", "/db", "db_url"), "DeleteSecret")
	_, err = vault2.CreateProject(ctx, admin2, model.CreateProjectRequest{Slug: "temp-project"})
	require.NoError(t, err, "CreateProject temp-project")
	require.NoError(t, vault2.RestoreBackup(ctx, admin2, backupBundle), "RestoreBackup")
	restoredSecret, err := vault2.GetSecret(ctx, admin2, "control", "prod", "/db", "db_url", "latest")
	require.NoError(t, err, "GetSecret after RestoreBackup")
	assert.Equal(t, "postgres://secret-value", restoredSecret.Value)
	_, err = vault2.GetProject(ctx, admin2, "temp-project")
	require.ErrorIs(t, err, model.ErrNotFound, "expected stale temp-project to be removed by restore")

	// Rekey without rewrap_all (KEK rotation only)
	rekey1, err := vault2.Rekey(ctx, admin2, model.RekeyRequest{
		NewKEK:    kek2Hex,
		NewKEKID:  "kek-v2",
		RewrapAll: false,
	})
	require.NoError(t, err, "Rekey without rewrap_all")
	assert.Equal(t, "kek-initial", rekey1.PreviousKEKID)
	assert.Equal(t, "kek-v2", rekey1.ActiveKEKID)
	assert.Zero(t, rekey1.RewrappedCount)

	// Reopen with old KEK must fail; reopen with kek2 must succeed
	_, oldKEKErr := Open(ctx, Options{
		Config: config.Config{
			Storage: config.StorageConfig{Driver: "memory", KEK: kek1Hex},
		},
		Store: sharedStore,
	})
	require.Error(t, oldKEKErr, "expected Open with old KEK to fail after rekey")

	vault3, admin3 := openTestVault(t, sharedStore, kek2Hex, nil)
	kek3Hex := testKEKHex(t)
	rekey2, err := vault3.Rekey(ctx, admin3, model.RekeyRequest{
		NewKEK:    kek3Hex,
		NewKEKID:  "kek-v3",
		RewrapAll: true,
	})
	require.NoError(t, err, "Rekey with rewrap_all")
	assert.Equal(t, "kek-v3", rekey2.ActiveKEKID)
	assert.GreaterOrEqual(t, rekey2.RewrappedCount, 3, "expected rewrapped_count >= 3 (project + secret + identity)")

	// Verify fresh restart with kek3 decrypts everything cleanly
	vault4, admin4 := openTestVault(t, sharedStore, kek3Hex, nil)
	secretAfterRewrap, err := vault4.GetSecret(ctx, admin4, "control", "prod", "/db", "db_url", "latest")
	require.NoError(t, err, "GetSecret after rewrap_all")
	assert.Equal(t, "postgres://secret-value", secretAfterRewrap.Value)

	// Old backup encrypted under kek1 must fail restore on kek3 vault
	err = vault4.RestoreBackup(ctx, admin4, backupBundle)
	require.ErrorIs(t, err, model.ErrInvalidInput, "expected backup encrypted under old KEK to fail restore")
}

func TestOIDCLoginAndActionableAuditFailure(t *testing.T) {
	t.Parallel()

	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err, "generate Ed25519 keypair")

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
		OIDCVerifier: auth.NewOIDCVerifier(issuerServer.Client(), auth.OIDCEndpointPolicy{AllowInsecureHTTP: true}),
	})
	require.NoError(t, err, "Open")
	defer func() { _ = vaultEngine.Close(ctx) }()

	admin, err := vaultEngine.AuthenticateBearer(ctx, "admin-bootstrap-token", model.ListenerAdmin, "127.0.0.1")
	require.NoError(t, err, "AuthenticateBearer admin")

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
	require.NoError(t, err, "CreateIdentity OIDC")
	assert.Equal(t, model.NetworkScopeAny, oidcIdentity.NetworkScope)
	require.NotNil(t, oidcIdentity.OIDC)
	assert.Equal(t, "https://boveda.cafecito.games", oidcIdentity.OIDC.Audience)

	// An issuer or JWKS URL the endpoint policy refuses is rejected when the identity
	// is written, not at first login. This vault runs with the development policy, so
	// only a non-http(s) scheme is out of bounds here.
	_, err = vaultEngine.CreateIdentity(ctx, admin, model.CreateIdentityRequest{
		ID:       "bad-issuer-scheme",
		Name:     "Bad Issuer",
		AuthType: model.AuthTypeOIDC,
		OIDC: &model.OIDCConfig{
			Provider: "generic",
			Issuer:   "file:///etc/passwd",
		},
	})
	require.ErrorIs(t, err, model.ErrInvalidInput)

	_, err = vaultEngine.CreateIdentity(ctx, admin, model.CreateIdentityRequest{
		ID:       "bad-jwks-url",
		Name:     "Bad JWKS",
		AuthType: model.AuthTypeOIDC,
		OIDC: &model.OIDCConfig{
			Provider: "generic",
			Issuer:   issuerServer.URL,
			JWKSURL:  "gopher://idp.example.com/jwks",
		},
	})
	require.ErrorIs(t, err, model.ErrInvalidInput)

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
	require.NoError(t, err, "LoginOIDC valid JWT failed")
	assert.True(t, strings.HasPrefix(tokenResp.AccessToken, auth.TokenPrefix), "unexpected token format: %q", tokenResp.AccessToken)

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
	require.ErrorIs(t, loginErr, model.ErrUnauthorized, "expected ErrUnauthorized for bad repo JWT")
	assert.NotContains(t, loginErr.Error(), "evil/fork", "public OIDC error leaked claim expectations")
	assert.NotContains(t, loginErr.Error(), "cafecito-games/uzir", "public OIDC error leaked claim expectations")

	auditEvents, err := vaultEngine.QueryAudit(ctx, admin, model.AuditFilter{
		Action:  "auth.oidc.login",
		Outcome: "denied",
	})
	require.NoError(t, err, "QueryAudit")
	require.NotEmpty(t, auditEvents.Events, "expected actionable mismatch detail in admin audit log")
	assert.Contains(t, auditEvents.Events[0].Detail, "repository")
	assert.Contains(t, auditEvents.Events[0].Detail, "evil/fork")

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
	require.NoError(t, err, "SimulateOIDC")
	assert.False(t, simResp.Allowed, "expected SimulateOIDC to reject non-main ref")
}

func TestIdentityRevocationDisabledCIDRsAndListOnlyPermissions(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	vaultEngine, admin := openTestVault(t, nil, "", nil)

	_, err := vaultEngine.CreateProject(ctx, admin, model.CreateProjectRequest{
		Slug:         "demo",
		Environments: []string{"prod"},
	})
	require.NoError(t, err, "CreateProject")
	_, err = vaultEngine.PutSecret(ctx, admin, "demo", "prod", "api_key", model.PutSecretRequest{
		Path:          "/app",
		Value:         "secret-value-123",
		CreateFolders: true,
	})
	require.NoError(t, err, "PutSecret")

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
	require.NoError(t, err, "CreateIdentity")

	clientSecret, err := vaultEngine.CreateClientSecret(ctx, admin, identity.ID, model.CreateClientSecretRequest{Description: "primary"})
	require.NoError(t, err, "CreateClientSecret")

	// Disallowed IP rejected on login
	_, err = vaultEngine.LoginUniversal(ctx, model.LoginUniversalRequest{
		ClientID:     identity.ID,
		ClientSecret: clientSecret.ClientSecret,
	}, model.ListenerWorkload, "203.0.113.5", "req-cidr-bad")
	require.ErrorIs(t, err, model.ErrForbidden, "expected ErrForbidden for disallowed CIDR")

	// Allowed IP succeeds
	tokenResp, err := vaultEngine.LoginUniversal(ctx, model.LoginUniversalRequest{
		ClientID:     identity.ID,
		ClientSecret: clientSecret.ClientSecret,
	}, model.ListenerWorkload, "198.51.100.12", "req-cidr-ok")
	require.NoError(t, err, "LoginUniversal allowed CIDR")

	caller, err := vaultEngine.AuthenticateBearer(ctx, tokenResp.AccessToken, model.ListenerWorkload, "198.51.100.12")
	require.NoError(t, err, "AuthenticateBearer")

	// includeValues=false succeeds with ActionList and omits value
	listedMeta, err := vaultEngine.ListSecrets(ctx, caller, "demo", "prod", "/app", false, false)
	require.NoError(t, err, "ListSecrets includeValues=false")
	require.Len(t, listedMeta.Secrets, 1)
	assert.Empty(t, listedMeta.Secrets[0].Value)
	assert.False(t, listedMeta.Secrets[0].HasValue)

	// includeValues=true requires ActionRead and must be denied
	_, err = vaultEngine.ListSecrets(ctx, caller, "demo", "prod", "/app", false, true)
	require.ErrorIs(t, err, model.ErrForbidden, "expected ErrForbidden for includeValues=true with list-only policy")

	// RevokeIdentityTokens immediately invalidates the active token
	require.NoError(t, vaultEngine.RevokeIdentityTokens(ctx, admin, identity.ID), "RevokeIdentityTokens")
	_, err = vaultEngine.AuthenticateBearer(ctx, tokenResp.AccessToken, model.ListenerWorkload, "198.51.100.12")
	require.ErrorIs(t, err, model.ErrUnauthorized, "expected ErrUnauthorized after RevokeIdentityTokens")

	// RevokeClientSecret invalidates Universal Auth login
	require.NoError(t, vaultEngine.RevokeClientSecret(ctx, admin, identity.ID, clientSecret.SecretID), "RevokeClientSecret")
	_, err = vaultEngine.LoginUniversal(ctx, model.LoginUniversalRequest{
		ClientID:     identity.ID,
		ClientSecret: clientSecret.ClientSecret,
	}, model.ListenerWorkload, "198.51.100.12", "req-revoked-secret")
	require.ErrorIs(t, err, model.ErrUnauthorized, "expected ErrUnauthorized after RevokeClientSecret")

	// Mint fresh secret, disable identity -> login fails
	secondSecret, err := vaultEngine.CreateClientSecret(ctx, admin, identity.ID, model.CreateClientSecretRequest{Description: "second"})
	require.NoError(t, err, "CreateClientSecret second")
	disabled := true
	_, err = vaultEngine.UpdateIdentity(ctx, admin, identity.ID, model.UpdateIdentityRequest{Disabled: &disabled})
	require.NoError(t, err, "UpdateIdentity disabled")
	_, err = vaultEngine.LoginUniversal(ctx, model.LoginUniversalRequest{
		ClientID:     identity.ID,
		ClientSecret: secondSecret.ClientSecret,
	}, model.ListenerWorkload, "198.51.100.12", "req-disabled")
	require.ErrorIs(t, err, model.ErrUnauthorized, "expected ErrUnauthorized for disabled identity")
}

func TestRestoreRefusesOversizedDecompressedBundle(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := storage.NewMemoryStore("bomb")
	kekHex := testKEKHex(t)
	vaultEngine, admin := openTestVault(t, store, kekHex, nil)

	encoder, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1))
	require.NoError(t, err)
	defer func() { _ = encoder.Close() }()

	// A small bundle that expands past the decompression ceiling must be refused
	// instead of buffered. It is sealed under the live KEK so the size check, not the
	// AEAD, is what rejects it.
	compressed := encoder.EncodeAll(make([]byte, maxBackupDecompressedBytes+1), nil)
	require.Less(t, len(compressed), 1<<20, "the test input should be small relative to what it expands to")

	kek, err := config.DecodeMasterKey(kekHex)
	require.NoError(t, err)
	sealed, err := crypto.Seal(kek, vaultEngine.keyring.ActiveKEKID(), []byte(backupAAD), compressed)
	require.NoError(t, err)

	err = vaultEngine.RestoreBackup(ctx, admin, sealed)
	require.ErrorIs(t, err, model.ErrInvalidInput)
	assert.Contains(t, err.Error(), "decompress backup bundle")
}
