// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package vault

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cafecito-games/boveda/server/internal/config"
	"github.com/cafecito-games/boveda/server/internal/model"
	"github.com/cafecito-games/boveda/server/internal/storage"
)

func TestAgentAccessCreationValidation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	vaultEngine, admin := openTestVault(t, nil, "", nil)

	validAllow := []model.PolicyRule{
		{
			Effect:       model.PolicyEffectAllow,
			Projects:     []string{"app"},
			Environments: []string{"prod"},
			Paths:        []string{"/cfg/**"},
			Actions:      []model.Action{model.ActionList, model.ActionRead, model.ActionWrite},
		},
	}
	validOIDC := &model.OIDCConfig{
		Provider: "github",
		Issuer:   "https://token.actions.githubusercontent.com",
		Audience: "https://boveda.example.com",
		Claims:   map[string][]string{"repository": {"cafecito-games/boveda"}},
	}

	// Defaults when agent_access is set: private_only, 900s token TTL, 3600s max TTL.
	created, err := vaultEngine.CreateIdentity(ctx, admin, model.CreateIdentityRequest{
		Name:        "agent-default",
		AuthType:    model.AuthTypeUniversal,
		AgentAccess: model.AgentAccessMetadata,
		Policies:    validAllow,
	})
	require.NoError(t, err)
	assert.Equal(t, model.AgentAccessMetadata, created.AgentAccess)
	assert.Equal(t, model.NetworkScopePrivateOnly, created.NetworkScope)
	assert.Equal(t, model.AgentMaxTokenTTLSeconds, created.TokenTTLSeconds)
	assert.Equal(t, model.AgentMaxLifetimeSeconds, created.MaxTTLSeconds)
	assert.Zero(t, created.TokenGeneration, "sanitized output must strip internal token generation")

	// OIDC restricted identity defaults to private_only unless public any is explicitly configured.
	oidcDefault, err := vaultEngine.CreateIdentity(ctx, admin, model.CreateIdentityRequest{
		Name:        "agent-oidc-private",
		AuthType:    model.AuthTypeOIDC,
		AgentAccess: model.AgentAccessRead,
		Policies:    validAllow,
		OIDC:        validOIDC,
	})
	require.NoError(t, err)
	assert.Equal(t, model.NetworkScopePrivateOnly, oidcDefault.NetworkScope)

	// Public OIDC is explicitly permitted for metadata and read hosted runners.
	for _, ceiling := range []model.AgentAccess{model.AgentAccessMetadata, model.AgentAccessRead} {
		publicOIDC, createErr := vaultEngine.CreateIdentity(ctx, admin, model.CreateIdentityRequest{
			Name:         "agent-oidc-public-" + string(ceiling),
			AuthType:     model.AuthTypeOIDC,
			AgentAccess:  ceiling,
			NetworkScope: model.NetworkScopeAny,
			Policies:     validAllow,
			OIDC:         validOIDC,
		})
		require.NoError(t, createErr)
		assert.Equal(t, model.NetworkScopeAny, publicOIDC.NetworkScope)
		assert.Equal(t, ceiling, publicOIDC.AgentAccess)
	}

	// Reject every fail-closed creation invariant.
	rejectCases := []struct {
		name    string
		request model.CreateIdentityRequest
	}{
		{
			name: "invalid agent_access ceiling",
			request: model.CreateIdentityRequest{
				Name:        "bad-ceiling",
				AuthType:    model.AuthTypeUniversal,
				AgentAccess: model.AgentAccess("full"),
				Policies:    validAllow,
			},
		},
		{
			name: "admin auth type",
			request: model.CreateIdentityRequest{
				Name:        "bad-admin-auth",
				AuthType:    model.AuthTypeAdmin,
				AgentAccess: model.AgentAccessMetadata,
				Policies:    validAllow,
			},
		},
		{
			name: "is_admin flag set",
			request: model.CreateIdentityRequest{
				Name:        "bad-is-admin",
				AuthType:    model.AuthTypeUniversal,
				IsAdmin:     true,
				AgentAccess: model.AgentAccessMetadata,
				Policies:    validAllow,
			},
		},
		{
			name: "public universal auth rejected",
			request: model.CreateIdentityRequest{
				Name:         "bad-public-universal",
				AuthType:     model.AuthTypeUniversal,
				AgentAccess:  model.AgentAccessMetadata,
				NetworkScope: model.NetworkScopeAny,
				Policies:     validAllow,
			},
		},
		{
			name: "public write oidc rejected",
			request: model.CreateIdentityRequest{
				Name:         "bad-public-oidc-write",
				AuthType:     model.AuthTypeOIDC,
				AgentAccess:  model.AgentAccessWrite,
				NetworkScope: model.NetworkScopeAny,
				Policies:     validAllow,
				OIDC:         validOIDC,
			},
		},
		{
			name: "public read_write oidc rejected",
			request: model.CreateIdentityRequest{
				Name:         "bad-public-oidc-rw",
				AuthType:     model.AuthTypeOIDC,
				AgentAccess:  model.AgentAccessReadWrite,
				NetworkScope: model.NetworkScopeAny,
				Policies:     validAllow,
				OIDC:         validOIDC,
			},
		},
		{
			name: "token ttl exceeds 900s ceiling",
			request: model.CreateIdentityRequest{
				Name:            "bad-token-ttl",
				AuthType:        model.AuthTypeUniversal,
				AgentAccess:     model.AgentAccessMetadata,
				TokenTTLSeconds: 901,
				MaxTTLSeconds:   3600,
				Policies:        validAllow,
			},
		},
		{
			name: "max ttl exceeds 3600s ceiling",
			request: model.CreateIdentityRequest{
				Name:            "bad-max-ttl",
				AuthType:        model.AuthTypeUniversal,
				AgentAccess:     model.AgentAccessMetadata,
				TokenTTLSeconds: 900,
				MaxTTLSeconds:   3601,
				Policies:        validAllow,
			},
		},
		{
			name: "missing explicit path scope",
			request: model.CreateIdentityRequest{
				Name:        "bad-no-policies",
				AuthType:    model.AuthTypeUniversal,
				AgentAccess: model.AgentAccessMetadata,
			},
		},
		{
			name: "wildcard project allow",
			request: model.CreateIdentityRequest{
				Name:        "bad-wild-project",
				AuthType:    model.AuthTypeUniversal,
				AgentAccess: model.AgentAccessMetadata,
				Policies: []model.PolicyRule{{
					Effect:       model.PolicyEffectAllow,
					Projects:     []string{"*"},
					Environments: []string{"prod"},
					Paths:        []string{"/cfg/**"},
					Actions:      []model.Action{model.ActionList},
				}},
			},
		},
		{
			name: "wildcard environment allow",
			request: model.CreateIdentityRequest{
				Name:        "bad-wild-env",
				AuthType:    model.AuthTypeUniversal,
				AgentAccess: model.AgentAccessMetadata,
				Policies: []model.PolicyRule{{
					Effect:       model.PolicyEffectAllow,
					Projects:     []string{"app"},
					Environments: []string{"*"},
					Paths:        []string{"/cfg/**"},
					Actions:      []model.Action{model.ActionList},
				}},
			},
		},
		{
			name: "wildcard action allow",
			request: model.CreateIdentityRequest{
				Name:        "bad-wild-action",
				AuthType:    model.AuthTypeUniversal,
				AgentAccess: model.AgentAccessRead,
				Policies: []model.PolicyRule{{
					Effect:       model.PolicyEffectAllow,
					Projects:     []string{"app"},
					Environments: []string{"prod"},
					Paths:        []string{"/cfg/**"},
					Actions:      []model.Action{model.ActionAll},
				}},
			},
		},
		{
			name: "admin action allow",
			request: model.CreateIdentityRequest{
				Name:        "bad-admin-action",
				AuthType:    model.AuthTypeUniversal,
				AgentAccess: model.AgentAccessRead,
				Policies: []model.PolicyRule{{
					Effect:       model.PolicyEffectAllow,
					Projects:     []string{"app"},
					Environments: []string{"prod"},
					Paths:        []string{"/cfg/**"},
					Actions:      []model.Action{model.ActionAdmin},
				}},
			},
		},
	}

	for _, testCase := range rejectCases {
		t.Run(testCase.name, func(t *testing.T) {
			_, rejectErr := vaultEngine.CreateIdentity(ctx, admin, testCase.request)
			require.ErrorIs(t, rejectErr, model.ErrInvalidInput)
			_, lookupErr := vaultEngine.GetIdentity(ctx, admin, testCase.request.Name)
			require.ErrorIs(t, lookupErr, model.ErrNotFound, "rejected candidate must never be persisted")
		})
	}
}

func TestAgentAccessConversionNarrowingRevocationAndIdempotency(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	vaultEngine, admin := openTestVault(t, nil, "", nil)

	_, err := vaultEngine.CreateProject(ctx, admin, model.CreateProjectRequest{
		Slug:         "app",
		Environments: []string{"prod"},
	})
	require.NoError(t, err)
	_, err = vaultEngine.CreateFolder(ctx, admin, "app", "prod", "/cfg")
	require.NoError(t, err)
	_, err = vaultEngine.PutSecret(ctx, admin, "app", "prod", "TOKEN", model.PutSecretRequest{
		Path:  "/cfg",
		Value: "secret-value-v1",
	})
	require.NoError(t, err)

	// Start as an ordinary identity with valid restricted-compatible policies and TTLs.
	identity, err := vaultEngine.CreateIdentity(ctx, admin, model.CreateIdentityRequest{
		Name:            "svc-convertible",
		AuthType:        model.AuthTypeUniversal,
		NetworkScope:    model.NetworkScopePrivateOnly,
		TokenTTLSeconds: 600,
		MaxTTLSeconds:   1800,
		Policies: []model.PolicyRule{{
			Effect:       model.PolicyEffectAllow,
			Projects:     []string{"app"},
			Environments: []string{"prod"},
			Paths:        []string{"/cfg/**"},
			Actions:      []model.Action{model.ActionList, model.ActionRead, model.ActionWrite},
		}},
	})
	require.NoError(t, err)
	secretResp, err := vaultEngine.CreateClientSecret(ctx, admin, identity.ID, model.CreateClientSecretRequest{})
	require.NoError(t, err)

	ordinaryLogin, err := vaultEngine.LoginUniversal(ctx, model.LoginUniversalRequest{
		ClientID:     identity.ID,
		ClientSecret: secretResp.ClientSecret,
	}, model.ListenerAdmin, "127.0.0.1", "req-login-1")
	require.NoError(t, err)

	// Failed conversion (TTL overflow) must NOT commit partial state or revoke active session.
	rw := model.AgentAccessReadWrite
	overflowMax := 7200
	_, err = vaultEngine.UpdateIdentity(ctx, admin, identity.ID, model.UpdateIdentityRequest{
		AgentAccess:   &rw,
		MaxTTLSeconds: &overflowMax,
	})
	require.ErrorIs(t, err, model.ErrInvalidInput)

	stillValidCaller, err := vaultEngine.AuthenticateBearer(ctx, ordinaryLogin.AccessToken, model.ListenerAdmin, "127.0.0.1")
	require.NoError(t, err, "failed update must leave existing session valid")
	assert.Empty(t, stillValidCaller.Identity.AgentAccess)

	// Valid conversion ordinary -> read_write immediately invalidates prior token (auth + renew).
	converted, err := vaultEngine.UpdateIdentity(ctx, admin, identity.ID, model.UpdateIdentityRequest{
		AgentAccess: &rw,
	})
	require.NoError(t, err)
	assert.Equal(t, model.AgentAccessReadWrite, converted.AgentAccess)

	_, err = vaultEngine.AuthenticateBearer(ctx, ordinaryLogin.AccessToken, model.ListenerAdmin, "127.0.0.1")
	require.ErrorIs(t, err, model.ErrUnauthorized, "stale session after conversion must be rejected")
	_, err = vaultEngine.RenewToken(ctx, stillValidCaller)
	require.ErrorIs(t, err, model.ErrUnauthorized, "stale session renewal after conversion must be rejected")

	// Fresh login succeeds immediately (even within the same second!) and reflects read_write in whoami.
	rwLogin, err := vaultEngine.LoginUniversal(ctx, model.LoginUniversalRequest{
		ClientID:     identity.ID,
		ClientSecret: secretResp.ClientSecret,
	}, model.ListenerAdmin, "127.0.0.1", "req-login-2")
	require.NoError(t, err)

	rwCaller, err := vaultEngine.AuthenticateBearer(ctx, rwLogin.AccessToken, model.ListenerAdmin, "127.0.0.1")
	require.NoError(t, err)
	assert.Equal(t, model.AgentAccessReadWrite, vaultEngine.WhoAmI(rwCaller).AgentAccess)

	// Repeating the identical update (or changing non-restriction description) must NOT invalidate fresh tokens.
	desc := "updated notes only"
	_, err = vaultEngine.UpdateIdentity(ctx, admin, identity.ID, model.UpdateIdentityRequest{
		AgentAccess: &rw,
		Description: &desc,
	})
	require.NoError(t, err)

	_, err = vaultEngine.AuthenticateBearer(ctx, rwLogin.AccessToken, model.ListenerAdmin, "127.0.0.1")
	require.NoError(t, err, "identical update must not invalidate fresh token")

	// Narrowing in place read_write -> metadata invalidates rwLogin immediately.
	meta := model.AgentAccessMetadata
	narrowed, err := vaultEngine.UpdateIdentity(ctx, admin, identity.ID, model.UpdateIdentityRequest{
		AgentAccess: &meta,
	})
	require.NoError(t, err)
	assert.Equal(t, model.AgentAccessMetadata, narrowed.AgentAccess)

	_, err = vaultEngine.AuthenticateBearer(ctx, rwLogin.AccessToken, model.ListenerAdmin, "127.0.0.1")
	require.ErrorIs(t, err, model.ErrUnauthorized)

	// Broadening (metadata -> read) and removal (metadata -> "") are rejected without disturbing fresh tokens.
	metaLogin, err := vaultEngine.LoginUniversal(ctx, model.LoginUniversalRequest{
		ClientID:     identity.ID,
		ClientSecret: secretResp.ClientSecret,
	}, model.ListenerAdmin, "127.0.0.1", "req-login-3")
	require.NoError(t, err)

	readCeiling := model.AgentAccessRead
	_, err = vaultEngine.UpdateIdentity(ctx, admin, identity.ID, model.UpdateIdentityRequest{
		AgentAccess: &readCeiling,
	})
	require.ErrorIs(t, err, model.ErrInvalidInput)

	emptyCeiling := model.AgentAccess("")
	_, err = vaultEngine.UpdateIdentity(ctx, admin, identity.ID, model.UpdateIdentityRequest{
		AgentAccess: &emptyCeiling,
	})
	require.ErrorIs(t, err, model.ErrInvalidInput)

	// Fresh metadata token still works and enforces metadata ceiling.
	metaCaller, err := vaultEngine.AuthenticateBearer(ctx, metaLogin.AccessToken, model.ListenerAdmin, "127.0.0.1")
	require.NoError(t, err)
	listed, err := vaultEngine.ListSecrets(ctx, metaCaller, "app", "prod", "/cfg", false, false)
	require.NoError(t, err)
	require.Len(t, listed.Secrets, 1)
	assert.False(t, listed.Secrets[0].HasValue)

	_, err = vaultEngine.GetSecret(ctx, metaCaller, "app", "prod", "/cfg", "TOKEN", "latest")
	require.ErrorIs(t, err, model.ErrForbidden)

	// Self renew and self revoke still work for restricted identity.
	renewed, err := vaultEngine.RenewToken(ctx, metaCaller)
	require.NoError(t, err)
	assert.LessOrEqual(t, int(renewed.ExpiresAt.Sub(time.Now().UTC()).Seconds()), model.AgentMaxTokenTTLSeconds+5)

	renewedCaller, err := vaultEngine.AuthenticateBearer(ctx, renewed.AccessToken, model.ListenerAdmin, "127.0.0.1")
	require.NoError(t, err)
	require.NoError(t, vaultEngine.RevokeCurrentToken(ctx, renewedCaller))
	_, err = vaultEngine.AuthenticateBearer(ctx, renewed.AccessToken, model.ListenerAdmin, "127.0.0.1")
	require.ErrorIs(t, err, model.ErrUnauthorized)
}

func TestAgentAccessRestartBackupRestoreAndMalformedPersistence(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := storage.NewMemoryStore("agent-restart")
	kekHex := testKEKHex(t)

	vaultOne, adminOne := openTestVault(t, store, kekHex, nil)
	_, err := vaultOne.CreateProject(ctx, adminOne, model.CreateProjectRequest{
		Slug:         "app",
		Environments: []string{"prod"},
	})
	require.NoError(t, err)
	_, err = vaultOne.CreateFolder(ctx, adminOne, "app", "prod", "/cfg")
	require.NoError(t, err)
	_, err = vaultOne.PutSecret(ctx, adminOne, "app", "prod", "DB_PASS", model.PutSecretRequest{
		Path:  "/cfg",
		Value: "top-secret-db-pass",
	})
	require.NoError(t, err)

	identity, err := vaultOne.CreateIdentity(ctx, adminOne, model.CreateIdentityRequest{
		Name:        "agent-persist",
		AuthType:    model.AuthTypeUniversal,
		AgentAccess: model.AgentAccessReadWrite,
		Policies: []model.PolicyRule{{
			Effect:       model.PolicyEffectAllow,
			Projects:     []string{"app"},
			Environments: []string{"prod"},
			Paths:        []string{"/cfg/**"},
			Actions:      []model.Action{model.ActionList, model.ActionRead, model.ActionWrite},
		}},
	})
	require.NoError(t, err)
	secretResp, err := vaultOne.CreateClientSecret(ctx, adminOne, identity.ID, model.CreateClientSecretRequest{})
	require.NoError(t, err)

	staleLogin, err := vaultOne.LoginUniversal(ctx, model.LoginUniversalRequest{
		ClientID:     identity.ID,
		ClientSecret: secretResp.ClientSecret,
	}, model.ListenerAdmin, "127.0.0.1", "req-1")
	require.NoError(t, err)

	// Narrow to metadata so generation bumps and staleLogin is invalidated.
	meta := model.AgentAccessMetadata
	_, err = vaultOne.UpdateIdentity(ctx, adminOne, identity.ID, model.UpdateIdentityRequest{
		AgentAccess: &meta,
	})
	require.NoError(t, err)

	freshLogin, err := vaultOne.LoginUniversal(ctx, model.LoginUniversalRequest{
		ClientID:     identity.ID,
		ClientSecret: secretResp.ClientSecret,
	}, model.ListenerAdmin, "127.0.0.1", "req-2")
	require.NoError(t, err)

	backupBundle, err := vaultOne.ExportBackup(ctx, adminOne)
	require.NoError(t, err)
	require.NoError(t, vaultOne.Close(ctx))

	// Restart: re-open from the same store and confirm restrictions + revocation state survive.
	vaultTwo, adminTwo := openTestVault(t, store, kekHex, nil)
	loaded, err := vaultTwo.GetIdentity(ctx, adminTwo, identity.ID)
	require.NoError(t, err)
	assert.Equal(t, model.AgentAccessMetadata, loaded.AgentAccess)

	_, err = vaultTwo.AuthenticateBearer(ctx, staleLogin.AccessToken, model.ListenerAdmin, "127.0.0.1")
	require.ErrorIs(t, err, model.ErrUnauthorized, "stale token must stay invalid after restart")

	callerTwo, err := vaultTwo.AuthenticateBearer(ctx, freshLogin.AccessToken, model.ListenerAdmin, "127.0.0.1")
	require.NoError(t, err)
	_, err = vaultTwo.GetSecret(ctx, callerTwo, "app", "prod", "/cfg", "DB_PASS", "latest")
	require.ErrorIs(t, err, model.ErrForbidden, "metadata restriction must hold after restart")

	// Backup/restore into a fresh vault preserves restrictions and revocation state.
	freshStore := storage.NewMemoryStore("agent-restore")
	vaultThree, adminThree := openTestVault(t, freshStore, kekHex, nil)
	require.NoError(t, vaultThree.RestoreBackup(ctx, adminThree, backupBundle))

	restoredIdentity, err := vaultThree.GetIdentity(ctx, adminThree, identity.ID)
	require.NoError(t, err)
	assert.Equal(t, model.AgentAccessMetadata, restoredIdentity.AgentAccess)

	_, err = vaultThree.AuthenticateBearer(ctx, staleLogin.AccessToken, model.ListenerAdmin, "127.0.0.1")
	require.ErrorIs(t, err, model.ErrUnauthorized, "stale token must stay invalid after restore")

	restoredCaller, err := vaultThree.AuthenticateBearer(ctx, freshLogin.AccessToken, model.ListenerAdmin, "127.0.0.1")
	require.NoError(t, err)
	_, err = vaultThree.GetSecret(ctx, restoredCaller, "app", "prod", "/cfg", "DB_PASS", "latest")
	require.ErrorIs(t, err, model.ErrForbidden, "metadata restriction must hold after restore")

	// Corrupt persisted identity restriction directly in storage -> vault.Open MUST fail closed!
	tampered := model.Identity{
		ID:           identity.ID,
		Name:         identity.Name,
		AuthType:     model.AuthTypeUniversal,
		AgentAccess:  model.AgentAccess("corrupted_ceiling"),
		NetworkScope: model.NetworkScopePrivateOnly,
		Policies:     identity.Policies,
	}
	rawTampered, err := json.Marshal(&tampered)
	require.NoError(t, err)
	vaultTwo.mu.RLock()
	sealedTampered, err := vaultTwo.keyring.SealVaultObject(identityObjectAAD(identity.ID), rawTampered)
	vaultTwo.mu.RUnlock()
	require.NoError(t, err)
	require.NoError(t, store.Put(ctx, model.IdentityObjectKey(identity.ID), sealedTampered, jsonContentType))

	_, err = Open(ctx, Options{
		Config: config.Config{
			Server: config.ServerConfig{WorkloadListen: "127.0.0.1:8443", AdminListen: "127.0.0.1:8444"},
			Storage: config.StorageConfig{
				Driver: "memory",
				KEK:    kekHex,
				KEKID:  "kek-initial",
			},
		},
		Store:   store,
		Version: "test-1.0.0",
	})
	require.Error(t, err, "vault.Open must refuse malformed persisted agent_access fail-closed")
	assert.Contains(t, err.Error(), "invalid persisted restriction")
}

func TestAgentAccessMixedAllowedAndDeniedFoldersAndImplicitFolderCreation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	vaultEngine, admin := openTestVault(t, nil, "", nil)

	_, err := vaultEngine.CreateProject(ctx, admin, model.CreateProjectRequest{
		Slug:         "app",
		Environments: []string{"prod"},
	})
	require.NoError(t, err)
	for _, folder := range []string{"/svc", "/svc/allowed", "/svc/denied", "/svc/denied/deep", "/svc/exact-denied"} {
		_, err = vaultEngine.CreateFolder(ctx, admin, "app", "prod", folder)
		require.NoError(t, err)
	}
	_, err = vaultEngine.PutSecret(ctx, admin, "app", "prod", "PUBLIC_KEY", model.PutSecretRequest{
		Path:  "/svc/allowed",
		Value: "allowed-value",
	})
	require.NoError(t, err)
	_, err = vaultEngine.PutSecret(ctx, admin, "app", "prod", "PRIVATE_KEY", model.PutSecretRequest{
		Path:  "/svc/denied",
		Value: "denied-value-1",
	})
	require.NoError(t, err)
	_, err = vaultEngine.PutSecret(ctx, admin, "app", "prod", "DEEP_KEY", model.PutSecretRequest{
		Path:  "/svc/denied/deep",
		Value: "denied-value-2",
	})
	require.NoError(t, err)
	_, err = vaultEngine.PutSecret(ctx, admin, "app", "prod", "EXACT_DENIED_KEY", model.PutSecretRequest{
		Path:  "/svc/exact-denied",
		Value: "denied-value-3",
	})
	require.NoError(t, err)

	identity, err := vaultEngine.CreateIdentity(ctx, admin, model.CreateIdentityRequest{
		Name:        "agent-mixed",
		AuthType:    model.AuthTypeUniversal,
		AgentAccess: model.AgentAccessReadWrite,
		Policies: []model.PolicyRule{
			{
				Effect:       model.PolicyEffectAllow,
				Projects:     []string{"app"},
				Environments: []string{"prod"},
				Paths:        []string{"/svc/**"},
				Actions:      []model.Action{model.ActionList, model.ActionRead, model.ActionWrite},
			},
			{
				Effect:       model.PolicyEffectDeny,
				Projects:     []string{"app"},
				Environments: []string{"prod"},
				Paths:        []string{"/svc/denied/**", "/svc/exact-denied"},
				Actions:      []model.Action{model.ActionAll},
			},
		},
	})
	require.NoError(t, err)
	secretResp, err := vaultEngine.CreateClientSecret(ctx, admin, identity.ID, model.CreateClientSecretRequest{})
	require.NoError(t, err)
	loginResp, err := vaultEngine.LoginUniversal(ctx, model.LoginUniversalRequest{
		ClientID:     identity.ID,
		ClientSecret: secretResp.ClientSecret,
	}, model.ListenerAdmin, "127.0.0.1", "req-mixed")
	require.NoError(t, err)
	agentCaller, err := vaultEngine.AuthenticateBearer(ctx, loginResp.AccessToken, model.ListenerAdmin, "127.0.0.1")
	require.NoError(t, err)

	// Recursive folder listing must exclude /svc/denied, /svc/denied/deep, and /svc/exact-denied.
	foldersResp, err := vaultEngine.ListFolders(ctx, agentCaller, "app", "prod", "/svc", true)
	require.NoError(t, err)
	folderPaths := make([]string, 0, len(foldersResp.Folders))
	for _, folder := range foldersResp.Folders {
		folderPaths = append(folderPaths, folder.Path)
	}
	assert.Equal(t, []string{"/svc", "/svc/allowed"}, folderPaths)

	// Recursive secret listing (both metadata-only and include_values=true) must never disclose denied entries.
	for _, includeValues := range []bool{false, true} {
		secretsResp, listErr := vaultEngine.ListSecrets(ctx, agentCaller, "app", "prod", "/svc", true, includeValues)
		require.NoError(t, listErr)
		require.Len(t, secretsResp.Secrets, 1, "includeValues=%t", includeValues)
		assert.Equal(t, "PUBLIC_KEY", secretsResp.Secrets[0].Name)
		assert.Equal(t, "/svc/allowed", secretsResp.Secrets[0].Path)
	}

	// Ordinary identity with identical rules preserves existing per-entry evaluation
	// (an exact folder deny on /svc/exact-denied does not hide /svc/exact-denied/EXACT_DENIED_KEY).
	ordinaryIdentity, err := vaultEngine.CreateIdentity(ctx, admin, model.CreateIdentityRequest{
		Name:         "ordinary-mixed",
		AuthType:     model.AuthTypeUniversal,
		NetworkScope: model.NetworkScopePrivateOnly,
		Policies:     identity.Policies,
	})
	require.NoError(t, err)
	ordinarySecret, err := vaultEngine.CreateClientSecret(ctx, admin, ordinaryIdentity.ID, model.CreateClientSecretRequest{})
	require.NoError(t, err)
	ordinaryLogin, err := vaultEngine.LoginUniversal(ctx, model.LoginUniversalRequest{
		ClientID:     ordinaryIdentity.ID,
		ClientSecret: ordinarySecret.ClientSecret,
	}, model.ListenerAdmin, "127.0.0.1", "req-ordinary-mixed")
	require.NoError(t, err)
	ordinaryCaller, err := vaultEngine.AuthenticateBearer(ctx, ordinaryLogin.AccessToken, model.ListenerAdmin, "127.0.0.1")
	require.NoError(t, err)
	ordinarySecrets, err := vaultEngine.ListSecrets(ctx, ordinaryCaller, "app", "prod", "/svc", true, false)
	require.NoError(t, err)
	ordinaryNames := make([]string, 0, len(ordinarySecrets.Secrets))
	for _, item := range ordinarySecrets.Secrets {
		ordinaryNames = append(ordinaryNames, item.Name)
	}
	assert.Equal(t, []string{"PUBLIC_KEY", "EXACT_DENIED_KEY"}, ordinaryNames)

	// PutSecret into an existing allowed folder succeeds (even with create_folders=true).
	_, err = vaultEngine.PutSecret(ctx, agentCaller, "app", "prod", "NEW_KEY", model.PutSecretRequest{
		Path:          "/svc/allowed",
		Value:         "written-by-agent",
		CreateFolders: true,
	})
	require.NoError(t, err)

	// PutSecret with create_folders=true into a MISSING folder must be denied (no implicit folder creation!).
	_, err = vaultEngine.PutSecret(ctx, agentCaller, "app", "prod", "IMPLICIT_KEY", model.PutSecretRequest{
		Path:          "/svc/allowed/brand-new-dir",
		Value:         "should-not-write",
		CreateFolders: true,
	})
	require.ErrorIs(t, err, model.ErrForbidden)

	// Confirm the folder was NOT created.
	adminFolders, err := vaultEngine.ListFolders(ctx, admin, "app", "prod", "/svc/allowed", true)
	require.NoError(t, err)
	for _, folder := range adminFolders.Folders {
		assert.NotEqual(t, "/svc/allowed/brand-new-dir", folder.Path)
	}
}
