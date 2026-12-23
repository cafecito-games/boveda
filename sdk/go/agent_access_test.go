// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package client_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	client "github.com/cafecito-games/boveda/sdk/go"
)

func TestAgentAccessAndOperationWireEnums(t *testing.T) {
	validCeilings := []string{
		client.AgentAccessMetadata,
		client.AgentAccessRead,
		client.AgentAccessWrite,
		client.AgentAccessReadWrite,
	}
	for _, ceiling := range validCeilings {
		assert.True(t, client.ValidAgentAccess(ceiling), "expected valid ceiling %q", ceiling)
	}
	for _, invalid := range []string{"", "admin", "all", "*", "METADATA", "read-write"} {
		assert.False(t, client.ValidAgentAccess(invalid), "expected invalid ceiling %q", invalid)
	}

	validOperations := []string{
		client.OperationFolderList,
		client.OperationFolderCreate,
		client.OperationFolderDelete,
		client.OperationSecretList,
		client.OperationSecretListValues,
		client.OperationSecretRead,
		client.OperationSecretPut,
		client.OperationSecretDelete,
		client.OperationSecretVersions,
		client.OperationSecretVersionsValues,
		client.OperationSecretRollback,
		client.OperationAdmin,
	}
	for _, operation := range validOperations {
		assert.True(t, client.ValidOperation(operation), "expected valid operation %q", operation)
	}
	for _, invalid := range []string{"", "secret.write", "secret.get", "unknown", "*"} {
		assert.False(t, client.ValidOperation(invalid), "expected invalid operation %q", invalid)
	}
}

func TestHealthAndStatusCapabilities(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/v1/healthz":
			writeJSON(t, writer, http.StatusOK, client.HealthResponse{
				Status:       "ok",
				Listener:     client.ListenerWorkload,
				Version:      "1.2.0",
				Capabilities: []string{client.CapabilityAgentAccess},
			})
		case "/v1/admin/status":
			writeJSON(t, writer, http.StatusOK, client.VaultStatusResponse{
				Version:      "1.2.0",
				Capabilities: []string{client.CapabilityAgentAccess},
				ActiveKEKID:  "kek-v1",
			})
		case "/v1/auth/whoami":
			writeJSON(t, writer, http.StatusOK, client.WhoAmIResponse{
				IdentityID:   "agent-ro",
				IdentityName: "agent-ro",
				AuthType:     client.AuthTypeUniversal,
				AuthMethod:   "universal",
				AgentAccess:  client.AgentAccessMetadata,
				NetworkScope: client.NetworkScopePrivateOnly,
				Listener:     client.ListenerAdmin,
				Policies:     []client.PolicyRule{},
			})
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()

	apiClient, err := client.New(server.URL,
		client.WithHTTPClient(server.Client()),
		client.WithToken("admin-tok"),
	)
	require.NoError(t, err)
	ctx := context.Background()

	health, err := apiClient.Health(ctx)
	require.NoError(t, err)
	assert.True(t, health.HasCapability(client.CapabilityAgentAccess))
	assert.False(t, health.HasCapability("nonexistent"))

	status, err := apiClient.Status(ctx)
	require.NoError(t, err)
	assert.True(t, status.HasCapability(client.CapabilityAgentAccess))
	assert.False(t, status.HasCapability("nonexistent"))

	require.NoError(t, apiClient.RequireCapability(ctx, client.CapabilityAgentAccess))

	err = apiClient.RequireCapability(ctx, "future_feature")
	require.Error(t, err)
	assert.True(t, client.IsUnsupportedCapability(err))
	require.ErrorIs(t, err, client.ErrUnsupportedCapability)
	var capErr *client.UnsupportedCapabilityError
	require.ErrorAs(t, err, &capErr)
	assert.Equal(t, "future_feature", capErr.Capability)
	assert.Equal(t, "1.2.0", capErr.ServerVersion)

	err = apiClient.RequireCapability(ctx, "   ")
	require.Error(t, err)

	who, err := apiClient.WhoAmI(ctx)
	require.NoError(t, err)
	assert.Equal(t, client.AgentAccessMetadata, who.AgentAccess)
}

func TestOldServerBlocksRestrictedIdentityMutationsBeforeRequest(t *testing.T) {
	var createCalls atomic.Int32
	var updateCalls atomic.Int32
	var policyCheckCalls atomic.Int32
	var statusCalls atomic.Int32

	oldServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch {
		case request.Method == http.MethodGet && request.URL.Path == "/v1/admin/status":
			statusCalls.Add(1)
			// Older server omits capabilities completely.
			writeJSON(t, writer, http.StatusOK, map[string]any{
				"version":        "0.9.0",
				"storage_driver": "memory",
				"active_kek_id":  "kek-v1",
			})
		case request.Method == http.MethodPost && request.URL.Path == "/v1/admin/identities":
			createCalls.Add(1)
			writeJSON(t, writer, http.StatusCreated, client.Identity{ID: "ordinary-1", Name: "ordinary-1"})
		case request.Method == http.MethodPatch && request.URL.Path == "/v1/admin/identities/id-1":
			updateCalls.Add(1)
			writeJSON(t, writer, http.StatusOK, client.Identity{ID: "id-1", Name: "renamed"})
		case request.Method == http.MethodPost && request.URL.Path == "/v1/admin/policies/check":
			policyCheckCalls.Add(1)
			writeJSON(t, writer, http.StatusOK, client.PolicyCheckResponse{Allowed: true, Reason: "allowed"})
		default:
			http.NotFound(writer, request)
		}
	}))
	defer oldServer.Close()

	apiClient, err := client.New(oldServer.URL,
		client.WithHTTPClient(oldServer.Client()),
		client.WithToken("admin-tok"),
	)
	require.NoError(t, err)
	ctx := context.Background()

	// Creating a restricted identity against an older server must fail closed before POST.
	_, err = apiClient.CreateIdentity(ctx, client.CreateIdentityRequest{
		Name:        "agent-1",
		AuthType:    client.AuthTypeUniversal,
		AgentAccess: client.AgentAccessMetadata,
	})
	require.Error(t, err)
	assert.True(t, client.IsUnsupportedCapability(err))
	assert.Equal(t, int32(0), createCalls.Load(), "old server must never receive restricted identity create")
	assert.Equal(t, int32(1), statusCalls.Load())

	// Updating agent_access (including empty string removal attempt) must fail closed before PATCH.
	narrowed := client.AgentAccessMetadata
	_, err = apiClient.UpdateIdentity(ctx, "id-1", client.UpdateIdentityRequest{
		AgentAccess: &narrowed,
	})
	require.Error(t, err)
	assert.True(t, client.IsUnsupportedCapability(err))
	assert.Equal(t, int32(0), updateCalls.Load(), "old server must never receive agent_access update")

	cleared := ""
	_, err = apiClient.UpdateIdentity(ctx, "id-1", client.UpdateIdentityRequest{
		AgentAccess: &cleared,
	})
	require.Error(t, err)
	assert.True(t, client.IsUnsupportedCapability(err))
	assert.Equal(t, int32(0), updateCalls.Load(), "old server must never receive agent_access clear update")

	// Policy check with operation selector must fail closed before POST against an older server.
	_, err = apiClient.CheckPolicy(ctx, client.PolicyCheckRequest{
		IdentityID:  "id-1",
		Operation:   client.OperationSecretPut,
		Project:     "app",
		Environment: "prod",
		Path:        "/cfg/KEY",
	})
	require.Error(t, err)
	assert.True(t, client.IsUnsupportedCapability(err))
	assert.Equal(t, int32(0), policyCheckCalls.Load(), "old server must never receive operation-scoped policy check")

	// Ordinary identity create, update, and action-only policy check remain unchanged with zero capability probes.
	statusBeforeOrdinary := statusCalls.Load()
	created, err := apiClient.CreateIdentity(ctx, client.CreateIdentityRequest{
		Name:     "ordinary-1",
		AuthType: client.AuthTypeUniversal,
	})
	require.NoError(t, err)
	assert.Equal(t, "ordinary-1", created.ID)
	assert.Equal(t, int32(1), createCalls.Load())

	newName := "renamed"
	updated, err := apiClient.UpdateIdentity(ctx, "id-1", client.UpdateIdentityRequest{
		Name: &newName,
	})
	require.NoError(t, err)
	assert.Equal(t, "renamed", updated.Name)
	assert.Equal(t, int32(1), updateCalls.Load())

	checked, err := apiClient.CheckPolicy(ctx, client.PolicyCheckRequest{
		IdentityID:  "id-1",
		Action:      client.ActionRead,
		Project:     "app",
		Environment: "prod",
		Path:        "/cfg/KEY",
	})
	require.NoError(t, err)
	assert.True(t, checked.Allowed)
	assert.Equal(t, int32(1), policyCheckCalls.Load())
	assert.Equal(t, statusBeforeOrdinary, statusCalls.Load(), "ordinary calls must not trigger capability probes")
}

func TestRestrictedIdentityRoundTripAndSilentDropProtection(t *testing.T) {
	var dropAgentAccess atomic.Bool
	var receivedCreate map[string]any
	var receivedUpdate map[string]any
	var receivedCheck map[string]any

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch {
		case request.Method == http.MethodGet && request.URL.Path == "/v1/admin/status":
			writeJSON(t, writer, http.StatusOK, client.VaultStatusResponse{
				Version:      "1.3.0",
				Capabilities: []string{client.CapabilityAgentAccess},
				ActiveKEKID:  "kek-v1",
			})
		case request.Method == http.MethodPost && request.URL.Path == "/v1/admin/identities":
			decodeJSON(t, request.Body, &receivedCreate)
			resp := client.Identity{
				ID:           "agent-rw",
				Name:         "agent-rw",
				AuthType:     client.AuthTypeUniversal,
				NetworkScope: client.NetworkScopePrivateOnly,
			}
			if !dropAgentAccess.Load() {
				resp.AgentAccess, _ = receivedCreate["agent_access"].(string)
			}
			writeJSON(t, writer, http.StatusCreated, resp)
		case request.Method == http.MethodPatch && request.URL.Path == "/v1/admin/identities/agent-rw":
			decodeJSON(t, request.Body, &receivedUpdate)
			resp := client.Identity{
				ID:           "agent-rw",
				Name:         "agent-rw",
				AuthType:     client.AuthTypeUniversal,
				NetworkScope: client.NetworkScopePrivateOnly,
			}
			if !dropAgentAccess.Load() {
				resp.AgentAccess, _ = receivedUpdate["agent_access"].(string)
			}
			writeJSON(t, writer, http.StatusOK, resp)
		case request.Method == http.MethodPost && request.URL.Path == "/v1/admin/policies/check":
			decodeJSON(t, request.Body, &receivedCheck)
			writeJSON(t, writer, http.StatusOK, client.PolicyCheckResponse{
				Allowed:     false,
				Reason:      "operation secret.rollback is denied by agent_access=write",
				Operation:   client.OperationSecretRollback,
				AgentAccess: client.AgentAccessWrite,
			})
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()

	apiClient, err := client.New(server.URL,
		client.WithHTTPClient(server.Client()),
		client.WithToken("admin-tok"),
	)
	require.NoError(t, err)
	ctx := context.Background()

	// Normal restricted create succeeds when capability is advertised and echoed.
	created, err := apiClient.CreateIdentity(ctx, client.CreateIdentityRequest{
		Name:        "agent-rw",
		AuthType:    client.AuthTypeUniversal,
		AgentAccess: client.AgentAccessReadWrite,
	})
	require.NoError(t, err)
	assert.Equal(t, client.AgentAccessReadWrite, created.AgentAccess)
	assert.Equal(t, client.AgentAccessReadWrite, receivedCreate["agent_access"])

	// Narrowing update succeeds when capability is advertised and echoed.
	narrowed := client.AgentAccessMetadata
	updated, err := apiClient.UpdateIdentity(ctx, "agent-rw", client.UpdateIdentityRequest{
		AgentAccess: &narrowed,
	})
	require.NoError(t, err)
	assert.Equal(t, client.AgentAccessMetadata, updated.AgentAccess)
	assert.Equal(t, client.AgentAccessMetadata, receivedUpdate["agent_access"])

	// Policy check with operation selector transmits operation and decodes operation + agent_access.
	checkResp, err := apiClient.CheckPolicy(ctx, client.PolicyCheckRequest{
		IdentityID:  "agent-rw",
		Action:      client.ActionWrite,
		Operation:   client.OperationSecretRollback,
		Project:     "app",
		Environment: "prod",
		Path:        "/cfg/KEY",
		Listener:    client.ListenerAdmin,
	})
	require.NoError(t, err)
	assert.False(t, checkResp.Allowed)
	assert.Equal(t, client.OperationSecretRollback, checkResp.Operation)
	assert.Equal(t, client.AgentAccessWrite, checkResp.AgentAccess)
	assert.Equal(t, client.OperationSecretRollback, receivedCheck["operation"])

	// Belt-and-suspenders: if a misbehaving server advertises the capability but drops agent_access, fail closed.
	dropAgentAccess.Store(true)
	_, err = apiClient.CreateIdentity(ctx, client.CreateIdentityRequest{
		Name:        "agent-rw",
		AuthType:    client.AuthTypeUniversal,
		AgentAccess: client.AgentAccessMetadata,
	})
	require.Error(t, err)
	assert.True(t, client.IsUnsupportedCapability(err))

	_, err = apiClient.UpdateIdentity(ctx, "agent-rw", client.UpdateIdentityRequest{
		AgentAccess: &narrowed,
	})
	require.Error(t, err)
	assert.True(t, client.IsUnsupportedCapability(err))

	// Verify omitempty on ordinary JSON payloads.
	rawOrdinary, err := json.Marshal(client.CreateIdentityRequest{
		Name:     "ordinary",
		AuthType: client.AuthTypeUniversal,
	})
	require.NoError(t, err)
	assert.NotContains(t, string(rawOrdinary), "agent_access")
}
