// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	client "github.com/cafecito-games/boveda/sdk/go"
	"github.com/cafecito-games/boveda/server/internal/auth"
	"github.com/cafecito-games/boveda/server/internal/config"
	"github.com/cafecito-games/boveda/server/internal/model"
)

type operationParityCase struct {
	operation model.Operation
	action    model.Action
	path      string
	runHTTP   func(t *testing.T, httpClient *http.Client, baseURL, token string) int
	runSDK    func(ctx context.Context, sdkClient *client.Client) error
}

func TestAgentAccessCeilingsHTTPAndSDKParityWithSimulationAndAudit(t *testing.T) {
	t.Parallel()

	const syntheticSentinel = "SYNTHETIC-SECRET-SENTINEL-87-NEVER-AUDIT"

	// Enable allow_admin_on_workload on a second harness to verify restricted identities
	// are denied admin routes on BOTH listeners even when admin routes are mounted on workload.
	harness := newTestHarness(t, nil, "", nil, func(cfg *config.Config) {
		cfg.Server.AllowAdminOnWorkload = true
		cfg.Server.TrustedProxies = []string{"127.0.0.1/32"}
	})

	ctx := context.Background()
	adminSDK, err := client.New(harness.adminServer.URL,
		client.WithHTTPClient(harness.adminServer.Client()),
		client.WithToken(testBootstrapToken),
	)
	require.NoError(t, err)

	// Verify positive capability advertisement on both listeners and admin status.
	health, err := adminSDK.Health(ctx)
	require.NoError(t, err)
	assert.True(t, health.HasCapability(client.CapabilityAgentAccess))

	workloadHealthClient, err := client.New(harness.workloadServer.URL, client.WithHTTPClient(harness.workloadServer.Client()))
	require.NoError(t, err)
	workloadHealth, err := workloadHealthClient.Health(ctx)
	require.NoError(t, err)
	assert.True(t, workloadHealth.HasCapability(client.CapabilityAgentAccess))

	status, err := adminSDK.Status(ctx)
	require.NoError(t, err)
	assert.True(t, status.HasCapability(client.CapabilityAgentAccess))

	// Seed project, folders, and multi-version secret with synthetic sentinel payload.
	_, err = adminSDK.CreateProject(ctx, client.CreateProjectRequest{
		Slug:         "app",
		Environments: []string{"prod"},
	})
	require.NoError(t, err)
	_, err = adminSDK.CreateFolder(ctx, "app", "prod", "/cfg")
	require.NoError(t, err)
	_, err = adminSDK.CreateFolder(ctx, "app", "prod", "/cfg/sub")
	require.NoError(t, err)
	_, err = adminSDK.PutSecret(ctx, "app", "prod", "API_KEY", client.PutSecretRequest{
		Path:  "/cfg",
		Value: syntheticSentinel + "-v1",
	})
	require.NoError(t, err)
	_, err = adminSDK.PutSecret(ctx, "app", "prod", "API_KEY", client.PutSecretRequest{
		Path:  "/cfg",
		Value: syntheticSentinel + "-v2",
	})
	require.NoError(t, err)

	// Shared table-driven operation matrix executed against:
	// (1) POST /v1/admin/policies/check simulation,
	// (2) direct HTTP requests, and
	// (3) Go SDK calls.
	operationCases := []operationParityCase{
		{
			operation: model.OperationFolderList,
			action:    model.ActionList,
			path:      "/cfg",
			runHTTP: func(t *testing.T, httpClient *http.Client, baseURL, token string) int {
				resp, _ := doJSONRequest(t, httpClient, http.MethodGet, baseURL+"/v1/projects/app/envs/prod/folders?path=/cfg&recursive=true", token, nil)
				return resp.StatusCode
			},
			runSDK: func(ctx context.Context, sdkClient *client.Client) error {
				_, callErr := sdkClient.ListFolders(ctx, "app", "prod", "/cfg", true)
				return callErr
			},
		},
		{
			operation: model.OperationSecretList,
			action:    model.ActionList,
			path:      "/cfg",
			runHTTP: func(t *testing.T, httpClient *http.Client, baseURL, token string) int {
				resp, _ := doJSONRequest(t, httpClient, http.MethodGet, baseURL+"/v1/projects/app/envs/prod/secrets?path=/cfg&recursive=true&include_values=false", token, nil)
				return resp.StatusCode
			},
			runSDK: func(ctx context.Context, sdkClient *client.Client) error {
				_, callErr := sdkClient.ListSecrets(ctx, "app", "prod", "/cfg", true, false)
				return callErr
			},
		},
		{
			operation: model.OperationSecretVersions,
			action:    model.ActionList,
			path:      "/cfg/API_KEY",
			runHTTP: func(t *testing.T, httpClient *http.Client, baseURL, token string) int {
				resp, _ := doJSONRequest(t, httpClient, http.MethodGet, baseURL+"/v1/projects/app/envs/prod/secrets/API_KEY/versions?path=/cfg&include_values=false", token, nil)
				return resp.StatusCode
			},
			runSDK: func(ctx context.Context, sdkClient *client.Client) error {
				_, callErr := sdkClient.ListSecretVersions(ctx, "app", "prod", "/cfg", "API_KEY", false)
				return callErr
			},
		},
		{
			operation: model.OperationSecretListValues,
			action:    model.ActionRead,
			path:      "/cfg",
			runHTTP: func(t *testing.T, httpClient *http.Client, baseURL, token string) int {
				resp, _ := doJSONRequest(t, httpClient, http.MethodGet, baseURL+"/v1/projects/app/envs/prod/secrets?path=/cfg&recursive=true&include_values=true", token, nil)
				return resp.StatusCode
			},
			runSDK: func(ctx context.Context, sdkClient *client.Client) error {
				_, callErr := sdkClient.ListSecrets(ctx, "app", "prod", "/cfg", true, true)
				return callErr
			},
		},
		{
			operation: model.OperationSecretRead,
			action:    model.ActionRead,
			path:      "/cfg/API_KEY",
			runHTTP: func(t *testing.T, httpClient *http.Client, baseURL, token string) int {
				resp, _ := doJSONRequest(t, httpClient, http.MethodGet, baseURL+"/v1/projects/app/envs/prod/secrets/API_KEY?path=/cfg", token, nil)
				return resp.StatusCode
			},
			runSDK: func(ctx context.Context, sdkClient *client.Client) error {
				_, callErr := sdkClient.GetSecret(ctx, "app", "prod", "/cfg", "API_KEY", 0)
				return callErr
			},
		},
		{
			operation: model.OperationSecretVersionsValues,
			action:    model.ActionRead,
			path:      "/cfg/API_KEY",
			runHTTP: func(t *testing.T, httpClient *http.Client, baseURL, token string) int {
				resp, _ := doJSONRequest(t, httpClient, http.MethodGet, baseURL+"/v1/projects/app/envs/prod/secrets/API_KEY/versions?path=/cfg&include_values=true", token, nil)
				return resp.StatusCode
			},
			runSDK: func(ctx context.Context, sdkClient *client.Client) error {
				_, callErr := sdkClient.ListSecretVersions(ctx, "app", "prod", "/cfg", "API_KEY", true)
				return callErr
			},
		},
		{
			operation: model.OperationSecretPut,
			action:    model.ActionWrite,
			path:      "/cfg/WRITABLE",
			runHTTP: func(t *testing.T, httpClient *http.Client, baseURL, token string) int {
				resp, _ := doJSONRequest(t, httpClient, http.MethodPut, baseURL+"/v1/projects/app/envs/prod/secrets/WRITABLE", token, model.PutSecretRequest{
					Path:  "/cfg",
					Value: syntheticSentinel + "-put",
				})
				return resp.StatusCode
			},
			runSDK: func(ctx context.Context, sdkClient *client.Client) error {
				_, callErr := sdkClient.PutSecret(ctx, "app", "prod", "WRITABLE", client.PutSecretRequest{
					Path:  "/cfg",
					Value: syntheticSentinel + "-put-sdk",
				})
				return callErr
			},
		},
		{
			operation: model.OperationFolderCreate,
			action:    model.ActionWrite,
			path:      "/cfg/created-by-test",
			runHTTP: func(t *testing.T, httpClient *http.Client, baseURL, token string) int {
				resp, _ := doJSONRequest(t, httpClient, http.MethodPost, baseURL+"/v1/projects/app/envs/prod/folders", token, model.CreateFolderRequest{
					Path: "/cfg/created-by-test",
				})
				return resp.StatusCode
			},
			runSDK: func(ctx context.Context, sdkClient *client.Client) error {
				_, callErr := sdkClient.CreateFolder(ctx, "app", "prod", "/cfg/created-by-test-sdk")
				return callErr
			},
		},
		{
			operation: model.OperationSecretRollback,
			action:    model.ActionWrite,
			path:      "/cfg/API_KEY",
			runHTTP: func(t *testing.T, httpClient *http.Client, baseURL, token string) int {
				resp, _ := doJSONRequest(t, httpClient, http.MethodPost, baseURL+"/v1/projects/app/envs/prod/secrets/API_KEY/rollback", token, model.RollbackSecretRequest{
					Path:          "/cfg",
					TargetVersion: 1,
				})
				return resp.StatusCode
			},
			runSDK: func(ctx context.Context, sdkClient *client.Client) error {
				_, callErr := sdkClient.RollbackSecret(ctx, "app", "prod", "API_KEY", client.RollbackSecretRequest{
					Path:          "/cfg",
					TargetVersion: 1,
				})
				return callErr
			},
		},
		{
			operation: model.OperationSecretDelete,
			action:    model.ActionDelete,
			path:      "/cfg/API_KEY",
			runHTTP: func(t *testing.T, httpClient *http.Client, baseURL, token string) int {
				resp, _ := doJSONRequest(t, httpClient, http.MethodDelete, baseURL+"/v1/projects/app/envs/prod/secrets/API_KEY?path=/cfg", token, nil)
				return resp.StatusCode
			},
			runSDK: func(ctx context.Context, sdkClient *client.Client) error {
				return sdkClient.DeleteSecret(ctx, "app", "prod", "/cfg", "API_KEY")
			},
		},
		{
			operation: model.OperationFolderDelete,
			action:    model.ActionDelete,
			path:      "/cfg/sub",
			runHTTP: func(t *testing.T, httpClient *http.Client, baseURL, token string) int {
				resp, _ := doJSONRequest(t, httpClient, http.MethodDelete, baseURL+"/v1/projects/app/envs/prod/folders?path=/cfg/sub", token, nil)
				return resp.StatusCode
			},
			runSDK: func(ctx context.Context, sdkClient *client.Client) error {
				return sdkClient.DeleteFolder(ctx, "app", "prod", "/cfg/sub", false)
			},
		},
		{
			operation: model.OperationAdmin,
			action:    model.ActionAdmin,
			path:      "/",
			runHTTP: func(t *testing.T, httpClient *http.Client, baseURL, token string) int {
				resp, _ := doJSONRequest(t, httpClient, http.MethodGet, baseURL+"/v1/admin/status", token, nil)
				return resp.StatusCode
			},
			runSDK: func(ctx context.Context, sdkClient *client.Client) error {
				_, callErr := sdkClient.Status(ctx)
				return callErr
			},
		},
	}

	require.Len(t, operationCases, len(model.AllOperationSpecs()), "live test matrix must cover every operation in model.AllOperationSpecs")

	// Test every restricted ceiling against the complete operation matrix.
	for _, ceiling := range model.AllAgentAccessValues() {
		t.Run("ceiling="+string(ceiling), func(t *testing.T) {
			identityID := "agent-" + string(ceiling)
			created, createErr := adminSDK.CreateIdentity(ctx, client.CreateIdentityRequest{
				ID:           identityID,
				Name:         identityID,
				AuthType:     client.AuthTypeUniversal,
				AgentAccess:  string(ceiling),
				NetworkScope: client.NetworkScopePrivateOnly,
				Policies: []client.PolicyRule{{
					Effect:       client.PolicyEffectAllow,
					Projects:     []string{"app"},
					Environments: []string{"prod"},
					Paths:        []string{"/cfg/**"},
					Actions:      []string{client.ActionList, client.ActionRead, client.ActionWrite, client.ActionDelete},
				}},
			})
			require.NoError(t, createErr)
			assert.Equal(t, string(ceiling), created.AgentAccess)

			minted, secretErr := adminSDK.CreateClientSecret(ctx, identityID, client.CreateClientSecretRequest{})
			require.NoError(t, secretErr)

			agentSDK, sdkErr := client.New(harness.adminServer.URL,
				client.WithHTTPClient(harness.adminServer.Client()),
				client.WithUniversalAuth(identityID, minted.ClientSecret),
			)
			require.NoError(t, sdkErr)

			// Verify sanitized whoami exposes agent_access.
			who, whoErr := agentSDK.WhoAmI(ctx)
			require.NoError(t, whoErr)
			assert.Equal(t, string(ceiling), who.AgentAccess)
			assert.False(t, who.IsAdmin)

			// Mint direct bearer token for raw HTTP checks.
			tokenResp, loginErr := agentSDK.LoginUniversal(ctx, identityID, minted.ClientSecret)
			require.NoError(t, loginErr)

			// Ambiguous action="write" without operation MUST fail simulation with 400 invalid_input.
			_, ambigErr := adminSDK.CheckPolicy(ctx, client.PolicyCheckRequest{
				IdentityID:  identityID,
				Action:      client.ActionWrite,
				Project:     "app",
				Environment: "prod",
				Path:        "/cfg/API_KEY",
				Listener:    client.ListenerAdmin,
			})
			require.Error(t, ambigErr)
			var ambigAPIErr *client.APIError
			require.ErrorAs(t, ambigErr, &ambigAPIErr)
			assert.Equal(t, http.StatusBadRequest, ambigAPIErr.StatusCode)

			for _, testCase := range operationCases {
				spec, ok := model.LookupOperation(testCase.operation)
				require.True(t, ok)
				wantAllowed := spec.AllowsAgentAccess(ceiling)

				// 1. Policy simulation via POST /v1/admin/policies/check.
				simResp, simErr := adminSDK.CheckPolicy(ctx, client.PolicyCheckRequest{
					IdentityID:  identityID,
					Action:      string(testCase.action),
					Operation:   string(testCase.operation),
					Project:     "app",
					Environment: "prod",
					Path:        testCase.path,
					Listener:    client.ListenerAdmin,
				})
				require.NoError(t, simErr, "simulation failed for op=%s", testCase.operation)
				assert.Equal(t, wantAllowed, simResp.Allowed, "simulation mismatch for ceiling=%s op=%s reason=%s", ceiling, testCase.operation, simResp.Reason)
				assert.Equal(t, string(testCase.operation), simResp.Operation)
				assert.Equal(t, string(ceiling), simResp.AgentAccess)

				// 2. Direct HTTP execution against Admin Listener.
				httpStatus := testCase.runHTTP(t, harness.adminServer.Client(), harness.adminServer.URL, tokenResp.AccessToken)
				if wantAllowed {
					assert.True(t, httpStatus >= 200 && httpStatus < 300, "direct HTTP expected 2xx for ceiling=%s op=%s, got %d", ceiling, testCase.operation, httpStatus)
				} else {
					assert.Equal(t, http.StatusForbidden, httpStatus, "direct HTTP expected 403 for ceiling=%s op=%s", ceiling, testCase.operation)
				}

				// 3. SDK execution against Admin Listener.
				sdkCallErr := testCase.runSDK(ctx, agentSDK)
				if wantAllowed {
					require.NoError(t, sdkCallErr, "SDK expected success for ceiling=%s op=%s", ceiling, testCase.operation)
				} else {
					assert.True(t, client.IsForbidden(sdkCallErr), "SDK expected 403 for ceiling=%s op=%s, got %v", ceiling, testCase.operation, sdkCallErr)
				}
			}

			// Restricted identity is also denied on the Workload Listener (private_only + admin route check).
			workloadResp, _ := doJSONRequest(t, harness.workloadServer.Client(), http.MethodGet, harness.workloadServer.URL+"/v1/admin/status", tokenResp.AccessToken, nil)
			assert.Equal(t, http.StatusForbidden, workloadResp.StatusCode)

			// Implicit folder creation via PutSecret(create_folders=true) into missing folder is denied for all ceilings.
			implicitResp, _ := doJSONRequest(t, harness.adminServer.Client(), http.MethodPut, harness.adminServer.URL+"/v1/projects/app/envs/prod/secrets/NEW", tokenResp.AccessToken, model.PutSecretRequest{
				Path:          "/cfg/does-not-exist",
				Value:         syntheticSentinel + "-implicit",
				CreateFolders: true,
			})
			assert.Equal(t, http.StatusForbidden, implicitResp.StatusCode)
		})
	}

	// Ordinary identity remains completely unaffected (can create folders, rollback, delete).
	ordinary, err := adminSDK.CreateIdentity(ctx, client.CreateIdentityRequest{
		ID:           "ordinary-svc",
		Name:         "ordinary-svc",
		AuthType:     client.AuthTypeUniversal,
		NetworkScope: client.NetworkScopePrivateOnly,
		Policies: []client.PolicyRule{{
			Effect:       client.PolicyEffectAllow,
			Projects:     []string{"app"},
			Environments: []string{"prod"},
			Paths:        []string{"/cfg/**"},
			Actions:      []string{client.ActionAll},
		}},
	})
	require.NoError(t, err)
	assert.Empty(t, ordinary.AgentAccess)
	ordinarySecret, err := adminSDK.CreateClientSecret(ctx, ordinary.ID, client.CreateClientSecretRequest{})
	require.NoError(t, err)
	ordinarySDK, err := client.New(harness.adminServer.URL,
		client.WithHTTPClient(harness.adminServer.Client()),
		client.WithUniversalAuth(ordinary.ID, ordinarySecret.ClientSecret),
	)
	require.NoError(t, err)
	_, err = ordinarySDK.CreateFolder(ctx, "app", "prod", "/cfg/ordinary-folder")
	require.NoError(t, err)
	_, err = ordinarySDK.RollbackSecret(ctx, "app", "prod", "API_KEY", client.RollbackSecretRequest{Path: "/cfg", TargetVersion: 1})
	require.NoError(t, err)
	require.NoError(t, ordinarySDK.DeleteFolder(ctx, "app", "prod", "/cfg/ordinary-folder", false))

	// Verify audit events contain safe denial reasons and NEVER leak synthetic secret values.
	auditResp, err := adminSDK.QueryAudit(ctx, client.AuditFilter{Limit: 500})
	require.NoError(t, err)
	require.NotEmpty(t, auditResp.Events)

	sawAgentDenial := false
	for _, event := range auditResp.Events {
		encoded, marshalErr := json.Marshal(event)
		require.NoError(t, marshalErr)
		assert.NotContains(t, string(encoded), syntheticSentinel, "audit event must never leak secret values")
		if event.Outcome == "denied" && strings.Contains(event.Detail, "denied by agent_access=") {
			sawAgentDenial = true
		}
	}
	assert.True(t, sawAgentDenial, "expected at least one audit event recording safe agent_access denial reason")
}

func TestPublicOIDCRestrictedAgentOnWorkloadListenerAndCIDR(t *testing.T) {
	t.Parallel()

	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	jwksServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(writer).Encode(map[string]any{
				"issuer":   "http://" + request.Host,
				"jwks_uri": "http://" + request.Host + "/jwks",
			})
		case "/jwks":
			_ = json.NewEncoder(writer).Encode(map[string]any{
				"keys": []map[string]any{{
					"kty": "OKP",
					"crv": "Ed25519",
					"kid": "k1",
					"x":   base64.RawURLEncoding.EncodeToString(publicKey),
				}},
			})
		default:
			http.NotFound(writer, request)
		}
	}))
	defer jwksServer.Close()

	verifier := auth.NewOIDCVerifier(jwksServer.Client(), auth.OIDCEndpointPolicy{AllowInsecureHTTP: true})
	harness := newTestHarness(t, nil, "", verifier, func(cfg *config.Config) {
		cfg.Server.AllowAdminOnWorkload = true
		cfg.Server.TrustedProxies = []string{"127.0.0.1/32"}
		cfg.Auth.OIDC.AllowInsecureIssuers = true
	})

	ctx := context.Background()
	adminSDK, err := client.New(harness.adminServer.URL,
		client.WithHTTPClient(harness.adminServer.Client()),
		client.WithToken(testBootstrapToken),
	)
	require.NoError(t, err)

	_, err = adminSDK.CreateProject(ctx, client.CreateProjectRequest{
		Slug:         "app",
		Environments: []string{"prod"},
	})
	require.NoError(t, err)
	_, err = adminSDK.CreateFolder(ctx, "app", "prod", "/ci")
	require.NoError(t, err)
	_, err = adminSDK.PutSecret(ctx, "app", "prod", "DEPLOY_KEY", client.PutSecretRequest{
		Path:  "/ci",
		Value: "ci-read-secret",
	})
	require.NoError(t, err)

	// Explicitly configured public read OIDC agent with CIDR allowlist for hosted runners.
	oidcIdentity, err := adminSDK.CreateIdentity(ctx, client.CreateIdentityRequest{
		ID:           "gha-agent-read",
		Name:         "gha-agent-read",
		AuthType:     client.AuthTypeOIDC,
		AgentAccess:  client.AgentAccessRead,
		NetworkScope: client.NetworkScopeAny,
		AllowedCIDRs: []string{"203.0.113.0/24"},
		Policies: []client.PolicyRule{{
			Effect:       client.PolicyEffectAllow,
			Projects:     []string{"app"},
			Environments: []string{"prod"},
			Paths:        []string{"/ci/**"},
			Actions:      []string{client.ActionList, client.ActionRead, client.ActionWrite},
		}},
		OIDC: &client.OIDCConfig{
			Provider: "github",
			Issuer:   jwksServer.URL,
			JWKSURL:  jwksServer.URL + "/jwks",
			Audience: "https://boveda.example.com",
			Claims:   map[string][]string{"repository": {"cafecito-games/boveda"}},
		},
	})
	require.NoError(t, err)
	assert.Equal(t, client.NetworkScopeAny, oidcIdentity.NetworkScope)
	assert.Equal(t, client.AgentAccessRead, oidcIdentity.AgentAccess)

	now := time.Now().UTC()
	signedJWT := signTestEdDSAJWT(t, privateKey, "k1", map[string]any{
		"iss":        jwksServer.URL,
		"aud":        "https://boveda.example.com",
		"sub":        "repo:cafecito-games/boveda:ref:refs/heads/main",
		"repository": "cafecito-games/boveda",
		"iat":        now.Unix(),
		"exp":        now.Add(5 * time.Minute).Unix(),
	})

	// Disallowed source IP is rejected by allowed_cidrs on Workload Listener.
	reqBadIP, err := http.NewRequestWithContext(ctx, http.MethodPost, harness.workloadServer.URL+"/v1/auth/oidc/login", strings.NewReader(`{"identity_id":"gha-agent-read","jwt":"`+signedJWT+`"}`))
	require.NoError(t, err)
	reqBadIP.Header.Set("Content-Type", "application/json")
	reqBadIP.Header.Set("X-Forwarded-For", "198.51.100.10")
	respBadIP, err := harness.workloadServer.Client().Do(reqBadIP)
	require.NoError(t, err)
	_ = respBadIP.Body.Close()
	assert.Equal(t, http.StatusForbidden, respBadIP.StatusCode)

	// Allowed source IP logs in on Workload Listener, reads secrets, and is denied puts and admin routes.
	reqGoodIP, err := http.NewRequestWithContext(ctx, http.MethodPost, harness.workloadServer.URL+"/v1/auth/oidc/login", strings.NewReader(`{"identity_id":"gha-agent-read","jwt":"`+signedJWT+`"}`))
	require.NoError(t, err)
	reqGoodIP.Header.Set("Content-Type", "application/json")
	reqGoodIP.Header.Set("X-Forwarded-For", "203.0.113.42")
	respGoodIP, err := harness.workloadServer.Client().Do(reqGoodIP)
	require.NoError(t, err)
	var tokenResp client.TokenResponse
	require.NoError(t, json.NewDecoder(respGoodIP.Body).Decode(&tokenResp))
	_ = respGoodIP.Body.Close()
	require.Equal(t, http.StatusOK, respGoodIP.StatusCode)
	assert.LessOrEqual(t, int(tokenResp.ExpiresAt.Sub(now).Seconds()), model.AgentMaxTokenTTLSeconds+5)
	assert.LessOrEqual(t, int(tokenResp.MaxExpiresAt.Sub(now).Seconds()), model.AgentMaxLifetimeSeconds+5)

	doWorkloadAsAllowedIP := func(method, path string, body string) int {
		t.Helper()
		var reader *strings.Reader
		if body != "" {
			reader = strings.NewReader(body)
		} else {
			reader = strings.NewReader("")
		}
		req, reqErr := http.NewRequestWithContext(ctx, method, harness.workloadServer.URL+path, reader)
		require.NoError(t, reqErr)
		req.Header.Set("Authorization", "Bearer "+tokenResp.AccessToken)
		req.Header.Set("X-Forwarded-For", "203.0.113.42")
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, doErr := harness.workloadServer.Client().Do(req)
		require.NoError(t, doErr)
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	assert.Equal(t, http.StatusOK, doWorkloadAsAllowedIP(http.MethodGet, "/v1/projects/app/envs/prod/secrets/DEPLOY_KEY?path=/ci", ""))
	assert.Equal(t, http.StatusForbidden, doWorkloadAsAllowedIP(http.MethodPut, "/v1/projects/app/envs/prod/secrets/DEPLOY_KEY", `{"path":"/ci","value":"mutated"}`))
	assert.Equal(t, http.StatusForbidden, doWorkloadAsAllowedIP(http.MethodGet, "/v1/admin/status", ""))
}

func signTestEdDSAJWT(t *testing.T, privateKey ed25519.PrivateKey, keyID string, claims map[string]any) string {
	t.Helper()
	headerJSON, err := json.Marshal(map[string]any{"alg": "EdDSA", "typ": "JWT", "kid": keyID})
	require.NoError(t, err)
	claimsJSON, err := json.Marshal(claims)
	require.NoError(t, err)
	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." + base64.RawURLEncoding.EncodeToString(claimsJSON)
	signature := ed25519.Sign(privateKey, []byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(signature)
}
