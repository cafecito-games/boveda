// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultRequestTimeout = 20 * time.Second
	defaultMaxAttempts    = 4
	defaultRetryBaseDelay = 250 * time.Millisecond
	maxErrorBodyLength    = 512

	// defaultMaxResponseBytes bounds how much of a response body is buffered, so a
	// server or anything able to answer for it cannot exhaust the client's memory.
	defaultMaxResponseBytes int64 = 32 << 20 // 32 MiB
)

// ErrResponseTooLarge is returned when a response body exceeds the client's limit.
var ErrResponseTooLarge = errors.New("boveda client: response body exceeds the configured limit")

// Option configures a Boveda API Client.
type Option func(*Client)

// WithBaseURL overrides the Boveda server base URL.
// Empty or whitespace-only values are ignored.
func WithBaseURL(baseURL string) Option {
	return func(client *Client) {
		if seeded := normalizeBaseURLSeed(baseURL); seeded != "" {
			client.baseURL = seeded
		}
	}
}

// WithHTTPClient overrides the underlying net/http client used for API and OIDC requests.
func WithHTTPClient(httpClient *http.Client) Option {
	return func(client *Client) {
		if httpClient != nil {
			client.httpClient = httpClient
		}
	}
}

// WithRequestTimeout sets the per-attempt timeout for HTTP requests.
func WithRequestTimeout(timeout time.Duration) Option {
	return func(client *Client) {
		if timeout > 0 {
			client.requestTimeout = timeout
		}
	}
}

// WithMaxAttempts sets the maximum number of HTTP attempts for retryable failures.
func WithMaxAttempts(attempts int) Option {
	return func(client *Client) {
		if attempts > 0 {
			client.maxAttempts = attempts
		}
	}
}

// WithRetryBaseDelay sets the base delay used for exponential backoff between retry attempts.
func WithRetryBaseDelay(delay time.Duration) Option {
	return func(client *Client) {
		if delay >= 0 {
			client.retryBaseDelay = delay
		}
	}
}

// WithMaxResponseBytes sets the maximum response body size the client will buffer.
// A larger body fails with ErrResponseTooLarge. Values of zero or less are ignored.
func WithMaxResponseBytes(limit int64) Option {
	return func(client *Client) {
		if limit > 0 {
			client.maxResponseBytes = limit
		}
	}
}

// WithFolderCache enables or disables per-folder secret value caching across GetSecret and ListSecrets calls.
func WithFolderCache(enabled bool) Option {
	return func(client *Client) {
		client.folderCacheEnabled = enabled
	}
}

type cachedFolder struct {
	items  []SecretItem
	byName map[string]SecretItem
}

// Client is the public Go SDK client for Boveda's /v1 HTTP API.
type Client struct {
	baseURL            string
	httpClient         *http.Client
	requestTimeout     time.Duration
	maxAttempts        int
	retryBaseDelay     time.Duration
	authenticator      Authenticator
	folderCacheEnabled bool
	maxResponseBytes   int64

	profileName     string
	profileExplicit bool
	profileFile     string

	mu          sync.Mutex
	accessToken string
	folderCache map[string]cachedFolder
}

func normalizeBaseURLSeed(baseURL string) string {
	trimmed := strings.TrimSpace(baseURL)
	if trimmed == "" {
		return ""
	}
	if normalized := strings.TrimRight(trimmed, "/"); normalized != "" {
		return normalized
	}
	return trimmed
}

func newDefaultClient(baseURL string) *Client {
	return &Client{
		baseURL:          normalizeBaseURLSeed(baseURL),
		httpClient:       &http.Client{},
		requestTimeout:   defaultRequestTimeout,
		maxAttempts:      defaultMaxAttempts,
		retryBaseDelay:   defaultRetryBaseDelay,
		maxResponseBytes: defaultMaxResponseBytes,
		folderCache:      make(map[string]cachedFolder),
	}
}

func (c *Client) applyOptions(options []Option) {
	for _, option := range options {
		if option != nil {
			option(c)
		}
	}
}

func validateBaseURL(baseURL string) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	parsed, err := url.Parse(trimmed)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return "", fmt.Errorf("boveda client: invalid base URL %q (must be http or https)", baseURL)
	}
	return trimmed, nil
}

// New constructs a Boveda API client targeting baseURL.
func New(baseURL string, options ...Option) (*Client, error) {
	apiClient := newDefaultClient(baseURL)
	apiClient.applyOptions(options)

	if apiClient.profileExplicit {
		loaded, err := loadSelectedProfile(apiClient.profileFile, apiClient.profileName, true)
		if err != nil {
			return nil, err
		}
		if loaded.profile != nil {
			if apiClient.baseURL == "" {
				apiClient.baseURL = strings.TrimSpace(loaded.profile.URL)
			}
			if apiClient.authenticator == nil {
				authenticator, err := resolveProfileAuthenticator(loaded.profileName, *loaded.profile, false)
				if err != nil {
					return nil, err
				}
				if authenticator == nil {
					return nil, fmt.Errorf("boveda client: profile %q has no credentials configured", loaded.profileName)
				}
				apiClient.authenticator = authenticator
			}
		}
	}

	normalized, err := validateBaseURL(apiClient.baseURL)
	if err != nil {
		return nil, err
	}
	apiClient.baseURL = normalized
	return apiClient, nil
}

// BaseURL returns the normalized Boveda server base URL without a trailing slash.
func (c *Client) BaseURL() string {
	return c.baseURL
}

// SetToken replaces the client's cached bearer access token.
func (c *Client) SetToken(token string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.accessToken = strings.TrimSpace(token)
}

// Health calls GET /v1/healthz.
func (c *Client) Health(ctx context.Context) (HealthResponse, error) {
	var response HealthResponse
	err := c.doJSON(ctx, http.MethodGet, "/v1/healthz", nil, nil, "", &response)
	return response, err
}

// Ready calls GET /v1/readyz.
func (c *Client) Ready(ctx context.Context) (HealthResponse, error) {
	var response HealthResponse
	err := c.doJSON(ctx, http.MethodGet, "/v1/readyz", nil, nil, "", &response)
	return response, err
}

// LoginUniversal exchanges Universal Auth credentials for a short-lived token.
func (c *Client) LoginUniversal(ctx context.Context, clientID, clientSecret string) (TokenResponse, error) {
	request := LoginUniversalRequest{
		ClientID:     clientID,
		ClientSecret: clientSecret,
	}
	var response TokenResponse
	err := c.doJSON(ctx, http.MethodPost, "/v1/auth/universal/login", nil, request, "", &response)
	return response, err
}

// LoginOIDC exchanges an OIDC JWT for a short-lived Boveda token.
func (c *Client) LoginOIDC(ctx context.Context, identityID, rawJWT string) (TokenResponse, error) {
	request := LoginOIDCRequest{
		IdentityID: identityID,
		JWT:        rawJWT,
	}
	var response TokenResponse
	err := c.doJSON(ctx, http.MethodPost, "/v1/auth/oidc/login", nil, request, "", &response)
	return response, err
}

// RenewToken renews the active bearer token up to its max_expires_at bound.
func (c *Client) RenewToken(ctx context.Context) (TokenResponse, error) {
	token, err := c.resolveToken(ctx, "")
	if err != nil {
		return TokenResponse{}, err
	}
	var response TokenResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v1/auth/token/renew", nil, nil, token, &response); err != nil {
		return TokenResponse{}, err
	}
	if strings.TrimSpace(response.AccessToken) != "" {
		c.SetToken(response.AccessToken)
	}
	return response, nil
}

// RevokeToken immediately revokes the active bearer token.
func (c *Client) RevokeToken(ctx context.Context) error {
	token, err := c.resolveToken(ctx, "")
	if err != nil {
		return err
	}
	if err := c.doJSON(ctx, http.MethodPost, "/v1/auth/token/revoke", nil, nil, token, nil); err != nil {
		return err
	}
	c.SetToken("")
	return nil
}

// WhoAmI returns metadata and effective policies for the authenticated caller.
func (c *Client) WhoAmI(ctx context.Context) (WhoAmIResponse, error) {
	var response WhoAmIResponse
	err := c.doAuthenticatedJSON(ctx, http.MethodGet, "/v1/auth/whoami", nil, nil, &response)
	return response, err
}

// ListFolders lists folders inside a project environment.
func (c *Client) ListFolders(ctx context.Context, project, environment, folderPath string, recursive bool) (ListFoldersResponse, error) {
	query := url.Values{}
	query.Set("path", normalizeFolderPath(folderPath))
	query.Set("recursive", strconv.FormatBool(recursive))

	endpoint := fmt.Sprintf("/v1/projects/%s/envs/%s/folders", url.PathEscape(project), url.PathEscape(environment))
	var response ListFoldersResponse
	err := c.doAuthenticatedJSON(ctx, http.MethodGet, endpoint, query, nil, &response)
	return response, err
}

// CreateFolder creates or ensures a folder path inside a project environment.
func (c *Client) CreateFolder(ctx context.Context, project, environment, folderPath string) (FolderInfo, error) {
	endpoint := fmt.Sprintf("/v1/projects/%s/envs/%s/folders", url.PathEscape(project), url.PathEscape(environment))
	request := CreateFolderRequest{Path: normalizeFolderPath(folderPath)}
	var response FolderInfo
	err := c.doAuthenticatedJSON(ctx, http.MethodPost, endpoint, nil, request, &response)
	return response, err
}

// DeleteFolder removes a folder from a project environment.
func (c *Client) DeleteFolder(ctx context.Context, project, environment, folderPath string, recursive bool) error {
	normalized := normalizeFolderPath(folderPath)
	query := url.Values{}
	query.Set("path", normalized)
	query.Set("recursive", strconv.FormatBool(recursive))

	if recursive {
		defer c.InvalidateFolderCache(project, environment, "")
	} else {
		defer c.InvalidateFolderCache(project, environment, normalized)
	}

	endpoint := fmt.Sprintf("/v1/projects/%s/envs/%s/folders", url.PathEscape(project), url.PathEscape(environment))
	return c.doAuthenticatedJSON(ctx, http.MethodDelete, endpoint, query, nil, nil)
}

// ListSecrets lists secrets in a folder, optionally recursively and optionally including values.
func (c *Client) ListSecrets(ctx context.Context, project, environment, folderPath string, recursive, includeValues bool) (ListSecretsResponse, error) {
	normalized := normalizeFolderPath(folderPath)
	if c.folderCacheEnabled && !recursive && includeValues {
		if cached, ok := c.getCachedFolder(project, environment, normalized); ok {
			return ListSecretsResponse{
				Project:     project,
				Environment: environment,
				Path:        normalized,
				Recursive:   false,
				Secrets:     slices.Clone(cached.items),
			}, nil
		}
	}

	query := url.Values{}
	query.Set("path", normalized)
	query.Set("recursive", strconv.FormatBool(recursive))
	query.Set("include_values", strconv.FormatBool(includeValues))

	endpoint := fmt.Sprintf("/v1/projects/%s/envs/%s/secrets", url.PathEscape(project), url.PathEscape(environment))
	var response ListSecretsResponse
	if err := c.doAuthenticatedJSON(ctx, http.MethodGet, endpoint, query, nil, &response); err != nil {
		return ListSecretsResponse{}, err
	}

	if c.folderCacheEnabled && !recursive && includeValues {
		c.setCachedFolder(project, environment, normalized, response.Secrets)
	}
	return response, nil
}

// GetSecret fetches a single secret by name. Pass version <= 0 to fetch the latest version.
func (c *Client) GetSecret(ctx context.Context, project, environment, folderPath, name string, version int) (SecretItem, error) {
	normalized := normalizeFolderPath(folderPath)
	endpoint := fmt.Sprintf("/v1/projects/%s/envs/%s/secrets/%s",
		url.PathEscape(project), url.PathEscape(environment), url.PathEscape(name))

	if c.folderCacheEnabled && version <= 0 {
		if cached, ok := c.getCachedFolder(project, environment, normalized); ok {
			item, found := cached.byName[name]
			if !found {
				return SecretItem{}, &APIError{
					StatusCode: http.StatusNotFound,
					Method:     http.MethodGet,
					Path:       endpoint,
					Code:       "not_found",
					Message:    fmt.Sprintf("secret %q not found in %s/%s%s", name, project, environment, normalized),
				}
			}
			return item, nil
		}

		listed, err := c.ListSecrets(ctx, project, environment, normalized, false, true)
		if err == nil {
			for _, item := range listed.Secrets {
				if item.Name == name {
					return item, nil
				}
			}
			return SecretItem{}, &APIError{
				StatusCode: http.StatusNotFound,
				Method:     http.MethodGet,
				Path:       endpoint,
				Code:       "not_found",
				Message:    fmt.Sprintf("secret %q not found in %s/%s%s", name, project, environment, normalized),
			}
		}
		if IsNotFound(err) {
			c.setCachedFolder(project, environment, normalized, nil)
			return SecretItem{}, &APIError{
				StatusCode: http.StatusNotFound,
				Method:     http.MethodGet,
				Path:       endpoint,
				Code:       "not_found",
				Message:    fmt.Sprintf("secret %q not found in %s/%s%s", name, project, environment, normalized),
			}
		}
		if !IsForbidden(err) {
			return SecretItem{}, err
		}
	}

	query := url.Values{}
	query.Set("path", normalized)
	if version > 0 {
		query.Set("version", strconv.Itoa(version))
	} else {
		query.Set("version", "latest")
	}

	var response SecretItem
	err := c.doAuthenticatedJSON(ctx, http.MethodGet, endpoint, query, nil, &response)
	return response, err
}

// GetSecretBytes fetches a secret and decodes its payload into exact raw bytes.
func (c *Client) GetSecretBytes(ctx context.Context, project, environment, folderPath, name string, version int) ([]byte, error) {
	item, err := c.GetSecret(ctx, project, environment, folderPath, name, version)
	if err != nil {
		return nil, err
	}
	return item.RawBytes()
}

// PutSecret creates or updates a secret and invalidates any cached folder entries.
func (c *Client) PutSecret(ctx context.Context, project, environment, name string, request PutSecretRequest) (SecretItem, error) {
	request.Path = normalizeFolderPath(request.Path)
	defer c.InvalidateFolderCache(project, environment, request.Path)

	endpoint := fmt.Sprintf("/v1/projects/%s/envs/%s/secrets/%s",
		url.PathEscape(project), url.PathEscape(environment), url.PathEscape(name))
	var response SecretItem
	err := c.doAuthenticatedJSON(ctx, http.MethodPut, endpoint, nil, request, &response)
	return response, err
}

// PutSecretBytes encodes raw bytes verbatim (UTF-8 or base64) and writes the secret.
func (c *Client) PutSecretBytes(ctx context.Context, project, environment, folderPath, name string, raw []byte, createFolders bool) (SecretItem, error) {
	encodedValue, encoding := EncodeSecretBytes(raw)
	return c.PutSecret(ctx, project, environment, name, PutSecretRequest{
		Path:          normalizeFolderPath(folderPath),
		Value:         encodedValue,
		Encoding:      encoding,
		CreateFolders: createFolders,
	})
}

// DeleteSecret deletes a secret and invalidates any cached folder entries.
func (c *Client) DeleteSecret(ctx context.Context, project, environment, folderPath, name string) error {
	normalized := normalizeFolderPath(folderPath)
	defer c.InvalidateFolderCache(project, environment, normalized)

	query := url.Values{}
	query.Set("path", normalized)
	endpoint := fmt.Sprintf("/v1/projects/%s/envs/%s/secrets/%s",
		url.PathEscape(project), url.PathEscape(environment), url.PathEscape(name))
	return c.doAuthenticatedJSON(ctx, http.MethodDelete, endpoint, query, nil, nil)
}

// ListSecretVersions lists historical versions of a secret.
func (c *Client) ListSecretVersions(ctx context.Context, project, environment, folderPath, name string, includeValues bool) (ListSecretVersionsResponse, error) {
	query := url.Values{}
	query.Set("path", normalizeFolderPath(folderPath))
	query.Set("include_values", strconv.FormatBool(includeValues))

	endpoint := fmt.Sprintf("/v1/projects/%s/envs/%s/secrets/%s/versions",
		url.PathEscape(project), url.PathEscape(environment), url.PathEscape(name))
	var response ListSecretVersionsResponse
	err := c.doAuthenticatedJSON(ctx, http.MethodGet, endpoint, query, nil, &response)
	return response, err
}

// RollbackSecret creates a new secret version copied from a historical version.
func (c *Client) RollbackSecret(ctx context.Context, project, environment, name string, request RollbackSecretRequest) (SecretItem, error) {
	request.Path = normalizeFolderPath(request.Path)
	defer c.InvalidateFolderCache(project, environment, request.Path)

	endpoint := fmt.Sprintf("/v1/projects/%s/envs/%s/secrets/%s/rollback",
		url.PathEscape(project), url.PathEscape(environment), url.PathEscape(name))
	var response SecretItem
	err := c.doAuthenticatedJSON(ctx, http.MethodPost, endpoint, nil, request, &response)
	return response, err
}

// InvalidateFolderCache removes cached folder entries matching the given scope.
// Empty arguments act as wildcards (e.g. empty folderPath clears all folders in the project environment).
func (c *Client) InvalidateFolderCache(project, environment, folderPath string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if project == "" {
		clear(c.folderCache)
		return
	}
	if environment == "" {
		prefix := project + "\x00"
		for key := range c.folderCache {
			if strings.HasPrefix(key, prefix) {
				delete(c.folderCache, key)
			}
		}
		return
	}
	if folderPath == "" {
		prefix := project + "\x00" + environment + "\x00"
		for key := range c.folderCache {
			if strings.HasPrefix(key, prefix) {
				delete(c.folderCache, key)
			}
		}
		return
	}
	delete(c.folderCache, folderCacheKey(project, environment, normalizeFolderPath(folderPath)))
}

// Status calls GET /v1/admin/status.
func (c *Client) Status(ctx context.Context) (VaultStatusResponse, error) {
	var response VaultStatusResponse
	err := c.doAuthenticatedJSON(ctx, http.MethodGet, "/v1/admin/status", nil, nil, &response)
	return response, err
}

// RequireCapability verifies via GET /v1/admin/status that the server positively
// advertises capability, returning an UnsupportedCapabilityError otherwise.
func (c *Client) RequireCapability(ctx context.Context, capability string) error {
	trimmed := strings.TrimSpace(capability)
	if trimmed == "" {
		return errors.New("boveda client: capability name is required")
	}
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !status.HasCapability(trimmed) {
		return &UnsupportedCapabilityError{
			Capability:    trimmed,
			ServerVersion: status.Version,
		}
	}
	return nil
}

// RequireHealthCapability verifies via GET /v1/healthz (available on both workload and admin
// listeners) that the server positively advertises capability, returning an
// UnsupportedCapabilityError otherwise.
func (c *Client) RequireHealthCapability(ctx context.Context, capability string) error {
	trimmed := strings.TrimSpace(capability)
	if trimmed == "" {
		return errors.New("boveda client: capability name is required")
	}
	health, err := c.Health(ctx)
	if err != nil {
		return err
	}
	if !health.HasCapability(trimmed) {
		return &UnsupportedCapabilityError{
			Capability:    trimmed,
			ServerVersion: health.Version,
		}
	}
	return nil
}

// CreatePlan calls POST /v1/plans to preview a supported sensitive mutation without
// modifying domain state. It positively negotiates CapabilityPlans via /v1/healthz
// before sending the request so older servers fail closed without receiving payloads.
func (c *Client) CreatePlan(ctx context.Context, request PlanRequest) (PlanResponse, error) {
	if err := c.RequireHealthCapability(ctx, CapabilityPlans); err != nil {
		return PlanResponse{}, err
	}
	var response PlanResponse
	if err := c.doAuthenticatedJSON(ctx, http.MethodPost, "/v1/plans", nil, request, &response); err != nil {
		return PlanResponse{}, err
	}
	return response, nil
}

// ApplyPlan calls POST /v1/plans/{id}/apply to commit a previously previewed plan,
// resending the exact request payload for server-side verification. It positively
// negotiates CapabilityPlans via /v1/healthz before sending the request.
func (c *Client) ApplyPlan(ctx context.Context, planID string, request PlanRequest) (PlanApplyResponse, error) {
	trimmedPlanID := strings.TrimSpace(planID)
	if trimmedPlanID == "" {
		return PlanApplyResponse{}, errors.New("boveda client: plan ID is required")
	}
	if err := c.RequireHealthCapability(ctx, CapabilityPlans); err != nil {
		return PlanApplyResponse{}, err
	}
	defer c.invalidateFolderCacheForPlan(request)

	endpoint := "/v1/plans/" + url.PathEscape(trimmedPlanID) + "/apply"
	var response PlanApplyResponse
	if err := c.doAuthenticatedJSON(ctx, http.MethodPost, endpoint, nil, request, &response); err != nil {
		return PlanApplyResponse{}, err
	}
	return response, nil
}

func (c *Client) invalidateFolderCacheForPlan(request PlanRequest) {
	switch request.Operation {
	case PlanOperationSecretPut:
		if request.SecretPut != nil {
			c.InvalidateFolderCache(request.SecretPut.Project, request.SecretPut.Environment, request.SecretPut.Path)
		}
	case PlanOperationSecretDelete:
		if request.SecretDelete != nil {
			c.InvalidateFolderCache(request.SecretDelete.Project, request.SecretDelete.Environment, request.SecretDelete.Path)
		}
	case PlanOperationSecretRollback:
		if request.SecretRollback != nil {
			c.InvalidateFolderCache(request.SecretRollback.Project, request.SecretRollback.Environment, request.SecretRollback.Path)
		}
	case PlanOperationFolderDelete:
		if request.FolderDelete != nil {
			if request.FolderDelete.Recursive {
				c.InvalidateFolderCache(request.FolderDelete.Project, request.FolderDelete.Environment, "")
			} else {
				c.InvalidateFolderCache(request.FolderDelete.Project, request.FolderDelete.Environment, request.FolderDelete.Path)
			}
		}
	case PlanOperationEnvironmentDelete:
		if request.EnvironmentDelete != nil {
			c.InvalidateFolderCache(request.EnvironmentDelete.Project, request.EnvironmentDelete.Environment, "")
		}
	case PlanOperationProjectDelete:
		if request.ProjectDelete != nil {
			c.InvalidateFolderCache(request.ProjectDelete.Project, "", "")
		}
	}
}

// ListProjects calls GET /v1/admin/projects.
func (c *Client) ListProjects(ctx context.Context) (ListProjectsResponse, error) {
	var response ListProjectsResponse
	err := c.doAuthenticatedJSON(ctx, http.MethodGet, "/v1/admin/projects", nil, nil, &response)
	return response, err
}

// GetProject calls GET /v1/admin/projects/{project}.
func (c *Client) GetProject(ctx context.Context, project string) (Project, error) {
	endpoint := "/v1/admin/projects/" + url.PathEscape(project)
	var response Project
	err := c.doAuthenticatedJSON(ctx, http.MethodGet, endpoint, nil, nil, &response)
	return response, err
}

// CreateProject calls POST /v1/admin/projects.
func (c *Client) CreateProject(ctx context.Context, request CreateProjectRequest) (Project, error) {
	var response Project
	err := c.doAuthenticatedJSON(ctx, http.MethodPost, "/v1/admin/projects", nil, request, &response)
	return response, err
}

// UpdateProject calls PATCH /v1/admin/projects/{project}.
func (c *Client) UpdateProject(ctx context.Context, project string, request UpdateProjectRequest) (Project, error) {
	endpoint := "/v1/admin/projects/" + url.PathEscape(project)
	var response Project
	err := c.doAuthenticatedJSON(ctx, http.MethodPatch, endpoint, nil, request, &response)
	return response, err
}

// DeleteProject calls DELETE /v1/admin/projects/{project}.
func (c *Client) DeleteProject(ctx context.Context, project string) error {
	defer c.InvalidateFolderCache(project, "", "")
	endpoint := "/v1/admin/projects/" + url.PathEscape(project)
	return c.doAuthenticatedJSON(ctx, http.MethodDelete, endpoint, nil, nil, nil)
}

// CreateEnvironment calls POST /v1/admin/projects/{project}/envs.
func (c *Client) CreateEnvironment(ctx context.Context, project string, request CreateEnvironmentRequest) (Environment, error) {
	endpoint := fmt.Sprintf("/v1/admin/projects/%s/envs", url.PathEscape(project))
	var response Environment
	err := c.doAuthenticatedJSON(ctx, http.MethodPost, endpoint, nil, request, &response)
	return response, err
}

// DeleteEnvironment calls DELETE /v1/admin/projects/{project}/envs/{env}.
func (c *Client) DeleteEnvironment(ctx context.Context, project, environment string) error {
	defer c.InvalidateFolderCache(project, environment, "")
	endpoint := fmt.Sprintf("/v1/admin/projects/%s/envs/%s", url.PathEscape(project), url.PathEscape(environment))
	return c.doAuthenticatedJSON(ctx, http.MethodDelete, endpoint, nil, nil, nil)
}

// ListIdentities calls GET /v1/admin/identities.
func (c *Client) ListIdentities(ctx context.Context) (ListIdentitiesResponse, error) {
	var response ListIdentitiesResponse
	err := c.doAuthenticatedJSON(ctx, http.MethodGet, "/v1/admin/identities", nil, nil, &response)
	return response, err
}

// GetIdentity calls GET /v1/admin/identities/{id}.
func (c *Client) GetIdentity(ctx context.Context, identityID string) (Identity, error) {
	endpoint := "/v1/admin/identities/" + url.PathEscape(identityID)
	var response Identity
	err := c.doAuthenticatedJSON(ctx, http.MethodGet, endpoint, nil, nil, &response)
	return response, err
}

// CreateIdentity calls POST /v1/admin/identities.
// When request.AgentAccess is non-empty, the client positively negotiates the
// agent_access capability before sending the mutation so older servers cannot
// silently downgrade a restricted identity to an ordinary one.
// When request.Disabled is true, the client positively negotiates the plans
// capability so older servers cannot ignore disabled=true and create an active identity.
func (c *Client) CreateIdentity(ctx context.Context, request CreateIdentityRequest) (Identity, error) {
	if request.AgentAccess != "" || request.Disabled {
		status, err := c.Status(ctx)
		if err != nil {
			return Identity{}, err
		}
		if request.AgentAccess != "" && !status.HasCapability(CapabilityAgentAccess) {
			return Identity{}, &UnsupportedCapabilityError{
				Capability:    CapabilityAgentAccess,
				ServerVersion: status.Version,
			}
		}
		if request.Disabled && !status.HasCapability(CapabilityPlans) {
			return Identity{}, &UnsupportedCapabilityError{
				Capability:    CapabilityPlans,
				ServerVersion: status.Version,
			}
		}
	}
	var response Identity
	if err := c.doAuthenticatedJSON(ctx, http.MethodPost, "/v1/admin/identities", nil, request, &response); err != nil {
		return Identity{}, err
	}
	if request.AgentAccess != "" {
		expected := strings.TrimSpace(request.AgentAccess)
		if response.AgentAccess == "" || response.AgentAccess != expected {
			return Identity{}, &UnsupportedCapabilityError{
				Capability: CapabilityAgentAccess,
				Detail:     fmt.Sprintf("server returned agent_access=%q for requested %q", response.AgentAccess, expected),
			}
		}
	}
	if request.Disabled && !response.Disabled {
		return Identity{}, &UnsupportedCapabilityError{
			Capability: CapabilityPlans,
			Detail:     "server returned disabled=false for requested disabled=true",
		}
	}
	return response, nil
}

// UpdateIdentity calls PATCH /v1/admin/identities/{id}.
// When request.AgentAccess is non-nil, the client positively negotiates the
// agent_access capability before sending the update.
func (c *Client) UpdateIdentity(ctx context.Context, identityID string, request UpdateIdentityRequest) (Identity, error) {
	if request.AgentAccess != nil {
		if err := c.RequireCapability(ctx, CapabilityAgentAccess); err != nil {
			return Identity{}, err
		}
	}
	endpoint := "/v1/admin/identities/" + url.PathEscape(identityID)
	var response Identity
	if err := c.doAuthenticatedJSON(ctx, http.MethodPatch, endpoint, nil, request, &response); err != nil {
		return Identity{}, err
	}
	if request.AgentAccess != nil {
		expected := strings.TrimSpace(*request.AgentAccess)
		if expected != "" && response.AgentAccess != expected {
			return Identity{}, &UnsupportedCapabilityError{
				Capability: CapabilityAgentAccess,
				Detail:     fmt.Sprintf("server returned agent_access=%q for requested %q", response.AgentAccess, expected),
			}
		}
	}
	return response, nil
}

// DeleteIdentity calls DELETE /v1/admin/identities/{id}.
func (c *Client) DeleteIdentity(ctx context.Context, identityID string) error {
	endpoint := "/v1/admin/identities/" + url.PathEscape(identityID)
	return c.doAuthenticatedJSON(ctx, http.MethodDelete, endpoint, nil, nil, nil)
}

// CreateClientSecret calls POST /v1/admin/identities/{id}/secrets.
func (c *Client) CreateClientSecret(ctx context.Context, identityID string, request CreateClientSecretRequest) (CreateClientSecretResponse, error) {
	endpoint := fmt.Sprintf("/v1/admin/identities/%s/secrets", url.PathEscape(identityID))
	var response CreateClientSecretResponse
	err := c.doAuthenticatedJSON(ctx, http.MethodPost, endpoint, nil, request, &response)
	return response, err
}

// RevokeClientSecret calls DELETE /v1/admin/identities/{id}/secrets/{secret_id}.
func (c *Client) RevokeClientSecret(ctx context.Context, identityID, secretID string) error {
	endpoint := fmt.Sprintf("/v1/admin/identities/%s/secrets/%s", url.PathEscape(identityID), url.PathEscape(secretID))
	return c.doAuthenticatedJSON(ctx, http.MethodDelete, endpoint, nil, nil, nil)
}

// RevokeIdentityTokens calls POST /v1/admin/identities/{id}/revoke-tokens.
func (c *Client) RevokeIdentityTokens(ctx context.Context, identityID string) error {
	endpoint := fmt.Sprintf("/v1/admin/identities/%s/revoke-tokens", url.PathEscape(identityID))
	return c.doAuthenticatedJSON(ctx, http.MethodPost, endpoint, nil, nil, nil)
}

// CheckPolicy calls POST /v1/admin/policies/check.
// When request.Operation is non-empty, the client positively negotiates the
// agent_access capability so older servers cannot silently ignore the operation selector.
func (c *Client) CheckPolicy(ctx context.Context, request PolicyCheckRequest) (PolicyCheckResponse, error) {
	if request.Operation != "" {
		if err := c.RequireCapability(ctx, CapabilityAgentAccess); err != nil {
			return PolicyCheckResponse{}, err
		}
	}
	var response PolicyCheckResponse
	err := c.doAuthenticatedJSON(ctx, http.MethodPost, "/v1/admin/policies/check", nil, request, &response)
	return response, err
}

// SimulateOIDC calls POST /v1/admin/oidc/simulate.
func (c *Client) SimulateOIDC(ctx context.Context, request OIDCSimulateRequest) (OIDCSimulateResponse, error) {
	var response OIDCSimulateResponse
	err := c.doAuthenticatedJSON(ctx, http.MethodPost, "/v1/admin/oidc/simulate", nil, request, &response)
	return response, err
}

// QueryAudit calls GET /v1/admin/audit with the provided filter parameters.
func (c *Client) QueryAudit(ctx context.Context, filter AuditFilter) (ListAuditResponse, error) {
	query := url.Values{}
	if !filter.Since.IsZero() {
		query.Set("since", filter.Since.UTC().Format(time.RFC3339Nano))
	}
	if !filter.Until.IsZero() {
		query.Set("until", filter.Until.UTC().Format(time.RFC3339Nano))
	}
	if filter.Actor != "" {
		query.Set("actor", filter.Actor)
	}
	if filter.Project != "" {
		query.Set("project", filter.Project)
	}
	if filter.Action != "" {
		query.Set("action", filter.Action)
	}
	if filter.Outcome != "" {
		query.Set("outcome", filter.Outcome)
	}
	if filter.Limit > 0 {
		query.Set("limit", strconv.Itoa(filter.Limit))
	}

	var response ListAuditResponse
	err := c.doAuthenticatedJSON(ctx, http.MethodGet, "/v1/admin/audit", query, nil, &response)
	return response, err
}

// Rekey calls POST /v1/admin/rekey.
func (c *Client) Rekey(ctx context.Context, request RekeyRequest) (RekeyResponse, error) {
	var response RekeyResponse
	err := c.doAuthenticatedJSON(ctx, http.MethodPost, "/v1/admin/rekey", nil, request, &response)
	return response, err
}

// ExportBackup calls POST /v1/admin/backup and returns the raw encrypted backup bundle bytes.
func (c *Client) ExportBackup(ctx context.Context) ([]byte, error) {
	return c.doAuthenticatedRaw(ctx, http.MethodPost, "/v1/admin/backup", nil, nil, "", "application/octet-stream, application/json")
}

// RestoreBackup uploads an encrypted backup bundle to POST /v1/admin/restore and returns the restored vault status.
func (c *Client) RestoreBackup(ctx context.Context, bundle []byte) (VaultStatusResponse, error) {
	defer c.InvalidateFolderCache("", "", "")
	payload, err := c.doAuthenticatedRaw(ctx, http.MethodPost, "/v1/admin/restore", nil, bundle, "application/octet-stream", "application/json")
	if err != nil {
		return VaultStatusResponse{}, err
	}
	var response VaultStatusResponse
	if len(bytes.TrimSpace(payload)) > 0 {
		if err := json.Unmarshal(payload, &response); err != nil {
			return VaultStatusResponse{}, fmt.Errorf("boveda client: decode POST /v1/admin/restore response: %w", err)
		}
	}
	return response, nil
}

func (c *Client) doAuthenticatedJSON(ctx context.Context, method, path string, query url.Values, body any, out any) error {
	token, err := c.resolveToken(ctx, "")
	if err != nil {
		return err
	}

	err = c.doJSON(ctx, method, path, query, body, token, out)
	if !IsUnauthorized(err) {
		return err
	}

	refreshed, refreshErr := c.resolveToken(ctx, token)
	if refreshErr != nil {
		return refreshErr
	}
	if refreshed == token {
		return err
	}
	return c.doJSON(ctx, method, path, query, body, refreshed, out)
}

func (c *Client) doAuthenticatedRaw(ctx context.Context, method, path string, query url.Values, requestBody []byte, contentType, accept string) ([]byte, error) {
	token, err := c.resolveToken(ctx, "")
	if err != nil {
		return nil, err
	}

	payload, err := c.doRaw(ctx, method, path, query, requestBody, contentType, accept, token)
	if !IsUnauthorized(err) {
		return payload, err
	}

	refreshed, refreshErr := c.resolveToken(ctx, token)
	if refreshErr != nil {
		return nil, refreshErr
	}
	if refreshed == token {
		return nil, err
	}
	return c.doRaw(ctx, method, path, query, requestBody, contentType, accept, refreshed)
}

func (c *Client) resolveToken(ctx context.Context, staleToken string) (string, error) {
	c.mu.Lock()
	current := c.accessToken
	c.mu.Unlock()

	if current != "" && current != staleToken {
		return current, nil
	}
	if c.authenticator == nil {
		if staleToken != "" {
			return staleToken, nil
		}
		return "", errors.New("boveda client: no authentication configured")
	}

	fresh, err := c.authenticator.Authenticate(ctx, c)
	if err != nil {
		return "", err
	}
	fresh = strings.TrimSpace(fresh)
	if fresh == "" {
		return "", errors.New("boveda client: authenticator returned an empty token")
	}

	c.mu.Lock()
	c.accessToken = fresh
	c.mu.Unlock()
	return fresh, nil
}

func (c *Client) doJSON(ctx context.Context, method, path string, query url.Values, body any, token string, out any) error {
	var encoded []byte
	var contentType string
	if body != nil {
		var err error
		encoded, err = json.Marshal(body)
		if err != nil {
			return fmt.Errorf("boveda client: encode %s %s request: %w", method, path, err)
		}
		contentType = "application/json"
	}

	payload, err := c.doRaw(ctx, method, path, query, encoded, contentType, "application/json", token)
	if err != nil {
		return err
	}
	if out == nil || len(bytes.TrimSpace(payload)) == 0 {
		return nil
	}
	if err := json.Unmarshal(payload, out); err != nil {
		return fmt.Errorf("boveda client: decode %s %s response: %w", method, path, err)
	}
	return nil
}

func (c *Client) doRaw(ctx context.Context, method, path string, query url.Values, requestBody []byte, contentType, accept, token string) ([]byte, error) {
	endpoint := c.baseURL + path
	if len(query) > 0 {
		endpoint += "?" + query.Encode()
	}

	var lastErr error
	for attempt := range c.maxAttempts {
		if attempt > 0 {
			delay := c.retryBaseDelay << (attempt - 1)
			if err := sleepWithContext(ctx, delay); err != nil {
				return nil, fmt.Errorf("boveda client: %s %s: %w", method, path, err)
			}
		}

		payload, retry, err := c.attemptRaw(ctx, method, endpoint, path, requestBody, contentType, accept, token)
		if err == nil {
			return payload, nil
		}
		lastErr = err
		if !retry || ctx.Err() != nil {
			return nil, err
		}
	}
	return nil, lastErr
}

func (c *Client) attemptRaw(ctx context.Context, method, endpoint, path string, requestBody []byte, contentType, accept, token string) ([]byte, bool, error) {
	attemptCtx, cancel := context.WithTimeout(ctx, c.requestTimeout)
	defer cancel()

	var bodyReader io.Reader
	if requestBody != nil {
		bodyReader = bytes.NewReader(requestBody)
	}
	request, err := http.NewRequestWithContext(attemptCtx, method, endpoint, bodyReader)
	if err != nil {
		return nil, false, fmt.Errorf("boveda client: build %s %s request: %w", method, path, err)
	}
	if accept != "" {
		request.Header.Set("Accept", accept)
	}
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}

	response, err := c.httpClient.Do(request)
	if err != nil {
		return nil, ctx.Err() == nil, fmt.Errorf("boveda client: %s %s: %w", method, path, err)
	}
	defer func() { _ = response.Body.Close() }()

	limit := c.maxResponseBytes
	if limit <= 0 {
		limit = defaultMaxResponseBytes
	}
	// Read one byte past the limit so an oversized body is detected without buffering it.
	payload, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return nil, ctx.Err() == nil, fmt.Errorf("boveda client: read %s %s response: %w", method, path, err)
	}
	if int64(len(payload)) > limit {
		return nil, false, fmt.Errorf("%w: %s %s returned more than %d bytes", ErrResponseTooLarge, method, path, limit)
	}

	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		apiErr := parseAPIError(method, path, response.StatusCode, response.Header.Get("X-Request-Id"), payload)
		return nil, apiErr.isRetryable(), apiErr
	}
	return payload, false, nil
}

func parseAPIError(method, path string, statusCode int, headerRequestID string, payload []byte) *APIError {
	apiErr := &APIError{
		StatusCode: statusCode,
		Method:     method,
		Path:       path,
		RequestID:  strings.TrimSpace(headerRequestID),
	}

	var decoded errorResponse
	if err := json.Unmarshal(payload, &decoded); err == nil && (decoded.Error != "" || decoded.Code != "" || decoded.RequestID != "") {
		apiErr.Code = decoded.Code
		apiErr.Message = decoded.Error
		if decoded.RequestID != "" {
			apiErr.RequestID = decoded.RequestID
		}
		return apiErr
	}

	trimmed := strings.TrimSpace(string(payload))
	if len(trimmed) > maxErrorBodyLength {
		trimmed = trimmed[:maxErrorBodyLength] + "..."
	}
	apiErr.Message = trimmed
	return apiErr
}

func (c *Client) getCachedFolder(project, environment, normalizedPath string) (cachedFolder, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cached, ok := c.folderCache[folderCacheKey(project, environment, normalizedPath)]
	return cached, ok
}

func (c *Client) setCachedFolder(project, environment, normalizedPath string, items []SecretItem) {
	cloned := slices.Clone(items)
	byName := make(map[string]SecretItem, len(cloned))
	for _, item := range cloned {
		byName[item.Name] = item
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	c.folderCache[folderCacheKey(project, environment, normalizedPath)] = cachedFolder{
		items:  cloned,
		byName: byName,
	}
}

func folderCacheKey(project, environment, normalizedPath string) string {
	return project + "\x00" + environment + "\x00" + normalizedPath
}

func normalizeFolderPath(folderPath string) string {
	trimmed := strings.TrimSpace(folderPath)
	if trimmed == "" || trimmed == "/" {
		return "/"
	}
	if !strings.HasPrefix(trimmed, "/") {
		trimmed = "/" + trimmed
	}
	trimmed = strings.TrimRight(trimmed, "/")
	if trimmed == "" {
		return "/"
	}
	return trimmed
}
