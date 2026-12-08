// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package importer

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/cafecito-games/boveda/server/internal/model"
)

const (
	defaultInfisicalHost = "https://app.infisical.com"
	infisicalLoginPath   = "/api/v1/auth/universal-auth/login"
	infisicalFoldersPath = "/api/v2/folders"
	infisicalSecretsPath = "/api/v4/secrets"

	defaultRequestTimeout = 20 * time.Second
	maxRequestAttempts    = 4
	retryBaseDelay        = 200 * time.Millisecond
	maxErrorBodyBytes     = 256
)

// Target is the destination vault interface written to and optionally verified by an importer.
type Target interface {
	EnsureProject(ctx context.Context, slug, displayName string) error
	EnsureEnvironment(ctx context.Context, project, env string) error
	EnsureFolder(ctx context.Context, project, env, folderPath string) error
	PutSecret(ctx context.Context, project, env, folderPath, name string, value []byte, notes string) error
	GetSecret(ctx context.Context, project, env, folderPath, name string) ([]byte, error)
}

// InfisicalOptions configures an Infisical-to-Boveda migration run.
type InfisicalOptions struct {
	Host            string
	ClientID        string
	ClientSecret    string
	AccessToken     string
	SourceProjectID string
	TargetProject   string
	Environments    []string
	RootPath        string
	DryRun          bool
	Verify          bool
	HTTPClient      *http.Client
}

// ImportReport summarizes the folders and secrets discovered, written, and verified during migration.
type ImportReport struct {
	SourceProjectID string                  `json:"source_project_id"`
	TargetProject   string                  `json:"target_project"`
	Environments    []string                `json:"environments"`
	FoldersFound    int                     `json:"folders_found"`
	SecretsFound    int                     `json:"secrets_found"`
	SecretsWritten  int                     `json:"secrets_written"`
	SecretsVerified int                     `json:"secrets_verified"`
	DryRun          bool                    `json:"dry_run"`
	Warnings        []string                `json:"warnings,omitempty"`
	Items           []ImportedSecretSummary `json:"items"`
}

// ImportedSecretSummary records metadata and verification status for a single migrated secret without exposing its value.
type ImportedSecretSummary struct {
	Environment string `json:"environment"`
	Path        string `json:"path"`
	Name        string `json:"name"`
	ByteLength  int    `json:"byte_length"`
	SHA256      string `json:"sha256"`
	Status      string `json:"status"`
}

// ImportInfisical exports secrets recursively from an Infisical project into target and optionally
// reads back every written secret to verify byte-for-byte SHA-256 parity.
func ImportInfisical(ctx context.Context, options InfisicalOptions, target Target) (ImportReport, error) {
	normalized, err := validateInfisicalOptions(options, target)
	if err != nil {
		return ImportReport{}, err
	}

	report := ImportReport{
		SourceProjectID: normalized.SourceProjectID,
		TargetProject:   normalized.TargetProject,
		Environments:    append([]string(nil), normalized.Environments...),
		DryRun:          normalized.DryRun,
		Items:           make([]ImportedSecretSummary, 0),
	}

	client := newInfisicalClient(normalized)
	if err := client.ensureAuthenticated(ctx); err != nil {
		return report, err
	}

	if !normalized.DryRun {
		if err := target.EnsureProject(ctx, normalized.TargetProject, normalized.TargetProject); err != nil {
			return report, fmt.Errorf("ensure target project %q: %w", normalized.TargetProject, err)
		}
	}

	for _, environment := range normalized.Environments {
		folders, err := client.walkFolders(ctx, normalized.SourceProjectID, environment, normalized.RootPath)
		if err != nil {
			return report, fmt.Errorf("walk infisical folders for environment %q: %w", environment, err)
		}

		if !normalized.DryRun {
			if err := target.EnsureEnvironment(ctx, normalized.TargetProject, environment); err != nil {
				return report, fmt.Errorf("ensure target environment %q/%q: %w", normalized.TargetProject, environment, err)
			}
		}

		for _, folderPath := range folders {
			report.FoldersFound++
			if !normalized.DryRun && folderPath != "/" {
				if err := target.EnsureFolder(ctx, normalized.TargetProject, environment, folderPath); err != nil {
					return report, fmt.Errorf("ensure target folder %q/%q:%s: %w", normalized.TargetProject, environment, folderPath, err)
				}
			}

			secrets, err := client.listFolderSecrets(ctx, normalized.SourceProjectID, environment, folderPath)
			if err != nil {
				return report, fmt.Errorf("list infisical secrets for %q:%s: %w", environment, folderPath, err)
			}
			slices.SortFunc(secrets, func(left, right infisicalSecret) int {
				return cmp.Compare(left.SecretKey, right.SecretKey)
			})

			for _, secret := range secrets {
				if err := model.ValidateSecretName(secret.SecretKey); err != nil {
					report.Warnings = append(report.Warnings, fmt.Sprintf("skipped invalid secret name %q in %s:%s: %v", secret.SecretKey, environment, folderPath, err))
					continue
				}

				rawValue := []byte(secret.SecretValue)
				expectedDigest := model.DigestBytes(rawValue)
				report.SecretsFound++

				summary := ImportedSecretSummary{
					Environment: environment,
					Path:        folderPath,
					Name:        secret.SecretKey,
					ByteLength:  len(rawValue),
					SHA256:      expectedDigest,
				}

				if normalized.DryRun {
					summary.Status = "dry_run"
					report.Items = append(report.Items, summary)
					continue
				}

				if err := target.PutSecret(ctx, normalized.TargetProject, environment, folderPath, secret.SecretKey, rawValue, secret.SecretComment); err != nil {
					return report, fmt.Errorf("write target secret %s:%s/%s: %w", environment, folderPath, secret.SecretKey, err)
				}
				report.SecretsWritten++
				summary.Status = "written"

				if normalized.Verify {
					readBack, err := target.GetSecret(ctx, normalized.TargetProject, environment, folderPath, secret.SecretKey)
					if err != nil {
						return report, fmt.Errorf("verify target secret %s:%s/%s: %w", environment, folderPath, secret.SecretKey, err)
					}
					actualDigest := model.DigestBytes(readBack)
					if !bytes.Equal(readBack, rawValue) || actualDigest != expectedDigest {
						return report, fmt.Errorf(
							"verify target secret %s:%s/%s: byte parity mismatch (expected %d bytes sha256=%s, got %d bytes sha256=%s)",
							environment,
							folderPath,
							secret.SecretKey,
							len(rawValue),
							expectedDigest,
							len(readBack),
							actualDigest,
						)
					}
					report.SecretsVerified++
					summary.Status = "verified"
				}

				report.Items = append(report.Items, summary)
			}
		}
	}

	return report, nil
}

func validateInfisicalOptions(options InfisicalOptions, target Target) (InfisicalOptions, error) {
	normalized := options
	normalized.Host = strings.TrimRight(strings.TrimSpace(options.Host), "/")
	if normalized.Host == "" {
		normalized.Host = defaultInfisicalHost
	}
	parsedHost, err := url.Parse(normalized.Host)
	if err != nil || (parsedHost.Scheme != "http" && parsedHost.Scheme != "https") || parsedHost.Host == "" {
		return InfisicalOptions{}, fmt.Errorf("%w: infisical host %q must be a valid http(s) URL", model.ErrInvalidInput, options.Host)
	}

	normalized.ClientID = strings.TrimSpace(options.ClientID)
	normalized.ClientSecret = strings.TrimSpace(options.ClientSecret)
	normalized.AccessToken = strings.TrimSpace(options.AccessToken)
	if normalized.AccessToken == "" && (normalized.ClientID == "" || normalized.ClientSecret == "") {
		return InfisicalOptions{}, fmt.Errorf("%w: infisical authentication requires access_token or both client_id and client_secret", model.ErrInvalidInput)
	}

	normalized.SourceProjectID = strings.TrimSpace(options.SourceProjectID)
	if normalized.SourceProjectID == "" {
		return InfisicalOptions{}, fmt.Errorf("%w: source_project_id is required", model.ErrInvalidInput)
	}

	normalized.TargetProject = strings.TrimSpace(options.TargetProject)
	if err := model.ValidateSlug(normalized.TargetProject); err != nil {
		return InfisicalOptions{}, fmt.Errorf("target_project: %w", err)
	}

	if len(options.Environments) == 0 {
		return InfisicalOptions{}, fmt.Errorf("%w: at least one environment is required", model.ErrInvalidInput)
	}
	seenEnvironments := make(map[string]struct{}, len(options.Environments))
	dedupedEnvironments := make([]string, 0, len(options.Environments))
	for _, rawEnvironment := range options.Environments {
		environment := strings.TrimSpace(rawEnvironment)
		if err := model.ValidateSlug(environment); err != nil {
			return InfisicalOptions{}, fmt.Errorf("environment %q: %w", rawEnvironment, err)
		}
		if _, exists := seenEnvironments[environment]; exists {
			continue
		}
		seenEnvironments[environment] = struct{}{}
		dedupedEnvironments = append(dedupedEnvironments, environment)
	}
	normalized.Environments = dedupedEnvironments

	rootPath, err := model.NormalizeFolderPath(options.RootPath)
	if err != nil {
		return InfisicalOptions{}, fmt.Errorf("root_path: %w", err)
	}
	normalized.RootPath = rootPath

	if !normalized.DryRun && target == nil {
		return InfisicalOptions{}, fmt.Errorf("%w: target is required when dry_run is false", model.ErrInvalidInput)
	}
	return normalized, nil
}

type infisicalClient struct {
	host           string
	clientID       string
	clientSecret   string
	accessToken    string
	httpClient     *http.Client
	maxAttempts    int
	retryBaseDelay time.Duration
	requestTimeout time.Duration
}

func newInfisicalClient(options InfisicalOptions) *infisicalClient {
	httpClient := options.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{}
	}
	return &infisicalClient{
		host:           options.Host,
		clientID:       options.ClientID,
		clientSecret:   options.ClientSecret,
		accessToken:    options.AccessToken,
		httpClient:     httpClient,
		maxAttempts:    maxRequestAttempts,
		retryBaseDelay: retryBaseDelay,
		requestTimeout: defaultRequestTimeout,
	}
}

func (c *infisicalClient) ensureAuthenticated(ctx context.Context) error {
	if c.accessToken != "" {
		return nil
	}
	return c.loginUniversalAuth(ctx)
}

func (c *infisicalClient) loginUniversalAuth(ctx context.Context) error {
	payload := map[string]string{
		"clientId":     c.clientID,
		"clientSecret": c.clientSecret,
	}
	var response struct {
		AccessToken string `json:"accessToken"`
	}
	if err := c.doJSON(ctx, http.MethodPost, infisicalLoginPath, nil, payload, "", &response); err != nil {
		return fmt.Errorf("infisical universal auth login: %w", err)
	}
	if strings.TrimSpace(response.AccessToken) == "" {
		return errors.New("infisical universal auth login: response contained no access token")
	}
	c.accessToken = response.AccessToken
	return nil
}

func (c *infisicalClient) doAuthenticated(ctx context.Context, method, path string, query url.Values, body any, out any) error {
	if err := c.ensureAuthenticated(ctx); err != nil {
		return err
	}
	err := c.doJSON(ctx, method, path, query, body, c.accessToken, out)
	var apiErr *infisicalAPIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnauthorized || c.clientID == "" || c.clientSecret == "" {
		return err
	}
	if loginErr := c.loginUniversalAuth(ctx); loginErr != nil {
		return loginErr
	}
	return c.doJSON(ctx, method, path, query, body, c.accessToken, out)
}

type infisicalFolder struct {
	ID      string            `json:"id"`
	Name    string            `json:"name"`
	Path    string            `json:"path"`
	Folders []infisicalFolder `json:"folders"`
}

type infisicalSecret struct {
	SecretKey     string `json:"secretKey"`
	SecretValue   string `json:"secretValue"`
	SecretComment string `json:"secretComment"`
	Type          string `json:"type"`
	SecretPath    string `json:"secretPath"`
}

func (c *infisicalClient) walkFolders(ctx context.Context, projectID, environment, rootPath string) ([]string, error) {
	visited := map[string]struct{}{rootPath: {}}
	discovered := []string{rootPath}
	queue := []string{rootPath}

	for len(queue) > 0 {
		currentPath := queue[0]
		queue = queue[1:]

		children, err := c.listChildFolders(ctx, projectID, environment, currentPath, currentPath == rootPath)
		if err != nil {
			return nil, err
		}

		var enqueueNested func(parentPath string, folders []infisicalFolder) error
		enqueueNested = func(parentPath string, folders []infisicalFolder) error {
			for _, folder := range folders {
				childPath, ok, resolveErr := resolveChildFolderPath(parentPath, folder)
				if resolveErr != nil {
					return resolveErr
				}
				if !ok {
					continue
				}
				if _, seen := visited[childPath]; !seen {
					visited[childPath] = struct{}{}
					discovered = append(discovered, childPath)
					queue = append(queue, childPath)
				}
				if len(folder.Folders) > 0 {
					if err := enqueueNested(childPath, folder.Folders); err != nil {
						return err
					}
				}
			}
			return nil
		}

		if err := enqueueNested(currentPath, children); err != nil {
			return nil, err
		}
	}

	slices.Sort(discovered)
	return discovered, nil
}

func (c *infisicalClient) listChildFolders(ctx context.Context, projectID, environment, folderPath string, isRoot bool) ([]infisicalFolder, error) {
	query := url.Values{}
	query.Set("projectId", projectID)
	query.Set("environment", environment)
	query.Set("path", folderPath)

	var raw json.RawMessage
	err := c.doAuthenticated(ctx, http.MethodGet, infisicalFoldersPath, query, nil, &raw)
	if err != nil {
		var apiErr *infisicalAPIError
		if !isRoot && errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
			return nil, nil
		}
		return nil, err
	}
	return parseFoldersResponse(raw)
}

func parseFoldersResponse(raw json.RawMessage) ([]infisicalFolder, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	if trimmed[0] == '[' {
		var folders []infisicalFolder
		if err := json.Unmarshal(trimmed, &folders); err != nil {
			return nil, fmt.Errorf("decode infisical folder array: %w", err)
		}
		return folders, nil
	}
	var envelope struct {
		Folders []infisicalFolder `json:"folders"`
	}
	if err := json.Unmarshal(trimmed, &envelope); err != nil {
		return nil, fmt.Errorf("decode infisical folders response: %w", err)
	}
	return envelope.Folders, nil
}

func resolveChildFolderPath(parentPath string, folder infisicalFolder) (string, bool, error) {
	name := strings.TrimSpace(folder.Name)
	rawPath := strings.TrimSpace(folder.Path)
	if name == "" && rawPath == "" {
		return "", false, nil
	}

	if name == "" {
		normalized, err := model.NormalizeFolderPath(rawPath)
		if err != nil {
			return "", false, err
		}
		return normalized, true, nil
	}

	if rawPath != "" {
		normalizedPath, err := model.NormalizeFolderPath(rawPath)
		if err == nil && normalizedPath != parentPath && strings.HasSuffix(normalizedPath, "/"+name) {
			return normalizedPath, true, nil
		}
	}

	joined := "/" + name
	if parentPath != "/" {
		joined = parentPath + "/" + name
	}
	normalized, err := model.NormalizeFolderPath(joined)
	if err != nil {
		return "", false, err
	}
	return normalized, true, nil
}

func (c *infisicalClient) listFolderSecrets(ctx context.Context, projectID, environment, folderPath string) ([]infisicalSecret, error) {
	query := url.Values{}
	query.Set("projectId", projectID)
	query.Set("environment", environment)
	query.Set("secretPath", folderPath)
	query.Set("viewSecretValue", "true")
	query.Set("expandSecretReferences", "false")
	query.Set("includeImports", "false")

	var response struct {
		Secrets []infisicalSecret `json:"secrets"`
	}
	if err := c.doAuthenticated(ctx, http.MethodGet, infisicalSecretsPath, query, nil, &response); err != nil {
		var apiErr *infisicalAPIError
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
			return nil, nil
		}
		return nil, err
	}
	return response.Secrets, nil
}

type infisicalAPIError struct {
	StatusCode int
	Method     string
	Path       string
	Body       string
}

func (e *infisicalAPIError) Error() string {
	if e.Body == "" {
		return fmt.Sprintf("infisical API %s %s: status %d", e.Method, e.Path, e.StatusCode)
	}
	return fmt.Sprintf("infisical API %s %s: status %d: %s", e.Method, e.Path, e.StatusCode, e.Body)
}

func (e *infisicalAPIError) isClientRejection() bool {
	return e.StatusCode >= 400 && e.StatusCode < 500 && e.StatusCode != http.StatusTooManyRequests
}

func (c *infisicalClient) doJSON(ctx context.Context, method, path string, query url.Values, body any, token string, out any) error {
	var encoded []byte
	if body != nil {
		var err error
		encoded, err = json.Marshal(body)
		if err != nil {
			return fmt.Errorf("encode %s %s request: %w", method, path, err)
		}
	}

	endpoint := c.host + path
	if len(query) > 0 {
		endpoint += "?" + query.Encode()
	}

	var lastErr error
	for attempt := 0; attempt < c.maxAttempts; attempt++ {
		if attempt > 0 {
			delay := c.retryBaseDelay * (1 << (attempt - 1))
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return fmt.Errorf("%s %s: %w", method, path, ctx.Err())
			case <-timer.C:
			}
		}

		err := c.doAttempt(ctx, method, endpoint, path, encoded, token, out)
		if err == nil {
			return nil
		}
		lastErr = err

		var apiErr *infisicalAPIError
		if errors.As(err, &apiErr) && apiErr.isClientRejection() {
			return err
		}
		if ctx.Err() != nil {
			return err
		}
	}
	return lastErr
}

func (c *infisicalClient) doAttempt(ctx context.Context, method, endpoint, path string, encoded []byte, token string, out any) error {
	attemptCtx, cancel := context.WithTimeout(ctx, c.requestTimeout)
	defer cancel()

	var bodyReader io.Reader
	if encoded != nil {
		bodyReader = bytes.NewReader(encoded)
	}
	request, err := http.NewRequestWithContext(attemptCtx, method, endpoint, bodyReader)
	if err != nil {
		return fmt.Errorf("build %s %s request: %w", method, path, err)
	}
	request.Header.Set("Accept", "application/json")
	if encoded != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}

	response, err := c.httpClient.Do(request)
	if err != nil {
		return fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer func() { _ = response.Body.Close() }()

	payload, err := io.ReadAll(response.Body)
	if err != nil {
		return fmt.Errorf("read %s %s response: %w", method, path, err)
	}
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return &infisicalAPIError{
			StatusCode: response.StatusCode,
			Method:     method,
			Path:       path,
			Body:       truncateErrorBody(string(payload)),
		}
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(payload, out); err != nil {
		return fmt.Errorf("decode %s %s response: %w", method, path, err)
	}
	return nil
}

func truncateErrorBody(body string) string {
	trimmed := strings.TrimSpace(body)
	if len(trimmed) > maxErrorBodyBytes {
		return trimmed[:maxErrorBodyBytes] + "..."
	}
	return trimmed
}
