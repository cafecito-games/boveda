// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	envURL                    = "BOVEDA_URL"
	envToken                  = "BOVEDA_TOKEN"
	envTokenFile              = "BOVEDA_TOKEN_FILE"
	envClientID               = "BOVEDA_CLIENT_ID"
	envClientSecret           = "BOVEDA_CLIENT_SECRET"
	envIdentityID             = "BOVEDA_IDENTITY_ID"
	envOIDCAudience           = "BOVEDA_OIDC_AUDIENCE"
	envOIDCJWT                = "BOVEDA_OIDC_JWT"
	envGitHubOIDCRequestURL   = "ACTIONS_ID_TOKEN_REQUEST_URL"
	envGitHubOIDCRequestToken = "ACTIONS_ID_TOKEN_REQUEST_TOKEN"
)

// Authenticator obtains a bearer access token for authenticated Boveda API requests.
type Authenticator interface {
	Authenticate(ctx context.Context, client *Client) (string, error)
}

// WithAuthenticator configures a custom Authenticator for the client.
func WithAuthenticator(authenticator Authenticator) Option {
	return func(client *Client) {
		client.authenticator = authenticator
	}
}

// WithToken configures static bearer token authentication.
func WithToken(token string) Option {
	return WithAuthenticator(staticTokenAuthenticator{token: strings.TrimSpace(token)})
}

// WithTokenFile configures bearer token authentication backed by a broker sink file.
// The file is read on demand and re-read automatically if a request receives HTTP 401.
func WithTokenFile(path string) Option {
	return WithAuthenticator(&tokenFileAuthenticator{path: strings.TrimSpace(path)})
}

// WithUniversalAuth configures Universal Auth login via POST /v1/auth/universal/login.
func WithUniversalAuth(clientID, clientSecret string) Option {
	return WithAuthenticator(&universalAuthAuthenticator{
		clientID:     strings.TrimSpace(clientID),
		clientSecret: strings.TrimSpace(clientSecret),
	})
}

// WithGitHubOIDC configures OIDC authentication for GitHub Actions and CI workflows.
// It uses BOVEDA_OIDC_JWT when present, or requests a fresh token from
// ACTIONS_ID_TOKEN_REQUEST_URL with ACTIONS_ID_TOKEN_REQUEST_TOKEN.
// When audience is empty, BOVEDA_OIDC_AUDIENCE or the client's base URL is used.
func WithGitHubOIDC(identityID, audience string) Option {
	return WithAuthenticator(&githubOIDCAuthenticator{
		identityID: strings.TrimSpace(identityID),
		audience:   strings.TrimSpace(audience),
	})
}

// WithOIDCJWT configures OIDC authentication using an explicit pre-minted JWT.
func WithOIDCJWT(identityID, rawJWT string) Option {
	return WithAuthenticator(&oidcJWTAuthenticator{
		identityID: strings.TrimSpace(identityID),
		rawJWT:     strings.TrimSpace(rawJWT),
	})
}

// NewFromEnv constructs a Client using the standard resolution order:
//  1. Explicit Options passed by the caller (e.g. WithBaseURL, WithToken, WithTokenFile, WithUniversalAuth).
//  2. Environment variables (BOVEDA_URL and BOVEDA_TOKEN_FILE, BOVEDA_TOKEN, BOVEDA_IDENTITY_ID with
//     BOVEDA_OIDC_JWT or ACTIONS_ID_TOKEN_REQUEST_URL + ACTIONS_ID_TOKEN_REQUEST_TOKEN, or
//     BOVEDA_CLIENT_ID + BOVEDA_CLIENT_SECRET).
//  3. The CLI profile store ($XDG_CONFIG_HOME/boveda/profiles.json or ~/.config/boveda/profiles.json),
//     selecting the profile named by WithProfile, else BOVEDA_PROFILE, else default_profile.
func NewFromEnv(extraOptions ...Option) (*Client, error) {
	apiClient := newDefaultClient("")
	apiClient.applyOptions(extraOptions)

	profileName := apiClient.profileName
	explicitProfile := apiClient.profileExplicit
	if !explicitProfile {
		if envProfileName := strings.TrimSpace(os.Getenv(envProfile)); envProfileName != "" {
			profileName = envProfileName
			explicitProfile = true
		}
	}

	if apiClient.baseURL == "" {
		apiClient.baseURL = strings.TrimSpace(os.Getenv(envURL))
	}

	if apiClient.authenticator == nil {
		envAuthenticator, err := resolveEnvAuthenticator()
		if err != nil {
			return nil, err
		}
		apiClient.authenticator = envAuthenticator
	}

	var selectedProfileName string
	var profileStoreErr error
	if explicitProfile || apiClient.baseURL == "" || apiClient.authenticator == nil {
		loaded, err := loadSelectedProfile(apiClient.profileFile, profileName, explicitProfile)
		if err != nil {
			return nil, err
		}
		selectedProfileName = loaded.profileName
		profileStoreErr = loaded.storePathErr
		if loaded.profile != nil {
			if apiClient.baseURL == "" {
				apiClient.baseURL = strings.TrimSpace(loaded.profile.URL)
			}
			if apiClient.authenticator == nil {
				profileAuthenticator, err := resolveProfileAuthenticator(selectedProfileName, *loaded.profile, true)
				if err != nil {
					return nil, err
				}
				apiClient.authenticator = profileAuthenticator
			}
		}
	}

	if apiClient.baseURL == "" {
		if selectedProfileName != "" {
			return nil, fmt.Errorf("boveda client: %s is not set and profile %q has no url", envURL, selectedProfileName)
		}
		if profileStoreErr != nil {
			return nil, fmt.Errorf("boveda client: %s is not set and profile store could not be located: %w", envURL, profileStoreErr)
		}
		return nil, fmt.Errorf("boveda client: %s is not set and no default profile is configured", envURL)
	}
	normalized, err := validateBaseURL(apiClient.baseURL)
	if err != nil {
		return nil, err
	}
	apiClient.baseURL = normalized

	if apiClient.authenticator == nil {
		if selectedProfileName != "" {
			return nil, fmt.Errorf(
				"boveda client: no credentials found in environment or profile %q (set %s, %s, %s + %s, or %s with OIDC)",
				selectedProfileName, envTokenFile, envToken, envClientID, envClientSecret, envIdentityID,
			)
		}
		if profileStoreErr != nil {
			return nil, fmt.Errorf(
				"boveda client: no credentials found in environment and profile store could not be located: %w",
				profileStoreErr,
			)
		}
		return nil, fmt.Errorf(
			"boveda client: no credentials found in environment or profile store (set %s, %s, %s + %s, or %s with OIDC, or configure a CLI profile)",
			envTokenFile, envToken, envClientID, envClientSecret, envIdentityID,
		)
	}

	return apiClient, nil
}

func resolveEnvAuthenticator() (Authenticator, error) {
	tokenFile := strings.TrimSpace(os.Getenv(envTokenFile))
	token := strings.TrimSpace(os.Getenv(envToken))
	identityID := strings.TrimSpace(os.Getenv(envIdentityID))
	oidcJWT := strings.TrimSpace(os.Getenv(envOIDCJWT))
	oidcAudience := strings.TrimSpace(os.Getenv(envOIDCAudience))
	githubRequestURL := strings.TrimSpace(os.Getenv(envGitHubOIDCRequestURL))
	githubRequestToken := strings.TrimSpace(os.Getenv(envGitHubOIDCRequestToken))
	clientID := strings.TrimSpace(os.Getenv(envClientID))
	clientSecret := strings.TrimSpace(os.Getenv(envClientSecret))

	switch {
	case tokenFile != "":
		return &tokenFileAuthenticator{path: tokenFile}, nil
	case token != "":
		return staticTokenAuthenticator{token: token}, nil
	case identityID != "":
		if oidcJWT != "" {
			return &oidcJWTAuthenticator{identityID: identityID, rawJWT: oidcJWT}, nil
		}
		var missing []string
		if githubRequestURL == "" {
			missing = append(missing, envGitHubOIDCRequestURL)
		}
		if githubRequestToken == "" {
			missing = append(missing, envGitHubOIDCRequestToken)
		}
		if len(missing) > 0 {
			return nil, fmt.Errorf("boveda client: %s is set, but %s not set (provide %s or both %s and %s)",
				envIdentityID,
				strings.Join(missing, ", "),
				envOIDCJWT,
				envGitHubOIDCRequestURL,
				envGitHubOIDCRequestToken,
			)
		}
		return &githubOIDCAuthenticator{identityID: identityID, audience: oidcAudience}, nil
	case clientID != "" || clientSecret != "":
		var missing []string
		if clientID == "" {
			missing = append(missing, envClientID)
		}
		if clientSecret == "" {
			missing = append(missing, envClientSecret)
		}
		if len(missing) > 0 {
			return nil, fmt.Errorf("boveda client: universal auth requires both %s and %s (missing: %s)",
				envClientID, envClientSecret, strings.Join(missing, ", "))
		}
		return &universalAuthAuthenticator{clientID: clientID, clientSecret: clientSecret}, nil
	default:
		return nil, nil
	}
}

type staticTokenAuthenticator struct {
	token string
}

func (a staticTokenAuthenticator) Authenticate(context.Context, *Client) (string, error) {
	if a.token == "" {
		return "", errors.New("boveda static auth: access token is empty")
	}
	return a.token, nil
}

type tokenFileAuthenticator struct {
	path string
}

func (a *tokenFileAuthenticator) Authenticate(context.Context, *Client) (string, error) {
	if a.path == "" {
		return "", errors.New("boveda token file auth: token file path is empty")
	}
	contents, err := os.ReadFile(a.path)
	if err != nil {
		return "", fmt.Errorf("boveda token file auth: read token file %q: %w", a.path, err)
	}
	token := strings.TrimSpace(string(contents))
	if token == "" {
		return "", fmt.Errorf("boveda token file auth: token file %q is empty", a.path)
	}
	return token, nil
}

type universalAuthAuthenticator struct {
	clientID     string
	clientSecret string
}

func (a *universalAuthAuthenticator) Authenticate(ctx context.Context, client *Client) (string, error) {
	if a.clientID == "" || a.clientSecret == "" {
		return "", errors.New("boveda universal auth: client_id and client_secret are required")
	}
	response, err := client.LoginUniversal(ctx, a.clientID, a.clientSecret)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(response.AccessToken) == "" {
		return "", errors.New("boveda universal auth: server response contained no access token")
	}
	return response.AccessToken, nil
}

type oidcJWTAuthenticator struct {
	identityID string
	rawJWT     string
}

func (a *oidcJWTAuthenticator) Authenticate(ctx context.Context, client *Client) (string, error) {
	if a.identityID == "" {
		return "", errors.New("boveda OIDC auth: identity_id is required")
	}
	if a.rawJWT == "" {
		return "", errors.New("boveda OIDC auth: JWT is empty")
	}
	response, err := client.LoginOIDC(ctx, a.identityID, a.rawJWT)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(response.AccessToken) == "" {
		return "", errors.New("boveda OIDC auth: server response contained no access token")
	}
	return response.AccessToken, nil
}

type githubOIDCAuthenticator struct {
	identityID string
	audience   string
}

func (a *githubOIDCAuthenticator) Authenticate(ctx context.Context, client *Client) (string, error) {
	if a.identityID == "" {
		return "", errors.New("boveda GitHub OIDC auth: identity_id is required")
	}

	rawJWT, err := a.fetchJWT(ctx, client)
	if err != nil {
		return "", err
	}

	response, err := client.LoginOIDC(ctx, a.identityID, rawJWT)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(response.AccessToken) == "" {
		return "", errors.New("boveda GitHub OIDC auth: server response contained no access token")
	}
	return response.AccessToken, nil
}

func (a *githubOIDCAuthenticator) fetchJWT(ctx context.Context, client *Client) (string, error) {
	if preminted := strings.TrimSpace(os.Getenv(envOIDCJWT)); preminted != "" {
		return preminted, nil
	}

	requestURL := strings.TrimSpace(os.Getenv(envGitHubOIDCRequestURL))
	requestToken := strings.TrimSpace(os.Getenv(envGitHubOIDCRequestToken))
	if requestURL == "" || requestToken == "" {
		return "", fmt.Errorf("boveda GitHub OIDC auth: set %s or both %s and %s",
			envOIDCJWT, envGitHubOIDCRequestURL, envGitHubOIDCRequestToken)
	}

	endpoint, err := url.Parse(requestURL)
	if err != nil || endpoint.Scheme == "" || endpoint.Host == "" {
		return "", fmt.Errorf("boveda GitHub OIDC auth: invalid %s: %w", envGitHubOIDCRequestURL, err)
	}

	audience := a.audience
	if audience == "" {
		audience = strings.TrimSpace(os.Getenv(envOIDCAudience))
	}
	if audience == "" {
		audience = client.BaseURL()
	}

	query := endpoint.Query()
	query.Set("audience", audience)
	endpoint.RawQuery = query.Encode()

	var lastErr error
	for attempt := range client.maxAttempts {
		if attempt > 0 {
			delay := client.retryBaseDelay << (attempt - 1)
			if err := sleepWithContext(ctx, delay); err != nil {
				return "", fmt.Errorf("boveda GitHub OIDC token request: %w", err)
			}
		}

		token, retry, err := a.fetchJWTAttempt(ctx, client, endpoint.String(), requestToken)
		if err == nil {
			return token, nil
		}
		lastErr = err
		if !retry || ctx.Err() != nil {
			return "", err
		}
	}
	return "", lastErr
}

func (a *githubOIDCAuthenticator) fetchJWTAttempt(ctx context.Context, client *Client, endpoint, requestToken string) (string, bool, error) {
	attemptCtx, cancel := context.WithTimeout(ctx, client.requestTimeout)
	defer cancel()

	request, err := http.NewRequestWithContext(attemptCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", false, fmt.Errorf("boveda GitHub OIDC token request: build request: %w", err)
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "bearer "+requestToken)

	response, err := client.httpClient.Do(request)
	if err != nil {
		return "", ctx.Err() == nil, fmt.Errorf("boveda GitHub OIDC token request: %w", err)
	}
	defer func() { _ = response.Body.Close() }()

	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		retry := response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= http.StatusInternalServerError
		return "", retry, fmt.Errorf("boveda GitHub OIDC token request: status %d", response.StatusCode)
	}

	var payload struct {
		Value string `json:"value"`
	}
	if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
		return "", false, fmt.Errorf("boveda GitHub OIDC token request: decode response: %w", err)
	}
	if strings.TrimSpace(payload.Value) == "" {
		return "", false, errors.New("boveda GitHub OIDC token request: response contained no token")
	}
	return payload.Value, false, nil
}

func sleepWithContext(ctx context.Context, duration time.Duration) error {
	if duration <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
