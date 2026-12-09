// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	envProfile       = "BOVEDA_PROFILE"
	envXDGConfigHome = "XDG_CONFIG_HOME"
)

type storedProfile struct {
	Name                string `json:"name"`
	URL                 string `json:"url,omitempty"`
	TokenFile           string `json:"token_file,omitempty"`
	ClientID            string `json:"client_id,omitempty"`
	ClientSecret        string `json:"client_secret,omitempty"`
	ClientSecretBackend string `json:"client_secret_backend,omitempty"`
	IdentityID          string `json:"identity_id,omitempty"`
	Audience            string `json:"audience,omitempty"`
	Token               string `json:"token,omitempty"`
	TokenBackend        string `json:"token_backend,omitempty"`
}

type profileStore struct {
	DefaultProfile string                   `json:"default_profile,omitempty"`
	Profiles       map[string]storedProfile `json:"profiles"`
}

type profileLoadResult struct {
	profile      *storedProfile
	profileName  string
	storePath    string
	storeExists  bool
	storePathErr error
}

// WithProfile selects a named profile from the CLI profile store.
// Empty or whitespace-only values are ignored.
//
// In NewFromEnv, this overrides BOVEDA_PROFILE and default_profile while still
// allowing explicit Options and BOVEDA_* environment variables to take precedence.
// In NewFromProfile, this overrides the profileName argument.
// In New, if no explicit authenticator Option is supplied, credentials (and an
// empty baseURL) are loaded from the named profile.
func WithProfile(name string) Option {
	return func(client *Client) {
		if trimmed := strings.TrimSpace(name); trimmed != "" {
			client.profileName = trimmed
			client.profileExplicit = true
		}
	}
}

// WithProfileFile overrides the path to the CLI profiles.json file used when
// resolving profile settings. Empty or whitespace-only values are ignored.
func WithProfileFile(path string) Option {
	return func(client *Client) {
		if trimmed := strings.TrimSpace(path); trimmed != "" {
			client.profileFile = trimmed
		}
	}
}

// NewFromProfile constructs a Client directly from the CLI profile store
// ($XDG_CONFIG_HOME/boveda/profiles.json or ~/.config/boveda/profiles.json),
// selecting profileName or default_profile when profileName is empty.
//
// Unlike NewFromEnv, NewFromProfile does not read BOVEDA_URL, BOVEDA_TOKEN,
// BOVEDA_TOKEN_FILE, BOVEDA_CLIENT_ID, BOVEDA_CLIENT_SECRET, BOVEDA_IDENTITY_ID,
// or BOVEDA_PROFILE from the environment. Explicit Options override values from
// the selected profile.
func NewFromProfile(profileName string, extraOptions ...Option) (*Client, error) {
	apiClient := newDefaultClient("")
	if trimmed := strings.TrimSpace(profileName); trimmed != "" {
		apiClient.profileName = trimmed
		apiClient.profileExplicit = true
	}
	apiClient.applyOptions(extraOptions)

	loaded, err := loadSelectedProfile(apiClient.profileFile, apiClient.profileName, apiClient.profileExplicit)
	if err != nil {
		return nil, err
	}
	if loaded.storePathErr != nil {
		return nil, fmt.Errorf("boveda client: resolve profile store path: %w", loaded.storePathErr)
	}
	if loaded.profile == nil {
		if !loaded.storeExists {
			return nil, fmt.Errorf("boveda client: profile store %q does not exist", loaded.storePath)
		}
		return nil, fmt.Errorf("boveda client: no default profile configured in %q", loaded.storePath)
	}

	if apiClient.baseURL == "" {
		apiClient.baseURL = strings.TrimSpace(loaded.profile.URL)
	}
	if apiClient.authenticator == nil {
		authenticator, err := resolveProfileAuthenticator(loaded.profileName, *loaded.profile, false)
		if err != nil {
			return nil, err
		}
		apiClient.authenticator = authenticator
	}

	if apiClient.baseURL == "" {
		return nil, fmt.Errorf("boveda client: profile %q has no url configured", loaded.profileName)
	}
	normalized, err := validateBaseURL(apiClient.baseURL)
	if err != nil {
		return nil, err
	}
	apiClient.baseURL = normalized

	if apiClient.authenticator == nil {
		return nil, fmt.Errorf("boveda client: profile %q has no credentials configured", loaded.profileName)
	}
	return apiClient, nil
}

func resolveProfileStorePath(overridePath string) (string, error) {
	if trimmed := strings.TrimSpace(overridePath); trimmed != "" {
		return trimmed, nil
	}
	if xdgConfigHome := strings.TrimSpace(os.Getenv(envXDGConfigHome)); xdgConfigHome != "" {
		return filepath.Join(xdgConfigHome, "boveda", "profiles.json"), nil
	}
	homeDirectory, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve user home directory: %w", err)
	}
	return filepath.Join(homeDirectory, ".config", "boveda", "profiles.json"), nil
}

func loadProfileStore(storePath string) (profileStore, bool, error) {
	data, err := os.ReadFile(storePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return profileStore{Profiles: make(map[string]storedProfile)}, false, nil
		}
		return profileStore{Profiles: make(map[string]storedProfile)}, false, fmt.Errorf("boveda client: read profiles file %q: %w", storePath, err)
	}

	var store profileStore
	if err := json.Unmarshal(data, &store); err != nil {
		return profileStore{Profiles: make(map[string]storedProfile)}, true, fmt.Errorf("boveda client: parse profiles file %q: %w", storePath, err)
	}
	if store.Profiles == nil {
		store.Profiles = make(map[string]storedProfile)
	}
	return store, true, nil
}

func loadSelectedProfile(profileFile, profileName string, explicitProfile bool) (profileLoadResult, error) {
	storePath, err := resolveProfileStorePath(profileFile)
	if err != nil {
		if explicitProfile {
			return profileLoadResult{}, fmt.Errorf("boveda client: resolve profile store path: %w", err)
		}
		return profileLoadResult{storePathErr: err}, nil
	}

	store, exists, err := loadProfileStore(storePath)
	if err != nil {
		return profileLoadResult{storePath: storePath, storeExists: exists}, err
	}

	selectedName := strings.TrimSpace(profileName)
	if selectedName == "" {
		selectedName = strings.TrimSpace(store.DefaultProfile)
	}
	if selectedName == "" {
		return profileLoadResult{storePath: storePath, storeExists: exists}, nil
	}

	entry, found := store.Profiles[selectedName]
	if !found {
		if explicitProfile {
			if !exists {
				return profileLoadResult{storePath: storePath, storeExists: false}, fmt.Errorf(
					"boveda client: profile %q not found (profile store %q does not exist)",
					selectedName, storePath,
				)
			}
			return profileLoadResult{storePath: storePath, storeExists: true}, fmt.Errorf(
				"boveda client: profile %q not found in %q",
				selectedName, storePath,
			)
		}
		return profileLoadResult{storePath: storePath, storeExists: exists}, fmt.Errorf(
			"boveda client: default profile %q not found in %q",
			selectedName, storePath,
		)
	}

	copied := entry
	return profileLoadResult{
		profile:     &copied,
		profileName: selectedName,
		storePath:   storePath,
		storeExists: exists,
	}, nil
}

func resolveProfileAuthenticator(profileName string, profile storedProfile, allowEnvAudienceOverride bool) (Authenticator, error) {
	tokenFile := strings.TrimSpace(profile.TokenFile)
	token := strings.TrimSpace(profile.Token)
	tokenBackend := strings.TrimSpace(profile.TokenBackend)
	identityID := strings.TrimSpace(profile.IdentityID)
	audience := strings.TrimSpace(profile.Audience)
	clientID := strings.TrimSpace(profile.ClientID)
	clientSecret := strings.TrimSpace(profile.ClientSecret)
	clientSecretBackend := strings.TrimSpace(profile.ClientSecretBackend)

	switch {
	case tokenFile != "":
		return &tokenFileAuthenticator{path: tokenFile}, nil
	case token != "":
		return staticTokenAuthenticator{token: token}, nil
	case identityID != "":
		oidcJWT := strings.TrimSpace(os.Getenv(envOIDCJWT))
		if oidcJWT != "" {
			return &oidcJWTAuthenticator{identityID: identityID, rawJWT: oidcJWT}, nil
		}
		githubRequestURL := strings.TrimSpace(os.Getenv(envGitHubOIDCRequestURL))
		githubRequestToken := strings.TrimSpace(os.Getenv(envGitHubOIDCRequestToken))
		var missing []string
		if githubRequestURL == "" {
			missing = append(missing, envGitHubOIDCRequestURL)
		}
		if githubRequestToken == "" {
			missing = append(missing, envGitHubOIDCRequestToken)
		}
		if len(missing) > 0 {
			return nil, fmt.Errorf(
				"boveda client: profile %q sets identity_id, but %s not set (provide %s or both %s and %s)",
				profileName,
				strings.Join(missing, ", "),
				envOIDCJWT,
				envGitHubOIDCRequestURL,
				envGitHubOIDCRequestToken,
			)
		}
		effectiveAudience := audience
		if allowEnvAudienceOverride {
			if envAudience := strings.TrimSpace(os.Getenv(envOIDCAudience)); envAudience != "" {
				effectiveAudience = envAudience
			}
		}
		return &githubOIDCAuthenticator{identityID: identityID, audience: effectiveAudience}, nil
	case clientID != "" || clientSecret != "" || clientSecretBackend != "":
		if clientID != "" && clientSecret == "" && clientSecretBackend != "" {
			return nil, fmt.Errorf(
				"boveda client: profile %q stores its client_secret in the CLI %q credential vault, which the Go SDK cannot read directly (use a broker token_file profile or set %s/%s)",
				profileName, clientSecretBackend, envClientID, envClientSecret,
			)
		}
		var missing []string
		if clientID == "" {
			missing = append(missing, "client_id")
		}
		if clientSecret == "" {
			missing = append(missing, "client_secret")
		}
		if len(missing) > 0 {
			return nil, fmt.Errorf(
				"boveda client: profile %q universal auth requires both client_id and client_secret (missing: %s)",
				profileName, strings.Join(missing, ", "),
			)
		}
		return &universalAuthAuthenticator{clientID: clientID, clientSecret: clientSecret}, nil
	case tokenBackend != "":
		return nil, fmt.Errorf(
			"boveda client: profile %q stores its token in the CLI %q credential vault, which the Go SDK cannot read directly (use a broker token_file profile or set %s)",
			profileName, tokenBackend, envToken,
		)
	default:
		return nil, nil
	}
}
