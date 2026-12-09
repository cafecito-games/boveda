// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type profileAuthMethod string

const (
	profileAuthToken     profileAuthMethod = "token"
	profileAuthTokenFile profileAuthMethod = "token-file"
	profileAuthUniversal profileAuthMethod = "universal"
	profileAuthOIDC      profileAuthMethod = "oidc"
)

type clientProfile struct {
	Name         string `json:"name"`
	URL          string `json:"url,omitempty"`
	TokenFile    string `json:"token_file,omitempty"`
	ClientID     string `json:"client_id,omitempty"`
	ClientSecret string `json:"client_secret,omitempty"`
	IdentityID   string `json:"identity_id,omitempty"`
	Audience     string `json:"audience,omitempty"`
	Token        string `json:"token,omitempty"`
}

type sanitizedProfile struct {
	Name            string   `json:"name"`
	URL             string   `json:"url,omitempty"`
	TokenFile       string   `json:"token_file,omitempty"`
	ClientID        string   `json:"client_id,omitempty"`
	HasClientSecret bool     `json:"has_client_secret,omitempty"`
	IdentityID      string   `json:"identity_id,omitempty"`
	Audience        string   `json:"audience,omitempty"`
	HasToken        bool     `json:"has_token,omitempty"`
	Default         bool     `json:"default,omitempty"`
	Warnings        []string `json:"warnings,omitempty"`
}

func (profile clientProfile) sanitized(isDefault bool) sanitizedProfile {
	sanitized := sanitizedProfile{
		Name:            profile.Name,
		URL:             profile.URL,
		TokenFile:       profile.TokenFile,
		ClientID:        profile.ClientID,
		HasClientSecret: strings.TrimSpace(profile.ClientSecret) != "",
		IdentityID:      profile.IdentityID,
		Audience:        profile.Audience,
		HasToken:        strings.TrimSpace(profile.Token) != "",
		Default:         isDefault,
	}
	sanitized.Warnings = sanitized.authWarnings()
	return sanitized
}

func (profile sanitizedProfile) storedAuthMethods() []profileAuthMethod {
	var methods []profileAuthMethod
	if profile.HasToken {
		methods = append(methods, profileAuthToken)
	}
	if strings.TrimSpace(profile.TokenFile) != "" {
		methods = append(methods, profileAuthTokenFile)
	}
	if strings.TrimSpace(profile.ClientID) != "" || profile.HasClientSecret {
		methods = append(methods, profileAuthUniversal)
	}
	if strings.TrimSpace(profile.IdentityID) != "" || strings.TrimSpace(profile.Audience) != "" {
		methods = append(methods, profileAuthOIDC)
	}
	return methods
}

func (profile sanitizedProfile) authWarnings() []string {
	methods := profile.storedAuthMethods()
	if len(methods) <= 1 {
		return nil
	}
	names := make([]string, 0, len(methods))
	for _, method := range methods {
		names = append(names, string(method))
	}
	profileName := strings.TrimSpace(profile.Name)
	if profileName == "" {
		profileName = "<name>"
	}
	return []string{
		fmt.Sprintf(
			"stores multiple authentication methods (%s); re-run 'boveda auth profile set %s' with a single auth method to clear stale credentials",
			strings.Join(names, ", "),
			profileName,
		),
	}
}

func (profile *clientProfile) clearAuth() {
	profile.Token = ""
	profile.TokenFile = ""
	profile.ClientID = ""
	profile.ClientSecret = ""
	profile.IdentityID = ""
	profile.Audience = ""
}

func (profile *clientProfile) clearNonUniversalAuth() {
	profile.Token = ""
	profile.TokenFile = ""
	profile.IdentityID = ""
	profile.Audience = ""
}

func (profile *clientProfile) clearNonOIDCAuth() {
	profile.Token = ""
	profile.TokenFile = ""
	profile.ClientID = ""
	profile.ClientSecret = ""
}

type profileFlagUpdate struct {
	set   bool
	value string
}

type profileUpdate struct {
	URL          profileFlagUpdate
	TokenFile    profileFlagUpdate
	Token        profileFlagUpdate
	ClientID     profileFlagUpdate
	ClientSecret profileFlagUpdate
	IdentityID   profileFlagUpdate
	Audience     profileFlagUpdate
}

func applyProfileUpdate(entry *clientProfile, update profileUpdate) error {
	var selectedMethods []profileAuthMethod
	var authFlags []string

	if update.Token.set {
		selectedMethods = append(selectedMethods, profileAuthToken)
		authFlags = append(authFlags, "--token")
	}
	if update.TokenFile.set {
		selectedMethods = append(selectedMethods, profileAuthTokenFile)
		authFlags = append(authFlags, "--token-file")
	}
	if update.ClientID.set || update.ClientSecret.set {
		selectedMethods = append(selectedMethods, profileAuthUniversal)
		if update.ClientID.set {
			authFlags = append(authFlags, "--client-id")
		}
		if update.ClientSecret.set {
			authFlags = append(authFlags, "--client-secret")
		}
	}
	if update.IdentityID.set || update.Audience.set {
		selectedMethods = append(selectedMethods, profileAuthOIDC)
		if update.IdentityID.set {
			authFlags = append(authFlags, "--identity-id")
		}
		if update.Audience.set {
			authFlags = append(authFlags, "--audience")
		}
	}

	if len(selectedMethods) > 1 {
		return usageError(
			"conflicting authentication flags (%s): a profile can only use one authentication method",
			strings.Join(authFlags, ", "),
		)
	}

	if len(selectedMethods) == 1 {
		switch selectedMethods[0] {
		case profileAuthToken:
			tokenValue := strings.TrimSpace(update.Token.value)
			if tokenValue == "" {
				return usageError("--token cannot be empty")
			}
			entry.clearAuth()
			entry.Token = tokenValue
		case profileAuthTokenFile:
			tokenFileValue := strings.TrimSpace(update.TokenFile.value)
			if tokenFileValue == "" {
				return usageError("--token-file cannot be empty")
			}
			entry.clearAuth()
			entry.TokenFile = tokenFileValue
		case profileAuthUniversal:
			clientIDValue := strings.TrimSpace(update.ClientID.value)
			clientSecretValue := strings.TrimSpace(update.ClientSecret.value)
			if update.ClientID.set && clientIDValue == "" {
				return usageError("--client-id cannot be empty")
			}
			if update.ClientSecret.set && clientSecretValue == "" {
				return usageError("--client-secret cannot be empty")
			}
			entry.clearNonUniversalAuth()
			if update.ClientID.set {
				entry.ClientID = clientIDValue
			}
			if update.ClientSecret.set {
				entry.ClientSecret = clientSecretValue
			}
		case profileAuthOIDC:
			identityIDValue := strings.TrimSpace(update.IdentityID.value)
			audienceValue := strings.TrimSpace(update.Audience.value)
			if update.IdentityID.set && identityIDValue == "" {
				return usageError("--identity-id cannot be empty")
			}
			if update.Audience.set && !update.IdentityID.set && strings.TrimSpace(entry.IdentityID) == "" {
				return usageError("--audience requires --identity-id or an existing OIDC profile")
			}
			entry.clearNonOIDCAuth()
			if update.IdentityID.set {
				entry.IdentityID = identityIDValue
			}
			if update.Audience.set {
				entry.Audience = audienceValue
			}
		}
	}

	if update.URL.set {
		entry.URL = strings.TrimSpace(update.URL.value)
	}
	return nil
}

type profileStore struct {
	DefaultProfile string                   `json:"default_profile,omitempty"`
	Profiles       map[string]clientProfile `json:"profiles"`
}

func userConfigPath(filename string) (string, error) {
	if xdgConfigHome := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdgConfigHome != "" {
		return filepath.Join(xdgConfigHome, "boveda", filename), nil
	}
	homeDirectory, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve user home directory: %w", err)
	}
	return filepath.Join(homeDirectory, ".config", "boveda", filename), nil
}

func loadProfileStore() (profileStore, error) {
	storePath, err := userConfigPath("profiles.json")
	if err != nil {
		return profileStore{Profiles: make(map[string]clientProfile)}, err
	}
	data, err := os.ReadFile(storePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return profileStore{Profiles: make(map[string]clientProfile)}, nil
		}
		return profileStore{Profiles: make(map[string]clientProfile)}, fmt.Errorf("read profiles file %q: %w", storePath, err)
	}

	var store profileStore
	if err := json.Unmarshal(data, &store); err != nil {
		return profileStore{Profiles: make(map[string]clientProfile)}, fmt.Errorf("parse profiles file %q: %w", storePath, err)
	}
	if store.Profiles == nil {
		store.Profiles = make(map[string]clientProfile)
	}
	return store, nil
}

func saveProfileStore(store profileStore) error {
	storePath, err := userConfigPath("profiles.json")
	if err != nil {
		return err
	}
	if store.Profiles == nil {
		store.Profiles = make(map[string]clientProfile)
	}
	encoded, err := json.MarshalIndent(store, "", "  ")
	if err != nil {
		return fmt.Errorf("encode profiles store: %w", err)
	}
	encoded = append(encoded, '\n')
	return writeFileAtomic(storePath, encoded, 0o600)
}
