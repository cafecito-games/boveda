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
	Name            string `json:"name"`
	URL             string `json:"url,omitempty"`
	TokenFile       string `json:"token_file,omitempty"`
	ClientID        string `json:"client_id,omitempty"`
	HasClientSecret bool   `json:"has_client_secret,omitempty"`
	IdentityID      string `json:"identity_id,omitempty"`
	Audience        string `json:"audience,omitempty"`
	HasToken        bool   `json:"has_token,omitempty"`
	Default         bool   `json:"default,omitempty"`
}

func (profile clientProfile) sanitized(isDefault bool) sanitizedProfile {
	return sanitizedProfile{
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
