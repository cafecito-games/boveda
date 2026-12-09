// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	client "github.com/cafecito-games/boveda/sdk/go"
)

const (
	tokenCacheFilename          = "token-cache.json"
	tokenCacheVersion           = 1
	defaultTokenCacheExpirySkew = 30 * time.Second
	bovedaTokenPrefix           = "bvd_tok_"
)

type tokenCacheStore struct {
	Version int                         `json:"version"`
	Entries map[string]cachedTokenEntry `json:"entries"`
}

type cachedTokenEntry struct {
	AccessToken  string    `json:"access_token"`
	ExpiresAt    time.Time `json:"expires_at"`
	MaxExpiresAt time.Time `json:"max_expires_at,omitzero"`
	Profile      string    `json:"profile,omitempty"`
	IdentityID   string    `json:"identity_id,omitempty"`
	UpdatedAt    time.Time `json:"updated_at"`
}

func (entry cachedTokenEntry) effectiveExpiry() time.Time {
	expiry := entry.ExpiresAt
	if !entry.MaxExpiresAt.IsZero() && (expiry.IsZero() || entry.MaxExpiresAt.Before(expiry)) {
		expiry = entry.MaxExpiresAt
	}
	return expiry
}

func (entry cachedTokenEntry) isUsable(now time.Time, skew time.Duration) bool {
	if strings.TrimSpace(entry.AccessToken) == "" {
		return false
	}
	expiry := entry.effectiveExpiry()
	if expiry.IsZero() {
		return false
	}
	return now.Add(skew).Before(expiry)
}

func normalizeCacheBaseURL(rawURL string) string {
	trimmed := strings.TrimSpace(rawURL)
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return strings.TrimRight(trimmed, "/")
	}
	parsed.Scheme = strings.ToLower(parsed.Scheme)
	parsed.Host = strings.ToLower(parsed.Host)
	parsed.Path = strings.TrimRight(parsed.Path, "/")
	parsed.RawPath = ""
	parsed.Fragment = ""
	return parsed.String()
}

func tokenCacheKey(baseURL, profileScope, clientID, clientSecret string) string {
	normalizedURL := normalizeCacheBaseURL(baseURL)
	trimmedProfile := strings.TrimSpace(profileScope)
	trimmedClientID := strings.TrimSpace(clientID)
	secretSum := sha256.Sum256([]byte(strings.TrimSpace(clientSecret)))
	secretDigest := hex.EncodeToString(secretSum[:])

	canonical := fmt.Sprintf(
		"v%d\x00%d:%s\x00%d:%s\x00%d:%s\x00%s",
		tokenCacheVersion,
		len(normalizedURL), normalizedURL,
		len(trimmedProfile), trimmedProfile,
		len(trimmedClientID), trimmedClientID,
		secretDigest,
	)
	keySum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(keySum[:])
}

func emptyTokenCacheStore() tokenCacheStore {
	return tokenCacheStore{
		Version: tokenCacheVersion,
		Entries: make(map[string]cachedTokenEntry),
	}
}

func loadTokenCache(cachePath string) (tokenCacheStore, error) {
	data, err := os.ReadFile(cachePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return emptyTokenCacheStore(), nil
		}
		return emptyTokenCacheStore(), fmt.Errorf("read token cache %q: %w", cachePath, err)
	}

	var store tokenCacheStore
	if err := json.Unmarshal(data, &store); err != nil {
		return emptyTokenCacheStore(), fmt.Errorf("parse token cache %q: %w", cachePath, err)
	}
	if store.Version != 0 && store.Version != tokenCacheVersion {
		return emptyTokenCacheStore(), fmt.Errorf("unsupported token cache version %d", store.Version)
	}
	store.Version = tokenCacheVersion
	if store.Entries == nil {
		store.Entries = make(map[string]cachedTokenEntry)
	}
	return store, nil
}

func saveTokenCache(cachePath string, store tokenCacheStore) error {
	store.Version = tokenCacheVersion
	if store.Entries == nil {
		store.Entries = make(map[string]cachedTokenEntry)
	}

	directory := filepath.Dir(cachePath)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("create token cache directory %q: %w", directory, err)
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(directory, 0o700)
	}

	encoded, err := json.MarshalIndent(store, "", "  ")
	if err != nil {
		return fmt.Errorf("encode token cache: %w", err)
	}
	encoded = append(encoded, '\n')
	return writeFileAtomic(cachePath, encoded, 0o600)
}

func getCachedToken(cachePath, key string, now time.Time, skew time.Duration) (cachedTokenEntry, bool, error) {
	store, err := loadTokenCache(cachePath)
	if err != nil {
		return cachedTokenEntry{}, false, err
	}
	entry, exists := store.Entries[key]
	if !exists || !entry.isUsable(now, skew) {
		return cachedTokenEntry{}, false, nil
	}
	return entry, true, nil
}

func putCachedToken(cachePath, key string, entry cachedTokenEntry, now time.Time) error {
	store, err := loadTokenCache(cachePath)
	if err != nil {
		store = emptyTokenCacheStore()
	}
	for existingKey, existingEntry := range store.Entries {
		expiry := existingEntry.effectiveExpiry()
		if expiry.IsZero() || !expiry.After(now) {
			delete(store.Entries, existingKey)
		}
	}
	store.Entries[key] = entry
	return saveTokenCache(cachePath, store)
}

func deleteCachedToken(cachePath, key, expectedToken string) error {
	store, err := loadTokenCache(cachePath)
	if err != nil {
		return err
	}
	existing, exists := store.Entries[key]
	if !exists {
		return nil
	}
	if expectedToken != "" && existing.AccessToken != expectedToken {
		return nil
	}
	delete(store.Entries, key)
	return saveTokenCache(cachePath, store)
}

func deleteCachedTokensForProfile(cachePath, profileName string) error {
	trimmedProfile := strings.TrimSpace(profileName)
	if trimmedProfile == "" {
		return nil
	}
	store, err := loadTokenCache(cachePath)
	if err != nil {
		return err
	}
	removed := false
	for key, entry := range store.Entries {
		if entry.Profile == trimmedProfile {
			delete(store.Entries, key)
			removed = true
		}
	}
	if !removed {
		return nil
	}
	return saveTokenCache(cachePath, store)
}

func parseTokenClaimsExpiry(accessToken string) (time.Time, time.Time) {
	if !strings.HasPrefix(accessToken, bovedaTokenPrefix) {
		return time.Time{}, time.Time{}
	}
	body := strings.TrimPrefix(accessToken, bovedaTokenPrefix)
	encodedPayload, _, found := strings.Cut(body, ".")
	if !found || encodedPayload == "" {
		return time.Time{}, time.Time{}
	}
	payload, err := base64.RawURLEncoding.DecodeString(encodedPayload)
	if err != nil {
		return time.Time{}, time.Time{}
	}
	var claims struct {
		Exp    int64 `json:"exp"`
		MaxExp int64 `json:"max_exp"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return time.Time{}, time.Time{}
	}
	var expiresAt, maxExpiresAt time.Time
	if claims.Exp > 0 {
		expiresAt = time.Unix(claims.Exp, 0).UTC()
	}
	if claims.MaxExp > 0 {
		maxExpiresAt = time.Unix(claims.MaxExp, 0).UTC()
	}
	return expiresAt, maxExpiresAt
}

type cachedUniversalAuthenticator struct {
	cacheKey     string
	profileName  string
	clientID     string
	clientSecret string
	cachePath    string
	now          func() time.Time
	skew         time.Duration
	logger       *slog.Logger

	mu        sync.Mutex
	lastToken string
}

func (app *cliApp) newCachedUniversalAuthenticator(connection resolvedConnection) client.Authenticator {
	cachePath, err := userConfigPath(tokenCacheFilename)
	if err != nil && app.logger != nil {
		app.logger.Debug("session token cache disabled: unable to resolve config path", slog.String("error", err.Error()))
	}
	return &cachedUniversalAuthenticator{
		cacheKey:     tokenCacheKey(connection.baseURL, connection.credentialProfile, connection.clientID, connection.clientSecret),
		profileName:  connection.credentialProfile,
		clientID:     strings.TrimSpace(connection.clientID),
		clientSecret: strings.TrimSpace(connection.clientSecret),
		cachePath:    cachePath,
		now:          time.Now,
		skew:         defaultTokenCacheExpirySkew,
		logger:       app.logger,
	}
}

func (a *cachedUniversalAuthenticator) currentTime() time.Time {
	if a.now != nil {
		return a.now().UTC()
	}
	return time.Now().UTC()
}

func (a *cachedUniversalAuthenticator) expirySkew() time.Duration {
	if a.skew > 0 {
		return a.skew
	}
	return defaultTokenCacheExpirySkew
}

func (a *cachedUniversalAuthenticator) Authenticate(ctx context.Context, apiClient *client.Client) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.clientID == "" || a.clientSecret == "" {
		return "", errors.New("boveda universal auth: client_id and client_secret are required")
	}

	now := a.currentTime()
	if a.lastToken == "" && a.cachePath != "" {
		entry, hit, err := getCachedToken(a.cachePath, a.cacheKey, now, a.expirySkew())
		if err != nil && a.logger != nil {
			a.logger.Debug("ignoring unreadable session token cache", slog.String("error", err.Error()))
		}
		if hit {
			a.lastToken = entry.AccessToken
			return entry.AccessToken, nil
		}
	}

	if a.lastToken != "" && a.cachePath != "" {
		if err := deleteCachedToken(a.cachePath, a.cacheKey, a.lastToken); err != nil && a.logger != nil {
			a.logger.Debug("failed to invalidate rejected session token", slog.String("error", err.Error()))
		}
	}

	response, err := apiClient.LoginUniversal(ctx, a.clientID, a.clientSecret)
	if err != nil {
		a.lastToken = ""
		return "", err
	}
	accessToken := strings.TrimSpace(response.AccessToken)
	if accessToken == "" {
		a.lastToken = ""
		return "", errors.New("boveda universal auth: server response contained no access token")
	}

	expiresAt := response.ExpiresAt
	if !expiresAt.IsZero() {
		expiresAt = expiresAt.UTC()
	}
	maxExpiresAt := response.MaxExpiresAt
	if !maxExpiresAt.IsZero() {
		maxExpiresAt = maxExpiresAt.UTC()
	}
	if expiresAt.IsZero() {
		parsedExp, parsedMaxExp := parseTokenClaimsExpiry(accessToken)
		expiresAt = parsedExp
		if maxExpiresAt.IsZero() {
			maxExpiresAt = parsedMaxExp
		}
	}

	if a.cachePath != "" && !expiresAt.IsZero() {
		entry := cachedTokenEntry{
			AccessToken:  accessToken,
			ExpiresAt:    expiresAt,
			MaxExpiresAt: maxExpiresAt,
			Profile:      a.profileName,
			IdentityID:   response.IdentityID,
			UpdatedAt:    now,
		}
		if err := putCachedToken(a.cachePath, a.cacheKey, entry, now); err != nil && a.logger != nil {
			a.logger.Debug("failed to save session token cache", slog.String("error", err.Error()))
		}
	}

	a.lastToken = accessToken
	return accessToken, nil
}

func (app *cliApp) clearCachedTokenForConnection(connection resolvedConnection) {
	if connection.clientID == "" || connection.clientSecret == "" {
		return
	}
	cachePath, err := userConfigPath(tokenCacheFilename)
	if err != nil {
		return
	}
	key := tokenCacheKey(connection.baseURL, connection.credentialProfile, connection.clientID, connection.clientSecret)
	if err := deleteCachedToken(cachePath, key, ""); err != nil && app.logger != nil {
		app.logger.Debug("failed to clear cached session token", slog.String("error", err.Error()))
	}
}

func (app *cliApp) clearCachedTokensForProfile(profileName string) {
	if strings.TrimSpace(profileName) == "" {
		return
	}
	cachePath, err := userConfigPath(tokenCacheFilename)
	if err != nil {
		return
	}
	if err := deleteCachedTokensForProfile(cachePath, profileName); err != nil && app.logger != nil {
		app.logger.Debug("failed to clear cached session tokens for profile", slog.String("error", err.Error()))
	}
}
