// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/spf13/cobra"

	client "github.com/cafecito-games/boveda/sdk/go"
	"github.com/cafecito-games/boveda/server/internal/credstore"
)

const maxEnrollmentFileBytes = 64 << 10

func (app *cliApp) newAuthEnrollCommand() *cobra.Command {
	var filePath, profileName string
	var setDefault, sessionOnly bool

	cmd := &cobra.Command{
		Use:   "enroll",
		Short: "Verify an enrollment file and save a client profile",
		Long: "Import a JSON file produced by boveda identity provision --out-file. The file contains a client secret.\n\n" +
			"By default, the client secret is stored in the local credential vault (OS keyring with\n" +
			"XChaCha20-Poly1305 encrypted-file fallback) and never written in plaintext to profiles.json.\n" +
			"Pass --session-only to exchange the client secret for a short-lived session token and store\n" +
			"only the session token without persisting the client secret.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			payload, err := readEnrollmentFile(filePath)
			if err != nil {
				return err
			}

			name := strings.TrimSpace(profileName)
			if name == "" {
				name = payload.IdentityID
			}

			httpClient := http.Client{}
			if app.httpClient != nil {
				httpClient = *app.httpClient
			}
			httpClient.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			}

			store, err := loadProfileStore()
			if err != nil {
				return runtimeError(err)
			}
			manager, _, err := app.credentialManager(store)
			if err != nil {
				return usageError("%v", err)
			}

			if sessionOnly {
				return app.enrollSessionOnly(cmd, &httpClient, &store, manager, payload, name, setDefault)
			}
			return app.enrollUniversalSecret(cmd, &httpClient, &store, manager, payload, name, setDefault)
		},
	}

	cmd.Flags().StringVar(&filePath, "from-file", "", "Path to the JSON enrollment file")
	cmd.Flags().StringVar(&profileName, "name", "", "Local profile name (defaults to the enrolled identity ID)")
	cmd.Flags().BoolVar(&setDefault, "default", false, "Set the enrolled profile as the default")
	cmd.Flags().BoolVar(&sessionOnly, "session-only", false, "Exchange the enrollment client secret for a short-lived session token without persisting the client secret")
	_ = cmd.MarkFlagRequired("from-file")
	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         true,
		EmitsCredentials:     false,
		RequiresAdmin:        false,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskMedium,
		Effects:              []SecurityEffect{EffectCredentialAccess, EffectLocalWrite},
	})
	return cmd
}

func (app *cliApp) enrollUniversalSecret(
	cmd *cobra.Command,
	httpClient *http.Client,
	store *profileStore,
	manager *credstore.Manager,
	payload enrollmentPayload,
	name string,
	setDefault bool,
) error {
	apiClient, err := client.New(payload.URL, client.WithHTTPClient(httpClient),
		client.WithUniversalAuth(payload.ClientID, payload.ClientSecret))
	if err != nil {
		return usageError("invalid server URL in enrollment file")
	}
	caller, err := apiClient.WhoAmI(cmd.Context())
	if err != nil {
		return apiError(err)
	}
	if caller.IdentityID != payload.IdentityID {
		return usageError("authenticated identity does not match the enrollment file")
	}

	var previousBackend string
	_, existed := store.Profiles[name]
	if existing, exists := store.Profiles[name]; exists {
		matches, matchErr := app.enrolledUniversalProfileMatches(*store, name, existing, payload)
		if matchErr != nil {
			return vaultActionError(matchErr)
		}
		if !matches {
			return usageError("profile %q already exists with different settings; choose another --name", name)
		}
		previousBackend = existing.ClientSecretBackend
	}

	backendName, err := manager.SetActive(cmd.Context(), credstore.ProfileClientSecretAccount(name), payload.ClientSecret)
	if err != nil {
		return vaultActionError(err)
	}

	entry := clientProfile{
		Name:                name,
		URL:                 payload.URL,
		ClientID:            payload.ClientID,
		ClientSecretBackend: string(backendName),
	}
	store.Profiles[name] = entry
	if setDefault || store.DefaultProfile == "" {
		store.DefaultProfile = name
	}
	if err := saveProfileStore(*store); err != nil {
		if !existed || strings.TrimSpace(previousBackend) != string(backendName) {
			app.deleteProfileSecretBestEffort(cmd.Context(), manager, string(backendName), credstore.ProfileClientSecretAccount(name))
		}
		return runtimeError(err)
	}
	if previousBackend != "" && previousBackend != string(backendName) {
		app.deleteProfileSecretBestEffort(cmd.Context(), manager, previousBackend, credstore.ProfileClientSecretAccount(name))
	}

	isDefault := store.DefaultProfile == name
	if app.jsonOutput {
		return app.writeJSON(cmd, entry.sanitized(isDefault))
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Enrolled profile %q (default=%t, vault=%s)\n", name, isDefault, backendName)
	return nil
}

func (app *cliApp) enrollSessionOnly(
	cmd *cobra.Command,
	httpClient *http.Client,
	store *profileStore,
	manager *credstore.Manager,
	payload enrollmentPayload,
	name string,
	setDefault bool,
) error {
	loginClient, err := client.New(payload.URL, client.WithHTTPClient(httpClient))
	if err != nil {
		return usageError("invalid server URL in enrollment file")
	}
	tokenResponse, err := loginClient.LoginUniversal(cmd.Context(), payload.ClientID, payload.ClientSecret)
	if err != nil {
		return apiError(err)
	}
	accessToken := strings.TrimSpace(tokenResponse.AccessToken)
	if accessToken == "" {
		return runtimeError(errors.New("server response contained no access token"))
	}

	verifyClient, err := client.New(payload.URL, client.WithHTTPClient(httpClient), client.WithToken(accessToken))
	if err != nil {
		return usageError("invalid server URL in enrollment file")
	}
	caller, err := verifyClient.WhoAmI(cmd.Context())
	if err != nil {
		return apiError(err)
	}
	if caller.IdentityID != payload.IdentityID {
		return usageError("authenticated identity does not match the enrollment file")
	}

	var previousTokenBackend string
	if existing, exists := store.Profiles[name]; exists {
		compatible := existing.SessionOnly &&
			existing.URL == payload.URL &&
			strings.TrimSpace(existing.SessionIdentityID) != "" &&
			existing.SessionIdentityID == payload.IdentityID &&
			strings.TrimSpace(existing.TokenFile) == "" &&
			strings.TrimSpace(existing.ClientID) == "" &&
			!existing.hasClientSecret() &&
			strings.TrimSpace(existing.IdentityID) == "" &&
			strings.TrimSpace(existing.Audience) == ""
		if !compatible {
			return usageError("profile %q already exists with different settings; choose another --name", name)
		}
		previousTokenBackend = existing.TokenBackend
	}

	activeBackend, err := manager.ResolveWriteBackend(cmd.Context())
	if err != nil {
		return vaultActionError(err)
	}
	backendName := activeBackend.Name()

	var (
		hadPreviousSameBackendToken bool
		previousTokenSnapshot       string
	)
	if strings.TrimSpace(previousTokenBackend) == string(backendName) {
		snap, readErr := activeBackend.Get(cmd.Context(), credstore.ProfileTokenAccount(name))
		if readErr != nil && !errors.Is(readErr, credstore.ErrNotFound) {
			return vaultActionError(fmt.Errorf(
				"snapshot existing token for profile %q in %s vault before session re-enrollment: %w",
				name,
				backendName,
				readErr,
			))
		}
		if readErr == nil {
			hadPreviousSameBackendToken = true
			previousTokenSnapshot = snap
		}
	}

	if err := activeBackend.Set(cmd.Context(), credstore.ProfileTokenAccount(name), accessToken); err != nil {
		return vaultActionError(err)
	}

	entry := clientProfile{
		Name:              name,
		URL:               payload.URL,
		TokenBackend:      string(backendName),
		SessionOnly:       true,
		SessionIdentityID: payload.IdentityID,
		TokenExpiresAt:    resolveTokenResponseExpiry(tokenResponse),
	}
	store.Profiles[name] = entry
	if setDefault || store.DefaultProfile == "" {
		store.DefaultProfile = name
	}
	if err := saveProfileStore(*store); err != nil {
		if rollbackErr := app.rollbackWrittenSessionToken(
			cmd.Context(),
			manager,
			backendName,
			credstore.ProfileTokenAccount(name),
			hadPreviousSameBackendToken,
			previousTokenSnapshot,
		); rollbackErr != nil {
			return runtimeError(fmt.Errorf("%w (and failed to roll back session token in %s vault: %v)", err, backendName, rollbackErr))
		}
		return runtimeError(err)
	}
	if previousTokenBackend != "" && previousTokenBackend != string(backendName) {
		app.deleteProfileSecretBestEffort(cmd.Context(), manager, previousTokenBackend, credstore.ProfileTokenAccount(name))
	}
	app.clearCachedTokensForProfile(name)

	isDefault := store.DefaultProfile == name
	if app.jsonOutput {
		return app.writeJSON(cmd, entry.sanitized(isDefault))
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Enrolled session-only profile %q (default=%t, vault=%s)\n", name, isDefault, backendName)
	return nil
}

func (app *cliApp) enrolledUniversalProfileMatches(store profileStore, name string, existing clientProfile, payload enrollmentPayload) (bool, error) {
	if existing.URL != payload.URL ||
		existing.ClientID != payload.ClientID ||
		existing.SessionOnly ||
		strings.TrimSpace(existing.TokenFile) != "" ||
		strings.TrimSpace(existing.IdentityID) != "" ||
		strings.TrimSpace(existing.Audience) != "" ||
		existing.hasToken() {
		return false, nil
	}
	existingSecret, err := app.loadProfileClientSecret(store, name, existing)
	if err != nil {
		return false, err
	}
	return existingSecret == payload.ClientSecret, nil
}

func readEnrollmentFile(filePath string) (enrollmentPayload, error) {
	var payload enrollmentPayload
	file, err := os.Open(filePath)
	if err != nil {
		return payload, runtimeError(err)
	}
	defer func() { _ = file.Close() }()

	data, err := io.ReadAll(io.LimitReader(file, maxEnrollmentFileBytes+1))
	if err != nil {
		return payload, runtimeError(err)
	}
	if len(data) > maxEnrollmentFileBytes {
		return payload, usageError("enrollment file is too large")
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		return payload, usageError("enrollment file must contain a JSON object")
	}
	if payload.Version != enrollmentPayloadVersion {
		return payload, usageError("unsupported enrollment version")
	}
	payload.IdentityID = strings.TrimSpace(payload.IdentityID)
	payload.ClientID = strings.TrimSpace(payload.ClientID)
	payload.ClientSecret = strings.TrimSpace(payload.ClientSecret)
	payload.URL = strings.TrimRight(strings.TrimSpace(payload.URL), "/")
	if payload.IdentityID == "" || payload.ClientID == "" || payload.ClientSecret == "" {
		return payload, usageError("enrollment file must contain an identity ID, client ID, and client secret")
	}
	if !validEnrollmentURL(payload.URL) {
		return payload, usageError("enrollment server URL must use HTTPS or loopback HTTP, without credentials, query, or fragment")
	}
	return payload, nil
}

func validEnrollmentURL(rawURL string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Hostname() == "" || parsed.User != nil ||
		parsed.ForceQuery || parsed.RawQuery != "" || strings.Contains(rawURL, "#") {
		return false
	}
	if parsed.Scheme == "https" {
		return true
	}
	host := parsed.Hostname()
	return parsed.Scheme == "http" && (strings.EqualFold(host, "localhost") || net.ParseIP(host).IsLoopback())
}
