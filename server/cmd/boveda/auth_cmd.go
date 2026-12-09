// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	client "github.com/cafecito-games/boveda/sdk/go"
)

func (app *cliApp) newAuthCommand() *cobra.Command {
	authCmd := &cobra.Command{
		Use:   "auth",
		Short: "Authenticate, inspect caller identity, revoke tokens, and manage named profiles",
		Long: "Authenticate against Boveda, inspect caller identity, revoke tokens, and manage named profiles.\n\n" +
			"Universal Auth logins performed implicitly by CLI commands cache the minted session token\n" +
			"per profile, server URL, and credential fingerprint in token-cache.json alongside profiles.json\n" +
			"(mode 0600) until near expiry, and re-authenticate automatically if the server returns HTTP 401.\n" +
			"Explicit --token / BOVEDA_TOKEN and --token-file / BOVEDA_TOKEN_FILE credentials bypass the cache.\n" +
			"Use `boveda auth revoke` to revoke the active session token and clear its cached entry.",
	}

	authCmd.AddCommand(
		app.newAuthLoginCommand(),
		app.newAuthEnrollCommand(),
		app.newAuthWhoAmICommand(),
		app.newAuthRevokeCommand(),
		app.newAuthProfileCommand(),
	)

	return authCmd
}

func (app *cliApp) newWhoAmIAliasCommand() *cobra.Command {
	cmd := app.newAuthWhoAmICommand()
	cmd.Hidden = true
	return cmd
}

func (app *cliApp) newAuthLoginCommand() *cobra.Command {
	var (
		useUniversal bool
		useOIDC      bool
		clientID     string
		clientSecret string
		identityID   string
		audience     string
		rawJWT       string
		rawOutput    bool
	)

	cmd := &cobra.Command{
		Use:   "login",
		Short: "Exchange Universal Auth or OIDC credentials for a short-lived Boveda token",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if useUniversal && useOIDC {
				return usageError("cannot specify both --universal and --oidc")
			}

			apiClient, connection, err := app.buildClient(false)
			if err != nil {
				return err
			}

			resolvedClientID := firstNonEmpty(clientID, os.Getenv(envBovedaClientID), connection.clientID)
			resolvedClientSecret := firstNonEmpty(clientSecret, os.Getenv(envBovedaClientSecret), connection.clientSecret)
			resolvedIdentityID := firstNonEmpty(
				identityID,
				os.Getenv(envBovedaIdentityID),
				os.Getenv(envBovedaOIDCIdentityID),
				connection.identityID,
			)
			resolvedAudience := firstNonEmpty(audience, os.Getenv(envBovedaOIDCAudience), connection.audience, connection.baseURL)
			resolvedJWT := firstNonEmpty(rawJWT, os.Getenv(envBovedaOIDCJWT))

			mode := ""
			switch {
			case useUniversal:
				mode = "universal"
			case useOIDC:
				mode = "oidc"
			case resolvedClientID != "" || resolvedClientSecret != "":
				mode = "universal"
			case resolvedIdentityID != "":
				mode = "oidc"
			default:
				return usageError("specify --universal with --client-id/--client-secret or --oidc with --identity-id")
			}

			var tokenResponse client.TokenResponse
			switch mode {
			case "universal":
				if resolvedClientID == "" || resolvedClientSecret == "" {
					return usageError("universal auth login requires both --client-id and --client-secret (or BOVEDA_CLIENT_ID / BOVEDA_CLIENT_SECRET)")
				}
				tokenResponse, err = apiClient.LoginUniversal(cmd.Context(), resolvedClientID, resolvedClientSecret)
				if err != nil {
					return apiError(err)
				}

			case "oidc":
				if resolvedIdentityID == "" {
					return usageError("OIDC login requires --identity-id (or BOVEDA_IDENTITY_ID)")
				}
				jwtToken := resolvedJWT
				if jwtToken == "" {
					jwtToken, err = fetchGitHubOIDCToken(cmd.Context(), app.httpClient, resolvedAudience)
					if err != nil {
						return runtimeError(err)
					}
				}
				tokenResponse, err = apiClient.LoginOIDC(cmd.Context(), resolvedIdentityID, jwtToken)
				if err != nil {
					return apiError(err)
				}
			}

			if rawOutput {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), tokenResponse.AccessToken)
				return nil
			}
			if app.jsonOutput {
				return app.writeJSON(cmd, tokenResponse)
			}

			output := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(output, "Identity:       %s (%s)\n", tokenResponse.IdentityName, tokenResponse.IdentityID)
			_, _ = fmt.Fprintf(output, "Token Type:     %s\n", tokenResponse.TokenType)
			_, _ = fmt.Fprintf(output, "Expires At:     %s\n", tokenResponse.ExpiresAt.UTC().Format(time.RFC3339))
			_, _ = fmt.Fprintf(output, "Max Expires At: %s\n", tokenResponse.MaxExpiresAt.UTC().Format(time.RFC3339))
			_, _ = fmt.Fprintf(output, "Access Token:   %s\n", tokenResponse.AccessToken)
			return nil
		},
	}

	flags := cmd.Flags()
	flags.BoolVar(&useUniversal, "universal", false, "Authenticate using Universal Auth client credentials")
	flags.BoolVar(&useOIDC, "oidc", false, "Authenticate using GitHub/generic OIDC JWT exchange")
	flags.StringVar(&clientID, "client-id", "", "Universal Auth client ID (env: BOVEDA_CLIENT_ID)")
	flags.StringVar(&clientSecret, "client-secret", "", "Universal Auth client secret (env: BOVEDA_CLIENT_SECRET)")
	flags.StringVar(&identityID, "identity-id", "", "OIDC identity ID (env: BOVEDA_IDENTITY_ID)")
	flags.StringVar(&audience, "audience", "", "OIDC audience claim (defaults to BOVEDA_OIDC_AUDIENCE or --url)")
	flags.StringVar(&rawJWT, "jwt", "", "Pre-minted OIDC JWT (env: BOVEDA_OIDC_JWT)")
	flags.BoolVar(&rawOutput, "raw", false, "Print only the raw access token on stdout")
	return cmd
}

func fetchGitHubOIDCToken(ctx context.Context, httpClient *http.Client, audience string) (string, error) {
	requestURL := strings.TrimSpace(os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL"))
	requestToken := strings.TrimSpace(os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN"))
	if requestURL == "" || requestToken == "" {
		return "", errors.New("OIDC login requires --jwt / BOVEDA_OIDC_JWT or GitHub Actions ACTIONS_ID_TOKEN_REQUEST_URL + ACTIONS_ID_TOKEN_REQUEST_TOKEN")
	}

	parsedURL, err := url.Parse(requestURL)
	if err != nil || parsedURL.Scheme == "" || parsedURL.Host == "" {
		return "", fmt.Errorf("invalid ACTIONS_ID_TOKEN_REQUEST_URL: %w", err)
	}
	query := parsedURL.Query()
	if strings.TrimSpace(audience) != "" {
		query.Set("audience", strings.TrimSpace(audience))
	}
	parsedURL.RawQuery = query.Encode()

	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, parsedURL.String(), nil)
	if err != nil {
		return "", fmt.Errorf("build GitHub OIDC token request: %w", err)
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "bearer "+requestToken)

	response, err := httpClient.Do(request)
	if err != nil {
		return "", fmt.Errorf("request GitHub OIDC token: %w", err)
	}
	defer func() { _ = response.Body.Close() }()

	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return "", fmt.Errorf("GitHub OIDC token endpoint returned HTTP %d", response.StatusCode)
	}

	var payload struct {
		Value string `json:"value"`
	}
	if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
		return "", fmt.Errorf("decode GitHub OIDC token response: %w", err)
	}
	if strings.TrimSpace(payload.Value) == "" {
		return "", errors.New("GitHub OIDC token endpoint returned an empty token")
	}
	return strings.TrimSpace(payload.Value), nil
}

func (app *cliApp) newAuthWhoAmICommand() *cobra.Command {
	return &cobra.Command{
		Use:   "whoami",
		Short: "Inspect active identity, auth method, network scope, expiry, and effective policies",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			apiClient, _, err := app.buildClient(true)
			if err != nil {
				return err
			}

			response, err := apiClient.WhoAmI(cmd.Context())
			if err != nil {
				return apiError(err)
			}

			if app.jsonOutput {
				return app.writeJSON(cmd, response)
			}

			output := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(output, "Identity:      %s (%s)\n", response.IdentityName, response.IdentityID)
			_, _ = fmt.Fprintf(output, "Auth Type:     %s\n", response.AuthType)
			_, _ = fmt.Fprintf(output, "Auth Method:   %s\n", response.AuthMethod)
			_, _ = fmt.Fprintf(output, "Admin:         %t\n", response.IsAdmin)
			_, _ = fmt.Fprintf(output, "Network Scope: %s\n", response.NetworkScope)
			_, _ = fmt.Fprintf(output, "Listener:      %s\n", response.Listener)
			if response.ExpiresAt != nil {
				_, _ = fmt.Fprintf(output, "Expires At:    %s\n", response.ExpiresAt.UTC().Format(time.RFC3339))
			}
			_, _ = fmt.Fprintf(output, "Policies:      %d\n", len(response.Policies))
			for _, rule := range response.Policies {
				_, _ = fmt.Fprintf(
					output,
					"  - %s projects=[%s] envs=[%s] paths=[%s] actions=[%s]\n",
					rule.Effect,
					strings.Join(rule.Projects, ","),
					strings.Join(rule.Environments, ","),
					strings.Join(rule.Paths, ","),
					strings.Join(rule.Actions, ","),
				)
			}
			return nil
		},
	}
}

func (app *cliApp) newAuthRevokeCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "revoke",
		Short: "Revoke the active bearer session token",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			apiClient, connection, err := app.buildClient(true)
			if err != nil {
				return err
			}
			if err := apiClient.RevokeToken(cmd.Context()); err != nil {
				if client.IsUnauthorized(err) {
					app.clearCachedTokenForConnection(connection)
				}
				return apiError(err)
			}
			app.clearCachedTokenForConnection(connection)
			if app.jsonOutput {
				return app.writeJSON(cmd, map[string]any{"revoked": true})
			}
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Session token revoked.")
			return nil
		},
	}
}

func (app *cliApp) newAuthProfileCommand() *cobra.Command {
	profileCmd := &cobra.Command{
		Use:   "profile",
		Short: "Manage named Boveda client profiles",
	}

	profileCmd.AddCommand(
		app.newAuthProfileListCommand(),
		app.newAuthProfileSetCommand(),
		app.newAuthProfileUseCommand(),
		app.newAuthProfileRemoveCommand(),
	)

	return profileCmd
}

func (app *cliApp) newAuthProfileListCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List saved client profiles without printing secret values",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			store, err := loadProfileStore()
			if err != nil {
				return runtimeError(err)
			}

			names := make([]string, 0, len(store.Profiles))
			for name := range store.Profiles {
				names = append(names, name)
			}
			slices.Sort(names)

			entries := make([]sanitizedProfile, 0, len(names))
			for _, name := range names {
				profile := store.Profiles[name]
				if strings.TrimSpace(profile.Name) == "" {
					profile.Name = name
				}
				entries = append(entries, profile.sanitized(name == store.DefaultProfile))
			}

			if app.jsonOutput {
				return app.writeJSON(cmd, map[string]any{
					"default_profile": store.DefaultProfile,
					"profiles":        entries,
				})
			}

			if len(entries) == 0 {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "No profiles configured.")
				return nil
			}

			writer := newTabWriter(cmd.OutOrStdout())
			_, _ = fmt.Fprintln(writer, "NAME\tDEFAULT\tURL\tAUTH")
			for _, entry := range entries {
				defaultMark := ""
				if entry.Default {
					defaultMark = "*"
				}
				authSummary := summarizeProfileAuth(entry)
				_, _ = fmt.Fprintf(writer, "%s\t%s\t%s\t%s\n", entry.Name, defaultMark, entry.URL, authSummary)
			}
			if err := writer.Flush(); err != nil {
				return runtimeError(err)
			}
			for _, entry := range entries {
				for _, warning := range entry.Warnings {
					_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "warning: profile %q: %s\n", entry.Name, warning)
				}
			}
			return nil
		},
	}
}

func summarizeProfileAuth(profile sanitizedProfile) string {
	base := "none"
	switch {
	case profile.HasToken:
		base = "token"
	case strings.TrimSpace(profile.TokenFile) != "":
		base = "token-file:" + strings.TrimSpace(profile.TokenFile)
	case strings.TrimSpace(profile.ClientID) != "":
		base = "universal:" + strings.TrimSpace(profile.ClientID)
	case profile.HasClientSecret:
		base = "universal"
	case strings.TrimSpace(profile.IdentityID) != "":
		base = "oidc:" + strings.TrimSpace(profile.IdentityID)
	case strings.TrimSpace(profile.Audience) != "":
		base = "oidc"
	}

	methods := profile.storedAuthMethods()
	if len(methods) > 1 {
		names := make([]string, 0, len(methods))
		for _, method := range methods {
			names = append(names, string(method))
		}
		return fmt.Sprintf("%s [multiple auth methods: %s]", base, strings.Join(names, ", "))
	}
	return base
}

func (app *cliApp) newAuthProfileSetCommand() *cobra.Command {
	var (
		profileURL   string
		tokenFile    string
		token        string
		clientID     string
		clientSecret string
		identityID   string
		audience     string
		setDefault   bool
	)

	cmd := &cobra.Command{
		Use:   "set <name>",
		Short: "Create or update a named client profile",
		Long: "Create or update a named client profile.\n\n" +
			"Authentication methods (--token-file, --token, --client-id/--client-secret, --identity-id/--audience)\n" +
			"are mutually exclusive: setting a new authentication method clears any previously stored credentials\n" +
			"from other methods while preserving unrelated fields such as --url and default status.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := strings.TrimSpace(args[0])
			if name == "" {
				return usageError("profile name cannot be empty")
			}

			store, err := loadProfileStore()
			if err != nil {
				return runtimeError(err)
			}

			previousEntry := store.Profiles[name]
			entry := previousEntry
			entry.Name = name
			update := profileUpdate{
				URL:          profileFlagUpdate{set: cmd.Flags().Changed("url"), value: profileURL},
				TokenFile:    profileFlagUpdate{set: cmd.Flags().Changed("token-file"), value: tokenFile},
				Token:        profileFlagUpdate{set: cmd.Flags().Changed("token"), value: token},
				ClientID:     profileFlagUpdate{set: cmd.Flags().Changed("client-id"), value: clientID},
				ClientSecret: profileFlagUpdate{set: cmd.Flags().Changed("client-secret"), value: clientSecret},
				IdentityID:   profileFlagUpdate{set: cmd.Flags().Changed("identity-id"), value: identityID},
				Audience:     profileFlagUpdate{set: cmd.Flags().Changed("audience"), value: audience},
			}
			if err := applyProfileUpdate(&entry, update); err != nil {
				return err
			}

			store.Profiles[name] = entry
			if setDefault || store.DefaultProfile == "" {
				store.DefaultProfile = name
			}

			if err := saveProfileStore(store); err != nil {
				return runtimeError(err)
			}
			if previousEntry != entry {
				app.clearCachedTokensForProfile(name)
			}

			sanitized := entry.sanitized(store.DefaultProfile == name)
			if app.jsonOutput {
				return app.writeJSON(cmd, sanitized)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Saved profile %q (default=%t)\n", name, sanitized.Default)
			for _, warning := range sanitized.Warnings {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "warning: profile %q: %s\n", name, warning)
			}
			return nil
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&profileURL, "url", "", "Boveda server URL for this profile")
	flags.StringVar(&tokenFile, "token-file", "", "Rotating token sink file path")
	flags.StringVar(&token, "token", "", "Static bearer token")
	flags.StringVar(&clientID, "client-id", "", "Universal Auth client ID")
	flags.StringVar(&clientSecret, "client-secret", "", "Universal Auth client secret")
	flags.StringVar(&identityID, "identity-id", "", "OIDC identity ID")
	flags.StringVar(&audience, "audience", "", "OIDC audience override")
	flags.BoolVar(&setDefault, "default", false, "Set this profile as the default active profile")
	return cmd
}

func (app *cliApp) newAuthProfileUseCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "use <name>",
		Short: "Switch the default active client profile",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := strings.TrimSpace(args[0])
			store, err := loadProfileStore()
			if err != nil {
				return runtimeError(err)
			}
			if _, exists := store.Profiles[name]; !exists {
				return &cliError{
					exitCode: exitCodeNotFound,
					message:  fmt.Sprintf("profile %q not found", name),
				}
			}
			store.DefaultProfile = name
			if err := saveProfileStore(store); err != nil {
				return runtimeError(err)
			}
			if app.jsonOutput {
				return app.writeJSON(cmd, map[string]any{"default_profile": name})
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Active profile set to %q\n", name)
			return nil
		},
	}
}

func (app *cliApp) newAuthProfileRemoveCommand() *cobra.Command {
	return &cobra.Command{
		Use:     "remove <name>",
		Aliases: []string{"delete", "rm"},
		Short:   "Remove a saved client profile",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := strings.TrimSpace(args[0])
			store, err := loadProfileStore()
			if err != nil {
				return runtimeError(err)
			}
			if _, exists := store.Profiles[name]; !exists {
				return &cliError{
					exitCode: exitCodeNotFound,
					message:  fmt.Sprintf("profile %q not found", name),
				}
			}
			delete(store.Profiles, name)
			if store.DefaultProfile == name {
				store.DefaultProfile = ""
			}
			if err := saveProfileStore(store); err != nil {
				return runtimeError(err)
			}
			app.clearCachedTokensForProfile(name)
			if app.jsonOutput {
				return app.writeJSON(cmd, map[string]any{"removed": name})
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Removed profile %q\n", name)
			return nil
		},
	}
}
