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
	"github.com/cafecito-games/boveda/server/internal/credstore"
)

func (app *cliApp) newAuthCommand() *cobra.Command {
	authCmd := &cobra.Command{
		Use:   "auth",
		Short: "Authenticate, inspect caller identity, revoke tokens, and manage named profiles",
		Long: "Authenticate against Boveda, inspect caller identity, revoke tokens, and manage named profiles.\n\n" +
			"Profile client secrets and tokens are stored in the local credential vault (OS keyring by default\n" +
			"with XChaCha20-Poly1305 encrypted-file fallback; inspect or configure via `boveda auth vault`),\n" +
			"never in plaintext in profiles.json. Pass --session-only to `boveda auth enroll` or\n" +
			"`boveda auth profile set` to exchange a client secret for a short-lived session token without\n" +
			"persisting the long-lived client secret.\n\n" +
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
		app.newAuthVaultCommand(),
	)

	return authCmd
}

func (app *cliApp) newWhoAmIAliasCommand() *cobra.Command {
	cmd := app.newAuthWhoAmICommand()
	cmd.Hidden = true
	app.annotateCommandAlias(cmd, "auth whoami")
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
		outputOpts   credentialOutputOptions
	)

	outputSpec := credentialOutputSpec{
		commandLabel: "auth login",
		allowRaw:     true,
	}

	cmd := &cobra.Command{
		Use:   "login",
		Short: "Exchange Universal Auth or OIDC credentials for a short-lived Boveda token",
		Long: "Exchange Universal Auth or OIDC credentials for a short-lived Boveda session token.\n\n" +
			"An explicit output destination is required before authenticating:\n" +
			"  --out-file <path>      Write raw token bytes atomically to a new 0600 file in a private directory\n" +
			"  --save-profile <name>  Save the session token and expiry to a new local client profile in the credential vault\n" +
			"  --raw                  Print only the raw access token on stdout (sensitive mode)\n" +
			"  --stdout               Explicitly print the login response to stdout (sensitive mode)\n\n" +
			"--json controls output formatting only (metadata receipt for protected modes, payload for --stdout).",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			destination, err := app.resolveCredentialDestination(cmd, outputSpec, outputOpts)
			if err != nil {
				return err
			}
			if useUniversal && useOIDC {
				return usageError("cannot specify both --universal and --oidc")
			}

			if err := app.preflightCredentialDestination(cmd.Context(), destination); err != nil {
				return err
			}

			resolveProfileSecrets := !useOIDC && (strings.TrimSpace(clientID) == "" || strings.TrimSpace(clientSecret) == "")
			_, apiClient, connection, resolvedServerURL, err := app.buildCredentialIssuanceClients(false, resolveProfileSecrets)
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

			var approvedLogin agentSafeException
			if app.agentSafeActive {
				loginParams := agentSafeLoginParams{AuthMethod: mode}
				if mode == "universal" {
					loginParams.ClientID = resolvedClientID
				} else {
					loginParams.IdentityID = resolvedIdentityID
					loginParams.Audience = resolvedAudience
				}
				approvedLogin, err = app.authorizeAgentSafeLoginPre(cmd.Context(), apiClient, destination, loginParams)
				if err != nil {
					return err
				}
			}

			var tokenResponse client.TokenResponse
			switch mode {
			case "universal":
				if resolvedClientID == "" || resolvedClientSecret == "" {
					return usageError("universal auth login requires both --client-id and --client-secret (or BOVEDA_CLIENT_ID / BOVEDA_CLIENT_SECRET)")
				}
				if app.agentSafeActive {
					if err := app.checkAgentSafeExceptionNotExpired(approvedLogin); err != nil {
						return err
					}
				}
				tokenResponse, err = apiClient.LoginUniversal(cmd.Context(), resolvedClientID, resolvedClientSecret)
				if err != nil {
					return formatIssuanceError("auth.login", resolvedClientID, err, resolvedClientSecret)
				}

			case "oidc":
				if resolvedIdentityID == "" {
					return usageError("OIDC login requires --identity-id (or BOVEDA_IDENTITY_ID)")
				}
				jwtToken := resolvedJWT
				if jwtToken == "" {
					oidcHTTP := app.httpClient
					if app.agentSafeActive {
						oidcHTTP = app.agentSafeHTTPClient()
					}
					jwtToken, err = fetchGitHubOIDCToken(cmd.Context(), oidcHTTP, resolvedAudience)
					if err != nil {
						return runtimeError(err)
					}
				}
				if app.agentSafeActive {
					if err := app.checkAgentSafeExceptionNotExpired(approvedLogin); err != nil {
						return err
					}
				}
				tokenResponse, err = apiClient.LoginOIDC(cmd.Context(), resolvedIdentityID, jwtToken)
				if err != nil {
					return formatIssuanceError("auth.login", resolvedIdentityID, err, jwtToken)
				}
			}

			accessToken := strings.TrimSpace(tokenResponse.AccessToken)
			if accessToken == "" {
				return runtimeError(errors.New("server response contained no access token"))
			}

			if app.agentSafeActive {
				if strings.TrimSpace(tokenResponse.IdentityID) != approvedLogin.Identity {
					_ = compensateLoginTokenFailure(cmd.Context(), resolvedServerURL, app.agentSafeHTTPClient(), tokenResponse, errors.New("identity mismatch"))
					return newAgentSafeError(exitCodeAuth, reasonActorMismatch, "authenticated identity does not match operator policy")
				}
				if expiredErr := app.checkAgentSafeExceptionNotExpired(approvedLogin); expiredErr != nil {
					_ = compensateLoginTokenFailure(cmd.Context(), resolvedServerURL, app.agentSafeHTTPClient(), tokenResponse, expiredErr)
					return expiredErr
				}
			}

			tokenExpiry := resolveTokenResponseExpiry(tokenResponse)

			switch destination.kind {
			case credentialDestinationFile:
				publishedPath, err := app.deliverCredentialToFile(destination, []byte(accessToken), accessToken)
				if err != nil {
					return compensateLoginTokenFailure(cmd.Context(), resolvedServerURL, app.httpClient, tokenResponse, err)
				}
				return app.writeCredentialReceipt(cmd, credentialReceipt{
					DestinationKind: credentialDestinationFile,
					Path:            publishedPath,
					URL:             resolvedServerURL,
					IdentityID:      strings.TrimSpace(tokenResponse.IdentityID),
					ExpiresAt:       tokenExpiry,
				})

			case credentialDestinationProfile:
				backendName, err := app.deliverCredentialToNewProfile(
					cmd.Context(),
					destination.saveProfile,
					profileSecretKindToken,
					accessToken,
					func(backend credstore.BackendName) clientProfile {
						return clientProfile{
							URL:               resolvedServerURL,
							TokenBackend:      string(backend),
							SessionOnly:       true,
							SessionIdentityID: strings.TrimSpace(tokenResponse.IdentityID),
							TokenExpiresAt:    tokenExpiry,
						}
					},
				)
				if err != nil {
					return compensateLoginTokenFailure(cmd.Context(), resolvedServerURL, app.httpClient, tokenResponse, err)
				}
				return app.writeCredentialReceipt(cmd, credentialReceipt{
					DestinationKind: credentialDestinationProfile,
					Profile:         destination.saveProfile,
					VaultBackend:    string(backendName),
					URL:             resolvedServerURL,
					IdentityID:      strings.TrimSpace(tokenResponse.IdentityID),
					ExpiresAt:       tokenExpiry,
				})

			case credentialDestinationRaw:
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), tokenResponse.AccessToken)
				return nil

			default: // credentialDestinationStdout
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
			}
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
	flags.BoolVar(&outputOpts.raw, "raw", false, "Print only the raw access token on stdout (sensitive output mode)")
	registerCredentialOutputFlags(cmd, outputSpec, &outputOpts)
	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         true,
		EmitsCredentials:     true,
		RequiresAdmin:        false,
		SupportsSecureOutput: true,
		Risk:                 SecurityRiskHigh,
		Effects:              []SecurityEffect{EffectCredentialAccess, EffectLocalWrite},
		Conflicts: []SecurityModeConflict{
			{
				Reason: "cannot specify both --universal and --oidc",
				AllOf:  []SecurityFlagPredicate{flagBool("universal", true), flagBool("oidc", true)},
			},
			{
				Reason: "--raw and --json cannot be combined",
				AllOf:  []SecurityFlagPredicate{flagBool("raw", true), flagBool("json", true)},
			},
			{
				Reason: "conflicting output destinations (--out-file, --save-profile)",
				AllOf:  []SecurityFlagPredicate{flagChanged("out-file", true), flagChanged("save-profile", true)},
			},
			{
				Reason: "conflicting output destinations (--out-file, --stdout)",
				AllOf:  []SecurityFlagPredicate{flagChanged("out-file", true), flagBool("stdout", true)},
			},
			{
				Reason: "conflicting output destinations (--out-file, --raw)",
				AllOf:  []SecurityFlagPredicate{flagChanged("out-file", true), flagBool("raw", true)},
			},
			{
				Reason: "conflicting output destinations (--save-profile, --stdout)",
				AllOf:  []SecurityFlagPredicate{flagChanged("save-profile", true), flagBool("stdout", true)},
			},
			{
				Reason: "conflicting output destinations (--save-profile, --raw)",
				AllOf:  []SecurityFlagPredicate{flagChanged("save-profile", true), flagBool("raw", true)},
			},
			{
				Reason: "conflicting output destinations (--stdout, --raw)",
				AllOf:  []SecurityFlagPredicate{flagBool("stdout", true), flagBool("raw", true)},
			},
		},
		Overrides: []SecurityOverride{
			{
				Description:          "With --out-file, raw token bytes are written atomically to a 0600 file in a private directory and stdout prints a metadata receipt only.",
				AllOf:                []SecurityFlagPredicate{flagPresent("out-file", true), flagPresent("save-profile", false), flagBool("stdout", false), flagBool("raw", false)},
				MutatesState:         true,
				EmitsCredentials:     false,
				RequiresAdmin:        false,
				SupportsSecureOutput: true,
				Risk:                 SecurityRiskMedium,
				Effects:              []SecurityEffect{EffectCredentialAccess, EffectLocalWrite},
			},
			{
				Description:          "With --save-profile, the session token and expiry are saved into a new vaulted profile and stdout prints a metadata receipt only.",
				AllOf:                []SecurityFlagPredicate{flagPresent("save-profile", true), flagPresent("out-file", false), flagBool("stdout", false), flagBool("raw", false)},
				MutatesState:         true,
				EmitsCredentials:     false,
				RequiresAdmin:        false,
				SupportsSecureOutput: true,
				Risk:                 SecurityRiskMedium,
				Effects:              []SecurityEffect{EffectCredentialAccess, EffectLocalWrite},
			},
			{
				Description:          "With --stdout, the login token payload is printed directly to stdout without writing local state.",
				AllOf:                []SecurityFlagPredicate{flagBool("stdout", true)},
				MutatesState:         false,
				EmitsCredentials:     true,
				RequiresAdmin:        false,
				SupportsSecureOutput: true,
				Risk:                 SecurityRiskHigh,
				Effects:              []SecurityEffect{EffectCredentialAccess},
			},
			{
				Description:          "With --raw, the raw bearer token is printed directly to stdout without writing local state.",
				AllOf:                []SecurityFlagPredicate{flagBool("raw", true)},
				MutatesState:         false,
				EmitsCredentials:     true,
				RequiresAdmin:        false,
				SupportsSecureOutput: true,
				Risk:                 SecurityRiskHigh,
				Effects:              []SecurityEffect{EffectCredentialAccess},
			},
		},
	})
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
	cmd := &cobra.Command{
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
			if response.AgentAccess != "" {
				_, _ = fmt.Fprintf(output, "Agent Access:  %s\n", response.AgentAccess)
			}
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

	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         false,
		EmitsCredentials:     false,
		RequiresAdmin:        false,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskLow,
		Effects:              []SecurityEffect{EffectMetadataRead},
	})
	return cmd
}

func (app *cliApp) newAuthRevokeCommand() *cobra.Command {
	cmd := &cobra.Command{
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
					if connection.sessionOnlyProfile {
						app.clearSessionOnlyProfileToken(cmd.Context(), connection.credentialProfile, connection.tokenBackend)
					}
				}
				return apiError(err)
			}
			app.clearCachedTokenForConnection(connection)
			if connection.sessionOnlyProfile {
				app.clearSessionOnlyProfileToken(cmd.Context(), connection.credentialProfile, connection.tokenBackend)
			}
			if app.jsonOutput {
				return app.writeJSON(cmd, map[string]any{"revoked": true})
			}
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Session token revoked.")
			return nil
		},
	}

	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         true,
		EmitsCredentials:     false,
		RequiresAdmin:        false,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskHigh,
		Effects:              []SecurityEffect{EffectAccessChange, EffectDestructive, EffectLocalWrite, EffectRemoteWrite},
	})
	return cmd
}

func (app *cliApp) clearSessionOnlyProfileToken(ctx context.Context, profileName, tokenBackend string) {
	if strings.TrimSpace(profileName) == "" {
		return
	}
	store, err := loadProfileStore()
	if err != nil {
		return
	}
	manager, _, err := app.credentialManager(store)
	if err == nil {
		app.deleteProfileSecretBestEffort(ctx, manager, tokenBackend, credstore.ProfileTokenAccount(profileName))
	}
	entry, exists := store.Profiles[profileName]
	if !exists || !entry.SessionOnly {
		return
	}
	entry.Token = ""
	entry.TokenBackend = ""
	entry.TokenExpiresAt = nil
	store.Profiles[profileName] = entry
	_ = saveProfileStore(store)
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
	cmd := &cobra.Command{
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

	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         false,
		EmitsCredentials:     false,
		RequiresAdmin:        false,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskLow,
		Effects:              []SecurityEffect{EffectMetadataRead},
	})
	return cmd
}

func summarizeProfileAuth(profile sanitizedProfile) string {
	base := "none"
	switch {
	case profile.SessionOnly && profile.HasToken:
		if profile.TokenBackend != "" {
			base = fmt.Sprintf("session-only (vault:%s)", profile.TokenBackend)
		} else {
			base = "session-only"
		}
	case profile.SessionOnly:
		base = "session-only (logged out)"
	case profile.HasToken:
		if profile.TokenBackend != "" {
			base = fmt.Sprintf("token (vault:%s)", profile.TokenBackend)
		} else {
			base = "token"
		}
	case strings.TrimSpace(profile.TokenFile) != "":
		base = "token-file:" + strings.TrimSpace(profile.TokenFile)
	case strings.TrimSpace(profile.ClientID) != "":
		base = "universal:" + strings.TrimSpace(profile.ClientID)
		if profile.ClientSecretBackend != "" {
			base += fmt.Sprintf(" (vault:%s)", profile.ClientSecretBackend)
		}
	case profile.HasClientSecret:
		base = "universal"
		if profile.ClientSecretBackend != "" {
			base += fmt.Sprintf(" (vault:%s)", profile.ClientSecretBackend)
		}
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
		sessionOnly  bool
	)

	cmd := &cobra.Command{
		Use:   "set <name>",
		Short: "Create or update a named client profile",
		Long: "Create or update a named client profile.\n\n" +
			"Authentication methods (--token-file, --token, --client-id/--client-secret, --identity-id/--audience)\n" +
			"are mutually exclusive: setting a new authentication method clears any previously stored credentials\n" +
			"from other methods while preserving unrelated fields such as --url and default status.\n\n" +
			"Client secrets and static tokens are stored in the local credential vault rather than plaintext\n" +
			"profiles.json. Pass --session-only with --client-id and --client-secret to exchange the client secret\n" +
			"for a short-lived session token and store only the session token.",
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
				SessionOnly:  sessionOnly,
			}
			plan, err := applyProfileUpdate(&entry, update)
			if err != nil {
				return err
			}

			manager, _, err := app.credentialManager(store)
			if err != nil {
				return usageError("%v", err)
			}

			wroteSecret := false
			var (
				deletedPreviousSecret        bool
				previousClientSecretSnapshot string
				previousClientSecretBackend  credstore.BackendName
				writtenSessionBackend        credstore.BackendName
				hadPreviousSameBackendToken  bool
				previousTokenSnapshot        string
			)
			switch {
			case plan.sessionExchange:
				var clientOptions []client.Option
				if app.httpClient != nil {
					clientOptions = append(clientOptions, client.WithHTTPClient(app.httpClient))
				}
				apiClient, err := client.New(entry.URL, clientOptions...)
				if err != nil {
					return usageError("%v", err)
				}
				tokenResponse, err := apiClient.LoginUniversal(cmd.Context(), plan.sessionClientID, plan.sessionSecret)
				if err != nil {
					return apiError(err)
				}
				accessToken := strings.TrimSpace(tokenResponse.AccessToken)
				if accessToken == "" {
					return runtimeError(errors.New("server response contained no access token"))
				}

				// When converting an existing profile with a vaulted long-lived client secret
				// into --session-only mode, snapshot the previous secret first so we fail closed
				// if the old vault is locked AND can restore it if saving profiles.json fails.
				if prevBackendRaw := strings.TrimSpace(previousEntry.ClientSecretBackend); prevBackendRaw != "" {
					prevBackend, parseErr := credstore.ParseBackendName(prevBackendRaw)
					if parseErr != nil {
						return runtimeError(fmt.Errorf(
							"cannot convert profile %q to --session-only: unknown previous credential backend %q",
							name,
							prevBackendRaw,
						))
					}
					snap, readErr := manager.GetFrom(cmd.Context(), prevBackend, credstore.ProfileClientSecretAccount(name))
					if readErr != nil && !errors.Is(readErr, credstore.ErrNotFound) {
						return vaultActionError(fmt.Errorf(
							"cannot convert profile %q to --session-only because previous client secret in %s vault could not be deleted: %w",
							name,
							prevBackendRaw,
							readErr,
						))
					}
					if readErr == nil {
						previousClientSecretSnapshot = snap
						previousClientSecretBackend = prevBackend
					}
				}

				activeBackend, err := manager.ResolveWriteBackend(cmd.Context())
				if err != nil {
					return vaultActionError(err)
				}
				backendName := activeBackend.Name()

				// If overwriting an existing token in the same backend, snapshot it so a failed
				// delete or saveProfileStore can restore the original token instead of leaving
				// profiles.json pointing at the replacement identity's token.
				if strings.TrimSpace(previousEntry.TokenBackend) == string(backendName) {
					snap, readErr := activeBackend.Get(cmd.Context(), credstore.ProfileTokenAccount(name))
					if readErr != nil && !errors.Is(readErr, credstore.ErrNotFound) {
						return vaultActionError(fmt.Errorf(
							"snapshot existing token for profile %q in %s vault before session update: %w",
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
				writtenSessionBackend = backendName

				if previousClientSecretBackend != "" {
					if delErr := app.deleteProfileSecretStrict(
						cmd.Context(),
						manager,
						string(previousClientSecretBackend),
						credstore.ProfileClientSecretAccount(name),
					); delErr != nil {
						rollbackErr := app.rollbackWrittenSessionToken(
							cmd.Context(),
							manager,
							writtenSessionBackend,
							credstore.ProfileTokenAccount(name),
							hadPreviousSameBackendToken,
							previousTokenSnapshot,
						)
						if rollbackErr != nil {
							return vaultActionError(fmt.Errorf(
								"cannot convert profile %q to --session-only because previous client secret in %s vault could not be deleted: %w (and failed to roll back session token: %v)",
								name,
								previousClientSecretBackend,
								delErr,
								rollbackErr,
							))
						}
						return vaultActionError(fmt.Errorf(
							"cannot convert profile %q to --session-only because previous client secret in %s vault could not be deleted: %w",
							name,
							previousClientSecretBackend,
							delErr,
						))
					}
					deletedPreviousSecret = true
				}
				entry.Token = ""
				entry.TokenBackend = string(backendName)
				entry.SessionOnly = true
				entry.SessionIdentityID = strings.TrimSpace(tokenResponse.IdentityID)
				entry.TokenExpiresAt = resolveTokenResponseExpiry(tokenResponse)
				wroteSecret = true

			case plan.storeClientSecret != "":
				backendName, err := manager.SetActive(cmd.Context(), credstore.ProfileClientSecretAccount(name), plan.storeClientSecret)
				if err != nil {
					return vaultActionError(err)
				}
				entry.ClientSecret = ""
				entry.ClientSecretBackend = string(backendName)
				wroteSecret = true

			case plan.storeToken != "":
				backendName, err := manager.SetActive(cmd.Context(), credstore.ProfileTokenAccount(name), plan.storeToken)
				if err != nil {
					return vaultActionError(err)
				}
				entry.Token = ""
				entry.TokenBackend = string(backendName)
				entry.SessionOnly = false
				entry.TokenExpiresAt = nil
				wroteSecret = true
			}

			store.Profiles[name] = entry
			if setDefault || store.DefaultProfile == "" {
				store.DefaultProfile = name
			}

			if err := saveProfileStore(store); err != nil {
				if plan.sessionExchange {
					var rollbackFailures []string
					if writtenSessionBackend != "" {
						if rollbackErr := app.rollbackWrittenSessionToken(
							cmd.Context(),
							manager,
							writtenSessionBackend,
							credstore.ProfileTokenAccount(name),
							hadPreviousSameBackendToken,
							previousTokenSnapshot,
						); rollbackErr != nil {
							rollbackFailures = append(rollbackFailures, fmt.Sprintf("restore previous token in %s vault: %v", writtenSessionBackend, rollbackErr))
						}
					}
					if deletedPreviousSecret && previousClientSecretBackend != "" {
						if restoreErr := manager.SetIn(
							cmd.Context(),
							previousClientSecretBackend,
							credstore.ProfileClientSecretAccount(name),
							previousClientSecretSnapshot,
						); restoreErr != nil {
							rollbackFailures = append(rollbackFailures, fmt.Sprintf("restore previous client secret in %s vault: %v", previousClientSecretBackend, restoreErr))
						}
					}
					if len(rollbackFailures) > 0 {
						return runtimeError(fmt.Errorf("%w (rollback errors: %s)", err, strings.Join(rollbackFailures, "; ")))
					}
				}
				return runtimeError(err)
			}

			// Clean up any vault secrets that are no longer referenced by this profile.
			if !deletedPreviousSecret && previousEntry.ClientSecretBackend != "" &&
				(entry.ClientSecretBackend == "" || entry.ClientSecretBackend != previousEntry.ClientSecretBackend) {
				app.deleteProfileSecretBestEffort(cmd.Context(), manager, previousEntry.ClientSecretBackend, credstore.ProfileClientSecretAccount(name))
			}
			if previousEntry.TokenBackend != "" &&
				(entry.TokenBackend == "" || entry.TokenBackend != previousEntry.TokenBackend) {
				app.deleteProfileSecretBestEffort(cmd.Context(), manager, previousEntry.TokenBackend, credstore.ProfileTokenAccount(name))
			}

			if wroteSecret || !profilesEqual(previousEntry, entry) {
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
	flags.BoolVar(&sessionOnly, "session-only", false, "Exchange --client-id/--client-secret for a short-lived session token without persisting the client secret")
	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         true,
		EmitsCredentials:     false,
		RequiresAdmin:        false,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskMedium,
		Effects:              []SecurityEffect{EffectCredentialAccess, EffectLocalWrite},
		Conflicts: []SecurityModeConflict{
			{
				Reason: "conflicting authentication flags: --token cannot be combined with --token-file",
				AllOf:  []SecurityFlagPredicate{flagChanged("token", true), flagChanged("token-file", true)},
			},
			{
				Reason: "conflicting authentication flags: --token cannot be combined with --client-id",
				AllOf:  []SecurityFlagPredicate{flagChanged("token", true), flagChanged("client-id", true)},
			},
			{
				Reason: "conflicting authentication flags: --token cannot be combined with --client-secret",
				AllOf:  []SecurityFlagPredicate{flagChanged("token", true), flagChanged("client-secret", true)},
			},
			{
				Reason: "conflicting authentication flags: --token cannot be combined with --identity-id",
				AllOf:  []SecurityFlagPredicate{flagChanged("token", true), flagChanged("identity-id", true)},
			},
			{
				Reason: "conflicting authentication flags: --token cannot be combined with --audience",
				AllOf:  []SecurityFlagPredicate{flagChanged("token", true), flagChanged("audience", true)},
			},
			{
				Reason: "conflicting authentication flags: --token-file cannot be combined with --client-id",
				AllOf:  []SecurityFlagPredicate{flagChanged("token-file", true), flagChanged("client-id", true)},
			},
			{
				Reason: "conflicting authentication flags: --token-file cannot be combined with --client-secret",
				AllOf:  []SecurityFlagPredicate{flagChanged("token-file", true), flagChanged("client-secret", true)},
			},
			{
				Reason: "conflicting authentication flags: --token-file cannot be combined with --identity-id",
				AllOf:  []SecurityFlagPredicate{flagChanged("token-file", true), flagChanged("identity-id", true)},
			},
			{
				Reason: "conflicting authentication flags: --token-file cannot be combined with --audience",
				AllOf:  []SecurityFlagPredicate{flagChanged("token-file", true), flagChanged("audience", true)},
			},
			{
				Reason: "conflicting authentication flags: --client-id cannot be combined with --identity-id",
				AllOf:  []SecurityFlagPredicate{flagChanged("client-id", true), flagChanged("identity-id", true)},
			},
			{
				Reason: "conflicting authentication flags: --client-id cannot be combined with --audience",
				AllOf:  []SecurityFlagPredicate{flagChanged("client-id", true), flagChanged("audience", true)},
			},
			{
				Reason: "conflicting authentication flags: --client-secret cannot be combined with --identity-id",
				AllOf:  []SecurityFlagPredicate{flagChanged("client-secret", true), flagChanged("identity-id", true)},
			},
			{
				Reason: "conflicting authentication flags: --client-secret cannot be combined with --audience",
				AllOf:  []SecurityFlagPredicate{flagChanged("client-secret", true), flagChanged("audience", true)},
			},
			{
				Reason: "--session-only cannot be combined with --token",
				AllOf:  []SecurityFlagPredicate{flagBool("session-only", true), flagChanged("token", true)},
			},
			{
				Reason: "--session-only cannot be combined with --token-file",
				AllOf:  []SecurityFlagPredicate{flagBool("session-only", true), flagChanged("token-file", true)},
			},
			{
				Reason: "--session-only cannot be combined with --identity-id",
				AllOf:  []SecurityFlagPredicate{flagBool("session-only", true), flagChanged("identity-id", true)},
			},
			{
				Reason: "--session-only cannot be combined with --audience",
				AllOf:  []SecurityFlagPredicate{flagBool("session-only", true), flagChanged("audience", true)},
			},
		},
	})
	return cmd
}

func (app *cliApp) rollbackWrittenSessionToken(
	ctx context.Context,
	manager *credstore.Manager,
	writtenBackend credstore.BackendName,
	account string,
	hadPrevious bool,
	previousToken string,
) error {
	if writtenBackend == "" {
		return nil
	}
	if hadPrevious {
		return manager.SetIn(ctx, writtenBackend, account, previousToken)
	}
	app.deleteProfileSecretBestEffort(ctx, manager, string(writtenBackend), account)
	return nil
}

func resolveTokenResponseExpiry(response client.TokenResponse) *time.Time {
	expiresAt := response.ExpiresAt
	if !expiresAt.IsZero() {
		expiresAt = expiresAt.UTC()
	}
	maxExpiresAt := response.MaxExpiresAt
	if !maxExpiresAt.IsZero() {
		maxExpiresAt = maxExpiresAt.UTC()
	}
	if expiresAt.IsZero() {
		parsedExp, parsedMaxExp := parseTokenClaimsExpiry(strings.TrimSpace(response.AccessToken))
		expiresAt = parsedExp
		if maxExpiresAt.IsZero() {
			maxExpiresAt = parsedMaxExp
		}
	}
	effective := expiresAt
	if !maxExpiresAt.IsZero() && (effective.IsZero() || maxExpiresAt.Before(effective)) {
		effective = maxExpiresAt
	}
	if effective.IsZero() {
		return nil
	}
	utc := effective.UTC()
	return &utc
}

func (app *cliApp) newAuthProfileUseCommand() *cobra.Command {
	cmd := &cobra.Command{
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

	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         true,
		EmitsCredentials:     false,
		RequiresAdmin:        false,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskMedium,
		Effects:              []SecurityEffect{EffectLocalWrite},
	})
	return cmd
}

func (app *cliApp) newAuthProfileRemoveCommand() *cobra.Command {
	cmd := &cobra.Command{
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
			existing, exists := store.Profiles[name]
			if !exists {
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
			if manager, _, mgrErr := app.credentialManager(store); mgrErr == nil {
				app.deleteProfileSecretBestEffort(cmd.Context(), manager, existing.ClientSecretBackend, credstore.ProfileClientSecretAccount(name))
				app.deleteProfileSecretBestEffort(cmd.Context(), manager, existing.TokenBackend, credstore.ProfileTokenAccount(name))
			}
			app.clearCachedTokensForProfile(name)
			if app.jsonOutput {
				return app.writeJSON(cmd, map[string]any{"removed": name})
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Removed profile %q\n", name)
			return nil
		},
	}

	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         true,
		EmitsCredentials:     false,
		RequiresAdmin:        false,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskHigh,
		Effects:              []SecurityEffect{EffectDestructive, EffectLocalWrite},
	})
	return cmd
}
