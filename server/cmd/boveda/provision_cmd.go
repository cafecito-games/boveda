// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	qrcode "github.com/skip2/go-qrcode"
	"github.com/spf13/cobra"

	client "github.com/cafecito-games/boveda/sdk/go"
	"github.com/cafecito-games/boveda/server/internal/credstore"
	"github.com/cafecito-games/boveda/server/internal/model"
)

const enrollmentPayloadVersion = 1

type enrollmentPayload struct {
	Version      int    `json:"v"`
	URL          string `json:"url"`
	IdentityID   string `json:"identity_id"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	Name         string `json:"name"`
}

func (app *cliApp) newIdentityProvisionCommand() *cobra.Command {
	var (
		name              string
		identityID        string
		description       string
		secretDescription string
		secretTTL         string
		isAdmin           bool
		agentPreset       bool
		agentAccess       string
		networkScope      string
		allowedCIDRs      []string
		tokenTTL          time.Duration
		maxTTL            time.Duration
		allowSpecs        []string
		denySpecs         []string
		publicURL         string
		outputOpts        credentialOutputOptions
	)

	outputSpec := credentialOutputSpec{
		commandLabel: "identity provision",
		allowQR:      true,
	}

	cmd := &cobra.Command{
		Use:   "provision [name]",
		Short: "Create a per-device identity and deliver an enrollment credential safely",
		Long: "Create a dedicated per-device Universal Auth identity and mint a client secret for device enrollment.\n\n" +
			"An explicit output destination is required before any identity or credential is created:\n" +
			"  --out-file <path>      Write enrollment v1 JSON atomically to a new 0600 file in a private directory\n" +
			"  --save-profile <name>  Save credentials to a new local client profile in the credential vault\n" +
			"  --qr                   Render the enrollment payload as a terminal-only QR code (sensitive mode)\n" +
			"  --stdout               Explicitly print the enrollment payload to stdout (sensitive mode)\n\n" +
			"--json controls output formatting only (metadata receipt for protected modes, payload for --stdout).",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			destination, err := app.resolveCredentialDestination(cmd, outputSpec, outputOpts)
			if err != nil {
				return err
			}

			resolvedName := strings.TrimSpace(name)
			if len(args) == 1 {
				positionalName := strings.TrimSpace(args[0])
				if resolvedName != "" && resolvedName != positionalName {
					return usageError("conflicting identity names in positional argument and --name flag")
				}
				resolvedName = positionalName
			}
			if resolvedName == "" {
				return usageError("device identity name is required via --name <name> or positional argument")
			}

			rules, err := parsePolicyFlags(allowSpecs, denySpecs)
			if err != nil {
				return err
			}
			if tokenTTL < 0 || maxTTL < 0 {
				return usageError("--token-ttl and --max-ttl must be non-negative")
			}

			secretRequest := client.CreateClientSecretRequest{
				Description: strings.TrimSpace(secretDescription),
			}
			var (
				secretTTLDuration time.Duration
				hasSecretTTL      bool
			)
			if strings.TrimSpace(secretTTL) != "" {
				duration, err := parseExtendedDuration(secretTTL)
				if err != nil {
					return usageError("invalid --secret-ttl %q: %v", secretTTL, err)
				}
				if duration <= 0 {
					return usageError("invalid --secret-ttl %q: duration must be positive", secretTTL)
				}
				secretTTLDuration = duration
				hasSecretTTL = true
				expiresAt := time.Now().UTC().Add(duration)
				secretRequest.ExpiresAt = &expiresAt
			}

			trimmedPublicURL := strings.TrimRight(strings.TrimSpace(publicURL), "/")
			if trimmedPublicURL != "" {
				if !validEnrollmentURL(trimmedPublicURL) {
					return usageError("enrollment server URL must use HTTPS or loopback HTTP, without credentials, query, or fragment")
				}
			}

			resolvedAgentAccess := strings.TrimSpace(agentAccess)
			if agentPreset && resolvedAgentAccess == "" {
				resolvedAgentAccess = client.AgentAccessMetadata
			}
			resolvedNetworkScope := strings.TrimSpace(networkScope)
			resolvedTokenTTL := tokenTTL
			resolvedMaxTTL := maxTTL
			if resolvedAgentAccess != "" {
				if !cmd.Flags().Changed("network") {
					resolvedNetworkScope = client.NetworkScopePrivateOnly
				}
				if !cmd.Flags().Changed("max-ttl") {
					resolvedMaxTTL = time.Duration(model.AgentMaxLifetimeSeconds) * time.Second
				}
				if !cmd.Flags().Changed("token-ttl") {
					resolvedTokenTTL = time.Duration(model.AgentMaxTokenTTLSeconds) * time.Second
					if resolvedMaxTTL > 0 && resolvedMaxTTL < resolvedTokenTTL {
						resolvedTokenTTL = resolvedMaxTTL
					}
				}
			}

			requestedID := strings.TrimSpace(identityID)
			resolvedCIDRs := splitCommaList(allowedCIDRs)
			provisionParams := agentSafeProvisionParams{
				Name:              resolvedName,
				ID:                requestedID,
				Description:       strings.TrimSpace(description),
				SecretDescription: secretRequest.Description,
				SecretTTL:         secretTTLDuration,
				HasSecretTTL:      hasSecretTTL,
				Admin:             isAdmin,
				AgentAccess:       resolvedAgentAccess,
				Network:           resolvedNetworkScope,
				CIDRs:             resolvedCIDRs,
				TokenTTLSeconds:   int(resolvedTokenTTL.Seconds()),
				MaxTTLSeconds:     int(resolvedMaxTTL.Seconds()),
				Policies:          rules,
				PublicURL:         trimmedPublicURL,
			}

			if app.agentSafeActive {
				destCopy := destination
				paramsCopy := provisionParams
				if err := app.precheckAgentSafePolicy(agentSafeMatchRequest{
					Operation:       agentSafeOpIdentityProvision,
					Target:          canonicalIdentityTarget(provisionParams.ID, provisionParams.Name),
					Destination:     &destCopy,
					ProvisionParams: &paramsCopy,
				}); err != nil {
					return err
				}
			}

			if err := app.preflightCredentialDestination(cmd.Context(), destination); err != nil {
				return err
			}

			apiClient, issuanceClient, _, _, err := app.buildCredentialIssuanceClients(true, true)
			if err != nil {
				return err
			}

			var approvedProvision agentSafeException
			if app.agentSafeActive {
				approvedProvision, err = app.authorizeAgentSafeProvision(cmd.Context(), apiClient, destination, provisionParams)
				if err != nil {
					return err
				}
			}

			resolvedURL, err := resolveEnrollmentURL(cmd, apiClient, publicURL)
			if err != nil {
				return err
			}

			if app.agentSafeActive {
				if err := app.checkAgentSafeExceptionNotExpired(approvedProvision); err != nil {
					return err
				}
			}

			identity, err := issuanceClient.CreateIdentity(cmd.Context(), client.CreateIdentityRequest{
				ID:              requestedID,
				Name:            resolvedName,
				Description:     strings.TrimSpace(description),
				AuthType:        client.AuthTypeUniversal,
				IsAdmin:         isAdmin,
				AgentAccess:     resolvedAgentAccess,
				NetworkScope:    resolvedNetworkScope,
				AllowedCIDRs:    resolvedCIDRs,
				TokenTTLSeconds: int(resolvedTokenTTL.Seconds()),
				MaxTTLSeconds:   int(resolvedMaxTTL.Seconds()),
				Policies:        rules,
			})
			if err != nil {
				return formatIssuanceError("provision.create_identity", requestedID, err)
			}

			if app.agentSafeActive {
				if expiredErr := app.checkAgentSafeExceptionNotExpired(approvedProvision); expiredErr != nil {
					_ = compensateProvisionFailure(cmd.Context(), apiClient, identity, nil, expiredErr)
					return expiredErr
				}
			}

			mintedSecret, err := issuanceClient.CreateClientSecret(cmd.Context(), identity.ID, secretRequest)
			if err != nil {
				return compensateProvisionFailure(cmd.Context(), apiClient, identity, nil, err)
			}

			if app.agentSafeActive {
				if expiredErr := app.checkAgentSafeExceptionNotExpired(approvedProvision); expiredErr != nil {
					_ = compensateProvisionFailure(cmd.Context(), apiClient, identity, &mintedSecret, expiredErr, mintedSecret.ClientSecret)
					return expiredErr
				}
			}

			payload := enrollmentPayload{
				Version:      enrollmentPayloadVersion,
				URL:          resolvedURL,
				IdentityID:   identity.ID,
				ClientID:     mintedSecret.ClientID,
				ClientSecret: mintedSecret.ClientSecret,
				Name:         identity.Name,
			}

			switch destination.kind {
			case credentialDestinationFile:
				rawPayload, err := encodeEnrollmentPayload(payload)
				if err != nil {
					return compensateProvisionFailure(cmd.Context(), apiClient, identity, &mintedSecret, err, mintedSecret.ClientSecret)
				}
				rawPayload = append(rawPayload, '\n')
				publishedPath, err := app.deliverCredentialToFile(destination, rawPayload, mintedSecret.ClientSecret)
				if err != nil {
					return compensateProvisionFailure(cmd.Context(), apiClient, identity, &mintedSecret, err, mintedSecret.ClientSecret)
				}
				return app.writeCredentialReceipt(cmd, credentialReceipt{
					DestinationKind: credentialDestinationFile,
					Path:            publishedPath,
					URL:             resolvedURL,
					IdentityID:      identity.ID,
					SecretID:        mintedSecret.SecretID,
					ExpiresAt:       mintedSecret.ExpiresAt,
				})

			case credentialDestinationProfile:
				backendName, err := app.deliverCredentialToNewProfile(
					cmd.Context(),
					destination.saveProfile,
					profileSecretKindClientSecret,
					mintedSecret.ClientSecret,
					func(backend credstore.BackendName) clientProfile {
						return clientProfile{
							URL:                 resolvedURL,
							ClientID:            mintedSecret.ClientID,
							ClientSecretBackend: string(backend),
						}
					},
				)
				if err != nil {
					return compensateProvisionFailure(cmd.Context(), apiClient, identity, &mintedSecret, err, mintedSecret.ClientSecret)
				}
				return app.writeCredentialReceipt(cmd, credentialReceipt{
					DestinationKind: credentialDestinationProfile,
					Profile:         destination.saveProfile,
					VaultBackend:    string(backendName),
					URL:             resolvedURL,
					IdentityID:      identity.ID,
					SecretID:        mintedSecret.SecretID,
					ExpiresAt:       mintedSecret.ExpiresAt,
				})

			case credentialDestinationQR:
				rawPayload, err := encodeEnrollmentPayload(payload)
				if err != nil {
					return compensateProvisionFailure(cmd.Context(), apiClient, identity, &mintedSecret, err, mintedSecret.ClientSecret)
				}
				renderedQR, err := renderTerminalQR(string(rawPayload))
				if err != nil {
					return compensateProvisionFailure(cmd.Context(), apiClient, identity, &mintedSecret, err, mintedSecret.ClientSecret)
				}

				errOut := cmd.ErrOrStderr()
				palette := newCLIPalette(errOut)
				_, _ = fmt.Fprintf(
					errOut,
					"%s This QR code contains a bearer client secret. Do not take screenshots, record your screen, or share this terminal output.\n",
					palette.boldRed("WARNING:"),
				)
				_, _ = fmt.Fprintf(errOut, "Identity: %s (id=%s, url=%s)\n", identity.Name, identity.ID, resolvedURL)
				if mintedSecret.ExpiresAt != nil {
					_, _ = fmt.Fprintf(
						errOut,
						"Secret ID: %s (credential expires %s; the device must be re-enrolled afterward)\n",
						mintedSecret.SecretID,
						mintedSecret.ExpiresAt.UTC().Format(time.RFC3339),
					)
				} else {
					_, _ = fmt.Fprintf(
						errOut,
						"Secret ID: %s (no expiration; pass --secret-ttl to expire this device's credential, after which the device must be re-enrolled)\n",
						mintedSecret.SecretID,
					)
				}
				_, _ = fmt.Fprint(cmd.OutOrStdout(), renderedQR)
				return nil

			default: // credentialDestinationStdout
				if app.jsonOutput {
					return app.writeJSON(cmd, payload)
				}

				output := cmd.OutOrStdout()
				_, _ = fmt.Fprintf(output, "Identity ID:   %s\n", payload.IdentityID)
				_, _ = fmt.Fprintf(output, "Name:          %s\n", payload.Name)
				_, _ = fmt.Fprintf(output, "URL:           %s\n", payload.URL)
				_, _ = fmt.Fprintf(output, "Secret ID:     %s\n", mintedSecret.SecretID)
				_, _ = fmt.Fprintf(output, "Client ID:     %s\n", payload.ClientID)
				_, _ = fmt.Fprintf(output, "Client Secret: %s\n", payload.ClientSecret)
				if mintedSecret.ExpiresAt != nil {
					_, _ = fmt.Fprintf(output, "Expires At:    %s\n", mintedSecret.ExpiresAt.UTC().Format(time.RFC3339))
				}
				_, _ = fmt.Fprintln(output, "Store this client secret now; it cannot be retrieved again. Prefer --out-file or --save-profile to avoid printing secrets.")
				return nil
			}
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&name, "name", "", "Device identity name (e.g. boveda-ios-christians-iphone); may also be passed as positional arg")
	flags.StringVar(&identityID, "id", "", "Optional explicit identity slug ID")
	flags.StringVar(&description, "description", "", "Human-readable identity description")
	flags.StringVar(&secretDescription, "secret-description", "device enrollment", "Label describing the minted client secret")
	flags.StringVar(&secretTTL, "secret-ttl", "", "Expiration duration for the minted client secret; the enrolled device or host must be re-enrolled after it expires (e.g. 24h, 30d, 90d)")
	flags.BoolVar(&isAdmin, "admin", false, "Grant admin privileges (Admin Listener only)")
	flags.BoolVar(&agentPreset, "agent", false, "Create a restricted agent identity (defaults: agent_access=metadata, network=private_only, token-ttl=15m, max-ttl=1h)")
	flags.StringVar(&agentAccess, "agent-access", "", "Restricted agent operation ceiling (metadata, read, write, read_write)")
	flags.StringVar(&networkScope, "network", client.NetworkScopePrivateOnly, "Network scope (private_only or any)")
	flags.StringSliceVar(&allowedCIDRs, "cidr", nil, "Optional allowed client CIDR or IP (repeatable)")
	flags.DurationVar(&tokenTTL, "token-ttl", 15*time.Minute, "Short-lived session token TTL")
	flags.DurationVar(&maxTTL, "max-ttl", 2*time.Hour, "Maximum renewable token lifetime")
	flags.StringArrayVar(&allowSpecs, "allow", nil, "Allow policy rule <project>:<env>:<path>=<actions> (repeatable)")
	flags.StringArrayVar(&denySpecs, "deny", nil, "Deny policy rule <project>:<env>:<path>=<actions> (repeatable)")
	flags.StringVar(&publicURL, "public-url", "", "Override server URL embedded in the enrollment payload")
	flags.BoolVar(&outputOpts.qr, "qr", false, "Render the enrollment payload as a terminal QR code (terminal-only sensitive mode, never written to a file)")
	registerCredentialOutputFlags(cmd, outputSpec, &outputOpts)
	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         true,
		EmitsCredentials:     true,
		RequiresAdmin:        true,
		SupportsSecureOutput: true,
		Risk:                 SecurityRiskHigh,
		Effects:              []SecurityEffect{EffectAccessChange, EffectCredentialAccess, EffectLocalWrite, EffectRemoteWrite},
		Conflicts: []SecurityModeConflict{
			{
				Reason: "--qr and --json cannot be combined",
				AllOf:  []SecurityFlagPredicate{flagBool("qr", true), flagBool("json", true)},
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
				Reason: "conflicting output destinations (--out-file, --qr)",
				AllOf:  []SecurityFlagPredicate{flagChanged("out-file", true), flagBool("qr", true)},
			},
			{
				Reason: "conflicting output destinations (--save-profile, --stdout)",
				AllOf:  []SecurityFlagPredicate{flagChanged("save-profile", true), flagBool("stdout", true)},
			},
			{
				Reason: "conflicting output destinations (--save-profile, --qr)",
				AllOf:  []SecurityFlagPredicate{flagChanged("save-profile", true), flagBool("qr", true)},
			},
			{
				Reason: "conflicting output destinations (--stdout, --qr)",
				AllOf:  []SecurityFlagPredicate{flagBool("stdout", true), flagBool("qr", true)},
			},
		},
		Overrides: []SecurityOverride{
			{
				Description:          "With --out-file, enrollment v1 JSON is written atomically to a 0600 file in a private directory and stdout prints a metadata receipt only.",
				AllOf:                []SecurityFlagPredicate{flagPresent("out-file", true), flagPresent("save-profile", false), flagBool("stdout", false), flagBool("qr", false)},
				MutatesState:         true,
				EmitsCredentials:     false,
				RequiresAdmin:        true,
				SupportsSecureOutput: true,
				Risk:                 SecurityRiskHigh,
				Effects:              []SecurityEffect{EffectAccessChange, EffectCredentialAccess, EffectLocalWrite, EffectRemoteWrite},
			},
			{
				Description:          "With --save-profile, the provisioned client secret is saved into a new vaulted profile bound to the enrollment URL and stdout prints a metadata receipt only.",
				AllOf:                []SecurityFlagPredicate{flagPresent("save-profile", true), flagPresent("out-file", false), flagBool("stdout", false), flagBool("qr", false)},
				MutatesState:         true,
				EmitsCredentials:     false,
				RequiresAdmin:        true,
				SupportsSecureOutput: true,
				Risk:                 SecurityRiskHigh,
				Effects:              []SecurityEffect{EffectAccessChange, EffectCredentialAccess, EffectLocalWrite, EffectRemoteWrite},
			},
			{
				Description:          "With --qr, the enrollment payload is rendered directly to an interactive terminal without writing local files.",
				AllOf:                []SecurityFlagPredicate{flagBool("qr", true)},
				MutatesState:         true,
				EmitsCredentials:     true,
				RequiresAdmin:        true,
				SupportsSecureOutput: true,
				Risk:                 SecurityRiskHigh,
				Effects:              []SecurityEffect{EffectAccessChange, EffectCredentialAccess, EffectRemoteWrite},
			},
			{
				Description:          "With --stdout, the enrollment payload is printed directly to stdout without writing local files.",
				AllOf:                []SecurityFlagPredicate{flagBool("stdout", true)},
				MutatesState:         true,
				EmitsCredentials:     true,
				RequiresAdmin:        true,
				SupportsSecureOutput: true,
				Risk:                 SecurityRiskHigh,
				Effects:              []SecurityEffect{EffectAccessChange, EffectCredentialAccess, EffectRemoteWrite},
			},
		},
	})
	return cmd
}

func resolveEnrollmentURL(
	cmd *cobra.Command,
	apiClient *client.Client,
	explicit string,
) (string, error) {
	resolved := strings.TrimRight(strings.TrimSpace(explicit), "/")
	if resolved == "" {
		status, err := apiClient.Status(cmd.Context())
		if err != nil {
			return "", apiError(err)
		}
		resolved = strings.TrimRight(strings.TrimSpace(status.PublicURL), "/")
	}
	if resolved == "" {
		return "", usageError("enrollment URL could not be resolved: server public_url is not configured; pass --public-url <url>")
	}
	if !validEnrollmentURL(resolved) {
		return "", usageError("enrollment server URL must use HTTPS or loopback HTTP, without credentials, query, or fragment")
	}
	return resolved, nil
}

func encodeEnrollmentPayload(payload enrollmentPayload) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(payload); err != nil {
		return nil, fmt.Errorf("encode enrollment payload: %w", err)
	}
	return bytes.TrimSuffix(buffer.Bytes(), []byte("\n")), nil
}

func renderTerminalQR(content string) (string, error) {
	code, err := qrcode.New(content, qrcode.Medium)
	if err != nil {
		return "", fmt.Errorf("generate QR code: %w", err)
	}
	return renderQRHalfBlocks(code.Bitmap()), nil
}

func renderQRHalfBlocks(bitmap [][]bool) string {
	if len(bitmap) == 0 {
		return ""
	}
	var builder strings.Builder
	height := len(bitmap)
	for row := 0; row < height; row += 2 {
		topRow := bitmap[row]
		var bottomRow []bool
		if row+1 < height {
			bottomRow = bitmap[row+1]
		}
		for col := range topRow {
			// Invert so light/quiet-zone modules render as solid blocks on dark terminals
			// and dark modules render as spaces; iOS Vision scans both polarities.
			topLight := !topRow[col]
			bottomLight := true
			if col < len(bottomRow) {
				bottomLight = !bottomRow[col]
			}
			switch {
			case topLight && bottomLight:
				builder.WriteRune('█')
			case topLight && !bottomLight:
				builder.WriteRune('▀')
			case !topLight && bottomLight:
				builder.WriteRune('▄')
			default:
				builder.WriteRune(' ')
			}
		}
		builder.WriteByte('\n')
	}
	return builder.String()
}
