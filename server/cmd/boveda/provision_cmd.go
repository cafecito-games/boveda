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
		networkScope      string
		allowedCIDRs      []string
		tokenTTL          time.Duration
		maxTTL            time.Duration
		allowSpecs        []string
		denySpecs         []string
		publicURL         string
		renderQR          bool
	)

	cmd := &cobra.Command{
		Use:   "provision [name]",
		Short: "Create a per-device identity and mint an enrollment credential (optionally as a terminal QR code)",
		Long: "Create a dedicated per-device Universal Auth identity and mint a client secret for device enrollment.\n\n" +
			"With --qr, renders the enrollment payload directly to the terminal as a scannable QR code.\n" +
			"The payload is never written to a file. Treat the terminal output as a bearer credential.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if renderQR && app.jsonOutput {
				return usageError("--qr and --json cannot be combined")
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
			if strings.TrimSpace(secretTTL) != "" {
				duration, err := parseExtendedDuration(secretTTL)
				if err != nil {
					return usageError("invalid --secret-ttl %q: %v", secretTTL, err)
				}
				if duration <= 0 {
					return usageError("invalid --secret-ttl %q: duration must be positive", secretTTL)
				}
				expiresAt := time.Now().UTC().Add(duration)
				secretRequest.ExpiresAt = &expiresAt
			}

			apiClient, _, err := app.buildClient(true)
			if err != nil {
				return err
			}

			resolvedURL, err := resolveEnrollmentURL(cmd, apiClient, publicURL)
			if err != nil {
				return err
			}

			identity, err := apiClient.CreateIdentity(cmd.Context(), client.CreateIdentityRequest{
				ID:              strings.TrimSpace(identityID),
				Name:            resolvedName,
				Description:     strings.TrimSpace(description),
				AuthType:        client.AuthTypeUniversal,
				IsAdmin:         isAdmin,
				NetworkScope:    strings.TrimSpace(networkScope),
				AllowedCIDRs:    splitCommaList(allowedCIDRs),
				TokenTTLSeconds: int(tokenTTL.Seconds()),
				MaxTTLSeconds:   int(maxTTL.Seconds()),
				Policies:        rules,
			})
			if err != nil {
				return apiError(err)
			}

			mintedSecret, err := apiClient.CreateClientSecret(cmd.Context(), identity.ID, secretRequest)
			if err != nil {
				// Clean up the newly created identity so failed provisioning does not leave an orphan behind.
				_ = apiClient.DeleteIdentity(cmd.Context(), identity.ID)
				return apiError(err)
			}

			payload := enrollmentPayload{
				Version:      enrollmentPayloadVersion,
				URL:          resolvedURL,
				IdentityID:   identity.ID,
				ClientID:     mintedSecret.ClientID,
				ClientSecret: mintedSecret.ClientSecret,
				Name:         identity.Name,
			}

			if app.jsonOutput {
				return app.writeJSON(cmd, payload)
			}

			if renderQR {
				rawPayload, err := encodeEnrollmentPayload(payload)
				if err != nil {
					return runtimeError(err)
				}
				renderedQR, err := renderTerminalQR(string(rawPayload))
				if err != nil {
					return runtimeError(err)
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
			_, _ = fmt.Fprintln(output, "Store this client secret now; it cannot be retrieved again. Pass --qr to render a terminal QR code.")
			return nil
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&name, "name", "", "Device identity name (e.g. boveda-ios-christians-iphone); may also be passed as positional arg")
	flags.StringVar(&identityID, "id", "", "Optional explicit identity slug ID")
	flags.StringVar(&description, "description", "", "Human-readable identity description")
	flags.StringVar(&secretDescription, "secret-description", "device enrollment", "Label describing the minted client secret")
	flags.StringVar(&secretTTL, "secret-ttl", "", "Expiration duration for the minted client secret; the enrolled device or host must be re-enrolled after it expires (e.g. 24h, 30d, 90d)")
	flags.BoolVar(&isAdmin, "admin", false, "Grant admin privileges (Admin Listener only)")
	flags.StringVar(&networkScope, "network", client.NetworkScopePrivateOnly, "Network scope (private_only or any)")
	flags.StringSliceVar(&allowedCIDRs, "cidr", nil, "Optional allowed client CIDR or IP (repeatable)")
	flags.DurationVar(&tokenTTL, "token-ttl", 15*time.Minute, "Short-lived session token TTL")
	flags.DurationVar(&maxTTL, "max-ttl", 2*time.Hour, "Maximum renewable token lifetime")
	flags.StringArrayVar(&allowSpecs, "allow", nil, "Allow policy rule <project>:<env>:<path>=<actions> (repeatable)")
	flags.StringArrayVar(&denySpecs, "deny", nil, "Deny policy rule <project>:<env>:<path>=<actions> (repeatable)")
	flags.StringVar(&publicURL, "public-url", "", "Override server URL embedded in the enrollment payload")
	flags.BoolVar(&renderQR, "qr", false, "Render the enrollment payload as a terminal QR code (terminal-only, never written to a file)")
	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         true,
		EmitsCredentials:     true,
		RequiresAdmin:        true,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskHigh,
		Effects:              []SecurityEffect{EffectAccessChange, EffectCredentialAccess, EffectRemoteWrite},
		Conflicts: []SecurityModeConflict{
			{
				Reason: "--qr and --json cannot be combined",
				AllOf:  []SecurityFlagPredicate{flagBool("qr", true), flagBool("json", true)},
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
	if trimmed := strings.TrimSpace(explicit); trimmed != "" {
		return strings.TrimRight(trimmed, "/"), nil
	}
	status, err := apiClient.Status(cmd.Context())
	if err != nil {
		return "", apiError(err)
	}
	if trimmed := strings.TrimSpace(status.PublicURL); trimmed != "" {
		return strings.TrimRight(trimmed, "/"), nil
	}
	return "", usageError("enrollment URL could not be resolved: server public_url is not configured; pass --public-url <url>")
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
