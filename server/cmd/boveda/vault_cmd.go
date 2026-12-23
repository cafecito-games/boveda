// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/cafecito-games/boveda/server/internal/credstore"
)

type vaultProfileSummary struct {
	Total             int      `json:"total"`
	VaultBacked       int      `json:"vault_backed"`
	LegacyPlaintext   int      `json:"legacy_plaintext"`
	SessionOnly       int      `json:"session_only"`
	PlaintextProfiles []string `json:"plaintext_profiles,omitempty"`
}

type vaultStatusPayload struct {
	Mode               credstore.Mode            `json:"mode"`
	ModeSource         string                    `json:"mode_source"`
	ActiveBackend      credstore.BackendName     `json:"active_backend,omitempty"`
	ActiveError        string                    `json:"active_error,omitempty"`
	OSKeyringAvailable bool                      `json:"os_keyring_available"`
	EncryptedFilePath  string                    `json:"encrypted_file_path,omitempty"`
	EncryptedFileExist bool                      `json:"encrypted_file_exists"`
	Backends           []credstore.BackendStatus `json:"backends"`
	Profiles           vaultProfileSummary       `json:"profiles"`
}

type migratedCredentialRecord struct {
	Profile string `json:"profile"`
	Field   string `json:"field"`
	From    string `json:"from"`
	To      string `json:"to"`
}

type vaultMigratePayload struct {
	TargetBackend credstore.BackendName      `json:"target_backend"`
	Migrated      []migratedCredentialRecord `json:"migrated"`
	Skipped       int                        `json:"skipped"`
}

func (app *cliApp) newAuthVaultCommand() *cobra.Command {
	vaultCmd := &cobra.Command{
		Use:   "vault",
		Short: "Inspect, configure, and migrate the local credential vault backend",
		Long: "Inspect, configure, and migrate local CLI credential storage.\n\n" +
			"Available vault modes:\n" +
			"  - auto    Use the native OS keyring when available, falling back to an encrypted file (default)\n" +
			"  - keyring Require the native OS keyring (macOS Keychain with per-binary ACL, Linux Secret Service/KWallet, Windows Credential Manager)\n" +
			"  - file    Always store credentials in the XChaCha20-Poly1305 encrypted-file vault\n\n" +
			"Client secrets and static/session tokens are never persisted in plaintext in profiles.json.\n" +
			"Run `boveda auth vault migrate` to move legacy plaintext entries into the active credential vault.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return app.runAuthVaultStatus(cmd)
		},
	}

	vaultCmd.AddCommand(
		app.newAuthVaultStatusCommand(),
		app.newAuthVaultSetCommand(),
		app.newAuthVaultMigrateCommand(),
	)

	app.annotateCommandSecurity(vaultCmd, CommandSecurityMetadata{
		MutatesState:         false,
		EmitsCredentials:     false,
		RequiresAdmin:        false,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskLow,
		Effects:              []SecurityEffect{EffectMetadataRead},
	})
	return vaultCmd
}

func (app *cliApp) newAuthVaultStatusCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show the active credential vault backend, platform availability, and legacy plaintext status",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return app.runAuthVaultStatus(cmd)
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

func (app *cliApp) runAuthVaultStatus(cmd *cobra.Command) error {
	store, err := loadProfileStore()
	if err != nil {
		return runtimeError(err)
	}
	manager, modeSource, err := app.credentialManager(store)
	if err != nil {
		return usageError("%v", err)
	}

	report := manager.Status(cmd.Context())
	fileExists := false
	if report.EncryptedFilePath != "" {
		if _, statErr := os.Stat(report.EncryptedFilePath); statErr == nil {
			fileExists = true
		}
	}

	summary := summarizeVaultProfiles(store)
	payload := vaultStatusPayload{
		Mode:               report.Mode,
		ModeSource:         modeSource,
		ActiveBackend:      report.ActiveBackend,
		ActiveError:        report.ActiveError,
		OSKeyringAvailable: report.OSKeyringAvail,
		EncryptedFilePath:  report.EncryptedFilePath,
		EncryptedFileExist: fileExists,
		Backends:           report.Backends,
		Profiles:           summary,
	}

	if app.jsonOutput {
		return app.writeJSON(cmd, payload)
	}

	output := cmd.OutOrStdout()
	_, _ = fmt.Fprintf(output, "Vault Mode:     %s (source: %s)\n", payload.Mode, payload.ModeSource)
	if payload.ActiveBackend != "" {
		_, _ = fmt.Fprintf(output, "Active Backend: %s\n", payload.ActiveBackend)
	} else {
		_, _ = fmt.Fprintf(output, "Active Backend: unavailable (%s)\n", payload.ActiveError)
	}
	_, _ = fmt.Fprintf(output, "OS Keyring:     %t\n", payload.OSKeyringAvailable)
	if payload.EncryptedFilePath != "" {
		_, _ = fmt.Fprintf(output, "Encrypted File: %s (exists=%t)\n", payload.EncryptedFilePath, payload.EncryptedFileExist)
	}
	_, _ = fmt.Fprintf(
		output,
		"Profiles:       %d total (%d vault-backed, %d session-only, %d legacy plaintext)\n",
		payload.Profiles.Total,
		payload.Profiles.VaultBacked,
		payload.Profiles.SessionOnly,
		payload.Profiles.LegacyPlaintext,
	)

	if len(payload.Backends) > 0 {
		_, _ = fmt.Fprintln(output)
		writer := newTabWriter(output)
		_, _ = fmt.Fprintln(writer, "BACKEND\tACTIVE\tAVAILABLE\tDETAILS")
		for _, backend := range payload.Backends {
			activeMark := ""
			if backend.Active {
				activeMark = "*"
			}
			detail := backend.Reason
			if detail == "" {
				detail = backend.Description
			}
			_, _ = fmt.Fprintf(writer, "%s\t%s\t%t\t%s\n", backend.Name, activeMark, backend.Available, detail)
		}
		if err := writer.Flush(); err != nil {
			return runtimeError(err)
		}
	}

	if len(payload.Profiles.PlaintextProfiles) > 0 {
		_, _ = fmt.Fprintf(
			cmd.ErrOrStderr(),
			"warning: legacy plaintext credentials found in profiles.json (%s); run 'boveda auth vault migrate'\n",
			strings.Join(payload.Profiles.PlaintextProfiles, ", "),
		)
	}
	return nil
}

func (app *cliApp) newAuthVaultSetCommand() *cobra.Command {
	var migrateExisting bool

	cmd := &cobra.Command{
		Use:   "set <auto|keyring|file>",
		Short: "Configure the preferred local credential vault backend mode",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			mode, err := credstore.ParseMode(args[0])
			if err != nil {
				return usageError("%v", err)
			}

			store, err := loadProfileStore()
			if err != nil {
				return runtimeError(err)
			}

			// Validate that the requested mode resolves cleanly before persisting it.
			manager, err := app.credentialManagerForMode(mode)
			if err != nil {
				return runtimeError(err)
			}
			activeBackend, err := manager.ResolveWriteBackend(cmd.Context())
			if err != nil {
				return runtimeError(err)
			}

			store.VaultBackend = string(mode)
			if err := saveProfileStore(store); err != nil {
				return runtimeError(err)
			}

			var migrationResult *vaultMigratePayload
			if migrateExisting {
				migrated, err := app.migrateVaultCredentials(cmd.Context(), &store, manager, activeBackend, true)
				if err != nil {
					return err
				}
				migrationResult = &migrated
			}

			if app.jsonOutput {
				result := map[string]any{
					"mode":           mode,
					"active_backend": activeBackend.Name(),
				}
				if migrationResult != nil {
					result["migration"] = migrationResult
				}
				return app.writeJSON(cmd, result)
			}

			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Configured vault mode %q (active backend: %s)\n", mode, activeBackend.Name())
			if migrationResult != nil {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Migrated %d credential(s) to %s\n", len(migrationResult.Migrated), migrationResult.TargetBackend)
			}
			if envOverride := strings.TrimSpace(os.Getenv(envBovedaVaultBackend)); envOverride != "" {
				_, _ = fmt.Fprintf(
					cmd.ErrOrStderr(),
					"warning: %s=%q is set in the environment and overrides profiles.json until unset\n",
					envBovedaVaultBackend,
					envOverride,
				)
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&migrateExisting, "migrate", false, "Migrate existing legacy plaintext and vault-backed credentials to the newly active backend")
	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         true,
		EmitsCredentials:     false,
		RequiresAdmin:        false,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskMedium,
		Effects:              []SecurityEffect{EffectCredentialAccess, EffectLocalWrite},
		Overrides: []SecurityOverride{
			{
				Description:          "Without --migrate, vault set updates local backend configuration without reading stored credentials.",
				AllOf:                []SecurityFlagPredicate{flagBool("migrate", false)},
				MutatesState:         true,
				EmitsCredentials:     false,
				RequiresAdmin:        false,
				SupportsSecureOutput: false,
				Risk:                 SecurityRiskMedium,
				Effects:              []SecurityEffect{EffectLocalWrite},
			},
		},
	})
	return cmd
}

func (app *cliApp) newAuthVaultMigrateCommand() *cobra.Command {
	var migrateAll bool

	cmd := &cobra.Command{
		Use:   "migrate",
		Short: "Migrate legacy plaintext profile credentials into the active credential vault",
		Long: "Move legacy plaintext client_secret and token entries out of profiles.json into the active\n" +
			"credential vault backend. Pass --all to also re-home credentials currently stored in another\n" +
			"vault backend into the currently active backend.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			store, err := loadProfileStore()
			if err != nil {
				return runtimeError(err)
			}
			manager, _, err := app.credentialManager(store)
			if err != nil {
				return usageError("%v", err)
			}
			targetBackend, err := manager.ResolveWriteBackend(cmd.Context())
			if err != nil {
				return runtimeError(err)
			}

			result, err := app.migrateVaultCredentials(cmd.Context(), &store, manager, targetBackend, migrateAll)
			if err != nil {
				return err
			}

			if app.jsonOutput {
				return app.writeJSON(cmd, result)
			}
			if len(result.Migrated) == 0 {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "No credentials needed migration (active backend: %s).\n", result.TargetBackend)
				return nil
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Migrated %d credential(s) into %s:\n", len(result.Migrated), result.TargetBackend)
			for _, item := range result.Migrated {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  - profile %q (%s): %s -> %s\n", item.Profile, item.Field, item.From, item.To)
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&migrateAll, "all", false, "Also migrate vault-backed credentials currently stored in a different backend")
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

func (app *cliApp) migrateVaultCredentials(
	ctx context.Context,
	store *profileStore,
	manager *credstore.Manager,
	targetBackend credstore.Backend,
	includeCrossBackend bool,
) (vaultMigratePayload, error) {
	targetName := targetBackend.Name()
	names := make([]string, 0, len(store.Profiles))
	for name := range store.Profiles {
		names = append(names, name)
	}
	slices.Sort(names)

	type pendingCleanup struct {
		backend credstore.BackendName
		account string
	}

	result := vaultMigratePayload{
		TargetBackend: targetName,
		Migrated:      make([]migratedCredentialRecord, 0),
	}
	var cleanups []pendingCleanup
	storeChanged := false

	for _, name := range names {
		profile := store.Profiles[name]
		profileModified := false

		// Migrate client_secret (legacy plaintext or cross-backend).
		if profile.hasPlaintextClientSecret() {
			secret := strings.TrimSpace(profile.ClientSecret)
			if err := targetBackend.Set(ctx, credstore.ProfileClientSecretAccount(name), secret); err != nil {
				return vaultMigratePayload{}, vaultActionError(err)
			}
			oldBackend := strings.TrimSpace(profile.ClientSecretBackend)
			profile.ClientSecret = ""
			profile.ClientSecretBackend = string(targetName)
			profileModified = true
			result.Migrated = append(result.Migrated, migratedCredentialRecord{
				Profile: name,
				Field:   "client_secret",
				From:    "plaintext",
				To:      string(targetName),
			})
			if oldBackend != "" && oldBackend != string(targetName) {
				if parsedOld, parseErr := credstore.ParseBackendName(oldBackend); parseErr == nil {
					cleanups = append(cleanups, pendingCleanup{
						backend: parsedOld,
						account: credstore.ProfileClientSecretAccount(name),
					})
				}
			}
		} else if includeCrossBackend && strings.TrimSpace(profile.ClientSecretBackend) != "" && profile.ClientSecretBackend != string(targetName) {
			sourceName, err := credstore.ParseBackendName(profile.ClientSecretBackend)
			if err != nil {
				return vaultMigratePayload{}, runtimeError(fmt.Errorf("profile %q has unknown client_secret_backend %q", name, profile.ClientSecretBackend))
			}
			account := credstore.ProfileClientSecretAccount(name)
			secret, err := manager.GetFrom(ctx, sourceName, account)
			if err != nil {
				return vaultMigratePayload{}, vaultActionError(fmt.Errorf("read client secret for profile %q from %s: %w", name, sourceName, err))
			}
			if err := targetBackend.Set(ctx, account, secret); err != nil {
				return vaultMigratePayload{}, vaultActionError(err)
			}
			profile.ClientSecretBackend = string(targetName)
			profileModified = true
			result.Migrated = append(result.Migrated, migratedCredentialRecord{
				Profile: name,
				Field:   "client_secret",
				From:    string(sourceName),
				To:      string(targetName),
			})
			cleanups = append(cleanups, pendingCleanup{backend: sourceName, account: account})
		}

		// Migrate token (legacy plaintext or cross-backend).
		if profile.hasPlaintextToken() {
			token := strings.TrimSpace(profile.Token)
			if err := targetBackend.Set(ctx, credstore.ProfileTokenAccount(name), token); err != nil {
				return vaultMigratePayload{}, vaultActionError(err)
			}
			oldBackend := strings.TrimSpace(profile.TokenBackend)
			profile.Token = ""
			profile.TokenBackend = string(targetName)
			profileModified = true
			result.Migrated = append(result.Migrated, migratedCredentialRecord{
				Profile: name,
				Field:   "token",
				From:    "plaintext",
				To:      string(targetName),
			})
			if oldBackend != "" && oldBackend != string(targetName) {
				if parsedOld, parseErr := credstore.ParseBackendName(oldBackend); parseErr == nil {
					cleanups = append(cleanups, pendingCleanup{
						backend: parsedOld,
						account: credstore.ProfileTokenAccount(name),
					})
				}
			}
		} else if includeCrossBackend && strings.TrimSpace(profile.TokenBackend) != "" && profile.TokenBackend != string(targetName) {
			sourceName, err := credstore.ParseBackendName(profile.TokenBackend)
			if err != nil {
				return vaultMigratePayload{}, runtimeError(fmt.Errorf("profile %q has unknown token_backend %q", name, profile.TokenBackend))
			}
			account := credstore.ProfileTokenAccount(name)
			token, err := manager.GetFrom(ctx, sourceName, account)
			if err != nil {
				return vaultMigratePayload{}, vaultActionError(fmt.Errorf("read token for profile %q from %s: %w", name, sourceName, err))
			}
			if err := targetBackend.Set(ctx, account, token); err != nil {
				return vaultMigratePayload{}, vaultActionError(err)
			}
			profile.TokenBackend = string(targetName)
			profileModified = true
			result.Migrated = append(result.Migrated, migratedCredentialRecord{
				Profile: name,
				Field:   "token",
				From:    string(sourceName),
				To:      string(targetName),
			})
			cleanups = append(cleanups, pendingCleanup{backend: sourceName, account: account})
		}

		if profileModified {
			store.Profiles[name] = profile
			storeChanged = true
		} else {
			result.Skipped++
		}
	}

	if storeChanged {
		if err := saveProfileStore(*store); err != nil {
			return vaultMigratePayload{}, runtimeError(err)
		}
	}

	// Only remove entries from source backends after profiles.json is safely persisted.
	for _, cleanup := range cleanups {
		if err := manager.DeleteFrom(ctx, cleanup.backend, cleanup.account); err != nil && !errors.Is(err, credstore.ErrNotFound) {
			if app.logger != nil {
				app.logger.Debug(
					"failed to remove old credential after migration",
					slog.String("backend", string(cleanup.backend)),
					slog.String("error", err.Error()),
				)
			}
		}
	}

	return result, nil
}

func summarizeVaultProfiles(store profileStore) vaultProfileSummary {
	summary := vaultProfileSummary{
		Total: len(store.Profiles),
	}
	names := make([]string, 0, len(store.Profiles))
	for name := range store.Profiles {
		names = append(names, name)
	}
	slices.Sort(names)

	for _, name := range names {
		profile := store.Profiles[name]
		if profile.SessionOnly {
			summary.SessionOnly++
		}
		if profile.hasPlaintextClientSecret() || profile.hasPlaintextToken() {
			summary.LegacyPlaintext++
			summary.PlaintextProfiles = append(summary.PlaintextProfiles, name)
		} else if strings.TrimSpace(profile.ClientSecretBackend) != "" || strings.TrimSpace(profile.TokenBackend) != "" {
			summary.VaultBacked++
		}
	}
	return summary
}

func vaultActionError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, credstore.ErrLocked) || errors.Is(err, credstore.ErrNotFound) {
		return &cliError{
			exitCode: exitCodeAuth,
			message:  err.Error(),
			err:      err,
		}
	}
	return runtimeError(err)
}

func (app *cliApp) deleteProfileSecretStrict(ctx context.Context, manager *credstore.Manager, backendRaw, account string) error {
	trimmedBackend := strings.TrimSpace(backendRaw)
	if trimmedBackend == "" {
		return nil
	}
	if manager == nil {
		return fmt.Errorf("credential manager unavailable to delete secret from %q", trimmedBackend)
	}
	backendName, err := credstore.ParseBackendName(trimmedBackend)
	if err != nil {
		return fmt.Errorf("unknown credential backend %q", trimmedBackend)
	}
	if err := manager.DeleteFrom(ctx, backendName, account); err != nil && !errors.Is(err, credstore.ErrNotFound) {
		return err
	}
	return nil
}

func (app *cliApp) deleteProfileSecretBestEffort(ctx context.Context, manager *credstore.Manager, backendRaw, account string) {
	trimmedBackend := strings.TrimSpace(backendRaw)
	if trimmedBackend == "" || manager == nil {
		return
	}
	backendName, err := credstore.ParseBackendName(trimmedBackend)
	if err != nil {
		return
	}
	if err := manager.DeleteFrom(ctx, backendName, account); err != nil && !errors.Is(err, credstore.ErrNotFound) {
		if app.logger != nil {
			app.logger.Debug(
				"failed to clean up old vault credential",
				slog.String("backend", string(backendName)),
				slog.String("error", err.Error()),
			)
		}
	}
}
