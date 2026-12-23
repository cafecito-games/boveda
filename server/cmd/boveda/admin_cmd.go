// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	client "github.com/cafecito-games/boveda/sdk/go"
	"github.com/cafecito-games/boveda/server/internal/crypto"
)

func (app *cliApp) newAdminCommand() *cobra.Command {
	adminCmd := &cobra.Command{
		Use:   "admin",
		Short: "Vault health, KEK rotation, and encrypted backup/restore (Admin Listener)",
	}

	adminCmd.AddCommand(
		app.newAdminStatusCommand(),
		app.newAdminRekeyCommand(),
		app.newAdminBackupCommand(),
		app.newAdminRestoreCommand(),
	)
	return adminCmd
}

func (app *cliApp) newAdminStatusCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show vault health, active KEK ID, storage backend status, and object counts",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			apiClient, _, err := app.buildClient(true)
			if err != nil {
				return err
			}
			status, err := apiClient.Status(cmd.Context())
			if err != nil {
				return apiError(err)
			}
			if app.jsonOutput {
				return app.writeJSON(cmd, status)
			}

			output := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(output, "Version:       %s\n", status.Version)
			if len(status.Capabilities) > 0 {
				_, _ = fmt.Fprintf(output, "Capabilities:  %s\n", strings.Join(status.Capabilities, ", "))
			}
			_, _ = fmt.Fprintf(output, "Storage:       %s", status.StorageDriver)
			if status.StorageBucket != "" {
				_, _ = fmt.Fprintf(output, " (bucket=%s", status.StorageBucket)
				if status.StoragePrefix != "" {
					_, _ = fmt.Fprintf(output, ", prefix=%s", status.StoragePrefix)
				}
				_, _ = fmt.Fprint(output, ")")
			}
			_, _ = fmt.Fprintln(output)
			_, _ = fmt.Fprintf(output, "Active KEK ID: %s\n", status.ActiveKEKID)
			if status.PublicURL != "" {
				_, _ = fmt.Fprintf(output, "Public URL:    %s\n", status.PublicURL)
			}
			_, _ = fmt.Fprintf(
				output,
				"Counts:        %d projects, %d environments, %d secrets, %d identities\n",
				status.ProjectCount,
				status.EnvironmentCount,
				status.SecretCount,
				status.IdentityCount,
			)
			_, _ = fmt.Fprintf(output, "Audit Buffer:  %d events\n", status.AuditBuffered)
			if status.LastAuditFlushAt != nil {
				_, _ = fmt.Fprintf(output, "Last Flush:    %s\n", status.LastAuditFlushAt.UTC().Format(time.RFC3339))
			}
			_, _ = fmt.Fprintf(output, "Uptime:        %ds\n", status.UptimeSeconds)
			return nil
		},
	}

	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         false,
		EmitsCredentials:     false,
		RequiresAdmin:        true,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskLow,
		Effects:              []SecurityEffect{EffectMetadataRead},
	})
	return cmd
}

type adminRekeyResult struct {
	PreviousKEKID  string `json:"previous_kek_id"`
	ActiveKEKID    string `json:"active_kek_id"`
	RewrappedCount int    `json:"rewrapped_count"`
	CompletedAt    string `json:"completed_at"`
	GeneratedKEK   string `json:"generated_kek,omitempty"`
}

func (app *cliApp) newAdminRekeyCommand() *cobra.Command {
	var (
		newKEK      string
		newKEKFile  string
		generate    bool
		kekID       string
		newKEKIDAlt string
		rewrapAll   bool
	)

	cmd := &cobra.Command{
		Use:   "rekey",
		Short: "Rotate the vault Master Key (KEK) and optionally re-wrap all project DEKs and objects",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			sources := 0
			if strings.TrimSpace(newKEK) != "" {
				sources++
			}
			if strings.TrimSpace(newKEKFile) != "" {
				sources++
			}
			if generate {
				sources++
			}
			if sources == 0 {
				return usageError("specify one of --new-kek, --new-kek-file, or --generate")
			}
			if sources > 1 {
				return usageError("specify only one of --new-kek, --new-kek-file, or --generate")
			}

			resolvedKEK := strings.TrimSpace(newKEK)
			generatedKEK := ""
			if strings.TrimSpace(newKEKFile) != "" {
				raw, err := os.ReadFile(newKEKFile)
				if err != nil {
					return runtimeError(fmt.Errorf("read --new-kek-file %q: %w", newKEKFile, err))
				}
				resolvedKEK = strings.TrimSpace(string(raw))
			} else if generate {
				keyBytes, err := crypto.GenerateKey()
				if err != nil {
					return runtimeError(err)
				}
				resolvedKEK = hex.EncodeToString(keyBytes)
				generatedKEK = resolvedKEK
			}

			resolvedKEKID := firstNonEmpty(kekID, newKEKIDAlt)
			apiClient, _, err := app.buildClient(true)
			if err != nil {
				return err
			}

			response, err := apiClient.Rekey(cmd.Context(), client.RekeyRequest{
				NewKEK:    resolvedKEK,
				NewKEKID:  resolvedKEKID,
				RewrapAll: rewrapAll,
			})
			if err != nil {
				return apiError(err)
			}

			result := adminRekeyResult{
				PreviousKEKID:  response.PreviousKEKID,
				ActiveKEKID:    response.ActiveKEKID,
				RewrappedCount: response.RewrappedCount,
				CompletedAt:    response.CompletedAt,
				GeneratedKEK:   generatedKEK,
			}

			if app.jsonOutput {
				return app.writeJSON(cmd, result)
			}

			output := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(output, "Rotated KEK: %s -> %s\n", result.PreviousKEKID, result.ActiveKEKID)
			_, _ = fmt.Fprintf(output, "Rewrapped:   %d objects\n", result.RewrappedCount)
			_, _ = fmt.Fprintf(output, "Completed:   %s\n", result.CompletedAt)
			if result.GeneratedKEK != "" {
				_, _ = fmt.Fprintf(output, "New KEK:     %s\n", result.GeneratedKEK)
				_, _ = fmt.Fprintln(output, "Save this new Master Key into master.kek and back it up offline before restarting boveda serve.")
			}
			return nil
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&newKEK, "new-kek", "", "New 32-byte Master Key (64 hex chars or base64)")
	flags.StringVar(&newKEKFile, "new-kek-file", "", "Read new 32-byte Master Key from a file")
	flags.BoolVar(&generate, "generate", false, "Generate a fresh random 32-byte hex Master Key")
	flags.StringVar(&kekID, "kek-id", "", "Identifier for the new KEK (e.g. kek-v2)")
	flags.StringVar(&newKEKIDAlt, "new-kek-id", "", "Alias for --kek-id")
	flags.BoolVar(&rewrapAll, "rewrap-all", false, "Rotate all DEKs and re-encrypt every stored vault object")
	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         true,
		EmitsCredentials:     true,
		RequiresAdmin:        true,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskHigh,
		Effects:              []SecurityEffect{EffectCredentialAccess, EffectDestructive, EffectRemoteWrite},
		Conflicts: []SecurityModeConflict{
			{
				Reason: "cannot combine --new-kek with --new-kek-file",
				AllOf:  []SecurityFlagPredicate{flagPresent("new-kek", true), flagPresent("new-kek-file", true)},
			},
			{
				Reason: "cannot combine --new-kek with --generate",
				AllOf:  []SecurityFlagPredicate{flagPresent("new-kek", true), flagBool("generate", true)},
			},
			{
				Reason: "cannot combine --new-kek-file with --generate",
				AllOf:  []SecurityFlagPredicate{flagPresent("new-kek-file", true), flagBool("generate", true)},
			},
		},
		Overrides: []SecurityOverride{
			{
				Description:          "Without --generate, rekey rotates the KEK without printing generated key material to stdout.",
				AllOf:                []SecurityFlagPredicate{flagBool("generate", false)},
				MutatesState:         true,
				EmitsCredentials:     false,
				RequiresAdmin:        true,
				SupportsSecureOutput: false,
				Risk:                 SecurityRiskHigh,
				Effects:              []SecurityEffect{EffectCredentialAccess, EffectDestructive, EffectRemoteWrite},
			},
		},
	})
	return cmd
}

type adminBackupResult struct {
	OutFile    string `json:"out_file"`
	ByteLength int    `json:"byte_length"`
	SHA256     string `json:"sha256"`
	Mode       string `json:"mode"`
}

func (app *cliApp) newAdminBackupCommand() *cobra.Command {
	var (
		outFile      string
		modeFlag     string
		allowTracked bool
	)

	cmd := &cobra.Command{
		Use:   "backup",
		Short: "Export a portable encrypted vault backup snapshot",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			targetOutFile := strings.TrimSpace(outFile)
			if targetOutFile == "" {
				return usageError("--out-file is required")
			}

			fileMode, err := parseOctalFileMode(modeFlag, 0o600)
			if err != nil {
				return err
			}
			if err := refuseGitTrackedPath(targetOutFile, allowTracked); err != nil {
				return err
			}

			apiClient, _, err := app.buildClient(true)
			if err != nil {
				return err
			}

			bundle, err := apiClient.ExportBackup(cmd.Context())
			if err != nil {
				return apiError(err)
			}

			if err := writeFileAtomic(targetOutFile, bundle, fileMode); err != nil {
				return runtimeError(fmt.Errorf("write backup file %q: %w", targetOutFile, err))
			}

			sum := sha256.Sum256(bundle)
			result := adminBackupResult{
				OutFile:    targetOutFile,
				ByteLength: len(bundle),
				SHA256:     hex.EncodeToString(sum[:]),
				Mode:       fmt.Sprintf("%04o", fileMode),
			}
			if app.jsonOutput {
				return app.writeJSON(cmd, result)
			}
			_, _ = fmt.Fprintf(
				cmd.OutOrStdout(),
				"Wrote encrypted backup to %s (%d bytes, sha256=%s, mode %s)\n",
				result.OutFile,
				result.ByteLength,
				result.SHA256,
				result.Mode,
			)
			return nil
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&outFile, "out-file", "", "Output path for encrypted backup bundle")
	flags.StringVar(&modeFlag, "mode", "0600", "Octal file permissions for backup file")
	flags.BoolVar(&allowTracked, "allow-tracked", false, "Allow writing to a git-tracked path (unsafe; off by default)")
	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         true,
		EmitsCredentials:     false,
		RequiresAdmin:        true,
		SupportsSecureOutput: true,
		Risk:                 SecurityRiskMedium,
		Effects:              []SecurityEffect{EffectCredentialAccess, EffectLocalWrite},
	})
	return cmd
}

func (app *cliApp) newAdminRestoreCommand() *cobra.Command {
	var fromFile string

	cmd := &cobra.Command{
		Use:   "restore",
		Short: "Restore the vault from a portable encrypted backup snapshot",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			sourceFile := strings.TrimSpace(fromFile)
			if sourceFile == "" {
				return usageError("--from-file is required")
			}

			bundle, err := os.ReadFile(sourceFile)
			if err != nil {
				return runtimeError(fmt.Errorf("read backup file %q: %w", sourceFile, err))
			}

			apiClient, _, err := app.buildClient(true)
			if err != nil {
				return err
			}

			status, err := apiClient.RestoreBackup(cmd.Context(), bundle)
			if err != nil {
				return apiError(err)
			}

			if app.jsonOutput {
				return app.writeJSON(cmd, status)
			}
			_, _ = fmt.Fprintf(
				cmd.OutOrStdout(),
				"Restored vault from %s (%d projects, %d environments, %d secrets, %d identities)\n",
				sourceFile,
				status.ProjectCount,
				status.EnvironmentCount,
				status.SecretCount,
				status.IdentityCount,
			)
			return nil
		},
	}

	cmd.Flags().StringVar(&fromFile, "from-file", "", "Path to encrypted backup bundle")
	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         true,
		EmitsCredentials:     false,
		RequiresAdmin:        true,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskHigh,
		Effects:              []SecurityEffect{EffectAccessChange, EffectCredentialAccess, EffectDestructive, EffectRemoteWrite},
	})
	return cmd
}
