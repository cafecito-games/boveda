// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	client "github.com/cafecito-games/boveda/sdk/go"
)

func (app *cliApp) newSecretCommand() *cobra.Command {
	secretCmd := &cobra.Command{
		Use:   "secret",
		Short: "Read, write, list, version, and roll back encrypted secrets",
	}

	secretCmd.AddCommand(
		app.newSecretListCommand(),
		app.newSecretGetCommand(),
		app.newSecretSetCommand(),
		app.newSecretDeleteCommand(),
		app.newSecretVersionsCommand(),
		app.newSecretRollbackCommand(),
	)

	return secretCmd
}

func (app *cliApp) newSecretListCommand() *cobra.Command {
	var (
		project    string
		env        string
		folderPath string
		recursive  bool
		reveal     bool
	)

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List secret metadata (never fetches or prints values unless --reveal is passed)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(project) == "" || strings.TrimSpace(env) == "" {
				return usageError("--project and --env are required")
			}

			apiClient, _, err := app.buildClient(true)
			if err != nil {
				return err
			}

			response, err := apiClient.ListSecrets(cmd.Context(), project, env, folderPath, recursive, reveal)
			if err != nil {
				return apiError(err)
			}

			if !reveal {
				for index := range response.Secrets {
					response.Secrets[index].Value = ""
					response.Secrets[index].Encoding = ""
					response.Secrets[index].HasValue = false
				}
			}

			if app.jsonOutput {
				return app.writeJSON(cmd, response)
			}

			if len(response.Secrets) == 0 {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "No secrets found.")
				return nil
			}

			output := cmd.OutOrStdout()
			palette := newCLIPalette(output)

			type secretRow struct {
				path    string
				name    string
				version string
				bytes   string
				digest  string
				tail    string
			}
			tailHeader := "UPDATED"
			if reveal {
				tailHeader = "VALUE"
			}
			rows := make([]secretRow, 0, len(response.Secrets))
			widths := [5]int{len("PATH"), len("NAME"), len("VERSION"), len("BYTES"), len("SHA256")}
			for _, item := range response.Secrets {
				shortDigest := item.SHA256
				if len(shortDigest) > 12 {
					shortDigest = shortDigest[:12]
				}
				tail := item.UpdatedAt.UTC().Format(time.RFC3339)
				if reveal {
					tail = item.Value
					if item.Encoding == client.EncodingBase64 {
						tail = "base64:" + item.Value
					}
				}
				row := secretRow{
					path:    item.Path,
					name:    item.Name,
					version: fmt.Sprintf("v%d", item.Version),
					bytes:   fmt.Sprintf("%d", item.ByteLength),
					digest:  shortDigest,
					tail:    tail,
				}
				widths[0] = max(widths[0], len(row.path))
				widths[1] = max(widths[1], len(row.name))
				widths[2] = max(widths[2], len(row.version))
				widths[3] = max(widths[3], len(row.bytes))
				widths[4] = max(widths[4], len(row.digest))
				rows = append(rows, row)
			}

			pad := func(value string, width int) string {
				if len(value) >= width {
					return value
				}
				return value + strings.Repeat(" ", width-len(value))
			}

			_, _ = fmt.Fprintf(output, "%s  %s  %s  %s  %s  %s\n",
				palette.boldCyan(pad("PATH", widths[0])),
				palette.boldCyan(pad("NAME", widths[1])),
				palette.boldCyan(pad("VERSION", widths[2])),
				palette.boldCyan(pad("BYTES", widths[3])),
				palette.boldCyan(pad("SHA256", widths[4])),
				palette.boldCyan(tailHeader),
			)
			for _, row := range rows {
				tailOut := palette.dim(row.tail)
				if reveal {
					tailOut = row.tail
				}
				_, _ = fmt.Fprintf(output, "%s  %s  %s  %s  %s  %s\n",
					palette.cyan(pad(row.path, widths[0])),
					palette.bold(pad(row.name, widths[1])),
					palette.yellow(pad(row.version, widths[2])),
					pad(row.bytes, widths[3]),
					palette.dim(pad(row.digest, widths[4])),
					tailOut,
				)
			}
			return nil
		},
	}

	flags := cmd.Flags()
	registerScopeFlags(cmd, &project, &env)
	flags.StringVar(&folderPath, "path", "/", "Folder path")
	flags.BoolVar(&recursive, "recursive", false, "Include secrets from nested subfolders")
	flags.BoolVar(&reveal, "reveal", false, "Fetch and include secret values (requires read permission)")
	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         false,
		EmitsCredentials:     true,
		RequiresAdmin:        false,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskHigh,
		Effects:              []SecurityEffect{EffectCredentialAccess, EffectMetadataRead},
		Overrides: []SecurityOverride{
			{
				Description:          "Without --reveal, secret list fetches and prints metadata only.",
				AllOf:                []SecurityFlagPredicate{flagBool("reveal", false)},
				MutatesState:         false,
				EmitsCredentials:     false,
				RequiresAdmin:        false,
				SupportsSecureOutput: false,
				Risk:                 SecurityRiskLow,
				Effects:              []SecurityEffect{EffectMetadataRead},
			},
		},
	})
	return cmd
}

type secretOutFileResult struct {
	Project    string `json:"project"`
	Env        string `json:"environment"`
	Path       string `json:"path"`
	Name       string `json:"name"`
	Version    int    `json:"version"`
	ByteLength int    `json:"byte_length"`
	SHA256     string `json:"sha256"`
	OutFile    string `json:"out_file"`
	Mode       string `json:"mode"`
}

func (app *cliApp) newSecretGetCommand() *cobra.Command {
	var (
		project      string
		env          string
		folderPath   string
		secretVer    int
		rawOutput    bool
		outFile      string
		modeFlag     string
		allowTracked bool
	)

	cmd := &cobra.Command{
		Use:   "get <name>",
		Short: "Fetch a single secret by name with exact byte fidelity",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(project) == "" || strings.TrimSpace(env) == "" {
				return usageError("--project and --env are required")
			}
			if rawOutput && strings.TrimSpace(outFile) != "" {
				return usageError("cannot combine --raw with --out-file")
			}

			fileMode, err := parseOctalFileMode(modeFlag, 0o600)
			if err != nil {
				return err
			}

			targetOutFile := strings.TrimSpace(outFile)
			if targetOutFile != "" {
				if err := refuseGitTrackedPath(targetOutFile, allowTracked); err != nil {
					return err
				}
			}

			apiClient, _, err := app.buildClient(true)
			if err != nil {
				return err
			}

			item, err := apiClient.GetSecret(cmd.Context(), project, env, folderPath, args[0], secretVer)
			if err != nil {
				return apiError(err)
			}

			rawBytes, err := item.RawBytes()
			if err != nil {
				return runtimeError(err)
			}

			if targetOutFile != "" {
				if err := writeFileAtomic(targetOutFile, rawBytes, fileMode); err != nil {
					return runtimeError(fmt.Errorf("write secret to %q: %w", targetOutFile, err))
				}

				result := secretOutFileResult{
					Project:    item.Project,
					Env:        item.Environment,
					Path:       item.Path,
					Name:       item.Name,
					Version:    item.Version,
					ByteLength: item.ByteLength,
					SHA256:     item.SHA256,
					OutFile:    targetOutFile,
					Mode:       fmt.Sprintf("%04o", fileMode),
				}
				if app.jsonOutput {
					return app.writeJSON(cmd, result)
				}
				_, _ = fmt.Fprintf(
					cmd.OutOrStdout(),
					"Wrote %s (v%d, %d bytes, sha256=%s) to %s (mode %s)\n",
					item.Name,
					item.Version,
					item.ByteLength,
					item.SHA256,
					targetOutFile,
					result.Mode,
				)
				return nil
			}

			if rawOutput {
				if _, err := cmd.OutOrStdout().Write(rawBytes); err != nil {
					return runtimeError(fmt.Errorf("write secret bytes to stdout: %w", err))
				}
				return nil
			}

			if app.jsonOutput {
				return app.writeJSON(cmd, item)
			}

			output := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(output, "Name:        %s\n", item.Name)
			_, _ = fmt.Fprintf(output, "Path:        %s/%s%s\n", item.Project, item.Environment, item.Path)
			_, _ = fmt.Fprintf(output, "Version:     v%d\n", item.Version)
			_, _ = fmt.Fprintf(output, "Encoding:    %s\n", item.Encoding)
			_, _ = fmt.Fprintf(output, "Bytes:       %d\n", item.ByteLength)
			_, _ = fmt.Fprintf(output, "SHA256:      %s\n", item.SHA256)
			if item.Notes != "" {
				_, _ = fmt.Fprintf(output, "Notes:       %s\n", item.Notes)
			}
			_, _ = fmt.Fprintf(output, "Value:       %s\n", item.Value)
			return nil
		},
	}

	flags := cmd.Flags()
	registerScopeFlags(cmd, &project, &env)
	flags.StringVar(&folderPath, "path", "/", "Folder path")
	flags.IntVar(&secretVer, "version", 0, "Specific version number to fetch (0 = latest)")
	flags.BoolVar(&rawOutput, "raw", false, "Write exact raw secret bytes to stdout")
	flags.StringVar(&outFile, "out-file", "", "Write exact raw secret bytes atomically to a file (prints metadata only)")
	flags.StringVar(&modeFlag, "mode", "0600", "Octal file permissions used with --out-file")
	flags.BoolVar(&allowTracked, "allow-tracked", false, "Allow writing to a git-tracked path (unsafe; off by default)")
	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         true,
		EmitsCredentials:     true,
		RequiresAdmin:        false,
		SupportsSecureOutput: true,
		Risk:                 SecurityRiskHigh,
		Effects:              []SecurityEffect{EffectCredentialAccess, EffectLocalWrite},
		Conflicts: []SecurityModeConflict{
			{
				Reason: "cannot combine --raw with --out-file",
				AllOf:  []SecurityFlagPredicate{flagBool("raw", true), flagPresent("out-file", true)},
			},
		},
		Overrides: []SecurityOverride{
			{
				Description:          "With --out-file and without --raw, secret bytes are written atomically to a local file and stdout prints metadata only.",
				AllOf:                []SecurityFlagPredicate{flagPresent("out-file", true), flagBool("raw", false)},
				MutatesState:         true,
				EmitsCredentials:     false,
				RequiresAdmin:        false,
				SupportsSecureOutput: true,
				Risk:                 SecurityRiskMedium,
				Effects:              []SecurityEffect{EffectCredentialAccess, EffectLocalWrite},
			},
			{
				Description:          "Without --out-file, secret get emits the secret value to stdout.",
				AllOf:                []SecurityFlagPredicate{flagPresent("out-file", false)},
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

func (app *cliApp) newSecretSetCommand() *cobra.Command {
	var (
		project         string
		env             string
		folderPath      string
		fromFile        string
		fromStdin       bool
		trimNewline     bool
		encodeBase64    bool
		inlineValue     string
		notes           string
		contentType     string
		expectedVersion int
		createFolders   bool
		planOpts        planModeOptions
	)

	cmd := &cobra.Command{
		Use:   "set <name>",
		Short: "Create or update a secret preserving exact bytes",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			dryRun, approvePlanID, err := validatePlanModeFlags(cmd, planOpts)
			if err != nil {
				return err
			}
			if strings.TrimSpace(project) == "" || strings.TrimSpace(env) == "" {
				return usageError("--project and --env are required")
			}

			sourcesCount := 0
			if strings.TrimSpace(fromFile) != "" {
				sourcesCount++
			}
			if fromStdin {
				sourcesCount++
			}
			if cmd.Flags().Changed("value") {
				sourcesCount++
			}
			if sourcesCount == 0 {
				return usageError("specify one input source: --from-file, --stdin, or --value")
			}
			if sourcesCount > 1 {
				return usageError("specify only one of --from-file, --stdin, or --value")
			}

			var secretPutTarget string
			if app.agentSafeActive && approvePlanID != "" {
				target, targetErr := canonicalSecretTarget(project, env, folderPath, args[0])
				if targetErr != nil {
					return newAgentSafeError(exitCodeUsage, reasonUsageError, "invalid secret target scope")
				}
				secretPutTarget = target
				if err := app.precheckAgentSafePolicy(agentSafeMatchRequest{
					Operation: agentSafeOpSecretPut,
					Target:    target,
					PlanID:    approvePlanID,
				}); err != nil {
					return err
				}
			}

			var rawBytes []byte
			switch {
			case strings.TrimSpace(fromFile) != "":
				rawBytes, err = os.ReadFile(fromFile)
				if err != nil {
					return runtimeError(fmt.Errorf("read --from-file %q: %w", fromFile, err))
				}
			case fromStdin:
				rawBytes, err = io.ReadAll(cmd.InOrStdin())
				if err != nil {
					return runtimeError(fmt.Errorf("read secret from stdin: %w", err))
				}
			default:
				rawBytes = []byte(inlineValue)
			}

			if trimNewline {
				rawBytes = trimTrailingLineEnding(rawBytes)
			}

			var encodedValue string
			var wireEncoding string
			if encodeBase64 {
				encodedValue = base64.StdEncoding.EncodeToString(rawBytes)
				wireEncoding = client.EncodingUTF8
			} else {
				encodedValue, wireEncoding = client.EncodeSecretBytes(rawBytes)
			}

			request := client.PutSecretRequest{
				Path:          folderPath,
				Value:         encodedValue,
				Encoding:      wireEncoding,
				ContentType:   strings.TrimSpace(contentType),
				Notes:         notes,
				CreateFolders: createFolders,
			}
			if cmd.Flags().Changed("expected-version") {
				versionCopy := expectedVersion
				request.ExpectedVersion = &versionCopy
			}

			var apiClient *client.Client
			if app.agentSafeActive && approvePlanID != "" {
				apiClient, _, _, err = app.buildPinnedAgentSafeClient(cmd.Context())
				if err != nil {
					return err
				}
				approvedPlan, authErr := app.authorizeAgentSafePlanApply(cmd.Context(), apiClient, agentSafeOpSecretPut, secretPutTarget, approvePlanID)
				if authErr != nil {
					return authErr
				}
				if err := app.checkAgentSafeExceptionNotExpired(approvedPlan); err != nil {
					return err
				}
			} else {
				apiClient, _, err = app.buildClient(true)
				if err != nil {
					return err
				}
			}

			if dryRun || approvePlanID != "" {
				planReq := client.PlanRequest{
					Operation: client.PlanOperationSecretPut,
					SecretPut: &client.PlanSecretPutInput{
						Project:         project,
						Environment:     env,
						Path:            request.Path,
						Name:            args[0],
						Value:           request.Value,
						Encoding:        request.Encoding,
						ContentType:     request.ContentType,
						Notes:           request.Notes,
						ExpectedVersion: request.ExpectedVersion,
						CreateFolders:   request.CreateFolders,
					},
				}
				if dryRun {
					return app.executePlanPreview(cmd, apiClient, planReq)
				}
				return app.executePlanApply(cmd, apiClient, approvePlanID, planReq)
			}

			item, err := apiClient.PutSecret(cmd.Context(), project, env, args[0], request)
			if err != nil {
				return apiError(err)
			}

			metadataOnly := item.SecretMetadata
			if app.jsonOutput {
				return app.writeJSON(cmd, metadataOnly)
			}
			_, _ = fmt.Fprintf(
				cmd.OutOrStdout(),
				"Saved %s at %s/%s%s (v%d, %d bytes, sha256=%s)\n",
				metadataOnly.Name,
				metadataOnly.Project,
				metadataOnly.Environment,
				metadataOnly.Path,
				metadataOnly.Version,
				metadataOnly.ByteLength,
				metadataOnly.SHA256,
			)
			return nil
		},
	}

	flags := cmd.Flags()
	registerScopeFlags(cmd, &project, &env)
	flags.StringVar(&folderPath, "path", "/", "Folder path")
	flags.StringVar(&fromFile, "from-file", "", "Read exact secret bytes from a file")
	flags.BoolVar(&fromStdin, "stdin", false, "Read exact secret bytes from stdin")
	flags.BoolVar(&trimNewline, "trim-newline", false, "Trim a single trailing LF or CRLF from input")
	flags.BoolVar(&encodeBase64, "base64", false, "Base64-encode exact raw input bytes without newline truncation")
	flags.StringVar(&inlineValue, "value", "", "Inline secret value (avoid for sensitive values; prefer --from-file or --stdin)")
	flags.StringVar(&notes, "notes", "", "Optional non-secret metadata notes")
	flags.StringVar(&contentType, "content-type", "", "Optional MIME content type")
	flags.IntVar(&expectedVersion, "expected-version", 0, "Require current version match for optimistic concurrency")
	flags.BoolVar(&createFolders, "create-folders", true, "Automatically create missing intermediate folders")
	registerPlanFlags(cmd, &planOpts)
	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         true,
		EmitsCredentials:     false,
		RequiresAdmin:        false,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskMedium,
		Effects:              []SecurityEffect{EffectCredentialAccess, EffectMetadataRead, EffectRemoteWrite},
		Conflicts: []SecurityModeConflict{
			{
				Reason: "cannot combine --from-file with --stdin",
				AllOf:  []SecurityFlagPredicate{flagPresent("from-file", true), flagBool("stdin", true)},
			},
			{
				Reason: "cannot combine --from-file with --value",
				AllOf:  []SecurityFlagPredicate{flagPresent("from-file", true), flagChanged("value", true)},
			},
			{
				Reason: "cannot combine --stdin with --value",
				AllOf:  []SecurityFlagPredicate{flagBool("stdin", true), flagChanged("value", true)},
			},
			planModeConflict(),
		},
		Overrides: []SecurityOverride{
			{
				Description:          "With --dry-run, reads the candidate secret input and requests a server-computed redacted preview without modifying vault state.",
				AllOf:                []SecurityFlagPredicate{flagBool("dry-run", true)},
				MutatesState:         false,
				EmitsCredentials:     false,
				RequiresAdmin:        false,
				SupportsSecureOutput: false,
				Risk:                 SecurityRiskMedium,
				Effects:              []SecurityEffect{EffectCredentialAccess, EffectMetadataRead},
			},
		},
	})
	return cmd
}

func trimTrailingLineEnding(data []byte) []byte {
	if bytes.HasSuffix(data, []byte("\r\n")) {
		return data[:len(data)-2]
	}
	if bytes.HasSuffix(data, []byte("\n")) {
		return data[:len(data)-1]
	}
	return data
}

func (app *cliApp) newSecretDeleteCommand() *cobra.Command {
	var (
		project    string
		env        string
		folderPath string
		planOpts   planModeOptions
	)

	cmd := &cobra.Command{
		Use:   "delete <name>",
		Short: "Delete a secret",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			dryRun, approvePlanID, err := validatePlanModeFlags(cmd, planOpts)
			if err != nil {
				return err
			}
			if strings.TrimSpace(project) == "" || strings.TrimSpace(env) == "" {
				return usageError("--project and --env are required")
			}

			apiClient, _, err := app.buildClient(true)
			if err != nil {
				return err
			}
			if dryRun || approvePlanID != "" {
				planReq := client.PlanRequest{
					Operation: client.PlanOperationSecretDelete,
					SecretDelete: &client.PlanSecretDeleteInput{
						Project:     project,
						Environment: env,
						Path:        folderPath,
						Name:        args[0],
					},
				}
				if dryRun {
					return app.executePlanPreview(cmd, apiClient, planReq)
				}
				return app.executePlanApply(cmd, apiClient, approvePlanID, planReq)
			}
			if err := apiClient.DeleteSecret(cmd.Context(), project, env, folderPath, args[0]); err != nil {
				return apiError(err)
			}
			if app.jsonOutput {
				return app.writeJSON(cmd, map[string]any{
					"project": project,
					"env":     env,
					"path":    folderPath,
					"name":    args[0],
					"deleted": true,
				})
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Deleted secret %s from %s/%s%s\n", args[0], project, env, folderPath)
			return nil
		},
	}

	flags := cmd.Flags()
	registerScopeFlags(cmd, &project, &env)
	flags.StringVar(&folderPath, "path", "/", "Folder path")
	registerPlanFlags(cmd, &planOpts)
	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         true,
		EmitsCredentials:     false,
		RequiresAdmin:        false,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskHigh,
		Effects:              []SecurityEffect{EffectDestructive, EffectMetadataRead, EffectRemoteWrite},
		Conflicts:            []SecurityModeConflict{planModeConflict()},
		Overrides:            []SecurityOverride{planDryRunOverride(false)},
	})
	return cmd
}

func (app *cliApp) newSecretVersionsCommand() *cobra.Command {
	var (
		project       string
		env           string
		folderPath    string
		reveal        bool
		includeValues bool
	)

	cmd := &cobra.Command{
		Use:   "versions <name>",
		Short: "List version history for a secret",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(project) == "" || strings.TrimSpace(env) == "" {
				return usageError("--project and --env are required")
			}

			wantValues := reveal || includeValues
			apiClient, _, err := app.buildClient(true)
			if err != nil {
				return err
			}
			response, err := apiClient.ListSecretVersions(cmd.Context(), project, env, folderPath, args[0], wantValues)
			if err != nil {
				return apiError(err)
			}

			if !wantValues {
				for index := range response.Versions {
					response.Versions[index].Value = ""
					response.Versions[index].Encoding = ""
				}
			}

			if app.jsonOutput {
				return app.writeJSON(cmd, response)
			}

			writer := newTabWriter(cmd.OutOrStdout())
			if wantValues {
				_, _ = fmt.Fprintln(writer, "VERSION\tBYTES\tSHA256\tCREATED\tBY\tVALUE")
			} else {
				_, _ = fmt.Fprintln(writer, "VERSION\tBYTES\tSHA256\tCREATED\tBY\tNOTES")
			}

			for _, entry := range response.Versions {
				shortDigest := entry.SHA256
				if len(shortDigest) > 12 {
					shortDigest = shortDigest[:12]
				}
				versionLabel := fmt.Sprintf("v%d", entry.Version)
				if entry.Version == response.CurrentVersion {
					versionLabel += "*"
				}
				if wantValues {
					_, _ = fmt.Fprintf(
						writer,
						"%s\t%d\t%s\t%s\t%s\t%s\n",
						versionLabel,
						entry.ByteLength,
						shortDigest,
						entry.CreatedAt.UTC().Format(time.RFC3339),
						entry.CreatedBy,
						entry.Value,
					)
				} else {
					_, _ = fmt.Fprintf(
						writer,
						"%s\t%d\t%s\t%s\t%s\t%s\n",
						versionLabel,
						entry.ByteLength,
						shortDigest,
						entry.CreatedAt.UTC().Format(time.RFC3339),
						entry.CreatedBy,
						entry.Notes,
					)
				}
			}
			return runtimeError(writer.Flush())
		},
	}

	flags := cmd.Flags()
	registerScopeFlags(cmd, &project, &env)
	flags.StringVar(&folderPath, "path", "/", "Folder path")
	flags.BoolVar(&reveal, "reveal", false, "Include secret values for each version")
	flags.BoolVar(&includeValues, "include-values", false, "Alias for --reveal")
	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         false,
		EmitsCredentials:     true,
		RequiresAdmin:        false,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskHigh,
		Effects:              []SecurityEffect{EffectCredentialAccess, EffectMetadataRead},
		Overrides: []SecurityOverride{
			{
				Description:          "Without --reveal or --include-values, secret versions returns metadata only.",
				AllOf:                []SecurityFlagPredicate{flagBool("reveal", false), flagBool("include-values", false)},
				MutatesState:         false,
				EmitsCredentials:     false,
				RequiresAdmin:        false,
				SupportsSecureOutput: false,
				Risk:                 SecurityRiskLow,
				Effects:              []SecurityEffect{EffectMetadataRead},
			},
		},
	})
	return cmd
}

func (app *cliApp) newSecretRollbackCommand() *cobra.Command {
	var (
		project         string
		env             string
		folderPath      string
		targetVersion   int
		targetVerLegacy int
		notes           string
		planOpts        planModeOptions
	)

	cmd := &cobra.Command{
		Use:   "rollback <name>",
		Short: "Roll back a secret to a historical version (creates a new head version)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			dryRun, approvePlanID, err := validatePlanModeFlags(cmd, planOpts)
			if err != nil {
				return err
			}
			if strings.TrimSpace(project) == "" || strings.TrimSpace(env) == "" {
				return usageError("--project and --env are required")
			}
			resolvedTarget := targetVersion
			if cmd.Flags().Changed("to-version") {
				if cmd.Flags().Changed("to") && targetVersion != targetVerLegacy {
					return usageError("conflicting values for --to and --to-version")
				}
				resolvedTarget = targetVerLegacy
			}
			if resolvedTarget <= 0 {
				return usageError("--to <version> must be a positive version number")
			}

			if app.agentSafeActive && approvePlanID != "" {
				target, targetErr := canonicalSecretTarget(project, env, folderPath, args[0])
				if targetErr != nil {
					return newAgentSafeError(exitCodeUsage, reasonUsageError, "invalid secret target scope")
				}
				if err := app.precheckAgentSafePolicy(agentSafeMatchRequest{
					Operation: agentSafeOpSecretRollback,
					Target:    target,
					PlanID:    approvePlanID,
				}); err != nil {
					return err
				}
			}

			var apiClient *client.Client
			if app.agentSafeActive && approvePlanID != "" {
				apiClient, _, _, err = app.buildPinnedAgentSafeClient(cmd.Context())
			} else {
				apiClient, _, err = app.buildClient(true)
			}
			if err != nil {
				return err
			}

			if dryRun || approvePlanID != "" {
				if app.agentSafeActive && approvePlanID != "" {
					target, targetErr := canonicalSecretTarget(project, env, folderPath, args[0])
					if targetErr != nil {
						return newAgentSafeError(exitCodeUsage, reasonUsageError, "invalid secret target scope")
					}
					approvedPlan, authErr := app.authorizeAgentSafePlanApply(cmd.Context(), apiClient, agentSafeOpSecretRollback, target, approvePlanID)
					if authErr != nil {
						return authErr
					}
					if err := app.checkAgentSafeExceptionNotExpired(approvedPlan); err != nil {
						return err
					}
				}
				planReq := client.PlanRequest{
					Operation: client.PlanOperationSecretRollback,
					SecretRollback: &client.PlanSecretRollbackInput{
						Project:       project,
						Environment:   env,
						Path:          folderPath,
						Name:          args[0],
						TargetVersion: resolvedTarget,
						Notes:         notes,
					},
				}
				if dryRun {
					return app.executePlanPreview(cmd, apiClient, planReq)
				}
				return app.executePlanApply(cmd, apiClient, approvePlanID, planReq)
			}

			item, err := apiClient.RollbackSecret(cmd.Context(), project, env, args[0], client.RollbackSecretRequest{
				Path:          folderPath,
				TargetVersion: resolvedTarget,
				Notes:         notes,
			})
			if err != nil {
				return apiError(err)
			}

			metadataOnly := item.SecretMetadata
			if app.jsonOutput {
				return app.writeJSON(cmd, metadataOnly)
			}
			_, _ = fmt.Fprintf(
				cmd.OutOrStdout(),
				"Rolled back %s to v%d -> created head v%d (sha256=%s)\n",
				metadataOnly.Name,
				resolvedTarget,
				metadataOnly.Version,
				metadataOnly.SHA256,
			)
			return nil
		},
	}

	flags := cmd.Flags()
	registerScopeFlags(cmd, &project, &env)
	flags.StringVar(&folderPath, "path", "/", "Folder path")
	flags.IntVar(&targetVersion, "to", 0, "Historical version number to restore")
	flags.IntVar(&targetVerLegacy, "to-version", 0, "Alias for --to")
	flags.StringVar(&notes, "notes", "", "Optional rollback notes")
	registerPlanFlags(cmd, &planOpts)
	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         true,
		EmitsCredentials:     false,
		RequiresAdmin:        false,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskMedium,
		Effects:              []SecurityEffect{EffectMetadataRead, EffectRemoteWrite},
		Conflicts:            []SecurityModeConflict{planModeConflict()},
		Overrides:            []SecurityOverride{planDryRunOverride(false)},
	})
	return cmd
}
