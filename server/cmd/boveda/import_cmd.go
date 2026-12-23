// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	client "github.com/cafecito-games/boveda/sdk/go"
	"github.com/cafecito-games/boveda/server/internal/importer"
)

func (app *cliApp) newImportCommand() *cobra.Command {
	importCmd := &cobra.Command{
		Use:   "import",
		Short: "Import secrets from external secret managers into Boveda",
	}

	importCmd.AddCommand(app.newImportInfisicalCommand())
	return importCmd
}

func (app *cliApp) newImportInfisicalCommand() *cobra.Command {
	var (
		sourceProject      string
		sourceProjectAlias string
		targetProject      string
		environments       []string
		infisicalEnvAlias  []string
		host               string
		clientID           string
		clientSecret       string
		infisicalToken     string
		rootPath           string
		dryRun             bool
		verify             bool
	)

	cmd := &cobra.Command{
		Use:   "infisical",
		Short: "Migrate projects, environments, folders, and secrets from Infisical into Boveda",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			resolvedSourceProject := firstNonEmpty(sourceProject, sourceProjectAlias, os.Getenv("INFISICAL_PROJECT_ID"))
			resolvedTargetProject := strings.TrimSpace(targetProject)
			resolvedEnvs := splitCommaList(append(append([]string(nil), environments...), infisicalEnvAlias...))
			resolvedHost := firstNonEmpty(host, os.Getenv("INFISICAL_HOST"), os.Getenv("INFISICAL_API_URL"), "https://app.infisical.com")
			resolvedClientID := firstNonEmpty(clientID, os.Getenv("INFISICAL_CLIENT_ID"))
			resolvedClientSecret := firstNonEmpty(clientSecret, os.Getenv("INFISICAL_CLIENT_SECRET"))
			resolvedToken := firstNonEmpty(infisicalToken, os.Getenv("INFISICAL_TOKEN"))

			if resolvedSourceProject == "" {
				return usageError("--source-project is required")
			}
			if resolvedTargetProject == "" {
				return usageError("--target-project is required")
			}
			if len(resolvedEnvs) == 0 {
				return usageError("--env is required (comma-separated or repeatable)")
			}

			var target importer.Target
			if !dryRun {
				apiClient, _, err := app.buildClient(true)
				if err != nil {
					return err
				}
				target = &clientImporterTarget{apiClient: apiClient}
			}

			report, err := importer.ImportInfisical(cmd.Context(), importer.InfisicalOptions{
				Host:            resolvedHost,
				ClientID:        resolvedClientID,
				ClientSecret:    resolvedClientSecret,
				AccessToken:     resolvedToken,
				SourceProjectID: resolvedSourceProject,
				TargetProject:   resolvedTargetProject,
				Environments:    resolvedEnvs,
				RootPath:        rootPath,
				DryRun:          dryRun,
				Verify:          verify,
				HTTPClient:      app.httpClient,
			}, target)
			if err != nil {
				return apiError(err)
			}

			if app.jsonOutput {
				return app.writeJSON(cmd, report)
			}

			output := cmd.OutOrStdout()
			modeLabel := "Imported"
			if report.DryRun {
				modeLabel = "Dry-run inspected"
			}
			_, _ = fmt.Fprintf(
				output,
				"%s Infisical project %s -> Boveda project %s (%s)\n",
				modeLabel,
				report.SourceProjectID,
				report.TargetProject,
				strings.Join(report.Environments, ","),
			)
			_, _ = fmt.Fprintf(
				output,
				"Folders found: %d | Secrets found: %d | Written: %d | Verified: %d\n",
				report.FoldersFound,
				report.SecretsFound,
				report.SecretsWritten,
				report.SecretsVerified,
			)
			for _, warning := range report.Warnings {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s\n", warning)
			}
			return nil
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&sourceProject, "source-project", "", "Source Infisical project ID")
	flags.StringVar(&sourceProjectAlias, "infisical-project-id", "", "Alias for --source-project")
	flags.StringVar(&targetProject, "target-project", "", "Destination Boveda project slug")
	flags.StringSliceVar(&environments, "env", nil, "Environment slugs to migrate (comma-separated or repeatable)")
	flags.StringSliceVar(&infisicalEnvAlias, "infisical-env", nil, "Alias for --env")
	flags.StringVar(&host, "host", "https://app.infisical.com", "Infisical API host URL (env: INFISICAL_HOST)")
	flags.StringVar(&clientID, "client-id", "", "Infisical Universal Auth client ID (env: INFISICAL_CLIENT_ID)")
	flags.StringVar(&clientSecret, "client-secret", "", "Infisical Universal Auth client secret (env: INFISICAL_CLIENT_SECRET)")
	flags.StringVar(&infisicalToken, "infisical-token", "", "Infisical bearer token (env: INFISICAL_TOKEN)")
	flags.StringVar(&rootPath, "root-path", "/", "Root folder path to walk recursively")
	flags.BoolVar(&dryRun, "dry-run", false, "Discover and summarize secrets without writing to Boveda")
	flags.BoolVar(&verify, "verify", false, "Read back every written secret and verify byte-for-byte SHA-256 parity")
	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         true,
		EmitsCredentials:     false,
		RequiresAdmin:        true,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskMedium,
		Effects:              []SecurityEffect{EffectCredentialAccess, EffectRemoteWrite},
		Overrides: []SecurityOverride{
			{
				Description:          "With --dry-run, source secrets are inspected for digests and counts without writing to Boveda or requiring Boveda admin privileges.",
				AllOf:                []SecurityFlagPredicate{flagBool("dry-run", true)},
				MutatesState:         false,
				EmitsCredentials:     false,
				RequiresAdmin:        false,
				SupportsSecureOutput: false,
				Risk:                 SecurityRiskMedium,
				Effects:              []SecurityEffect{EffectCredentialAccess},
			},
		},
	})
	return cmd
}

type clientImporterTarget struct {
	apiClient *client.Client
}

func (target *clientImporterTarget) EnsureProject(ctx context.Context, slug, displayName string) error {
	if _, err := target.apiClient.GetProject(ctx, slug); err == nil {
		return nil
	} else if !client.IsNotFound(err) {
		return err
	}
	_, err := target.apiClient.CreateProject(ctx, client.CreateProjectRequest{
		Slug:        slug,
		DisplayName: displayName,
	})
	if err != nil && !client.IsConflict(err) {
		return err
	}
	return nil
}

func (target *clientImporterTarget) EnsureEnvironment(ctx context.Context, project, env string) error {
	existingProject, err := target.apiClient.GetProject(ctx, project)
	if err != nil {
		return err
	}
	if _, exists := existingProject.Environments[env]; exists {
		return nil
	}
	_, err = target.apiClient.CreateEnvironment(ctx, project, client.CreateEnvironmentRequest{
		Slug: env,
	})
	if err != nil && !client.IsConflict(err) {
		return err
	}
	return nil
}

func (target *clientImporterTarget) EnsureFolder(ctx context.Context, project, env, folderPath string) error {
	_, err := target.apiClient.CreateFolder(ctx, project, env, folderPath)
	return err
}

func (target *clientImporterTarget) PutSecret(ctx context.Context, project, env, folderPath, name string, value []byte, notes string) error {
	encodedValue, encoding := client.EncodeSecretBytes(value)
	_, err := target.apiClient.PutSecret(ctx, project, env, name, client.PutSecretRequest{
		Path:          folderPath,
		Value:         encodedValue,
		Encoding:      encoding,
		Notes:         notes,
		CreateFolders: true,
	})
	return err
}

func (target *clientImporterTarget) GetSecret(ctx context.Context, project, env, folderPath, name string) ([]byte, error) {
	return target.apiClient.GetSecretBytes(ctx, project, env, folderPath, name, 0)
}
