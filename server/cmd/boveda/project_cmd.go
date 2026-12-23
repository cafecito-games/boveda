// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	client "github.com/cafecito-games/boveda/sdk/go"
)

func (app *cliApp) newProjectCommand() *cobra.Command {
	projectCmd := &cobra.Command{
		Use:   "project",
		Short: "Manage Boveda projects (Admin Listener)",
	}

	projectCmd.AddCommand(
		app.newProjectListCommand(),
		app.newProjectGetCommand(),
		app.newProjectCreateCommand(),
		app.newProjectUpdateCommand(),
		app.newProjectDeleteCommand(),
	)

	return projectCmd
}

func (app *cliApp) newProjectListCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List all projects",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			apiClient, _, err := app.buildClient(true)
			if err != nil {
				return err
			}
			response, err := apiClient.ListProjects(cmd.Context())
			if err != nil {
				return apiError(err)
			}
			if app.jsonOutput {
				return app.writeJSON(cmd, response)
			}
			if len(response.Projects) == 0 {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "No projects found.")
				return nil
			}
			writer := newTabWriter(cmd.OutOrStdout())
			_, _ = fmt.Fprintln(writer, "SLUG\tDISPLAY NAME\tENVIRONMENTS\tUPDATED")
			for _, project := range response.Projects {
				envSlugs := sortedEnvironmentSlugs(project.Environments)
				_, _ = fmt.Fprintf(
					writer,
					"%s\t%s\t%s\t%s\n",
					project.Slug,
					project.DisplayName,
					strings.Join(envSlugs, ","),
					project.UpdatedAt.UTC().Format(time.RFC3339),
				)
			}
			return runtimeError(writer.Flush())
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

func (app *cliApp) newProjectGetCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "get <slug>",
		Short: "Get details for a single project",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			apiClient, _, err := app.buildClient(true)
			if err != nil {
				return err
			}
			project, err := apiClient.GetProject(cmd.Context(), strings.TrimSpace(args[0]))
			if err != nil {
				return apiError(err)
			}
			if app.jsonOutput {
				return app.writeJSON(cmd, project)
			}
			output := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(output, "Slug:         %s\n", project.Slug)
			if project.DisplayName != "" {
				_, _ = fmt.Fprintf(output, "Display Name: %s\n", project.DisplayName)
			}
			if project.Description != "" {
				_, _ = fmt.Fprintf(output, "Description:  %s\n", project.Description)
			}
			_, _ = fmt.Fprintf(output, "Environments: %s\n", strings.Join(sortedEnvironmentSlugs(project.Environments), ", "))
			_, _ = fmt.Fprintf(output, "Created At:   %s\n", project.CreatedAt.UTC().Format(time.RFC3339))
			_, _ = fmt.Fprintf(output, "Updated At:   %s\n", project.UpdatedAt.UTC().Format(time.RFC3339))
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

func (app *cliApp) newProjectCreateCommand() *cobra.Command {
	var (
		displayName  string
		description  string
		environments []string
	)

	cmd := &cobra.Command{
		Use:   "create <slug>",
		Short: "Create a new project with its own Data Encryption Key",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			apiClient, _, err := app.buildClient(true)
			if err != nil {
				return err
			}
			project, err := apiClient.CreateProject(cmd.Context(), client.CreateProjectRequest{
				Slug:         strings.TrimSpace(args[0]),
				DisplayName:  strings.TrimSpace(displayName),
				Description:  strings.TrimSpace(description),
				Environments: splitCommaList(environments),
			})
			if err != nil {
				return apiError(err)
			}
			if app.jsonOutput {
				return app.writeJSON(cmd, project)
			}
			_, _ = fmt.Fprintf(
				cmd.OutOrStdout(),
				"Created project %q (environments: %s)\n",
				project.Slug,
				strings.Join(sortedEnvironmentSlugs(project.Environments), ", "),
			)
			return nil
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&displayName, "display-name", "", "Human-friendly project display name")
	flags.StringVar(&description, "description", "", "Project description")
	flags.StringSliceVar(&environments, "env", nil, "Initial environment slugs (repeatable or comma-separated)")
	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         true,
		EmitsCredentials:     false,
		RequiresAdmin:        true,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskMedium,
		Effects:              []SecurityEffect{EffectRemoteWrite},
	})
	return cmd
}

func (app *cliApp) newProjectUpdateCommand() *cobra.Command {
	var (
		displayName string
		description string
	)

	cmd := &cobra.Command{
		Use:   "update <slug>",
		Short: "Update a project's display name or description",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			request := client.UpdateProjectRequest{}
			changed := false
			if cmd.Flags().Changed("display-name") {
				value := strings.TrimSpace(displayName)
				request.DisplayName = &value
				changed = true
			}
			if cmd.Flags().Changed("description") {
				value := strings.TrimSpace(description)
				request.Description = &value
				changed = true
			}
			if !changed {
				return usageError("specify at least one of --display-name or --description")
			}

			apiClient, _, err := app.buildClient(true)
			if err != nil {
				return err
			}
			project, err := apiClient.UpdateProject(cmd.Context(), strings.TrimSpace(args[0]), request)
			if err != nil {
				return apiError(err)
			}
			if app.jsonOutput {
				return app.writeJSON(cmd, project)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Updated project %q\n", project.Slug)
			return nil
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&displayName, "display-name", "", "Updated display name")
	flags.StringVar(&description, "description", "", "Updated description")
	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         true,
		EmitsCredentials:     false,
		RequiresAdmin:        true,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskMedium,
		Effects:              []SecurityEffect{EffectRemoteWrite},
	})
	return cmd
}

func (app *cliApp) newProjectDeleteCommand() *cobra.Command {
	var planOpts planModeOptions

	cmd := &cobra.Command{
		Use:   "delete <slug>",
		Short: "Delete a project and all of its environments and secrets",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			dryRun, approvePlanID, err := validatePlanModeFlags(cmd, planOpts)
			if err != nil {
				return err
			}
			slug := strings.TrimSpace(args[0])
			apiClient, _, err := app.buildClient(true)
			if err != nil {
				return err
			}
			if dryRun || approvePlanID != "" {
				planReq := client.PlanRequest{
					Operation: client.PlanOperationProjectDelete,
					ProjectDelete: &client.PlanProjectDeleteInput{
						Project: slug,
					},
				}
				if dryRun {
					return app.executePlanPreview(cmd, apiClient, planReq)
				}
				return app.executePlanApply(cmd, apiClient, approvePlanID, planReq)
			}
			if err := apiClient.DeleteProject(cmd.Context(), slug); err != nil {
				return apiError(err)
			}
			if app.jsonOutput {
				return app.writeJSON(cmd, map[string]any{"deleted": slug})
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Deleted project %q\n", slug)
			return nil
		},
	}

	registerPlanFlags(cmd, &planOpts)
	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         true,
		EmitsCredentials:     false,
		RequiresAdmin:        true,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskHigh,
		Effects:              []SecurityEffect{EffectDestructive, EffectMetadataRead, EffectRemoteWrite},
		Conflicts:            []SecurityModeConflict{planModeConflict()},
		Overrides:            []SecurityOverride{planDryRunOverride(true)},
	})
	return cmd
}

func (app *cliApp) newEnvCommand() *cobra.Command {
	envCmd := &cobra.Command{
		Use:   "env",
		Short: "Manage environments inside a project (Admin Listener)",
	}

	envCmd.AddCommand(
		app.newEnvListCommand(),
		app.newEnvCreateCommand(),
		app.newEnvDeleteCommand(),
	)

	return envCmd
}

func (app *cliApp) newEnvListCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "list <project>",
		Short: "List environments inside a project",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			apiClient, _, err := app.buildClient(true)
			if err != nil {
				return err
			}
			project, err := apiClient.GetProject(cmd.Context(), strings.TrimSpace(args[0]))
			if err != nil {
				return apiError(err)
			}
			slugs := sortedEnvironmentSlugs(project.Environments)
			environments := make([]client.Environment, 0, len(slugs))
			for _, slug := range slugs {
				environments = append(environments, *project.Environments[slug])
			}
			if app.jsonOutput {
				return app.writeJSON(cmd, map[string]any{
					"project":      project.Slug,
					"environments": environments,
				})
			}
			if len(environments) == 0 {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "No environments found.")
				return nil
			}
			writer := newTabWriter(cmd.OutOrStdout())
			_, _ = fmt.Fprintln(writer, "SLUG\tFOLDERS\tDESCRIPTION\tCREATED")
			for _, environment := range environments {
				_, _ = fmt.Fprintf(
					writer,
					"%s\t%d\t%s\t%s\n",
					environment.Slug,
					len(environment.Folders),
					environment.Description,
					environment.CreatedAt.UTC().Format(time.RFC3339),
				)
			}
			return runtimeError(writer.Flush())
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

func (app *cliApp) newEnvCreateCommand() *cobra.Command {
	var description string

	cmd := &cobra.Command{
		Use:   "create <project> <env>",
		Short: "Create a new environment inside a project",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			projectSlug := strings.TrimSpace(args[0])
			envSlug := strings.TrimSpace(args[1])

			apiClient, _, err := app.buildClient(true)
			if err != nil {
				return err
			}
			environment, err := apiClient.CreateEnvironment(cmd.Context(), projectSlug, client.CreateEnvironmentRequest{
				Slug:        envSlug,
				Description: strings.TrimSpace(description),
			})
			if err != nil {
				return apiError(err)
			}
			if app.jsonOutput {
				return app.writeJSON(cmd, environment)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Created environment %q in project %q\n", environment.Slug, projectSlug)
			return nil
		},
	}

	cmd.Flags().StringVar(&description, "description", "", "Environment description")
	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         true,
		EmitsCredentials:     false,
		RequiresAdmin:        true,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskMedium,
		Effects:              []SecurityEffect{EffectRemoteWrite},
	})
	return cmd
}

func (app *cliApp) newEnvDeleteCommand() *cobra.Command {
	var planOpts planModeOptions

	cmd := &cobra.Command{
		Use:   "delete <project> <env>",
		Short: "Delete an environment from a project",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			dryRun, approvePlanID, err := validatePlanModeFlags(cmd, planOpts)
			if err != nil {
				return err
			}
			projectSlug := strings.TrimSpace(args[0])
			envSlug := strings.TrimSpace(args[1])

			apiClient, _, err := app.buildClient(true)
			if err != nil {
				return err
			}
			if dryRun || approvePlanID != "" {
				planReq := client.PlanRequest{
					Operation: client.PlanOperationEnvironmentDelete,
					EnvironmentDelete: &client.PlanEnvironmentDeleteInput{
						Project:     projectSlug,
						Environment: envSlug,
					},
				}
				if dryRun {
					return app.executePlanPreview(cmd, apiClient, planReq)
				}
				return app.executePlanApply(cmd, apiClient, approvePlanID, planReq)
			}
			if err := apiClient.DeleteEnvironment(cmd.Context(), projectSlug, envSlug); err != nil {
				return apiError(err)
			}
			if app.jsonOutput {
				return app.writeJSON(cmd, map[string]any{"project": projectSlug, "deleted": envSlug})
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Deleted environment %q from project %q\n", envSlug, projectSlug)
			return nil
		},
	}

	registerPlanFlags(cmd, &planOpts)
	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         true,
		EmitsCredentials:     false,
		RequiresAdmin:        true,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskHigh,
		Effects:              []SecurityEffect{EffectDestructive, EffectMetadataRead, EffectRemoteWrite},
		Conflicts:            []SecurityModeConflict{planModeConflict()},
		Overrides:            []SecurityOverride{planDryRunOverride(true)},
	})
	return cmd
}

func (app *cliApp) newFolderCommand() *cobra.Command {
	folderCmd := &cobra.Command{
		Use:   "folder",
		Short: "List, create, ensure, and delete secret folders",
	}

	folderCmd.AddCommand(
		app.newFolderListCommand(),
		app.newFolderCreateCommand("create", "Create a folder path inside a project environment"),
		app.newFolderCreateCommand("ensure", "Ensure a folder path (and all parent segments) exists"),
		app.newFolderDeleteCommand(),
	)

	return folderCmd
}

func (app *cliApp) newFolderListCommand() *cobra.Command {
	var (
		project    string
		env        string
		folderPath string
		recursive  bool
	)

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List folders in a project environment",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(project) == "" || strings.TrimSpace(env) == "" {
				return usageError("--project and --env are required")
			}
			apiClient, _, err := app.buildClient(true)
			if err != nil {
				return err
			}
			response, err := apiClient.ListFolders(cmd.Context(), project, env, folderPath, recursive)
			if err != nil {
				return apiError(err)
			}
			if app.jsonOutput {
				return app.writeJSON(cmd, response)
			}
			if len(response.Folders) == 0 {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "No folders found.")
				return nil
			}
			writer := newTabWriter(cmd.OutOrStdout())
			_, _ = fmt.Fprintln(writer, "PATH\tSECRETS")
			for _, folder := range response.Folders {
				_, _ = fmt.Fprintf(writer, "%s\t%d\n", folder.Path, folder.SecretCount)
			}
			return runtimeError(writer.Flush())
		},
	}

	flags := cmd.Flags()
	registerScopeFlags(cmd, &project, &env)
	flags.StringVar(&folderPath, "path", "/", "Base folder path")
	flags.BoolVar(&recursive, "recursive", false, "List nested subfolders recursively")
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

func (app *cliApp) newFolderCreateCommand(use, short string) *cobra.Command {
	var (
		project string
		env     string
	)

	cmd := &cobra.Command{
		Use:   use + " <path>",
		Short: short,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(project) == "" || strings.TrimSpace(env) == "" {
				return usageError("--project and --env are required")
			}
			apiClient, _, err := app.buildClient(true)
			if err != nil {
				return err
			}
			info, err := apiClient.CreateFolder(cmd.Context(), project, env, args[0])
			if err != nil {
				return apiError(err)
			}
			if app.jsonOutput {
				return app.writeJSON(cmd, info)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Ensured folder %s in %s/%s\n", info.Path, project, env)
			return nil
		},
	}

	registerScopeFlags(cmd, &project, &env)
	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         true,
		EmitsCredentials:     false,
		RequiresAdmin:        false,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskMedium,
		Effects:              []SecurityEffect{EffectRemoteWrite},
	})
	return cmd
}

func (app *cliApp) newFolderDeleteCommand() *cobra.Command {
	var (
		project   string
		env       string
		recursive bool
		planOpts  planModeOptions
	)

	cmd := &cobra.Command{
		Use:   "delete <path>",
		Short: "Delete a folder from a project environment",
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
					Operation: client.PlanOperationFolderDelete,
					FolderDelete: &client.PlanFolderDeleteInput{
						Project:     project,
						Environment: env,
						Path:        args[0],
						Recursive:   recursive,
					},
				}
				if dryRun {
					return app.executePlanPreview(cmd, apiClient, planReq)
				}
				return app.executePlanApply(cmd, apiClient, approvePlanID, planReq)
			}
			if err := apiClient.DeleteFolder(cmd.Context(), project, env, args[0], recursive); err != nil {
				return apiError(err)
			}
			if app.jsonOutput {
				return app.writeJSON(cmd, map[string]any{
					"project":   project,
					"env":       env,
					"path":      args[0],
					"recursive": recursive,
					"deleted":   true,
				})
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Deleted folder %s in %s/%s\n", args[0], project, env)
			return nil
		},
	}

	flags := cmd.Flags()
	registerScopeFlags(cmd, &project, &env)
	flags.BoolVar(&recursive, "recursive", false, "Delete non-empty folders and nested secrets recursively")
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

func sortedEnvironmentSlugs(environments map[string]*client.Environment) []string {
	slugs := make([]string, 0, len(environments))
	for slug := range environments {
		slugs = append(slugs, slug)
	}
	slices.Sort(slugs)
	return slugs
}
