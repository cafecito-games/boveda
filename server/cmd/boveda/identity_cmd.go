// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	client "github.com/cafecito-games/boveda/sdk/go"
	"github.com/cafecito-games/boveda/server/internal/auth"
	"github.com/cafecito-games/boveda/server/internal/credstore"
	"github.com/cafecito-games/boveda/server/internal/model"
	"github.com/cafecito-games/boveda/server/internal/policy"
)

func (app *cliApp) newIdentityCommand() *cobra.Command {
	identityCmd := &cobra.Command{
		Use:   "identity",
		Short: "Manage machine/operator identities, OIDC trust, client secrets, and policies (Admin Listener)",
	}

	identityCmd.AddCommand(
		app.newIdentityListCommand(),
		app.newIdentityGetCommand(),
		app.newIdentityCreateCommand(),
		app.newIdentityUpdateCommand(),
		app.newIdentityDeleteCommand(),
		app.newIdentityCreateGitHubOIDCCommand(),
		app.newIdentityApplyCommand(),
		app.newIdentityProvisionCommand(),
		app.newIdentitySecretCommand(),
		app.newIdentityRevokeTokensCommand(),
		app.newIdentityPolicyCommand(),
		app.newIdentityOIDCCommand(),
		app.newIdentitySnippetCommand(),
	)

	return identityCmd
}

func (app *cliApp) newIdentityListCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List all identities",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			apiClient, _, err := app.buildClient(true)
			if err != nil {
				return err
			}
			response, err := apiClient.ListIdentities(cmd.Context())
			if err != nil {
				return apiError(err)
			}
			if app.jsonOutput {
				return app.writeJSON(cmd, response)
			}
			if len(response.Identities) == 0 {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "No identities found.")
				return nil
			}
			writer := newTabWriter(cmd.OutOrStdout())
			_, _ = fmt.Fprintln(writer, "ID\tNAME\tAUTH\tSCOPE\tAGENT\tADMIN\tDISABLED\tPOLICIES")
			for _, identity := range response.Identities {
				agentAccess := identity.AgentAccess
				if agentAccess == "" {
					agentAccess = "-"
				}
				_, _ = fmt.Fprintf(
					writer,
					"%s\t%s\t%s\t%s\t%s\t%t\t%t\t%d\n",
					identity.ID,
					identity.Name,
					identity.AuthType,
					identity.NetworkScope,
					agentAccess,
					identity.IsAdmin,
					identity.Disabled,
					len(identity.Policies),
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

func (app *cliApp) newIdentityGetCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "get <id>",
		Short: "Inspect a single identity",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			apiClient, _, err := app.buildClient(true)
			if err != nil {
				return err
			}
			identity, err := apiClient.GetIdentity(cmd.Context(), strings.TrimSpace(args[0]))
			if err != nil {
				return apiError(err)
			}
			if app.jsonOutput {
				return app.writeJSON(cmd, identity)
			}
			writeIdentitySummary(cmd.OutOrStdout(), identity)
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

func (app *cliApp) newIdentityCreateCommand() *cobra.Command {
	var (
		identityID   string
		description  string
		authType     string
		isAdmin      bool
		agentPreset  bool
		agentAccess  string
		networkScope string
		allowedCIDRs []string
		tokenTTL     time.Duration
		maxTTL       time.Duration
		allowSpecs   []string
		denySpecs    []string
	)

	cmd := &cobra.Command{
		Use:   "create <name>",
		Short: "Create a new Universal Auth, OIDC, or Admin identity",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			rules, err := parsePolicyFlags(allowSpecs, denySpecs)
			if err != nil {
				return err
			}
			if tokenTTL < 0 || maxTTL < 0 {
				return usageError("--token-ttl and --max-ttl must be non-negative")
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

			apiClient, _, err := app.buildClient(true)
			if err != nil {
				return err
			}

			identity, err := apiClient.CreateIdentity(cmd.Context(), client.CreateIdentityRequest{
				ID:              strings.TrimSpace(identityID),
				Name:            strings.TrimSpace(args[0]),
				Description:     strings.TrimSpace(description),
				AuthType:        strings.TrimSpace(authType),
				IsAdmin:         isAdmin,
				AgentAccess:     resolvedAgentAccess,
				NetworkScope:    resolvedNetworkScope,
				AllowedCIDRs:    splitCommaList(allowedCIDRs),
				TokenTTLSeconds: int(resolvedTokenTTL.Seconds()),
				MaxTTLSeconds:   int(resolvedMaxTTL.Seconds()),
				Policies:        rules,
			})
			if err != nil {
				return apiError(err)
			}
			if app.jsonOutput {
				return app.writeJSON(cmd, identity)
			}
			writeIdentitySummary(cmd.OutOrStdout(), identity)
			return nil
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&identityID, "id", "", "Optional explicit identity slug ID")
	flags.StringVar(&description, "description", "", "Human-readable identity description")
	flags.StringVar(&authType, "auth-type", client.AuthTypeUniversal, "Auth type (universal, oidc, admin)")
	flags.BoolVar(&isAdmin, "admin", false, "Grant admin privileges (Admin Listener only)")
	flags.BoolVar(&agentPreset, "agent", false, "Create a restricted agent identity (defaults: agent_access=metadata, network=private_only, token-ttl=15m, max-ttl=1h)")
	flags.StringVar(&agentAccess, "agent-access", "", "Restricted agent operation ceiling (metadata, read, write, read_write)")
	flags.StringVar(&networkScope, "network", client.NetworkScopePrivateOnly, "Network scope (private_only or any)")
	flags.StringSliceVar(&allowedCIDRs, "cidr", nil, "Optional allowed client CIDR or IP (repeatable)")
	flags.DurationVar(&tokenTTL, "token-ttl", 15*time.Minute, "Short-lived session token TTL")
	flags.DurationVar(&maxTTL, "max-ttl", 2*time.Hour, "Maximum renewable token lifetime")
	flags.StringArrayVar(&allowSpecs, "allow", nil, "Allow policy rule <project>:<env>:<path>=<actions> (repeatable)")
	flags.StringArrayVar(&denySpecs, "deny", nil, "Deny policy rule <project>:<env>:<path>=<actions> (repeatable)")
	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         true,
		EmitsCredentials:     false,
		RequiresAdmin:        true,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskHigh,
		Effects:              []SecurityEffect{EffectAccessChange, EffectRemoteWrite},
	})
	return cmd
}

func (app *cliApp) newIdentityUpdateCommand() *cobra.Command {
	var (
		name         string
		description  string
		isAdmin      bool
		agentAccess  string
		disabled     bool
		networkScope string
		allowedCIDRs []string
		tokenTTL     time.Duration
		maxTTL       time.Duration
		allowSpecs   []string
		denySpecs    []string
	)

	cmd := &cobra.Command{
		Use:   "update <id>",
		Short: "Update mutable properties on an existing identity",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			request := client.UpdateIdentityRequest{}
			changed := false

			if cmd.Flags().Changed("name") {
				trimmed := strings.TrimSpace(name)
				request.Name = &trimmed
				changed = true
			}
			if cmd.Flags().Changed("description") {
				trimmed := strings.TrimSpace(description)
				request.Description = &trimmed
				changed = true
			}
			if cmd.Flags().Changed("admin") {
				value := isAdmin
				request.IsAdmin = &value
				changed = true
			}
			if cmd.Flags().Changed("agent-access") {
				trimmed := strings.TrimSpace(agentAccess)
				request.AgentAccess = &trimmed
				changed = true
			}
			if cmd.Flags().Changed("disabled") {
				value := disabled
				request.Disabled = &value
				changed = true
			}
			if cmd.Flags().Changed("network") {
				trimmed := strings.TrimSpace(networkScope)
				request.NetworkScope = &trimmed
				changed = true
			}
			if cmd.Flags().Changed("cidr") {
				cidrs := splitCommaList(allowedCIDRs)
				request.AllowedCIDRs = &cidrs
				changed = true
			}
			if cmd.Flags().Changed("token-ttl") {
				seconds := int(tokenTTL.Seconds())
				request.TokenTTLSeconds = &seconds
				changed = true
			}
			if cmd.Flags().Changed("max-ttl") {
				seconds := int(maxTTL.Seconds())
				request.MaxTTLSeconds = &seconds
				changed = true
			}
			if cmd.Flags().Changed("allow") || cmd.Flags().Changed("deny") {
				rules, err := parsePolicyFlags(allowSpecs, denySpecs)
				if err != nil {
					return err
				}
				request.Policies = &rules
				changed = true
			}
			if !changed {
				return usageError("specify at least one field flag to update")
			}

			apiClient, _, err := app.buildClient(true)
			if err != nil {
				return err
			}
			identity, err := apiClient.UpdateIdentity(cmd.Context(), strings.TrimSpace(args[0]), request)
			if err != nil {
				return apiError(err)
			}
			if app.jsonOutput {
				return app.writeJSON(cmd, identity)
			}
			writeIdentitySummary(cmd.OutOrStdout(), identity)
			return nil
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&name, "name", "", "Updated identity name")
	flags.StringVar(&description, "description", "", "Updated identity description")
	flags.BoolVar(&isAdmin, "admin", false, "Enable or disable admin role")
	flags.StringVar(&agentAccess, "agent-access", "", "Convert to or narrow restricted agent ceiling (metadata, read, write, read_write)")
	flags.BoolVar(&disabled, "disabled", false, "Disable or re-enable identity immediately")
	flags.StringVar(&networkScope, "network", "", "Network scope (private_only or any)")
	flags.StringSliceVar(&allowedCIDRs, "cidr", nil, "Replace allowed client CIDRs")
	flags.DurationVar(&tokenTTL, "token-ttl", 0, "Updated token TTL")
	flags.DurationVar(&maxTTL, "max-ttl", 0, "Updated maximum renewable TTL")
	flags.StringArrayVar(&allowSpecs, "allow", nil, "Replace policies: allow rule <project>:<env>:<path>=<actions>")
	flags.StringArrayVar(&denySpecs, "deny", nil, "Replace policies: deny rule <project>:<env>:<path>=<actions>")
	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         true,
		EmitsCredentials:     false,
		RequiresAdmin:        true,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskHigh,
		Effects:              []SecurityEffect{EffectAccessChange, EffectRemoteWrite},
	})
	return cmd
}

func (app *cliApp) newIdentityDeleteCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "delete <id>",
		Short: "Delete an identity",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			identityID := strings.TrimSpace(args[0])
			apiClient, _, err := app.buildClient(true)
			if err != nil {
				return err
			}
			if err := apiClient.DeleteIdentity(cmd.Context(), identityID); err != nil {
				return apiError(err)
			}
			if app.jsonOutput {
				return app.writeJSON(cmd, map[string]any{"deleted": identityID})
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Deleted identity %q\n", identityID)
			return nil
		},
	}

	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         true,
		EmitsCredentials:     false,
		RequiresAdmin:        true,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskHigh,
		Effects:              []SecurityEffect{EffectAccessChange, EffectDestructive, EffectRemoteWrite},
	})
	return cmd
}

type githubOIDCCreateResult struct {
	Identity client.Identity `json:"identity"`
	Snippet  string          `json:"snippet"`
}

func (app *cliApp) newIdentityCreateGitHubOIDCCommand() *cobra.Command {
	var (
		identityID   string
		description  string
		repo         string
		refs         []string
		environments []string
		workflow     string
		audience     string
		agentPreset  bool
		agentAccess  string
		networkScope string
		privateOnly  bool
		allowBroad   bool
		tokenTTL     time.Duration
		maxTTL       time.Duration
		allowSpecs   []string
		denySpecs    []string
	)

	cmd := &cobra.Command{
		Use:   "create-github-oidc <name>",
		Short: "Create a GitHub Actions OIDC identity and print a ready-to-paste workflow snippet",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			rules, err := parsePolicyFlags(allowSpecs, denySpecs)
			if err != nil {
				return err
			}
			if tokenTTL < 0 || maxTTL < 0 {
				return usageError("--token-ttl and --max-ttl must be non-negative")
			}

			modelOIDC, err := auth.BuildGitHubOIDCConfig(auth.GitHubOIDCOptions{
				Repo:         repo,
				Refs:         splitCommaList(refs),
				Environments: splitCommaList(environments),
				Workflow:     workflow,
				Audience:     audience,
				AllowBroad:   allowBroad,
			})
			if err != nil {
				return usageError("%v", err)
			}

			resolvedAgentAccess := strings.TrimSpace(agentAccess)
			if agentPreset && resolvedAgentAccess == "" {
				resolvedAgentAccess = client.AgentAccessMetadata
			}

			if cmd.Flags().Changed("network") && cmd.Flags().Changed("private-only") {
				return usageError("cannot combine --network and --private-only")
			}

			resolvedScope := client.NetworkScopeAny
			if resolvedAgentAccess != "" {
				resolvedScope = client.NetworkScopePrivateOnly
			}
			if cmd.Flags().Changed("network") {
				resolvedScope = strings.TrimSpace(networkScope)
			} else if cmd.Flags().Changed("private-only") {
				if privateOnly {
					resolvedScope = client.NetworkScopePrivateOnly
				} else {
					resolvedScope = client.NetworkScopeAny
				}
			}

			resolvedTokenTTL := tokenTTL
			resolvedMaxTTL := maxTTL
			if resolvedAgentAccess != "" {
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

			apiClient, connection, err := app.buildClient(true)
			if err != nil {
				return err
			}

			identity, err := apiClient.CreateIdentity(cmd.Context(), client.CreateIdentityRequest{
				ID:              strings.TrimSpace(identityID),
				Name:            strings.TrimSpace(args[0]),
				Description:     strings.TrimSpace(description),
				AuthType:        client.AuthTypeOIDC,
				AgentAccess:     resolvedAgentAccess,
				NetworkScope:    resolvedScope,
				TokenTTLSeconds: int(resolvedTokenTTL.Seconds()),
				MaxTTLSeconds:   int(resolvedMaxTTL.Seconds()),
				Policies:        rules,
				OIDC:            modelOIDCToClient(modelOIDC),
			})
			if err != nil {
				return apiError(err)
			}

			publicURL := resolvePublicURLForSnippet(cmd, apiClient, connection.baseURL, identity, "")
			snippet, err := auth.GenerateSnippet(clientIdentityToModel(identity), publicURL, "github-actions")
			if err != nil {
				return runtimeError(err)
			}

			if app.jsonOutput {
				return app.writeJSON(cmd, githubOIDCCreateResult{
					Identity: identity,
					Snippet:  snippet,
				})
			}

			output := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(output, "Created GitHub OIDC identity %q (id=%s, scope=%s)\n\n", identity.Name, identity.ID, identity.NetworkScope)
			_, _ = fmt.Fprint(output, snippet)
			return nil
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&identityID, "id", "", "Optional explicit identity slug ID")
	flags.StringVar(&description, "description", "", "Human-readable description")
	flags.StringVar(&repo, "repo", "", "GitHub repository in owner/repo format")
	flags.StringSliceVar(&refs, "ref", nil, "Allowed git refs or branches (repeatable or comma-separated)")
	flags.StringSliceVar(&environments, "env", nil, "Allowed GitHub Actions deployment environments (repeatable or comma-separated)")
	flags.StringVar(&workflow, "workflow", "", "Allowed GitHub workflow path or job_workflow_ref")
	flags.StringVar(&audience, "audience", "", "Expected OIDC audience (defaults to server public_url)")
	flags.BoolVar(&agentPreset, "agent", false, "Create a restricted agent OIDC identity (defaults: agent_access=metadata, network=private_only, token-ttl=15m, max-ttl=1h)")
	flags.StringVar(&agentAccess, "agent-access", "", "Restricted agent operation ceiling (metadata, read, write, read_write)")
	flags.StringVar(&networkScope, "network", "", "Explicit network scope override (private_only or any; public any allowed for read/metadata OIDC)")
	flags.BoolVar(&privateOnly, "private-only", false, "Restrict identity to the private Admin Listener (network_scope=private_only)")
	flags.BoolVar(&allowBroad, "allow-broad", false, "Allow creating an OIDC identity without pinning --repo")
	flags.DurationVar(&tokenTTL, "token-ttl", 2*time.Hour, "Short-lived session token TTL")
	flags.DurationVar(&maxTTL, "max-ttl", 2*time.Hour, "Maximum renewable token lifetime")
	flags.StringArrayVar(&allowSpecs, "allow", nil, "Allow policy rule <project>:<env>:<path>=<actions> (repeatable)")
	flags.StringArrayVar(&denySpecs, "deny", nil, "Deny policy rule <project>:<env>:<path>=<actions> (repeatable)")
	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         true,
		EmitsCredentials:     false,
		RequiresAdmin:        true,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskHigh,
		Effects:              []SecurityEffect{EffectAccessChange, EffectRemoteWrite},
		Conflicts: []SecurityModeConflict{
			{
				Reason: "cannot combine --network and --private-only",
				AllOf:  []SecurityFlagPredicate{flagChanged("network", true), flagChanged("private-only", true)},
			},
		},
	})
	return cmd
}

type declarativeOIDCManifest struct {
	Provider     string              `yaml:"provider" json:"provider"`
	Issuer       string              `yaml:"issuer" json:"issuer"`
	JWKSURL      string              `yaml:"jwks_url" json:"jwks_url"`
	Audience     string              `yaml:"audience" json:"audience"`
	Subject      string              `yaml:"subject" json:"subject"`
	Claims       map[string][]string `yaml:"claims" json:"claims"`
	Repo         string              `yaml:"repo" json:"repo"`
	Refs         []string            `yaml:"refs" json:"refs"`
	Environments []string            `yaml:"environments" json:"environments"`
	Workflow     string              `yaml:"workflow" json:"workflow"`
	AllowBroad   bool                `yaml:"allow_broad" json:"allow_broad"`
}

type declarativeIdentityManifest struct {
	ID              string                   `yaml:"id" json:"id"`
	Name            string                   `yaml:"name" json:"name"`
	Description     string                   `yaml:"description" json:"description"`
	AuthType        string                   `yaml:"auth_type" json:"auth_type"`
	IsAdmin         bool                     `yaml:"is_admin" json:"is_admin"`
	AgentAccess     *string                  `yaml:"agent_access" json:"agent_access"`
	Disabled        *bool                    `yaml:"disabled" json:"disabled"`
	NetworkScope    string                   `yaml:"network_scope" json:"network_scope"`
	AllowedCIDRs    []string                 `yaml:"allowed_cidrs" json:"allowed_cidrs"`
	TokenTTLSeconds int                      `yaml:"token_ttl_seconds" json:"token_ttl_seconds"`
	MaxTTLSeconds   int                      `yaml:"max_ttl_seconds" json:"max_ttl_seconds"`
	Policies        []client.PolicyRule      `yaml:"policies" json:"policies"`
	OIDC            *declarativeOIDCManifest `yaml:"oidc" json:"oidc"`
}

type applyIdentityResult struct {
	Action   string          `json:"action"`
	Identity client.Identity `json:"identity"`
}

func (app *cliApp) newIdentityApplyCommand() *cobra.Command {
	var (
		filePath string
		planOpts planModeOptions
	)

	cmd := &cobra.Command{
		Use:   "apply",
		Short: "Declaratively create or update an identity from a YAML or JSON manifest",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dryRun, approvePlanID, err := validatePlanModeFlags(cmd, planOpts)
			if err != nil {
				return err
			}
			if strings.TrimSpace(filePath) == "" {
				return usageError("-f / --file is required (use '-' for stdin)")
			}

			var raw []byte
			if strings.TrimSpace(filePath) == "-" {
				raw, err = io.ReadAll(cmd.InOrStdin())
				if err != nil {
					return runtimeError(fmt.Errorf("read identity manifest from stdin: %w", err))
				}
			} else {
				raw, err = os.ReadFile(filePath)
				if err != nil {
					return runtimeError(fmt.Errorf("read identity manifest %q: %w", filePath, err))
				}
			}

			var manifest declarativeIdentityManifest
			decoder := yaml.NewDecoder(strings.NewReader(string(raw)))
			decoder.KnownFields(true)
			if err := decoder.Decode(&manifest); err != nil {
				return usageError("parse identity manifest: %v", err)
			}
			var trailing any
			if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
				return usageError("parse identity manifest: unexpected trailing document or data")
			}

			manifest.Name = strings.TrimSpace(manifest.Name)
			manifest.ID = strings.TrimSpace(manifest.ID)
			if manifest.Name == "" {
				return usageError("identity manifest requires 'name'")
			}
			explicitAuthType := strings.TrimSpace(manifest.AuthType)
			if explicitAuthType == "" {
				if manifest.OIDC != nil {
					manifest.AuthType = client.AuthTypeOIDC
				} else if manifest.IsAdmin {
					manifest.AuthType = client.AuthTypeAdmin
				} else {
					manifest.AuthType = client.AuthTypeUniversal
				}
			} else {
				manifest.AuthType = explicitAuthType
			}

			resolvedOIDC, err := buildOIDCFromManifest(manifest.OIDC)
			if err != nil {
				return err
			}

			if app.agentSafeActive && approvePlanID != "" {
				if err := app.precheckAgentSafePolicy(agentSafeMatchRequest{
					Operation: agentSafeOpIdentityApply,
					Target:    canonicalIdentityTarget(manifest.ID, manifest.Name),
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
					approvedPlan, authErr := app.authorizeAgentSafePlanApply(
						cmd.Context(),
						apiClient,
						agentSafeOpIdentityApply,
						canonicalIdentityTarget(manifest.ID, manifest.Name),
						approvePlanID,
					)
					if authErr != nil {
						return authErr
					}
					if err := app.checkAgentSafeExceptionNotExpired(approvedPlan); err != nil {
						return err
					}
				}
				planInput := &client.PlanIdentityApplyInput{
					ID:              manifest.ID,
					Name:            manifest.Name,
					Description:     manifest.Description,
					AuthType:        explicitAuthType,
					IsAdmin:         manifest.IsAdmin,
					AgentAccess:     manifest.AgentAccess,
					Disabled:        manifest.Disabled,
					NetworkScope:    manifest.NetworkScope,
					AllowedCIDRs:    manifest.AllowedCIDRs,
					TokenTTLSeconds: manifest.TokenTTLSeconds,
					MaxTTLSeconds:   manifest.MaxTTLSeconds,
					Policies:        manifest.Policies,
					OIDC:            resolvedOIDC,
				}
				planReq := client.PlanRequest{
					Operation:     client.PlanOperationIdentityApply,
					IdentityApply: planInput,
				}
				if dryRun {
					return app.executePlanPreview(cmd, apiClient, planReq)
				}
				return app.executePlanApply(cmd, apiClient, approvePlanID, planReq)
			}

			var existingIdentity *client.Identity
			if manifest.ID != "" {
				if existing, getErr := apiClient.GetIdentity(cmd.Context(), manifest.ID); getErr == nil {
					existingIdentity = &existing
				} else if !client.IsNotFound(getErr) {
					return apiError(getErr)
				}
			} else {
				listed, listErr := apiClient.ListIdentities(cmd.Context())
				if listErr != nil {
					return apiError(listErr)
				}
				var matches []client.Identity
				for _, candidate := range listed.Identities {
					if candidate.Name == manifest.Name {
						matches = append(matches, candidate)
					}
				}
				if len(matches) > 1 {
					return usageError("ambiguous identity name %q matches %d identities; specify 'id' explicitly", manifest.Name, len(matches))
				}
				if len(matches) == 1 {
					match := matches[0]
					existingIdentity = &match
				}
			}

			var identity client.Identity
			action := "created"
			if existingIdentity != nil {
				if explicitAuthType != "" && explicitAuthType != existingIdentity.AuthType {
					return usageError("cannot change auth_type of identity %q from %q to %q", existingIdentity.ID, existingIdentity.AuthType, explicitAuthType)
				}
				action = "updated"
				updateReq := buildUpdateRequestFromManifest(manifest, resolvedOIDC)
				identity, err = apiClient.UpdateIdentity(cmd.Context(), existingIdentity.ID, updateReq)
				if err != nil {
					return apiError(err)
				}
			} else {
				createAgentAccess := ""
				if manifest.AgentAccess != nil {
					createAgentAccess = strings.TrimSpace(*manifest.AgentAccess)
				}
				disabledOnCreate := manifest.Disabled != nil && *manifest.Disabled
				identity, err = apiClient.CreateIdentity(cmd.Context(), client.CreateIdentityRequest{
					ID:              manifest.ID,
					Name:            manifest.Name,
					Description:     manifest.Description,
					AuthType:        manifest.AuthType,
					IsAdmin:         manifest.IsAdmin,
					AgentAccess:     createAgentAccess,
					Disabled:        disabledOnCreate,
					NetworkScope:    manifest.NetworkScope,
					AllowedCIDRs:    manifest.AllowedCIDRs,
					TokenTTLSeconds: manifest.TokenTTLSeconds,
					MaxTTLSeconds:   manifest.MaxTTLSeconds,
					Policies:        manifest.Policies,
					OIDC:            resolvedOIDC,
				})
				if err != nil {
					return apiError(err)
				}
			}

			if app.jsonOutput {
				return app.writeJSON(cmd, applyIdentityResult{
					Action:   action,
					Identity: identity,
				})
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s identity %q (id=%s, auth=%s, scope=%s)\n", action, identity.Name, identity.ID, identity.AuthType, identity.NetworkScope)
			return nil
		},
	}

	cmd.Flags().StringVarP(&filePath, "file", "f", "", "Path to YAML/JSON identity manifest, or '-' for stdin")
	registerPlanFlags(cmd, &planOpts)
	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         true,
		EmitsCredentials:     false,
		RequiresAdmin:        true,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskHigh,
		Effects:              []SecurityEffect{EffectAccessChange, EffectMetadataRead, EffectRemoteWrite},
		Conflicts:            []SecurityModeConflict{planModeConflict()},
		Overrides:            []SecurityOverride{planDryRunOverride(true)},
	})
	return cmd
}

func buildOIDCFromManifest(manifest *declarativeOIDCManifest) (*client.OIDCConfig, error) {
	if manifest == nil {
		return nil, nil
	}

	useGitHubShorthand := strings.EqualFold(strings.TrimSpace(manifest.Provider), "github") &&
		(strings.TrimSpace(manifest.Repo) != "" || len(manifest.Refs) > 0 || len(manifest.Environments) > 0 || strings.TrimSpace(manifest.Workflow) != "")

	if useGitHubShorthand {
		built, err := auth.BuildGitHubOIDCConfig(auth.GitHubOIDCOptions{
			Repo:         manifest.Repo,
			Refs:         manifest.Refs,
			Environments: manifest.Environments,
			Workflow:     manifest.Workflow,
			Audience:     manifest.Audience,
			AllowBroad:   manifest.AllowBroad,
		})
		if err != nil {
			return nil, usageError("%v", err)
		}
		if strings.TrimSpace(manifest.Issuer) != "" {
			built.Issuer = strings.TrimSpace(manifest.Issuer)
		}
		if strings.TrimSpace(manifest.JWKSURL) != "" {
			built.JWKSURL = strings.TrimSpace(manifest.JWKSURL)
		}
		if strings.TrimSpace(manifest.Subject) != "" {
			built.Subject = strings.TrimSpace(manifest.Subject)
		}
		if len(manifest.Claims) > 0 {
			if built.Claims == nil {
				built.Claims = make(map[string][]string, len(manifest.Claims))
			}
			for key, values := range manifest.Claims {
				built.Claims[key] = append([]string(nil), values...)
			}
		}
		return modelOIDCToClient(built), nil
	}

	issuer := strings.TrimSpace(manifest.Issuer)
	if issuer == "" && strings.EqualFold(strings.TrimSpace(manifest.Provider), "github") {
		issuer = auth.GitHubOIDCIssuer
	}
	return &client.OIDCConfig{
		Provider: strings.TrimSpace(manifest.Provider),
		Issuer:   issuer,
		JWKSURL:  strings.TrimSpace(manifest.JWKSURL),
		Audience: strings.TrimSpace(manifest.Audience),
		Subject:  strings.TrimSpace(manifest.Subject),
		Claims:   manifest.Claims,
	}, nil
}

func buildUpdateRequestFromManifest(manifest declarativeIdentityManifest, oidcConfig *client.OIDCConfig) client.UpdateIdentityRequest {
	name := manifest.Name
	description := manifest.Description
	isAdmin := manifest.IsAdmin
	policies := manifest.Policies
	if policies == nil {
		policies = []client.PolicyRule{}
	}
	allowedCIDRs := manifest.AllowedCIDRs
	if allowedCIDRs == nil {
		allowedCIDRs = []string{}
	}

	request := client.UpdateIdentityRequest{
		Name:         &name,
		Description:  &description,
		IsAdmin:      &isAdmin,
		Disabled:     manifest.Disabled,
		AllowedCIDRs: &allowedCIDRs,
		Policies:     &policies,
		OIDC:         oidcConfig,
	}
	if manifest.AgentAccess != nil {
		trimmedAccess := strings.TrimSpace(*manifest.AgentAccess)
		request.AgentAccess = &trimmedAccess
	}
	if strings.TrimSpace(manifest.NetworkScope) != "" {
		scope := strings.TrimSpace(manifest.NetworkScope)
		request.NetworkScope = &scope
	}
	if manifest.TokenTTLSeconds > 0 {
		ttl := manifest.TokenTTLSeconds
		request.TokenTTLSeconds = &ttl
	}
	if manifest.MaxTTLSeconds > 0 {
		maxTTL := manifest.MaxTTLSeconds
		request.MaxTTLSeconds = &maxTTL
	}
	return request
}

func (app *cliApp) newIdentitySecretCommand() *cobra.Command {
	secretCmd := &cobra.Command{
		Use:   "secret",
		Short: "Mint or revoke Universal Auth client secrets for an identity",
	}

	secretCmd.AddCommand(
		app.newIdentitySecretCreateCommand(),
		app.newIdentitySecretRevokeCommand(),
	)
	return secretCmd
}

func (app *cliApp) newIdentitySecretCreateCommand() *cobra.Command {
	var (
		description string
		expiresIn   string
		outputOpts  credentialOutputOptions
	)

	outputSpec := credentialOutputSpec{
		commandLabel: "identity secret create",
	}

	cmd := &cobra.Command{
		Use:   "create <id>",
		Short: "Mint a new Universal Auth client secret and deliver it safely",
		Long: "Mint a new Universal Auth client secret for an existing identity.\n\n" +
			"An explicit output destination is required before minting:\n" +
			"  --out-file <path>      Write mint JSON atomically to a new 0600 file in a private directory\n" +
			"  --save-profile <name>  Save credentials to a new local client profile in the credential vault\n" +
			"  --stdout               Explicitly print the client secret to stdout (sensitive mode)\n\n" +
			"--json controls output formatting only (metadata receipt for protected modes, payload for --stdout).",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			destination, err := app.resolveCredentialDestination(cmd, outputSpec, outputOpts)
			if err != nil {
				return err
			}

			identityID := strings.TrimSpace(args[0])
			if identityID == "" {
				return usageError("identity ID cannot be empty")
			}

			request := client.CreateClientSecretRequest{
				Description: strings.TrimSpace(description),
			}
			var (
				expiresInDuration time.Duration
				hasExpiresIn      bool
			)
			if strings.TrimSpace(expiresIn) != "" {
				duration, err := parseExtendedDuration(expiresIn)
				if err != nil {
					return usageError("invalid --expires-in %q: %v", expiresIn, err)
				}
				if duration <= 0 {
					return usageError("invalid --expires-in %q: duration must be positive", expiresIn)
				}
				expiresInDuration = duration
				hasExpiresIn = true
				expiresAt := time.Now().UTC().Add(duration)
				request.ExpiresAt = &expiresAt
			}

			secretCreateParams := agentSafeSecretCreateParams{
				Description:  request.Description,
				ExpiresIn:    expiresInDuration,
				HasExpiresIn: hasExpiresIn,
			}

			if app.agentSafeActive {
				destCopy := destination
				paramsCopy := secretCreateParams
				if err := app.precheckAgentSafePolicy(agentSafeMatchRequest{
					Operation:    agentSafeOpIdentitySecretCreate,
					Target:       "identity/" + identityID,
					Destination:  &destCopy,
					SecretCreate: &paramsCopy,
				}); err != nil {
					return err
				}
			}

			if err := app.preflightCredentialDestination(cmd.Context(), destination); err != nil {
				return err
			}

			apiClient, issuanceClient, _, resolvedServerURL, err := app.buildCredentialIssuanceClients(true, true)
			if err != nil {
				return err
			}

			var approvedCreate agentSafeException
			if app.agentSafeActive {
				var authErr error
				approvedCreate, authErr = app.authorizeAgentSafeSecretCreate(cmd.Context(), apiClient, identityID, destination, secretCreateParams)
				if authErr != nil {
					return authErr
				}
				if err := app.checkAgentSafeExceptionNotExpired(approvedCreate); err != nil {
					return err
				}
			}

			response, err := issuanceClient.CreateClientSecret(cmd.Context(), identityID, request)
			if err != nil {
				return formatIssuanceError("identity.secret.create", identityID, err)
			}

			if app.agentSafeActive {
				if expiredErr := app.checkAgentSafeExceptionNotExpired(approvedCreate); expiredErr != nil {
					_ = compensateClientSecretFailure(cmd.Context(), apiClient, identityID, response, expiredErr)
					return expiredErr
				}
			}

			switch destination.kind {
			case credentialDestinationFile:
				var buffer bytes.Buffer
				encoder := json.NewEncoder(&buffer)
				encoder.SetIndent("", "  ")
				encoder.SetEscapeHTML(false)
				if err := encoder.Encode(response); err != nil {
					return compensateClientSecretFailure(cmd.Context(), apiClient, identityID, response, fmt.Errorf("encode client secret response: %w", err))
				}
				publishedPath, err := app.deliverCredentialToFile(destination, buffer.Bytes(), response.ClientSecret)
				if err != nil {
					return compensateClientSecretFailure(cmd.Context(), apiClient, identityID, response, err)
				}
				return app.writeCredentialReceipt(cmd, credentialReceipt{
					DestinationKind: credentialDestinationFile,
					Path:            publishedPath,
					URL:             resolvedServerURL,
					IdentityID:      identityID,
					SecretID:        response.SecretID,
					ExpiresAt:       response.ExpiresAt,
				})

			case credentialDestinationProfile:
				backendName, err := app.deliverCredentialToNewProfile(
					cmd.Context(),
					destination.saveProfile,
					profileSecretKindClientSecret,
					response.ClientSecret,
					func(backend credstore.BackendName) clientProfile {
						return clientProfile{
							URL:                 resolvedServerURL,
							ClientID:            response.ClientID,
							ClientSecretBackend: string(backend),
						}
					},
				)
				if err != nil {
					return compensateClientSecretFailure(cmd.Context(), apiClient, identityID, response, err)
				}
				return app.writeCredentialReceipt(cmd, credentialReceipt{
					DestinationKind: credentialDestinationProfile,
					Profile:         destination.saveProfile,
					VaultBackend:    string(backendName),
					URL:             resolvedServerURL,
					IdentityID:      identityID,
					SecretID:        response.SecretID,
					ExpiresAt:       response.ExpiresAt,
				})

			default: // credentialDestinationStdout
				if app.jsonOutput {
					return app.writeJSON(cmd, response)
				}

				output := cmd.OutOrStdout()
				_, _ = fmt.Fprintf(output, "Secret ID:     %s\n", response.SecretID)
				_, _ = fmt.Fprintf(output, "Client ID:     %s\n", response.ClientID)
				_, _ = fmt.Fprintf(output, "Client Secret: %s\n", response.ClientSecret)
				_, _ = fmt.Fprintf(output, "Prefix:        %s\n", response.Prefix)
				if response.ExpiresAt != nil {
					_, _ = fmt.Fprintf(output, "Expires At:    %s\n", response.ExpiresAt.UTC().Format(time.RFC3339))
				}
				_, _ = fmt.Fprintln(output, "Store this client secret now; it cannot be retrieved again. Prefer --out-file or --save-profile to avoid printing secrets.")
				return nil
			}
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&description, "description", "", "Label describing where this secret is used")
	flags.StringVar(&expiresIn, "expires-in", "", "Optional secret expiration duration (e.g. 720h, 30d)")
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
				Reason: "conflicting output destinations (--out-file, --save-profile)",
				AllOf:  []SecurityFlagPredicate{flagChanged("out-file", true), flagChanged("save-profile", true)},
			},
			{
				Reason: "conflicting output destinations (--out-file, --stdout)",
				AllOf:  []SecurityFlagPredicate{flagChanged("out-file", true), flagBool("stdout", true)},
			},
			{
				Reason: "conflicting output destinations (--save-profile, --stdout)",
				AllOf:  []SecurityFlagPredicate{flagChanged("save-profile", true), flagBool("stdout", true)},
			},
		},
		Overrides: []SecurityOverride{
			{
				Description:          "With --out-file, the mint JSON response is written atomically to a 0600 file in a private directory and stdout prints a metadata receipt only.",
				AllOf:                []SecurityFlagPredicate{flagPresent("out-file", true), flagPresent("save-profile", false), flagBool("stdout", false)},
				MutatesState:         true,
				EmitsCredentials:     false,
				RequiresAdmin:        true,
				SupportsSecureOutput: true,
				Risk:                 SecurityRiskHigh,
				Effects:              []SecurityEffect{EffectAccessChange, EffectCredentialAccess, EffectLocalWrite, EffectRemoteWrite},
			},
			{
				Description:          "With --save-profile, the minted client secret is saved into a new vaulted profile and stdout prints a metadata receipt only.",
				AllOf:                []SecurityFlagPredicate{flagPresent("save-profile", true), flagPresent("out-file", false), flagBool("stdout", false)},
				MutatesState:         true,
				EmitsCredentials:     false,
				RequiresAdmin:        true,
				SupportsSecureOutput: true,
				Risk:                 SecurityRiskHigh,
				Effects:              []SecurityEffect{EffectAccessChange, EffectCredentialAccess, EffectLocalWrite, EffectRemoteWrite},
			},
			{
				Description:          "With --stdout, the minted client secret is printed directly to stdout without writing local files.",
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

func (app *cliApp) newIdentitySecretRevokeCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "revoke <id> <secret-id>",
		Short: "Revoke a Universal Auth client secret",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			identityID := strings.TrimSpace(args[0])
			secretID := strings.TrimSpace(args[1])

			apiClient, _, err := app.buildClient(true)
			if err != nil {
				return err
			}
			if err := apiClient.RevokeClientSecret(cmd.Context(), identityID, secretID); err != nil {
				return apiError(err)
			}
			if app.jsonOutput {
				return app.writeJSON(cmd, map[string]any{
					"identity_id": identityID,
					"secret_id":   secretID,
					"revoked":     true,
				})
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Revoked client secret %s on identity %s\n", secretID, identityID)
			return nil
		},
	}

	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         true,
		EmitsCredentials:     false,
		RequiresAdmin:        true,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskHigh,
		Effects:              []SecurityEffect{EffectAccessChange, EffectDestructive, EffectRemoteWrite},
	})
	return cmd
}

func (app *cliApp) newIdentityRevokeTokensCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "revoke-tokens <id>",
		Short: "Immediately invalidate all active session tokens issued to an identity",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			identityID := strings.TrimSpace(args[0])
			apiClient, _, err := app.buildClient(true)
			if err != nil {
				return err
			}
			if err := apiClient.RevokeIdentityTokens(cmd.Context(), identityID); err != nil {
				return apiError(err)
			}
			if app.jsonOutput {
				return app.writeJSON(cmd, map[string]any{
					"identity_id":    identityID,
					"tokens_revoked": true,
				})
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Revoked all active tokens for identity %q\n", identityID)
			return nil
		},
	}

	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         true,
		EmitsCredentials:     false,
		RequiresAdmin:        true,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskHigh,
		Effects:              []SecurityEffect{EffectAccessChange, EffectDestructive, EffectRemoteWrite},
	})
	return cmd
}

func (app *cliApp) newIdentityPolicyCommand() *cobra.Command {
	policyCmd := &cobra.Command{
		Use:   "policy",
		Short: "Configure or dry-run evaluate identity access policies",
	}

	policyCmd.AddCommand(
		app.newIdentityPolicyCheckCommand(),
		app.newIdentityPolicySetCommand(),
	)
	return policyCmd
}

func (app *cliApp) newIdentityPolicyCheckCommand() *cobra.Command {
	var (
		identityID string
		action     string
		operation  string
		project    string
		env        string
		targetPath string
		listener   string
		sourceIP   string
	)

	cmd := &cobra.Command{
		Use:   "check [id]",
		Short: "Dry-run evaluate whether an identity is permitted to perform an action or operation",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resolvedID := strings.TrimSpace(identityID)
			if len(args) == 1 {
				if resolvedID != "" && resolvedID != strings.TrimSpace(args[0]) {
					return usageError("conflicting identity IDs in positional arg and --identity flag")
				}
				resolvedID = strings.TrimSpace(args[0])
			}
			if resolvedID == "" {
				return usageError("identity ID is required via --identity <id> or positional argument")
			}
			if (strings.TrimSpace(action) == "" && strings.TrimSpace(operation) == "") || strings.TrimSpace(project) == "" || strings.TrimSpace(env) == "" || strings.TrimSpace(targetPath) == "" {
				return usageError("at least one of --action or --operation, plus --project, --env, and --path are required")
			}

			apiClient, _, err := app.buildClient(true)
			if err != nil {
				return err
			}
			response, err := apiClient.CheckPolicy(cmd.Context(), client.PolicyCheckRequest{
				IdentityID:  resolvedID,
				Action:      strings.TrimSpace(action),
				Operation:   strings.TrimSpace(operation),
				Project:     strings.TrimSpace(project),
				Environment: strings.TrimSpace(env),
				Path:        strings.TrimSpace(targetPath),
				Listener:    strings.TrimSpace(listener),
				SourceIP:    strings.TrimSpace(sourceIP),
			})
			if err != nil {
				return apiError(err)
			}

			if app.jsonOutput {
				return app.writeJSON(cmd, response)
			}

			output := cmd.OutOrStdout()
			palette := newCLIPalette(output)
			verdict := palette.boldRed("DENY")
			if response.Allowed {
				verdict = palette.boldGreen("ALLOW")
			}
			_, _ = fmt.Fprintf(output, "%s %s\n", palette.dim("Decision:"), verdict)
			_, _ = fmt.Fprintf(output, "%s %s\n", palette.dim("Reason:  "), response.Reason)
			if response.Operation != "" {
				_, _ = fmt.Fprintf(output, "%s %s\n", palette.dim("Operation:"), response.Operation)
			}
			if response.AgentAccess != "" {
				_, _ = fmt.Fprintf(output, "%s %s\n", palette.dim("Agent:   "), response.AgentAccess)
			}
			if response.MatchedRule != nil {
				_, _ = fmt.Fprintf(
					output,
					"%s %s projects=[%s] envs=[%s] paths=[%s] actions=[%s]\n",
					palette.dim("Matched: "),
					palette.green(response.MatchedRule.Effect),
					strings.Join(response.MatchedRule.Projects, ","),
					strings.Join(response.MatchedRule.Environments, ","),
					strings.Join(response.MatchedRule.Paths, ","),
					strings.Join(response.MatchedRule.Actions, ","),
				)
			}
			if response.DeniedByRule != nil {
				_, _ = fmt.Fprintf(
					output,
					"%s %s projects=[%s] envs=[%s] paths=[%s] actions=[%s]\n",
					palette.dim("DeniedBy:"),
					palette.red(response.DeniedByRule.Effect),
					strings.Join(response.DeniedByRule.Projects, ","),
					strings.Join(response.DeniedByRule.Environments, ","),
					strings.Join(response.DeniedByRule.Paths, ","),
					strings.Join(response.DeniedByRule.Actions, ","),
				)
			}
			return nil
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&identityID, "identity", "", "Identity ID to evaluate")
	flags.StringVar(&action, "action", "", "Action to test (list, read, write, delete, admin)")
	flags.StringVar(&operation, "operation", "", "Canonical operation to test (e.g. secret.put, folder.create, secret.rollback, secret.read)")
	registerScopeFlags(cmd, &project, &env)
	flags.StringVar(&targetPath, "path", "", "Canonical folder or secret path (e.g. /deploy/token)")
	flags.StringVar(&listener, "listener", client.ListenerWorkload, "Listener to simulate (workload or admin)")
	flags.StringVar(&sourceIP, "source-ip", "", "Optional client source IP to test allowed_cidrs")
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

func (app *cliApp) newIdentityPolicySetCommand() *cobra.Command {
	var (
		allowSpecs []string
		denySpecs  []string
	)

	cmd := &cobra.Command{
		Use:   "set <id>",
		Short: "Replace policy rules on an identity using --allow and --deny specs",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			rules, err := parsePolicyFlags(allowSpecs, denySpecs)
			if err != nil {
				return err
			}
			apiClient, _, err := app.buildClient(true)
			if err != nil {
				return err
			}
			identity, err := apiClient.UpdateIdentity(cmd.Context(), strings.TrimSpace(args[0]), client.UpdateIdentityRequest{
				Policies: &rules,
			})
			if err != nil {
				return apiError(err)
			}
			if app.jsonOutput {
				return app.writeJSON(cmd, identity)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Updated %d policy rules on identity %q\n", len(identity.Policies), identity.ID)
			return nil
		},
	}

	flags := cmd.Flags()
	flags.StringArrayVar(&allowSpecs, "allow", nil, "Allow policy rule <project>:<env>:<path>=<actions> (repeatable)")
	flags.StringArrayVar(&denySpecs, "deny", nil, "Deny policy rule <project>:<env>:<path>=<actions> (repeatable)")
	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         true,
		EmitsCredentials:     false,
		RequiresAdmin:        true,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskHigh,
		Effects:              []SecurityEffect{EffectAccessChange, EffectRemoteWrite},
	})
	return cmd
}

func (app *cliApp) newIdentityOIDCCommand() *cobra.Command {
	oidcCmd := &cobra.Command{
		Use:   "oidc",
		Short: "Configure or simulate OIDC claim matching for an identity",
	}

	oidcCmd.AddCommand(
		app.newIdentityOIDCTestCommand(),
		app.newIdentityOIDCSetCommand(),
	)
	return oidcCmd
}

func (app *cliApp) newIdentityOIDCSetCommand() *cobra.Command {
	var (
		provider string
		issuer   string
		jwksURL  string
		audience string
		subject  string
		claims   []string
	)

	cmd := &cobra.Command{
		Use:   "set <id>",
		Short: "Replace the OIDC trust configuration on an identity",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			claimMap, err := parseClaimPatterns(claims)
			if err != nil {
				return err
			}
			if strings.TrimSpace(issuer) == "" && strings.EqualFold(strings.TrimSpace(provider), "github") {
				issuer = auth.GitHubOIDCIssuer
			}
			if strings.TrimSpace(issuer) == "" {
				return usageError("--issuer is required (or set --provider github)")
			}

			apiClient, _, err := app.buildClient(true)
			if err != nil {
				return err
			}
			identity, err := apiClient.UpdateIdentity(cmd.Context(), strings.TrimSpace(args[0]), client.UpdateIdentityRequest{
				OIDC: &client.OIDCConfig{
					Provider: strings.TrimSpace(provider),
					Issuer:   strings.TrimSpace(issuer),
					JWKSURL:  strings.TrimSpace(jwksURL),
					Audience: strings.TrimSpace(audience),
					Subject:  strings.TrimSpace(subject),
					Claims:   claimMap,
				},
			})
			if err != nil {
				return apiError(err)
			}
			if app.jsonOutput {
				return app.writeJSON(cmd, identity)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Updated OIDC trust config for identity %q\n", identity.ID)
			return nil
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&provider, "provider", "", "OIDC provider label (e.g. github, generic)")
	flags.StringVar(&issuer, "issuer", "", "Expected OIDC issuer URL")
	flags.StringVar(&jwksURL, "jwks-url", "", "Optional explicit JWKS URL override")
	flags.StringVar(&audience, "audience", "", "Expected OIDC audience")
	flags.StringVar(&subject, "subject", "", "Optional subject glob pattern")
	flags.StringArrayVar(&claims, "claim", nil, "Required claim matcher key=pattern (repeatable)")
	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         true,
		EmitsCredentials:     false,
		RequiresAdmin:        true,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskHigh,
		Effects:              []SecurityEffect{EffectAccessChange, EffectRemoteWrite},
	})
	return cmd
}

func (app *cliApp) newIdentityOIDCTestCommand() *cobra.Command {
	var (
		repo     string
		ref      string
		env      string
		subject  string
		audience string
		issuer   string
		claims   []string
		rawJWT   string
	)

	cmd := &cobra.Command{
		Use:   "test <id>",
		Short: "Simulate OIDC JWT or claim matching line-by-line against an identity",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			identityID := strings.TrimSpace(args[0])
			apiClient, _, err := app.buildClient(true)
			if err != nil {
				return err
			}

			request := client.OIDCSimulateRequest{
				IdentityID: identityID,
				JWT:        strings.TrimSpace(rawJWT),
			}

			if request.JWT == "" {
				claimMap := make(map[string]any)
				if cmd.Flags().Changed("repo") {
					claimMap["repository"] = repo
				}
				if cmd.Flags().Changed("ref") {
					claimMap["ref"] = ref
				}
				if cmd.Flags().Changed("env") {
					claimMap["environment"] = env
				}
				if cmd.Flags().Changed("sub") {
					claimMap["sub"] = subject
				}
				if cmd.Flags().Changed("aud") {
					claimMap["aud"] = audience
				}
				if cmd.Flags().Changed("iss") {
					claimMap["iss"] = issuer
				}
				for _, pair := range claims {
					key, value, ok := strings.Cut(pair, "=")
					key = strings.TrimSpace(key)
					if !ok || key == "" {
						return usageError("invalid --claim %q: expected key=value", pair)
					}
					claimMap[key] = value
				}

				if _, hasSub := claimMap["sub"]; !hasSub && repo != "" {
					switch {
					case env != "":
						claimMap["sub"] = fmt.Sprintf("repo:%s:environment:%s", repo, env)
					case ref != "":
						claimMap["sub"] = fmt.Sprintf("repo:%s:ref:%s", repo, ref)
					}
				}

				_, hasIssuer := claimMap["iss"]
				_, hasAudience := claimMap["aud"]
				if !hasIssuer || !hasAudience {
					if identity, getErr := apiClient.GetIdentity(cmd.Context(), identityID); getErr == nil && identity.OIDC != nil {
						if !hasIssuer && identity.OIDC.Issuer != "" {
							claimMap["iss"] = identity.OIDC.Issuer
						}
						if !hasAudience && identity.OIDC.Audience != "" {
							claimMap["aud"] = identity.OIDC.Audience
						}
					}
				}
				request.Claims = claimMap
			}

			response, err := apiClient.SimulateOIDC(cmd.Context(), request)
			if err != nil {
				return apiError(err)
			}

			if app.jsonOutput {
				return app.writeJSON(cmd, response)
			}

			output := cmd.OutOrStdout()
			palette := newCLIPalette(output)
			verdict := palette.boldRed("FAIL")
			if response.Allowed {
				verdict = palette.boldGreen("PASS")
			}
			_, _ = fmt.Fprintf(output, "OIDC Simulation (%s): %s\n", palette.boldCyan(identityID), verdict)
			widths := [4]int{len("STATUS"), len("CHECK"), len("EXPECTED"), len("ACTUAL")}
			for _, check := range response.Checks {
				widths[1] = max(widths[1], len(check.Name))
				widths[2] = max(widths[2], len(check.Expected))
				widths[3] = max(widths[3], len(check.Actual))
			}
			pad := func(value string, width int) string {
				if len(value) >= width {
					return value
				}
				return value + strings.Repeat(" ", width-len(value))
			}
			_, _ = fmt.Fprintf(output, "%s  %s  %s  %s  %s\n",
				palette.boldCyan(pad("STATUS", widths[0])),
				palette.boldCyan(pad("CHECK", widths[1])),
				palette.boldCyan(pad("EXPECTED", widths[2])),
				palette.boldCyan(pad("ACTUAL", widths[3])),
				palette.boldCyan("DETAIL"),
			)
			for _, check := range response.Checks {
				status := palette.boldRed(pad("FAIL", widths[0]))
				if check.Passed {
					status = palette.boldGreen(pad("PASS", widths[0]))
				}
				_, _ = fmt.Fprintf(
					output,
					"%s  %s  %s  %s  %s\n",
					status,
					palette.bold(pad(check.Name, widths[1])),
					pad(check.Expected, widths[2]),
					pad(check.Actual, widths[3]),
					palette.dim(check.Detail),
				)
			}
			return nil
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&repo, "repo", "", "Simulated GitHub repository claim (owner/repo)")
	flags.StringVar(&ref, "ref", "", "Simulated git ref claim (e.g. refs/heads/main)")
	flags.StringVar(&env, "env", "", "Simulated GitHub Actions environment claim")
	flags.StringVar(&subject, "sub", "", "Simulated JWT sub claim")
	flags.StringVar(&audience, "aud", "", "Simulated JWT aud claim")
	flags.StringVar(&issuer, "iss", "", "Simulated JWT iss claim")
	flags.StringArrayVar(&claims, "claim", nil, "Additional simulated claim key=value (repeatable)")
	flags.StringVar(&rawJWT, "jwt", "", "Raw JWT whose claims should be decoded and simulated")
	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         false,
		EmitsCredentials:     false,
		RequiresAdmin:        true,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskMedium,
		Effects:              []SecurityEffect{EffectCredentialAccess, EffectMetadataRead},
		Overrides: []SecurityOverride{
			{
				Description:          "Without --jwt, OIDC simulation evaluates synthetic claims as a metadata-only read.",
				AllOf:                []SecurityFlagPredicate{flagPresent("jwt", false)},
				MutatesState:         false,
				EmitsCredentials:     false,
				RequiresAdmin:        true,
				SupportsSecureOutput: false,
				Risk:                 SecurityRiskLow,
				Effects:              []SecurityEffect{EffectMetadataRead},
			},
		},
	})
	return cmd
}

func (app *cliApp) newIdentitySnippetCommand() *cobra.Command {
	var (
		format    string
		publicURL string
	)

	cmd := &cobra.Command{
		Use:   "snippet <id>",
		Short: "Generate a ready-to-paste CI or CLI authentication snippet for an identity",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			apiClient, connection, err := app.buildClient(true)
			if err != nil {
				return err
			}
			identity, err := apiClient.GetIdentity(cmd.Context(), strings.TrimSpace(args[0]))
			if err != nil {
				return apiError(err)
			}

			selectedFormat := strings.TrimSpace(format)
			if selectedFormat == "" {
				if identity.AuthType == client.AuthTypeOIDC {
					selectedFormat = "github-actions"
				} else {
					selectedFormat = "universal-cli"
				}
			}

			resolvedURL := resolvePublicURLForSnippet(cmd, apiClient, connection.baseURL, identity, publicURL)
			snippet, err := auth.GenerateSnippet(clientIdentityToModel(identity), resolvedURL, selectedFormat)
			if err != nil {
				return usageError("%v", err)
			}

			if app.jsonOutput {
				return app.writeJSON(cmd, map[string]any{
					"identity_id": identity.ID,
					"format":      selectedFormat,
					"public_url":  resolvedURL,
					"snippet":     snippet,
				})
			}
			_, _ = fmt.Fprint(cmd.OutOrStdout(), snippet)
			return nil
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&format, "format", "", "Snippet format (github-actions, github-actions-cli, github-actions-curl, universal-cli)")
	flags.StringVar(&publicURL, "public-url", "", "Override public Boveda URL in the generated snippet")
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

func resolvePublicURLForSnippet(
	cmd *cobra.Command,
	apiClient *client.Client,
	fallbackURL string,
	identity client.Identity,
	explicit string,
) string {
	if trimmed := strings.TrimSpace(explicit); trimmed != "" {
		return trimmed
	}
	if status, err := apiClient.Status(cmd.Context()); err == nil && strings.TrimSpace(status.PublicURL) != "" {
		return strings.TrimSpace(status.PublicURL)
	}
	if identity.OIDC != nil && strings.TrimSpace(identity.OIDC.Audience) != "" {
		return strings.TrimSpace(identity.OIDC.Audience)
	}
	return fallbackURL
}

func parsePolicyFlags(allowSpecs, denySpecs []string) ([]client.PolicyRule, error) {
	rules := make([]client.PolicyRule, 0, len(allowSpecs)+len(denySpecs))
	for _, spec := range allowSpecs {
		parsed, err := policy.ParsePolicyFlag(model.PolicyEffectAllow, spec)
		if err != nil {
			return nil, usageError("invalid --allow %q: %v", spec, err)
		}
		rules = append(rules, modelPolicyRuleToClient(parsed))
	}
	for _, spec := range denySpecs {
		parsed, err := policy.ParsePolicyFlag(model.PolicyEffectDeny, spec)
		if err != nil {
			return nil, usageError("invalid --deny %q: %v", spec, err)
		}
		rules = append(rules, modelPolicyRuleToClient(parsed))
	}
	return rules, nil
}

func parseClaimPatterns(specs []string) (map[string][]string, error) {
	if len(specs) == 0 {
		return nil, nil
	}
	claims := make(map[string][]string)
	for _, spec := range specs {
		key, value, ok := strings.Cut(spec, "=")
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if !ok || key == "" || value == "" {
			return nil, usageError("invalid --claim %q: expected key=pattern", spec)
		}
		claims[key] = append(claims[key], value)
	}
	return claims, nil
}

func modelPolicyRuleToClient(rule model.PolicyRule) client.PolicyRule {
	actions := make([]string, len(rule.Actions))
	for index, action := range rule.Actions {
		actions[index] = string(action)
	}
	return client.PolicyRule{
		Effect:       string(rule.Effect),
		Projects:     append([]string(nil), rule.Projects...),
		Environments: append([]string(nil), rule.Environments...),
		Paths:        append([]string(nil), rule.Paths...),
		Actions:      actions,
	}
}

func modelOIDCToClient(cfg *model.OIDCConfig) *client.OIDCConfig {
	if cfg == nil {
		return nil
	}
	var claimsCopy map[string][]string
	if len(cfg.Claims) > 0 {
		claimsCopy = make(map[string][]string, len(cfg.Claims))
		for key, values := range cfg.Claims {
			claimsCopy[key] = append([]string(nil), values...)
		}
	}
	return &client.OIDCConfig{
		Provider: cfg.Provider,
		Issuer:   cfg.Issuer,
		JWKSURL:  cfg.JWKSURL,
		Audience: cfg.Audience,
		Subject:  cfg.Subject,
		Claims:   claimsCopy,
	}
}

func clientIdentityToModel(identity client.Identity) model.Identity {
	var oidcConfig *model.OIDCConfig
	if identity.OIDC != nil {
		var claimsCopy map[string][]string
		if len(identity.OIDC.Claims) > 0 {
			claimsCopy = make(map[string][]string, len(identity.OIDC.Claims))
			for key, values := range identity.OIDC.Claims {
				claimsCopy[key] = append([]string(nil), values...)
			}
		}
		oidcConfig = &model.OIDCConfig{
			Provider: identity.OIDC.Provider,
			Issuer:   identity.OIDC.Issuer,
			JWKSURL:  identity.OIDC.JWKSURL,
			Audience: identity.OIDC.Audience,
			Subject:  identity.OIDC.Subject,
			Claims:   claimsCopy,
		}
	}
	return model.Identity{
		ID:              identity.ID,
		Name:            identity.Name,
		Description:     identity.Description,
		AuthType:        model.AuthType(identity.AuthType),
		IsAdmin:         identity.IsAdmin,
		Disabled:        identity.Disabled,
		NetworkScope:    model.NetworkScope(identity.NetworkScope),
		AllowedCIDRs:    append([]string(nil), identity.AllowedCIDRs...),
		TokenTTLSeconds: identity.TokenTTLSeconds,
		MaxTTLSeconds:   identity.MaxTTLSeconds,
		OIDC:            oidcConfig,
	}
}

func writeIdentitySummary(output io.Writer, identity client.Identity) {
	_, _ = fmt.Fprintf(output, "ID:            %s\n", identity.ID)
	_, _ = fmt.Fprintf(output, "Name:          %s\n", identity.Name)
	if identity.Description != "" {
		_, _ = fmt.Fprintf(output, "Description:   %s\n", identity.Description)
	}
	_, _ = fmt.Fprintf(output, "Auth Type:     %s\n", identity.AuthType)
	_, _ = fmt.Fprintf(output, "Admin:         %t\n", identity.IsAdmin)
	if identity.AgentAccess != "" {
		_, _ = fmt.Fprintf(output, "Agent Access:  %s\n", identity.AgentAccess)
	}
	_, _ = fmt.Fprintf(output, "Disabled:      %t\n", identity.Disabled)
	_, _ = fmt.Fprintf(output, "Network Scope: %s\n", identity.NetworkScope)
	if len(identity.AllowedCIDRs) > 0 {
		_, _ = fmt.Fprintf(output, "Allowed CIDRs: %s\n", strings.Join(identity.AllowedCIDRs, ", "))
	}
	_, _ = fmt.Fprintf(output, "Token TTL:     %ds (max %ds)\n", identity.TokenTTLSeconds, identity.MaxTTLSeconds)
	if identity.OIDC != nil {
		_, _ = fmt.Fprintf(output, "OIDC Issuer:   %s\n", identity.OIDC.Issuer)
		_, _ = fmt.Fprintf(output, "OIDC Audience: %s\n", identity.OIDC.Audience)
		if identity.OIDC.Subject != "" {
			_, _ = fmt.Fprintf(output, "OIDC Subject:  %s\n", identity.OIDC.Subject)
		}
	}
	_, _ = fmt.Fprintf(output, "Policies:      %d\n", len(identity.Policies))
	for _, rule := range identity.Policies {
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
	if len(identity.ClientSecrets) > 0 {
		_, _ = fmt.Fprintf(output, "Secrets:       %d\n", len(identity.ClientSecrets))
		for _, secret := range identity.ClientSecrets {
			status := "active"
			if secret.RevokedAt != nil {
				status = "revoked"
			}
			_, _ = fmt.Fprintf(output, "  - %s (%s, %s)\n", secret.ID, secret.Prefix, status)
		}
	}
}
