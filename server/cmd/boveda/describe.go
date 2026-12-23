// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	client "github.com/cafecito-games/boveda/sdk/go"
)

type flagSchema struct {
	Name      string `json:"name"`
	Shorthand string `json:"shorthand,omitempty"`
	Type      string `json:"type"`
	Default   string `json:"default,omitempty"`
	Usage     string `json:"usage"`
}

type commandSchema struct {
	Path              string                   `json:"path"`
	Use               string                   `json:"use"`
	Short             string                   `json:"short"`
	Aliases           []string                 `json:"aliases,omitempty"`
	ProtectedModes    []string                 `json:"protected_modes,omitempty"`
	SensitiveModes    []string                 `json:"sensitive_modes,omitempty"`
	TerminalOnlyModes []string                 `json:"terminal_only_modes,omitempty"`
	Flags             []flagSchema             `json:"flags,omitempty"`
	Security          *CommandSecurityMetadata `json:"security,omitempty"`
	Subcommands       []commandSchema          `json:"subcommands,omitempty"`
}

type describeSchema struct {
	Name                  string            `json:"name"`
	Version               string            `json:"version"`
	Commit                string            `json:"commit"`
	Date                  string            `json:"date"`
	SecuritySchemaVersion int               `json:"security_schema_version"`
	ExitCodes             map[string]int    `json:"exit_codes"`
	EnvironmentVars       []string          `json:"environment_vars"`
	GlobalFlags           []flagSchema      `json:"global_flags"`
	PolicyActions         []string          `json:"policy_actions"`
	NetworkScopes         []string          `json:"network_scopes"`
	AuthTypes             []string          `json:"auth_types"`
	ExportFormats         []string          `json:"export_formats"`
	CommandAliases        map[string]string `json:"command_aliases,omitempty"`
	InternalCobraHelpers  []string          `json:"internal_cobra_helpers,omitempty"`
	Commands              []commandSchema   `json:"commands"`
}

func (app *cliApp) newDescribeCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "describe",
		Short: "Describe CLI commands, flags, policy actions, auth types, and exit codes",
		Long:  "Outputs a machine-readable description of all Boveda CLI commands, flags, policy actions, network scopes, auth types, export formats, and exit codes.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			root := cmd.Root()
			schema := buildDescribeSchema(root, app.securityRegistry)
			if app.jsonOutput {
				return app.writeJSON(cmd, schema)
			}

			output := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(output, "boveda %s — %d top-level commands\n", schema.Version, len(schema.Commands))
			_, _ = fmt.Fprintln(output, "Run `boveda describe --json` for the complete machine-readable schema.")
			_, _ = fmt.Fprintln(output)
			_, _ = fmt.Fprintf(output, "Policy actions: %s\n", strings.Join(schema.PolicyActions, ", "))
			_, _ = fmt.Fprintf(output, "Network scopes: %s\n", strings.Join(schema.NetworkScopes, ", "))
			_, _ = fmt.Fprintf(output, "Auth types:     %s\n", strings.Join(schema.AuthTypes, ", "))
			_, _ = fmt.Fprintf(output, "Export formats: %s\n", strings.Join(schema.ExportFormats, ", "))
			_, _ = fmt.Fprintf(
				output,
				"Exit codes:     ok=%d, failure=%d, usage=%d, auth=%d, not_found=%d\n\n",
				exitCodeOK, exitCodeFailure, exitCodeUsage, exitCodeAuth, exitCodeNotFound,
			)
			_, _ = fmt.Fprintln(output, "Commands:")
			for _, entry := range schema.Commands {
				_, _ = fmt.Fprintf(output, "  %-14s %s\n", entry.Path, entry.Short)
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

func buildDescribeSchema(root *cobra.Command, registry *CommandSecurityRegistry) describeSchema {
	if registry != nil {
		registry.Index(root)
	}
	globalFlags := extractFlagSchemas(root.PersistentFlags())
	commands := make([]commandSchema, 0, len(root.Commands()))
	for _, subcommand := range root.Commands() {
		if subcommand.Hidden || subcommand.Name() == "help" || subcommand.Name() == "completion" {
			continue
		}
		commands = append(commands, buildCommandSchema(subcommand, registry))
	}
	slices.SortFunc(commands, func(left, right commandSchema) int {
		return strings.Compare(left.Path, right.Path)
	})

	var commandAliases map[string]string
	if registry != nil {
		commandAliases = registry.CommandAliases()
	}

	return describeSchema{
		Name:                  "boveda",
		Version:               version,
		Commit:                commit,
		Date:                  date,
		SecuritySchemaVersion: SecuritySchemaVersion,
		ExitCodes: map[string]int{
			"ok":           exitCodeOK,
			"failure":      exitCodeFailure,
			"usage_error":  exitCodeUsage,
			"unauthorized": exitCodeAuth,
			"not_found":    exitCodeNotFound,
		},
		EnvironmentVars: []string{
			envBovedaURL,
			envBovedaToken,
			envBovedaTokenFile,
			envBovedaProfile,
			envBovedaAgentSafe,
			envBovedaClientID,
			envBovedaClientSecret,
			envBovedaIdentityID,
			envBovedaOIDCAudience,
			envBovedaOIDCJWT,
			envBovedaKEK,
			envBootstrapAdminToken,
			envBovedaVaultBackend,
			envBovedaVaultPassphrase,
			envBovedaVaultPassphraseFile,
			envBovedaVaultKeyFile,
		},
		GlobalFlags: globalFlags,
		PolicyActions: []string{
			client.ActionList,
			client.ActionRead,
			client.ActionWrite,
			client.ActionDelete,
			client.ActionAdmin,
			client.ActionAll,
		},
		NetworkScopes: []string{
			client.NetworkScopePrivateOnly,
			client.NetworkScopeAny,
		},
		AuthTypes: []string{
			client.AuthTypeUniversal,
			client.AuthTypeOIDC,
			client.AuthTypeAdmin,
		},
		ExportFormats: []string{
			"dotenv",
			"json",
			"ini",
			"shell",
		},
		CommandAliases:       commandAliases,
		InternalCobraHelpers: InternalCobraHelperPaths(),
		Commands:             commands,
	}
}

func buildCommandSchema(cmd *cobra.Command, registry *CommandSecurityRegistry) commandSchema {
	path := commandRelativePath(cmd)
	var aliases []string
	if len(cmd.Aliases) > 0 {
		aliases = slices.Clone(cmd.Aliases)
		slices.Sort(aliases)
	}
	schema := commandSchema{
		Path:    path,
		Use:     cmd.Use,
		Short:   cmd.Short,
		Aliases: aliases,
		Flags:   extractFlagSchemas(cmd.NonInheritedFlags()),
	}
	if cmd.Runnable() && !IsInternalCobraHelper(path) {
		security := resolveSchemaSecurityMetadata(cmd, registry)
		schema.Security = &security
	}
	if outputInfo := credentialOutputDescribeInfoForCommand(cmd); outputInfo != nil {
		schema.ProtectedModes = outputInfo.ProtectedModes
		schema.SensitiveModes = outputInfo.SensitiveModes
		schema.TerminalOnlyModes = outputInfo.TerminalOnlyModes
	}
	for _, subcommand := range cmd.Commands() {
		if subcommand.Hidden || subcommand.Name() == "help" {
			continue
		}
		schema.Subcommands = append(schema.Subcommands, buildCommandSchema(subcommand, registry))
	}
	slices.SortFunc(schema.Subcommands, func(left, right commandSchema) int {
		return strings.Compare(left.Path, right.Path)
	})
	return schema
}

func resolveSchemaSecurityMetadata(cmd *cobra.Command, registry *CommandSecurityRegistry) CommandSecurityMetadata {
	if registry == nil {
		return UnknownCommandSecurityMetadata()
	}
	metadata, canonicalPath, ok := registry.Lookup(cmd)
	if !ok {
		return UnknownCommandSecurityMetadata()
	}
	if err := ValidateCommandSecurityMetadata(canonicalPath, metadata, func(flagName string) (string, bool) {
		flag := lookupCommandFlag(cmd, flagName)
		if flag == nil {
			return "", false
		}
		return flag.Value.Type(), true
	}); err != nil {
		return UnknownCommandSecurityMetadata()
	}
	return metadata
}

func extractFlagSchemas(flagSet *pflag.FlagSet) []flagSchema {
	var flags []flagSchema
	flagSet.VisitAll(func(flag *pflag.Flag) {
		if flag.Hidden {
			return
		}
		flags = append(flags, flagSchema{
			Name:      flag.Name,
			Shorthand: flag.Shorthand,
			Type:      flag.Value.Type(),
			Default:   flag.DefValue,
			Usage:     flag.Usage,
		})
	})
	return flags
}
