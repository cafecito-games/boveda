// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func buildDescribeSecurityExampleSchema(root *cobra.Command, registry *CommandSecurityRegistry) describeSchema {
	full := buildDescribeSchema(root, registry)
	selectedPaths := map[string]struct{}{
		"version":             {},
		"describe":            {},
		"auth login":          {},
		"auth whoami":         {},
		"auth profile remove": {},
		"secret list":         {},
		"secret get":          {},
		"secret versions":     {},
		"export":              {},
		"run":                 {},
		"identity provision":  {},
		"admin restore":       {},
		"import infisical":    {},
	}

	var filterCommands func(commands []commandSchema) []commandSchema
	filterCommands = func(commands []commandSchema) []commandSchema {
		filtered := make([]commandSchema, 0, len(commands))
		for _, entry := range commands {
			subcommands := filterCommands(entry.Subcommands)
			_, keepSelf := selectedPaths[entry.Path]
			if keepSelf || len(subcommands) > 0 {
				copied := entry
				copied.Subcommands = subcommands
				filtered = append(filtered, copied)
			}
		}
		return filtered
	}

	full.Commands = filterCommands(full.Commands)
	return full
}

func marshalDescribeJSON(t *testing.T, schema describeSchema) []byte {
	t.Helper()
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)
	require.NoError(t, encoder.Encode(schema))
	return buffer.Bytes()
}

func TestSecurityMetadataCoverageAndFlagValidation(t *testing.T) {
	app := newCLIApp(strings.NewReader(""), io.Discard, io.Discard)
	root := app.newRootCommand()
	root.InitDefaultHelpCmd()
	root.InitDefaultCompletionCmd()

	require.NoError(t, app.securityRegistry.ValidateCommandTree(root))

	// Verify every executable command in the full Cobra tree (including hidden aliases
	// and Cobra built-ins) resolves cleanly without unknown classification.
	var executableCount int
	var walk func(cmd *cobra.Command)
	walk = func(cmd *cobra.Command) {
		for _, subcommand := range cmd.Commands() {
			if subcommand.Runnable() {
				executableCount++
				resolved, err := app.securityRegistry.Resolve(subcommand)
				require.NoError(t, err, "resolve command %q", subcommand.CommandPath())
				assert.False(t, resolved.Unknown, "command %q should not be unknown", subcommand.CommandPath())
			}
			walk(subcommand)
		}
	}
	walk(root)
	assert.GreaterOrEqual(t, executableCount, 60)

	// Built-in Cobra helpers are explicitly documented with no application effects.
	for _, helperPath := range InternalCobraHelperPaths() {
		resolved, err := app.securityRegistry.ResolveWithFlags(helperPath, nil)
		require.NoError(t, err, "helper %q", helperPath)
		assert.True(t, resolved.InternalCobraHelper)
		assert.False(t, resolved.Unknown)
		assert.Equal(t, SecurityRiskLow, resolved.Risk)
		assert.False(t, resolved.MutatesState)
		assert.False(t, resolved.EmitsCredentials)
		assert.False(t, resolved.RequiresAdmin)
		assert.Empty(t, resolved.Effects)
	}
}

func TestDescribeSchemaGoldenAndGeneratedExamples(t *testing.T) {
	// Ensure default build metadata is deterministic regardless of ldflags.
	origVersion, origCommit, origDate := version, commit, date
	version, commit, date = "dev", "none", "unknown"
	t.Cleanup(func() {
		version, commit, date = origVersion, origCommit, origDate
	})

	app := newCLIApp(strings.NewReader(""), io.Discard, io.Discard)
	root := app.newRootCommand()

	fullSchema := buildDescribeSchema(root, app.securityRegistry)
	fullJSON := marshalDescribeJSON(t, fullSchema)
	decodedFull, err := DecodeAndValidateDescribeSchema(fullJSON)
	require.NoError(t, err)
	assert.Equal(t, SecuritySchemaVersion, decodedFull.SecuritySchemaVersion)

	exampleSchema := buildDescribeSecurityExampleSchema(root, app.securityRegistry)
	exampleJSON := marshalDescribeJSON(t, exampleSchema)
	decodedExample, err := DecodeAndValidateDescribeSchema(exampleJSON)
	require.NoError(t, err)
	assert.Equal(t, SecuritySchemaVersion, decodedExample.SecuritySchemaVersion)

	goldenPath := filepath.Join("testdata", "describe.golden.json")
	examplePath := filepath.Join("..", "..", "..", "docs", "examples", "describe-security-example.json")

	if os.Getenv("UPDATE_GOLDEN") == "1" {
		require.NoError(t, os.MkdirAll(filepath.Dir(goldenPath), 0o755))
		require.NoError(t, os.WriteFile(goldenPath, fullJSON, 0o644))
		require.NoError(t, os.MkdirAll(filepath.Dir(examplePath), 0o755))
		require.NoError(t, os.WriteFile(examplePath, exampleJSON, 0o644))
	}

	committedGolden, err := os.ReadFile(goldenPath)
	require.NoError(t, err, "missing golden schema %s (regenerate with UPDATE_GOLDEN=1 go test -run TestDescribeSchemaGoldenAndGeneratedExamples ./server/cmd/boveda)", goldenPath)
	assert.JSONEq(t, string(committedGolden), string(fullJSON), "describe.golden.json drifted from CLI schema")
	assert.True(t, bytes.Equal(committedGolden, fullJSON), "describe.golden.json byte formatting drifted from CLI schema")

	committedExample, err := os.ReadFile(examplePath)
	require.NoError(t, err, "missing example schema %s (regenerate with UPDATE_GOLDEN=1 go test -run TestDescribeSchemaGoldenAndGeneratedExamples ./server/cmd/boveda)", examplePath)
	assert.JSONEq(t, string(committedExample), string(exampleJSON), "docs/examples/describe-security-example.json drifted from CLI schema")
	assert.True(t, bytes.Equal(committedExample, exampleJSON), "docs/examples/describe-security-example.json byte formatting drifted from CLI schema")
}

func TestDescribeBackwardCompatibilityForOldClients(t *testing.T) {
	// Legacy schema struct from before issue #85.
	type legacyFlagSchema struct {
		Name      string `json:"name"`
		Shorthand string `json:"shorthand,omitempty"`
		Type      string `json:"type"`
		Default   string `json:"default,omitempty"`
		Usage     string `json:"usage"`
	}
	type legacyCommandSchema struct {
		Path        string                `json:"path"`
		Use         string                `json:"use"`
		Short       string                `json:"short"`
		Flags       []legacyFlagSchema    `json:"flags,omitempty"`
		Subcommands []legacyCommandSchema `json:"subcommands,omitempty"`
	}
	type legacyDescribeSchema struct {
		Name            string                `json:"name"`
		Version         string                `json:"version"`
		Commit          string                `json:"commit"`
		Date            string                `json:"date"`
		ExitCodes       map[string]int        `json:"exit_codes"`
		EnvironmentVars []string              `json:"environment_vars"`
		GlobalFlags     []legacyFlagSchema    `json:"global_flags"`
		PolicyActions   []string              `json:"policy_actions"`
		NetworkScopes   []string              `json:"network_scopes"`
		AuthTypes       []string              `json:"auth_types"`
		ExportFormats   []string              `json:"export_formats"`
		Commands        []legacyCommandSchema `json:"commands"`
	}

	var stdout, stderr bytes.Buffer
	code := runCLI(context.Background(), []string{"describe", "--json"}, strings.NewReader(""), &stdout, &stderr)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr.String())
	assert.Empty(t, stderr.String())

	var legacy legacyDescribeSchema
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &legacy))
	assert.Equal(t, "boveda", legacy.Name)
	assert.Equal(t, exitCodeOK, legacy.ExitCodes["ok"])
	assert.Equal(t, exitCodeUsage, legacy.ExitCodes["usage_error"])
	assert.Equal(t, exitCodeAuth, legacy.ExitCodes["unauthorized"])
	assert.Equal(t, exitCodeNotFound, legacy.ExitCodes["not_found"])
	assert.Contains(t, legacy.ExportFormats, "dotenv")
	assert.Contains(t, legacy.PolicyActions, "read")
	assert.GreaterOrEqual(t, len(legacy.Commands), 10)
}

func TestDescribeOfflineDeterministicAndSecretFree(t *testing.T) {
	configDir := filepath.Join(t.TempDir(), "isolated-config")
	t.Setenv("XDG_CONFIG_HOME", configDir)

	runWithSecrets := func(suffix string, extraArgs ...string) string {
		sentinels := map[string]string{
			envBovedaURL:                 "https://127.0.0.1:1/unreachable-" + suffix,
			envBovedaToken:               "bvd_tok_sentinel_secret_" + suffix,
			envBovedaTokenFile:           "/nonexistent/token-" + suffix,
			envBovedaProfile:             "nonexistent-profile-" + suffix,
			envBovedaClientID:            "cid_sentinel_" + suffix,
			envBovedaClientSecret:        "csec_sentinel_" + suffix,
			envBovedaIdentityID:          "id_sentinel_" + suffix,
			envBovedaOIDCAudience:        "https://aud.invalid/" + suffix,
			envBovedaOIDCJWT:             "jwt.sentinel." + suffix,
			envBovedaKEK:                 "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			envBootstrapAdminToken:       "bvd_adm_sentinel_" + suffix,
			envBovedaVaultBackend:        "keyring",
			envBovedaVaultPassphrase:     "passphrase_sentinel_" + suffix,
			envBovedaVaultPassphraseFile: "/nonexistent/pass-" + suffix,
			envBovedaVaultKeyFile:        "/nonexistent/key-" + suffix,
			"INFISICAL_TOKEN":            "infisical_tok_sentinel_" + suffix,
			"INFISICAL_CLIENT_SECRET":    "infisical_sec_sentinel_" + suffix,
		}
		for key, value := range sentinels {
			t.Setenv(key, value)
		}

		args := append([]string{"describe", "--json"}, extraArgs...)
		var stdout, stderr bytes.Buffer
		code := runCLI(context.Background(), args, strings.NewReader(""), &stdout, &stderr)
		require.Equal(t, exitCodeOK, code, "stderr=%s", stderr.String())
		assert.Empty(t, stderr.String())

		output := stdout.String()
		for key, sentinel := range sentinels {
			if key == envBovedaVaultBackend {
				continue
			}
			assert.NotContains(t, output, sentinel, "describe output leaked %s", key)
		}
		return output
	}

	first := runWithSecrets("alpha")
	second := runWithSecrets("beta", "--url", "https://flag-sentinel.invalid", "--token", "bvd_flag_token_sentinel")

	assert.Equal(t, first, second, "describe --json must be byte-for-byte deterministic across different env/flag values")
	assert.NotContains(t, second, "flag-sentinel.invalid")
	assert.NotContains(t, second, "bvd_flag_token_sentinel")

	// Must not create config directory or files on disk.
	_, statErr := os.Stat(configDir)
	assert.True(t, os.IsNotExist(statErr), "describe must not write configuration files")
}

func resolveCLIInvocation(t *testing.T, args []string) (ResolvedCommandSecurity, error) {
	t.Helper()
	app := newCLIApp(strings.NewReader(""), io.Discard, io.Discard)
	root := app.newRootCommand()
	root.InitDefaultHelpCmd()
	root.InitDefaultCompletionCmd()

	targetCmd, _, err := root.Find(args)
	require.NoError(t, err, "find command for args %v", args)

	// Parse flags via Cobra's ParseFlags without executing RunE.
	flagArgs := extractFlagArgsForCommand(root, targetCmd, args)
	require.NoError(t, targetCmd.ParseFlags(flagArgs), "parse flags %v for %q", flagArgs, targetCmd.CommandPath())

	return app.securityRegistry.Resolve(targetCmd)
}

func extractFlagArgsForCommand(root, target *cobra.Command, rawArgs []string) []string {
	// Collect flag arguments regardless of whether persistent flags appear before
	// or after the subcommand path tokens.
	pathTokens := strings.Fields(commandRelativePath(target))
	var parsed []string
	tokenIdx := 0
	for index := 0; index < len(rawArgs); index++ {
		arg := rawArgs[index]
		if arg == "--" {
			break
		}
		if strings.HasPrefix(arg, "-") {
			parsed = append(parsed, arg)
			// If this flag takes a separate value argument (not --flag=val and not bool), include next arg.
			if !strings.Contains(arg, "=") {
				name := strings.TrimLeft(arg, "-")
				flag := lookupCommandFlag(target, name)
				if flag == nil {
					flag = root.PersistentFlags().Lookup(name)
				}
				if flag == nil && len(name) == 1 {
					flag = target.Flags().ShorthandLookup(name)
					if flag == nil {
						flag = target.InheritedFlags().ShorthandLookup(name)
					}
				}
				if flag != nil && flag.Value.Type() != "bool" && index+1 < len(rawArgs) {
					index++
					parsed = append(parsed, rawArgs[index])
				}
			}
			continue
		}
		if tokenIdx < len(pathTokens) {
			tokenIdx++
			continue
		}
		// Remaining positional argument.
		parsed = append(parsed, arg)
	}
	return parsed
}

func TestSecurityMetadataResolverModes(t *testing.T) {
	cases := []struct {
		name              string
		args              []string
		wantCanonicalPath string
		wantRisk          SecurityRisk
		wantMutates       bool
		wantEmits         bool
		wantAdmin         bool
		wantSecureOutput  bool
		wantEffects       []SecurityEffect
		wantErrContains   string
	}{
		// secret list vs --reveal
		{
			name:              "secret list metadata only",
			args:              []string{"secret", "list", "--project", "app", "--env", "prod"},
			wantCanonicalPath: "secret list",
			wantRisk:          SecurityRiskLow,
			wantMutates:       false,
			wantEmits:         false,
			wantAdmin:         false,
			wantSecureOutput:  false,
			wantEffects:       []SecurityEffect{EffectMetadataRead},
		},
		{
			name:              "secret list reveal",
			args:              []string{"secret", "list", "--project", "app", "--env", "prod", "--reveal"},
			wantCanonicalPath: "secret list",
			wantRisk:          SecurityRiskHigh,
			wantMutates:       false,
			wantEmits:         true,
			wantAdmin:         false,
			wantSecureOutput:  false,
			wantEffects:       []SecurityEffect{EffectCredentialAccess, EffectMetadataRead},
		},
		// secret get: console vs --raw vs --out-file vs empty --out-file vs conflict
		{
			name:              "secret get console default",
			args:              []string{"secret", "get", "API_KEY"},
			wantCanonicalPath: "secret get",
			wantRisk:          SecurityRiskHigh,
			wantMutates:       false,
			wantEmits:         true,
			wantAdmin:         false,
			wantSecureOutput:  true,
			wantEffects:       []SecurityEffect{EffectCredentialAccess},
		},
		{
			name:              "secret get raw stdout",
			args:              []string{"secret", "get", "API_KEY", "--raw"},
			wantCanonicalPath: "secret get",
			wantRisk:          SecurityRiskHigh,
			wantMutates:       false,
			wantEmits:         true,
			wantAdmin:         false,
			wantSecureOutput:  true,
			wantEffects:       []SecurityEffect{EffectCredentialAccess},
		},
		{
			name:              "secret get protected out-file",
			args:              []string{"secret", "get", "API_KEY", "--out-file", "/tmp/secret.bin"},
			wantCanonicalPath: "secret get",
			wantRisk:          SecurityRiskMedium,
			wantMutates:       true,
			wantEmits:         false,
			wantAdmin:         false,
			wantSecureOutput:  true,
			wantEffects:       []SecurityEffect{EffectCredentialAccess, EffectLocalWrite},
		},
		{
			name:              "secret get blank out-file fails closed to console exposure",
			args:              []string{"secret", "get", "API_KEY", "--out-file", "   "},
			wantCanonicalPath: "secret get",
			wantRisk:          SecurityRiskHigh,
			wantMutates:       false,
			wantEmits:         true,
			wantAdmin:         false,
			wantSecureOutput:  true,
			wantEffects:       []SecurityEffect{EffectCredentialAccess},
		},
		{
			name:            "secret get conflicting raw and out-file rejected",
			args:            []string{"secret", "get", "API_KEY", "--raw", "--out-file", "/tmp/secret.bin"},
			wantErrContains: "cannot combine --raw with --out-file",
		},
		// export: stdout default vs --out-file vs --stdout override
		{
			name:              "export default stdout",
			args:              []string{"export", "--project", "app", "--env", "prod"},
			wantCanonicalPath: "export",
			wantRisk:          SecurityRiskHigh,
			wantMutates:       false,
			wantEmits:         true,
			wantAdmin:         false,
			wantSecureOutput:  true,
			wantEffects:       []SecurityEffect{EffectCredentialAccess},
		},
		{
			name:              "export protected out-file",
			args:              []string{"export", "--project", "app", "--env", "prod", "--out-file", "/tmp/app.env"},
			wantCanonicalPath: "export",
			wantRisk:          SecurityRiskMedium,
			wantMutates:       true,
			wantEmits:         false,
			wantAdmin:         false,
			wantSecureOutput:  true,
			wantEffects:       []SecurityEffect{EffectCredentialAccess, EffectLocalWrite},
		},
		{
			name:              "export stdout override beats out-file",
			args:              []string{"export", "--project", "app", "--env", "prod", "--out-file", "/tmp/app.env", "--stdout"},
			wantCanonicalPath: "export",
			wantRisk:          SecurityRiskHigh,
			wantMutates:       false,
			wantEmits:         true,
			wantAdmin:         false,
			wantSecureOutput:  true,
			wantEffects:       []SecurityEffect{EffectCredentialAccess},
		},
		// secret versions: metadata vs --reveal vs --include-values alias
		{
			name:              "secret versions metadata only",
			args:              []string{"secret", "versions", "API_KEY"},
			wantCanonicalPath: "secret versions",
			wantRisk:          SecurityRiskLow,
			wantMutates:       false,
			wantEmits:         false,
			wantAdmin:         false,
			wantSecureOutput:  false,
			wantEffects:       []SecurityEffect{EffectMetadataRead},
		},
		{
			name:              "secret versions reveal",
			args:              []string{"secret", "versions", "API_KEY", "--reveal"},
			wantCanonicalPath: "secret versions",
			wantRisk:          SecurityRiskHigh,
			wantMutates:       false,
			wantEmits:         true,
			wantAdmin:         false,
			wantSecureOutput:  false,
			wantEffects:       []SecurityEffect{EffectCredentialAccess, EffectMetadataRead},
		},
		{
			name:              "secret versions include-values alias",
			args:              []string{"secret", "versions", "API_KEY", "--include-values"},
			wantCanonicalPath: "secret versions",
			wantRisk:          SecurityRiskHigh,
			wantMutates:       false,
			wantEmits:         true,
			wantAdmin:         false,
			wantSecureOutput:  false,
			wantEffects:       []SecurityEffect{EffectCredentialAccess, EffectMetadataRead},
		},
		// auth login protected modes, sensitive modes, and conflicts
		{
			name:              "auth login universal default worst-case",
			args:              []string{"auth", "login", "--universal"},
			wantCanonicalPath: "auth login",
			wantRisk:          SecurityRiskHigh,
			wantMutates:       true,
			wantEmits:         true,
			wantAdmin:         false,
			wantSecureOutput:  true,
			wantEffects:       []SecurityEffect{EffectCredentialAccess, EffectLocalWrite},
		},
		{
			name:              "auth login universal out-file protected mode",
			args:              []string{"auth", "login", "--universal", "--out-file", "/tmp/private/token"},
			wantCanonicalPath: "auth login",
			wantRisk:          SecurityRiskMedium,
			wantMutates:       true,
			wantEmits:         false,
			wantAdmin:         false,
			wantSecureOutput:  true,
			wantEffects:       []SecurityEffect{EffectCredentialAccess, EffectLocalWrite},
		},
		{
			name:              "auth login universal save-profile protected mode",
			args:              []string{"auth", "login", "--universal", "--save-profile", "dev-session"},
			wantCanonicalPath: "auth login",
			wantRisk:          SecurityRiskMedium,
			wantMutates:       true,
			wantEmits:         false,
			wantAdmin:         false,
			wantSecureOutput:  true,
			wantEffects:       []SecurityEffect{EffectCredentialAccess, EffectLocalWrite},
		},
		{
			name:              "auth login universal explicit stdout mode",
			args:              []string{"auth", "login", "--universal", "--stdout"},
			wantCanonicalPath: "auth login",
			wantRisk:          SecurityRiskHigh,
			wantMutates:       false,
			wantEmits:         true,
			wantAdmin:         false,
			wantSecureOutput:  true,
			wantEffects:       []SecurityEffect{EffectCredentialAccess},
		},
		{
			name:            "auth login conflicting universal and oidc rejected",
			args:            []string{"auth", "login", "--universal", "--oidc"},
			wantErrContains: "cannot specify both --universal and --oidc",
		},
		{
			name:            "auth login conflicting out-file and stdout rejected",
			args:            []string{"auth", "login", "--universal", "--out-file", "/tmp/private/token", "--stdout"},
			wantErrContains: "conflicting output destinations",
		},
		{
			name:            "auth login conflicting raw and json rejected",
			args:            []string{"auth", "login", "--universal", "--raw", "--json"},
			wantErrContains: "--raw and --json cannot be combined",
		},
		// identity provision protected modes, QR mode, and conflicts (both flag positions)
		{
			name:              "identity provision out-file protected mode",
			args:              []string{"identity", "provision", "iphone", "--out-file", "/tmp/private/enroll.json"},
			wantCanonicalPath: "identity provision",
			wantRisk:          SecurityRiskHigh,
			wantMutates:       true,
			wantEmits:         false,
			wantAdmin:         true,
			wantSecureOutput:  true,
			wantEffects:       []SecurityEffect{EffectAccessChange, EffectCredentialAccess, EffectLocalWrite, EffectRemoteWrite},
		},
		{
			name:              "identity provision save-profile protected mode",
			args:              []string{"identity", "provision", "iphone", "--save-profile", "iphone-prof"},
			wantCanonicalPath: "identity provision",
			wantRisk:          SecurityRiskHigh,
			wantMutates:       true,
			wantEmits:         false,
			wantAdmin:         true,
			wantSecureOutput:  true,
			wantEffects:       []SecurityEffect{EffectAccessChange, EffectCredentialAccess, EffectLocalWrite, EffectRemoteWrite},
		},
		{
			name:              "identity provision QR mode",
			args:              []string{"identity", "provision", "iphone", "--qr"},
			wantCanonicalPath: "identity provision",
			wantRisk:          SecurityRiskHigh,
			wantMutates:       true,
			wantEmits:         true,
			wantAdmin:         true,
			wantSecureOutput:  true,
			wantEffects:       []SecurityEffect{EffectAccessChange, EffectCredentialAccess, EffectRemoteWrite},
		},
		{
			name:            "identity provision QR conflicts with trailing inherited json flag",
			args:            []string{"identity", "provision", "iphone", "--qr", "--json"},
			wantErrContains: "--qr and --json cannot be combined",
		},
		{
			name:            "identity provision QR conflicts with leading inherited json flag",
			args:            []string{"--json", "identity", "provision", "iphone", "--qr"},
			wantErrContains: "--qr and --json cannot be combined",
		},
		{
			name:            "identity provision conflicting out-file and save-profile rejected",
			args:            []string{"identity", "provision", "iphone", "--out-file", "/tmp/private/enroll.json", "--save-profile", "p"},
			wantErrContains: "conflicting output destinations",
		},
		// identity secret create protected modes and sensitive stdout
		{
			name:              "identity secret create out-file protected mode",
			args:              []string{"identity", "secret", "create", "svc", "--out-file", "/tmp/private/mint.json"},
			wantCanonicalPath: "identity secret create",
			wantRisk:          SecurityRiskHigh,
			wantMutates:       true,
			wantEmits:         false,
			wantAdmin:         true,
			wantSecureOutput:  true,
			wantEffects:       []SecurityEffect{EffectAccessChange, EffectCredentialAccess, EffectLocalWrite, EffectRemoteWrite},
		},
		{
			name:              "identity secret create save-profile protected mode",
			args:              []string{"identity", "secret", "create", "svc", "--save-profile", "svc-prof"},
			wantCanonicalPath: "identity secret create",
			wantRisk:          SecurityRiskHigh,
			wantMutates:       true,
			wantEmits:         false,
			wantAdmin:         true,
			wantSecureOutput:  true,
			wantEffects:       []SecurityEffect{EffectAccessChange, EffectCredentialAccess, EffectLocalWrite, EffectRemoteWrite},
		},
		{
			name:              "identity secret create explicit stdout mode",
			args:              []string{"identity", "secret", "create", "svc", "--stdout"},
			wantCanonicalPath: "identity secret create",
			wantRisk:          SecurityRiskHigh,
			wantMutates:       true,
			wantEmits:         true,
			wantAdmin:         true,
			wantSecureOutput:  true,
			wantEffects:       []SecurityEffect{EffectAccessChange, EffectCredentialAccess, EffectRemoteWrite},
		},
		{
			name:            "identity secret create conflicting out-file and stdout rejected",
			args:            []string{"identity", "secret", "create", "svc", "--out-file", "/tmp/private/mint.json", "--stdout"},
			wantErrContains: "conflicting output destinations",
		},
		// admin restore, backup, rekey
		{
			name:              "admin restore",
			args:              []string{"admin", "restore", "--from-file", "/tmp/backup.bvd"},
			wantCanonicalPath: "admin restore",
			wantRisk:          SecurityRiskHigh,
			wantMutates:       true,
			wantEmits:         false,
			wantAdmin:         true,
			wantSecureOutput:  false,
			wantEffects:       []SecurityEffect{EffectAccessChange, EffectCredentialAccess, EffectDestructive, EffectRemoteWrite},
		},
		{
			name:              "admin backup",
			args:              []string{"admin", "backup", "--out-file", "/tmp/backup.bvd"},
			wantCanonicalPath: "admin backup",
			wantRisk:          SecurityRiskMedium,
			wantMutates:       true,
			wantEmits:         false,
			wantAdmin:         true,
			wantSecureOutput:  true,
			wantEffects:       []SecurityEffect{EffectCredentialAccess, EffectLocalWrite},
		},
		{
			name:              "admin rekey generate emits KEK",
			args:              []string{"admin", "rekey", "--generate"},
			wantCanonicalPath: "admin rekey",
			wantRisk:          SecurityRiskHigh,
			wantMutates:       true,
			wantEmits:         true,
			wantAdmin:         true,
			wantSecureOutput:  false,
			wantEffects:       []SecurityEffect{EffectCredentialAccess, EffectDestructive, EffectRemoteWrite},
		},
		{
			name:              "admin rekey from file does not emit KEK",
			args:              []string{"admin", "rekey", "--new-kek-file", "/tmp/new.kek"},
			wantCanonicalPath: "admin rekey",
			wantRisk:          SecurityRiskHigh,
			wantMutates:       true,
			wantEmits:         false,
			wantAdmin:         true,
			wantSecureOutput:  false,
			wantEffects:       []SecurityEffect{EffectCredentialAccess, EffectDestructive, EffectRemoteWrite},
		},
		{
			name:            "admin rekey conflicting KEK sources rejected",
			args:            []string{"admin", "rekey", "--generate", "--new-kek-file", "/tmp/new.kek"},
			wantErrContains: "cannot combine --new-kek-file with --generate",
		},
		// run
		{
			name:              "run child process injection",
			args:              []string{"run", "--project", "app", "--env", "prod", "--", "env"},
			wantCanonicalPath: "run",
			wantRisk:          SecurityRiskHigh,
			wantMutates:       false,
			wantEmits:         true,
			wantAdmin:         false,
			wantSecureOutput:  false,
			wantEffects:       []SecurityEffect{EffectChildExecution, EffectCredentialAccess},
		},
		// dry-run variants
		{
			name:              "import infisical live write",
			args:              []string{"import", "infisical", "--source-project", "src", "--target-project", "dst", "--env", "prod"},
			wantCanonicalPath: "import infisical",
			wantRisk:          SecurityRiskMedium,
			wantMutates:       true,
			wantEmits:         false,
			wantAdmin:         true,
			wantSecureOutput:  false,
			wantEffects:       []SecurityEffect{EffectCredentialAccess, EffectRemoteWrite},
		},
		{
			name:              "import infisical dry-run",
			args:              []string{"import", "infisical", "--source-project", "src", "--target-project", "dst", "--env", "prod", "--dry-run"},
			wantCanonicalPath: "import infisical",
			wantRisk:          SecurityRiskMedium,
			wantMutates:       false,
			wantEmits:         false,
			wantAdmin:         false,
			wantSecureOutput:  false,
			wantEffects:       []SecurityEffect{EffectCredentialAccess},
		},
		{
			name:              "identity policy check dry-run",
			args:              []string{"identity", "policy", "check", "bot"},
			wantCanonicalPath: "identity policy check",
			wantRisk:          SecurityRiskLow,
			wantMutates:       false,
			wantEmits:         false,
			wantAdmin:         true,
			wantSecureOutput:  false,
			wantEffects:       []SecurityEffect{EffectMetadataRead},
		},
		// agent daemon vs --once
		{
			name:              "agent daemon mode",
			args:              []string{"agent", "--config", "/etc/boveda/agent.yaml"},
			wantCanonicalPath: "agent",
			wantRisk:          SecurityRiskHigh,
			wantMutates:       true,
			wantEmits:         false,
			wantAdmin:         false,
			wantSecureOutput:  true,
			wantEffects:       []SecurityEffect{EffectCredentialAccess, EffectLocalWrite, EffectServiceControl},
		},
		{
			name:              "agent once mode",
			args:              []string{"agent", "--config", "/etc/boveda/agent.yaml", "--once"},
			wantCanonicalPath: "agent",
			wantRisk:          SecurityRiskMedium,
			wantMutates:       true,
			wantEmits:         false,
			wantAdmin:         false,
			wantSecureOutput:  true,
			wantEffects:       []SecurityEffect{EffectCredentialAccess, EffectLocalWrite},
		},
		// aliases canonicalize with no lower risk
		{
			name:              "whoami hidden top-level alias canonicalizes to auth whoami",
			args:              []string{"whoami"},
			wantCanonicalPath: "auth whoami",
			wantRisk:          SecurityRiskLow,
			wantMutates:       false,
			wantEmits:         false,
			wantAdmin:         false,
			wantSecureOutput:  false,
			wantEffects:       []SecurityEffect{EffectMetadataRead},
		},
		{
			name:              "auth profile rm alias canonicalizes to auth profile remove",
			args:              []string{"auth", "profile", "rm", "dev"},
			wantCanonicalPath: "auth profile remove",
			wantRisk:          SecurityRiskHigh,
			wantMutates:       true,
			wantEmits:         false,
			wantAdmin:         false,
			wantSecureOutput:  false,
			wantEffects:       []SecurityEffect{EffectDestructive, EffectLocalWrite},
		},
		{
			name:              "auth profile delete alias canonicalizes to auth profile remove",
			args:              []string{"auth", "profile", "delete", "dev"},
			wantCanonicalPath: "auth profile remove",
			wantRisk:          SecurityRiskHigh,
			wantMutates:       true,
			wantEmits:         false,
			wantAdmin:         false,
			wantSecureOutput:  false,
			wantEffects:       []SecurityEffect{EffectDestructive, EffectLocalWrite},
		},
		// executable parent command
		{
			name:              "auth vault executable parent command",
			args:              []string{"auth", "vault"},
			wantCanonicalPath: "auth vault",
			wantRisk:          SecurityRiskLow,
			wantMutates:       false,
			wantEmits:         false,
			wantAdmin:         false,
			wantSecureOutput:  false,
			wantEffects:       []SecurityEffect{EffectMetadataRead},
		},
		// secret set conflicts (including empty and whitespace-only --value)
		{
			name:            "secret set conflicting stdin and from-file rejected",
			args:            []string{"secret", "set", "KEY", "--stdin", "--from-file", "/tmp/val"},
			wantErrContains: "cannot combine --from-file with --stdin",
		},
		{
			name:            "secret set conflicting stdin and empty value rejected",
			args:            []string{"secret", "set", "KEY", "--stdin", "--value="},
			wantErrContains: "cannot combine --stdin with --value",
		},
		{
			name:            "secret set conflicting stdin and whitespace value rejected",
			args:            []string{"secret", "set", "KEY", "--stdin", "--value", "   "},
			wantErrContains: "cannot combine --stdin with --value",
		},
		{
			name:            "secret set conflicting from-file and empty value rejected",
			args:            []string{"secret", "set", "KEY", "--from-file", "/tmp/val", "--value="},
			wantErrContains: "cannot combine --from-file with --value",
		},
		{
			name:            "auth profile set conflicting empty token and client-id rejected",
			args:            []string{"auth", "profile", "set", "dev", "--token=", "--client-id", "cid"},
			wantErrContains: "conflicting authentication flags: --token cannot be combined with --client-id",
		},
		// identity oidc test: synthetic claims vs raw --jwt token handling
		{
			name:              "identity oidc test synthetic claims metadata only",
			args:              []string{"identity", "oidc", "test", "ci-bot", "--repo", "org/repo"},
			wantCanonicalPath: "identity oidc test",
			wantRisk:          SecurityRiskLow,
			wantMutates:       false,
			wantEmits:         false,
			wantAdmin:         true,
			wantSecureOutput:  false,
			wantEffects:       []SecurityEffect{EffectMetadataRead},
		},
		{
			name:              "identity oidc test with raw jwt includes credential access",
			args:              []string{"identity", "oidc", "test", "ci-bot", "--jwt", "eyJhbGciOiJSUzI1NiJ9.payload.sig"},
			wantCanonicalPath: "identity oidc test",
			wantRisk:          SecurityRiskMedium,
			wantMutates:       false,
			wantEmits:         false,
			wantAdmin:         true,
			wantSecureOutput:  false,
			wantEffects:       []SecurityEffect{EffectCredentialAccess, EffectMetadataRead},
		},
		{
			name:              "identity oidc test with blank jwt stays metadata only",
			args:              []string{"identity", "oidc", "test", "ci-bot", "--jwt", "   "},
			wantCanonicalPath: "identity oidc test",
			wantRisk:          SecurityRiskLow,
			wantMutates:       false,
			wantEmits:         false,
			wantAdmin:         true,
			wantSecureOutput:  false,
			wantEffects:       []SecurityEffect{EffectMetadataRead},
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			resolved, err := resolveCLIInvocation(t, testCase.args)
			if testCase.wantErrContains != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), testCase.wantErrContains)
				assert.True(t, resolved.Unknown, "conflicting or invalid invocation must fail closed to unknown")
				assert.Equal(t, SecurityRiskHigh, resolved.Risk)
				assert.Equal(t, []SecurityEffect{EffectUnknown}, resolved.Effects)
				return
			}

			require.NoError(t, err)
			assert.False(t, resolved.Unknown)
			assert.Equal(t, testCase.wantCanonicalPath, resolved.CanonicalPath)
			assert.Equal(t, testCase.wantRisk, resolved.Risk)
			assert.Equal(t, testCase.wantMutates, resolved.MutatesState)
			assert.Equal(t, testCase.wantEmits, resolved.EmitsCredentials)
			assert.Equal(t, testCase.wantAdmin, resolved.RequiresAdmin)
			assert.Equal(t, testCase.wantSecureOutput, resolved.SupportsSecureOutput)
			wantEffects := slices.Clone(testCase.wantEffects)
			slices.Sort(wantEffects)
			assert.Equal(t, wantEffects, resolved.Effects)
		})
	}
}

func TestSecurityMetadataFailClosedSyntheticAndInvalidCases(t *testing.T) {
	t.Run("unannotated synthetic executable command fails coverage and resolves fail-closed", func(t *testing.T) {
		app := newCLIApp(strings.NewReader(""), io.Discard, io.Discard)
		root := app.newRootCommand()

		synthetic := &cobra.Command{
			Use:   "synthetic-danger",
			Short: "Unannotated synthetic executable leaf",
			RunE: func(_ *cobra.Command, _ []string) error {
				return nil
			},
		}
		root.AddCommand(synthetic)
		app.securityRegistry.Index(root)

		err := app.securityRegistry.ValidateCommandTree(root)
		require.Error(t, err)
		assert.Contains(t, err.Error(), `unclassified executable command "synthetic-danger"`)

		resolved, resolveErr := app.securityRegistry.Resolve(synthetic)
		require.Error(t, resolveErr)
		assert.True(t, resolved.Unknown)
		assert.Equal(t, SecurityRiskHigh, resolved.Risk)
		assert.True(t, resolved.MutatesState)
		assert.True(t, resolved.EmitsCredentials)
		assert.True(t, resolved.RequiresAdmin)
		assert.Equal(t, []SecurityEffect{EffectUnknown}, resolved.Effects)

		schema := buildDescribeSchema(root, app.securityRegistry)
		found, ok := findSchemaCommand(schema.Commands, "synthetic-danger")
		require.True(t, ok)
		require.NotNil(t, found.Security)
		assert.True(t, found.Security.Unknown)
		assert.Equal(t, SecurityRiskHigh, found.Security.Risk)
		assert.Equal(t, []SecurityEffect{EffectUnknown}, found.Security.Effects)

		// Safe consumer rejects the schema containing an unknown command.
		require.Error(t, ValidateDescribeSchema(schema))
	})

	t.Run("invalid effect fails coverage and resolves fail-closed", func(t *testing.T) {
		app := newCLIApp(strings.NewReader(""), io.Discard, io.Discard)
		root := app.newRootCommand()

		badEffectCmd := &cobra.Command{
			Use:   "bad-effect",
			Short: "Command with an invalid security effect",
			RunE: func(_ *cobra.Command, _ []string) error {
				return nil
			},
		}
		app.annotateCommandSecurity(badEffectCmd, CommandSecurityMetadata{
			Risk:    SecurityRiskLow,
			Effects: []SecurityEffect{"nonexistent_effect"},
		})
		root.AddCommand(badEffectCmd)
		app.securityRegistry.Index(root)

		err := app.securityRegistry.ValidateCommandTree(root)
		require.Error(t, err)
		assert.Contains(t, err.Error(), `invalid security effect "nonexistent_effect"`)

		resolved, resolveErr := app.securityRegistry.Resolve(badEffectCmd)
		require.Error(t, resolveErr)
		assert.True(t, resolved.Unknown)
		assert.Equal(t, SecurityRiskHigh, resolved.Risk)
		assert.Equal(t, []SecurityEffect{EffectUnknown}, resolved.Effects)

		schema := buildDescribeSchema(root, app.securityRegistry)
		found, ok := findSchemaCommand(schema.Commands, "bad-effect")
		require.True(t, ok)
		require.NotNil(t, found.Security)
		assert.True(t, found.Security.Unknown)
		assert.Equal(t, []SecurityEffect{EffectUnknown}, found.Security.Effects)
	})

	t.Run("unregistered flag predicate fails validation and resolution", func(t *testing.T) {
		app := newCLIApp(strings.NewReader(""), io.Discard, io.Discard)
		root := app.newRootCommand()

		badPredicateCmd := &cobra.Command{
			Use:   "bad-predicate",
			Short: "Command with an unregistered flag predicate",
			RunE: func(_ *cobra.Command, _ []string) error {
				return nil
			},
		}
		app.annotateCommandSecurity(badPredicateCmd, CommandSecurityMetadata{
			EmitsCredentials: true,
			Risk:             SecurityRiskHigh,
			Effects:          []SecurityEffect{EffectCredentialAccess, EffectMetadataRead},
			Overrides: []SecurityOverride{
				{
					AllOf:   []SecurityFlagPredicate{flagBool("does-not-exist", false)},
					Risk:    SecurityRiskLow,
					Effects: []SecurityEffect{EffectMetadataRead},
				},
			},
		})
		root.AddCommand(badPredicateCmd)
		app.securityRegistry.Index(root)

		err := app.securityRegistry.ValidateCommandTree(root)
		require.Error(t, err)
		assert.Contains(t, err.Error(), `unknown flag "does-not-exist"`)

		resolved, resolveErr := app.securityRegistry.Resolve(badPredicateCmd)
		require.Error(t, resolveErr)
		assert.True(t, resolved.Unknown)
		assert.Equal(t, SecurityRiskHigh, resolved.Risk)
	})

	t.Run("offline consumer rejects unknown schema version, unknown predicate field, and contradictory modes", func(t *testing.T) {
		app := newCLIApp(strings.NewReader(""), io.Discard, io.Discard)
		root := app.newRootCommand()
		schema := buildDescribeSchema(root, app.securityRegistry)

		// Unknown schema version.
		futureSchema := schema
		futureSchema.SecuritySchemaVersion = 99
		resolved, err := ResolveDescribeSchemaCommand(futureSchema, "version", nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unsupported security_schema_version")
		assert.True(t, resolved.Unknown)
		assert.Equal(t, SecurityRiskHigh, resolved.Risk)

		// Unknown predicate JSON field rejected by strict decoder.
		badPredicateJSON := []byte(`{
			"name": "boveda",
			"security_schema_version": 1,
			"commands": [
				{
					"path": "secret list",
					"use": "list",
					"short": "List secrets",
					"flags": [{"name": "reveal", "type": "bool", "default": "false", "usage": "reveal"}],
					"security": {
						"mutates_state": false,
						"emits_credentials": true,
						"requires_admin": false,
						"supports_secure_output": false,
						"risk": "high",
						"effects": ["credential_access", "metadata_read"],
						"overrides": [
							{
								"all_of": [{"flag": "reveal", "equals": "false"}],
								"mutates_state": false,
								"emits_credentials": false,
								"requires_admin": false,
								"supports_secure_output": false,
								"risk": "low",
								"effects": ["metadata_read"]
							}
						]
					}
				}
			]
		}`)
		_, decodeErr := DecodeAndValidateDescribeSchema(badPredicateJSON)
		require.Error(t, decodeErr)
		assert.Contains(t, decodeErr.Error(), "unknown field")

		// Offline consumer resolves aliases and overrides identically to runtime.
		resolvedAlias, err := ResolveDescribeSchemaCommand(schema, "auth profile rm", nil)
		require.NoError(t, err)
		assert.Equal(t, "auth profile remove", resolvedAlias.CanonicalPath)
		assert.Equal(t, SecurityRiskHigh, resolvedAlias.Risk)
		assert.Equal(t, []SecurityEffect{EffectDestructive, EffectLocalWrite}, resolvedAlias.Effects)

		resolvedExportOut, err := ResolveDescribeSchemaCommand(schema, "export", map[string]FlagInputValue{
			"out-file": {Changed: true, Value: "/tmp/out.env"},
		})
		require.NoError(t, err)
		assert.Equal(t, SecurityRiskMedium, resolvedExportOut.Risk)
		assert.False(t, resolvedExportOut.EmitsCredentials)

		resolvedExportStdoutOverride, err := ResolveDescribeSchemaCommand(schema, "export", map[string]FlagInputValue{
			"out-file": {Changed: true, Value: "/tmp/out.env"},
			"stdout":   {Changed: true, Value: "true"},
		})
		require.NoError(t, err)
		assert.Equal(t, SecurityRiskHigh, resolvedExportStdoutOverride.Risk)
		assert.True(t, resolvedExportStdoutOverride.EmitsCredentials)

		// Contradictory mode rejected offline too.
		resolvedConflict, err := ResolveDescribeSchemaCommand(schema, "identity provision", map[string]FlagInputValue{
			"qr":   {Changed: true, Value: "true"},
			"json": {Changed: true, Value: "true"},
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "--qr and --json cannot be combined")
		assert.True(t, resolvedConflict.Unknown)
		assert.Equal(t, SecurityRiskHigh, resolvedConflict.Risk)

		// Offline consumer rejects empty inline --value conflict on secret set.
		resolvedEmptyValueConflict, err := ResolveDescribeSchemaCommand(schema, "secret set", map[string]FlagInputValue{
			"stdin": {Changed: true, Value: "true"},
			"value": {Changed: true, Value: ""},
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "cannot combine --stdin with --value")
		assert.True(t, resolvedEmptyValueConflict.Unknown)
		assert.Equal(t, SecurityRiskHigh, resolvedEmptyValueConflict.Risk)

		// Offline consumer fails closed when a caller supplies any flag absent from the schema.
		resolvedUnknownFlag, err := ResolveDescribeSchemaCommand(schema, "secret list", map[string]FlagInputValue{
			"include-values": {Changed: true, Value: "true"},
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), `unrecognized flag "include-values"`)
		assert.True(t, resolvedUnknownFlag.Unknown)
		assert.Equal(t, SecurityRiskHigh, resolvedUnknownFlag.Risk)

		// Registry ResolveWithFlags also fails closed on an unrecognized changed flag.
		foreignFlags := pflag.NewFlagSet("foreign", pflag.ContinueOnError)
		foreignFlags.Bool("reveal", false, "reveal")
		foreignFlags.Bool("include-values", false, "foreign flag")
		require.NoError(t, foreignFlags.Set("include-values", "true"))
		resolvedForeign, err := app.securityRegistry.ResolveWithFlags("secret list", foreignFlags)
		require.Error(t, err)
		assert.Contains(t, err.Error(), `unrecognized flag "include-values"`)
		assert.True(t, resolvedForeign.Unknown)
		assert.Equal(t, SecurityRiskHigh, resolvedForeign.Risk)

		// Offline consumer rejects changed predicate inside overrides.
		changedInOverride := CommandSecurityMetadata{
			EmitsCredentials: true,
			Risk:             SecurityRiskHigh,
			Effects:          []SecurityEffect{EffectCredentialAccess, EffectMetadataRead},
			Overrides: []SecurityOverride{
				{
					AllOf:   []SecurityFlagPredicate{flagChanged("reveal", false)},
					Risk:    SecurityRiskLow,
					Effects: []SecurityEffect{EffectMetadataRead},
				},
			},
		}
		err = ValidateCommandSecurityMetadata("secret list", changedInOverride, func(flagName string) (string, bool) {
			if flagName == "reveal" {
				return "bool", true
			}
			return "", false
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "changed predicate")
	})
}
