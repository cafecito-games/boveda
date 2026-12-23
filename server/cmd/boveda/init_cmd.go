// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/cafecito-games/boveda/server/internal/crypto"
)

type initResult struct {
	Directory           string `json:"dir"`
	KEKFile             string `json:"kek_file"`
	ConfigFile          string `json:"config_file"`
	KEKID               string `json:"kek_id"`
	Driver              string `json:"driver"`
	PublicURL           string `json:"public_url"`
	BootstrapAdminToken string `json:"bootstrap_admin_token"`
}

func (app *cliApp) newInitCommand() *cobra.Command {
	var (
		directory      string
		publicURL      string
		driver         string
		kekFileFlag    string
		configFileFlag string
		force          bool
	)

	cmd := &cobra.Command{
		Use:   "init",
		Short: "Initialize a Master Key (KEK), bootstrap admin token, and starter boveda.yaml",
		Long:  "Generates a 32-byte hex Master Key (master.kek, mode 0400), a random bootstrap admin token, and a ready-to-run boveda.yaml.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			selectedDriver := strings.ToLower(strings.TrimSpace(driver))
			if selectedDriver != "file" && selectedDriver != "s3" {
				return usageError("invalid --driver %q: must be file or s3", driver)
			}

			absDirectory, err := filepath.Abs(directory)
			if err != nil {
				return runtimeError(fmt.Errorf("resolve init directory: %w", err))
			}

			kekPath := strings.TrimSpace(kekFileFlag)
			if kekPath == "" {
				kekPath = filepath.Join(absDirectory, "master.kek")
			} else if absKEK, absErr := filepath.Abs(kekPath); absErr == nil {
				kekPath = absKEK
			}

			configPath := strings.TrimSpace(configFileFlag)
			if configPath == "" {
				configPath = filepath.Join(absDirectory, "boveda.yaml")
			} else if absCfg, absErr := filepath.Abs(configPath); absErr == nil {
				configPath = absCfg
			}

			if !force {
				for _, targetPath := range []string{kekPath, configPath} {
					if _, statErr := os.Stat(targetPath); statErr == nil {
						return &cliError{
							exitCode: exitCodeFailure,
							message:  fmt.Sprintf("file %q already exists (pass --force to overwrite)", targetPath),
						}
					} else if !errors.Is(statErr, os.ErrNotExist) {
						return runtimeError(fmt.Errorf("check %q: %w", targetPath, statErr))
					}
				}
			}

			masterKeyBytes, err := crypto.GenerateKey()
			if err != nil {
				return runtimeError(err)
			}
			masterKeyHex := hex.EncodeToString(masterKeyBytes) + "\n"

			bootstrapToken, err := crypto.GenerateRandomToken("bvd_adm_", 32)
			if err != nil {
				return runtimeError(err)
			}

			if err := writeFileAtomic(kekPath, []byte(masterKeyHex), 0o400); err != nil {
				return runtimeError(fmt.Errorf("write master key %q: %w", kekPath, err))
			}

			resolvedPublicURL := strings.TrimRight(strings.TrimSpace(publicURL), "/")
			if resolvedPublicURL == "" {
				resolvedPublicURL = "http://127.0.0.1:8443"
			}

			configYAML := renderStarterConfig(selectedDriver, absDirectory, kekPath, resolvedPublicURL)
			if err := writeFileAtomic(configPath, []byte(configYAML), 0o640); err != nil {
				return runtimeError(fmt.Errorf("write config %q: %w", configPath, err))
			}

			result := initResult{
				Directory:           absDirectory,
				KEKFile:             kekPath,
				ConfigFile:          configPath,
				KEKID:               "kek-v1",
				Driver:              selectedDriver,
				PublicURL:           resolvedPublicURL,
				BootstrapAdminToken: bootstrapToken,
			}

			if app.jsonOutput {
				return app.writeJSON(cmd, result)
			}

			output := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(output, "Initialized Boveda in %s\n\n", result.Directory)
			_, _ = fmt.Fprintf(output, "  Master Key (0400):      %s\n", result.KEKFile)
			_, _ = fmt.Fprintf(output, "  Server Config (0640):   %s\n", result.ConfigFile)
			_, _ = fmt.Fprintf(output, "  Storage Driver:         %s\n", result.Driver)
			_, _ = fmt.Fprintf(output, "  Public URL:             %s\n", result.PublicURL)
			_, _ = fmt.Fprintf(output, "  Bootstrap Admin Token:  %s\n\n", result.BootstrapAdminToken)
			_, _ = fmt.Fprintln(output, "Next steps:")
			_, _ = fmt.Fprintf(output, "  1. Back up %s offline immediately.\n", result.KEKFile)
			_, _ = fmt.Fprintf(output, "  2. Export the bootstrap token and start the server:\n")
			_, _ = fmt.Fprintf(output, "       export %s=%q\n", envBootstrapAdminToken, result.BootstrapAdminToken)
			if selectedDriver == "s3" {
				_, _ = fmt.Fprintln(output, "       export BOVEDA_S3_ACCESS_KEY=<access-key>")
				_, _ = fmt.Fprintln(output, "       export BOVEDA_S3_SECRET_KEY=<secret-key>")
			}
			_, _ = fmt.Fprintf(output, "       boveda serve --config %s\n", result.ConfigFile)
			_, _ = fmt.Fprintln(output, "  3. Create a permanent admin identity, then unset BOVEDA_BOOTSTRAP_ADMIN_TOKEN.")
			return nil
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&directory, "dir", ".", "Target directory for master.kek and boveda.yaml")
	flags.StringVar(&publicURL, "public-url", "https://boveda.example.com", "Canonical public HTTPS URL for the workload listener and default OIDC audience")
	flags.StringVar(&driver, "driver", "file", "Storage backend driver (file or s3)")
	flags.StringVar(&kekFileFlag, "kek-file", "", "Override output path for master.kek")
	flags.StringVar(&configFileFlag, "config", "", "Override output path for boveda.yaml")
	flags.BoolVar(&force, "force", false, "Overwrite existing master.kek or boveda.yaml")

	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         true,
		EmitsCredentials:     true,
		RequiresAdmin:        false,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskHigh,
		Effects:              []SecurityEffect{EffectCredentialAccess, EffectDestructive, EffectLocalWrite},
		Overrides: []SecurityOverride{
			{
				Description:          "Without --force, init refuses to overwrite existing files while still creating key material and emitting the bootstrap admin token.",
				AllOf:                []SecurityFlagPredicate{flagBool("force", false)},
				MutatesState:         true,
				EmitsCredentials:     true,
				RequiresAdmin:        false,
				SupportsSecureOutput: false,
				Risk:                 SecurityRiskHigh,
				Effects:              []SecurityEffect{EffectCredentialAccess, EffectLocalWrite},
			},
		},
	})
	return cmd
}

func renderStarterConfig(driver, directory, kekPath, publicURL string) string {
	var builder strings.Builder
	builder.WriteString("# Boveda server configuration generated by `boveda init`\n")
	builder.WriteString("server:\n")
	builder.WriteString("  workload_listen: \"127.0.0.1:8443\"\n")
	builder.WriteString("  admin_listen: \"127.0.0.1:8444\"\n")
	_, _ = fmt.Fprintf(&builder, "  public_url: %q\n", publicURL)
	builder.WriteString("  trusted_proxies:\n")
	builder.WriteString("    - \"127.0.0.1/32\"\n")
	builder.WriteString("    - \"::1/128\"\n")
	builder.WriteString("  allow_admin_on_workload: false\n")
	builder.WriteString("  rate_limit_per_min: 120\n")
	builder.WriteString("  admin_rate_limit_per_min: 600\n")
	builder.WriteString("  auth_rate_limit_per_min: 10\n")
	builder.WriteString("  max_body_bytes: 4194304\n")
	builder.WriteString("  default_version_limit: 25\n")
	builder.WriteString("  shutdown_timeout: 15s\n\n")

	builder.WriteString("storage:\n")
	_, _ = fmt.Fprintf(&builder, "  driver: %q\n", driver)
	if driver == "s3" {
		builder.WriteString("  endpoint: \"https://us-east-1.linodeobjects.com\"\n")
		builder.WriteString("  region: \"us-east-1\"\n")
		builder.WriteString("  bucket: \"boveda-prod\"\n")
		builder.WriteString("  prefix: \"boveda\"\n")
		builder.WriteString("  access_key_env: \"BOVEDA_S3_ACCESS_KEY\"\n")
		builder.WriteString("  secret_key_env: \"BOVEDA_S3_SECRET_KEY\"\n")
		builder.WriteString("  virtual_host_style: false\n")
	} else {
		_, _ = fmt.Fprintf(&builder, "  file_dir: %q\n", filepath.Join(directory, "data"))
		builder.WriteString("  prefix: \"boveda\"\n")
	}
	_, _ = fmt.Fprintf(&builder, "  kek_file: %q\n", kekPath)
	builder.WriteString("  kek_id: \"kek-v1\"\n\n")

	builder.WriteString("auth:\n")
	builder.WriteString("  bootstrap_admin_token_env: \"BOVEDA_BOOTSTRAP_ADMIN_TOKEN\"\n")
	builder.WriteString("  default_token_ttl: 15m\n")
	builder.WriteString("  default_max_ttl: 2h\n")
	builder.WriteString("  tailscale_whois:\n")
	builder.WriteString("    enabled: false\n\n")

	builder.WriteString("audit:\n")
	builder.WriteString("  ring_size: 2000\n")
	builder.WriteString("  flush_interval: 30s\n")
	builder.WriteString("  flush_batch_size: 500\n\n")

	builder.WriteString("log_level: \"info\"\n")
	builder.WriteString("log_format: \"text\"\n")
	return builder.String()
}
