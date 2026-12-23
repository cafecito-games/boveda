// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"

	"github.com/spf13/cobra"
)

func (app *cliApp) newRunCommand() *cobra.Command {
	var (
		project          string
		env              string
		folderPath       string
		recursive        bool
		prefix           string
		noInheritEnv     bool
		allowUnsafeNames bool
	)

	cmd := &cobra.Command{
		Use:   "run -- <command> [args...]",
		Short: "Inject secrets into a child process environment without writing files to disk",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if app.agentSafeActive {
				return app.executeAgentSafeRun(cmd, project, env, folderPath, prefix, args)
			}
			if strings.TrimSpace(project) == "" || strings.TrimSpace(env) == "" {
				return usageError("--project and --env are required")
			}

			apiClient, _, err := app.buildClient(true)
			if err != nil {
				return err
			}

			listed, err := apiClient.ListSecrets(cmd.Context(), project, env, folderPath, recursive, true)
			if err != nil {
				return apiError(err)
			}

			secrets := slices.Clone(listed.Secrets)
			slices.SortFunc(secrets, func(left, right clientSecretItem) int {
				if byPath := cmp.Compare(left.Path, right.Path); byPath != 0 {
					return byPath
				}
				return cmp.Compare(left.Name, right.Name)
			})

			injected := make(map[string]string, len(secrets))
			injectedKeys := make([]string, 0, len(secrets))
			for _, item := range secrets {
				rawBytes, decodeErr := item.RawBytes()
				if decodeErr != nil {
					return runtimeError(fmt.Errorf("decode secret %q: %w", item.Name, decodeErr))
				}
				envKey := prefix + item.Name
				if _, duplicate := injected[envKey]; duplicate {
					return runtimeError(fmt.Errorf("environment variable name %q is produced by more than one secret", envKey))
				}
				injected[envKey] = string(rawBytes)
				injectedKeys = append(injectedKeys, envKey)
			}
			if err := validateEnvironmentKeys(injectedKeys, allowUnsafeNames); err != nil {
				return runtimeError(err)
			}

			childEnv := buildChildEnvironment(noInheritEnv, injected)
			for _, overridden := range overriddenInheritedKeys(noInheritEnv, injected) {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "boveda run: secret %q overrides the inherited environment variable\n", overridden)
			}
			child := exec.CommandContext(cmd.Context(), args[0], args[1:]...)
			child.Env = childEnv
			child.Stdin = cmd.InOrStdin()
			child.Stdout = cmd.OutOrStdout()
			child.Stderr = cmd.ErrOrStderr()

			if err := child.Run(); err != nil {
				var exitErr *exec.ExitError
				if errors.As(err, &exitErr) {
					code := exitErr.ExitCode()
					if code <= 0 {
						code = exitCodeFailure
					}
					return &cliError{exitCode: code, silent: true}
				}
				return runtimeError(fmt.Errorf("run %q: %w", args[0], err))
			}
			return nil
		},
	}

	flags := cmd.Flags()
	registerScopeFlags(cmd, &project, &env)
	flags.StringVar(&folderPath, "path", "/", "Folder path")
	flags.BoolVar(&recursive, "recursive", false, "Include secrets from nested subfolders")
	flags.StringVar(&prefix, "prefix", "", "Optional prefix prepended to injected environment variable names")
	flags.BoolVar(&noInheritEnv, "no-inherit-env", false, "Do not inherit the parent process environment")
	flags.BoolVar(
		&allowUnsafeNames,
		allowUnsafeEnvironmentNamesFlag,
		false,
		"Allow injecting loader and runtime control variables such as LD_PRELOAD or NODE_OPTIONS (unsafe; off by default)",
	)
	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         false,
		EmitsCredentials:     true,
		RequiresAdmin:        false,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskHigh,
		Effects:              []SecurityEffect{EffectChildExecution, EffectCredentialAccess},
	})
	return cmd
}

// overriddenInheritedKeys lists injected names that shadow a variable the parent
// process already exported, so the operator can see the substitution on stderr.
func overriddenInheritedKeys(noInheritEnv bool, injected map[string]string) []string {
	if noInheritEnv {
		return nil
	}
	var overridden []string
	for _, entry := range os.Environ() {
		key, _, hasEquals := strings.Cut(entry, "=")
		if !hasEquals {
			continue
		}
		if _, replaced := injected[key]; replaced {
			overridden = append(overridden, key)
		}
	}
	slices.Sort(overridden)
	return overridden
}

func buildChildEnvironment(noInheritEnv bool, injected map[string]string) []string {
	environment := make([]string, 0, len(injected))
	if !noInheritEnv {
		for _, entry := range os.Environ() {
			key, _, hasEquals := strings.Cut(entry, "=")
			if hasEquals {
				if _, overridden := injected[key]; overridden {
					continue
				}
			}
			environment = append(environment, entry)
		}
	}

	keys := make([]string, 0, len(injected))
	for key := range injected {
		keys = append(keys, key)
	}
	slices.Sort(keys)

	for _, key := range keys {
		environment = append(environment, key+"="+injected[key])
	}
	return environment
}
