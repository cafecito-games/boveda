// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

const scopeDefaultsAnnotation = "boveda.scope-defaults"

type scopeDefaults struct {
	Project string `yaml:"project"`
	Env     string `yaml:"env"`
}

type userConfig struct {
	Profiles map[string]scopeDefaults `yaml:"profiles"`
}

func registerScopeFlags(cmd *cobra.Command, project, env *string) {
	flags := cmd.Flags()
	flags.StringVar(project, "project", "", "Project slug (defaults to the selected profile's configured project)")
	flags.StringVar(env, "env", "", "Environment slug (defaults to the selected profile's configured env)")
	if cmd.Annotations == nil {
		cmd.Annotations = make(map[string]string)
	}
	cmd.Annotations[scopeDefaultsAnnotation] = "true"
}

func loadUserConfig() (userConfig, error) {
	path, err := userConfigPath("config.yaml")
	if err != nil {
		// The CLI can run without a home directory, for example in a container.
		return userConfig{}, nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return userConfig{}, nil
	}
	if err != nil {
		return userConfig{}, runtimeError(fmt.Errorf("read CLI config %q: %w", path, err))
	}

	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	var config userConfig
	if err := decoder.Decode(&config); err != nil {
		if errors.Is(err, io.EOF) {
			return userConfig{}, nil
		}
		return userConfig{}, usageError("parse CLI config %q: %v", path, err)
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return userConfig{}, usageError("CLI config %q must contain a single YAML document", path)
	}
	return config, nil
}

func (app *cliApp) applyScopeDefaults(cmd *cobra.Command) error {
	if cmd.Annotations[scopeDefaultsAnnotation] != "true" {
		return nil
	}
	flags := cmd.Flags()
	if flags.Changed("project") && flags.Changed("env") {
		return nil
	}
	config, err := loadUserConfig()
	if err != nil || len(config.Profiles) == 0 {
		return err
	}
	name, profile, err := app.selectedProfile()
	if err != nil || profile == nil {
		return err
	}
	defaults, ok := config.Profiles[name]
	if !ok {
		return nil
	}
	// Use the same profile for scope and authentication if the store changes mid-command.
	app.scopeProfile = &profileSelection{name: name, profile: profile}
	for _, setting := range []struct{ name, value string }{
		{"project", defaults.Project},
		{"env", defaults.Env},
	} {
		if value := strings.TrimSpace(setting.value); value != "" && !flags.Changed(setting.name) {
			if err := flags.Lookup(setting.name).Value.Set(value); err != nil {
				return err
			}
		}
	}
	return nil
}
