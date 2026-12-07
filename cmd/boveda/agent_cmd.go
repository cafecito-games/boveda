// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/cafecito-games/boveda/internal/broker"
	"github.com/cafecito-games/boveda/internal/config"
)

type agentOnceResult struct {
	SinkPath     string    `json:"sink_path"`
	IdentityID   string    `json:"identity_id"`
	IdentityName string    `json:"identity_name"`
	ExpiresAt    time.Time `json:"expires_at"`
	MaxExpiresAt time.Time `json:"max_expires_at"`
}

func (app *cliApp) newAgentCommand() *cobra.Command {
	var (
		configPath string
		once       bool
	)

	cmd := &cobra.Command{
		Use:   "agent",
		Short: "Run the local rotating token-broker daemon writing short-lived tokens to a tmpfs sink",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(configPath) == "" {
				return usageError("--config is required")
			}

			agentConfig, err := config.LoadAgent(configPath)
			if err != nil {
				return runtimeError(err)
			}

			var options []broker.Option
			if app.httpClient != nil {
				options = append(options, broker.WithHTTPClient(app.httpClient))
			}

			tokenBroker, err := broker.New(agentConfig, app.logger, options...)
			if err != nil {
				return runtimeError(err)
			}

			if once {
				token, err := tokenBroker.RunOnce(cmd.Context())
				if err != nil {
					return apiError(err)
				}
				result := agentOnceResult{
					SinkPath:     agentConfig.SinkPath,
					IdentityID:   token.IdentityID,
					IdentityName: token.IdentityName,
					ExpiresAt:    token.ExpiresAt,
					MaxExpiresAt: token.MaxExpiresAt,
				}
				if app.jsonOutput {
					return app.writeJSON(cmd, result)
				}
				_, _ = fmt.Fprintf(
					cmd.OutOrStdout(),
					"Wrote token for %s (%s) to %s (expires %s)\n",
					result.IdentityName,
					result.IdentityID,
					result.SinkPath,
					result.ExpiresAt.UTC().Format(time.RFC3339),
				)
				return nil
			}

			if err := tokenBroker.Run(cmd.Context()); err != nil {
				return runtimeError(err)
			}
			return nil
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&configPath, "config", "", "Path to agent.yaml token-broker configuration")
	flags.BoolVar(&once, "once", false, "Authenticate once, write token sink atomically, and exit")
	return cmd
}
