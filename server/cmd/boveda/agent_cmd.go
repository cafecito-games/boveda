// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/cafecito-games/boveda/server/internal/broker"
	"github.com/cafecito-games/boveda/server/internal/config"
	"github.com/cafecito-games/boveda/server/internal/telemetry"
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

			defaultLevel := slog.LevelInfo
			if once {
				defaultLevel = slog.LevelWarn
			}
			localHandler, localLevel, err := app.buildLocalLogHandler(cmd, agentConfig.LogLevel, agentConfig.LogFormat, defaultLevel)
			if err != nil {
				return err
			}
			localLogger := slog.New(localHandler)

			tel, err := telemetry.New(agentConfig.Observe, telemetry.Options{
				DefaultService: "boveda-agent",
				DefaultRelease: "boveda-agent@" + version,
				HTTPClient:     app.httpClient,
				ErrorLogger:    localLogger,
			})
			if err != nil {
				return runtimeError(err)
			}

			observeLevel, err := telemetry.ParseSlogLevel(agentConfig.Observe.LogLevel, localLevel)
			if err != nil {
				_ = tel.Shutdown(context.Background())
				return usageError("%v", err)
			}
			logger := tel.NewLogger(localHandler, telemetry.LoggerOptions{
				ObserveLevel: observeLevel,
				AddSource:    agentConfig.Observe.AddSource,
			})

			defer func() {
				shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				if shutdownErr := tel.Shutdown(shutdownCtx); shutdownErr != nil {
					localLogger.Warn("observe telemetry shutdown incomplete", slog.String("error", telemetry.SanitizeText(shutdownErr.Error())))
				}
			}()

			options := []broker.Option{
				broker.WithTelemetry(tel),
			}
			if app.httpClient != nil {
				options = append(options, broker.WithHTTPClient(app.httpClient))
			}

			tokenBroker, err := broker.New(agentConfig, logger, options...)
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

			metricsCtx, cancelMetrics := context.WithCancel(context.Background())
			waitMetrics := tel.StartMetricsLoop(metricsCtx, nil)
			defer func() {
				cancelMetrics()
				waitMetrics()
			}()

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
