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
	SinkPath         string                  `json:"sink_path"`
	SinkFilesystem   string                  `json:"sink_filesystem"`
	SinkStorageClass broker.SinkStorageClass `json:"sink_storage_class"`
	SinkVolatile     bool                    `json:"sink_volatile"`
	SinkWarning      string                  `json:"sink_warning,omitempty"`
	IdentityID       string                  `json:"identity_id"`
	IdentityName     string                  `json:"identity_name"`
	ExpiresAt        time.Time               `json:"expires_at"`
	MaxExpiresAt     time.Time               `json:"max_expires_at"`
}

func (app *cliApp) newAgentCommand() *cobra.Command {
	var (
		configPath string
		once       bool
	)

	cmd := &cobra.Command{
		Use:   "agent",
		Short: "Run the local rotating token-broker daemon writing short-lived tokens to a local sink file",
		Long: `Run the local rotating token-broker daemon writing continuously renewed,
short-lived bearer tokens atomically to sink_path for local consumers
(BOVEDA_TOKEN_FILE or profile --token-file).

Sink backing storage differs by platform and is inspected and reported at startup:
  - Linux: place sink_path on a tmpfs mount (such as /run/boveda/ via systemd
    RuntimeDirectory=boveda) so tokens stay in volatile memory and do not survive
    reboots. Startup warns if sink_path is not backed by tmpfs or ramfs.
  - macOS: macOS has no tmpfs; ordinary paths (such as /var/run/boveda/) are
    backed by persistent disk (tokens can survive crashes, Time Machine backups,
    and Spotlight indexing) unless mounted on a RAM disk created with
    "hdiutil attach -nomount ram://<blocks>". Run under /Library/LaunchDaemons
    (not ~/Library/LaunchAgents) so long-lived credentials stay isolated from
    the operator user. See server/configs/launchd/README.md.
  - Other platforms: writes atomically to sink_path and reports backing
    filesystem status without failing startup.`,
		Args: cobra.NoArgs,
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
				sinkInfo := tokenBroker.LogSinkFilesystem(cmd.Context())
				token, err := tokenBroker.RunOnce(cmd.Context())
				if err != nil {
					return apiError(err)
				}
				result := agentOnceResult{
					SinkPath:         agentConfig.SinkPath,
					SinkFilesystem:   sinkInfo.Filesystem,
					SinkStorageClass: sinkInfo.StorageClass,
					SinkVolatile:     sinkInfo.Volatile,
					SinkWarning:      sinkInfo.Warning,
					IdentityID:       token.IdentityID,
					IdentityName:     token.IdentityName,
					ExpiresAt:        token.ExpiresAt,
					MaxExpiresAt:     token.MaxExpiresAt,
				}
				if app.jsonOutput {
					return app.writeJSON(cmd, result)
				}
				_, _ = fmt.Fprintf(
					cmd.OutOrStdout(),
					"Wrote token for %s (%s) to %s (backing: %s, %s; expires %s)\n",
					result.IdentityName,
					result.IdentityID,
					result.SinkPath,
					result.SinkFilesystem,
					result.SinkStorageClass,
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
	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         true,
		EmitsCredentials:     false,
		RequiresAdmin:        false,
		SupportsSecureOutput: true,
		Risk:                 SecurityRiskHigh,
		Effects:              []SecurityEffect{EffectCredentialAccess, EffectLocalWrite, EffectServiceControl},
		Overrides: []SecurityOverride{
			{
				Description:          "With --once, agent performs a single protected token write to sink_path without running a daemon.",
				AllOf:                []SecurityFlagPredicate{flagBool("once", true)},
				MutatesState:         true,
				EmitsCredentials:     false,
				RequiresAdmin:        false,
				SupportsSecureOutput: true,
				Risk:                 SecurityRiskMedium,
				Effects:              []SecurityEffect{EffectCredentialAccess, EffectLocalWrite},
			},
		},
	})
	return cmd
}
