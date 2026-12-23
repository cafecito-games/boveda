// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/cafecito-games/boveda/server/internal/config"
	"github.com/cafecito-games/boveda/server/internal/server"
	"github.com/cafecito-games/boveda/server/internal/storage"
	"github.com/cafecito-games/boveda/server/internal/telemetry"
	"github.com/cafecito-games/boveda/server/internal/vault"
)

func (app *cliApp) newServeCommand() *cobra.Command {
	var configPath string

	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Start the split-listener Boveda secret management server",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(configPath) == "" {
				return usageError("--config is required")
			}

			cfg, err := config.Load(configPath)
			if err != nil {
				return runtimeError(err)
			}

			localHandler, localLevel, err := app.buildLocalLogHandler(cmd, cfg.LogLevel, cfg.LogFormat, slog.LevelInfo)
			if err != nil {
				return err
			}
			localLogger := slog.New(localHandler)

			tel, err := telemetry.New(cfg.Observe, telemetry.Options{
				DefaultService: "boveda",
				DefaultRelease: "boveda@" + version,
				HTTPClient:     app.httpClient,
				ErrorLogger:    localLogger,
			})
			if err != nil {
				return runtimeError(err)
			}

			observeLevel, err := telemetry.ParseSlogLevel(cfg.Observe.LogLevel, localLevel)
			if err != nil {
				_ = tel.Shutdown(context.Background())
				return usageError("%v", err)
			}
			logger := tel.NewLogger(localHandler, telemetry.LoggerOptions{
				ObserveLevel: observeLevel,
				AddSource:    cfg.Observe.AddSource,
			})

			shutdownTimeout := cfg.Server.ShutdownTimeout
			if shutdownTimeout <= 0 {
				shutdownTimeout = 15 * time.Second
			}

			shutdownTelemetry := func() {
				telCtx, cancel := context.WithTimeout(context.Background(), min(shutdownTimeout, 5*time.Second))
				defer cancel()
				if shutdownErr := tel.Shutdown(telCtx); shutdownErr != nil {
					localLogger.Warn("observe telemetry shutdown incomplete", slog.String("error", telemetry.SanitizeText(shutdownErr.Error())))
				}
			}

			store, err := storage.NewFromConfig(cfg.Storage)
			if err != nil {
				shutdownTelemetry()
				return runtimeError(fmt.Errorf("open storage: %w", err))
			}
			store = telemetry.WrapStore(store, tel, logger)

			vaultEngine, err := vault.Open(cmd.Context(), vault.Options{
				Config:    cfg,
				Store:     store,
				Version:   version,
				Logger:    logger,
				Telemetry: tel,
			})
			if err != nil {
				shutdownTelemetry()
				return runtimeError(fmt.Errorf("open vault: %w", err))
			}

			httpServer, err := server.New(vaultEngine, cfg, logger, server.WithTelemetry(tel))
			if err != nil {
				_ = vaultEngine.Close(context.Background())
				shutdownTelemetry()
				return runtimeError(err)
			}

			metricsCtx, cancelMetrics := context.WithCancel(context.Background())
			waitMetrics := tel.StartMetricsLoop(metricsCtx, httpServer.CollectMetrics)

			startAttrs := []any{
				slog.String("version", version),
				slog.String("storage_driver", cfg.Storage.Driver),
				slog.String("workload_listen", cfg.Server.WorkloadListen),
				slog.String("admin_listen", cfg.Server.AdminListen),
				slog.Bool("observe_enabled", tel.Enabled()),
			}
			if tel.Enabled() {
				startAttrs = append(startAttrs,
					slog.String("observe_endpoint", cfg.Observe.Endpoint),
					slog.String("observe_project_id", cfg.Observe.ProjectID),
				)
			}
			logger.Info("starting boveda server", startAttrs...)

			serveErr := httpServer.Start(cmd.Context())

			cancelMetrics()
			waitMetrics()

			closeCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
			defer cancel()

			closeErr := vaultEngine.Close(closeCtx)
			if combinedErr := errors.Join(serveErr, closeErr); combinedErr != nil {
				logger.Error("boveda server stopped with error", slog.String("error", telemetry.SanitizeText(combinedErr.Error())))
				shutdownTelemetry()
				return runtimeError(combinedErr)
			}
			logger.Info("boveda server stopped cleanly")
			shutdownTelemetry()
			return nil
		},
	}

	cmd.Flags().StringVar(&configPath, "config", "", "Path to boveda.yaml server configuration")
	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         true,
		EmitsCredentials:     false,
		RequiresAdmin:        false,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskHigh,
		Effects:              []SecurityEffect{EffectCredentialAccess, EffectLocalWrite, EffectServiceControl},
	})
	return cmd
}

func (app *cliApp) buildLocalLogHandler(cmd *cobra.Command, configLevel, configFormat string, fallbackLevel slog.Level) (slog.Handler, slog.Level, error) {
	levelValue := configLevel
	if cmd.Flags().Changed("log-level") {
		levelValue = app.logLevel
	}
	formatValue := configFormat
	if cmd.Flags().Changed("log-format") {
		formatValue = app.logFormat
	}

	level, err := telemetry.ParseSlogLevel(levelValue, fallbackLevel)
	if err != nil {
		return nil, fallbackLevel, usageError("%v", err)
	}
	options := &slog.HandlerOptions{Level: level}
	errorOutput := cmd.ErrOrStderr()
	switch strings.ToLower(strings.TrimSpace(formatValue)) {
	case "", "text":
		return slog.NewTextHandler(errorOutput, options), level, nil
	case "json":
		return slog.NewJSONHandler(errorOutput, options), level, nil
	default:
		return nil, fallbackLevel, usageError("invalid log_format %q: must be text or json", formatValue)
	}
}
