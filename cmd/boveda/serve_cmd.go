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

	"github.com/cafecito-games/boveda/internal/config"
	"github.com/cafecito-games/boveda/internal/server"
	"github.com/cafecito-games/boveda/internal/storage"
	"github.com/cafecito-games/boveda/internal/vault"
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

			logger, err := app.buildServerLogger(cmd, cfg)
			if err != nil {
				return err
			}

			store, err := storage.NewFromConfig(cfg.Storage)
			if err != nil {
				return runtimeError(fmt.Errorf("open storage: %w", err))
			}

			vaultEngine, err := vault.Open(cmd.Context(), vault.Options{
				Config:  cfg,
				Store:   store,
				Version: version,
			})
			if err != nil {
				return runtimeError(fmt.Errorf("open vault: %w", err))
			}

			httpServer, err := server.New(vaultEngine, cfg, logger)
			if err != nil {
				_ = vaultEngine.Close(context.Background())
				return runtimeError(err)
			}

			logger.Info("starting boveda server",
				slog.String("version", version),
				slog.String("storage_driver", cfg.Storage.Driver),
				slog.String("workload_listen", cfg.Server.WorkloadListen),
				slog.String("admin_listen", cfg.Server.AdminListen),
			)

			serveErr := httpServer.Start(cmd.Context())

			shutdownTimeout := cfg.Server.ShutdownTimeout
			if shutdownTimeout <= 0 {
				shutdownTimeout = 15 * time.Second
			}
			closeCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
			defer cancel()

			closeErr := vaultEngine.Close(closeCtx)
			if combinedErr := errors.Join(serveErr, closeErr); combinedErr != nil {
				return runtimeError(combinedErr)
			}
			logger.Info("boveda server stopped cleanly")
			return nil
		},
	}

	cmd.Flags().StringVar(&configPath, "config", "", "Path to boveda.yaml server configuration")
	return cmd
}

func (app *cliApp) buildServerLogger(cmd *cobra.Command, cfg config.Config) (*slog.Logger, error) {
	levelValue := cfg.LogLevel
	if cmd.Flags().Changed("log-level") {
		levelValue = app.logLevel
	}
	formatValue := cfg.LogFormat
	if cmd.Flags().Changed("log-format") {
		formatValue = app.logFormat
	}

	level, err := parseLogLevel(levelValue)
	if err != nil {
		return nil, err
	}
	options := &slog.HandlerOptions{Level: level}
	errorOutput := cmd.ErrOrStderr()
	switch strings.ToLower(strings.TrimSpace(formatValue)) {
	case "", "text":
		return slog.New(slog.NewTextHandler(errorOutput, options)), nil
	case "json":
		return slog.New(slog.NewJSONHandler(errorOutput, options)), nil
	default:
		return nil, usageError("invalid log_format %q: must be text or json", formatValue)
	}
}
