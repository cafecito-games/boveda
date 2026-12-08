// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package api

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/cafecito-games/boveda/server/internal/model"
	"github.com/cafecito-games/boveda/server/internal/telemetry"
	"github.com/cafecito-games/boveda/server/internal/vault"
)

var bearerAuthSecurity = []map[string][]string{
	{"bearerAuth": {}},
}

func requireCaller(ctx context.Context) (*vault.Caller, error) {
	caller := CallerFromContext(ctx)
	if caller == nil {
		return nil, MapError(ctx, fmt.Errorf("%w: missing bearer token", model.ErrUnauthorized))
	}
	return caller, nil
}

func mapOperationError(ctx context.Context, deps Dependencies, operation string, err error) error {
	if err == nil {
		return nil
	}
	mapped := MapError(ctx, err)
	if mapped.GetStatus() >= http.StatusInternalServerError && mapped.GetStatus() != http.StatusServiceUnavailable {
		actorID := ""
		if caller := CallerFromContext(ctx); caller != nil && caller.Identity != nil {
			actorID = caller.Identity.ID
		}
		if deps.Telemetry != nil {
			deps.Telemetry.CaptureError(ctx, err, map[string]string{
				"component": "http_server",
				"operation": operation,
				"code":      mapped.Code,
			}, actorID)
		}
		if deps.Logger != nil {
			deps.Logger.ErrorContext(ctx, "HTTP handler internal error",
				slog.String("request_id", mapped.RequestID),
				slog.String("operation", operation),
				slog.String("code", mapped.Code),
				slog.String("error", telemetry.SanitizeText(err.Error())),
			)
		}
	}
	return mapped
}

func normalizeFolderQueryPath(folderPath string) string {
	if folderPath == "" {
		return "/"
	}
	return folderPath
}
