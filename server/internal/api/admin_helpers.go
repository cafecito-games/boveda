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

func callerForListener(ctx context.Context, listener model.ListenerKind) (*vault.Caller, error) {
	caller := CallerFromContext(ctx)
	if caller == nil {
		return nil, MapError(ctx, fmt.Errorf("%w: missing bearer token", model.ErrUnauthorized))
	}
	copied := *caller
	if listener != "" {
		copied.Listener = listener
	}
	if copied.SourceIP == "" {
		copied.SourceIP = SourceIPFromContext(ctx)
	}
	if copied.RequestID == "" {
		copied.RequestID = RequestIDFromContext(ctx)
	}
	return &copied, nil
}

func handleAdminError(ctx context.Context, deps Dependencies, method, route string, err error) error {
	if err == nil {
		return nil
	}
	mapped := MapError(ctx, err)
	recordErrorCode(ctx, mapped.Code)

	if mapped.GetStatus() >= http.StatusInternalServerError {
		actorID := ""
		if caller := CallerFromContext(ctx); caller != nil && caller.Identity != nil {
			actorID = caller.Identity.ID
		}
		deps.Telemetry.CaptureError(ctx, err, map[string]string{
			"component": "http_server",
			"method":    method,
			"route":     route,
			"code":      mapped.Code,
		}, actorID)
		if deps.Logger != nil {
			deps.Logger.ErrorContext(ctx, "HTTP handler internal error",
				slog.String("request_id", mapped.RequestID),
				slog.String("method", method),
				slog.String("route", route),
				slog.String("code", mapped.Code),
				slog.String("error", telemetry.SanitizeText(err.Error())),
			)
		}
	}

	return mapped
}
