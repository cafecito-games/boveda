// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package api

import (
	"context"
	"encoding"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/danielgtaylor/huma/v2"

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

// QueryBool represents a boolean query parameter documented as OpenAPI type: boolean
// whose runtime value is parsed via net/url + strings.TrimSpace + strconv.ParseBool
// in input Resolve methods so key-only flags (?recursive) and whitespace-padded
// values preserve exact legacy query semantics.
type QueryBool struct {
	Value bool
}

var (
	_ encoding.TextUnmarshaler = (*QueryBool)(nil)
	_ huma.SchemaProvider      = QueryBool{}
)

// Schema satisfies huma.SchemaProvider so OpenAPI emits type: boolean.
func (QueryBool) Schema(_ huma.Registry) *huma.Schema {
	return &huma.Schema{Type: huma.TypeBoolean}
}

// UnmarshalText satisfies encoding.TextUnmarshaler; authoritative parsing runs
// in each input's Resolve(ctx huma.Context) using ctx.URL().Query().Get.
func (*QueryBool) UnmarshalText(_ []byte) error {
	return nil
}

func parseLegacyBoolQuery(ctx huma.Context, name string) (bool, error) {
	u := ctx.URL()
	raw := strings.TrimSpace(u.Query().Get(name))
	if raw == "" {
		return false, nil
	}
	parsed, err := strconv.ParseBool(raw)
	if err != nil {
		return false, &huma.ErrorDetail{
			Location: "query." + name,
			Message:  fmt.Sprintf("query parameter %q must be a boolean", name),
		}
	}
	return parsed, nil
}
