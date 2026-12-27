// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package api

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/cafecito-games/boveda/server/internal/model"
)

// QueryAuditInput holds query filters for listing audit log events.
type QueryAuditInput struct {
	Actor   string `query:"actor" doc:"Filter by actor ID or name"`
	Project string `query:"project" doc:"Filter by project slug"`
	Action  string `query:"action" doc:"Filter by audit action name"`
	Outcome string `query:"outcome" doc:"Filter by audit outcome (allowed, denied, error)"`
	Since   string `query:"since" doc:"Include events at or after this RFC3339 or RFC3339Nano timestamp"`
	Until   string `query:"until" doc:"Include events at or before this RFC3339 or RFC3339Nano timestamp"`
	Limit   int    `query:"limit" minimum:"1" doc:"Maximum number of audit events to return"`
}

// QueryAuditOutput wraps queried audit log events.
type QueryAuditOutput struct {
	Body model.ListAuditResponse
}

func registerAdminAuditOperations(api huma.API, deps Dependencies, listener model.ListenerKind) {
	huma.Register(api, huma.Operation{
		OperationID:   "queryAudit",
		Method:        http.MethodGet,
		Path:          "/v1/admin/audit",
		Summary:       "Query audit log",
		Description:   "Queries buffered and archived audit log events matching the supplied filters.",
		Tags:          []string{"Audit"},
		DefaultStatus: http.StatusOK,
		Security:      bearerAuthSecurity,
	}, func(ctx context.Context, input *QueryAuditInput) (*QueryAuditOutput, error) {
		caller, err := callerForListener(ctx, listener)
		if err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodGet, "/v1/admin/audit", err)
		}

		filter := model.AuditFilter{
			Actor:   strings.TrimSpace(input.Actor),
			Project: strings.TrimSpace(input.Project),
			Action:  strings.TrimSpace(input.Action),
			Outcome: strings.TrimSpace(input.Outcome),
			Limit:   input.Limit,
		}
		if rawSince := strings.TrimSpace(input.Since); rawSince != "" {
			parsedSince, parseErr := parseTimestampQuery(rawSince)
			if parseErr != nil {
				return nil, handleAdminError(ctx, deps, http.MethodGet, "/v1/admin/audit", fmt.Errorf("%w: invalid since timestamp: %v", model.ErrInvalidInput, parseErr))
			}
			filter.Since = parsedSince
		}
		if rawUntil := strings.TrimSpace(input.Until); rawUntil != "" {
			parsedUntil, parseErr := parseTimestampQuery(rawUntil)
			if parseErr != nil {
				return nil, handleAdminError(ctx, deps, http.MethodGet, "/v1/admin/audit", fmt.Errorf("%w: invalid until timestamp: %v", model.ErrInvalidInput, parseErr))
			}
			filter.Until = parsedUntil
		}

		result, err := deps.Vault.QueryAudit(ctx, caller, filter)
		if err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodGet, "/v1/admin/audit", err)
		}
		body := model.ListAuditResponse{Events: result.Events, Truncated: result.Truncated}
		if result.Truncated && !result.NextUntil.IsZero() {
			nextUntil := result.NextUntil
			body.NextUntil = &nextUntil
		}
		return &QueryAuditOutput{Body: body}, nil
	})
}

func parseTimestampQuery(raw string) (time.Time, error) {
	if parsed, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return parsed.UTC(), nil
	}
	parsed, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, err
	}
	return parsed.UTC(), nil
}
