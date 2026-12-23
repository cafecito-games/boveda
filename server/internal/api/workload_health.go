// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package api

import (
	"context"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/cafecito-games/boveda/server/internal/model"
)

// HealthOutput wraps the JSON health check payload.
type HealthOutput struct {
	Body model.HealthResponse
}

func registerWorkloadHealthOperations(humaAPI huma.API, deps Dependencies, listener model.ListenerKind) {
	huma.Register(humaAPI, huma.Operation{
		OperationID: "healthz",
		Method:      http.MethodGet,
		Path:        "/v1/healthz",
		Summary:     "Liveness check",
		Description: "Returns server liveness status, listener kind, and version.",
		Tags:        []string{"Health"},
	}, func(_ context.Context, _ *struct{}) (*HealthOutput, error) {
		return &HealthOutput{
			Body: model.HealthResponse{
				Status:       "ok",
				Listener:     listener,
				Version:      deps.Vault.Version(),
				Capabilities: model.ServerCapabilities(),
			},
		}, nil
	})

	huma.Register(humaAPI, huma.Operation{
		OperationID: "readyz",
		Method:      http.MethodGet,
		Path:        "/v1/readyz",
		Summary:     "Readiness check",
		Description: "Verifies storage backend reachability and returns readiness status.",
		Tags:        []string{"Health"},
	}, func(ctx context.Context, _ *struct{}) (*HealthOutput, error) {
		if err := deps.Vault.Ping(ctx); err != nil {
			return nil, NewError(ctx, http.StatusServiceUnavailable, errCodeUnavailable, "storage backend unavailable")
		}
		return &HealthOutput{
			Body: model.HealthResponse{
				Status:       "ready",
				Listener:     listener,
				Version:      deps.Vault.Version(),
				Capabilities: model.ServerCapabilities(),
			},
		}, nil
	})
}
