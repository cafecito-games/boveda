// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package api_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/danielgtaylor/huma/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cafecito-games/boveda/server/internal/api"
	"github.com/cafecito-games/boveda/server/internal/model"
	"github.com/cafecito-games/boveda/server/internal/vault"
)

func TestAPIDisablesRuntimeSpecAndDocsEndpoints(t *testing.T) {
	t.Parallel()

	constructors := []struct {
		name        string
		constructor func(*http.ServeMux) huma.API
	}{
		{name: "workload", constructor: api.NewWorkloadAPI},
		{name: "admin", constructor: api.NewAdminAPI},
	}

	disabledPaths := []string{
		"/openapi.yaml",
		"/openapi.json",
		"/openapi-3.0.yaml",
		"/openapi-3.0.json",
		"/docs",
		"/schemas/Error",
		"/schemas/Error.json",
	}

	for _, ctor := range constructors {
		t.Run(ctor.name, func(t *testing.T) {
			t.Parallel()

			mux := http.NewServeMux()
			humaAPI := ctor.constructor(mux)
			require.NotNil(t, humaAPI)

			for _, path := range disabledPaths {
				request := httptest.NewRequest(http.MethodGet, path, nil)
				recorder := httptest.NewRecorder()
				mux.ServeHTTP(recorder, request)
				assert.Equal(t, http.StatusNotFound, recorder.Code, "expected 404 for %s on %s API", path, ctor.name)
			}
		})
	}
}

func TestAPIOpenAPIMetadataAndSecurityScheme(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		constructor   func(*http.ServeMux) huma.API
		expectedTitle string
		expectedURL   string
	}{
		{
			name:          "workload",
			constructor:   api.NewWorkloadAPI,
			expectedTitle: "Boveda Workload API",
			expectedURL:   "http://127.0.0.1:8443",
		},
		{
			name:          "admin",
			constructor:   api.NewAdminAPI,
			expectedTitle: "Boveda Admin API",
			expectedURL:   "http://127.0.0.1:8444",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			mux := http.NewServeMux()
			humaAPI := tc.constructor(mux)
			spec := humaAPI.OpenAPI()
			require.NotNil(t, spec)
			assert.Equal(t, "3.1.0", spec.OpenAPI)

			require.NotNil(t, spec.Info)
			assert.Equal(t, tc.expectedTitle, spec.Info.Title)
			assert.NotEmpty(t, spec.Info.Version)
			assert.Contains(t, spec.Info.Description, "admin listener serves the union")

			require.Len(t, spec.Servers, 1)
			assert.Equal(t, tc.expectedURL, spec.Servers[0].URL)
			assert.NotEmpty(t, spec.Servers[0].Description)

			require.NotNil(t, spec.Components)
			require.Contains(t, spec.Components.SecuritySchemes, "bearerAuth")
			scheme := spec.Components.SecuritySchemes["bearerAuth"]
			assert.Equal(t, "http", scheme.Type)
			assert.Equal(t, "bearer", scheme.Scheme)
		})
	}
}

func TestRegisterOperationsScaffold(t *testing.T) {
	t.Parallel()

	workloadMux := http.NewServeMux()
	workloadAPI := api.NewWorkloadAPI(workloadMux)
	api.RegisterWorkloadOperations(workloadAPI, api.Dependencies{}, model.ListenerWorkload)

	adminMux := http.NewServeMux()
	adminAPI := api.NewAdminAPI(adminMux)
	api.RegisterWorkloadOperations(adminAPI, api.Dependencies{}, model.ListenerAdmin)
	api.RegisterAdminOperations(adminAPI, api.Dependencies{}, model.ListenerAdmin)
}

func TestContextHelpers(t *testing.T) {
	t.Parallel()

	assert.Empty(t, api.RequestIDFromContext(context.Background()))
	assert.Empty(t, api.SourceIPFromContext(context.Background()))
	assert.Nil(t, api.CallerFromContext(context.Background()))

	caller := &vault.Caller{
		AuthMethod: "universal_auth",
		RequestID:  "req_abc123",
	}
	ctx := context.Background()
	ctx = api.WithRequestID(ctx, "req_abc123")
	ctx = api.WithSourceIP(ctx, "203.0.113.10")
	ctx = api.WithCaller(ctx, caller)

	assert.Equal(t, "req_abc123", api.RequestIDFromContext(ctx))
	assert.Equal(t, "203.0.113.10", api.SourceIPFromContext(ctx))
	assert.Same(t, caller, api.CallerFromContext(ctx))
}
