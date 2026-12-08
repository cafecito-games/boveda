// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package api_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/cafecito-games/boveda/server/internal/api"
	"github.com/cafecito-games/boveda/server/internal/model"
)

type openAPIDocument struct {
	OpenAPI string `yaml:"openapi"`
	Info    struct {
		Title       string `yaml:"title"`
		Version     string `yaml:"version"`
		Description string `yaml:"description"`
	} `yaml:"info"`
	Servers []struct {
		URL         string `yaml:"url"`
		Description string `yaml:"description"`
	} `yaml:"servers"`
	Components struct {
		Schemas map[string]struct {
			Properties map[string]any `yaml:"properties"`
			Required   []string       `yaml:"required"`
		} `yaml:"schemas"`
		SecuritySchemes map[string]struct {
			Type   string `yaml:"type"`
			Scheme string `yaml:"scheme"`
		} `yaml:"securitySchemes"`
	} `yaml:"components"`
	Paths map[string]map[string]struct {
		OperationID string `yaml:"operationId"`
		Summary     string `yaml:"summary"`
		Description string `yaml:"description"`
	} `yaml:"paths"`
}

func TestOpenAPIGoldenFiles(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name               string
		committedPath      string
		marshal            func() ([]byte, error)
		expectedTitle      string
		expectedServerURL  string
		expectedOperations int
	}{
		{
			name:               "workload",
			committedPath:      filepath.Join("..", "..", "..", "api", "workload.openapi.yaml"),
			marshal:            api.MarshalWorkloadOpenAPIYAML,
			expectedTitle:      "Boveda Workload API",
			expectedServerURL:  "http://127.0.0.1:8443",
			expectedOperations: 16,
		},
		{
			name:               "admin",
			committedPath:      filepath.Join("..", "..", "..", "api", "admin.openapi.yaml"),
			marshal:            api.MarshalAdminOpenAPIYAML,
			expectedTitle:      "Boveda Admin API",
			expectedServerURL:  "http://127.0.0.1:8444",
			expectedOperations: 22,
		},
	}

	allOperationIDs := make(map[string]string)

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			generatedFirst, err := testCase.marshal()
			require.NoError(t, err)

			generatedSecond, err := testCase.marshal()
			require.NoError(t, err)
			assert.Equal(t, generatedFirst, generatedSecond, "generated OpenAPI YAML must be deterministic")

			committed, err := os.ReadFile(testCase.committedPath)
			require.NoError(t, err, "committed OpenAPI document missing at %s; run `task openapi`", testCase.committedPath)
			assert.Equal(
				t,
				string(committed),
				string(generatedFirst),
				"committed %s drifted from handlers; run `task openapi` to regenerate",
				testCase.committedPath,
			)

			var parsed openAPIDocument
			require.NoError(t, yaml.Unmarshal(committed, &parsed))

			assert.True(t, strings.HasPrefix(parsed.OpenAPI, "3.1."), "expected OpenAPI 3.1.x, got %q", parsed.OpenAPI)
			assert.Equal(t, testCase.expectedTitle, parsed.Info.Title)
			assert.NotEmpty(t, parsed.Info.Version)
			assert.Contains(t, parsed.Info.Description, "admin listener serves the union")

			require.Len(t, parsed.Servers, 1)
			assert.Equal(t, testCase.expectedServerURL, parsed.Servers[0].URL)

			require.Contains(t, parsed.Components.SecuritySchemes, "bearerAuth")
			assert.Equal(t, "http", parsed.Components.SecuritySchemes["bearerAuth"].Type)
			assert.Equal(t, "bearer", parsed.Components.SecuritySchemes["bearerAuth"].Scheme)
			assert.NotEmpty(t, parsed.Components.Schemas)

			if clientSecretSchema, ok := parsed.Components.Schemas["ClientSecretRecord"]; ok {
				assert.NotContains(t, clientSecretSchema.Properties, "hash", "ClientSecretRecord must not expose internal hash property")
				assert.NotContains(t, clientSecretSchema.Required, "hash", "ClientSecretRecord must not require internal hash property")
			}

			assert.NotEmpty(t, parsed.Paths)
			operationCount := 0
			for path, methods := range parsed.Paths {
				for method, operation := range methods {
					operationCount++
					assert.NotEmpty(t, operation.OperationID, "operation %s %s missing operationId", method, path)
					previousLocation, exists := allOperationIDs[operation.OperationID]
					assert.False(t, exists, "duplicate operationId %q at %s %s (previously seen at %s)", operation.OperationID, method, path, previousLocation)
					allOperationIDs[operation.OperationID] = testCase.name + ":" + method + " " + path
				}
			}
			assert.Equal(t, testCase.expectedOperations, operationCount)
		})
	}

	assert.Len(t, allOperationIDs, 38)
}

func TestRegisteredListenersDoNotServeOpenAPIOrDocs(t *testing.T) {
	t.Parallel()

	workloadMux := http.NewServeMux()
	workloadAPI := api.NewWorkloadAPI(workloadMux)
	api.RegisterWorkloadOperations(workloadAPI, api.Dependencies{}, model.ListenerWorkload)

	adminMux := http.NewServeMux()
	adminAPI := api.NewAdminAPI(adminMux)
	api.RegisterWorkloadOperations(adminAPI, api.Dependencies{}, model.ListenerAdmin)
	api.RegisterAdminOperations(adminAPI, api.Dependencies{}, model.ListenerAdmin)

	listeners := []struct {
		name string
		mux  *http.ServeMux
	}{
		{name: "workload", mux: workloadMux},
		{name: "admin", mux: adminMux},
	}

	disabledPaths := []string{
		"/openapi.yaml",
		"/openapi.json",
		"/docs",
	}

	for _, listener := range listeners {
		t.Run(listener.name, func(t *testing.T) {
			t.Parallel()

			for _, path := range disabledPaths {
				request := httptest.NewRequest(http.MethodGet, path, nil)
				recorder := httptest.NewRecorder()
				listener.mux.ServeHTTP(recorder, request)
				assert.Equal(t, http.StatusNotFound, recorder.Code, "expected 404 for %s on %s listener", path, listener.name)
			}
		})
	}
}
