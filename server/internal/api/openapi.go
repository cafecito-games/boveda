// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package api

import (
	"fmt"
	"net/http"
	"slices"

	"github.com/danielgtaylor/huma/v2"

	"github.com/cafecito-games/boveda/server/internal/model"
)

// WorkloadOpenAPISpec constructs the OpenAPI 3.1 specification for the
// workload operation group without starting any network listener or vault.
func WorkloadOpenAPISpec() *huma.OpenAPI {
	mux := http.NewServeMux()
	humaAPI := NewWorkloadAPI(mux)
	RegisterWorkloadOperations(humaAPI, Dependencies{}, model.ListenerWorkload)
	return humaAPI.OpenAPI()
}

// AdminOpenAPISpec constructs the OpenAPI 3.1 specification for the
// admin operation group without starting any network listener or vault.
func AdminOpenAPISpec() *huma.OpenAPI {
	mux := http.NewServeMux()
	humaAPI := NewAdminAPI(mux)
	RegisterAdminOperations(humaAPI, Dependencies{}, model.ListenerAdmin)
	spec := humaAPI.OpenAPI()
	sanitizeAdminOpenAPISpec(spec)
	return spec
}

// sanitizeAdminOpenAPISpec removes storage-only fields that are stripped by
// Identity.Sanitized() before any HTTP response is serialized.
func sanitizeAdminOpenAPISpec(spec *huma.OpenAPI) {
	if spec == nil || spec.Components == nil || spec.Components.Schemas == nil {
		return
	}
	clientSecretSchema, ok := spec.Components.Schemas.Map()["ClientSecretRecord"]
	if !ok || clientSecretSchema == nil {
		return
	}
	delete(clientSecretSchema.Properties, "hash")
	clientSecretSchema.Required = slices.DeleteFunc(clientSecretSchema.Required, func(field string) bool {
		return field == "hash"
	})
}

// MarshalWorkloadOpenAPIYAML marshals the workload operation group OpenAPI 3.1
// specification to deterministic YAML.
func MarshalWorkloadOpenAPIYAML() ([]byte, error) {
	data, err := WorkloadOpenAPISpec().YAML()
	if err != nil {
		return nil, fmt.Errorf("marshal workload OpenAPI YAML: %w", err)
	}
	return data, nil
}

// MarshalAdminOpenAPIYAML marshals the admin operation group OpenAPI 3.1
// specification to deterministic YAML.
func MarshalAdminOpenAPIYAML() ([]byte, error) {
	data, err := AdminOpenAPISpec().YAML()
	if err != nil {
		return nil, fmt.Errorf("marshal admin OpenAPI YAML: %w", err)
	}
	return data, nil
}
