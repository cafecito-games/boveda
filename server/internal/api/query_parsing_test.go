// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/danielgtaylor/huma/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cafecito-games/boveda/server/internal/api"
	"github.com/cafecito-games/boveda/server/internal/model"
)

type boolQueryCase struct {
	name          string
	rawQuery      string
	expectValid   bool
	expectedValue bool
}

func standardBoolQueryCases(param string) []boolQueryCase {
	return []boolQueryCase{
		{name: "omitted", rawQuery: "", expectValid: true, expectedValue: false},
		{name: "empty", rawQuery: param + "=", expectValid: true, expectedValue: false},
		{name: "key_only", rawQuery: param, expectValid: true, expectedValue: false},
		{name: "whitespace_only", rawQuery: param + "=%20%20", expectValid: true, expectedValue: false},
		{name: "1", rawQuery: param + "=1", expectValid: true, expectedValue: true},
		{name: "t", rawQuery: param + "=t", expectValid: true, expectedValue: true},
		{name: "T", rawQuery: param + "=T", expectValid: true, expectedValue: true},
		{name: "TRUE", rawQuery: param + "=TRUE", expectValid: true, expectedValue: true},
		{name: "true", rawQuery: param + "=true", expectValid: true, expectedValue: true},
		{name: "True", rawQuery: param + "=True", expectValid: true, expectedValue: true},
		{name: "padded_true", rawQuery: param + "=%20true%20", expectValid: true, expectedValue: true},
		{name: "padded_1", rawQuery: param + "=%201%20", expectValid: true, expectedValue: true},
		{name: "0", rawQuery: param + "=0", expectValid: true, expectedValue: false},
		{name: "f", rawQuery: param + "=f", expectValid: true, expectedValue: false},
		{name: "F", rawQuery: param + "=F", expectValid: true, expectedValue: false},
		{name: "FALSE", rawQuery: param + "=FALSE", expectValid: true, expectedValue: false},
		{name: "false", rawQuery: param + "=false", expectValid: true, expectedValue: false},
		{name: "False", rawQuery: param + "=False", expectValid: true, expectedValue: false},
		{name: "padded_false", rawQuery: param + "=%20false%20", expectValid: true, expectedValue: false},
		{name: "padded_0", rawQuery: param + "=%200%20", expectValid: true, expectedValue: false},
		{name: "invalid_yes", rawQuery: param + "=yes", expectValid: false},
		{name: "invalid_no", rawQuery: param + "=no", expectValid: false},
		{name: "invalid_2", rawQuery: param + "=2", expectValid: false},
		{name: "invalid_neg1", rawQuery: param + "=-1", expectValid: false},
		{name: "invalid_maybe", rawQuery: param + "=maybe", expectValid: false},
		{name: "invalid_padded_maybe", rawQuery: param + "=%20maybe%20", expectValid: false},
		{name: "invalid_on", rawQuery: param + "=on", expectValid: false},
		{name: "invalid_off", rawQuery: param + "=off", expectValid: false},
		{name: "invalid_text", rawQuery: param + "=notabool", expectValid: false},
	}
}

func assertBovedaInvalidInputError(t *testing.T, status int, contentType string, body []byte) {
	t.Helper()
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "application/json", contentType)

	var raw map[string]any
	require.NoError(t, json.Unmarshal(body, &raw))
	assert.Equal(t, "invalid_input", raw["code"])
	assert.Equal(t, "req_api_test", raw["request_id"])
	errMessage, ok := raw["error"].(string)
	require.True(t, ok, "error field must be a string")
	assert.NotEmpty(t, errMessage)
	assert.NotContains(t, raw, "errors")
	assert.NotContains(t, raw, "status")
	assert.NotContains(t, raw, "title")
	assert.NotContains(t, raw, "detail")
}

func TestWorkloadQueryBoolParsing(t *testing.T) {
	t.Parallel()

	harness := newWorkloadTestHarness(t, model.ListenerAdmin, nil)
	ctx := context.Background()

	_, err := harness.vault.CreateProject(ctx, harness.adminCaller, model.CreateProjectRequest{
		Slug:         "qp",
		Environments: []string{"prod"},
	})
	require.NoError(t, err)

	_, err = harness.vault.CreateFolder(ctx, harness.adminCaller, "qp", "prod", "/parent/child")
	require.NoError(t, err)

	_, err = harness.vault.PutSecret(ctx, harness.adminCaller, "qp", "prod", "root_key", model.PutSecretRequest{
		Path:  "/",
		Value: "root-secret-val",
	})
	require.NoError(t, err)

	_, err = harness.vault.PutSecret(ctx, harness.adminCaller, "qp", "prod", "nested_key", model.PutSecretRequest{
		Path:  "/parent/child",
		Value: "nested-secret-val",
	})
	require.NoError(t, err)

	t.Run("listFolders recursive", func(t *testing.T) {
		for _, tc := range standardBoolQueryCases("recursive") {
			t.Run(tc.name, func(t *testing.T) {
				target := "/v1/projects/qp/envs/prod/folders?path=/"
				if tc.rawQuery != "" {
					target += "&" + tc.rawQuery
				}
				rec := harness.doRequest(t, http.MethodGet, target, testBootstrapAdminToken, nil)
				if !tc.expectValid {
					assertBovedaInvalidInputError(t, rec.Code, rec.Header().Get("Content-Type"), rec.Body.Bytes())
					return
				}
				require.Equal(t, http.StatusOK, rec.Code)
				var resp model.ListFoldersResponse
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
				hasChild := false
				for _, folder := range resp.Folders {
					if folder.Path == "/parent/child" {
						hasChild = true
					}
				}
				assert.Equal(t, tc.expectedValue, hasChild)
			})
		}
	})

	t.Run("listSecrets recursive", func(t *testing.T) {
		for _, tc := range standardBoolQueryCases("recursive") {
			t.Run(tc.name, func(t *testing.T) {
				target := "/v1/projects/qp/envs/prod/secrets?path=/"
				if tc.rawQuery != "" {
					target += "&" + tc.rawQuery
				}
				rec := harness.doRequest(t, http.MethodGet, target, testBootstrapAdminToken, nil)
				if !tc.expectValid {
					assertBovedaInvalidInputError(t, rec.Code, rec.Header().Get("Content-Type"), rec.Body.Bytes())
					return
				}
				require.Equal(t, http.StatusOK, rec.Code)
				var resp model.ListSecretsResponse
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
				assert.Equal(t, tc.expectedValue, resp.Recursive)
				if tc.expectedValue {
					assert.Len(t, resp.Secrets, 2)
				} else {
					assert.Len(t, resp.Secrets, 1)
				}
			})
		}
	})

	t.Run("listSecrets include_values", func(t *testing.T) {
		for _, tc := range standardBoolQueryCases("include_values") {
			t.Run(tc.name, func(t *testing.T) {
				target := "/v1/projects/qp/envs/prod/secrets?path=/"
				if tc.rawQuery != "" {
					target += "&" + tc.rawQuery
				}
				rec := harness.doRequest(t, http.MethodGet, target, testBootstrapAdminToken, nil)
				if !tc.expectValid {
					assertBovedaInvalidInputError(t, rec.Code, rec.Header().Get("Content-Type"), rec.Body.Bytes())
					return
				}
				require.Equal(t, http.StatusOK, rec.Code)
				var resp model.ListSecretsResponse
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
				require.Len(t, resp.Secrets, 1)
				if tc.expectedValue {
					assert.Equal(t, "root-secret-val", resp.Secrets[0].Value)
				} else {
					assert.Empty(t, resp.Secrets[0].Value)
				}
			})
		}
	})

	t.Run("listSecretVersions include_values", func(t *testing.T) {
		for _, tc := range standardBoolQueryCases("include_values") {
			t.Run(tc.name, func(t *testing.T) {
				target := "/v1/projects/qp/envs/prod/secrets/root_key/versions?path=/"
				if tc.rawQuery != "" {
					target += "&" + tc.rawQuery
				}
				rec := harness.doRequest(t, http.MethodGet, target, testBootstrapAdminToken, nil)
				if !tc.expectValid {
					assertBovedaInvalidInputError(t, rec.Code, rec.Header().Get("Content-Type"), rec.Body.Bytes())
					return
				}
				require.Equal(t, http.StatusOK, rec.Code)
				var resp model.ListSecretVersionsResponse
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
				require.Len(t, resp.Versions, 1)
				if tc.expectedValue {
					assert.Equal(t, "root-secret-val", resp.Versions[0].Value)
				} else {
					assert.Empty(t, resp.Versions[0].Value)
				}
			})
		}
	})

	t.Run("deleteFolder recursive", func(t *testing.T) {
		for _, tc := range standardBoolQueryCases("recursive") {
			t.Run(tc.name, func(t *testing.T) {
				// Use a fresh subfolder per test case so truthy deletes don't interfere.
				folderPath := "/del_" + tc.name
				_, createErr := harness.vault.CreateFolder(ctx, harness.adminCaller, "qp", "prod", folderPath+"/sub")
				require.NoError(t, createErr)

				target := "/v1/projects/qp/envs/prod/folders?path=" + folderPath
				if tc.rawQuery != "" {
					target += "&" + tc.rawQuery
				}
				rec := harness.doRequest(t, http.MethodDelete, target, testBootstrapAdminToken, nil)
				if !tc.expectValid {
					assertBovedaInvalidInputError(t, rec.Code, rec.Header().Get("Content-Type"), rec.Body.Bytes())
					return
				}
				if tc.expectedValue {
					assert.Equal(t, http.StatusNoContent, rec.Code)
				} else {
					assert.Equal(t, http.StatusConflict, rec.Code)
					var errResp model.ErrorResponse
					require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &errResp))
					assert.Equal(t, "folder_not_empty", errResp.Code)
				}
			})
		}
	})
}

func TestWorkloadQueryVersionAndPathParsing(t *testing.T) {
	t.Parallel()

	harness := newWorkloadTestHarness(t, model.ListenerAdmin, nil)
	ctx := context.Background()

	_, err := harness.vault.CreateProject(ctx, harness.adminCaller, model.CreateProjectRequest{
		Slug:         "qv",
		Environments: []string{"prod"},
	})
	require.NoError(t, err)

	_, err = harness.vault.PutSecret(ctx, harness.adminCaller, "qv", "prod", "api_key", model.PutSecretRequest{
		Path:  "/",
		Value: "val-v1",
	})
	require.NoError(t, err)
	_, err = harness.vault.PutSecret(ctx, harness.adminCaller, "qv", "prod", "api_key", model.PutSecretRequest{
		Path:  "/",
		Value: "val-v2",
	})
	require.NoError(t, err)

	t.Run("getSecret version", func(t *testing.T) {
		versionTests := []struct {
			name           string
			query          string
			expectedStatus int
			expectedCode   string
			expectedValue  string
		}{
			{name: "omitted", query: "", expectedStatus: http.StatusOK, expectedValue: "val-v2"},
			{name: "empty", query: "&version=", expectedStatus: http.StatusOK, expectedValue: "val-v2"},
			{name: "latest", query: "&version=latest", expectedStatus: http.StatusOK, expectedValue: "val-v2"},
			{name: "version_1", query: "&version=1", expectedStatus: http.StatusOK, expectedValue: "val-v1"},
			{name: "version_2", query: "&version=2", expectedStatus: http.StatusOK, expectedValue: "val-v2"},
			{name: "version_0_invalid", query: "&version=0", expectedStatus: http.StatusBadRequest, expectedCode: "invalid_input"},
			{name: "version_neg1_invalid", query: "&version=-1", expectedStatus: http.StatusBadRequest, expectedCode: "invalid_input"},
			{name: "version_alpha_invalid", query: "&version=abc", expectedStatus: http.StatusBadRequest, expectedCode: "invalid_input"},
			{name: "version_float_invalid", query: "&version=1.5", expectedStatus: http.StatusBadRequest, expectedCode: "invalid_input"},
			{name: "version_99_not_found", query: "&version=99", expectedStatus: http.StatusNotFound, expectedCode: "not_found"},
		}

		for _, tc := range versionTests {
			t.Run(tc.name, func(t *testing.T) {
				target := "/v1/projects/qv/envs/prod/secrets/api_key?path=/" + tc.query
				rec := harness.doRequest(t, http.MethodGet, target, testBootstrapAdminToken, nil)
				require.Equal(t, tc.expectedStatus, rec.Code)
				if tc.expectedStatus == http.StatusOK {
					var item model.SecretItem
					require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &item))
					assert.Equal(t, tc.expectedValue, item.Value)
				} else {
					var errResp model.ErrorResponse
					require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &errResp))
					assert.Equal(t, tc.expectedCode, errResp.Code)
				}
			})
		}
	})

	t.Run("deleteFolder required path", func(t *testing.T) {
		pathTests := []struct {
			name   string
			target string
		}{
			{name: "missing_path", target: "/v1/projects/qv/envs/prod/folders"},
			{name: "empty_path", target: "/v1/projects/qv/envs/prod/folders?path="},
			{name: "whitespace_path", target: "/v1/projects/qv/envs/prod/folders?path=%20%20"},
		}

		for _, tc := range pathTests {
			t.Run(tc.name, func(t *testing.T) {
				rec := harness.doRequest(t, http.MethodDelete, tc.target, testBootstrapAdminToken, nil)
				assertBovedaInvalidInputError(t, rec.Code, rec.Header().Get("Content-Type"), rec.Body.Bytes())
			})
		}
	})
}

func TestWorkloadQueryBoolOpenAPISchemaType(t *testing.T) {
	t.Parallel()

	mux := http.NewServeMux()
	humaAPI := api.NewWorkloadAPI(mux)
	api.RegisterWorkloadOperations(humaAPI, api.Dependencies{}, model.ListenerWorkload)

	spec := humaAPI.OpenAPI()
	require.NotNil(t, spec)

	expectedBoolParams := map[string][]string{
		"listFolders":        {"recursive"},
		"deleteFolder":       {"recursive"},
		"listSecrets":        {"recursive", "include_values"},
		"listSecretVersions": {"include_values"},
	}

	foundOps := make(map[string]bool)
	for _, pathItem := range spec.Paths {
		for _, op := range []*huma.Operation{pathItem.Get, pathItem.Delete} {
			if op == nil {
				continue
			}
			expectedNames, tracked := expectedBoolParams[op.OperationID]
			if !tracked {
				continue
			}
			foundOps[op.OperationID] = true
			paramsByName := make(map[string]*huma.Param, len(op.Parameters))
			for _, param := range op.Parameters {
				if param.In == "query" {
					paramsByName[param.Name] = param
				}
			}
			for _, name := range expectedNames {
				param, ok := paramsByName[name]
				require.True(t, ok, "operation %s missing query param %q", op.OperationID, name)
				require.NotNil(t, param.Schema, "operation %s query param %q missing schema", op.OperationID, name)
				assert.Equal(t, huma.TypeBoolean, param.Schema.Type, "operation %s query param %q must have OpenAPI type boolean", op.OperationID, name)
			}
		}
	}
	assert.Len(t, foundOps, len(expectedBoolParams))
}
