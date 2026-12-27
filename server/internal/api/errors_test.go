// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package api_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/danielgtaylor/huma/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cafecito-games/boveda/server/internal/api"
	"github.com/cafecito-games/boveda/server/internal/model"
)

func TestModelErrorMappings(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name            string
		err             error
		requestID       string
		expectedStatus  int
		expectedCode    string
		expectedMessage string
	}{
		{
			name:            "ErrInvalidInput",
			err:             fmt.Errorf("%w: path is required", model.ErrInvalidInput),
			requestID:       "req_invalid",
			expectedStatus:  http.StatusBadRequest,
			expectedCode:    "invalid_input",
			expectedMessage: "invalid input: path is required",
		},
		{
			name:            "ErrUnauthorized",
			err:             fmt.Errorf("%w: missing bearer token", model.ErrUnauthorized),
			requestID:       "req_unauth",
			expectedStatus:  http.StatusUnauthorized,
			expectedCode:    "unauthorized",
			expectedMessage: "unauthorized: missing bearer token",
		},
		{
			name:            "ErrForbidden",
			err:             fmt.Errorf("%w: policy denied", model.ErrForbidden),
			requestID:       "req_forbidden",
			expectedStatus:  http.StatusForbidden,
			expectedCode:    "forbidden",
			expectedMessage: "forbidden: policy denied",
		},
		{
			name:            "ErrNotFound",
			err:             fmt.Errorf("%w: secret DB_PASSWORD", model.ErrNotFound),
			requestID:       "req_notfound",
			expectedStatus:  http.StatusNotFound,
			expectedCode:    "not_found",
			expectedMessage: "not found: secret DB_PASSWORD",
		},
		{
			name:            "ErrAlreadyExists",
			err:             fmt.Errorf("%w: project app", model.ErrAlreadyExists),
			requestID:       "req_exists",
			expectedStatus:  http.StatusConflict,
			expectedCode:    "already_exists",
			expectedMessage: "already exists: project app",
		},
		{
			name:            "ErrVersionConflict",
			err:             fmt.Errorf("%w: expected version 2", model.ErrVersionConflict),
			requestID:       "req_version",
			expectedStatus:  http.StatusConflict,
			expectedCode:    "version_conflict",
			expectedMessage: "version conflict: expected version 2",
		},
		{
			name:            "ErrFolderNotEmpty",
			err:             fmt.Errorf("%w: folder /prod", model.ErrFolderNotEmpty),
			requestID:       "req_folder",
			expectedStatus:  http.StatusConflict,
			expectedCode:    "folder_not_empty",
			expectedMessage: "folder not empty: folder /prod",
		},
		{
			name:            "ErrRateLimited",
			err:             fmt.Errorf("%w: too many requests", model.ErrRateLimited),
			requestID:       "req_rate",
			expectedStatus:  http.StatusTooManyRequests,
			expectedCode:    "rate_limited",
			expectedMessage: "rate limited: too many requests",
		},
		{
			name:            "APIError custom status and code",
			err:             model.NewAPIError(http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds configured limit", nil),
			requestID:       "req_large",
			expectedStatus:  http.StatusRequestEntityTooLarge,
			expectedCode:    "request_too_large",
			expectedMessage: "request body exceeds configured limit",
		},
		{
			name:            "APIError empty code defaults to error",
			err:             model.NewAPIError(http.StatusBadRequest, "", "custom bad request", nil),
			requestID:       "req_emptycode",
			expectedStatus:  http.StatusBadRequest,
			expectedCode:    "error",
			expectedMessage: "custom bad request",
		},
		{
			name:            "APIError 5xx message is redacted",
			err:             model.NewAPIError(http.StatusInternalServerError, "storage_failure", "secret s3 credentials leaked", nil),
			requestID:       "req_5xx_api",
			expectedStatus:  http.StatusInternalServerError,
			expectedCode:    "storage_failure",
			expectedMessage: "internal server error",
		},
		{
			name:            "Caller cancellation maps to 499 request_canceled",
			err:             context.Canceled,
			requestID:       "req_canceled",
			expectedStatus:  api.StatusClientClosedRequest,
			expectedCode:    "request_canceled",
			expectedMessage: "request canceled by client",
		},
		{
			name:            "Wrapped caller cancellation maps to 499 request_canceled",
			err:             fmt.Errorf("audit query list archives: %w", context.Canceled),
			requestID:       "req_canceled_wrapped",
			expectedStatus:  api.StatusClientClosedRequest,
			expectedCode:    "request_canceled",
			expectedMessage: "request canceled by client",
		},
		{
			name:            "Deadline exceeded maps to 504 timeout",
			err:             context.DeadlineExceeded,
			requestID:       "req_deadline",
			expectedStatus:  http.StatusGatewayTimeout,
			expectedCode:    "timeout",
			expectedMessage: "request timed out",
		},
		{
			name:            "Wrapped deadline exceeded maps to 504 timeout",
			err:             fmt.Errorf("audit query get %q: %w", "audit/2026/12/25/batch.jsonl.zst", context.DeadlineExceeded),
			requestID:       "req_deadline_wrapped",
			expectedStatus:  http.StatusGatewayTimeout,
			expectedCode:    "timeout",
			expectedMessage: "request timed out",
		},
		{
			name:            "Unknown error maps to 500 internal_error and redacts message",
			err:             errors.New("database connection refused at /var/secret/path"),
			requestID:       "req_unknown",
			expectedStatus:  http.StatusInternalServerError,
			expectedCode:    "internal_error",
			expectedMessage: "internal server error",
		},
		{
			name:            "Empty request_id is omitted from JSON",
			err:             model.ErrNotFound,
			requestID:       "",
			expectedStatus:  http.StatusNotFound,
			expectedCode:    "not_found",
			expectedMessage: "not found",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Verify 100% parity with model.HTTPStatusForError.
			modelStatus, modelCode := model.HTTPStatusForError(tc.err)
			apiStatus, apiCode := api.StatusAndCodeForError(tc.err)
			assert.Equal(t, modelStatus, apiStatus)
			assert.Equal(t, modelCode, apiCode)

			mux := http.NewServeMux()
			humaAPI := api.NewWorkloadAPI(mux)

			type emptyInput struct{}
			type emptyOutput struct{}

			huma.Register(humaAPI, huma.Operation{
				OperationID: "testError",
				Method:      http.MethodGet,
				Path:        "/v1/test-error",
			}, func(ctx context.Context, _ *emptyInput) (*emptyOutput, error) {
				return nil, api.MapError(ctx, tc.err)
			})

			request := httptest.NewRequest(http.MethodGet, "/v1/test-error", nil)
			if tc.requestID != "" {
				request = request.WithContext(api.WithRequestID(request.Context(), tc.requestID))
			}
			recorder := httptest.NewRecorder()
			mux.ServeHTTP(recorder, request)

			assert.Equal(t, tc.expectedStatus, recorder.Code)
			assert.Equal(t, "application/json", recorder.Header().Get("Content-Type"))

			var raw map[string]any
			require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &raw))

			expectedKeys := map[string]any{
				"error": tc.expectedMessage,
				"code":  tc.expectedCode,
			}
			if tc.requestID != "" {
				expectedKeys["request_id"] = tc.requestID
			}
			assert.Equal(t, expectedKeys, raw)
		})
	}
}

func TestHumaValidationAndDomainErrorsWireShape(t *testing.T) {
	t.Parallel()

	type testBody struct {
		Name  string `json:"name" required:"true"`
		Count int    `json:"count,omitempty"`
	}
	type testInput struct {
		Recursive bool     `query:"recursive"`
		Limit     int      `query:"limit"`
		Body      testBody `required:"true"`
	}
	type testOutput struct {
		Body struct {
			OK bool `json:"ok"`
		}
	}

	newTestMux := func(maxBodyBytes int64, handlerErr error) http.Handler {
		mux := http.NewServeMux()
		humaAPI := api.NewWorkloadAPI(mux)
		huma.Register(humaAPI, huma.Operation{
			OperationID: "testValidation",
			Method:      http.MethodPost,
			Path:        "/v1/test-validation",
		}, func(_ context.Context, _ *testInput) (*testOutput, error) {
			if handlerErr != nil {
				return nil, handlerErr
			}
			out := &testOutput{}
			out.Body.OK = true
			return out, nil
		})
		return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			ctx := api.WithRequestID(request.Context(), "req_validation_42")
			if maxBodyBytes > 0 && request.Body != nil {
				request.Body = http.MaxBytesReader(writer, request.Body, maxBodyBytes)
			}
			mux.ServeHTTP(writer, request.WithContext(ctx))
		})
	}

	tests := []struct {
		name           string
		target         string
		body           string
		maxBodyBytes   int64
		handlerErr     error
		expectedStatus int
		expectedCode   string
		forbidSubstr   string
	}{
		{
			name:           "missing required field",
			target:         "/v1/test-validation",
			body:           `{"count": 5}`,
			expectedStatus: http.StatusBadRequest,
			expectedCode:   "invalid_input",
		},
		{
			name:           "wrong field type does not echo raw value",
			target:         "/v1/test-validation",
			body:           `{"name": "demo", "count": "super-secret-value"}`,
			expectedStatus: http.StatusBadRequest,
			expectedCode:   "invalid_input",
			forbidSubstr:   "super-secret-value",
		},
		{
			name:           "invalid JSON syntax",
			target:         "/v1/test-validation",
			body:           `{"name": `,
			expectedStatus: http.StatusBadRequest,
			expectedCode:   "invalid_input",
		},
		{
			name:           "empty body when required",
			target:         "/v1/test-validation",
			body:           ``,
			expectedStatus: http.StatusBadRequest,
			expectedCode:   "invalid_input",
		},
		{
			name:           "bad integer query parameter",
			target:         "/v1/test-validation?limit=notanint",
			body:           `{"name": "demo"}`,
			expectedStatus: http.StatusBadRequest,
			expectedCode:   "invalid_input",
		},
		{
			name:           "bad boolean query parameter",
			target:         "/v1/test-validation?recursive=maybe",
			body:           `{"name": "demo"}`,
			expectedStatus: http.StatusBadRequest,
			expectedCode:   "invalid_input",
		},
		{
			name:           "request body exceeds MaxBytesReader limit",
			target:         "/v1/test-validation",
			body:           `{"name": "` + strings.Repeat("a", 256) + `"}`,
			maxBodyBytes:   64,
			expectedStatus: http.StatusRequestEntityTooLarge,
			expectedCode:   "request_too_large",
		},
		{
			name:           "raw model error returned by handler is mapped via NewErrorWithContext",
			target:         "/v1/test-validation",
			body:           `{"name": "demo"}`,
			handlerErr:     fmt.Errorf("%w: access denied", model.ErrForbidden),
			expectedStatus: http.StatusForbidden,
			expectedCode:   "forbidden",
		},
		{
			name:           "raw unknown error returned by handler is redacted",
			target:         "/v1/test-validation",
			body:           `{"name": "demo"}`,
			handlerErr:     errors.New("sensitive backend error detail"),
			expectedStatus: http.StatusInternalServerError,
			expectedCode:   "internal_error",
			forbidSubstr:   "sensitive backend error detail",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			handler := newTestMux(tc.maxBodyBytes, tc.handlerErr)
			request := httptest.NewRequest(http.MethodPost, tc.target, strings.NewReader(tc.body))
			request.Header.Set("Content-Type", "application/json")
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)

			assert.Equal(t, tc.expectedStatus, recorder.Code)
			contentType := recorder.Header().Get("Content-Type")
			assert.Equal(t, "application/json", contentType)
			assert.NotContains(t, contentType, "problem+json")

			var raw map[string]any
			require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &raw))

			// Strictly assert the Boveda wire shape: only error, code, request_id.
			assert.Len(t, raw, 3)
			assert.Equal(t, tc.expectedCode, raw["code"])
			assert.Equal(t, "req_validation_42", raw["request_id"])
			errMessage, ok := raw["error"].(string)
			require.True(t, ok, "error field must be a string")
			assert.NotEmpty(t, errMessage)

			// Ensure RFC 7807 / Huma default fields never leak.
			assert.NotContains(t, raw, "errors")
			assert.NotContains(t, raw, "status")
			assert.NotContains(t, raw, "title")
			assert.NotContains(t, raw, "detail")
			assert.NotContains(t, raw, "type")

			if tc.forbidSubstr != "" {
				assert.NotContains(t, errMessage, tc.forbidSubstr)
			}
		})
	}
}
