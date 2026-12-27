// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package api

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestHandleAdminErrorCallerCancellationIsNotAServerFault pins the contract that a
// caller hanging up is reported as a client outcome: it must not be logged at Error
// level, because that level is reserved for genuine server faults and an admin client
// timeout would otherwise crowd real faults out of the logs.
func TestHandleAdminErrorCallerCancellationIsNotAServerFault(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		err            error
		expectedStatus int
		expectedCode   string
		expectErrorLog bool
	}{
		{
			name:           "caller cancellation",
			err:            fmt.Errorf("audit query list archives: %w", context.Canceled),
			expectedStatus: StatusClientClosedRequest,
			expectedCode:   errCodeRequestCanceled,
			expectErrorLog: false,
		},
		{
			name:           "server deadline still reports a fault",
			err:            fmt.Errorf("audit query list archives: %w", context.DeadlineExceeded),
			expectedStatus: http.StatusGatewayTimeout,
			expectedCode:   errCodeTimeout,
			expectErrorLog: true,
		},
		{
			name:           "genuine server fault",
			err:            errors.New("storage backend unreachable"),
			expectedStatus: http.StatusInternalServerError,
			expectedCode:   errCodeInternalError,
			expectErrorLog: true,
		},
	}

	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			var logBuffer bytes.Buffer
			deps := Dependencies{
				Logger: slog.New(slog.NewTextHandler(&logBuffer, &slog.HandlerOptions{Level: slog.LevelDebug})),
			}

			mapped := handleAdminError(context.Background(), deps, http.MethodGet, "/v1/admin/audit", testCase.err)
			require.Error(t, mapped)

			var apiError *Error
			require.ErrorAs(t, mapped, &apiError)
			assert.Equal(t, testCase.expectedStatus, apiError.GetStatus())
			assert.Equal(t, testCase.expectedCode, apiError.Code)

			loggedAtError := strings.Contains(logBuffer.String(), "HTTP handler internal error")
			assert.Equal(t, testCase.expectErrorLog, loggedAtError,
				"unexpected Error-level logging for %q; log was: %s", testCase.name, logBuffer.String())
		})
	}
}
