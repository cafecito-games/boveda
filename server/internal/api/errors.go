// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/danielgtaylor/huma/v2"

	"github.com/cafecito-games/boveda/server/internal/model"
)

const (
	errCodeInternalError        = "internal_error"
	errCodeInvalidInput         = "invalid_input"
	errCodeUnauthorized         = "unauthorized"
	errCodeForbidden            = "forbidden"
	errCodeNotFound             = "not_found"
	errCodeAlreadyExists        = "already_exists"
	errCodeVersionConflict      = "version_conflict"
	errCodeFolderNotEmpty       = "folder_not_empty"
	errCodePlanConflict         = "plan_conflict"
	errCodePlanIndeterminate    = "plan_indeterminate"
	errCodePlanBlocked          = "plan_blocked"
	errCodeConflict             = "conflict"
	errCodeRequestTooLarge      = "request_too_large"
	errCodeUnsupportedMediaType = "unsupported_media_type"
	errCodeRateLimited          = "rate_limited"
	errCodeUnavailable          = "unavailable"
	errCodeRequestCanceled      = "request_canceled"
	errCodeTimeout              = "timeout"
	errCodeGeneric              = "error"

	internalServerErrorMessage = "internal server error"
	// requestCanceledMessage and requestTimeoutMessage replace the underlying
	// context error text so a cancelled request never echoes internal call paths.
	requestCanceledMessage = "request canceled by client"
	requestTimeoutMessage  = "request timed out"
)

// StatusClientClosedRequest is the non-standard 499 status recording that the caller
// disconnected before a response could be written. The caller is gone, so the status
// exists for logs and metrics rather than for the client: it keeps a hang-up out of the
// 5xx range, where it would be captured and logged as a server fault.
const StatusClientClosedRequest = model.StatusClientClosedRequest

type sentinelErrorMapping struct {
	sentinel error
	status   int
	code     string
}

// sentinelErrorMappings maps every server/internal/model sentinel error onto its
// exact HTTP status code and wire error code, matching model.HTTPStatusForError.
var sentinelErrorMappings = []sentinelErrorMapping{
	{sentinel: model.ErrInvalidInput, status: http.StatusBadRequest, code: errCodeInvalidInput},
	{sentinel: model.ErrUnauthorized, status: http.StatusUnauthorized, code: errCodeUnauthorized},
	{sentinel: model.ErrForbidden, status: http.StatusForbidden, code: errCodeForbidden},
	{sentinel: model.ErrNotFound, status: http.StatusNotFound, code: errCodeNotFound},
	{sentinel: model.ErrAlreadyExists, status: http.StatusConflict, code: errCodeAlreadyExists},
	{sentinel: model.ErrVersionConflict, status: http.StatusConflict, code: errCodeVersionConflict},
	{sentinel: model.ErrFolderNotEmpty, status: http.StatusConflict, code: errCodeFolderNotEmpty},
	{sentinel: model.ErrPlanConflict, status: http.StatusConflict, code: errCodePlanConflict},
	{sentinel: model.ErrPlanIndeterminate, status: http.StatusConflict, code: errCodePlanIndeterminate},
	{sentinel: model.ErrPlanBlocked, status: http.StatusConflict, code: errCodePlanBlocked},
	{sentinel: model.ErrRateLimited, status: http.StatusTooManyRequests, code: errCodeRateLimited},
	// A cancelled or expired request context is an outcome of the request, not a
	// server fault, so both map outside the 5xx-captured range for cancellation and
	// to an explicit timeout for a deadline.
	{sentinel: context.Canceled, status: StatusClientClosedRequest, code: errCodeRequestCanceled},
	{sentinel: context.DeadlineExceeded, status: http.StatusGatewayTimeout, code: errCodeTimeout},
}

// canonicalMessageForCode returns the fixed client-facing message for error codes whose
// underlying error text would otherwise leak internal call paths, and reports whether
// one applies.
func canonicalMessageForCode(code string) (string, bool) {
	switch code {
	case errCodeRequestCanceled:
		return requestCanceledMessage, true
	case errCodeTimeout:
		return requestTimeoutMessage, true
	default:
		return "", false
	}
}

// Error is the wire-compatible Boveda JSON error response implementing
// huma.StatusError and huma.ContentTypeFilter.
type Error struct {
	status    int
	Message   string `json:"error" doc:"Human-readable error message"`
	Code      string `json:"code" doc:"Stable machine-readable error code"`
	RequestID string `json:"request_id,omitempty" doc:"Request correlation identifier"`
}

var (
	_ huma.StatusError       = (*Error)(nil)
	_ huma.ContentTypeFilter = (*Error)(nil)
)

// Error satisfies the error interface.
func (e *Error) Error() string {
	return e.Message
}

// GetStatus satisfies huma.StatusError.
func (e *Error) GetStatus() int {
	return e.status
}

// ContentType satisfies huma.ContentTypeFilter so Huma always emits
// application/json rather than RFC 9457 application/problem+json.
func (e *Error) ContentType(_ string) string {
	return "application/json"
}

func init() {
	huma.NewError = func(status int, message string, errs ...error) huma.StatusError {
		return newBovedaError("", status, message, errs...)
	}
	huma.NewErrorWithContext = func(ctx huma.Context, status int, message string, errs ...error) huma.StatusError {
		requestID := ""
		var reqCtx context.Context
		if ctx != nil {
			reqCtx = ctx.Context()
			requestID = RequestIDFromContext(reqCtx)
		}
		bovedaErr := newBovedaError(requestID, status, message, errs...)
		recordErrorCode(reqCtx, bovedaErr.Code)
		return bovedaErr
	}
}

// StatusAndCodeForError converts a domain error into its HTTP status code and
// wire error code, matching model.HTTPStatusForError and server/handlers.go.
func StatusAndCodeForError(err error) (int, string) {
	if err == nil {
		return http.StatusOK, ""
	}
	var apiErr *model.APIError
	if errors.As(err, &apiErr) && apiErr.Status != 0 {
		code := apiErr.Code
		if code == "" {
			code = errCodeGeneric
		}
		return apiErr.Status, code
	}
	for _, mapping := range sentinelErrorMappings {
		if errors.Is(err, mapping.sentinel) {
			return mapping.status, mapping.code
		}
	}
	return http.StatusInternalServerError, errCodeInternalError
}

// MapError translates a domain error into a Boveda wire-compatible *Error,
// redacting 5xx messages to match server/handlers.go writeError behavior.
func MapError(ctx context.Context, err error) *Error {
	if err == nil {
		return nil
	}
	var existing *Error
	if errors.As(err, &existing) {
		if existing.RequestID == "" {
			if requestID := RequestIDFromContext(ctx); requestID != "" {
				copied := *existing
				copied.RequestID = requestID
				return &copied
			}
		}
		return existing
	}

	status, code := StatusAndCodeForError(err)
	message := err.Error()
	switch canonical, ok := canonicalMessageForCode(code); {
	case ok:
		message = canonical
	case status >= http.StatusInternalServerError:
		message = internalServerErrorMessage
	}
	return &Error{
		status:    status,
		Message:   message,
		Code:      code,
		RequestID: RequestIDFromContext(ctx),
	}
}

// NewError creates a Boveda *Error with an explicit HTTP status, code, and message.
func NewError(ctx context.Context, status int, code, message string) *Error {
	if code == "" {
		code = codeForHTTPStatus(status)
	}
	return &Error{
		status:    status,
		Message:   message,
		Code:      code,
		RequestID: RequestIDFromContext(ctx),
	}
}

func newBovedaError(requestID string, status int, message string, errs ...error) *Error {
	for _, err := range errs {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			return &Error{
				status:    http.StatusRequestEntityTooLarge,
				Message:   "request body exceeds configured limit",
				Code:      errCodeRequestTooLarge,
				RequestID: requestID,
			}
		}
	}

	// If Huma wrapped a raw non-StatusError returned by a handler, delegate to
	// our domain error mapper so typed model errors keep their status and code.
	if status == http.StatusInternalServerError && len(errs) == 1 && errs[0] != nil {
		var mappedStatus int
		var mappedCode string
		mappedStatus, mappedCode = StatusAndCodeForError(errs[0])
		if mappedStatus != http.StatusInternalServerError {
			return &Error{
				status:    mappedStatus,
				Message:   errs[0].Error(),
				Code:      mappedCode,
				RequestID: requestID,
			}
		}
	}

	// Coerce Huma's 422 Unprocessable Entity validation failures to 400 Bad
	// Request with code "invalid_input" to preserve Boveda's wire contract.
	if status == http.StatusUnprocessableEntity {
		status = http.StatusBadRequest
	}

	code := codeForHTTPStatus(status)
	formattedMessage := formatErrorMessage(status, message, errs)
	return &Error{
		status:    status,
		Message:   formattedMessage,
		Code:      code,
		RequestID: requestID,
	}
}

func codeForHTTPStatus(status int) string {
	switch status {
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		return errCodeInvalidInput
	case http.StatusUnauthorized:
		return errCodeUnauthorized
	case http.StatusForbidden:
		return errCodeForbidden
	case http.StatusNotFound:
		return errCodeNotFound
	case http.StatusConflict:
		return errCodeConflict
	case http.StatusRequestEntityTooLarge:
		return errCodeRequestTooLarge
	case http.StatusUnsupportedMediaType:
		return errCodeUnsupportedMediaType
	case http.StatusTooManyRequests:
		return errCodeRateLimited
	case http.StatusServiceUnavailable:
		return errCodeUnavailable
	case StatusClientClosedRequest:
		return errCodeRequestCanceled
	case http.StatusGatewayTimeout:
		return errCodeTimeout
	default:
		if status >= http.StatusInternalServerError {
			return errCodeInternalError
		}
		return errCodeGeneric
	}
}

func formatErrorMessage(status int, message string, errs []error) string {
	if canonical, ok := canonicalMessageForCode(codeForHTTPStatus(status)); ok {
		return canonical
	}
	if status >= http.StatusInternalServerError && status != http.StatusServiceUnavailable {
		return internalServerErrorMessage
	}

	details := make([]string, 0, len(errs))
	for _, err := range errs {
		if err == nil {
			continue
		}
		// Never echo ErrorDetail.Value because it may contain secret input bytes.
		if detailer, ok := err.(huma.ErrorDetailer); ok {
			if detail := detailer.ErrorDetail(); detail != nil {
				switch {
				case detail.Message != "" && detail.Location != "":
					details = append(details, fmt.Sprintf("%s (%s)", detail.Message, detail.Location))
				case detail.Message != "":
					details = append(details, detail.Message)
				}
				continue
			}
		}
		if text := strings.TrimSpace(err.Error()); text != "" {
			details = append(details, text)
		}
	}

	trimmed := strings.TrimSpace(message)
	if len(details) > 0 {
		joined := strings.Join(details, "; ")
		if trimmed != "" {
			return trimmed + ": " + joined
		}
		return joined
	}
	if trimmed != "" {
		return trimmed
	}
	if statusText := http.StatusText(status); statusText != "" {
		return strings.ToLower(statusText)
	}
	return errCodeGeneric
}
