// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package model

import (
	"context"
	"errors"
	"net/http"
)

// Sentinel errors mapped deterministically onto HTTP statuses and CLI exit codes.
var (
	ErrNotFound          = errors.New("not found")
	ErrAlreadyExists     = errors.New("already exists")
	ErrVersionConflict   = errors.New("version conflict")
	ErrFolderNotEmpty    = errors.New("folder not empty")
	ErrPlanConflict      = errors.New("plan conflict")
	ErrPlanIndeterminate = errors.New("plan indeterminate")
	ErrPlanBlocked       = errors.New("plan blocked")
	ErrUnauthorized      = errors.New("unauthorized")
	ErrForbidden         = errors.New("forbidden")
	ErrInvalidInput      = errors.New("invalid input")
	ErrRateLimited       = errors.New("rate limited")
)

// StatusClientClosedRequest is the non-standard 499 status recording that the caller
// disconnected before a response could be written. It keeps a client hang-up out of
// the 5xx range, which is reserved for genuine server faults.
const StatusClientClosedRequest = 499

// APIError carries a safe machine-readable code and message for HTTP responses.
type APIError struct {
	Status  int    `json:"-"`
	Code    string `json:"code"`
	Message string `json:"message"`
	Err     error  `json:"-"`
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return e.Code
}

func (e *APIError) Unwrap() error {
	return e.Err
}

// NewAPIError constructs a typed API error wrapping a sentinel error.
func NewAPIError(status int, code, message string, err error) *APIError {
	return &APIError{
		Status:  status,
		Code:    code,
		Message: message,
		Err:     err,
	}
}

// HTTPStatusForError converts a domain error into an HTTP status code and safe error code.
func HTTPStatusForError(err error) (int, string) {
	if err == nil {
		return http.StatusOK, ""
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.Status != 0 {
		code := apiErr.Code
		if code == "" {
			code = "error"
		}
		return apiErr.Status, code
	}
	switch {
	case errors.Is(err, ErrInvalidInput):
		return http.StatusBadRequest, "invalid_input"
	case errors.Is(err, ErrUnauthorized):
		return http.StatusUnauthorized, "unauthorized"
	case errors.Is(err, ErrForbidden):
		return http.StatusForbidden, "forbidden"
	case errors.Is(err, ErrNotFound):
		return http.StatusNotFound, "not_found"
	case errors.Is(err, ErrAlreadyExists):
		return http.StatusConflict, "already_exists"
	case errors.Is(err, ErrVersionConflict):
		return http.StatusConflict, "version_conflict"
	case errors.Is(err, ErrFolderNotEmpty):
		return http.StatusConflict, "folder_not_empty"
	case errors.Is(err, ErrPlanConflict):
		return http.StatusConflict, "plan_conflict"
	case errors.Is(err, ErrPlanIndeterminate):
		return http.StatusConflict, "plan_indeterminate"
	case errors.Is(err, ErrPlanBlocked):
		return http.StatusConflict, "plan_blocked"
	case errors.Is(err, ErrRateLimited):
		return http.StatusTooManyRequests, "rate_limited"
	case errors.Is(err, context.Canceled):
		// 499: the caller disconnected before a response could be written. Kept out
		// of the 5xx range so a client hang-up is not recorded as a server fault.
		return StatusClientClosedRequest, "request_canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return http.StatusGatewayTimeout, "timeout"
	default:
		return http.StatusInternalServerError, "internal_error"
	}
}
