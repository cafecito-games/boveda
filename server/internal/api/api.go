// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package api

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"

	"github.com/cafecito-games/boveda/server/internal/model"
	"github.com/cafecito-games/boveda/server/internal/telemetry"
	"github.com/cafecito-games/boveda/server/internal/vault"
)

const (
	apiVersion = "1.0.0"

	defaultWorkloadServerURL = "http://127.0.0.1:8443"
	defaultAdminServerURL    = "http://127.0.0.1:8444"

	workloadAPITitle       = "Boveda Workload API"
	workloadAPIDescription = "Workload operation group for health checks, authentication, folders, and secrets. The admin listener serves the union of both the workload and admin operation groups; the workload listener may additionally serve admin operations when allow_admin_on_workload is enabled."

	adminAPITitle       = "Boveda Admin API"
	adminAPIDescription = "Admin operation group for vault status, projects, environments, identities, policy checks, OIDC simulation, audit logs, rekey, backup, and restore. The admin listener serves the union of both the workload and admin operation groups."
)

type contextKey string

const (
	contextKeyRequestID         contextKey = "request_id"
	contextKeySourceIP          contextKey = "source_ip"
	contextKeyCaller            contextKey = "caller"
	contextKeyErrorCodeRecorder contextKey = "error_code_recorder"
)

// Dependencies holds the runtime services required by API operation handlers.
type Dependencies struct {
	Vault     *vault.Vault
	Logger    *slog.Logger
	Telemetry *telemetry.Telemetry
}

// WithRequestID returns a derived context carrying the request correlation ID.
func WithRequestID(ctx context.Context, requestID string) context.Context {
	return context.WithValue(ctx, contextKeyRequestID, requestID)
}

// RequestIDFromContext returns the request correlation ID stored in ctx, if any.
func RequestIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if value, ok := ctx.Value(contextKeyRequestID).(string); ok {
		return value
	}
	return ""
}

// WithSourceIP returns a derived context carrying the extracted client IP address.
func WithSourceIP(ctx context.Context, sourceIP string) context.Context {
	return context.WithValue(ctx, contextKeySourceIP, sourceIP)
}

// SourceIPFromContext returns the extracted client IP address stored in ctx, if any.
func SourceIPFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if value, ok := ctx.Value(contextKeySourceIP).(string); ok {
		return value
	}
	return ""
}

// WithCaller returns a derived context carrying the authenticated vault caller.
func WithCaller(ctx context.Context, caller *vault.Caller) context.Context {
	return context.WithValue(ctx, contextKeyCaller, caller)
}

// CallerFromContext returns the authenticated vault caller stored in ctx, if any.
func CallerFromContext(ctx context.Context) *vault.Caller {
	if ctx == nil {
		return nil
	}
	if value, ok := ctx.Value(contextKeyCaller).(*vault.Caller); ok {
		return value
	}
	return nil
}

// WithErrorCodeRecorder returns a derived context carrying a callback that
// records the wire error code for observability middleware.
func WithErrorCodeRecorder(ctx context.Context, recorder func(string)) context.Context {
	if recorder == nil {
		return ctx
	}
	return context.WithValue(ctx, contextKeyErrorCodeRecorder, recorder)
}

func recordErrorCode(ctx context.Context, code string) {
	if ctx == nil || code == "" {
		return
	}
	if recorder, ok := ctx.Value(contextKeyErrorCodeRecorder).(func(string)); ok && recorder != nil {
		recorder(code)
	}
}

// NewWorkloadConfig constructs the Huma configuration for the workload operation group.
func NewWorkloadConfig() huma.Config {
	return newBaseConfig(
		workloadAPITitle,
		workloadAPIDescription,
		defaultWorkloadServerURL,
		"Workload listener (default :8443)",
	)
}

// NewAdminConfig constructs the Huma configuration for the admin operation group.
func NewAdminConfig() huma.Config {
	return newBaseConfig(
		adminAPITitle,
		adminAPIDescription,
		defaultAdminServerURL,
		"Admin listener (default :8444)",
	)
}

// NewWorkloadAPI constructs a Huma API bound to mux for the workload operation group.
// Runtime OpenAPI, docs, and schema endpoints are disabled.
func NewWorkloadAPI(mux *http.ServeMux) huma.API {
	return humago.New(mux, NewWorkloadConfig())
}

// NewAdminAPI constructs a Huma API bound to mux for the admin operation group.
// Runtime OpenAPI, docs, and schema endpoints are disabled.
func NewAdminAPI(mux *http.ServeMux) huma.API {
	return humago.New(mux, NewAdminConfig())
}

// RegisterWorkloadOperations registers all workload /v1/* operations on api for listener.
func RegisterWorkloadOperations(humaAPI huma.API, deps Dependencies, listener model.ListenerKind) {
	registerWorkloadHealthOperations(humaAPI, deps, listener)
	registerWorkloadAuthOperations(humaAPI, deps, listener)
	registerWorkloadFolderOperations(humaAPI, deps, listener)
	registerWorkloadSecretOperations(humaAPI, deps, listener)
	registerWorkloadPlanOperations(humaAPI, deps, listener)
}

// RegisterAdminOperations registers all admin /v1/admin/* operations on api for listener.
func RegisterAdminOperations(api huma.API, deps Dependencies, listener model.ListenerKind) {
	registerAdminStatusOperations(api, deps, listener)
	registerAdminProjectOperations(api, deps, listener)
	registerAdminIdentityOperations(api, deps, listener)
	registerAdminPolicyOperations(api, deps, listener)
	registerAdminAuditOperations(api, deps, listener)
	registerAdminBackupOperations(api, deps, listener)
}

func newBaseConfig(title, description, serverURL, serverDescription string) huma.Config {
	cfg := huma.DefaultConfig(title, apiVersion)
	cfg.OpenAPIPath = ""
	cfg.DocsPath = ""
	cfg.SchemasPath = ""
	cfg.CreateHooks = nil

	cfg.Info.Description = description
	cfg.Servers = []*huma.Server{
		{
			URL:         serverURL,
			Description: serverDescription,
		},
	}
	cfg.Components.SecuritySchemes = map[string]*huma.SecurityScheme{
		"bearerAuth": {
			Type:         "http",
			Scheme:       "bearer",
			BearerFormat: "Boveda token",
			Description:  "Short-lived Ed25519-signed Boveda bearer token.",
		},
	}
	return cfg
}
