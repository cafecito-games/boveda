// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package api

import (
	"context"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/cafecito-games/boveda/server/internal/model"
)

// AdminStatusOutput wraps the vault status response payload.
type AdminStatusOutput struct {
	Body model.VaultStatusResponse
}

func registerAdminStatusOperations(api huma.API, deps Dependencies, listener model.ListenerKind) {
	huma.Register(api, huma.Operation{
		OperationID:   "getAdminStatus",
		Method:        http.MethodGet,
		Path:          "/v1/admin/status",
		Summary:       "Get vault status",
		Description:   "Returns vault encryption keyring, storage backend, resource counts, and audit buffer status.",
		Tags:          []string{"Admin"},
		DefaultStatus: http.StatusOK,
		Security:      bearerAuthSecurity,
	}, func(ctx context.Context, _ *struct{}) (*AdminStatusOutput, error) {
		caller, err := callerForListener(ctx, listener)
		if err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodGet, "/v1/admin/status", err)
		}
		status, err := deps.Vault.Status(ctx, caller)
		if err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodGet, "/v1/admin/status", err)
		}
		return &AdminStatusOutput{Body: status}, nil
	})
}
