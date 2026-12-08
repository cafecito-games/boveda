// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package api

import (
	"context"
	"net/http"
	"strconv"

	"github.com/danielgtaylor/huma/v2"

	"github.com/cafecito-games/boveda/server/internal/model"
)

// RekeyVaultInput carries the KEK rotation request payload.
type RekeyVaultInput struct {
	Body model.RekeyRequest
}

// RekeyVaultOutput wraps the KEK rotation result.
type RekeyVaultOutput struct {
	Body model.RekeyResponse
}

// RestoreBackupInput carries the raw encrypted backup bundle bytes.
type RestoreBackupInput struct {
	RawBody []byte
}

// RestoreBackupResponse confirms a backup restore completed.
type RestoreBackupResponse struct {
	Status string `json:"status" doc:"Restore completion status"`
}

// RestoreBackupOutput wraps the backup restore confirmation payload.
type RestoreBackupOutput struct {
	Body RestoreBackupResponse
}

func registerAdminBackupOperations(api huma.API, deps Dependencies, listener model.ListenerKind) {
	huma.Register(api, huma.Operation{
		OperationID:   "rekeyVault",
		Method:        http.MethodPost,
		Path:          "/v1/admin/rekey",
		Summary:       "Rekey vault",
		Description:   "Rotates the vault Master Key (KEK) and optionally re-wraps all project Data Encryption Keys.",
		Tags:          []string{"Maintenance"},
		DefaultStatus: http.StatusOK,
		MaxBodyBytes:  -1,
		Security:      bearerAuthSecurity,
	}, func(ctx context.Context, input *RekeyVaultInput) (*RekeyVaultOutput, error) {
		caller, err := callerForListener(ctx, listener)
		if err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodPost, "/v1/admin/rekey", err)
		}
		result, err := deps.Vault.Rekey(ctx, caller, input.Body)
		if err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodPost, "/v1/admin/rekey", err)
		}
		return &RekeyVaultOutput{Body: result}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "exportBackup",
		Method:        http.MethodPost,
		Path:          "/v1/admin/backup",
		Summary:       "Export encrypted backup",
		Description:   "Exports an encrypted vault backup bundle as raw binary bytes.",
		Tags:          []string{"Maintenance"},
		DefaultStatus: http.StatusOK,
		Security:      bearerAuthSecurity,
		Responses: map[string]*huma.Response{
			"200": {
				Description: "Encrypted backup bundle",
				Content: map[string]*huma.MediaType{
					"application/octet-stream": {
						Schema: &huma.Schema{
							Type:   huma.TypeString,
							Format: "binary",
						},
					},
				},
			},
		},
	}, func(ctx context.Context, _ *struct{}) (*huma.StreamResponse, error) {
		caller, err := callerForListener(ctx, listener)
		if err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodPost, "/v1/admin/backup", err)
		}
		bundle, err := deps.Vault.ExportBackup(ctx, caller)
		if err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodPost, "/v1/admin/backup", err)
		}
		return &huma.StreamResponse{
			Body: func(humaCtx huma.Context) {
				humaCtx.SetHeader("Content-Type", "application/octet-stream")
				humaCtx.SetHeader("Content-Length", strconv.Itoa(len(bundle)))
				humaCtx.SetStatus(http.StatusOK)
				_, _ = humaCtx.BodyWriter().Write(bundle)
			},
		}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "restoreBackup",
		Method:        http.MethodPost,
		Path:          "/v1/admin/restore",
		Summary:       "Restore encrypted backup",
		Description:   "Restores vault state from a raw encrypted backup bundle.",
		Tags:          []string{"Maintenance"},
		DefaultStatus: http.StatusOK,
		MaxBodyBytes:  -1,
		Security:      bearerAuthSecurity,
		RequestBody: &huma.RequestBody{
			Description: "Encrypted backup bundle bytes",
			Required:    true,
			Content: map[string]*huma.MediaType{
				"application/octet-stream": {
					Schema: &huma.Schema{
						Type:   huma.TypeString,
						Format: "binary",
					},
				},
			},
		},
	}, func(ctx context.Context, input *RestoreBackupInput) (*RestoreBackupOutput, error) {
		caller, err := callerForListener(ctx, listener)
		if err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodPost, "/v1/admin/restore", err)
		}
		if err := deps.Vault.RestoreBackup(ctx, caller, input.RawBody); err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodPost, "/v1/admin/restore", err)
		}
		return &RestoreBackupOutput{Body: RestoreBackupResponse{Status: "restored"}}, nil
	})
}
