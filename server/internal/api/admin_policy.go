// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package api

import (
	"context"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/cafecito-games/boveda/server/internal/model"
)

// CheckPolicyInput carries a dry-run policy evaluation request.
type CheckPolicyInput struct {
	Body model.PolicyCheckRequest
}

// CheckPolicyOutput wraps a policy evaluation decision.
type CheckPolicyOutput struct {
	Body model.PolicyCheckResponse
}

// SimulateOIDCInput carries an OIDC trust simulation request.
type SimulateOIDCInput struct {
	Body model.OIDCSimulateRequest
}

// SimulateOIDCOutput wraps the OIDC simulation results.
type SimulateOIDCOutput struct {
	Body model.OIDCSimulateResponse
}

func registerAdminPolicyOperations(api huma.API, deps Dependencies, listener model.ListenerKind) {
	huma.Register(api, huma.Operation{
		OperationID:   "checkPolicy",
		Method:        http.MethodPost,
		Path:          "/v1/admin/policies/check",
		Summary:       "Check policy",
		Description:   "Evaluates whether an identity would be allowed to perform an action against a target path.",
		Tags:          []string{"Policy"},
		DefaultStatus: http.StatusOK,
		MaxBodyBytes:  -1,
		Security:      bearerAuthSecurity,
	}, func(ctx context.Context, input *CheckPolicyInput) (*CheckPolicyOutput, error) {
		caller, err := callerForListener(ctx, listener)
		if err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodPost, "/v1/admin/policies/check", err)
		}
		result, err := deps.Vault.CheckPolicy(ctx, caller, input.Body)
		if err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodPost, "/v1/admin/policies/check", err)
		}
		return &CheckPolicyOutput{Body: result}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "simulateOIDC",
		Method:        http.MethodPost,
		Path:          "/v1/admin/oidc/simulate",
		Summary:       "Simulate OIDC",
		Description:   "Tests an identity's OIDC trust policy against synthetic claims or a JWT.",
		Tags:          []string{"OIDC"},
		DefaultStatus: http.StatusOK,
		MaxBodyBytes:  -1,
		Security:      bearerAuthSecurity,
	}, func(ctx context.Context, input *SimulateOIDCInput) (*SimulateOIDCOutput, error) {
		caller, err := callerForListener(ctx, listener)
		if err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodPost, "/v1/admin/oidc/simulate", err)
		}
		result, err := deps.Vault.SimulateOIDC(ctx, caller, input.Body)
		if err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodPost, "/v1/admin/oidc/simulate", err)
		}
		return &SimulateOIDCOutput{Body: result}, nil
	})
}
