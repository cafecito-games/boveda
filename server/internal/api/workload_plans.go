// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/cafecito-games/boveda/server/internal/model"
)

// CreatePlanInput carries the JSON payload to preview a supported mutation.
type CreatePlanInput struct {
	RawBody []byte
	Body    model.PlanRequest `required:"true"`
}

// PlanOutput wraps a server-computed plan preview response.
type PlanOutput struct {
	Body model.PlanResponse
}

// ApplyPlanInput carries the plan ID and resubmitted JSON payload to apply an approved plan.
type ApplyPlanInput struct {
	ID      string `path:"id" doc:"Opaque server-generated plan identifier"`
	RawBody []byte
	Body    model.PlanRequest `required:"true"`
}

// PlanApplyOutput wraps the commit or replayed receipt response for an applied plan.
type PlanApplyOutput struct {
	Body model.PlanApplyResponse
}

func decodeStrictPlanRequest(raw []byte) (model.PlanRequest, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return model.PlanRequest{}, fmt.Errorf("%w: request body is required", model.ErrInvalidInput)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()

	var request model.PlanRequest
	if err := decoder.Decode(&request); err != nil {
		return model.PlanRequest{}, fmt.Errorf("%w: invalid plan request JSON", model.ErrInvalidInput)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return model.PlanRequest{}, fmt.Errorf("%w: unexpected trailing JSON data in plan request", model.ErrInvalidInput)
	}
	return request, nil
}

func registerWorkloadPlanOperations(humaAPI huma.API, deps Dependencies, _ model.ListenerKind) {
	huma.Register(humaAPI, huma.Operation{
		OperationID:   "createPlan",
		Method:        http.MethodPost,
		Path:          "/v1/plans",
		Summary:       "Preview sensitive change",
		Description:   "Validates, authorizes, and returns a redacted preview and short-lived opaque plan ID for a supported mutation without modifying domain state.",
		Tags:          []string{"Plans"},
		DefaultStatus: http.StatusOK,
		MaxBodyBytes:  -1,
		Security:      bearerAuthSecurity,
	}, func(ctx context.Context, input *CreatePlanInput) (*PlanOutput, error) {
		caller, err := requireCaller(ctx)
		if err != nil {
			return nil, err
		}
		request, err := decodeStrictPlanRequest(input.RawBody)
		if err != nil {
			return nil, mapOperationError(ctx, deps, "createPlan", err)
		}
		preview, err := deps.Vault.CreatePlan(ctx, caller, request)
		if err != nil {
			return nil, mapOperationError(ctx, deps, "createPlan", err)
		}
		return &PlanOutput{Body: preview}, nil
	})

	huma.Register(humaAPI, huma.Operation{
		OperationID:   "applyPlan",
		Method:        http.MethodPost,
		Path:          "/v1/plans/{id}/apply",
		Summary:       "Apply approved plan",
		Description:   "Verifies caller permissions, plan bindings, resubmitted input, and current state revisions inside the mutation critical section and commits the reviewed change once.",
		Tags:          []string{"Plans"},
		DefaultStatus: http.StatusOK,
		MaxBodyBytes:  -1,
		Security:      bearerAuthSecurity,
	}, func(ctx context.Context, input *ApplyPlanInput) (*PlanApplyOutput, error) {
		caller, err := requireCaller(ctx)
		if err != nil {
			return nil, err
		}
		request, err := decodeStrictPlanRequest(input.RawBody)
		if err != nil {
			return nil, mapOperationError(ctx, deps, "applyPlan", err)
		}
		applied, err := deps.Vault.ApplyPlan(ctx, caller, input.ID, request)
		if err != nil {
			return nil, mapOperationError(ctx, deps, "applyPlan", err)
		}
		return &PlanApplyOutput{Body: applied}, nil
	})
}
