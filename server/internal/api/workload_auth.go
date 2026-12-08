// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package api

import (
	"context"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/cafecito-games/boveda/server/internal/model"
)

// UniversalLoginInput carries credentials for Universal Auth token exchange.
type UniversalLoginInput struct {
	Body model.LoginUniversalRequest `required:"true"`
}

// OIDCLoginInput carries an identity ID and OIDC JWT for token exchange.
type OIDCLoginInput struct {
	Body model.LoginOIDCRequest `required:"true"`
}

// TokenOutput wraps an issued or renewed short-lived bearer token response.
type TokenOutput struct {
	Body model.TokenResponse
}

// WhoAmIOutput wraps the authenticated caller identity and policy summary.
type WhoAmIOutput struct {
	Body model.WhoAmIResponse
}

func registerWorkloadAuthOperations(humaAPI huma.API, deps Dependencies, listener model.ListenerKind) {
	huma.Register(humaAPI, huma.Operation{
		OperationID: "universalLogin",
		Method:      http.MethodPost,
		Path:        "/v1/auth/universal/login",
		Summary:     "Universal Auth login",
		Description: "Exchanges a Universal Auth client_id and client_secret for a short-lived bearer token.",
		Tags:        []string{"Auth"},
	}, func(ctx context.Context, input *UniversalLoginInput) (*TokenOutput, error) {
		tokenResponse, err := deps.Vault.LoginUniversal(
			ctx,
			input.Body,
			listener,
			SourceIPFromContext(ctx),
			RequestIDFromContext(ctx),
		)
		if err != nil {
			return nil, mapOperationError(ctx, deps, "universalLogin", err)
		}
		return &TokenOutput{Body: tokenResponse}, nil
	})

	huma.Register(humaAPI, huma.Operation{
		OperationID: "oidcLogin",
		Method:      http.MethodPost,
		Path:        "/v1/auth/oidc/login",
		Summary:     "OIDC login",
		Description: "Exchanges a verified OIDC JWT for a short-lived bearer token.",
		Tags:        []string{"Auth"},
	}, func(ctx context.Context, input *OIDCLoginInput) (*TokenOutput, error) {
		tokenResponse, err := deps.Vault.LoginOIDC(
			ctx,
			input.Body,
			listener,
			SourceIPFromContext(ctx),
			RequestIDFromContext(ctx),
		)
		if err != nil {
			return nil, mapOperationError(ctx, deps, "oidcLogin", err)
		}
		return &TokenOutput{Body: tokenResponse}, nil
	})

	huma.Register(humaAPI, huma.Operation{
		OperationID: "renewToken",
		Method:      http.MethodPost,
		Path:        "/v1/auth/token/renew",
		Summary:     "Renew bearer token",
		Description: "Renews the caller's current bearer token up to its configured max TTL.",
		Tags:        []string{"Auth"},
		Security:    bearerAuthSecurity,
	}, func(ctx context.Context, _ *struct{}) (*TokenOutput, error) {
		caller, err := requireCaller(ctx)
		if err != nil {
			return nil, err
		}
		tokenResponse, err := deps.Vault.RenewToken(ctx, caller)
		if err != nil {
			return nil, mapOperationError(ctx, deps, "renewToken", err)
		}
		return &TokenOutput{Body: tokenResponse}, nil
	})

	huma.Register(humaAPI, huma.Operation{
		OperationID:   "revokeToken",
		Method:        http.MethodPost,
		Path:          "/v1/auth/token/revoke",
		Summary:       "Revoke bearer token",
		Description:   "Immediately revokes the caller's current bearer token.",
		Tags:          []string{"Auth"},
		Security:      bearerAuthSecurity,
		DefaultStatus: http.StatusNoContent,
	}, func(ctx context.Context, _ *struct{}) (*struct{}, error) {
		caller, err := requireCaller(ctx)
		if err != nil {
			return nil, err
		}
		if err := deps.Vault.RevokeCurrentToken(ctx, caller); err != nil {
			return nil, mapOperationError(ctx, deps, "revokeToken", err)
		}
		return nil, nil
	})

	huma.Register(humaAPI, huma.Operation{
		OperationID: "whoami",
		Method:      http.MethodGet,
		Path:        "/v1/auth/whoami",
		Summary:     "Inspect current caller",
		Description: "Returns the authenticated caller's identity metadata and effective policy scope.",
		Tags:        []string{"Auth"},
		Security:    bearerAuthSecurity,
	}, func(ctx context.Context, _ *struct{}) (*WhoAmIOutput, error) {
		caller, err := requireCaller(ctx)
		if err != nil {
			return nil, err
		}
		return &WhoAmIOutput{Body: deps.Vault.WhoAmI(caller)}, nil
	})
}
