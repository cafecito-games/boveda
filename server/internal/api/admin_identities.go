// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package api

import (
	"context"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/cafecito-games/boveda/server/internal/model"
)

// ListIdentitiesOutput wraps the list of sanitized vault identities.
type ListIdentitiesOutput struct {
	Body model.ListIdentitiesResponse
}

// CreateIdentityInput carries the JSON payload to create a new identity.
type CreateIdentityInput struct {
	Body model.CreateIdentityRequest
}

// IdentityPathInput identifies an identity by its ID path parameter.
type IdentityPathInput struct {
	ID string `path:"id" doc:"Identity identifier"`
}

// UpdateIdentityInput identifies an identity and carries mutable fields.
type UpdateIdentityInput struct {
	ID   string `path:"id" doc:"Identity identifier"`
	Body model.UpdateIdentityRequest
}

// IdentityOutput wraps a single sanitized identity response.
type IdentityOutput struct {
	Body model.Identity
}

// CreateClientSecretInput identifies an identity and optionally carries secret metadata.
type CreateClientSecretInput struct {
	ID   string `path:"id" doc:"Identity identifier"`
	Body *model.CreateClientSecretRequest
}

// CreateClientSecretOutput wraps the newly minted client secret response.
type CreateClientSecretOutput struct {
	Body model.CreateClientSecretResponse
}

// ClientSecretPathInput identifies a specific client secret on an identity.
type ClientSecretPathInput struct {
	ID       string `path:"id" doc:"Identity identifier"`
	SecretID string `path:"secret_id" doc:"Client secret identifier"`
}

func registerAdminIdentityOperations(api huma.API, deps Dependencies, listener model.ListenerKind) {
	huma.Register(api, huma.Operation{
		OperationID:   "listIdentities",
		Method:        http.MethodGet,
		Path:          "/v1/admin/identities",
		Summary:       "List identities",
		Description:   "Returns all configured machine and operator identities with secret hashes stripped.",
		Tags:          []string{"Identities"},
		DefaultStatus: http.StatusOK,
		Security:      bearerAuthSecurity,
	}, func(ctx context.Context, _ *struct{}) (*ListIdentitiesOutput, error) {
		caller, err := callerForListener(ctx, listener)
		if err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodGet, "/v1/admin/identities", err)
		}
		identities, err := deps.Vault.ListIdentities(ctx, caller)
		if err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodGet, "/v1/admin/identities", err)
		}
		return &ListIdentitiesOutput{Body: model.ListIdentitiesResponse{Identities: identities}}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "createIdentity",
		Method:        http.MethodPost,
		Path:          "/v1/admin/identities",
		Summary:       "Create identity",
		Description:   "Creates a new Universal Auth, OIDC, or Admin identity.",
		Tags:          []string{"Identities"},
		DefaultStatus: http.StatusCreated,
		MaxBodyBytes:  -1,
		Security:      bearerAuthSecurity,
	}, func(ctx context.Context, input *CreateIdentityInput) (*IdentityOutput, error) {
		caller, err := callerForListener(ctx, listener)
		if err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodPost, "/v1/admin/identities", err)
		}
		identity, err := deps.Vault.CreateIdentity(ctx, caller, input.Body)
		if err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodPost, "/v1/admin/identities", err)
		}
		return &IdentityOutput{Body: identity}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "getIdentity",
		Method:        http.MethodGet,
		Path:          "/v1/admin/identities/{id}",
		Summary:       "Get identity",
		Description:   "Returns a single sanitized identity by ID.",
		Tags:          []string{"Identities"},
		DefaultStatus: http.StatusOK,
		Security:      bearerAuthSecurity,
	}, func(ctx context.Context, input *IdentityPathInput) (*IdentityOutput, error) {
		caller, err := callerForListener(ctx, listener)
		if err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodGet, "/v1/admin/identities/{id}", err)
		}
		identity, err := deps.Vault.GetIdentity(ctx, caller, input.ID)
		if err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodGet, "/v1/admin/identities/{id}", err)
		}
		return &IdentityOutput{Body: identity}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "updateIdentity",
		Method:        http.MethodPatch,
		Path:          "/v1/admin/identities/{id}",
		Summary:       "Update identity",
		Description:   "Updates mutable fields, policies, network scope, or OIDC rules on an existing identity.",
		Tags:          []string{"Identities"},
		DefaultStatus: http.StatusOK,
		MaxBodyBytes:  -1,
		Security:      bearerAuthSecurity,
	}, func(ctx context.Context, input *UpdateIdentityInput) (*IdentityOutput, error) {
		caller, err := callerForListener(ctx, listener)
		if err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodPatch, "/v1/admin/identities/{id}", err)
		}
		identity, err := deps.Vault.UpdateIdentity(ctx, caller, input.ID, input.Body)
		if err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodPatch, "/v1/admin/identities/{id}", err)
		}
		return &IdentityOutput{Body: identity}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "deleteIdentity",
		Method:        http.MethodDelete,
		Path:          "/v1/admin/identities/{id}",
		Summary:       "Delete identity",
		Description:   "Deletes an identity from the vault.",
		Tags:          []string{"Identities"},
		DefaultStatus: http.StatusNoContent,
		Security:      bearerAuthSecurity,
	}, func(ctx context.Context, input *IdentityPathInput) (*struct{}, error) {
		caller, err := callerForListener(ctx, listener)
		if err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodDelete, "/v1/admin/identities/{id}", err)
		}
		if err := deps.Vault.DeleteIdentity(ctx, caller, input.ID); err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodDelete, "/v1/admin/identities/{id}", err)
		}
		return nil, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "createClientSecret",
		Method:        http.MethodPost,
		Path:          "/v1/admin/identities/{id}/secrets",
		Summary:       "Create client secret",
		Description:   "Mints a new Universal Auth client secret for an identity, returning the plaintext secret once.",
		Tags:          []string{"Identities"},
		DefaultStatus: http.StatusCreated,
		MaxBodyBytes:  -1,
		Security:      bearerAuthSecurity,
	}, func(ctx context.Context, input *CreateClientSecretInput) (*CreateClientSecretOutput, error) {
		caller, err := callerForListener(ctx, listener)
		if err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodPost, "/v1/admin/identities/{id}/secrets", err)
		}
		var payload model.CreateClientSecretRequest
		if input.Body != nil {
			payload = *input.Body
		}
		created, err := deps.Vault.CreateClientSecret(ctx, caller, input.ID, payload)
		if err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodPost, "/v1/admin/identities/{id}/secrets", err)
		}
		return &CreateClientSecretOutput{Body: created}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "revokeClientSecret",
		Method:        http.MethodDelete,
		Path:          "/v1/admin/identities/{id}/secrets/{secret_id}",
		Summary:       "Revoke client secret",
		Description:   "Revokes an existing Universal Auth client secret on an identity.",
		Tags:          []string{"Identities"},
		DefaultStatus: http.StatusNoContent,
		Security:      bearerAuthSecurity,
	}, func(ctx context.Context, input *ClientSecretPathInput) (*struct{}, error) {
		caller, err := callerForListener(ctx, listener)
		if err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodDelete, "/v1/admin/identities/{id}/secrets/{secret_id}", err)
		}
		if err := deps.Vault.RevokeClientSecret(ctx, caller, input.ID, input.SecretID); err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodDelete, "/v1/admin/identities/{id}/secrets/{secret_id}", err)
		}
		return nil, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "revokeIdentityTokens",
		Method:        http.MethodPost,
		Path:          "/v1/admin/identities/{id}/revoke-tokens",
		Summary:       "Revoke identity tokens",
		Description:   "Revokes all previously issued bearer tokens for an identity.",
		Tags:          []string{"Identities"},
		DefaultStatus: http.StatusNoContent,
		Security:      bearerAuthSecurity,
	}, func(ctx context.Context, input *IdentityPathInput) (*struct{}, error) {
		caller, err := callerForListener(ctx, listener)
		if err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodPost, "/v1/admin/identities/{id}/revoke-tokens", err)
		}
		if err := deps.Vault.RevokeIdentityTokens(ctx, caller, input.ID); err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodPost, "/v1/admin/identities/{id}/revoke-tokens", err)
		}
		return nil, nil
	})
}
