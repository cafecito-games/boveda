// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package api

import (
	"context"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/cafecito-games/boveda/server/internal/model"
)

// ListSecretsInput specifies parameters for listing secrets in a folder.
type ListSecretsInput struct {
	Project       string    `path:"project" doc:"Project slug"`
	Environment   string    `path:"env" doc:"Environment slug"`
	Path          string    `query:"path" doc:"Folder path, defaults to /"`
	Recursive     QueryBool `query:"recursive" doc:"Include secrets in nested subfolders"`
	IncludeValues QueryBool `query:"include_values" doc:"Include decrypted secret values"`
}

// Resolve parses boolean query parameters using legacy net/url + strconv.ParseBool rules.
func (i *ListSecretsInput) Resolve(ctx huma.Context) []error {
	var errs []error
	recursive, err := parseLegacyBoolQuery(ctx, "recursive")
	if err != nil {
		errs = append(errs, err)
	} else {
		i.Recursive.Value = recursive
	}
	includeValues, err := parseLegacyBoolQuery(ctx, "include_values")
	if err != nil {
		errs = append(errs, err)
	} else {
		i.IncludeValues.Value = includeValues
	}
	return errs
}

// ListSecretsOutput wraps the secret listing payload.
type ListSecretsOutput struct {
	Body model.ListSecretsResponse
}

// GetSecretInput specifies parameters for reading a single secret.
type GetSecretInput struct {
	Project     string `path:"project" doc:"Project slug"`
	Environment string `path:"env" doc:"Environment slug"`
	Name        string `path:"name" doc:"Secret name"`
	Path        string `query:"path" doc:"Folder path, defaults to /"`
	Version     string `query:"version" doc:"Secret version number or 'latest'"`
}

// SecretOutput wraps a single secret record response.
type SecretOutput struct {
	Body model.SecretItem
}

// PutSecretInput specifies parameters and payload for creating or updating a secret.
type PutSecretInput struct {
	Project     string                 `path:"project" doc:"Project slug"`
	Environment string                 `path:"env" doc:"Environment slug"`
	Name        string                 `path:"name" doc:"Secret name"`
	Body        model.PutSecretRequest `required:"true"`
}

// DeleteSecretInput specifies parameters for deleting a secret.
type DeleteSecretInput struct {
	Project     string `path:"project" doc:"Project slug"`
	Environment string `path:"env" doc:"Environment slug"`
	Name        string `path:"name" doc:"Secret name"`
	Path        string `query:"path" doc:"Folder path, defaults to /"`
}

// ListSecretVersionsInput specifies parameters for listing historical versions of a secret.
type ListSecretVersionsInput struct {
	Project       string    `path:"project" doc:"Project slug"`
	Environment   string    `path:"env" doc:"Environment slug"`
	Name          string    `path:"name" doc:"Secret name"`
	Path          string    `query:"path" doc:"Folder path, defaults to /"`
	IncludeValues QueryBool `query:"include_values" doc:"Include decrypted secret values for each version"`
}

// Resolve parses boolean query parameters using legacy net/url + strconv.ParseBool rules.
func (i *ListSecretVersionsInput) Resolve(ctx huma.Context) []error {
	includeValues, err := parseLegacyBoolQuery(ctx, "include_values")
	if err != nil {
		return []error{err}
	}
	i.IncludeValues.Value = includeValues
	return nil
}

// ListSecretVersionsOutput wraps secret version history.
type ListSecretVersionsOutput struct {
	Body model.ListSecretVersionsResponse
}

// RollbackSecretInput specifies parameters and payload for rolling back a secret to a prior version.
type RollbackSecretInput struct {
	Project     string                      `path:"project" doc:"Project slug"`
	Environment string                      `path:"env" doc:"Environment slug"`
	Name        string                      `path:"name" doc:"Secret name"`
	Body        model.RollbackSecretRequest `required:"true"`
}

func registerWorkloadSecretOperations(humaAPI huma.API, deps Dependencies, _ model.ListenerKind) {
	huma.Register(humaAPI, huma.Operation{
		OperationID:        "listSecrets",
		Method:             http.MethodGet,
		Path:               "/v1/projects/{project}/envs/{env}/secrets",
		Summary:            "List secrets",
		Description:        "Lists secrets in a folder, optionally recursively and optionally including decrypted values.",
		Tags:               []string{"Secrets"},
		Security:           bearerAuthSecurity,
		SkipValidateParams: true,
	}, func(ctx context.Context, input *ListSecretsInput) (*ListSecretsOutput, error) {
		caller, err := requireCaller(ctx)
		if err != nil {
			return nil, err
		}
		response, err := deps.Vault.ListSecrets(
			ctx,
			caller,
			input.Project,
			input.Environment,
			normalizeFolderQueryPath(input.Path),
			input.Recursive.Value,
			input.IncludeValues.Value,
		)
		if err != nil {
			return nil, mapOperationError(ctx, deps, "listSecrets", err)
		}
		return &ListSecretsOutput{Body: response}, nil
	})

	huma.Register(humaAPI, huma.Operation{
		OperationID: "getSecret",
		Method:      http.MethodGet,
		Path:        "/v1/projects/{project}/envs/{env}/secrets/{name}",
		Summary:     "Get secret",
		Description: "Retrieves a secret by name and folder path, optionally targeting a specific version.",
		Tags:        []string{"Secrets"},
		Security:    bearerAuthSecurity,
	}, func(ctx context.Context, input *GetSecretInput) (*SecretOutput, error) {
		caller, err := requireCaller(ctx)
		if err != nil {
			return nil, err
		}
		item, err := deps.Vault.GetSecret(
			ctx,
			caller,
			input.Project,
			input.Environment,
			normalizeFolderQueryPath(input.Path),
			input.Name,
			input.Version,
		)
		if err != nil {
			return nil, mapOperationError(ctx, deps, "getSecret", err)
		}
		return &SecretOutput{Body: item}, nil
	})

	huma.Register(humaAPI, huma.Operation{
		OperationID: "putSecret",
		Method:      http.MethodPut,
		Path:        "/v1/projects/{project}/envs/{env}/secrets/{name}",
		Summary:     "Put secret",
		Description: "Creates or updates a secret with exact bytes and optional optimistic concurrency check.",
		Tags:        []string{"Secrets"},
		Security:    bearerAuthSecurity,
	}, func(ctx context.Context, input *PutSecretInput) (*SecretOutput, error) {
		caller, err := requireCaller(ctx)
		if err != nil {
			return nil, err
		}
		item, err := deps.Vault.PutSecret(
			ctx,
			caller,
			input.Project,
			input.Environment,
			input.Name,
			input.Body,
		)
		if err != nil {
			return nil, mapOperationError(ctx, deps, "putSecret", err)
		}
		return &SecretOutput{Body: item}, nil
	})

	huma.Register(humaAPI, huma.Operation{
		OperationID:   "deleteSecret",
		Method:        http.MethodDelete,
		Path:          "/v1/projects/{project}/envs/{env}/secrets/{name}",
		Summary:       "Delete secret",
		Description:   "Deletes a secret from the specified folder path.",
		Tags:          []string{"Secrets"},
		Security:      bearerAuthSecurity,
		DefaultStatus: http.StatusNoContent,
	}, func(ctx context.Context, input *DeleteSecretInput) (*struct{}, error) {
		caller, err := requireCaller(ctx)
		if err != nil {
			return nil, err
		}
		if err := deps.Vault.DeleteSecret(
			ctx,
			caller,
			input.Project,
			input.Environment,
			normalizeFolderQueryPath(input.Path),
			input.Name,
		); err != nil {
			return nil, mapOperationError(ctx, deps, "deleteSecret", err)
		}
		return nil, nil
	})

	huma.Register(humaAPI, huma.Operation{
		OperationID:        "listSecretVersions",
		Method:             http.MethodGet,
		Path:               "/v1/projects/{project}/envs/{env}/secrets/{name}/versions",
		Summary:            "List secret versions",
		Description:        "Lists version history for a secret, optionally including decrypted historical values.",
		Tags:               []string{"Secrets"},
		Security:           bearerAuthSecurity,
		SkipValidateParams: true,
	}, func(ctx context.Context, input *ListSecretVersionsInput) (*ListSecretVersionsOutput, error) {
		caller, err := requireCaller(ctx)
		if err != nil {
			return nil, err
		}
		response, err := deps.Vault.ListSecretVersions(
			ctx,
			caller,
			input.Project,
			input.Environment,
			normalizeFolderQueryPath(input.Path),
			input.Name,
			input.IncludeValues.Value,
		)
		if err != nil {
			return nil, mapOperationError(ctx, deps, "listSecretVersions", err)
		}
		return &ListSecretVersionsOutput{Body: response}, nil
	})

	huma.Register(humaAPI, huma.Operation{
		OperationID: "rollbackSecret",
		Method:      http.MethodPost,
		Path:        "/v1/projects/{project}/envs/{env}/secrets/{name}/rollback",
		Summary:     "Rollback secret",
		Description: "Creates a new secret version copied from a specified historical version.",
		Tags:        []string{"Secrets"},
		Security:    bearerAuthSecurity,
	}, func(ctx context.Context, input *RollbackSecretInput) (*SecretOutput, error) {
		caller, err := requireCaller(ctx)
		if err != nil {
			return nil, err
		}
		item, err := deps.Vault.RollbackSecret(
			ctx,
			caller,
			input.Project,
			input.Environment,
			input.Name,
			input.Body,
		)
		if err != nil {
			return nil, mapOperationError(ctx, deps, "rollbackSecret", err)
		}
		return &SecretOutput{Body: item}, nil
	})
}
