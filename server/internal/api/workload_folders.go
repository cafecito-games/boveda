// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package api

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/danielgtaylor/huma/v2"

	"github.com/cafecito-games/boveda/server/internal/model"
)

// ListFoldersInput specifies parameters for listing folders in a project environment.
type ListFoldersInput struct {
	Project     string    `path:"project" doc:"Project slug"`
	Environment string    `path:"env" doc:"Environment slug"`
	Path        string    `query:"path" doc:"Folder path prefix, defaults to /"`
	Recursive   QueryBool `query:"recursive" doc:"Include nested subfolders recursively"`
}

// Resolve parses boolean query parameters using legacy net/url + strconv.ParseBool rules.
func (i *ListFoldersInput) Resolve(ctx huma.Context) []error {
	recursive, err := parseLegacyBoolQuery(ctx, "recursive")
	if err != nil {
		return []error{err}
	}
	i.Recursive.Value = recursive
	return nil
}

// ListFoldersOutput wraps the folder listing payload.
type ListFoldersOutput struct {
	Body model.ListFoldersResponse
}

// CreateFolderInput specifies parameters for creating a folder in a project environment.
type CreateFolderInput struct {
	Project     string                    `path:"project" doc:"Project slug"`
	Environment string                    `path:"env" doc:"Environment slug"`
	Body        model.CreateFolderRequest `required:"true"`
}

// CreateFolderOutput wraps the created folder metadata.
type CreateFolderOutput struct {
	Body model.FolderInfo
}

// DeleteFolderInput specifies parameters for deleting a folder in a project environment.
type DeleteFolderInput struct {
	Project     string    `path:"project" doc:"Project slug"`
	Environment string    `path:"env" doc:"Environment slug"`
	Path        string    `query:"path" required:"true" doc:"Folder path to delete"`
	Recursive   QueryBool `query:"recursive" doc:"Delete nested subfolders and secrets"`
}

// Resolve validates required path and parses boolean query parameters using legacy rules.
func (i *DeleteFolderInput) Resolve(ctx huma.Context) []error {
	var errs []error
	if strings.TrimSpace(i.Path) == "" {
		errs = append(errs, &huma.ErrorDetail{
			Location: "query.path",
			Message:  "query parameter 'path' is required",
		})
	}
	recursive, err := parseLegacyBoolQuery(ctx, "recursive")
	if err != nil {
		errs = append(errs, err)
	} else {
		i.Recursive.Value = recursive
	}
	return errs
}

func registerWorkloadFolderOperations(humaAPI huma.API, deps Dependencies, _ model.ListenerKind) {
	huma.Register(humaAPI, huma.Operation{
		OperationID:        "listFolders",
		Method:             http.MethodGet,
		Path:               "/v1/projects/{project}/envs/{env}/folders",
		Summary:            "List folders",
		Description:        "Lists folders under the specified path in a project environment.",
		Tags:               []string{"Folders"},
		Security:           bearerAuthSecurity,
		SkipValidateParams: true,
	}, func(ctx context.Context, input *ListFoldersInput) (*ListFoldersOutput, error) {
		caller, err := requireCaller(ctx)
		if err != nil {
			return nil, err
		}
		response, err := deps.Vault.ListFolders(
			ctx,
			caller,
			input.Project,
			input.Environment,
			normalizeFolderQueryPath(input.Path),
			input.Recursive.Value,
		)
		if err != nil {
			return nil, mapOperationError(ctx, deps, "listFolders", err)
		}
		return &ListFoldersOutput{Body: response}, nil
	})

	huma.Register(humaAPI, huma.Operation{
		OperationID:   "createFolder",
		Method:        http.MethodPost,
		Path:          "/v1/projects/{project}/envs/{env}/folders",
		Summary:       "Create folder",
		Description:   "Creates or ensures a folder path inside a project environment.",
		Tags:          []string{"Folders"},
		Security:      bearerAuthSecurity,
		DefaultStatus: http.StatusCreated,
	}, func(ctx context.Context, input *CreateFolderInput) (*CreateFolderOutput, error) {
		caller, err := requireCaller(ctx)
		if err != nil {
			return nil, err
		}
		info, err := deps.Vault.CreateFolder(
			ctx,
			caller,
			input.Project,
			input.Environment,
			input.Body.Path,
		)
		if err != nil {
			return nil, mapOperationError(ctx, deps, "createFolder", err)
		}
		return &CreateFolderOutput{Body: info}, nil
	})

	huma.Register(humaAPI, huma.Operation{
		OperationID:        "deleteFolder",
		Method:             http.MethodDelete,
		Path:               "/v1/projects/{project}/envs/{env}/folders",
		Summary:            "Delete folder",
		Description:        "Deletes a folder in a project environment, optionally recursively.",
		Tags:               []string{"Folders"},
		Security:           bearerAuthSecurity,
		DefaultStatus:      http.StatusNoContent,
		SkipValidateParams: true,
	}, func(ctx context.Context, input *DeleteFolderInput) (*struct{}, error) {
		caller, err := requireCaller(ctx)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(input.Path) == "" {
			return nil, mapOperationError(ctx, deps, "deleteFolder", fmt.Errorf("%w: query parameter 'path' is required", model.ErrInvalidInput))
		}
		if err := deps.Vault.DeleteFolder(
			ctx,
			caller,
			input.Project,
			input.Environment,
			input.Path,
			input.Recursive.Value,
		); err != nil {
			return nil, mapOperationError(ctx, deps, "deleteFolder", err)
		}
		return nil, nil
	})
}
