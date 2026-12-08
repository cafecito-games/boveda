// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package api

import (
	"context"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/cafecito-games/boveda/server/internal/model"
)

// ListProjectsOutput wraps the list of vault projects.
type ListProjectsOutput struct {
	Body model.ListProjectsResponse
}

// CreateProjectInput carries the JSON payload to create a new project.
type CreateProjectInput struct {
	Body model.CreateProjectRequest
}

// ProjectPathInput identifies a project by its slug path parameter.
type ProjectPathInput struct {
	Project string `path:"project" doc:"Project slug"`
}

// UpdateProjectInput identifies a project and carries mutable display metadata.
type UpdateProjectInput struct {
	Project string `path:"project" doc:"Project slug"`
	Body    model.UpdateProjectRequest
}

// ProjectOutput wraps a single project response.
type ProjectOutput struct {
	Body model.Project
}

// CreateEnvironmentInput identifies a project and carries the new environment payload.
type CreateEnvironmentInput struct {
	Project string `path:"project" doc:"Project slug"`
	Body    model.CreateEnvironmentRequest
}

// EnvironmentPathInput identifies an environment within a project.
type EnvironmentPathInput struct {
	Project     string `path:"project" doc:"Project slug"`
	Environment string `path:"env" doc:"Environment slug"`
}

// EnvironmentOutput wraps a single environment response.
type EnvironmentOutput struct {
	Body model.Environment
}

func registerAdminProjectOperations(api huma.API, deps Dependencies, listener model.ListenerKind) {
	huma.Register(api, huma.Operation{
		OperationID:   "listProjects",
		Method:        http.MethodGet,
		Path:          "/v1/admin/projects",
		Summary:       "List projects",
		Description:   "Returns all projects configured in the vault.",
		Tags:          []string{"Projects"},
		DefaultStatus: http.StatusOK,
		Security:      bearerAuthSecurity,
	}, func(ctx context.Context, _ *struct{}) (*ListProjectsOutput, error) {
		caller, err := callerForListener(ctx, listener)
		if err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodGet, "/v1/admin/projects", err)
		}
		projects, err := deps.Vault.ListProjects(ctx, caller)
		if err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodGet, "/v1/admin/projects", err)
		}
		return &ListProjectsOutput{Body: model.ListProjectsResponse{Projects: projects}}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "createProject",
		Method:        http.MethodPost,
		Path:          "/v1/admin/projects",
		Summary:       "Create project",
		Description:   "Creates a new isolated vault project with its own Data Encryption Key.",
		Tags:          []string{"Projects"},
		DefaultStatus: http.StatusCreated,
		MaxBodyBytes:  -1,
		Security:      bearerAuthSecurity,
	}, func(ctx context.Context, input *CreateProjectInput) (*ProjectOutput, error) {
		caller, err := callerForListener(ctx, listener)
		if err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodPost, "/v1/admin/projects", err)
		}
		project, err := deps.Vault.CreateProject(ctx, caller, input.Body)
		if err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodPost, "/v1/admin/projects", err)
		}
		return &ProjectOutput{Body: project}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "getProject",
		Method:        http.MethodGet,
		Path:          "/v1/admin/projects/{project}",
		Summary:       "Get project",
		Description:   "Returns metadata and environments for a single project.",
		Tags:          []string{"Projects"},
		DefaultStatus: http.StatusOK,
		Security:      bearerAuthSecurity,
	}, func(ctx context.Context, input *ProjectPathInput) (*ProjectOutput, error) {
		caller, err := callerForListener(ctx, listener)
		if err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodGet, "/v1/admin/projects/{project}", err)
		}
		project, err := deps.Vault.GetProject(ctx, caller, input.Project)
		if err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodGet, "/v1/admin/projects/{project}", err)
		}
		return &ProjectOutput{Body: project}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "updateProject",
		Method:        http.MethodPatch,
		Path:          "/v1/admin/projects/{project}",
		Summary:       "Update project",
		Description:   "Updates mutable display metadata on an existing project.",
		Tags:          []string{"Projects"},
		DefaultStatus: http.StatusOK,
		MaxBodyBytes:  -1,
		Security:      bearerAuthSecurity,
	}, func(ctx context.Context, input *UpdateProjectInput) (*ProjectOutput, error) {
		caller, err := callerForListener(ctx, listener)
		if err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodPatch, "/v1/admin/projects/{project}", err)
		}
		project, err := deps.Vault.UpdateProject(ctx, caller, input.Project, input.Body)
		if err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodPatch, "/v1/admin/projects/{project}", err)
		}
		return &ProjectOutput{Body: project}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "deleteProject",
		Method:        http.MethodDelete,
		Path:          "/v1/admin/projects/{project}",
		Summary:       "Delete project",
		Description:   "Deletes a project and its encrypted key material.",
		Tags:          []string{"Projects"},
		DefaultStatus: http.StatusNoContent,
		Security:      bearerAuthSecurity,
	}, func(ctx context.Context, input *ProjectPathInput) (*struct{}, error) {
		caller, err := callerForListener(ctx, listener)
		if err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodDelete, "/v1/admin/projects/{project}", err)
		}
		if err := deps.Vault.DeleteProject(ctx, caller, input.Project); err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodDelete, "/v1/admin/projects/{project}", err)
		}
		return nil, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "createEnvironment",
		Method:        http.MethodPost,
		Path:          "/v1/admin/projects/{project}/envs",
		Summary:       "Create environment",
		Description:   "Creates a new environment within an existing project.",
		Tags:          []string{"Environments"},
		DefaultStatus: http.StatusCreated,
		MaxBodyBytes:  -1,
		Security:      bearerAuthSecurity,
	}, func(ctx context.Context, input *CreateEnvironmentInput) (*EnvironmentOutput, error) {
		caller, err := callerForListener(ctx, listener)
		if err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodPost, "/v1/admin/projects/{project}/envs", err)
		}
		environment, err := deps.Vault.CreateEnvironment(ctx, caller, input.Project, input.Body)
		if err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodPost, "/v1/admin/projects/{project}/envs", err)
		}
		return &EnvironmentOutput{Body: environment}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "deleteEnvironment",
		Method:        http.MethodDelete,
		Path:          "/v1/admin/projects/{project}/envs/{env}",
		Summary:       "Delete environment",
		Description:   "Deletes an environment from a project.",
		Tags:          []string{"Environments"},
		DefaultStatus: http.StatusNoContent,
		Security:      bearerAuthSecurity,
	}, func(ctx context.Context, input *EnvironmentPathInput) (*struct{}, error) {
		caller, err := callerForListener(ctx, listener)
		if err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodDelete, "/v1/admin/projects/{project}/envs/{env}", err)
		}
		if err := deps.Vault.DeleteEnvironment(ctx, caller, input.Project, input.Environment); err != nil {
			return nil, handleAdminError(ctx, deps, http.MethodDelete, "/v1/admin/projects/{project}/envs/{env}", err)
		}
		return nil, nil
	})
}
