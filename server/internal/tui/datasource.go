// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package tui

import (
	"context"
	"errors"

	client "github.com/cafecito-games/boveda/sdk/go"
)

// DataSource abstracts every Boveda API operation used by the interactive TUI.
type DataSource interface {
	Status(ctx context.Context) (client.VaultStatusResponse, error)
	WhoAmI(ctx context.Context) (client.WhoAmIResponse, error)

	ListProjects(ctx context.Context) (client.ListProjectsResponse, error)
	CreateProject(ctx context.Context, request client.CreateProjectRequest) (client.Project, error)
	CreateEnvironment(ctx context.Context, project string, request client.CreateEnvironmentRequest) (client.Environment, error)

	ListFolders(ctx context.Context, project, environment, folderPath string, recursive bool) (client.ListFoldersResponse, error)
	CreateFolder(ctx context.Context, project, environment, folderPath string) (client.FolderInfo, error)
	DeleteFolder(ctx context.Context, project, environment, folderPath string, recursive bool) error

	ListSecrets(ctx context.Context, project, environment, folderPath string, recursive, includeValues bool) (client.ListSecretsResponse, error)
	GetSecret(ctx context.Context, project, environment, folderPath, name string, version int) (client.SecretItem, error)
	PutSecret(ctx context.Context, project, environment, name string, request client.PutSecretRequest) (client.SecretItem, error)
	DeleteSecret(ctx context.Context, project, environment, folderPath, name string) error
	ListSecretVersions(ctx context.Context, project, environment, folderPath, name string, includeValues bool) (client.ListSecretVersionsResponse, error)
	RollbackSecret(ctx context.Context, project, environment, name string, request client.RollbackSecretRequest) (client.SecretItem, error)

	ListIdentities(ctx context.Context) (client.ListIdentitiesResponse, error)
	CreateIdentity(ctx context.Context, request client.CreateIdentityRequest) (client.Identity, error)
	DeleteIdentity(ctx context.Context, identityID string) error
	CreateClientSecret(ctx context.Context, identityID string, request client.CreateClientSecretRequest) (client.CreateClientSecretResponse, error)
	RevokeIdentityTokens(ctx context.Context, identityID string) error

	QueryAudit(ctx context.Context, filter client.AuditFilter) (client.ListAuditResponse, error)
}

var _ DataSource = (*client.Client)(nil)

var errNilClient = errors.New("boveda tui: api client is nil")

type clientDataSource struct {
	apiClient *client.Client
}

// NewClientDataSource wraps a live *client.Client as a TUI DataSource.
func NewClientDataSource(apiClient *client.Client) DataSource {
	return &clientDataSource{apiClient: apiClient}
}

func (source *clientDataSource) Status(ctx context.Context) (client.VaultStatusResponse, error) {
	if source.apiClient == nil {
		return client.VaultStatusResponse{}, errNilClient
	}
	return source.apiClient.Status(ctx)
}

func (source *clientDataSource) WhoAmI(ctx context.Context) (client.WhoAmIResponse, error) {
	if source.apiClient == nil {
		return client.WhoAmIResponse{}, errNilClient
	}
	return source.apiClient.WhoAmI(ctx)
}

func (source *clientDataSource) ListProjects(ctx context.Context) (client.ListProjectsResponse, error) {
	if source.apiClient == nil {
		return client.ListProjectsResponse{}, errNilClient
	}
	return source.apiClient.ListProjects(ctx)
}

func (source *clientDataSource) CreateProject(ctx context.Context, request client.CreateProjectRequest) (client.Project, error) {
	if source.apiClient == nil {
		return client.Project{}, errNilClient
	}
	return source.apiClient.CreateProject(ctx, request)
}

func (source *clientDataSource) CreateEnvironment(ctx context.Context, project string, request client.CreateEnvironmentRequest) (client.Environment, error) {
	if source.apiClient == nil {
		return client.Environment{}, errNilClient
	}
	return source.apiClient.CreateEnvironment(ctx, project, request)
}

func (source *clientDataSource) ListFolders(ctx context.Context, project, environment, folderPath string, recursive bool) (client.ListFoldersResponse, error) {
	if source.apiClient == nil {
		return client.ListFoldersResponse{}, errNilClient
	}
	return source.apiClient.ListFolders(ctx, project, environment, folderPath, recursive)
}

func (source *clientDataSource) CreateFolder(ctx context.Context, project, environment, folderPath string) (client.FolderInfo, error) {
	if source.apiClient == nil {
		return client.FolderInfo{}, errNilClient
	}
	return source.apiClient.CreateFolder(ctx, project, environment, folderPath)
}

func (source *clientDataSource) DeleteFolder(ctx context.Context, project, environment, folderPath string, recursive bool) error {
	if source.apiClient == nil {
		return errNilClient
	}
	return source.apiClient.DeleteFolder(ctx, project, environment, folderPath, recursive)
}

func (source *clientDataSource) ListSecrets(ctx context.Context, project, environment, folderPath string, recursive, includeValues bool) (client.ListSecretsResponse, error) {
	if source.apiClient == nil {
		return client.ListSecretsResponse{}, errNilClient
	}
	return source.apiClient.ListSecrets(ctx, project, environment, folderPath, recursive, includeValues)
}

func (source *clientDataSource) GetSecret(ctx context.Context, project, environment, folderPath, name string, version int) (client.SecretItem, error) {
	if source.apiClient == nil {
		return client.SecretItem{}, errNilClient
	}
	return source.apiClient.GetSecret(ctx, project, environment, folderPath, name, version)
}

func (source *clientDataSource) PutSecret(ctx context.Context, project, environment, name string, request client.PutSecretRequest) (client.SecretItem, error) {
	if source.apiClient == nil {
		return client.SecretItem{}, errNilClient
	}
	return source.apiClient.PutSecret(ctx, project, environment, name, request)
}

func (source *clientDataSource) DeleteSecret(ctx context.Context, project, environment, folderPath, name string) error {
	if source.apiClient == nil {
		return errNilClient
	}
	return source.apiClient.DeleteSecret(ctx, project, environment, folderPath, name)
}

func (source *clientDataSource) ListSecretVersions(ctx context.Context, project, environment, folderPath, name string, includeValues bool) (client.ListSecretVersionsResponse, error) {
	if source.apiClient == nil {
		return client.ListSecretVersionsResponse{}, errNilClient
	}
	return source.apiClient.ListSecretVersions(ctx, project, environment, folderPath, name, includeValues)
}

func (source *clientDataSource) RollbackSecret(ctx context.Context, project, environment, name string, request client.RollbackSecretRequest) (client.SecretItem, error) {
	if source.apiClient == nil {
		return client.SecretItem{}, errNilClient
	}
	return source.apiClient.RollbackSecret(ctx, project, environment, name, request)
}

func (source *clientDataSource) ListIdentities(ctx context.Context) (client.ListIdentitiesResponse, error) {
	if source.apiClient == nil {
		return client.ListIdentitiesResponse{}, errNilClient
	}
	return source.apiClient.ListIdentities(ctx)
}

func (source *clientDataSource) CreateIdentity(ctx context.Context, request client.CreateIdentityRequest) (client.Identity, error) {
	if source.apiClient == nil {
		return client.Identity{}, errNilClient
	}
	return source.apiClient.CreateIdentity(ctx, request)
}

func (source *clientDataSource) DeleteIdentity(ctx context.Context, identityID string) error {
	if source.apiClient == nil {
		return errNilClient
	}
	return source.apiClient.DeleteIdentity(ctx, identityID)
}

func (source *clientDataSource) CreateClientSecret(ctx context.Context, identityID string, request client.CreateClientSecretRequest) (client.CreateClientSecretResponse, error) {
	if source.apiClient == nil {
		return client.CreateClientSecretResponse{}, errNilClient
	}
	return source.apiClient.CreateClientSecret(ctx, identityID, request)
}

func (source *clientDataSource) RevokeIdentityTokens(ctx context.Context, identityID string) error {
	if source.apiClient == nil {
		return errNilClient
	}
	return source.apiClient.RevokeIdentityTokens(ctx, identityID)
}

func (source *clientDataSource) QueryAudit(ctx context.Context, filter client.AuditFilter) (client.ListAuditResponse, error) {
	if source.apiClient == nil {
		return client.ListAuditResponse{}, errNilClient
	}
	return source.apiClient.QueryAudit(ctx, filter)
}
