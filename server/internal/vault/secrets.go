// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package vault

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	observe "github.com/cafecito-games/observe/sdk/go"

	"github.com/cafecito-games/boveda/server/internal/model"
	"github.com/cafecito-games/boveda/server/internal/policy"
)

// ListProjects returns all vault projects sorted by slug (admin only).
func (v *Vault) ListProjects(ctx context.Context, caller *Caller) ([]model.Project, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := v.authorizeAdmin(ctx, caller, "project.list", "*", "*", "/"); err != nil {
		return nil, err
	}

	v.mu.RLock()
	projects := make([]model.Project, 0, len(v.projects))
	for _, project := range v.projects {
		projects = append(projects, cloneProject(project))
	}
	v.mu.RUnlock()

	slices.SortFunc(projects, func(left, right model.Project) int {
		return cmp.Compare(left.Slug, right.Slug)
	})
	return projects, nil
}

// GetProject returns a single project by slug (admin only).
func (v *Vault) GetProject(ctx context.Context, caller *Caller, slug string) (model.Project, error) {
	if err := ctx.Err(); err != nil {
		return model.Project{}, err
	}
	if err := model.ValidateSlug(slug); err != nil {
		return model.Project{}, err
	}
	if err := v.authorizeAdmin(ctx, caller, "project.get", slug, "*", "/"); err != nil {
		return model.Project{}, err
	}

	v.mu.RLock()
	project, exists := v.projects[slug]
	if !exists {
		v.mu.RUnlock()
		return model.Project{}, fmt.Errorf("%w: project %q", model.ErrNotFound, slug)
	}
	copied := cloneProject(project)
	v.mu.RUnlock()
	return copied, nil
}

// CreateProject creates a new project with its own DEK and optional initial environments (admin only).
func (v *Vault) CreateProject(ctx context.Context, caller *Caller, request model.CreateProjectRequest) (model.Project, error) {
	if err := ctx.Err(); err != nil {
		return model.Project{}, err
	}
	slug := strings.TrimSpace(request.Slug)
	if err := model.ValidateSlug(slug); err != nil {
		return model.Project{}, err
	}
	if err := v.authorizeAdmin(ctx, caller, "project.create", slug, "*", "/"); err != nil {
		return model.Project{}, err
	}

	environmentSlugs := make([]string, 0, len(request.Environments))
	seenEnvironments := make(map[string]struct{}, len(request.Environments))
	for _, rawEnvironment := range request.Environments {
		environmentSlug := strings.TrimSpace(rawEnvironment)
		if err := model.ValidateSlug(environmentSlug); err != nil {
			return model.Project{}, err
		}
		if _, duplicate := seenEnvironments[environmentSlug]; duplicate {
			continue
		}
		seenEnvironments[environmentSlug] = struct{}{}
		environmentSlugs = append(environmentSlugs, environmentSlug)
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	if _, exists := v.projects[slug]; exists {
		return model.Project{}, fmt.Errorf("%w: project %q", model.ErrAlreadyExists, slug)
	}

	_, createdDEK, err := v.keyring.EnsureProjectDEK(slug)
	if err != nil {
		return model.Project{}, fmt.Errorf("ensure project DEK: %w", err)
	}
	if createdDEK {
		if err := v.persistKeyringLocked(ctx); err != nil {
			v.keyring.DeleteProjectDEK(slug)
			return model.Project{}, err
		}
	}

	now := v.currentTime().UTC()
	environments := make(map[string]*model.Environment, len(environmentSlugs))
	for _, environmentSlug := range environmentSlugs {
		environments[environmentSlug] = &model.Environment{
			Slug:      environmentSlug,
			Folders:   []string{"/"},
			CreatedAt: now,
		}
	}

	project := &model.Project{
		Slug:         slug,
		DisplayName:  strings.TrimSpace(request.DisplayName),
		Description:  strings.TrimSpace(request.Description),
		Environments: environments,
		CreatedAt:    now,
		UpdatedAt:    now,
	}

	if err := v.persistProjectLocked(ctx, project); err != nil {
		if createdDEK {
			v.keyring.DeleteProjectDEK(slug)
			_ = v.persistKeyringLocked(ctx)
		}
		return model.Project{}, err
	}

	v.projects[slug] = project
	v.secrets[slug] = make(map[string]map[string]*model.SecretRecord, len(environmentSlugs))
	for _, environmentSlug := range environmentSlugs {
		v.secrets[slug][environmentSlug] = make(map[string]*model.SecretRecord)
	}

	v.recordCallerAudit(ctx, caller, "project.create", slug, "", "/", "", "allowed", "", "")
	return cloneProject(project), nil
}

// UpdateProject updates display metadata on an existing project (admin only).
func (v *Vault) UpdateProject(ctx context.Context, caller *Caller, slug string, request model.UpdateProjectRequest) (model.Project, error) {
	if err := ctx.Err(); err != nil {
		return model.Project{}, err
	}
	if err := model.ValidateSlug(slug); err != nil {
		return model.Project{}, err
	}
	if err := v.authorizeAdmin(ctx, caller, "project.update", slug, "*", "/"); err != nil {
		return model.Project{}, err
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	existing, exists := v.projects[slug]
	if !exists {
		return model.Project{}, fmt.Errorf("%w: project %q", model.ErrNotFound, slug)
	}

	updated := cloneProject(existing)
	if request.DisplayName != nil {
		updated.DisplayName = strings.TrimSpace(*request.DisplayName)
	}
	if request.Description != nil {
		updated.Description = strings.TrimSpace(*request.Description)
	}
	updated.UpdatedAt = v.currentTime().UTC()

	if err := v.persistProjectLocked(ctx, &updated); err != nil {
		return model.Project{}, err
	}

	v.projects[slug] = &updated
	v.recordCallerAudit(ctx, caller, "project.update", slug, "", "/", "", "allowed", "", "")
	return cloneProject(&updated), nil
}

// DeleteProject removes a project, all its encrypted secret objects, and its DEK (admin only).
func (v *Vault) DeleteProject(ctx context.Context, caller *Caller, slug string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := model.ValidateSlug(slug); err != nil {
		return err
	}
	if err := v.authorizeAdmin(ctx, caller, "project.delete", slug, "*", "/"); err != nil {
		return err
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	return v.executeDeleteProjectLocked(ctx, caller, slug)
}

func (v *Vault) executeDeleteProjectLocked(ctx context.Context, caller *Caller, slug string) error {
	if _, exists := v.projects[slug]; !exists {
		return fmt.Errorf("%w: project %q", model.ErrNotFound, slug)
	}

	envSlugs := make([]string, 0, len(v.secrets[slug]))
	for envSlug := range v.secrets[slug] {
		envSlugs = append(envSlugs, envSlug)
	}
	slices.Sort(envSlugs)

	for _, envSlug := range envSlugs {
		secretMap := v.secrets[slug][envSlug]
		secretKeys := make([]string, 0, len(secretMap))
		for key := range secretMap {
			secretKeys = append(secretKeys, key)
		}
		slices.Sort(secretKeys)
		for _, key := range secretKeys {
			record := secretMap[key]
			objectKey := model.SecretObjectKey(record.Project, record.Environment, record.Path, record.Name)
			if err := v.store.Delete(ctx, objectKey); err != nil {
				return &storageCommitError{err: fmt.Errorf("delete secret object %q: %w", objectKey, err)}
			}
			delete(secretMap, key)
		}
	}

	if err := v.store.Delete(ctx, model.ProjectMetaObjectKey(slug)); err != nil {
		return &storageCommitError{err: fmt.Errorf("delete project metadata %q: %w", slug, err)}
	}

	if v.keyring.DeleteProjectDEK(slug) {
		if err := v.persistKeyringLocked(ctx); err != nil {
			return &storageCommitError{err: err}
		}
	}

	delete(v.projects, slug)
	delete(v.secrets, slug)
	v.recordCallerAudit(ctx, caller, "project.delete", slug, "", "/", "", "allowed", "", "")
	return nil
}

// CreateEnvironment creates a new environment inside an existing project (admin only).
func (v *Vault) CreateEnvironment(ctx context.Context, caller *Caller, projectSlug string, request model.CreateEnvironmentRequest) (model.Environment, error) {
	if err := ctx.Err(); err != nil {
		return model.Environment{}, err
	}
	if err := model.ValidateSlug(projectSlug); err != nil {
		return model.Environment{}, err
	}
	environmentSlug := strings.TrimSpace(request.Slug)
	if err := model.ValidateSlug(environmentSlug); err != nil {
		return model.Environment{}, err
	}
	if err := v.authorizeAdmin(ctx, caller, "environment.create", projectSlug, environmentSlug, "/"); err != nil {
		return model.Environment{}, err
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	existing, exists := v.projects[projectSlug]
	if !exists {
		return model.Environment{}, fmt.Errorf("%w: project %q", model.ErrNotFound, projectSlug)
	}
	if _, envExists := existing.Environments[environmentSlug]; envExists {
		return model.Environment{}, fmt.Errorf("%w: environment %q in project %q", model.ErrAlreadyExists, environmentSlug, projectSlug)
	}

	now := v.currentTime().UTC()
	newEnvironment := &model.Environment{
		Slug:        environmentSlug,
		Description: strings.TrimSpace(request.Description),
		Folders:     []string{"/"},
		CreatedAt:   now,
	}

	updatedProject := cloneProject(existing)
	updatedProject.Environments[environmentSlug] = newEnvironment
	updatedProject.UpdatedAt = now

	if err := v.persistProjectLocked(ctx, &updatedProject); err != nil {
		return model.Environment{}, err
	}

	v.projects[projectSlug] = &updatedProject
	if v.secrets[projectSlug] == nil {
		v.secrets[projectSlug] = make(map[string]map[string]*model.SecretRecord)
	}
	v.secrets[projectSlug][environmentSlug] = make(map[string]*model.SecretRecord)

	v.recordCallerAudit(ctx, caller, "environment.create", projectSlug, environmentSlug, "/", "", "allowed", "", "")
	return cloneEnvironment(newEnvironment), nil
}

// DeleteEnvironment deletes an environment and all its secrets from a project (admin only).
func (v *Vault) DeleteEnvironment(ctx context.Context, caller *Caller, projectSlug, environmentSlug string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := model.ValidateSlug(projectSlug); err != nil {
		return err
	}
	if err := model.ValidateSlug(environmentSlug); err != nil {
		return err
	}
	if err := v.authorizeAdmin(ctx, caller, "environment.delete", projectSlug, environmentSlug, "/"); err != nil {
		return err
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	return v.executeDeleteEnvironmentLocked(ctx, caller, projectSlug, environmentSlug)
}

func (v *Vault) executeDeleteEnvironmentLocked(ctx context.Context, caller *Caller, projectSlug, environmentSlug string) error {
	existing, exists := v.projects[projectSlug]
	if !exists {
		return fmt.Errorf("%w: project %q", model.ErrNotFound, projectSlug)
	}
	if _, envExists := existing.Environments[environmentSlug]; !envExists {
		return fmt.Errorf("%w: environment %q in project %q", model.ErrNotFound, environmentSlug, projectSlug)
	}

	secretMap := v.secrets[projectSlug][environmentSlug]
	secretKeys := make([]string, 0, len(secretMap))
	for key := range secretMap {
		secretKeys = append(secretKeys, key)
	}
	slices.Sort(secretKeys)

	for _, key := range secretKeys {
		record := secretMap[key]
		objectKey := model.SecretObjectKey(record.Project, record.Environment, record.Path, record.Name)
		if err := v.store.Delete(ctx, objectKey); err != nil {
			return &storageCommitError{err: fmt.Errorf("delete secret object %q: %w", objectKey, err)}
		}
		delete(secretMap, key)
	}

	updatedProject := cloneProject(existing)
	delete(updatedProject.Environments, environmentSlug)
	updatedProject.UpdatedAt = v.currentTime().UTC()

	if err := v.persistProjectLocked(ctx, &updatedProject); err != nil {
		return &storageCommitError{err: err}
	}

	v.projects[projectSlug] = &updatedProject
	delete(v.secrets[projectSlug], environmentSlug)

	v.recordCallerAudit(ctx, caller, "environment.delete", projectSlug, environmentSlug, "/", "", "allowed", "", "")
	return nil
}

// ListFolders lists authorized folders under rawPath within a project environment.
func (v *Vault) ListFolders(
	ctx context.Context,
	caller *Caller,
	projectSlug string,
	environmentSlug string,
	rawPath string,
	recursive bool,
) (model.ListFoldersResponse, error) {
	if err := ctx.Err(); err != nil {
		return model.ListFoldersResponse{}, err
	}
	if err := model.ValidateSlug(projectSlug); err != nil {
		return model.ListFoldersResponse{}, err
	}
	if err := model.ValidateSlug(environmentSlug); err != nil {
		return model.ListFoldersResponse{}, err
	}
	folderPath, err := model.NormalizeFolderPath(rawPath)
	if err != nil {
		return model.ListFoldersResponse{}, err
	}
	if err := v.authorizeOperation(ctx, caller, model.OperationFolderList, "folder.list", projectSlug, environmentSlug, folderPath, ""); err != nil {
		return model.ListFoldersResponse{}, err
	}

	v.mu.RLock()
	project, exists := v.projects[projectSlug]
	if !exists {
		v.mu.RUnlock()
		return model.ListFoldersResponse{}, fmt.Errorf("%w: project %q", model.ErrNotFound, projectSlug)
	}
	environment, envExists := project.Environments[environmentSlug]
	if !envExists {
		v.mu.RUnlock()
		return model.ListFoldersResponse{}, fmt.Errorf("%w: environment %q", model.ErrNotFound, environmentSlug)
	}
	if !slices.Contains(environment.Folders, folderPath) {
		v.mu.RUnlock()
		return model.ListFoldersResponse{}, fmt.Errorf("%w: folder %q", model.ErrNotFound, folderPath)
	}

	secretCounts := make(map[string]int)
	for _, record := range v.secrets[projectSlug][environmentSlug] {
		if hasExplicitDeniedFolderAncestor(caller, model.OperationSecretList, projectSlug, environmentSlug, folderPath, record.Path) {
			continue
		}
		decision := policy.Evaluate(policy.Request{
			Identity:    caller.Identity,
			Action:      model.ActionList,
			Operation:   model.OperationSecretList,
			Project:     projectSlug,
			Environment: environmentSlug,
			Path:        model.JoinSecretPath(record.Path, record.Name),
			Listener:    caller.Listener,
			SourceIP:    caller.SourceIP,
		})
		if decision.Allowed {
			secretCounts[record.Path]++
		}
	}

	folders := make([]model.FolderInfo, 0)
	for _, candidate := range environment.Folders {
		if recursive {
			if candidate != folderPath && !isDescendantFolder(candidate, folderPath) {
				continue
			}
		} else {
			if candidate == folderPath || model.ParentFolder(candidate) != folderPath {
				continue
			}
		}
		if hasExplicitDeniedFolderAncestor(caller, model.OperationFolderList, projectSlug, environmentSlug, folderPath, candidate) {
			continue
		}
		decision := policy.Evaluate(policy.Request{
			Identity:    caller.Identity,
			Action:      model.ActionList,
			Operation:   model.OperationFolderList,
			Project:     projectSlug,
			Environment: environmentSlug,
			Path:        candidate,
			Listener:    caller.Listener,
			SourceIP:    caller.SourceIP,
		})
		if !decision.Allowed {
			continue
		}
		folders = append(folders, model.FolderInfo{
			Path:        candidate,
			SecretCount: secretCounts[candidate],
		})
	}
	v.mu.RUnlock()

	slices.SortFunc(folders, func(left, right model.FolderInfo) int {
		return cmp.Compare(left.Path, right.Path)
	})

	v.recordCallerAudit(ctx, caller, "folder.list", projectSlug, environmentSlug, folderPath, "", "allowed", "", "")
	return model.ListFoldersResponse{
		Project:     projectSlug,
		Environment: environmentSlug,
		Path:        folderPath,
		Folders:     folders,
	}, nil
}

// CreateFolder ensures rawPath and all missing ancestor folders exist atomically.
func (v *Vault) CreateFolder(
	ctx context.Context,
	caller *Caller,
	projectSlug string,
	environmentSlug string,
	rawPath string,
) (model.FolderInfo, error) {
	if err := ctx.Err(); err != nil {
		return model.FolderInfo{}, err
	}
	if err := model.ValidateSlug(projectSlug); err != nil {
		return model.FolderInfo{}, err
	}
	if err := model.ValidateSlug(environmentSlug); err != nil {
		return model.FolderInfo{}, err
	}
	folderPath, err := model.NormalizeFolderPath(rawPath)
	if err != nil {
		return model.FolderInfo{}, err
	}
	if err := v.authorizeOperation(ctx, caller, model.OperationFolderCreate, "folder.create", projectSlug, environmentSlug, folderPath, ""); err != nil {
		return model.FolderInfo{}, err
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	existing, exists := v.projects[projectSlug]
	if !exists {
		return model.FolderInfo{}, fmt.Errorf("%w: project %q", model.ErrNotFound, projectSlug)
	}
	environment, envExists := existing.Environments[environmentSlug]
	if !envExists {
		return model.FolderInfo{}, fmt.Errorf("%w: environment %q", model.ErrNotFound, environmentSlug)
	}

	updatedProject := cloneProject(existing)
	updatedEnvironment := updatedProject.Environments[environmentSlug]
	beforeCount := len(updatedEnvironment.Folders)
	updatedEnvironment.Folders = ensureRootAndSortFolders(append(updatedEnvironment.Folders, model.AncestorFolders(folderPath)...))
	changed := len(updatedEnvironment.Folders) != beforeCount

	if changed {
		updatedProject.UpdatedAt = v.currentTime().UTC()
		if err := v.persistProjectLocked(ctx, &updatedProject); err != nil {
			return model.FolderInfo{}, err
		}
		v.projects[projectSlug] = &updatedProject
	} else {
		_ = environment
	}

	secretCount := 0
	for _, record := range v.secrets[projectSlug][environmentSlug] {
		if record.Path == folderPath {
			secretCount++
		}
	}

	v.recordCallerAudit(ctx, caller, "folder.create", projectSlug, environmentSlug, folderPath, "", "allowed", "", "")
	return model.FolderInfo{
		Path:        folderPath,
		SecretCount: secretCount,
	}, nil
}

// DeleteFolder removes a folder, rejecting non-empty folders unless recursive is true.
func (v *Vault) DeleteFolder(
	ctx context.Context,
	caller *Caller,
	projectSlug string,
	environmentSlug string,
	rawPath string,
	recursive bool,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	folderPath, err := validateDeleteFolderInput(projectSlug, environmentSlug, rawPath)
	if err != nil {
		return err
	}
	if err := v.authorizeOperation(ctx, caller, model.OperationFolderDelete, "folder.delete", projectSlug, environmentSlug, folderPath, ""); err != nil {
		return err
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	return v.executeDeleteFolderLocked(ctx, caller, projectSlug, environmentSlug, folderPath, recursive)
}

func validateDeleteFolderInput(projectSlug, environmentSlug, rawPath string) (string, error) {
	if err := model.ValidateSlug(projectSlug); err != nil {
		return "", err
	}
	if err := model.ValidateSlug(environmentSlug); err != nil {
		return "", err
	}
	folderPath, err := model.NormalizeFolderPath(rawPath)
	if err != nil {
		return "", err
	}
	if folderPath == "/" {
		return "", fmt.Errorf("%w: root folder '/' cannot be deleted", model.ErrInvalidInput)
	}
	return folderPath, nil
}

func (v *Vault) collectFolderDeleteTargetsLocked(projectSlug, environmentSlug, folderPath string) (*model.Project, *model.Environment, []string, []*model.SecretRecord, error) {
	existing, exists := v.projects[projectSlug]
	if !exists {
		return nil, nil, nil, nil, fmt.Errorf("%w: project %q", model.ErrNotFound, projectSlug)
	}
	environment, envExists := existing.Environments[environmentSlug]
	if !envExists {
		return nil, nil, nil, nil, fmt.Errorf("%w: environment %q", model.ErrNotFound, environmentSlug)
	}
	if !slices.Contains(environment.Folders, folderPath) {
		return nil, nil, nil, nil, fmt.Errorf("%w: folder %q", model.ErrNotFound, folderPath)
	}

	var childFolders []string
	for _, candidate := range environment.Folders {
		if isDescendantFolder(candidate, folderPath) {
			childFolders = append(childFolders, candidate)
		}
	}
	slices.Sort(childFolders)

	var affectedSecrets []*model.SecretRecord
	for _, record := range v.secrets[projectSlug][environmentSlug] {
		if record.Path == folderPath || isDescendantFolder(record.Path, folderPath) {
			affectedSecrets = append(affectedSecrets, record)
		}
	}
	slices.SortFunc(affectedSecrets, func(left, right *model.SecretRecord) int {
		if pathCmp := cmp.Compare(left.Path, right.Path); pathCmp != 0 {
			return pathCmp
		}
		return cmp.Compare(left.Name, right.Name)
	})
	return existing, environment, childFolders, affectedSecrets, nil
}

func (v *Vault) authorizeFolderDescendantsLocked(
	ctx context.Context,
	caller *Caller,
	auditAction string,
	projectSlug string,
	environmentSlug string,
	folderPath string,
	childFolders []string,
	affectedSecrets []*model.SecretRecord,
) error {
	for _, childFolder := range childFolders {
		decision := policy.Evaluate(policy.Request{
			Identity:    caller.Identity,
			Action:      model.ActionDelete,
			Operation:   model.OperationFolderDelete,
			Project:     projectSlug,
			Environment: environmentSlug,
			Path:        childFolder,
			Listener:    caller.Listener,
			SourceIP:    caller.SourceIP,
		})
		if !decision.Allowed {
			v.recordCallerAudit(ctx, caller, auditAction, projectSlug, environmentSlug, folderPath, "", "denied", "forbidden", "insufficient permission for recursive descendant deletion")
			return fmt.Errorf("%w: insufficient permission to recursively delete one or more descendants under folder %q", model.ErrForbidden, folderPath)
		}
	}
	for _, record := range affectedSecrets {
		secretPath := model.JoinSecretPath(record.Path, record.Name)
		decision := policy.Evaluate(policy.Request{
			Identity:    caller.Identity,
			Action:      model.ActionDelete,
			Operation:   model.OperationSecretDelete,
			Project:     projectSlug,
			Environment: environmentSlug,
			Path:        secretPath,
			Listener:    caller.Listener,
			SourceIP:    caller.SourceIP,
		})
		if !decision.Allowed {
			v.recordCallerAudit(ctx, caller, auditAction, projectSlug, environmentSlug, folderPath, "", "denied", "forbidden", "insufficient permission for recursive descendant deletion")
			return fmt.Errorf("%w: insufficient permission to recursively delete one or more descendants under folder %q", model.ErrForbidden, folderPath)
		}
	}
	return nil
}

func (v *Vault) executeDeleteFolderLocked(
	ctx context.Context,
	caller *Caller,
	projectSlug string,
	environmentSlug string,
	folderPath string,
	recursive bool,
) error {
	existing, environment, childFolders, affectedSecrets, err := v.collectFolderDeleteTargetsLocked(projectSlug, environmentSlug, folderPath)
	if err != nil {
		return err
	}

	if !recursive && (len(childFolders) > 0 || len(affectedSecrets) > 0) {
		return fmt.Errorf("%w: folder %q is not empty; pass recursive=true to delete nested contents", model.ErrFolderNotEmpty, folderPath)
	}

	if recursive {
		if err := v.authorizeFolderDescendantsLocked(ctx, caller, "folder.delete", projectSlug, environmentSlug, folderPath, childFolders, affectedSecrets); err != nil {
			return err
		}
		for _, record := range affectedSecrets {
			objectKey := model.SecretObjectKey(record.Project, record.Environment, record.Path, record.Name)
			if err := v.store.Delete(ctx, objectKey); err != nil {
				return &storageCommitError{err: fmt.Errorf("delete secret object %q: %w", objectKey, err)}
			}
			delete(v.secrets[projectSlug][environmentSlug], secretMapKey(record.Path, record.Name))
		}
	}

	updatedProject := cloneProject(existing)
	remainingFolders := make([]string, 0, len(environment.Folders))
	for _, candidate := range environment.Folders {
		if candidate == folderPath || (recursive && isDescendantFolder(candidate, folderPath)) {
			continue
		}
		remainingFolders = append(remainingFolders, candidate)
	}
	updatedProject.Environments[environmentSlug].Folders = ensureRootAndSortFolders(remainingFolders)
	updatedProject.UpdatedAt = v.currentTime().UTC()

	if err := v.persistProjectLocked(ctx, &updatedProject); err != nil {
		return &storageCommitError{err: err}
	}
	v.projects[projectSlug] = &updatedProject

	v.recordCallerAudit(ctx, caller, "folder.delete", projectSlug, environmentSlug, folderPath, "", "allowed", "", "")
	return nil
}

// ListSecrets lists secrets in a folder (or recursively), filtering out any secret paths denied by policy.
func (v *Vault) ListSecrets(
	ctx context.Context,
	caller *Caller,
	projectSlug string,
	environmentSlug string,
	rawPath string,
	recursive bool,
	includeValues bool,
) (model.ListSecretsResponse, error) {
	if err := ctx.Err(); err != nil {
		return model.ListSecretsResponse{}, err
	}
	if err := model.ValidateSlug(projectSlug); err != nil {
		return model.ListSecretsResponse{}, err
	}
	if err := model.ValidateSlug(environmentSlug); err != nil {
		return model.ListSecretsResponse{}, err
	}
	folderPath, err := model.NormalizeFolderPath(rawPath)
	if err != nil {
		return model.ListSecretsResponse{}, err
	}

	operation := model.OperationSecretList
	requiredAction := model.ActionList
	auditAction := "secret.list"
	if includeValues {
		operation = model.OperationSecretListValues
		requiredAction = model.ActionRead
	}
	if err := v.authorizeOperation(ctx, caller, operation, auditAction, projectSlug, environmentSlug, folderPath, ""); err != nil {
		return model.ListSecretsResponse{}, err
	}

	ctx, span := v.telemetry.StartSpan(ctx, "vault.list_secrets", "vault", observe.Attributes{
		"project":        projectSlug,
		"environment":    environmentSlug,
		"recursive":      recursive,
		"include_values": includeValues,
	})
	defer func() { _ = span.End(observe.SpanStatusOK) }()

	v.mu.RLock()
	project, exists := v.projects[projectSlug]
	if !exists {
		v.mu.RUnlock()
		return model.ListSecretsResponse{}, fmt.Errorf("%w: project %q", model.ErrNotFound, projectSlug)
	}
	environment, envExists := project.Environments[environmentSlug]
	if !envExists {
		v.mu.RUnlock()
		return model.ListSecretsResponse{}, fmt.Errorf("%w: environment %q", model.ErrNotFound, environmentSlug)
	}
	if !slices.Contains(environment.Folders, folderPath) {
		v.mu.RUnlock()
		return model.ListSecretsResponse{}, fmt.Errorf("%w: folder %q", model.ErrNotFound, folderPath)
	}

	items := make([]model.SecretItem, 0)
	for _, record := range v.secrets[projectSlug][environmentSlug] {
		if recursive {
			if record.Path != folderPath && !isDescendantFolder(record.Path, folderPath) {
				continue
			}
		} else if record.Path != folderPath {
			continue
		}

		if hasExplicitDeniedFolderAncestor(caller, operation, projectSlug, environmentSlug, folderPath, record.Path) {
			continue
		}

		secretPath := model.JoinSecretPath(record.Path, record.Name)
		decision := policy.Evaluate(policy.Request{
			Identity:    caller.Identity,
			Action:      requiredAction,
			Operation:   operation,
			Project:     projectSlug,
			Environment: environmentSlug,
			Path:        secretPath,
			Listener:    caller.Listener,
			SourceIP:    caller.SourceIP,
		})
		if !decision.Allowed {
			continue
		}

		latest, ok := record.LatestVersion()
		if !ok {
			continue
		}
		items = append(items, secretItemFromVersion(record, latest, includeValues))
	}
	v.mu.RUnlock()

	slices.SortFunc(items, func(left, right model.SecretItem) int {
		if pathCmp := cmp.Compare(left.Path, right.Path); pathCmp != 0 {
			return pathCmp
		}
		return cmp.Compare(left.Name, right.Name)
	})

	detail := ""
	if includeValues {
		detail = "include_values=true"
	}
	v.recordCallerAudit(ctx, caller, auditAction, projectSlug, environmentSlug, folderPath, "", "allowed", "", detail)
	return model.ListSecretsResponse{
		Project:     projectSlug,
		Environment: environmentSlug,
		Path:        folderPath,
		Recursive:   recursive,
		Secrets:     items,
	}, nil
}

// GetSecret fetches a single secret's exact bytes and metadata at the requested version ("latest" or positive integer).
func (v *Vault) GetSecret(
	ctx context.Context,
	caller *Caller,
	projectSlug string,
	environmentSlug string,
	rawPath string,
	name string,
	versionSpec string,
) (model.SecretItem, error) {
	if err := ctx.Err(); err != nil {
		return model.SecretItem{}, err
	}
	if err := model.ValidateSlug(projectSlug); err != nil {
		return model.SecretItem{}, err
	}
	if err := model.ValidateSlug(environmentSlug); err != nil {
		return model.SecretItem{}, err
	}
	folderPath, err := model.NormalizeFolderPath(rawPath)
	if err != nil {
		return model.SecretItem{}, err
	}
	if err := model.ValidateSecretName(name); err != nil {
		return model.SecretItem{}, err
	}

	secretPath := model.JoinSecretPath(folderPath, name)
	if err := v.authorizeOperation(ctx, caller, model.OperationSecretRead, "secret.read", projectSlug, environmentSlug, secretPath, name); err != nil {
		return model.SecretItem{}, err
	}

	ctx, span := v.telemetry.StartSpan(ctx, "vault.get_secret", "vault", observe.Attributes{
		"project":     projectSlug,
		"environment": environmentSlug,
	})
	defer func() { _ = span.End(observe.SpanStatusOK) }()

	targetVersion := 0
	trimmedVersion := strings.TrimSpace(versionSpec)
	if trimmedVersion != "" && trimmedVersion != "latest" {
		parsedVersion, parseErr := strconv.Atoi(trimmedVersion)
		if parseErr != nil || parsedVersion <= 0 {
			return model.SecretItem{}, fmt.Errorf("%w: invalid version %q (expected 'latest' or positive integer)", model.ErrInvalidInput, versionSpec)
		}
		targetVersion = parsedVersion
	}

	v.mu.RLock()
	record, exists := v.findSecretLocked(projectSlug, environmentSlug, folderPath, name)
	if !exists {
		v.mu.RUnlock()
		return model.SecretItem{}, fmt.Errorf("%w: secret %s", model.ErrNotFound, secretPath)
	}

	var selectedVersion model.SecretVersion
	foundVersion := false
	if targetVersion == 0 {
		selectedVersion, foundVersion = record.LatestVersion()
	} else {
		for _, version := range record.Versions {
			if version.Version == targetVersion {
				selectedVersion = version
				foundVersion = true
				break
			}
		}
	}
	if !foundVersion {
		v.mu.RUnlock()
		return model.SecretItem{}, fmt.Errorf("%w: secret %s version %d", model.ErrNotFound, secretPath, targetVersion)
	}

	item := secretItemFromVersion(record, selectedVersion, true)
	v.mu.RUnlock()

	v.recordCallerAudit(ctx, caller, "secret.read", projectSlug, environmentSlug, folderPath, name, "allowed", "", "")
	return item, nil
}

// PutSecret atomically creates or updates a secret with exact bytes, optional optimistic concurrency, and bounded version history.
func (v *Vault) PutSecret(
	ctx context.Context,
	caller *Caller,
	projectSlug string,
	environmentSlug string,
	name string,
	request model.PutSecretRequest,
) (model.SecretItem, error) {
	if err := ctx.Err(); err != nil {
		return model.SecretItem{}, err
	}
	folderPath, rawBytes, err := validatePutSecretInput(projectSlug, environmentSlug, name, request)
	if err != nil {
		return model.SecretItem{}, err
	}

	secretPath := model.JoinSecretPath(folderPath, name)
	if err := v.authorizeOperation(ctx, caller, model.OperationSecretPut, "secret.write", projectSlug, environmentSlug, secretPath, name); err != nil {
		return model.SecretItem{}, err
	}

	ctx, span := v.telemetry.StartSpan(ctx, "vault.put_secret", "vault", observe.Attributes{
		"project":     projectSlug,
		"environment": environmentSlug,
	})
	defer func() { _ = span.End(observe.SpanStatusOK) }()

	v.mu.Lock()
	defer v.mu.Unlock()

	return v.executePutSecretLocked(ctx, caller, projectSlug, environmentSlug, folderPath, name, rawBytes, request)
}

func validatePutSecretInput(projectSlug, environmentSlug, name string, request model.PutSecretRequest) (string, []byte, error) {
	if err := model.ValidateSlug(projectSlug); err != nil {
		return "", nil, err
	}
	if err := model.ValidateSlug(environmentSlug); err != nil {
		return "", nil, err
	}
	folderPath, err := model.NormalizeFolderPath(request.Path)
	if err != nil {
		return "", nil, err
	}
	if err := model.ValidateSecretName(name); err != nil {
		return "", nil, err
	}
	rawBytes, err := model.DecodeSecretBytes(request.Value, request.Encoding)
	if err != nil {
		return "", nil, err
	}
	return folderPath, rawBytes, nil
}

func (v *Vault) executePutSecretLocked(
	ctx context.Context,
	caller *Caller,
	projectSlug string,
	environmentSlug string,
	folderPath string,
	name string,
	rawBytes []byte,
	request model.PutSecretRequest,
) (model.SecretItem, error) {
	project, exists := v.projects[projectSlug]
	if !exists {
		return model.SecretItem{}, fmt.Errorf("%w: project %q", model.ErrNotFound, projectSlug)
	}
	environment, envExists := project.Environments[environmentSlug]
	if !envExists {
		return model.SecretItem{}, fmt.Errorf("%w: environment %q", model.ErrNotFound, environmentSlug)
	}

	now := v.currentTime().UTC()
	if !slices.Contains(environment.Folders, folderPath) {
		if !request.CreateFolders {
			return model.SecretItem{}, fmt.Errorf("%w: folder %q does not exist (set create_folders=true to create automatically)", model.ErrNotFound, folderPath)
		}
		if caller != nil && caller.Identity != nil && caller.Identity.AgentAccess != "" {
			if err := v.authorizeOperation(ctx, caller, model.OperationFolderCreate, "folder.create", projectSlug, environmentSlug, folderPath, ""); err != nil {
				return model.SecretItem{}, err
			}
		}
		updatedProject := cloneProject(project)
		updatedEnvironment := updatedProject.Environments[environmentSlug]
		updatedEnvironment.Folders = ensureRootAndSortFolders(append(updatedEnvironment.Folders, model.AncestorFolders(folderPath)...))
		updatedProject.UpdatedAt = now
		if err := v.persistProjectLocked(ctx, &updatedProject); err != nil {
			return model.SecretItem{}, &storageCommitError{err: err}
		}
		v.projects[projectSlug] = &updatedProject
	}

	key := secretMapKey(folderPath, name)
	existing, secretExists := v.secrets[projectSlug][environmentSlug][key]
	currentVersion := 0
	if secretExists {
		currentVersion = existing.CurrentVersion
	}
	if request.ExpectedVersion != nil && *request.ExpectedVersion != currentVersion {
		return model.SecretItem{}, fmt.Errorf("%w: expected version %d, current version is %d", model.ErrVersionConflict, *request.ExpectedVersion, currentVersion)
	}

	actorID := caller.actorID()
	nextVersionNumber := currentVersion + 1
	newVersion := model.SecretVersion{
		Version:     nextVersionNumber,
		Value:       bytes.Clone(rawBytes),
		ContentType: request.ContentType,
		Notes:       request.Notes,
		ByteLength:  len(rawBytes),
		SHA256:      model.DigestBytes(rawBytes),
		CreatedAt:   now,
		CreatedBy:   actorID,
	}

	var updatedRecord model.SecretRecord
	if secretExists {
		updatedRecord = cloneSecretRecord(existing)
		updatedRecord.CurrentVersion = nextVersionNumber
		updatedRecord.Versions = append(updatedRecord.Versions, newVersion)
		updatedRecord.UpdatedAt = now
		updatedRecord.UpdatedBy = actorID
	} else {
		updatedRecord = model.SecretRecord{
			Project:        projectSlug,
			Environment:    environmentSlug,
			Path:           folderPath,
			Name:           name,
			CurrentVersion: nextVersionNumber,
			Versions:       []model.SecretVersion{newVersion},
			CreatedAt:      now,
			UpdatedAt:      now,
			CreatedBy:      actorID,
			UpdatedBy:      actorID,
		}
	}

	versionLimit := v.config.Server.DefaultVersionLimit
	if versionLimit > 0 && len(updatedRecord.Versions) > versionLimit {
		updatedRecord.Versions = append([]model.SecretVersion(nil), updatedRecord.Versions[len(updatedRecord.Versions)-versionLimit:]...)
	}

	if err := v.persistSecretLocked(ctx, &updatedRecord); err != nil {
		return model.SecretItem{}, &storageCommitError{err: err}
	}

	if v.secrets[projectSlug] == nil {
		v.secrets[projectSlug] = make(map[string]map[string]*model.SecretRecord)
	}
	if v.secrets[projectSlug][environmentSlug] == nil {
		v.secrets[projectSlug][environmentSlug] = make(map[string]*model.SecretRecord)
	}
	v.secrets[projectSlug][environmentSlug][key] = &updatedRecord

	v.recordCallerAudit(ctx, caller, "secret.write", projectSlug, environmentSlug, folderPath, name, "allowed", "", fmt.Sprintf("version=%d", nextVersionNumber))
	return secretItemFromVersion(&updatedRecord, newVersion, false), nil
}

// DeleteSecret deletes a secret and its encrypted object from storage.
func (v *Vault) DeleteSecret(
	ctx context.Context,
	caller *Caller,
	projectSlug string,
	environmentSlug string,
	rawPath string,
	name string,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	folderPath, err := validateSecretCoordinate(projectSlug, environmentSlug, rawPath, name)
	if err != nil {
		return err
	}

	secretPath := model.JoinSecretPath(folderPath, name)
	if err := v.authorizeOperation(ctx, caller, model.OperationSecretDelete, "secret.delete", projectSlug, environmentSlug, secretPath, name); err != nil {
		return err
	}

	ctx, span := v.telemetry.StartSpan(ctx, "vault.delete_secret", "vault", observe.Attributes{
		"project":     projectSlug,
		"environment": environmentSlug,
	})
	defer func() { _ = span.End(observe.SpanStatusOK) }()

	v.mu.Lock()
	defer v.mu.Unlock()

	return v.executeDeleteSecretLocked(ctx, caller, projectSlug, environmentSlug, folderPath, name)
}

func validateSecretCoordinate(projectSlug, environmentSlug, rawPath, name string) (string, error) {
	if err := model.ValidateSlug(projectSlug); err != nil {
		return "", err
	}
	if err := model.ValidateSlug(environmentSlug); err != nil {
		return "", err
	}
	folderPath, err := model.NormalizeFolderPath(rawPath)
	if err != nil {
		return "", err
	}
	if err := model.ValidateSecretName(name); err != nil {
		return "", err
	}
	return folderPath, nil
}

func (v *Vault) executeDeleteSecretLocked(
	ctx context.Context,
	caller *Caller,
	projectSlug string,
	environmentSlug string,
	folderPath string,
	name string,
) error {
	secretPath := model.JoinSecretPath(folderPath, name)
	record, exists := v.findSecretLocked(projectSlug, environmentSlug, folderPath, name)
	if !exists {
		return fmt.Errorf("%w: secret %s", model.ErrNotFound, secretPath)
	}

	objectKey := model.SecretObjectKey(record.Project, record.Environment, record.Path, record.Name)
	if err := v.store.Delete(ctx, objectKey); err != nil {
		return &storageCommitError{err: fmt.Errorf("delete secret object %q: %w", objectKey, err)}
	}
	delete(v.secrets[projectSlug][environmentSlug], secretMapKey(folderPath, name))

	v.recordCallerAudit(ctx, caller, "secret.delete", projectSlug, environmentSlug, folderPath, name, "allowed", "", "")
	return nil
}

// ListSecretVersions returns version history for a secret, omitting values unless includeValues is true.
func (v *Vault) ListSecretVersions(
	ctx context.Context,
	caller *Caller,
	projectSlug string,
	environmentSlug string,
	rawPath string,
	name string,
	includeValues bool,
) (model.ListSecretVersionsResponse, error) {
	if err := ctx.Err(); err != nil {
		return model.ListSecretVersionsResponse{}, err
	}
	if err := model.ValidateSlug(projectSlug); err != nil {
		return model.ListSecretVersionsResponse{}, err
	}
	if err := model.ValidateSlug(environmentSlug); err != nil {
		return model.ListSecretVersionsResponse{}, err
	}
	folderPath, err := model.NormalizeFolderPath(rawPath)
	if err != nil {
		return model.ListSecretVersionsResponse{}, err
	}
	if err := model.ValidateSecretName(name); err != nil {
		return model.ListSecretVersionsResponse{}, err
	}

	secretPath := model.JoinSecretPath(folderPath, name)
	operation := model.OperationSecretVersions
	if includeValues {
		operation = model.OperationSecretVersionsValues
	}
	if err := v.authorizeOperation(ctx, caller, operation, "secret.versions", projectSlug, environmentSlug, secretPath, name); err != nil {
		return model.ListSecretVersionsResponse{}, err
	}

	v.mu.RLock()
	record, exists := v.findSecretLocked(projectSlug, environmentSlug, folderPath, name)
	if !exists {
		v.mu.RUnlock()
		return model.ListSecretVersionsResponse{}, fmt.Errorf("%w: secret %s", model.ErrNotFound, secretPath)
	}

	versions := make([]model.SecretVersionSummary, 0, len(record.Versions))
	for _, version := range record.Versions {
		summary := model.SecretVersionSummary{
			Version:     version.Version,
			ContentType: version.ContentType,
			Notes:       version.Notes,
			ByteLength:  version.ByteLength,
			SHA256:      version.SHA256,
			CreatedAt:   version.CreatedAt,
			CreatedBy:   version.CreatedBy,
		}
		if includeValues {
			encodedValue, encoding := model.EncodeSecretBytes(version.Value)
			summary.Value = encodedValue
			summary.Encoding = encoding
		}
		versions = append(versions, summary)
	}
	currentVersion := record.CurrentVersion
	v.mu.RUnlock()

	v.recordCallerAudit(ctx, caller, "secret.versions", projectSlug, environmentSlug, folderPath, name, "allowed", "", "")
	return model.ListSecretVersionsResponse{
		Project:        projectSlug,
		Environment:    environmentSlug,
		Path:           folderPath,
		Name:           name,
		CurrentVersion: currentVersion,
		Versions:       versions,
	}, nil
}

// RollbackSecret creates a new head version copied verbatim from an existing historical version.
func (v *Vault) RollbackSecret(
	ctx context.Context,
	caller *Caller,
	projectSlug string,
	environmentSlug string,
	name string,
	request model.RollbackSecretRequest,
) (model.SecretItem, error) {
	if err := ctx.Err(); err != nil {
		return model.SecretItem{}, err
	}
	folderPath, err := validateRollbackSecretInput(projectSlug, environmentSlug, name, request)
	if err != nil {
		return model.SecretItem{}, err
	}

	secretPath := model.JoinSecretPath(folderPath, name)
	if err := v.authorizeOperation(ctx, caller, model.OperationSecretRollback, "secret.rollback", projectSlug, environmentSlug, secretPath, name); err != nil {
		return model.SecretItem{}, err
	}

	ctx, span := v.telemetry.StartSpan(ctx, "vault.rollback_secret", "vault", observe.Attributes{
		"project":     projectSlug,
		"environment": environmentSlug,
	})
	defer func() { _ = span.End(observe.SpanStatusOK) }()

	v.mu.Lock()
	defer v.mu.Unlock()

	return v.executeRollbackSecretLocked(ctx, caller, projectSlug, environmentSlug, folderPath, name, request)
}

func validateRollbackSecretInput(projectSlug, environmentSlug, name string, request model.RollbackSecretRequest) (string, error) {
	folderPath, err := validateSecretCoordinate(projectSlug, environmentSlug, request.Path, name)
	if err != nil {
		return "", err
	}
	if request.TargetVersion <= 0 {
		return "", fmt.Errorf("%w: target_version must be a positive integer", model.ErrInvalidInput)
	}
	return folderPath, nil
}

func (v *Vault) executeRollbackSecretLocked(
	ctx context.Context,
	caller *Caller,
	projectSlug string,
	environmentSlug string,
	folderPath string,
	name string,
	request model.RollbackSecretRequest,
) (model.SecretItem, error) {
	secretPath := model.JoinSecretPath(folderPath, name)
	existing, exists := v.findSecretLocked(projectSlug, environmentSlug, folderPath, name)
	if !exists {
		return model.SecretItem{}, fmt.Errorf("%w: secret %s", model.ErrNotFound, secretPath)
	}

	var target model.SecretVersion
	found := false
	for _, version := range existing.Versions {
		if version.Version == request.TargetVersion {
			target = version
			found = true
			break
		}
	}
	if !found {
		return model.SecretItem{}, fmt.Errorf("%w: secret %s version %d", model.ErrNotFound, secretPath, request.TargetVersion)
	}

	now := v.currentTime().UTC()
	actorID := caller.actorID()
	notes := strings.TrimSpace(request.Notes)
	if notes == "" {
		notes = fmt.Sprintf("rollback to version %d", target.Version)
	}

	nextVersionNumber := existing.CurrentVersion + 1
	newVersion := model.SecretVersion{
		Version:     nextVersionNumber,
		Value:       bytes.Clone(target.Value),
		ContentType: target.ContentType,
		Notes:       notes,
		ByteLength:  target.ByteLength,
		SHA256:      target.SHA256,
		CreatedAt:   now,
		CreatedBy:   actorID,
	}

	updatedRecord := cloneSecretRecord(existing)
	updatedRecord.CurrentVersion = nextVersionNumber
	updatedRecord.Versions = append(updatedRecord.Versions, newVersion)
	updatedRecord.UpdatedAt = now
	updatedRecord.UpdatedBy = actorID

	versionLimit := v.config.Server.DefaultVersionLimit
	if versionLimit > 0 && len(updatedRecord.Versions) > versionLimit {
		updatedRecord.Versions = append([]model.SecretVersion(nil), updatedRecord.Versions[len(updatedRecord.Versions)-versionLimit:]...)
	}

	if err := v.persistSecretLocked(ctx, &updatedRecord); err != nil {
		return model.SecretItem{}, &storageCommitError{err: err}
	}

	v.secrets[projectSlug][environmentSlug][secretMapKey(folderPath, name)] = &updatedRecord
	v.recordCallerAudit(ctx, caller, "secret.rollback", projectSlug, environmentSlug, folderPath, name, "allowed", "", fmt.Sprintf("target_version=%d new_version=%d", target.Version, nextVersionNumber))
	return secretItemFromVersion(&updatedRecord, newVersion, false), nil
}

func (v *Vault) findSecretLocked(projectSlug, environmentSlug, folderPath, name string) (*model.SecretRecord, bool) {
	environments, ok := v.secrets[projectSlug]
	if !ok {
		return nil, false
	}
	secretMap, ok := environments[environmentSlug]
	if !ok {
		return nil, false
	}
	record, ok := secretMap[secretMapKey(folderPath, name)]
	return record, ok
}

func isDescendantFolder(candidate, ancestor string) bool {
	if ancestor == "/" {
		return candidate != "/" && strings.HasPrefix(candidate, "/")
	}
	return strings.HasPrefix(candidate, ancestor+"/")
}

// hasExplicitDeniedFolderAncestor checks whether candidatePath or any intermediate
// ancestor folder below baseFolder is matched by an explicit deny policy rule so
// recursive folder/secret listing never discloses entries inside denied folders.
func hasExplicitDeniedFolderAncestor(
	caller *Caller,
	operation model.Operation,
	projectSlug string,
	environmentSlug string,
	baseFolder string,
	candidatePath string,
) bool {
	if caller == nil || caller.Identity == nil {
		return true
	}
	if caller.Identity.AgentAccess == "" {
		return false
	}
	spec, ok := model.LookupOperation(operation)
	if !ok {
		return true
	}
	for _, ancestor := range model.AncestorFolders(candidatePath) {
		if ancestor != baseFolder && !isDescendantFolder(ancestor, baseFolder) {
			continue
		}
		decision := policy.Evaluate(policy.Request{
			Identity:    caller.Identity,
			Action:      spec.PolicyAction,
			Operation:   spec.Operation,
			Project:     projectSlug,
			Environment: environmentSlug,
			Path:        ancestor,
			Listener:    caller.Listener,
			SourceIP:    caller.SourceIP,
		})
		if decision.DeniedByRule != nil {
			return true
		}
	}
	return false
}

func secretItemFromVersion(record *model.SecretRecord, version model.SecretVersion, includeValue bool) model.SecretItem {
	item := model.SecretItem{
		SecretMetadata: model.SecretMetadata{
			Project:     record.Project,
			Environment: record.Environment,
			Path:        record.Path,
			Name:        record.Name,
			Version:     version.Version,
			ContentType: version.ContentType,
			Notes:       version.Notes,
			ByteLength:  version.ByteLength,
			SHA256:      version.SHA256,
			CreatedAt:   record.CreatedAt,
			UpdatedAt:   record.UpdatedAt,
			CreatedBy:   record.CreatedBy,
			UpdatedBy:   record.UpdatedBy,
		},
	}
	if includeValue {
		encoded, encoding := model.EncodeSecretBytes(version.Value)
		item.Value = encoded
		item.Encoding = encoding
		item.HasValue = true
	}
	return item
}

func cloneProject(project *model.Project) model.Project {
	copied := *project
	copied.Environments = make(map[string]*model.Environment, len(project.Environments))
	for slug, environment := range project.Environments {
		envCopy := cloneEnvironment(environment)
		copied.Environments[slug] = &envCopy
	}
	return copied
}

func cloneEnvironment(environment *model.Environment) model.Environment {
	copied := *environment
	copied.Folders = append([]string(nil), environment.Folders...)
	return copied
}

func cloneSecretRecord(record *model.SecretRecord) model.SecretRecord {
	copied := *record
	copied.Versions = make([]model.SecretVersion, len(record.Versions))
	for index, version := range record.Versions {
		versionCopy := version
		versionCopy.Value = bytes.Clone(version.Value)
		copied.Versions[index] = versionCopy
	}
	return copied
}
