// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package tui

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/cafecito-games/boveda/pkg/client"
)

type mockSecretVersion struct {
	version   int
	value     string
	notes     string
	createdAt time.Time
	createdBy string
}

type mockSecretRecord struct {
	project     string
	environment string
	path        string
	name        string
	versions    []mockSecretVersion
	updatedAt   time.Time
}

func (record *mockSecretRecord) latest() mockSecretVersion {
	return record.versions[len(record.versions)-1]
}

type mockDataSource struct {
	mu sync.Mutex

	now time.Time
	err error

	projects   map[string]*client.Project
	secrets    map[string]*mockSecretRecord
	identities map[string]*client.Identity
	audit      []client.AuditEvent

	listSecretsIncludeValuesCalls []bool
	getSecretCalls                int
	lastAuditFilter               client.AuditFilter
	revokedIdentityIDs            []string
	nextIdentityCounter           int
	nextSecretCounter             int
}

func newMockDataSource() *mockDataSource {
	now := time.Date(2026, 12, 7, 18, 30, 0, 0, time.UTC)
	lastFlush := now.Add(-2 * time.Minute)
	_ = lastFlush

	mock := &mockDataSource{
		now:        now,
		projects:   make(map[string]*client.Project),
		secrets:    make(map[string]*mockSecretRecord),
		identities: make(map[string]*client.Identity),
	}

	mock.projects["uzirctl"] = &client.Project{
		Slug:        "uzirctl",
		DisplayName: "Uzir Control",
		Environments: map[string]*client.Environment{
			"prod": {
				Slug:      "prod",
				Folders:   []string{"/", "/deploy"},
				CreatedAt: now.Add(-24 * time.Hour),
			},
			"dev": {
				Slug:      "dev",
				Folders:   []string{"/"},
				CreatedAt: now.Add(-24 * time.Hour),
			},
		},
		CreatedAt: now.Add(-24 * time.Hour),
		UpdatedAt: now,
	}

	mock.putInitialSecret("uzirctl", "prod", "/", "DATABASE_URL", "postgres://prod-v1", "initial", now.Add(-2*time.Hour))
	mock.appendSecretVersion("uzirctl", "prod", "/", "DATABASE_URL", "postgres://prod-v2-secret", "rotated credentials", now.Add(-15*time.Minute))
	mock.putInitialSecret("uzirctl", "prod", "/", "API_KEY", "sk_live_98765", "gateway key", now.Add(-30*time.Minute))
	mock.putInitialSecret("uzirctl", "prod", "/deploy", "SSH_DEPLOY_KEY", "ssh-ed25519 AAAA-deploy", "deploy runner", now.Add(-10*time.Minute))

	mock.identities["id_agent_1"] = &client.Identity{
		ID:              "id_agent_1",
		Name:            "uzirctl-prod-agent",
		Description:     "Production node broker",
		AuthType:        client.AuthTypeUniversal,
		NetworkScope:    client.NetworkScopePrivateOnly,
		AllowedCIDRs:    []string{"100.64.0.0/10"},
		TokenTTLSeconds: 900,
		MaxTTLSeconds:   7200,
		Policies: []client.PolicyRule{
			{
				Effect:       client.PolicyEffectAllow,
				Projects:     []string{"uzirctl"},
				Environments: []string{"prod"},
				Paths:        []string{"/**"},
				Actions:      []string{client.ActionRead, client.ActionList},
			},
		},
		ClientSecrets: []client.IdentitySecretRecord{
			{
				ID:          "cs_1",
				Prefix:      "bvd_cs_ab12",
				Description: "Primary agent secret",
				CreatedAt:   now.Add(-48 * time.Hour),
			},
		},
		CreatedAt: now.Add(-48 * time.Hour),
		UpdatedAt: now.Add(-1 * time.Hour),
	}

	mock.identities["id_oidc_1"] = &client.Identity{
		ID:              "id_oidc_1",
		Name:            "gh-deploy-ci",
		Description:     "GitHub Actions deploy workflow",
		AuthType:        client.AuthTypeOIDC,
		NetworkScope:    client.NetworkScopeAny,
		TokenTTLSeconds: 600,
		MaxTTLSeconds:   1800,
		Policies: []client.PolicyRule{
			{
				Effect:       client.PolicyEffectAllow,
				Projects:     []string{"uzirctl"},
				Environments: []string{"prod"},
				Paths:        []string{"/deploy/**"},
				Actions:      []string{client.ActionRead, client.ActionList},
			},
		},
		OIDC: &client.OIDCConfig{
			Provider: "github",
			Issuer:   "https://token.actions.githubusercontent.com",
			Audience: "https://boveda.cafecito.games",
			Claims: map[string][]string{
				"repository": {"cafecito-games/uzir"},
				"ref":        {"refs/heads/main"},
			},
		},
		CreatedAt: now.Add(-24 * time.Hour),
		UpdatedAt: now.Add(-2 * time.Hour),
	}

	mock.audit = []client.AuditEvent{
		{
			ID:          "aud_1",
			Timestamp:   now.Add(-3 * time.Minute),
			RequestID:   "req_001",
			ActorID:     "id_agent_1",
			ActorName:   "uzirctl-prod-agent",
			AuthMethod:  "universal",
			Listener:    client.ListenerAdmin,
			SourceIP:    "100.64.0.12",
			Action:      "secret.read",
			Project:     "uzirctl",
			Environment: "prod",
			Path:        "/",
			SecretName:  "DATABASE_URL",
			Outcome:     "allowed",
			Detail:      "version=2",
		},
		{
			ID:          "aud_2",
			Timestamp:   now.Add(-1 * time.Minute),
			RequestID:   "req_002",
			ActorID:     "id_oidc_1",
			ActorName:   "gh-deploy-ci",
			AuthMethod:  "oidc",
			Listener:    client.ListenerWorkload,
			SourceIP:    "198.51.100.42",
			Action:      "secret.write",
			Project:     "uzirctl",
			Environment: "prod",
			Path:        "/client",
			SecretName:  "IOS_CERT",
			Outcome:     "denied",
			ErrorCode:   "forbidden",
			Detail:      "denied by explicit policy rule",
		},
	}

	return mock
}

func (mock *mockDataSource) putInitialSecret(project, environment, folderPath, name, value, notes string, createdAt time.Time) {
	key := secretCacheKey(project, environment, folderPath, name)
	mock.secrets[key] = &mockSecretRecord{
		project:     project,
		environment: environment,
		path:        normalizeFolderPath(folderPath),
		name:        name,
		updatedAt:   createdAt,
		versions: []mockSecretVersion{
			{
				version:   1,
				value:     value,
				notes:     notes,
				createdAt: createdAt,
				createdBy: "operator-admin",
			},
		},
	}
}

func (mock *mockDataSource) appendSecretVersion(project, environment, folderPath, name, value, notes string, createdAt time.Time) {
	key := secretCacheKey(project, environment, folderPath, name)
	record := mock.secrets[key]
	nextVersion := len(record.versions) + 1
	record.versions = append(record.versions, mockSecretVersion{
		version:   nextVersion,
		value:     value,
		notes:     notes,
		createdAt: createdAt,
		createdBy: "operator-admin",
	})
	record.updatedAt = createdAt
}

func (mock *mockDataSource) Status(_ context.Context) (client.VaultStatusResponse, error) {
	mock.mu.Lock()
	defer mock.mu.Unlock()
	if mock.err != nil {
		return client.VaultStatusResponse{}, mock.err
	}
	envCount := 0
	for _, project := range mock.projects {
		envCount += len(project.Environments)
	}
	lastFlush := mock.now.Add(-2 * time.Minute)
	return client.VaultStatusResponse{
		Version:          "v1.0.0",
		StorageDriver:    "s3",
		StorageBucket:    "cafecito-boveda-prod",
		StoragePrefix:    "vault-main",
		ActiveKEKID:      "kek-2026-q4",
		PublicURL:        "https://boveda.cafecito.games",
		ProjectCount:     len(mock.projects),
		EnvironmentCount: envCount,
		SecretCount:      len(mock.secrets),
		IdentityCount:    len(mock.identities),
		AuditBuffered:    14,
		LastAuditFlushAt: &lastFlush,
		UptimeSeconds:    8135,
	}, nil
}

func (mock *mockDataSource) WhoAmI(_ context.Context) (client.WhoAmIResponse, error) {
	mock.mu.Lock()
	defer mock.mu.Unlock()
	if mock.err != nil {
		return client.WhoAmIResponse{}, mock.err
	}
	expiresAt := mock.now.Add(45 * time.Minute)
	return client.WhoAmIResponse{
		IdentityID:   "id_admin_root",
		IdentityName: "christian-admin",
		AuthType:     client.AuthTypeAdmin,
		AuthMethod:   "tailscale_whois",
		IsAdmin:      true,
		NetworkScope: client.NetworkScopePrivateOnly,
		Listener:     client.ListenerAdmin,
		ExpiresAt:    &expiresAt,
	}, nil
}

func (mock *mockDataSource) ListProjects(_ context.Context) (client.ListProjectsResponse, error) {
	mock.mu.Lock()
	defer mock.mu.Unlock()
	if mock.err != nil {
		return client.ListProjectsResponse{}, mock.err
	}
	projects := make([]client.Project, 0, len(mock.projects))
	for _, project := range mock.projects {
		cloned := *project
		cloned.Environments = make(map[string]*client.Environment, len(project.Environments))
		for slug, environment := range project.Environments {
			envCopy := *environment
			envCopy.Folders = slices.Clone(environment.Folders)
			cloned.Environments[slug] = &envCopy
		}
		projects = append(projects, cloned)
	}
	return client.ListProjectsResponse{Projects: projects}, nil
}

func (mock *mockDataSource) CreateProject(_ context.Context, request client.CreateProjectRequest) (client.Project, error) {
	mock.mu.Lock()
	defer mock.mu.Unlock()
	if mock.err != nil {
		return client.Project{}, mock.err
	}
	environments := make(map[string]*client.Environment)
	for _, slug := range request.Environments {
		environments[slug] = &client.Environment{
			Slug:      slug,
			Folders:   []string{"/"},
			CreatedAt: mock.now,
		}
	}
	project := &client.Project{
		Slug:         request.Slug,
		DisplayName:  request.DisplayName,
		Description:  request.Description,
		Environments: environments,
		CreatedAt:    mock.now,
		UpdatedAt:    mock.now,
	}
	mock.projects[request.Slug] = project
	return *project, nil
}

func (mock *mockDataSource) CreateEnvironment(_ context.Context, projectSlug string, request client.CreateEnvironmentRequest) (client.Environment, error) {
	mock.mu.Lock()
	defer mock.mu.Unlock()
	if mock.err != nil {
		return client.Environment{}, mock.err
	}
	project, ok := mock.projects[projectSlug]
	if !ok {
		return client.Environment{}, errors.New("project not found")
	}
	environment := &client.Environment{
		Slug:        request.Slug,
		Description: request.Description,
		Folders:     []string{"/"},
		CreatedAt:   mock.now,
	}
	project.Environments[request.Slug] = environment
	return *environment, nil
}

func (mock *mockDataSource) ListFolders(_ context.Context, projectSlug, environmentSlug, folderPath string, _ bool) (client.ListFoldersResponse, error) {
	mock.mu.Lock()
	defer mock.mu.Unlock()
	if mock.err != nil {
		return client.ListFoldersResponse{}, mock.err
	}
	project, ok := mock.projects[projectSlug]
	if !ok {
		return client.ListFoldersResponse{}, errors.New("project not found")
	}
	environment, ok := project.Environments[environmentSlug]
	if !ok {
		return client.ListFoldersResponse{}, errors.New("environment not found")
	}
	folders := make([]client.FolderInfo, 0, len(environment.Folders))
	for _, path := range environment.Folders {
		count := 0
		for _, record := range mock.secrets {
			if record.project == projectSlug && record.environment == environmentSlug && record.path == path {
				count++
			}
		}
		folders = append(folders, client.FolderInfo{Path: path, SecretCount: count})
	}
	return client.ListFoldersResponse{
		Project:     projectSlug,
		Environment: environmentSlug,
		Path:        normalizeFolderPath(folderPath),
		Folders:     folders,
	}, nil
}

func (mock *mockDataSource) CreateFolder(_ context.Context, projectSlug, environmentSlug, folderPath string) (client.FolderInfo, error) {
	mock.mu.Lock()
	defer mock.mu.Unlock()
	if mock.err != nil {
		return client.FolderInfo{}, mock.err
	}
	normalized := normalizeFolderPath(folderPath)
	environment := mock.projects[projectSlug].Environments[environmentSlug]
	if !slices.Contains(environment.Folders, normalized) {
		environment.Folders = append(environment.Folders, normalized)
	}
	return client.FolderInfo{Path: normalized, SecretCount: 0}, nil
}

func (mock *mockDataSource) DeleteFolder(_ context.Context, projectSlug, environmentSlug, folderPath string, _ bool) error {
	mock.mu.Lock()
	defer mock.mu.Unlock()
	if mock.err != nil {
		return mock.err
	}
	normalized := normalizeFolderPath(folderPath)
	environment := mock.projects[projectSlug].Environments[environmentSlug]
	environment.Folders = slices.DeleteFunc(environment.Folders, func(candidate string) bool {
		return candidate == normalized
	})
	return nil
}

func (mock *mockDataSource) ListSecrets(_ context.Context, projectSlug, environmentSlug, folderPath string, _, includeValues bool) (client.ListSecretsResponse, error) {
	mock.mu.Lock()
	defer mock.mu.Unlock()
	if mock.err != nil {
		return client.ListSecretsResponse{}, mock.err
	}
	mock.listSecretsIncludeValuesCalls = append(mock.listSecretsIncludeValuesCalls, includeValues)
	normalized := normalizeFolderPath(folderPath)
	var items []client.SecretItem
	for _, record := range mock.secrets {
		if record.project != projectSlug || record.environment != environmentSlug || record.path != normalized {
			continue
		}
		head := record.latest()
		item := client.SecretItem{
			SecretMetadata: client.SecretMetadata{
				Project:     record.project,
				Environment: record.environment,
				Path:        record.path,
				Name:        record.name,
				Version:     head.version,
				Notes:       head.notes,
				ByteLength:  len(head.value),
				CreatedAt:   record.versions[0].createdAt,
				UpdatedAt:   record.updatedAt,
				CreatedBy:   record.versions[0].createdBy,
				UpdatedBy:   head.createdBy,
			},
		}
		if includeValues {
			item.Value = head.value
			item.Encoding = client.EncodingUTF8
			item.HasValue = true
		}
		items = append(items, item)
	}
	return client.ListSecretsResponse{
		Project:     projectSlug,
		Environment: environmentSlug,
		Path:        normalized,
		Secrets:     items,
	}, nil
}

func (mock *mockDataSource) GetSecret(_ context.Context, projectSlug, environmentSlug, folderPath, name string, _ int) (client.SecretItem, error) {
	mock.mu.Lock()
	defer mock.mu.Unlock()
	if mock.err != nil {
		return client.SecretItem{}, mock.err
	}
	mock.getSecretCalls++
	key := secretCacheKey(projectSlug, environmentSlug, folderPath, name)
	record, ok := mock.secrets[key]
	if !ok {
		return client.SecretItem{}, errors.New("secret not found")
	}
	head := record.latest()
	return client.SecretItem{
		SecretMetadata: client.SecretMetadata{
			Project:     record.project,
			Environment: record.environment,
			Path:        record.path,
			Name:        record.name,
			Version:     head.version,
			Notes:       head.notes,
			ByteLength:  len(head.value),
			UpdatedAt:   record.updatedAt,
		},
		Value:    head.value,
		Encoding: client.EncodingUTF8,
		HasValue: true,
	}, nil
}

func (mock *mockDataSource) PutSecret(_ context.Context, projectSlug, environmentSlug, name string, request client.PutSecretRequest) (client.SecretItem, error) {
	mock.mu.Lock()
	defer mock.mu.Unlock()
	if mock.err != nil {
		return client.SecretItem{}, mock.err
	}
	normalized := normalizeFolderPath(request.Path)
	rawBytes, err := client.DecodeSecretBytes(request.Value, request.Encoding)
	if err != nil {
		return client.SecretItem{}, err
	}
	key := secretCacheKey(projectSlug, environmentSlug, normalized, name)
	record, exists := mock.secrets[key]
	if !exists {
		mock.putInitialSecret(projectSlug, environmentSlug, normalized, name, string(rawBytes), request.Notes, mock.now)
		record = mock.secrets[key]
	} else {
		mock.appendSecretVersion(projectSlug, environmentSlug, normalized, name, string(rawBytes), request.Notes, mock.now)
	}
	head := record.latest()
	return client.SecretItem{
		SecretMetadata: client.SecretMetadata{
			Project:     projectSlug,
			Environment: environmentSlug,
			Path:        normalized,
			Name:        name,
			Version:     head.version,
			Notes:       head.notes,
			ByteLength:  len(head.value),
			UpdatedAt:   record.updatedAt,
		},
	}, nil
}

func (mock *mockDataSource) DeleteSecret(_ context.Context, projectSlug, environmentSlug, folderPath, name string) error {
	mock.mu.Lock()
	defer mock.mu.Unlock()
	if mock.err != nil {
		return mock.err
	}
	key := secretCacheKey(projectSlug, environmentSlug, folderPath, name)
	delete(mock.secrets, key)
	return nil
}

func (mock *mockDataSource) ListSecretVersions(_ context.Context, projectSlug, environmentSlug, folderPath, name string, _ bool) (client.ListSecretVersionsResponse, error) {
	mock.mu.Lock()
	defer mock.mu.Unlock()
	if mock.err != nil {
		return client.ListSecretVersionsResponse{}, mock.err
	}
	key := secretCacheKey(projectSlug, environmentSlug, folderPath, name)
	record, ok := mock.secrets[key]
	if !ok {
		return client.ListSecretVersionsResponse{}, errors.New("secret not found")
	}
	summaries := make([]client.SecretVersionSummary, 0, len(record.versions))
	for _, version := range record.versions {
		summaries = append(summaries, client.SecretVersionSummary{
			Version:    version.version,
			Notes:      version.notes,
			ByteLength: len(version.value),
			CreatedAt:  version.createdAt,
			CreatedBy:  version.createdBy,
		})
	}
	return client.ListSecretVersionsResponse{
		Project:        projectSlug,
		Environment:    environmentSlug,
		Path:           record.path,
		Name:           name,
		CurrentVersion: record.latest().version,
		Versions:       summaries,
	}, nil
}

func (mock *mockDataSource) RollbackSecret(_ context.Context, projectSlug, environmentSlug, name string, request client.RollbackSecretRequest) (client.SecretItem, error) {
	mock.mu.Lock()
	defer mock.mu.Unlock()
	if mock.err != nil {
		return client.SecretItem{}, mock.err
	}
	key := secretCacheKey(projectSlug, environmentSlug, request.Path, name)
	record, ok := mock.secrets[key]
	if !ok {
		return client.SecretItem{}, errors.New("secret not found")
	}
	var target *mockSecretVersion
	for index := range record.versions {
		if record.versions[index].version == request.TargetVersion {
			target = &record.versions[index]
			break
		}
	}
	if target == nil {
		return client.SecretItem{}, errors.New("target version not found")
	}
	mock.appendSecretVersion(projectSlug, environmentSlug, request.Path, name, target.value, fmt.Sprintf("rollback to v%d", target.version), mock.now)
	head := record.latest()
	return client.SecretItem{
		SecretMetadata: client.SecretMetadata{
			Project:     projectSlug,
			Environment: environmentSlug,
			Path:        record.path,
			Name:        name,
			Version:     head.version,
			Notes:       head.notes,
			ByteLength:  len(head.value),
			UpdatedAt:   record.updatedAt,
		},
	}, nil
}

func (mock *mockDataSource) ListIdentities(_ context.Context) (client.ListIdentitiesResponse, error) {
	mock.mu.Lock()
	defer mock.mu.Unlock()
	if mock.err != nil {
		return client.ListIdentitiesResponse{}, mock.err
	}
	identities := make([]client.Identity, 0, len(mock.identities))
	for _, identity := range mock.identities {
		identities = append(identities, *identity)
	}
	return client.ListIdentitiesResponse{Identities: identities}, nil
}

func (mock *mockDataSource) CreateIdentity(_ context.Context, request client.CreateIdentityRequest) (client.Identity, error) {
	mock.mu.Lock()
	defer mock.mu.Unlock()
	if mock.err != nil {
		return client.Identity{}, mock.err
	}
	mock.nextIdentityCounter++
	id := request.ID
	if id == "" {
		id = fmt.Sprintf("id_created_%d", mock.nextIdentityCounter)
	}
	identity := &client.Identity{
		ID:              id,
		Name:            request.Name,
		Description:     request.Description,
		AuthType:        request.AuthType,
		IsAdmin:         request.IsAdmin,
		NetworkScope:    request.NetworkScope,
		AllowedCIDRs:    request.AllowedCIDRs,
		TokenTTLSeconds: 900,
		MaxTTLSeconds:   7200,
		Policies:        request.Policies,
		OIDC:            request.OIDC,
		CreatedAt:       mock.now,
		UpdatedAt:       mock.now,
	}
	mock.identities[id] = identity
	return *identity, nil
}

func (mock *mockDataSource) DeleteIdentity(_ context.Context, identityID string) error {
	mock.mu.Lock()
	defer mock.mu.Unlock()
	if mock.err != nil {
		return mock.err
	}
	delete(mock.identities, identityID)
	return nil
}

func (mock *mockDataSource) CreateClientSecret(_ context.Context, identityID string, request client.CreateClientSecretRequest) (client.CreateClientSecretResponse, error) {
	mock.mu.Lock()
	defer mock.mu.Unlock()
	if mock.err != nil {
		return client.CreateClientSecretResponse{}, mock.err
	}
	identity, ok := mock.identities[identityID]
	if !ok {
		return client.CreateClientSecretResponse{}, errors.New("identity not found")
	}
	mock.nextSecretCounter++
	secretID := fmt.Sprintf("cs_minted_%d", mock.nextSecretCounter)
	prefix := fmt.Sprintf("bvd_cs_m%03d", mock.nextSecretCounter)
	plaintext := fmt.Sprintf("%s_super_secret_plaintext_token", prefix)
	identity.ClientSecrets = append(identity.ClientSecrets, client.IdentitySecretRecord{
		ID:          secretID,
		Prefix:      prefix,
		Description: request.Description,
		CreatedAt:   mock.now,
	})
	return client.CreateClientSecretResponse{
		SecretID:     secretID,
		ClientID:     identityID,
		ClientSecret: plaintext,
		Prefix:       prefix,
		Description:  request.Description,
		CreatedAt:    mock.now,
	}, nil
}

func (mock *mockDataSource) RevokeIdentityTokens(_ context.Context, identityID string) error {
	mock.mu.Lock()
	defer mock.mu.Unlock()
	if mock.err != nil {
		return mock.err
	}
	mock.revokedIdentityIDs = append(mock.revokedIdentityIDs, identityID)
	if identity, ok := mock.identities[identityID]; ok {
		revokedAt := mock.now
		identity.RevokedBefore = &revokedAt
	}
	return nil
}

func (mock *mockDataSource) QueryAudit(_ context.Context, filter client.AuditFilter) (client.ListAuditResponse, error) {
	mock.mu.Lock()
	defer mock.mu.Unlock()
	if mock.err != nil {
		return client.ListAuditResponse{}, mock.err
	}
	mock.lastAuditFilter = filter
	var filtered []client.AuditEvent
	for _, event := range mock.audit {
		if filter.Outcome != "" && !strings.EqualFold(event.Outcome, filter.Outcome) {
			continue
		}
		if filter.Actor != "" && !strings.Contains(strings.ToLower(event.ActorName), strings.ToLower(filter.Actor)) {
			continue
		}
		if filter.Project != "" && !strings.EqualFold(event.Project, filter.Project) {
			continue
		}
		if filter.Action != "" && !strings.Contains(strings.ToLower(event.Action), strings.ToLower(filter.Action)) {
			continue
		}
		filtered = append(filtered, event)
	}
	return client.ListAuditResponse{Events: filtered}, nil
}

// Test harness helpers.

func execCmd(t *testing.T, modelValue *Model, command tea.Cmd, maxDepth int) {
	t.Helper()
	if command == nil || maxDepth <= 0 {
		return
	}
	message := command()
	if message == nil {
		return
	}
	if batch, ok := message.(tea.BatchMsg); ok {
		for _, subCommand := range batch {
			execCmd(t, modelValue, subCommand, maxDepth-1)
		}
		return
	}
	if _, isQuit := message.(tea.QuitMsg); isQuit {
		return
	}
	nextModel, nextCommand := modelValue.Update(message)
	if _, ok := nextModel.(*Model); !ok {
		t.Fatalf("expected *Model from Update, got %T", nextModel)
	}
	execCmd(t, modelValue, nextCommand, maxDepth-1)
}

func pressKey(t *testing.T, modelValue *Model, key string) tea.Cmd {
	t.Helper()
	var message tea.KeyMsg
	switch key {
	case "enter":
		message = tea.KeyMsg{Type: tea.KeyEnter}
	case "esc":
		message = tea.KeyMsg{Type: tea.KeyEsc}
	case "backspace":
		message = tea.KeyMsg{Type: tea.KeyBackspace}
	case "tab":
		message = tea.KeyMsg{Type: tea.KeyTab}
	case "shift+tab":
		message = tea.KeyMsg{Type: tea.KeyShiftTab}
	case "ctrl+c":
		message = tea.KeyMsg{Type: tea.KeyCtrlC}
	case "ctrl+o":
		message = tea.KeyMsg{Type: tea.KeyCtrlO}
	case " ":
		message = tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}}
	case "up":
		message = tea.KeyMsg{Type: tea.KeyUp}
	case "down":
		message = tea.KeyMsg{Type: tea.KeyDown}
	case "left":
		message = tea.KeyMsg{Type: tea.KeyLeft}
	case "right":
		message = tea.KeyMsg{Type: tea.KeyRight}
	default:
		message = tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(key)}
	}
	_, command := modelValue.Update(message)
	return command
}

func typeText(t *testing.T, modelValue *Model, text string) {
	t.Helper()
	for _, character := range text {
		_ = pressKey(t, modelValue, string(character))
	}
}

func assertContains(t *testing.T, haystack, needle string) {
	t.Helper()
	if !strings.Contains(haystack, needle) {
		t.Fatalf("expected view to contain %q, got:\n%s", needle, haystack)
	}
}

func assertNotContains(t *testing.T, haystack, needle string) {
	t.Helper()
	if strings.Contains(haystack, needle) {
		t.Fatalf("expected view NOT to contain %q, got:\n%s", needle, haystack)
	}
}

func TestInitialLoadAndTabSwitching(t *testing.T) {
	t.Parallel()

	mock := newMockDataSource()
	tuiModel := NewModel(mock, "https://boveda.cafecito.games")
	tuiModel.Update(tea.WindowSizeMsg{Width: 132, Height: 40})
	execCmd(t, tuiModel, tuiModel.Init(), 6)

	if tuiModel.ActiveTab() != TabExplorer {
		t.Fatalf("expected initial tab TabExplorer, got %v", tuiModel.ActiveTab())
	}

	viewExplorer := tuiModel.View()
	assertContains(t, viewExplorer, "BOVEDA")
	assertContains(t, viewExplorer, "[1] Explorer")
	assertContains(t, viewExplorer, "[2] Identities")
	assertContains(t, viewExplorer, "[3] Audit")
	assertContains(t, viewExplorer, "[4] Status")
	assertContains(t, viewExplorer, "christian-admin [admin]")
	assertContains(t, viewExplorer, "uzirctl")

	// Switch to Identities via '2'.
	execCmd(t, tuiModel, pressKey(t, tuiModel, "2"), 4)
	if tuiModel.ActiveTab() != TabIdentities {
		t.Fatalf("expected TabIdentities, got %v", tuiModel.ActiveTab())
	}
	assertContains(t, tuiModel.View(), "uzirctl-prod-agent")
	assertContains(t, tuiModel.View(), "gh-deploy-ci")

	// Switch to Audit via '3'.
	execCmd(t, tuiModel, pressKey(t, tuiModel, "3"), 4)
	if tuiModel.ActiveTab() != TabAudit {
		t.Fatalf("expected TabAudit, got %v", tuiModel.ActiveTab())
	}
	assertContains(t, tuiModel.View(), "Audit Log")
	assertContains(t, tuiModel.View(), "secret.read")
	assertContains(t, tuiModel.View(), "secret.write")

	// Switch to Status via '4'.
	execCmd(t, tuiModel, pressKey(t, tuiModel, "4"), 4)
	if tuiModel.ActiveTab() != TabStatus {
		t.Fatalf("expected TabStatus, got %v", tuiModel.ActiveTab())
	}
	viewStatus := tuiModel.View()
	assertContains(t, viewStatus, "v1.0.0")
	assertContains(t, viewStatus, "cafecito-boveda-prod")
	assertContains(t, viewStatus, "vault-main")
	assertContains(t, viewStatus, "kek-2026-q4")
	assertContains(t, viewStatus, "14 events")
	assertContains(t, viewStatus, "tailscale_whois")
	assertContains(t, viewStatus, "2h 15m 35s")

	// Cycle tabs with tab / shift+tab.
	execCmd(t, tuiModel, pressKey(t, tuiModel, "tab"), 4)
	if tuiModel.ActiveTab() != TabExplorer {
		t.Fatalf("expected wrap to TabExplorer on tab, got %v", tuiModel.ActiveTab())
	}
	execCmd(t, tuiModel, pressKey(t, tuiModel, "shift+tab"), 4)
	if tuiModel.ActiveTab() != TabStatus {
		t.Fatalf("expected wrap to TabStatus on shift+tab, got %v", tuiModel.ActiveTab())
	}

	// Toggle help overlay.
	pressKey(t, tuiModel, "?")
	assertContains(t, tuiModel.View(), "Boveda TUI Keybindings")
	pressKey(t, tuiModel, "esc")
	assertNotContains(t, tuiModel.View(), "Boveda TUI Keybindings")

	// Narrow terminal renders cleanly without panicking.
	tuiModel.Update(tea.WindowSizeMsg{Width: 52, Height: 20})
	if tuiModel.View() == "" {
		t.Fatal("expected non-empty view at narrow terminal size")
	}

	// Quit via 'q'.
	quitCommand := pressKey(t, tuiModel, "q")
	if quitCommand == nil {
		t.Fatal("expected quit command on 'q'")
	}
	if _, ok := quitCommand().(tea.QuitMsg); !ok {
		t.Fatal("expected tea.QuitMsg from 'q'")
	}
}

func TestExplorerNavigationRevealFilterCRUDAndRollback(t *testing.T) {
	t.Parallel()

	mock := newMockDataSource()
	tuiModel := NewModel(mock, "https://boveda.cafecito.games")
	var copiedText string
	tuiModel.clipboardWriter = func(value string) error {
		copiedText = value
		return nil
	}
	tuiModel.Update(tea.WindowSizeMsg{Width: 132, Height: 40})
	execCmd(t, tuiModel, tuiModel.Init(), 6)

	// Verify ListSecrets never requested values automatically.
	mock.mu.Lock()
	for _, included := range mock.listSecretsIncludeValuesCalls {
		if included {
			t.Fatal("ListSecrets must never be called with includeValues=true during browsing")
		}
	}
	initialGets := mock.getSecretCalls
	mock.mu.Unlock()
	if initialGets != 0 {
		t.Fatalf("expected 0 GetSecret calls before reveal, got %d", initialGets)
	}

	// Navigate tree down from dev '/' to prod '/' and prod '/deploy'.
	// Tree order: uzirctl -> dev -> / -> prod -> / -> /deploy.
	// Move down until active environment is prod and folder is /.
	for range 6 {
		if tuiModel.explorer.activeEnvironment == "prod" && tuiModel.explorer.activeFolder == "/" {
			break
		}
		execCmd(t, tuiModel, pressKey(t, tuiModel, "j"), 4)
	}
	if tuiModel.explorer.activeEnvironment != "prod" || tuiModel.explorer.activeFolder != "/" {
		t.Fatalf("expected active prod:/, got %s:%s", tuiModel.explorer.activeEnvironment, tuiModel.explorer.activeFolder)
	}

	// Values are masked by default.
	viewMasked := tuiModel.View()
	assertContains(t, viewMasked, "API_KEY")
	assertContains(t, viewMasked, "DATABASE_URL")
	assertContains(t, viewMasked, maskedDisplay)
	assertNotContains(t, viewMasked, "sk_live_98765")
	assertNotContains(t, viewMasked, "postgres://prod-v2-secret")

	// Move to /deploy folder via 'j' and verify deploy secret loads.
	execCmd(t, tuiModel, pressKey(t, tuiModel, "j"), 4)
	if tuiModel.explorer.activeFolder != "/deploy" {
		t.Fatalf("expected /deploy folder, got %s", tuiModel.explorer.activeFolder)
	}
	assertContains(t, tuiModel.View(), "SSH_DEPLOY_KEY")

	// Move back up to prod:/ and switch focus to secrets pane with 'l'.
	execCmd(t, tuiModel, pressKey(t, tuiModel, "k"), 4)
	pressKey(t, tuiModel, "l")
	if tuiModel.explorer.focus != explorerPaneSecrets {
		t.Fatal("expected focus on secrets pane after 'l'")
	}

	// Reveal first secret (API_KEY) lazily with 'r'.
	execCmd(t, tuiModel, pressKey(t, tuiModel, "r"), 4)
	assertContains(t, tuiModel.View(), "sk_live_98765")
	mock.mu.Lock()
	getsAfterReveal := mock.getSecretCalls
	mock.mu.Unlock()
	if getsAfterReveal != 1 {
		t.Fatalf("expected 1 GetSecret call after reveal, got %d", getsAfterReveal)
	}

	// Copy revealed secret with 'c'.
	execCmd(t, tuiModel, pressKey(t, tuiModel, "c"), 4)
	if copiedText != "sk_live_98765" {
		t.Fatalf("expected clipboard text %q, got %q", "sk_live_98765", copiedText)
	}

	// Hide revealed secret with 'r'.
	execCmd(t, tuiModel, pressKey(t, tuiModel, "r"), 4)
	assertNotContains(t, tuiModel.View(), "sk_live_98765")

	// Fuzzy filter secrets with '/'.
	pressKey(t, tuiModel, "/")
	typeText(t, tuiModel, "dburl")
	if got := len(tuiModel.explorer.filteredSecrets()); got != 1 {
		t.Fatalf("expected 1 filtered secret, got %d", got)
	}
	viewFiltered := tuiModel.View()
	assertContains(t, viewFiltered, "Secrets (1)")
	assertContains(t, viewFiltered, "DATABASE_URL")
	pressKey(t, tuiModel, "esc")
	if got := len(tuiModel.explorer.filteredSecrets()); got != 2 {
		t.Fatalf("expected 2 secrets after clearing filter, got %d", got)
	}
	assertContains(t, tuiModel.View(), "Secrets (2)")

	// Create a new secret via 'n' modal.
	pressKey(t, tuiModel, "n")
	assertContains(t, tuiModel.View(), "Create Secret")
	typeText(t, tuiModel, "NEW_TOKEN")
	pressKey(t, tuiModel, "tab")
	typeText(t, tuiModel, "tok_value_42")
	pressKey(t, tuiModel, "tab")
	typeText(t, tuiModel, "created from test")
	execCmd(t, tuiModel, pressKey(t, tuiModel, "enter"), 5)
	assertContains(t, tuiModel.View(), "NEW_TOKEN")
	assertContains(t, tuiModel.StatusMessage(), "Created secret NEW_TOKEN")

	// Edit NEW_TOKEN via 'e' modal (loads value lazily, updates value & notes).
	tuiModel.explorer.secretCursor = 2
	execCmd(t, tuiModel, pressKey(t, tuiModel, "e"), 4)
	assertContains(t, tuiModel.View(), "Edit Secret NEW_TOKEN")
	pressKey(t, tuiModel, "ctrl+u")
	typeText(t, tuiModel, "tok_value_updated")
	execCmd(t, tuiModel, pressKey(t, tuiModel, "enter"), 5)
	assertContains(t, tuiModel.StatusMessage(), "Updated secret NEW_TOKEN (v2)")

	// Move to DATABASE_URL (index 1: API_KEY, DATABASE_URL, NEW_TOKEN) and open version history with 'v'.
	tuiModel.explorer.secretCursor = 1
	execCmd(t, tuiModel, pressKey(t, tuiModel, "v"), 4)
	viewVersions := tuiModel.View()
	assertContains(t, viewVersions, "Version History: DATABASE_URL")
	assertContains(t, viewVersions, "v2 (cur)")
	assertContains(t, viewVersions, "v1")

	// Select v1 (second row since newest-first) and rollback with 'b'.
	pressKey(t, tuiModel, "j")
	execCmd(t, tuiModel, pressKey(t, tuiModel, "b"), 5)
	assertContains(t, tuiModel.StatusMessage(), "Rolled back DATABASE_URL to v1 (now v3)")

	// Verify rolled-back value by revealing DATABASE_URL.
	tuiModel.explorer.secretCursor = 1
	execCmd(t, tuiModel, pressKey(t, tuiModel, "r"), 4)
	assertContains(t, tuiModel.View(), "postgres://prod-v1")

	// Delete NEW_TOKEN via 'd' confirmation modal.
	tuiModel.explorer.secretCursor = 2
	pressKey(t, tuiModel, "d")
	assertContains(t, tuiModel.View(), "Delete Secret")
	assertContains(t, tuiModel.View(), "NEW_TOKEN")
	execCmd(t, tuiModel, pressKey(t, tuiModel, "y"), 5)
	assertContains(t, tuiModel.StatusMessage(), "Deleted secret NEW_TOKEN")
	if got := len(tuiModel.explorer.secrets); got != 2 {
		t.Fatalf("expected 2 secrets after delete, got %d", got)
	}

	// Create folder via 'f' modal.
	pressKey(t, tuiModel, "f")
	assertContains(t, tuiModel.View(), "Create Folder")
	typeText(t, tuiModel, "keys")
	execCmd(t, tuiModel, pressKey(t, tuiModel, "enter"), 5)
	assertContains(t, tuiModel.StatusMessage(), "Created folder /keys")

	// Create project via 'P' modal.
	pressKey(t, tuiModel, "P")
	assertContains(t, tuiModel.View(), "Create Project")
	typeText(t, tuiModel, "control")
	execCmd(t, tuiModel, pressKey(t, tuiModel, "enter"), 5)
	assertContains(t, tuiModel.StatusMessage(), "Created project control")
}

func TestIdentitiesViewOIDCWizardMintSnippetRevokeAndDelete(t *testing.T) {
	t.Parallel()

	mock := newMockDataSource()
	tuiModel := NewModel(mock, "https://boveda.cafecito.games")
	var copiedText string
	tuiModel.clipboardWriter = func(value string) error {
		copiedText = value
		return nil
	}
	tuiModel.Update(tea.WindowSizeMsg{Width: 132, Height: 42})
	execCmd(t, tuiModel, tuiModel.Init(), 6)

	// Switch to Identities tab.
	execCmd(t, tuiModel, pressKey(t, tuiModel, "2"), 4)
	assertContains(t, tuiModel.View(), "gh-deploy-ci")
	assertContains(t, tuiModel.View(), "uzirctl-prod-agent")

	// Create a GitHub OIDC identity via the guided wizard ('n').
	pressKey(t, tuiModel, "n")
	assertContains(t, tuiModel.View(), "Create Identity")
	// Focus is on Auth Mode (index 0); press 'right' to switch to GitHub OIDC Wizard.
	pressKey(t, tuiModel, "right")
	assertContains(t, tuiModel.View(), "Compiled OIDC Trust Preview")

	// Fill Name -> Repo -> Refs (keep default refs/heads/main) -> Environments -> Allow Policy -> Deny Policy.
	pressKey(t, tuiModel, "tab")
	typeText(t, tuiModel, "gh-infra-plan")
	pressKey(t, tuiModel, "tab")
	typeText(t, tuiModel, "cafecito-games/uzir")
	pressKey(t, tuiModel, "tab") // refs already prefilled with refs/heads/main
	pressKey(t, tuiModel, "tab")
	typeText(t, tuiModel, "production,infrastructure-plan")
	pressKey(t, tuiModel, "tab")
	typeText(t, tuiModel, "uzirctl:prod:/**=read,list")
	pressKey(t, tuiModel, "tab")
	typeText(t, tuiModel, "uzirctl:prod:/client/**=*")

	// Verify live compiled OIDC trust preview before submitting!
	previewView := tuiModel.View()
	assertContains(t, previewView, "https://token.actions.githubusercontent.com")
	assertContains(t, previewView, "https://boveda.cafecito.games")
	assertContains(t, previewView, "cafecito-games/uzir")
	assertContains(t, previewView, "production, infrastructure-plan")

	// Submit OIDC identity creation.
	execCmd(t, tuiModel, pressKey(t, tuiModel, "enter"), 5)
	assertContains(t, tuiModel.StatusMessage(), "Created identity gh-infra-plan (oidc)")
	assertContains(t, tuiModel.View(), "gh-infra-plan")

	// Verify the created identity has both allow & deny rules and compiled OIDC claims.
	var foundCreated *client.Identity
	mock.mu.Lock()
	for _, identity := range mock.identities {
		if identity.Name == "gh-infra-plan" {
			foundCreated = identity
			break
		}
	}
	mock.mu.Unlock()
	if foundCreated == nil {
		t.Fatal("expected gh-infra-plan identity to be persisted")
	}
	if foundCreated.AuthType != client.AuthTypeOIDC || foundCreated.OIDC == nil {
		t.Fatalf("expected OIDC identity, got %+v", foundCreated)
	}
	if len(foundCreated.Policies) != 2 {
		t.Fatalf("expected 2 policy rules (allow + deny), got %d", len(foundCreated.Policies))
	}

	// Open snippet modal ('g') for currently selected OIDC identity and cycle formats with 'tab'.
	pressKey(t, tuiModel, "g")
	snippetView1 := tuiModel.View()
	assertContains(t, snippetView1, "Auth Snippet:")
	assertContains(t, snippetView1, "id-token: write")
	assertContains(t, snippetView1, "BOVEDA_OIDC_IDENTITY_ID")

	pressKey(t, tuiModel, "tab")
	snippetView2 := tuiModel.View()
	assertContains(t, snippetView2, "ACTIONS_ID_TOKEN_REQUEST_TOKEN")

	pressKey(t, tuiModel, "tab")
	snippetView3 := tuiModel.View()
	assertContains(t, snippetView3, "BOVEDA_CLIENT_ID")

	execCmd(t, tuiModel, pressKey(t, tuiModel, "c"), 2)
	if !strings.Contains(copiedText, "BOVEDA_CLIENT_ID") {
		t.Fatalf("expected copied snippet to contain BOVEDA_CLIENT_ID, got %q", copiedText)
	}
	pressKey(t, tuiModel, "esc")

	// Navigate to Universal Auth identity (uzirctl-prod-agent) and mint a one-time client secret ('s').
	for index, item := range tuiModel.identities.items {
		if item.Name == "uzirctl-prod-agent" {
			tuiModel.identities.cursor = index
			break
		}
	}
	execCmd(t, tuiModel, pressKey(t, tuiModel, "s"), 4)
	secretModalView := tuiModel.View()
	assertContains(t, secretModalView, "One-Time Client Secret: uzirctl-prod-agent")
	assertContains(t, secretModalView, "bvd_cs_m001_super_secret_plaintext_token")

	// Copy minted client secret and close modal.
	execCmd(t, tuiModel, pressKey(t, tuiModel, "c"), 2)
	if copiedText != "bvd_cs_m001_super_secret_plaintext_token" {
		t.Fatalf("expected minted secret copied, got %q", copiedText)
	}
	pressKey(t, tuiModel, "enter")

	// Revoke all active tokens via 'x' + confirmation.
	pressKey(t, tuiModel, "x")
	assertContains(t, tuiModel.View(), "Revoke Active Tokens")
	execCmd(t, tuiModel, pressKey(t, tuiModel, "y"), 4)
	assertContains(t, tuiModel.StatusMessage(), "Revoked all active tokens for uzirctl-prod-agent")
	mock.mu.Lock()
	revoked := slices.Contains(mock.revokedIdentityIDs, "id_agent_1")
	mock.mu.Unlock()
	if !revoked {
		t.Fatal("expected id_agent_1 tokens to be revoked")
	}

	// Delete identity via 'd' + confirmation.
	pressKey(t, tuiModel, "d")
	assertContains(t, tuiModel.View(), "Delete Identity")
	execCmd(t, tuiModel, pressKey(t, tuiModel, "y"), 4)
	assertContains(t, tuiModel.StatusMessage(), "Deleted identity uzirctl-prod-agent")
	assertContains(t, tuiModel.View(), "Identities (2)")
	for _, item := range tuiModel.identities.items {
		if item.Name == "uzirctl-prod-agent" {
			t.Fatal("expected uzirctl-prod-agent to be deleted from identities list")
		}
	}

	// Create a Universal Auth identity via 'n' modal.
	pressKey(t, tuiModel, "n")
	pressKey(t, tuiModel, "tab")
	typeText(t, tuiModel, "local-dev-agent")
	pressKey(t, tuiModel, "tab")
	typeText(t, tuiModel, "Workstation broker")
	pressKey(t, tuiModel, "tab") // keep default private_only
	pressKey(t, tuiModel, "tab")
	typeText(t, tuiModel, "uzirctl:dev:/**=read,list")
	execCmd(t, tuiModel, pressKey(t, tuiModel, "enter"), 5)
	assertContains(t, tuiModel.StatusMessage(), "Created identity local-dev-agent (universal)")
	assertContains(t, tuiModel.View(), "local-dev-agent")
}

func TestAuditFilteringAndErrorHandling(t *testing.T) {
	t.Parallel()

	mock := newMockDataSource()
	tuiModel := NewModel(mock, "https://boveda.cafecito.games")
	tuiModel.Update(tea.WindowSizeMsg{Width: 132, Height: 38})
	execCmd(t, tuiModel, tuiModel.Init(), 6)

	// Switch to Audit tab.
	execCmd(t, tuiModel, pressKey(t, tuiModel, "3"), 4)
	viewAll := tuiModel.View()
	assertContains(t, viewAll, "secret.read")
	assertContains(t, viewAll, "secret.write")

	// Cycle outcome filter 'f': all -> allowed.
	execCmd(t, tuiModel, pressKey(t, tuiModel, "f"), 4)
	viewAllowed := tuiModel.View()
	assertContains(t, viewAllowed, "outcome: allowed")
	assertContains(t, viewAllowed, "secret.read")
	assertNotContains(t, viewAllowed, "secret.write")

	// Cycle outcome filter 'f': allowed -> denied.
	execCmd(t, tuiModel, pressKey(t, tuiModel, "f"), 4)
	viewDenied := tuiModel.View()
	assertContains(t, viewDenied, "outcome: denied")
	assertContains(t, viewDenied, "secret.write")
	assertNotContains(t, viewDenied, "secret.read")

	// Cycle outcome filter 'f': denied -> all.
	execCmd(t, tuiModel, pressKey(t, tuiModel, "f"), 4)
	assertContains(t, tuiModel.View(), "outcome: all")

	// Filter by actor via '/'.
	pressKey(t, tuiModel, "/")
	typeText(t, tuiModel, "gh-deploy-ci")
	execCmd(t, tuiModel, pressKey(t, tuiModel, "enter"), 4)
	viewFiltered := tuiModel.View()
	assertContains(t, viewFiltered, "secret.write")
	assertNotContains(t, viewFiltered, "secret.read")

	// Clear filter via 'esc'.
	execCmd(t, tuiModel, pressKey(t, tuiModel, "esc"), 4)
	assertContains(t, tuiModel.View(), "secret.read")

	// Verify backend error surfaces cleanly without panicking.
	mock.mu.Lock()
	mock.err = errors.New("vault unreachable")
	mock.mu.Unlock()
	execCmd(t, tuiModel, pressKey(t, tuiModel, "R"), 4)
	assertContains(t, tuiModel.View(), "vault unreachable")
}

func TestNewClientDataSourceNilSafety(t *testing.T) {
	t.Parallel()

	dataSource := NewClientDataSource(nil)
	if _, err := dataSource.Status(context.Background()); !errors.Is(err, errNilClient) {
		t.Fatalf("expected errNilClient, got %v", err)
	}
	if _, err := dataSource.ListProjects(context.Background()); !errors.Is(err, errNilClient) {
		t.Fatalf("expected errNilClient, got %v", err)
	}
}
