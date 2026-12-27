// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package model

import "time"

// ErrorResponse is the standard JSON error payload returned by HTTP endpoints.
type ErrorResponse struct {
	Error     string `json:"error"`
	Code      string `json:"code"`
	RequestID string `json:"request_id,omitempty"`
}

// HealthResponse is returned by /v1/healthz and /v1/readyz.
type HealthResponse struct {
	Status       string       `json:"status"`
	Listener     ListenerKind `json:"listener"`
	Version      string       `json:"version,omitempty"`
	Capabilities []string     `json:"capabilities,omitempty"`
}

// LoginUniversalRequest exchanges a Universal Auth client_id and client_secret for a short-lived token.
type LoginUniversalRequest struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

// LoginOIDCRequest exchanges an OIDC JWT for a short-lived Boveda token.
type LoginOIDCRequest struct {
	IdentityID string `json:"identity_id"`
	JWT        string `json:"jwt"`
}

// TokenResponse is returned on successful authentication or token renewal.
type TokenResponse struct {
	AccessToken  string    `json:"access_token"`
	TokenType    string    `json:"token_type"`
	ExpiresAt    time.Time `json:"expires_at"`
	MaxExpiresAt time.Time `json:"max_expires_at"`
	IdentityID   string    `json:"identity_id"`
	IdentityName string    `json:"identity_name"`
}

// WhoAmIResponse describes the authenticated caller and its effective policy scope.
type WhoAmIResponse struct {
	IdentityID   string       `json:"identity_id"`
	IdentityName string       `json:"identity_name"`
	AuthType     AuthType     `json:"auth_type"`
	AuthMethod   string       `json:"auth_method"`
	IsAdmin      bool         `json:"is_admin"`
	AgentAccess  AgentAccess  `json:"agent_access,omitempty" enum:"metadata,read,write,read_write"`
	NetworkScope NetworkScope `json:"network_scope"`
	Listener     ListenerKind `json:"listener"`
	ExpiresAt    *time.Time   `json:"expires_at,omitempty"`
	Policies     []PolicyRule `json:"policies"`
}

// CreateProjectRequest creates a new project.
type CreateProjectRequest struct {
	Slug         string   `json:"slug"`
	DisplayName  string   `json:"display_name,omitempty"`
	Description  string   `json:"description,omitempty"`
	Environments []string `json:"environments,omitempty"`
}

// UpdateProjectRequest updates project display metadata.
type UpdateProjectRequest struct {
	DisplayName *string `json:"display_name,omitempty"`
	Description *string `json:"description,omitempty"`
}

// CreateEnvironmentRequest creates a new environment in a project.
type CreateEnvironmentRequest struct {
	Slug        string `json:"slug"`
	Description string `json:"description,omitempty"`
}

// CreateFolderRequest ensures or creates a folder path.
type CreateFolderRequest struct {
	Path string `json:"path"`
}

// PutSecretRequest creates or updates a secret with exact bytes.
type PutSecretRequest struct {
	Path            string         `json:"path"`
	Value           string         `json:"value"`
	Encoding        SecretEncoding `json:"encoding,omitempty"`
	ContentType     string         `json:"content_type,omitempty"`
	Notes           string         `json:"notes,omitempty"`
	ExpectedVersion *int           `json:"expected_version,omitempty"`
	CreateFolders   bool           `json:"create_folders,omitempty"`
}

// RollbackSecretRequest rolls a secret back to a prior version number.
type RollbackSecretRequest struct {
	Path          string `json:"path"`
	TargetVersion int    `json:"target_version"`
	Notes         string `json:"notes,omitempty"`
}

// ListProjectsResponse wraps a list of projects.
type ListProjectsResponse struct {
	Projects []Project `json:"projects"`
}

// ListFoldersResponse wraps a list of folders.
type ListFoldersResponse struct {
	Project     string       `json:"project"`
	Environment string       `json:"environment"`
	Path        string       `json:"path"`
	Folders     []FolderInfo `json:"folders"`
}

// ListSecretsResponse wraps a list of secrets (metadata only unless include_values=true).
type ListSecretsResponse struct {
	Project     string       `json:"project"`
	Environment string       `json:"environment"`
	Path        string       `json:"path"`
	Recursive   bool         `json:"recursive"`
	Secrets     []SecretItem `json:"secrets"`
}

// ListSecretVersionsResponse wraps version history for a secret.
type ListSecretVersionsResponse struct {
	Project        string                 `json:"project"`
	Environment    string                 `json:"environment"`
	Path           string                 `json:"path"`
	Name           string                 `json:"name"`
	CurrentVersion int                    `json:"current_version"`
	Versions       []SecretVersionSummary `json:"versions"`
}

// CreateIdentityRequest defines a new Universal Auth, OIDC, or Admin identity.
type CreateIdentityRequest struct {
	ID              string       `json:"id,omitempty" yaml:"id,omitempty"`
	Name            string       `json:"name" yaml:"name"`
	Description     string       `json:"description,omitempty" yaml:"description,omitempty"`
	AuthType        AuthType     `json:"auth_type" yaml:"auth_type"`
	IsAdmin         bool         `json:"is_admin,omitempty" yaml:"is_admin,omitempty"`
	AgentAccess     AgentAccess  `json:"agent_access,omitempty" yaml:"agent_access,omitempty" enum:"metadata,read,write,read_write"`
	Disabled        bool         `json:"disabled,omitempty" yaml:"disabled,omitempty"`
	NetworkScope    NetworkScope `json:"network_scope,omitempty" yaml:"network_scope,omitempty"`
	AllowedCIDRs    []string     `json:"allowed_cidrs,omitempty" yaml:"allowed_cidrs,omitempty"`
	TokenTTLSeconds int          `json:"token_ttl_seconds,omitempty" yaml:"token_ttl_seconds,omitempty"`
	MaxTTLSeconds   int          `json:"max_ttl_seconds,omitempty" yaml:"max_ttl_seconds,omitempty"`
	Policies        []PolicyRule `json:"policies,omitempty" yaml:"policies,omitempty"`
	OIDC            *OIDCConfig  `json:"oidc,omitempty" yaml:"oidc,omitempty"`
}

// UpdateIdentityRequest updates mutable fields on an existing identity.
type UpdateIdentityRequest struct {
	Name            *string       `json:"name,omitempty"`
	Description     *string       `json:"description,omitempty"`
	IsAdmin         *bool         `json:"is_admin,omitempty"`
	AgentAccess     *AgentAccess  `json:"agent_access,omitempty" enum:"metadata,read,write,read_write"`
	Disabled        *bool         `json:"disabled,omitempty"`
	NetworkScope    *NetworkScope `json:"network_scope,omitempty"`
	AllowedCIDRs    *[]string     `json:"allowed_cidrs,omitempty"`
	TokenTTLSeconds *int          `json:"token_ttl_seconds,omitempty"`
	MaxTTLSeconds   *int          `json:"max_ttl_seconds,omitempty"`
	Policies        *[]PolicyRule `json:"policies,omitempty"`
	OIDC            *OIDCConfig   `json:"oidc,omitempty"`
}

// ListIdentitiesResponse wraps a list of sanitized identities.
type ListIdentitiesResponse struct {
	Identities []Identity `json:"identities"`
}

// CreateClientSecretRequest mints a new Universal Auth client secret.
type CreateClientSecretRequest struct {
	Description string     `json:"description,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
}

// CreateClientSecretResponse returns the newly minted plaintext client secret once.
type CreateClientSecretResponse struct {
	SecretID     string     `json:"secret_id"`
	ClientID     string     `json:"client_id"`
	ClientSecret string     `json:"client_secret"`
	Prefix       string     `json:"prefix"`
	Description  string     `json:"description,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
}

// PolicyCheckRequest evaluates whether an identity would be allowed to perform an action or operation.
type PolicyCheckRequest struct {
	IdentityID  string       `json:"identity_id"`
	Action      Action       `json:"action,omitempty"`
	Operation   Operation    `json:"operation,omitempty" enum:"folder.list,folder.create,folder.delete,secret.list,secret.list_values,secret.read,secret.put,secret.delete,secret.versions,secret.versions_values,secret.rollback,admin"`
	Project     string       `json:"project"`
	Environment string       `json:"environment"`
	Path        string       `json:"path"`
	Listener    ListenerKind `json:"listener,omitempty"`
	SourceIP    string       `json:"source_ip,omitempty"`
}

// PolicyCheckResponse reports the allow/deny decision and human-readable explanation.
type PolicyCheckResponse struct {
	Allowed      bool        `json:"allowed"`
	Reason       string      `json:"reason"`
	Operation    Operation   `json:"operation,omitempty" enum:"folder.list,folder.create,folder.delete,secret.list,secret.list_values,secret.read,secret.put,secret.delete,secret.versions,secret.versions_values,secret.rollback,admin"`
	AgentAccess  AgentAccess `json:"agent_access,omitempty" enum:"metadata,read,write,read_write"`
	MatchedRule  *PolicyRule `json:"matched_rule,omitempty"`
	DeniedByRule *PolicyRule `json:"denied_by_rule,omitempty"`
}

// OIDCCheckResult reports the pass/fail result of a single OIDC validation check.
type OIDCCheckResult struct {
	Name     string `json:"name"`
	Passed   bool   `json:"passed"`
	Expected string `json:"expected,omitempty"`
	Actual   string `json:"actual,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

// OIDCSimulateRequest tests an identity's OIDC rules against synthetic claims or a JWT.
type OIDCSimulateRequest struct {
	IdentityID string         `json:"identity_id"`
	JWT        string         `json:"jwt,omitempty"`
	Claims     map[string]any `json:"claims,omitempty"`
}

// OIDCSimulateResponse reports detailed line-by-line OIDC validation results.
type OIDCSimulateResponse struct {
	Allowed bool              `json:"allowed"`
	Checks  []OIDCCheckResult `json:"checks"`
}

// ListAuditResponse wraps queried audit log events.
type ListAuditResponse struct {
	Events []AuditEvent `json:"events"`
	// Truncated reports that the archive scan stopped on its per-request object budget
	// before reaching the oldest archive, so older events may exist beyond this page.
	Truncated bool `json:"truncated,omitempty"`
	// NextUntil is the exclusive upper bound to pass back as `until` to continue from
	// where this page stopped. It is only present when truncated is true.
	NextUntil *time.Time `json:"next_until,omitempty"`
}

// VaultStatusResponse reports server health, encryption keyring info, storage status, and counts.
type VaultStatusResponse struct {
	Version          string     `json:"version"`
	Capabilities     []string   `json:"capabilities,omitempty"`
	StorageDriver    string     `json:"storage_driver"`
	StorageBucket    string     `json:"storage_bucket,omitempty"`
	StoragePrefix    string     `json:"storage_prefix,omitempty"`
	ActiveKEKID      string     `json:"active_kek_id"`
	PublicURL        string     `json:"public_url,omitempty"`
	ProjectCount     int        `json:"project_count"`
	EnvironmentCount int        `json:"environment_count"`
	SecretCount      int        `json:"secret_count"`
	IdentityCount    int        `json:"identity_count"`
	AuditBuffered    int        `json:"audit_buffered"`
	LastAuditFlushAt *time.Time `json:"last_audit_flush_at,omitempty"`
	UptimeSeconds    int64      `json:"uptime_seconds"`
}

// RekeyRequest rotates the vault Master Key (KEK) and optionally re-wraps project DEKs.
type RekeyRequest struct {
	NewKEK    string `json:"new_kek"`
	NewKEKID  string `json:"new_kek_id,omitempty"`
	RewrapAll bool   `json:"rewrap_all,omitempty"`
}

// RekeyResponse confirms KEK rotation results.
type RekeyResponse struct {
	PreviousKEKID   string `json:"previous_kek_id"`
	ActiveKEKID     string `json:"active_kek_id"`
	RewrappedCount  int    `json:"rewrapped_count"`
	CompletedAtTime string `json:"completed_at"`
}
