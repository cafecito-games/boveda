// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package client

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"
	"unicode/utf8"
)

// Secret encoding constants matching the Boveda JSON wire format.
const (
	EncodingUTF8   = "utf8"
	EncodingBase64 = "base64"
)

// Identity authentication type constants.
const (
	AuthTypeUniversal = "universal"
	AuthTypeOIDC      = "oidc"
	AuthTypeAdmin     = "admin"
)

// Identity network scope constants.
const (
	NetworkScopePrivateOnly = "private_only"
	NetworkScopeAny         = "any"
)

// Listener kind constants identifying which HTTP listener served a request.
const (
	ListenerWorkload = "workload"
	ListenerAdmin    = "admin"
)

// Policy effect constants.
const (
	PolicyEffectAllow = "allow"
	PolicyEffectDeny  = "deny"
)

// Vault policy action constants.
const (
	ActionList   = "list"
	ActionRead   = "read"
	ActionWrite  = "write"
	ActionDelete = "delete"
	ActionAdmin  = "admin"
	ActionAll    = "*"
)

// Agent access ceiling constants for restricted agent identities.
const (
	AgentAccessMetadata  = "metadata"
	AgentAccessRead      = "read"
	AgentAccessWrite     = "write"
	AgentAccessReadWrite = "read_write"
)

// ValidAgentAccess reports whether value is a recognized agent_access ceiling.
func ValidAgentAccess(value string) bool {
	switch value {
	case AgentAccessMetadata, AgentAccessRead, AgentAccessWrite, AgentAccessReadWrite:
		return true
	default:
		return false
	}
}

// Vault operation constants used for policy simulation and agent access enforcement.
const (
	OperationFolderList           = "folder.list"
	OperationFolderCreate         = "folder.create"
	OperationFolderDelete         = "folder.delete"
	OperationSecretList           = "secret.list"
	OperationSecretListValues     = "secret.list_values"
	OperationSecretRead           = "secret.read"
	OperationSecretPut            = "secret.put"
	OperationSecretDelete         = "secret.delete"
	OperationSecretVersions       = "secret.versions"
	OperationSecretVersionsValues = "secret.versions_values"
	OperationSecretRollback       = "secret.rollback"
	OperationAdmin                = "admin"
)

// ValidOperation reports whether value is a recognized canonical vault operation.
func ValidOperation(value string) bool {
	switch value {
	case OperationFolderList,
		OperationFolderCreate,
		OperationFolderDelete,
		OperationSecretList,
		OperationSecretListValues,
		OperationSecretRead,
		OperationSecretPut,
		OperationSecretDelete,
		OperationSecretVersions,
		OperationSecretVersionsValues,
		OperationSecretRollback,
		OperationAdmin:
		return true
	default:
		return false
	}
}

// Server capability constants advertised in /v1/healthz, /v1/readyz, and /v1/admin/status.
const (
	CapabilityAgentAccess = "agent_access"
	CapabilityPlans       = "plans"
)

// Plan operation constants supported by POST /v1/plans and POST /v1/plans/{id}/apply.
const (
	PlanOperationIdentityApply     = "identity.apply"
	PlanOperationSecretPut         = "secret.put"
	PlanOperationSecretDelete      = "secret.delete"
	PlanOperationSecretRollback    = "secret.rollback"
	PlanOperationProjectDelete     = "project.delete"
	PlanOperationEnvironmentDelete = "environment.delete"
	PlanOperationFolderDelete      = "folder.delete"
)

// ValidPlanOperation reports whether value is a recognized preview/apply plan operation.
func ValidPlanOperation(value string) bool {
	switch value {
	case PlanOperationIdentityApply,
		PlanOperationSecretPut,
		PlanOperationSecretDelete,
		PlanOperationSecretRollback,
		PlanOperationProjectDelete,
		PlanOperationEnvironmentDelete,
		PlanOperationFolderDelete:
		return true
	default:
		return false
	}
}

// Plan risk levels reported by POST /v1/plans.
const (
	PlanRiskLow    = "low"
	PlanRiskMedium = "medium"
	PlanRiskHigh   = "high"
)

// ValidPlanRisk reports whether value is a recognized plan risk level.
func ValidPlanRisk(value string) bool {
	switch value {
	case PlanRiskLow, PlanRiskMedium, PlanRiskHigh:
		return true
	default:
		return false
	}
}

// Privilege escalation classification values reported by POST /v1/plans.
const (
	PrivilegeEscalationTrue    = "true"
	PrivilegeEscalationFalse   = "false"
	PrivilegeEscalationUnknown = "unknown"
)

// ValidPrivilegeEscalation reports whether value is a recognized privilege_escalation value.
func ValidPrivilegeEscalation(value string) bool {
	switch value {
	case PrivilegeEscalationTrue, PrivilegeEscalationFalse, PrivilegeEscalationUnknown:
		return true
	default:
		return false
	}
}

// Plan apply outcome status constants returned by POST /v1/plans/{id}/apply.
const (
	PlanApplyStatusApplied       = "applied"
	PlanApplyStatusNoOp          = "no_op"
	PlanApplyStatusIndeterminate = "indeterminate"
)

// Plan-specific API error codes returned in ErrorResponse.Code.
const (
	ErrorCodePlanConflict      = "plan_conflict"
	ErrorCodePlanIndeterminate = "plan_indeterminate"
	ErrorCodePlanBlocked       = "plan_blocked"
)

// ErrUnsupportedCapability is returned when the target Boveda server does not
// advertise a required capability during positive capability negotiation.
var ErrUnsupportedCapability = errors.New("boveda client: server does not advertise required capability")

// UnsupportedCapabilityError reports that a server did not advertise a required
// capability or silently ignored a negotiated restriction.
type UnsupportedCapabilityError struct {
	Capability    string
	ServerVersion string
	Detail        string
}

// Error formats the capability negotiation failure for display.
func (e *UnsupportedCapabilityError) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Detail != "" {
		return fmt.Sprintf("boveda client: server capability %q check failed: %s", e.Capability, e.Detail)
	}
	if e.ServerVersion != "" {
		return fmt.Sprintf("boveda client: server (version %s) does not advertise required capability %q; upgrade the server before using this feature", e.ServerVersion, e.Capability)
	}
	return fmt.Sprintf("boveda client: server does not advertise required capability %q; upgrade the server before using this feature", e.Capability)
}

// Unwrap returns ErrUnsupportedCapability so errors.Is matches sentinel checks.
func (e *UnsupportedCapabilityError) Unwrap() error {
	return ErrUnsupportedCapability
}

// IsUnsupportedCapability reports whether err wraps ErrUnsupportedCapability.
func IsUnsupportedCapability(err error) bool {
	return errors.Is(err, ErrUnsupportedCapability)
}

// APIError represents a non-2xx HTTP error response returned by the Boveda API.
type APIError struct {
	StatusCode int
	Method     string
	Path       string
	Code       string
	Message    string
	RequestID  string
}

// Error formats the API error for display without exposing secret payloads.
func (e *APIError) Error() string {
	if e == nil {
		return "<nil>"
	}
	prefix := fmt.Sprintf("boveda API %s %s: status %d", e.Method, e.Path, e.StatusCode)
	if e.Code != "" && e.Message != "" {
		return fmt.Sprintf("%s (%s): %s", prefix, e.Code, e.Message)
	}
	if e.Message != "" {
		return fmt.Sprintf("%s: %s", prefix, e.Message)
	}
	if e.Code != "" {
		return fmt.Sprintf("%s (%s)", prefix, e.Code)
	}
	return prefix
}

// IsNotFound reports whether the error has HTTP status 404 Not Found.
func (e *APIError) IsNotFound() bool {
	return e != nil && e.StatusCode == http.StatusNotFound
}

// IsUnauthorized reports whether the error has HTTP status 401 Unauthorized.
func (e *APIError) IsUnauthorized() bool {
	return e != nil && e.StatusCode == http.StatusUnauthorized
}

// IsForbidden reports whether the error has HTTP status 403 Forbidden.
func (e *APIError) IsForbidden() bool {
	return e != nil && e.StatusCode == http.StatusForbidden
}

// IsConflict reports whether the error has HTTP status 409 Conflict.
func (e *APIError) IsConflict() bool {
	return e != nil && e.StatusCode == http.StatusConflict
}

// IsPlanConflict reports whether the error indicates a missing, expired, stale, or mismatched plan.
func (e *APIError) IsPlanConflict() bool {
	return e != nil && e.Code == ErrorCodePlanConflict
}

// IsPlanIndeterminate reports whether the error indicates an uncertain plan commit outcome
// that must be reconciled against current server state before replanning.
func (e *APIError) IsPlanIndeterminate() bool {
	return e != nil && e.Code == ErrorCodePlanIndeterminate
}

func (e *APIError) isRetryable() bool {
	if e == nil || e.Code == ErrorCodePlanIndeterminate {
		return false
	}
	return e.StatusCode == http.StatusTooManyRequests || e.StatusCode >= http.StatusInternalServerError
}

// IsNotFound reports whether err wraps an APIError with status 404 Not Found.
func IsNotFound(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.IsNotFound()
}

// IsUnauthorized reports whether err wraps an APIError with status 401 Unauthorized.
func IsUnauthorized(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.IsUnauthorized()
}

// IsForbidden reports whether err wraps an APIError with status 403 Forbidden.
func IsForbidden(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.IsForbidden()
}

// IsConflict reports whether err wraps an APIError with status 409 Conflict.
func IsConflict(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.IsConflict()
}

// IsPlanConflict reports whether err wraps an APIError with code plan_conflict.
func IsPlanConflict(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.IsPlanConflict()
}

// IsPlanIndeterminate reports whether err wraps an APIError with code plan_indeterminate.
func IsPlanIndeterminate(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.IsPlanIndeterminate()
}

type errorResponse struct {
	Error     string `json:"error"`
	Code      string `json:"code"`
	RequestID string `json:"request_id,omitempty"`
}

// HealthResponse is returned by /v1/healthz and /v1/readyz.
type HealthResponse struct {
	Status       string   `json:"status"`
	Listener     string   `json:"listener"`
	Version      string   `json:"version,omitempty"`
	Capabilities []string `json:"capabilities,omitempty"`
}

// HasCapability reports whether the server advertised capability in this health response.
func (r HealthResponse) HasCapability(capability string) bool {
	return slices.Contains(r.Capabilities, capability)
}

// LoginUniversalRequest exchanges Universal Auth credentials for a short-lived token.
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
	AuthType     string       `json:"auth_type"`
	AuthMethod   string       `json:"auth_method"`
	IsAdmin      bool         `json:"is_admin"`
	AgentAccess  string       `json:"agent_access,omitempty"`
	NetworkScope string       `json:"network_scope"`
	Listener     string       `json:"listener"`
	ExpiresAt    *time.Time   `json:"expires_at,omitempty"`
	Policies     []PolicyRule `json:"policies"`
}

// Project represents an isolated vault namespace with its own Data Encryption Key.
type Project struct {
	Slug         string                  `json:"slug"`
	DisplayName  string                  `json:"display_name,omitempty"`
	Description  string                  `json:"description,omitempty"`
	Environments map[string]*Environment `json:"environments"`
	CreatedAt    time.Time               `json:"created_at"`
	UpdatedAt    time.Time               `json:"updated_at"`
}

// Environment represents a deployment tier inside a project.
type Environment struct {
	Slug        string    `json:"slug"`
	Description string    `json:"description,omitempty"`
	Folders     []string  `json:"folders"`
	CreatedAt   time.Time `json:"created_at"`
}

// FolderInfo describes a folder in a project environment.
type FolderInfo struct {
	Path        string `json:"path"`
	SecretCount int    `json:"secret_count"`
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

// SecretMetadata is the value-free representation of a secret.
type SecretMetadata struct {
	Project     string    `json:"project"`
	Environment string    `json:"environment"`
	Path        string    `json:"path"`
	Name        string    `json:"name"`
	Version     int       `json:"version"`
	ContentType string    `json:"content_type,omitempty"`
	Notes       string    `json:"notes,omitempty"`
	ByteLength  int       `json:"byte_length"`
	SHA256      string    `json:"sha256"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	CreatedBy   string    `json:"created_by"`
	UpdatedBy   string    `json:"updated_by"`
}

// SecretItem is a secret returned by list or get endpoints, optionally carrying its value.
type SecretItem struct {
	SecretMetadata
	Value    string `json:"value,omitempty"`
	Encoding string `json:"encoding,omitempty"`
	HasValue bool   `json:"has_value,omitempty"`
}

// RawBytes decodes the secret's wire-encoded value back into exact raw bytes.
func (s SecretItem) RawBytes() ([]byte, error) {
	if !s.HasValue && s.Value == "" && s.ByteLength > 0 {
		return nil, fmt.Errorf("secret %q has no value loaded (fetch with include_values=true or GetSecret)", s.Name)
	}
	return DecodeSecretBytes(s.Value, s.Encoding)
}

// SecretVersionSummary is the metadata projection of a single secret version.
type SecretVersionSummary struct {
	Version     int       `json:"version"`
	ContentType string    `json:"content_type,omitempty"`
	Notes       string    `json:"notes,omitempty"`
	ByteLength  int       `json:"byte_length"`
	SHA256      string    `json:"sha256"`
	CreatedAt   time.Time `json:"created_at"`
	CreatedBy   string    `json:"created_by"`
	Value       string    `json:"value,omitempty"`
	Encoding    string    `json:"encoding,omitempty"`
}

// RawBytes decodes the version's wire-encoded value back into exact raw bytes.
func (v SecretVersionSummary) RawBytes() ([]byte, error) {
	if v.Value == "" && v.Encoding == "" && v.ByteLength > 0 {
		return nil, fmt.Errorf("secret version %d has no value loaded (fetch with include_values=true)", v.Version)
	}
	return DecodeSecretBytes(v.Value, v.Encoding)
}

// EncodeSecretBytes encodes exact raw bytes into a wire-safe value string and encoding name.
func EncodeSecretBytes(raw []byte) (string, string) {
	if utf8.Valid(raw) {
		return string(raw), EncodingUTF8
	}
	return base64.StdEncoding.EncodeToString(raw), EncodingBase64
}

// DecodeSecretBytes decodes a wire value string and encoding name back into exact raw bytes.
func DecodeSecretBytes(value, encoding string) ([]byte, error) {
	switch encoding {
	case "", EncodingUTF8:
		return []byte(value), nil
	case EncodingBase64:
		decoded, err := base64.StdEncoding.DecodeString(value)
		if err != nil {
			return nil, fmt.Errorf("decode base64 secret value: %w", err)
		}
		return decoded, nil
	default:
		return nil, fmt.Errorf("unsupported secret encoding %q", encoding)
	}
}

// PutSecretRequest creates or updates a secret with exact bytes.
type PutSecretRequest struct {
	Path            string `json:"path"`
	Value           string `json:"value"`
	Encoding        string `json:"encoding,omitempty"`
	ContentType     string `json:"content_type,omitempty"`
	Notes           string `json:"notes,omitempty"`
	ExpectedVersion *int   `json:"expected_version,omitempty"`
	CreateFolders   bool   `json:"create_folders,omitempty"`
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

// ListSecretsResponse wraps a list of secrets.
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

// PolicyRule grants or denies actions across matching projects, environments, and paths.
type PolicyRule struct {
	Effect       string   `json:"effect" yaml:"effect"`
	Projects     []string `json:"projects" yaml:"projects"`
	Environments []string `json:"environments" yaml:"environments"`
	Paths        []string `json:"paths" yaml:"paths"`
	Actions      []string `json:"actions" yaml:"actions"`
}

// IdentitySecretRecord describes a Universal Auth client secret attached to an identity.
type IdentitySecretRecord struct {
	ID          string     `json:"id"`
	Prefix      string     `json:"prefix"`
	Description string     `json:"description,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
}

// OIDCConfig defines the OIDC trust policy for an OIDC machine identity.
type OIDCConfig struct {
	Provider string              `json:"provider,omitempty" yaml:"provider,omitempty"`
	Issuer   string              `json:"issuer" yaml:"issuer"`
	JWKSURL  string              `json:"jwks_url,omitempty" yaml:"jwks_url,omitempty"`
	Audience string              `json:"audience" yaml:"audience"`
	Subject  string              `json:"subject,omitempty" yaml:"subject,omitempty"`
	Claims   map[string][]string `json:"claims,omitempty" yaml:"claims,omitempty"`
}

// Identity represents a machine or operator principal with auth credentials and policies.
type Identity struct {
	ID              string                 `json:"id" yaml:"id,omitempty"`
	Name            string                 `json:"name" yaml:"name"`
	Description     string                 `json:"description,omitempty" yaml:"description,omitempty"`
	AuthType        string                 `json:"auth_type" yaml:"auth_type"`
	IsAdmin         bool                   `json:"is_admin,omitempty" yaml:"is_admin,omitempty"`
	AgentAccess     string                 `json:"agent_access,omitempty" yaml:"agent_access,omitempty"`
	Disabled        bool                   `json:"disabled,omitempty" yaml:"disabled,omitempty"`
	NetworkScope    string                 `json:"network_scope" yaml:"network_scope"`
	AllowedCIDRs    []string               `json:"allowed_cidrs,omitempty" yaml:"allowed_cidrs,omitempty"`
	TokenTTLSeconds int                    `json:"token_ttl_seconds" yaml:"token_ttl_seconds,omitempty"`
	MaxTTLSeconds   int                    `json:"max_ttl_seconds" yaml:"max_ttl_seconds,omitempty"`
	Policies        []PolicyRule           `json:"policies" yaml:"policies"`
	ClientSecrets   []IdentitySecretRecord `json:"client_secrets,omitempty" yaml:"-"`
	OIDC            *OIDCConfig            `json:"oidc,omitempty" yaml:"oidc,omitempty"`
	RevokedBefore   *time.Time             `json:"revoked_before,omitempty" yaml:"-"`
	CreatedAt       time.Time              `json:"created_at" yaml:"-"`
	UpdatedAt       time.Time              `json:"updated_at" yaml:"-"`
}

// CreateIdentityRequest defines a new Universal Auth, OIDC, or Admin identity.
type CreateIdentityRequest struct {
	ID              string       `json:"id,omitempty" yaml:"id,omitempty"`
	Name            string       `json:"name" yaml:"name"`
	Description     string       `json:"description,omitempty" yaml:"description,omitempty"`
	AuthType        string       `json:"auth_type" yaml:"auth_type"`
	IsAdmin         bool         `json:"is_admin,omitempty" yaml:"is_admin,omitempty"`
	AgentAccess     string       `json:"agent_access,omitempty" yaml:"agent_access,omitempty"`
	Disabled        bool         `json:"disabled,omitempty" yaml:"disabled,omitempty"`
	NetworkScope    string       `json:"network_scope,omitempty" yaml:"network_scope,omitempty"`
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
	AgentAccess     *string       `json:"agent_access,omitempty"`
	Disabled        *bool         `json:"disabled,omitempty"`
	NetworkScope    *string       `json:"network_scope,omitempty"`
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

// CreateClientSecretResponse returns a newly minted plaintext client secret once.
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
	IdentityID  string `json:"identity_id"`
	Action      string `json:"action,omitempty"`
	Operation   string `json:"operation,omitempty"`
	Project     string `json:"project"`
	Environment string `json:"environment"`
	Path        string `json:"path"`
	Listener    string `json:"listener,omitempty"`
	SourceIP    string `json:"source_ip,omitempty"`
}

// PolicyCheckResponse reports the allow/deny decision and human-readable explanation.
type PolicyCheckResponse struct {
	Allowed      bool        `json:"allowed"`
	Reason       string      `json:"reason"`
	Operation    string      `json:"operation,omitempty"`
	AgentAccess  string      `json:"agent_access,omitempty"`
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

// AuditEvent is a structured, secret-free record of a vault authentication or mutation event.
type AuditEvent struct {
	ID          string    `json:"id"`
	Timestamp   time.Time `json:"timestamp"`
	RequestID   string    `json:"request_id,omitempty"`
	ActorID     string    `json:"actor_id,omitempty"`
	ActorName   string    `json:"actor_name,omitempty"`
	AuthMethod  string    `json:"auth_method,omitempty"`
	Listener    string    `json:"listener"`
	SourceIP    string    `json:"source_ip,omitempty"`
	Action      string    `json:"action"`
	Project     string    `json:"project,omitempty"`
	Environment string    `json:"environment,omitempty"`
	Path        string    `json:"path,omitempty"`
	SecretName  string    `json:"secret_name,omitempty"`
	Outcome     string    `json:"outcome"`
	ErrorCode   string    `json:"error_code,omitempty"`
	Detail      string    `json:"detail,omitempty"`
}

// AuditFilter narrows audit log queries.
type AuditFilter struct {
	Since   time.Time
	Until   time.Time
	Actor   string
	Project string
	Action  string
	Outcome string
	Limit   int
}

// ListAuditResponse wraps queried audit log events.
type ListAuditResponse struct {
	Events []AuditEvent `json:"events"`
	// Truncated reports that the server stopped its archive scan on a per-request
	// object budget before reaching the oldest archive, so older events may exist
	// beyond this page. Servers that predate paging never set it.
	Truncated bool `json:"truncated,omitempty"`
	// NextUntil is the exclusive upper bound to pass back as AuditFilter.Until to
	// continue from where this page stopped. It is only set when Truncated is true.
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

// HasCapability reports whether the server advertised capability in its admin status response.
func (r VaultStatusResponse) HasCapability(capability string) bool {
	return slices.Contains(r.Capabilities, capability)
}

// RekeyRequest rotates the vault Master Key (KEK) and optionally re-wraps project DEKs.
type RekeyRequest struct {
	NewKEK    string `json:"new_kek"`
	NewKEKID  string `json:"new_kek_id,omitempty"`
	RewrapAll bool   `json:"rewrap_all,omitempty"`
}

// RekeyResponse confirms KEK rotation results.
type RekeyResponse struct {
	PreviousKEKID  string `json:"previous_kek_id"`
	ActiveKEKID    string `json:"active_kek_id"`
	RewrappedCount int    `json:"rewrapped_count"`
	CompletedAt    string `json:"completed_at"`
}

// PlanIdentityApplyInput carries the declarative identity definition for an identity.apply plan.
type PlanIdentityApplyInput struct {
	ID              string       `json:"id,omitempty"`
	Name            string       `json:"name"`
	Description     string       `json:"description,omitempty"`
	AuthType        string       `json:"auth_type,omitempty"`
	IsAdmin         bool         `json:"is_admin,omitempty"`
	AgentAccess     *string      `json:"agent_access,omitempty"`
	Disabled        *bool        `json:"disabled,omitempty"`
	NetworkScope    string       `json:"network_scope,omitempty"`
	AllowedCIDRs    []string     `json:"allowed_cidrs,omitempty"`
	TokenTTLSeconds int          `json:"token_ttl_seconds,omitempty"`
	MaxTTLSeconds   int          `json:"max_ttl_seconds,omitempty"`
	Policies        []PolicyRule `json:"policies,omitempty"`
	OIDC            *OIDCConfig  `json:"oidc,omitempty"`
}

// PlanSecretPutInput carries the coordinates and payload for a secret.put plan.
type PlanSecretPutInput struct {
	Project         string `json:"project"`
	Environment     string `json:"environment"`
	Path            string `json:"path"`
	Name            string `json:"name"`
	Value           string `json:"value"`
	Encoding        string `json:"encoding,omitempty"`
	ContentType     string `json:"content_type,omitempty"`
	Notes           string `json:"notes,omitempty"`
	ExpectedVersion *int   `json:"expected_version,omitempty"`
	CreateFolders   bool   `json:"create_folders,omitempty"`
}

// PlanSecretDeleteInput identifies the secret targeted by a secret.delete plan.
type PlanSecretDeleteInput struct {
	Project     string `json:"project"`
	Environment string `json:"environment"`
	Path        string `json:"path"`
	Name        string `json:"name"`
}

// PlanSecretRollbackInput identifies the secret and target version for a secret.rollback plan.
type PlanSecretRollbackInput struct {
	Project       string `json:"project"`
	Environment   string `json:"environment"`
	Path          string `json:"path"`
	Name          string `json:"name"`
	TargetVersion int    `json:"target_version"`
	Notes         string `json:"notes,omitempty"`
}

// PlanProjectDeleteInput identifies the project targeted by a project.delete plan.
type PlanProjectDeleteInput struct {
	Project string `json:"project"`
}

// PlanEnvironmentDeleteInput identifies the environment targeted by an environment.delete plan.
type PlanEnvironmentDeleteInput struct {
	Project     string `json:"project"`
	Environment string `json:"environment"`
}

// PlanFolderDeleteInput identifies the folder targeted by a folder.delete plan.
type PlanFolderDeleteInput struct {
	Project     string `json:"project"`
	Environment string `json:"environment"`
	Path        string `json:"path"`
	Recursive   bool   `json:"recursive,omitempty"`
}

// PlanRequest describes a supported sensitive mutation to preview via POST /v1/plans
// or execute against an approved plan via POST /v1/plans/{id}/apply.
// Exactly one operation-specific input matching Operation must be populated.
type PlanRequest struct {
	Operation         string                      `json:"operation"`
	IdentityApply     *PlanIdentityApplyInput     `json:"identity_apply,omitempty"`
	SecretPut         *PlanSecretPutInput         `json:"secret_put,omitempty"`
	SecretDelete      *PlanSecretDeleteInput      `json:"secret_delete,omitempty"`
	SecretRollback    *PlanSecretRollbackInput    `json:"secret_rollback,omitempty"`
	ProjectDelete     *PlanProjectDeleteInput     `json:"project_delete,omitempty"`
	EnvironmentDelete *PlanEnvironmentDeleteInput `json:"environment_delete,omitempty"`
	FolderDelete      *PlanFolderDeleteInput      `json:"folder_delete,omitempty"`
}

// PlanTarget identifies the server-normalized target of a planned operation.
type PlanTarget struct {
	Project     string `json:"project,omitempty"`
	Environment string `json:"environment,omitempty"`
	Path        string `json:"path,omitempty"`
	Name        string `json:"name,omitempty"`
	IdentityID  string `json:"identity_id,omitempty"`
	Resource    string `json:"resource"`
}

// PlanChange describes a single redacted, deterministic change in a plan preview.
type PlanChange struct {
	Field    string `json:"field"`
	Action   string `json:"action"`
	Before   string `json:"before,omitempty"`
	After    string `json:"after,omitempty"`
	Redacted bool   `json:"redacted,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

// PlanAffectedCounts summarizes the counts of resources affected by a planned operation.
type PlanAffectedCounts struct {
	Projects     int `json:"projects"`
	Environments int `json:"environments"`
	Folders      int `json:"folders"`
	Secrets      int `json:"secrets"`
	Identities   int `json:"identities"`
}

// PlanResponse is the server-computed, redacted preview returned by POST /v1/plans.
type PlanResponse struct {
	PlanID              string             `json:"plan_id,omitempty"`
	Operation           string             `json:"operation"`
	Action              string             `json:"action"`
	Target              PlanTarget         `json:"target"`
	NoOp                bool               `json:"no_op"`
	Blocked             bool               `json:"blocked,omitempty"`
	BlockedReasons      []string           `json:"blocked_reasons,omitempty"`
	Changes             []PlanChange       `json:"changes"`
	AffectedCounts      PlanAffectedCounts `json:"affected_counts"`
	Risk                string             `json:"risk"`
	Effects             []string           `json:"effects,omitempty"`
	PrivilegeEscalation string             `json:"privilege_escalation"`
	EscalationReasons   []string           `json:"escalation_reasons,omitempty"`
	RequiresApproval    bool               `json:"requires_approval"`
	CreatedAt           time.Time          `json:"created_at"`
	ExpiresAt           *time.Time         `json:"expires_at,omitempty"`
}

// PlanApplyResponse is returned by POST /v1/plans/{id}/apply after committing
// an approved plan or replaying a recorded completion receipt.
type PlanApplyResponse struct {
	PlanID    string          `json:"plan_id"`
	Operation string          `json:"operation"`
	Action    string          `json:"action"`
	Status    string          `json:"status"`
	Replayed  bool            `json:"replayed,omitempty"`
	Target    PlanTarget      `json:"target"`
	AppliedAt time.Time       `json:"applied_at"`
	Identity  *Identity       `json:"identity,omitempty"`
	Secret    *SecretMetadata `json:"secret,omitempty"`
	Deleted   bool            `json:"deleted,omitempty"`
}
