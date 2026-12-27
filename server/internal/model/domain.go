// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package model

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"time"
	"unicode/utf8"
)

// SecretEncoding describes how a secret's byte payload is encoded on the JSON wire.
type SecretEncoding string

const (
	EncodingUTF8   SecretEncoding = "utf8"
	EncodingBase64 SecretEncoding = "base64"
)

// AuthType identifies how an identity authenticates to Boveda.
type AuthType string

const (
	AuthTypeUniversal AuthType = "universal"
	AuthTypeOIDC      AuthType = "oidc"
	AuthTypeAdmin     AuthType = "admin"
)

// NetworkScope controls which listeners an identity may authenticate or operate through.
type NetworkScope string

const (
	NetworkScopePrivateOnly NetworkScope = "private_only"
	NetworkScopeAny         NetworkScope = "any"
)

// ListenerKind identifies which HTTP listener received a request.
type ListenerKind string

const (
	ListenerWorkload ListenerKind = "workload"
	ListenerAdmin    ListenerKind = "admin"
)

// PolicyEffect indicates whether a matching rule permits or denies an action.
type PolicyEffect string

const (
	PolicyEffectAllow PolicyEffect = "allow"
	PolicyEffectDeny  PolicyEffect = "deny"
)

// Action names a vault permission action.
type Action string

const (
	ActionList   Action = "list"
	ActionRead   Action = "read"
	ActionWrite  Action = "write"
	ActionDelete Action = "delete"
	ActionAdmin  Action = "admin"
	ActionAll    Action = "*"
)

// ValidAction reports whether action is a recognized policy action.
func ValidAction(action Action) bool {
	switch action {
	case ActionList, ActionRead, ActionWrite, ActionDelete, ActionAdmin, ActionAll:
		return true
	default:
		return false
	}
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

// Environment represents a deployment tier inside a project (e.g., prod, dev, staging).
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

// SecretVersion stores one immutable version of a secret's raw bytes and metadata.
type SecretVersion struct {
	Version     int       `json:"version"`
	Value       []byte    `json:"value"`
	ContentType string    `json:"content_type,omitempty"`
	Notes       string    `json:"notes,omitempty"`
	ByteLength  int       `json:"byte_length"`
	SHA256      string    `json:"sha256"`
	CreatedAt   time.Time `json:"created_at"`
	CreatedBy   string    `json:"created_by"`
}

// SecretRecord is the full persisted secret object stored encrypted in S3.
type SecretRecord struct {
	Project        string          `json:"project"`
	Environment    string          `json:"environment"`
	Path           string          `json:"path"`
	Name           string          `json:"name"`
	CurrentVersion int             `json:"current_version"`
	Versions       []SecretVersion `json:"versions"`
	CreatedAt      time.Time       `json:"created_at"`
	UpdatedAt      time.Time       `json:"updated_at"`
	CreatedBy      string          `json:"created_by"`
	UpdatedBy      string          `json:"updated_by"`
}

// LatestVersion returns the current head version of the secret.
func (r *SecretRecord) LatestVersion() (SecretVersion, bool) {
	if len(r.Versions) == 0 {
		return SecretVersion{}, false
	}
	for index := len(r.Versions) - 1; index >= 0; index-- {
		if r.Versions[index].Version == r.CurrentVersion {
			return r.Versions[index], true
		}
	}
	return r.Versions[len(r.Versions)-1], true
}

// SecretMetadata is the safe, value-free representation of a secret.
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

// SecretVersionSummary is the safe metadata projection of a single version.
type SecretVersionSummary struct {
	Version     int            `json:"version"`
	ContentType string         `json:"content_type,omitempty"`
	Notes       string         `json:"notes,omitempty"`
	ByteLength  int            `json:"byte_length"`
	SHA256      string         `json:"sha256"`
	CreatedAt   time.Time      `json:"created_at"`
	CreatedBy   string         `json:"created_by"`
	Value       string         `json:"value,omitempty"`
	Encoding    SecretEncoding `json:"encoding,omitempty"`
}

// SecretItem is a secret returned by list/get endpoints, optionally carrying its value.
type SecretItem struct {
	SecretMetadata
	Value    string         `json:"value,omitempty"`
	Encoding SecretEncoding `json:"encoding,omitempty"`
	HasValue bool           `json:"has_value,omitempty"`
}

// EncodeSecretBytes encodes exact raw bytes into wire-safe string + encoding.
func EncodeSecretBytes(raw []byte) (string, SecretEncoding) {
	if utf8.Valid(raw) {
		return string(raw), EncodingUTF8
	}
	return base64.StdEncoding.EncodeToString(raw), EncodingBase64
}

// DecodeSecretBytes decodes a wire string + encoding back into exact raw bytes.
func DecodeSecretBytes(value string, encoding SecretEncoding) ([]byte, error) {
	switch encoding {
	case "", EncodingUTF8:
		return []byte(value), nil
	case EncodingBase64:
		decoded, err := base64.StdEncoding.DecodeString(value)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid base64 secret value: %v", ErrInvalidInput, err)
		}
		return decoded, nil
	default:
		return nil, fmt.Errorf("%w: unsupported secret encoding %q", ErrInvalidInput, encoding)
	}
}

// DigestBytes computes the hex SHA-256 digest of a secret payload.
func DigestBytes(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// PolicyRule grants or denies a set of actions across matching projects, environments, and paths.
type PolicyRule struct {
	Effect       PolicyEffect `json:"effect" yaml:"effect"`
	Projects     []string     `json:"projects" yaml:"projects"`
	Environments []string     `json:"environments" yaml:"environments"`
	Paths        []string     `json:"paths" yaml:"paths"`
	Actions      []Action     `json:"actions" yaml:"actions"`
}

// ClientSecretRecord stores a hashed Universal Auth client secret.
type ClientSecretRecord struct {
	ID          string     `json:"id"`
	Prefix      string     `json:"prefix"`
	Description string     `json:"description,omitempty"`
	Hash        string     `json:"hash,omitempty"`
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
	ID              string               `json:"id" yaml:"id,omitempty"`
	Name            string               `json:"name" yaml:"name"`
	Description     string               `json:"description,omitempty" yaml:"description,omitempty"`
	AuthType        AuthType             `json:"auth_type" yaml:"auth_type"`
	IsAdmin         bool                 `json:"is_admin,omitempty" yaml:"is_admin,omitempty"`
	AgentAccess     AgentAccess          `json:"agent_access,omitempty" yaml:"agent_access,omitempty" enum:"metadata,read,write,read_write"`
	Disabled        bool                 `json:"disabled,omitempty" yaml:"disabled,omitempty"`
	NetworkScope    NetworkScope         `json:"network_scope" yaml:"network_scope"`
	AllowedCIDRs    []string             `json:"allowed_cidrs,omitempty" yaml:"allowed_cidrs,omitempty"`
	TokenTTLSeconds int                  `json:"token_ttl_seconds" yaml:"token_ttl_seconds,omitempty"`
	MaxTTLSeconds   int                  `json:"max_ttl_seconds" yaml:"max_ttl_seconds,omitempty"`
	Policies        []PolicyRule         `json:"policies" yaml:"policies"`
	ClientSecrets   []ClientSecretRecord `json:"client_secrets,omitempty" yaml:"-"`
	OIDC            *OIDCConfig          `json:"oidc,omitempty" yaml:"oidc,omitempty"`
	RevokedBefore   *time.Time           `json:"revoked_before,omitempty" yaml:"-"`
	TokenGeneration uint64               `json:"token_generation,omitempty" yaml:"-"`
	CreatedAt       time.Time            `json:"created_at" yaml:"-"`
	UpdatedAt       time.Time            `json:"updated_at" yaml:"-"`
}

// Sanitized returns a copy of the identity safe for API output (all secret hashes and internal counters stripped).
func (i *Identity) Sanitized() Identity {
	copied := *i
	copied.TokenGeneration = 0
	if len(i.AllowedCIDRs) > 0 {
		copied.AllowedCIDRs = append([]string(nil), i.AllowedCIDRs...)
	}
	if len(i.Policies) > 0 {
		copied.Policies = append([]PolicyRule(nil), i.Policies...)
	}
	if len(i.ClientSecrets) > 0 {
		copied.ClientSecrets = make([]ClientSecretRecord, len(i.ClientSecrets))
		for idx, secret := range i.ClientSecrets {
			secret.Hash = ""
			copied.ClientSecrets[idx] = secret
		}
	}
	if i.OIDC != nil {
		oidcCopy := *i.OIDC
		if len(i.OIDC.Claims) > 0 {
			oidcCopy.Claims = make(map[string][]string, len(i.OIDC.Claims))
			for key, values := range i.OIDC.Claims {
				oidcCopy.Claims[key] = append([]string(nil), values...)
			}
		}
		copied.OIDC = &oidcCopy
	}
	return copied
}

// TokenClaims represents the signed payload carried inside a short-lived Boveda bearer token.
type TokenClaims struct {
	JTI             string       `json:"jti"`
	Subject         string       `json:"sub"`
	IdentityName    string       `json:"name"`
	AuthMethod      string       `json:"auth_method"`
	IsAdmin         bool         `json:"is_admin,omitempty"`
	AgentAccess     AgentAccess  `json:"agent_access,omitempty"`
	TokenGeneration uint64       `json:"gen,omitempty"`
	IssuedAt        int64        `json:"iat"`
	ExpiresAt       int64        `json:"exp"`
	MaxExpiresAt    int64        `json:"max_exp"`
	Listener        ListenerKind `json:"listener"`
}

// AuditEvent is a structured, secret-free record of a vault authentication or mutation event.
type AuditEvent struct {
	ID          string       `json:"id"`
	Timestamp   time.Time    `json:"timestamp"`
	RequestID   string       `json:"request_id,omitempty"`
	ActorID     string       `json:"actor_id,omitempty"`
	ActorName   string       `json:"actor_name,omitempty"`
	AuthMethod  string       `json:"auth_method,omitempty"`
	Listener    ListenerKind `json:"listener"`
	SourceIP    string       `json:"source_ip,omitempty"`
	Action      string       `json:"action"`
	Project     string       `json:"project,omitempty"`
	Environment string       `json:"environment,omitempty"`
	Path        string       `json:"path,omitempty"`
	SecretName  string       `json:"secret_name,omitempty"`
	Outcome     string       `json:"outcome"`
	ErrorCode   string       `json:"error_code,omitempty"`
	Detail      string       `json:"detail,omitempty"`
}

// AuditQueryResult carries one page of audit events. A query bounds how many archive
// objects it reads, so a history larger than that budget is returned a page at a time.
type AuditQueryResult struct {
	// Events holds the matching events, newest first.
	Events []AuditEvent
	// Truncated reports that the archive scan stopped on its object budget before
	// reaching the oldest archive, so older events may exist beyond this page.
	Truncated bool
	// NextUntil is the exclusive upper bound for the next page: the end of the newest
	// UTC day the scan did not examine. Pass it back as AuditFilter.Until to continue.
	// It is only set when Truncated is true.
	NextUntil time.Time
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
