// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package model

import "time"

// PlanOperation identifies a canonical mutation supported by POST /v1/plans and POST /v1/plans/{id}/apply.
type PlanOperation string

const (
	PlanOperationIdentityApply     PlanOperation = "identity.apply"
	PlanOperationSecretPut         PlanOperation = "secret.put"
	PlanOperationSecretDelete      PlanOperation = "secret.delete"
	PlanOperationSecretRollback    PlanOperation = "secret.rollback"
	PlanOperationProjectDelete     PlanOperation = "project.delete"
	PlanOperationEnvironmentDelete PlanOperation = "environment.delete"
	PlanOperationFolderDelete      PlanOperation = "folder.delete"
)

// ValidPlanOperation reports whether operation is a recognized plan operation.
func ValidPlanOperation(operation PlanOperation) bool {
	switch operation {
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

// PlanRisk classifies the risk level of a planned operation.
type PlanRisk string

const (
	PlanRiskLow    PlanRisk = "low"
	PlanRiskMedium PlanRisk = "medium"
	PlanRiskHigh   PlanRisk = "high"
)

// PrivilegeEscalation classifies whether a planned operation broadens privileges.
type PrivilegeEscalation string

const (
	PrivilegeEscalationTrue    PrivilegeEscalation = "true"
	PrivilegeEscalationFalse   PrivilegeEscalation = "false"
	PrivilegeEscalationUnknown PrivilegeEscalation = "unknown"
)

// PlanApplyStatus classifies the commit outcome of POST /v1/plans/{id}/apply.
type PlanApplyStatus string

const (
	PlanApplyStatusApplied       PlanApplyStatus = "applied"
	PlanApplyStatusNoOp          PlanApplyStatus = "no_op"
	PlanApplyStatusIndeterminate PlanApplyStatus = "indeterminate"
)

// PlanIdentityApplyInput carries the declarative identity definition for an identity.apply plan.
type PlanIdentityApplyInput struct {
	ID              string       `json:"id,omitempty"`
	Name            string       `json:"name"`
	Description     string       `json:"description,omitempty"`
	AuthType        AuthType     `json:"auth_type,omitempty"`
	IsAdmin         bool         `json:"is_admin,omitempty"`
	AgentAccess     *AgentAccess `json:"agent_access,omitempty" enum:"metadata,read,write,read_write"`
	Disabled        *bool        `json:"disabled,omitempty"`
	NetworkScope    NetworkScope `json:"network_scope,omitempty"`
	AllowedCIDRs    []string     `json:"allowed_cidrs,omitempty"`
	TokenTTLSeconds int          `json:"token_ttl_seconds,omitempty"`
	MaxTTLSeconds   int          `json:"max_ttl_seconds,omitempty"`
	Policies        []PolicyRule `json:"policies,omitempty"`
	OIDC            *OIDCConfig  `json:"oidc,omitempty"`
}

// PlanSecretPutInput carries the coordinates and payload for a secret.put plan.
type PlanSecretPutInput struct {
	Project         string         `json:"project"`
	Environment     string         `json:"environment"`
	Path            string         `json:"path"`
	Name            string         `json:"name"`
	Value           string         `json:"value"`
	Encoding        SecretEncoding `json:"encoding,omitempty"`
	ContentType     string         `json:"content_type,omitempty"`
	Notes           string         `json:"notes,omitempty"`
	ExpectedVersion *int           `json:"expected_version,omitempty"`
	CreateFolders   bool           `json:"create_folders,omitempty"`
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
	Operation         PlanOperation               `json:"operation" enum:"identity.apply,secret.put,secret.delete,secret.rollback,project.delete,environment.delete,folder.delete"`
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
	PlanID              string              `json:"plan_id,omitempty"`
	Operation           PlanOperation       `json:"operation" enum:"identity.apply,secret.put,secret.delete,secret.rollback,project.delete,environment.delete,folder.delete"`
	Action              string              `json:"action"`
	Target              PlanTarget          `json:"target"`
	NoOp                bool                `json:"no_op"`
	Blocked             bool                `json:"blocked,omitempty"`
	BlockedReasons      []string            `json:"blocked_reasons,omitempty"`
	Changes             []PlanChange        `json:"changes"`
	AffectedCounts      PlanAffectedCounts  `json:"affected_counts"`
	Risk                PlanRisk            `json:"risk" enum:"low,medium,high"`
	Effects             []string            `json:"effects,omitempty"`
	PrivilegeEscalation PrivilegeEscalation `json:"privilege_escalation" enum:"true,false,unknown"`
	EscalationReasons   []string            `json:"escalation_reasons,omitempty"`
	RequiresApproval    bool                `json:"requires_approval"`
	CreatedAt           time.Time           `json:"created_at"`
	ExpiresAt           *time.Time          `json:"expires_at,omitempty"`
}

// PlanApplyResponse is returned by POST /v1/plans/{id}/apply after committing
// an approved plan or replaying a recorded completion receipt.
type PlanApplyResponse struct {
	PlanID    string          `json:"plan_id"`
	Operation PlanOperation   `json:"operation" enum:"identity.apply,secret.put,secret.delete,secret.rollback,project.delete,environment.delete,folder.delete"`
	Action    string          `json:"action"`
	Status    PlanApplyStatus `json:"status" enum:"applied,no_op,indeterminate"`
	Replayed  bool            `json:"replayed,omitempty"`
	Target    PlanTarget      `json:"target"`
	AppliedAt time.Time       `json:"applied_at"`
	Identity  *Identity       `json:"identity,omitempty"`
	Secret    *SecretMetadata `json:"secret,omitempty"`
	Deleted   bool            `json:"deleted,omitempty"`
}
