// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package vault

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cafecito-games/boveda/server/internal/model"
)

const (
	planDefaultTTL        = 5 * time.Minute
	maxPlansPerCaller     = 64
	maxTotalPlans         = 4096
	planIDRandomBytes     = 24
	planHMACKeyBytes      = 32
	instanceIDRandomBytes = 16
)

type planState string

const (
	planStatePending       planState = "pending"
	planStateInProgress    planState = "in_progress"
	planStateCompleted     planState = "completed"
	planStateIndeterminate planState = "indeterminate"
)

type storageCommitError struct {
	err error
}

func (e *storageCommitError) Error() string {
	if e == nil || e.err == nil {
		return "storage commit failed"
	}
	return e.err.Error()
}

func (e *storageCommitError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.err
}

type storedPlan struct {
	planID             string
	instanceID         string
	actorID            string
	listener           model.ListenerKind
	effectiveScopeHash string
	operation          model.PlanOperation
	inputMAC           []byte
	stateRevision      string
	noOp               bool
	target             model.PlanTarget
	createdAt          time.Time
	expiresAt          time.Time
	state              planState
	receipt            *model.PlanApplyResponse
}

type preparedPlan struct {
	response      model.PlanResponse
	canonical     any
	stateRevision string
	auditProject  string
	auditEnv      string
	auditPath     string
	auditSecret   string
}

// CreatePlan validates, authorizes, and previews a supported sensitive mutation without
// modifying any domain records, credentials, versions, or storage objects.
func (v *Vault) CreatePlan(ctx context.Context, caller *Caller, request model.PlanRequest) (model.PlanResponse, error) {
	if err := ctx.Err(); err != nil {
		return model.PlanResponse{}, err
	}
	if err := validatePlanRequestEnvelope(request); err != nil {
		return model.PlanResponse{}, err
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	liveCaller, err := v.resolveLiveCallerLocked(caller)
	if err != nil {
		return model.PlanResponse{}, err
	}

	now := v.currentTime().UTC()
	v.pruneExpiredPlansLocked(now)

	prepared, err := v.preparePlanLocked(ctx, liveCaller, request, now, "plan.preview")
	if err != nil {
		return model.PlanResponse{}, err
	}

	response := prepared.response
	response.CreatedAt = now

	if response.Blocked {
		detail := fmt.Sprintf("operation=%s risk=%s escalation=%s blocked=true", response.Operation, response.Risk, response.PrivilegeEscalation)
		v.recordCallerAudit(ctx, liveCaller, "plan.preview", prepared.auditProject, prepared.auditEnv, prepared.auditPath, prepared.auditSecret, "blocked", "plan_blocked", detail)
		return response, nil
	}

	inputMAC, err := v.computePlanInputMAC(prepared.canonical)
	if err != nil {
		return model.PlanResponse{}, err
	}
	planID, err := generateHexID("pln_", planIDRandomBytes)
	if err != nil {
		return model.PlanResponse{}, err
	}

	expiresAt := now.Add(planDefaultTTL)
	response.PlanID = planID
	response.ExpiresAt = &expiresAt

	record := &storedPlan{
		planID:             planID,
		instanceID:         v.instanceID,
		actorID:            liveCaller.actorID(),
		listener:           liveCaller.Listener,
		effectiveScopeHash: v.computeEffectiveScopeHash(liveCaller),
		operation:          request.Operation,
		inputMAC:           inputMAC,
		stateRevision:      prepared.stateRevision,
		noOp:               response.NoOp,
		target:             response.Target,
		createdAt:          now,
		expiresAt:          expiresAt,
		state:              planStatePending,
	}
	v.storePlanLocked(record)

	detail := fmt.Sprintf(
		"operation=%s plan_id=%s risk=%s escalation=%s no_op=%t",
		response.Operation,
		planID,
		response.Risk,
		response.PrivilegeEscalation,
		response.NoOp,
	)
	v.recordCallerAudit(ctx, liveCaller, "plan.preview", prepared.auditProject, prepared.auditEnv, prepared.auditPath, prepared.auditSecret, "allowed", "", detail)
	return response, nil
}

// ApplyPlan verifies permissions, plan bindings, canonical request input, and current
// state revisions inside the mutation critical section, then commits the reviewed
// operation once (or returns the recorded completion receipt on identical authorized retries).
func (v *Vault) ApplyPlan(ctx context.Context, caller *Caller, planID string, request model.PlanRequest) (model.PlanApplyResponse, error) {
	if err := ctx.Err(); err != nil {
		return model.PlanApplyResponse{}, err
	}
	trimmedPlanID := strings.TrimSpace(planID)
	if trimmedPlanID == "" {
		return model.PlanApplyResponse{}, fmt.Errorf("%w: plan_id is required", model.ErrInvalidInput)
	}
	if err := validatePlanRequestEnvelope(request); err != nil {
		return model.PlanApplyResponse{}, err
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	liveCaller, err := v.resolveLiveCallerLocked(caller)
	if err != nil {
		return model.PlanApplyResponse{}, err
	}

	now := v.currentTime().UTC()
	v.pruneExpiredPlansLocked(now)

	// Re-validate request and re-authorize live caller inside the mutation critical section
	// BEFORE checking plan existence so unauthorized callers cannot probe plan IDs.
	canonicalInput, auditScope, err := v.authorizeAndCanonicalizePlanInputLocked(ctx, liveCaller, request, "plan.apply")
	if err != nil {
		return model.PlanApplyResponse{}, err
	}

	inputMAC, err := v.computePlanInputMAC(canonicalInput)
	if err != nil {
		return model.PlanApplyResponse{}, err
	}

	plan, exists := v.plans[trimmedPlanID]
	if !exists ||
		!now.Before(plan.expiresAt) ||
		plan.instanceID != v.instanceID ||
		plan.actorID != liveCaller.actorID() ||
		plan.listener != liveCaller.Listener ||
		plan.operation != request.Operation ||
		subtle.ConstantTimeCompare(plan.inputMAC, inputMAC) != 1 {
		v.recordCallerAudit(ctx, liveCaller, "plan.apply", auditScope.project, auditScope.env, auditScope.path, auditScope.secret, "conflict", "plan_conflict", fmt.Sprintf("operation=%s reason=plan_mismatch_or_expired", request.Operation))
		return model.PlanApplyResponse{}, fmt.Errorf("%w: plan is missing, expired, or does not match the caller, listener, or request; run a fresh preview", model.ErrPlanConflict)
	}

	if plan.state == planStateIndeterminate {
		v.recordCallerAudit(ctx, liveCaller, "plan.apply", auditScope.project, auditScope.env, auditScope.path, auditScope.secret, "indeterminate", "plan_indeterminate", fmt.Sprintf("operation=%s plan_id=%s", request.Operation, plan.planID))
		return model.PlanApplyResponse{}, fmt.Errorf("%w: plan commit outcome is indeterminate; reconcile current state before creating a new plan", model.ErrPlanIndeterminate)
	}

	currentScopeHash := v.computeEffectiveScopeHash(liveCaller)
	if plan.effectiveScopeHash != currentScopeHash {
		v.recordCallerAudit(ctx, liveCaller, "plan.apply", auditScope.project, auditScope.env, auditScope.path, auditScope.secret, "conflict", "plan_conflict", fmt.Sprintf("operation=%s plan_id=%s reason=scope_changed", request.Operation, plan.planID))
		return model.PlanApplyResponse{}, fmt.Errorf("%w: caller effective scope changed since plan preview; run a fresh preview", model.ErrPlanConflict)
	}

	if plan.state == planStateCompleted && plan.receipt != nil {
		receiptCopy := clonePlanApplyResponse(*plan.receipt)
		receiptCopy.Replayed = true
		detail := fmt.Sprintf("operation=%s plan_id=%s status=%s replayed=true", request.Operation, plan.planID, receiptCopy.Status)
		v.recordCallerAudit(ctx, liveCaller, "plan.apply", auditScope.project, auditScope.env, auditScope.path, auditScope.secret, "allowed", "", detail)
		return receiptCopy, nil
	}

	if plan.state != planStatePending {
		v.recordCallerAudit(ctx, liveCaller, "plan.apply", auditScope.project, auditScope.env, auditScope.path, auditScope.secret, "conflict", "plan_conflict", fmt.Sprintf("operation=%s plan_id=%s reason=invalid_state", request.Operation, plan.planID))
		return model.PlanApplyResponse{}, fmt.Errorf("%w: plan cannot be applied; run a fresh preview", model.ErrPlanConflict)
	}

	// Re-prepare against live state to verify current revisions and any descendant authorizations.
	prepared, err := v.preparePlanLocked(ctx, liveCaller, request, now, "plan.apply")
	if err != nil {
		if errors.Is(err, model.ErrForbidden) || errors.Is(err, model.ErrUnauthorized) {
			return model.PlanApplyResponse{}, err
		}
		v.recordCallerAudit(ctx, liveCaller, "plan.apply", auditScope.project, auditScope.env, auditScope.path, auditScope.secret, "conflict", "plan_conflict", fmt.Sprintf("operation=%s plan_id=%s reason=target_changed", request.Operation, plan.planID))
		return model.PlanApplyResponse{}, fmt.Errorf("%w: target state changed since plan preview; run a fresh preview", model.ErrPlanConflict)
	}
	if prepared.response.Blocked || prepared.stateRevision != plan.stateRevision {
		v.recordCallerAudit(ctx, liveCaller, "plan.apply", prepared.auditProject, prepared.auditEnv, prepared.auditPath, prepared.auditSecret, "conflict", "plan_conflict", fmt.Sprintf("operation=%s plan_id=%s reason=stale_revision", request.Operation, plan.planID))
		return model.PlanApplyResponse{}, fmt.Errorf("%w: target state changed since plan preview; run a fresh preview", model.ErrPlanConflict)
	}

	if plan.noOp {
		receipt := v.buildNoOpReceiptLocked(plan.planID, request, prepared.response.Target, now)
		receiptCopy := clonePlanApplyResponse(receipt)
		plan.state = planStateCompleted
		plan.receipt = &receiptCopy
		detail := fmt.Sprintf("operation=%s plan_id=%s status=no_op replayed=false", request.Operation, plan.planID)
		v.recordCallerAudit(ctx, liveCaller, "plan.apply", prepared.auditProject, prepared.auditEnv, prepared.auditPath, prepared.auditSecret, "allowed", "", detail)
		return receipt, nil
	}

	plan.state = planStateInProgress

	receipt, execErr := v.executePlannedOperationLocked(ctx, liveCaller, plan.planID, request, prepared.response.Target, now)
	if execErr != nil {
		var commitErr *storageCommitError
		if errors.As(execErr, &commitErr) {
			plan.state = planStateIndeterminate
			v.recordCallerAudit(ctx, liveCaller, "plan.apply", prepared.auditProject, prepared.auditEnv, prepared.auditPath, prepared.auditSecret, "indeterminate", "plan_indeterminate", fmt.Sprintf("operation=%s plan_id=%s", request.Operation, plan.planID))
			return model.PlanApplyResponse{}, fmt.Errorf("%w: plan commit outcome is indeterminate; reconcile current state before creating a new plan", model.ErrPlanIndeterminate)
		}
		plan.state = planStatePending
		return model.PlanApplyResponse{}, execErr
	}

	receiptCopy := clonePlanApplyResponse(receipt)
	plan.state = planStateCompleted
	plan.receipt = &receiptCopy
	detail := fmt.Sprintf("operation=%s plan_id=%s status=%s replayed=false", request.Operation, plan.planID, receipt.Status)
	v.recordCallerAudit(ctx, liveCaller, "plan.apply", prepared.auditProject, prepared.auditEnv, prepared.auditPath, prepared.auditSecret, "allowed", "", detail)
	return receipt, nil
}

func validatePlanRequestEnvelope(request model.PlanRequest) error {
	if !model.ValidPlanOperation(request.Operation) {
		return fmt.Errorf("%w: unsupported plan operation %q", model.ErrInvalidInput, request.Operation)
	}

	populated := 0
	if request.IdentityApply != nil {
		populated++
	}
	if request.SecretPut != nil {
		populated++
	}
	if request.SecretDelete != nil {
		populated++
	}
	if request.SecretRollback != nil {
		populated++
	}
	if request.ProjectDelete != nil {
		populated++
	}
	if request.EnvironmentDelete != nil {
		populated++
	}
	if request.FolderDelete != nil {
		populated++
	}
	if populated != 1 {
		return fmt.Errorf("%w: exactly one operation payload matching %q must be provided", model.ErrInvalidInput, request.Operation)
	}

	switch request.Operation {
	case model.PlanOperationIdentityApply:
		if request.IdentityApply == nil {
			return fmt.Errorf("%w: identity_apply payload is required for operation %q", model.ErrInvalidInput, request.Operation)
		}
	case model.PlanOperationSecretPut:
		if request.SecretPut == nil {
			return fmt.Errorf("%w: secret_put payload is required for operation %q", model.ErrInvalidInput, request.Operation)
		}
	case model.PlanOperationSecretDelete:
		if request.SecretDelete == nil {
			return fmt.Errorf("%w: secret_delete payload is required for operation %q", model.ErrInvalidInput, request.Operation)
		}
	case model.PlanOperationSecretRollback:
		if request.SecretRollback == nil {
			return fmt.Errorf("%w: secret_rollback payload is required for operation %q", model.ErrInvalidInput, request.Operation)
		}
	case model.PlanOperationProjectDelete:
		if request.ProjectDelete == nil {
			return fmt.Errorf("%w: project_delete payload is required for operation %q", model.ErrInvalidInput, request.Operation)
		}
	case model.PlanOperationEnvironmentDelete:
		if request.EnvironmentDelete == nil {
			return fmt.Errorf("%w: environment_delete payload is required for operation %q", model.ErrInvalidInput, request.Operation)
		}
	case model.PlanOperationFolderDelete:
		if request.FolderDelete == nil {
			return fmt.Errorf("%w: folder_delete payload is required for operation %q", model.ErrInvalidInput, request.Operation)
		}
	}
	return nil
}

func (v *Vault) resolveLiveCallerLocked(caller *Caller) (*Caller, error) {
	if caller == nil || caller.Identity == nil {
		return nil, fmt.Errorf("%w: authentication required", model.ErrUnauthorized)
	}

	if caller.Claims != nil {
		if _, isRevoked := v.revocations[caller.Claims.JTI]; isRevoked {
			return nil, fmt.Errorf("%w: token has been revoked", model.ErrUnauthorized)
		}
		storedIdentity, exists := v.identities[caller.Claims.Subject]
		if !exists || storedIdentity == nil {
			return nil, fmt.Errorf("%w: token identity no longer exists", model.ErrUnauthorized)
		}
		cloned := cloneIdentity(storedIdentity)
		if cloned.Disabled {
			return nil, fmt.Errorf("%w: identity is disabled", model.ErrUnauthorized)
		}
		if cloned.AgentAccess != "" {
			if err := validateRestrictedIdentityCandidate(&cloned); err != nil {
				return nil, fmt.Errorf("%w: identity has malformed agent_access restriction", model.ErrUnauthorized)
			}
		}
		if caller.Claims.TokenGeneration != cloned.TokenGeneration || caller.Claims.AgentAccess != cloned.AgentAccess {
			return nil, fmt.Errorf("%w: token was invalidated by identity revocation or restriction change", model.ErrUnauthorized)
		}
		if cloned.TokenGeneration == 0 && cloned.RevokedBefore != nil && caller.Claims.IssuedAt <= cloned.RevokedBefore.Unix() {
			return nil, fmt.Errorf("%w: token was issued before identity revocation", model.ErrUnauthorized)
		}
		if err := checkIdentityNetworkAccess(&cloned, caller.Listener, caller.SourceIP); err != nil {
			return nil, err
		}
		live := *caller
		live.Identity = &cloned
		return &live, nil
	}

	if storedIdentity, exists := v.identities[caller.Identity.ID]; exists && storedIdentity != nil {
		cloned := cloneIdentity(storedIdentity)
		if cloned.Disabled {
			return nil, fmt.Errorf("%w: identity is disabled", model.ErrUnauthorized)
		}
		if cloned.AgentAccess != "" {
			if err := validateRestrictedIdentityCandidate(&cloned); err != nil {
				return nil, fmt.Errorf("%w: identity has malformed agent_access restriction", model.ErrUnauthorized)
			}
		}
		if err := checkIdentityNetworkAccess(&cloned, caller.Listener, caller.SourceIP); err != nil {
			return nil, err
		}
		live := *caller
		live.Identity = &cloned
		return &live, nil
	}

	return caller, nil
}

type planAuditScope struct {
	project string
	env     string
	path    string
	secret  string
}

func (v *Vault) authorizeAndCanonicalizePlanInputLocked(
	ctx context.Context,
	caller *Caller,
	request model.PlanRequest,
	auditAction string,
) (any, planAuditScope, error) {
	switch request.Operation {
	case model.PlanOperationIdentityApply:
		if err := v.authorizeAdmin(ctx, caller, auditAction, "*", "*", "/"); err != nil {
			return nil, planAuditScope{}, err
		}
		canonical, err := v.canonicalizeIdentityApplyInput(*request.IdentityApply)
		if err != nil {
			return nil, planAuditScope{}, err
		}
		return canonical, planAuditScope{path: "/"}, nil

	case model.PlanOperationSecretPut:
		input := request.SecretPut
		projectSlug := strings.TrimSpace(input.Project)
		envSlug := strings.TrimSpace(input.Environment)
		name := strings.TrimSpace(input.Name)
		putReq := model.PutSecretRequest{
			Path:            input.Path,
			Value:           input.Value,
			Encoding:        input.Encoding,
			ContentType:     strings.TrimSpace(input.ContentType),
			Notes:           input.Notes,
			ExpectedVersion: input.ExpectedVersion,
			CreateFolders:   input.CreateFolders,
		}
		folderPath, rawBytes, err := validatePutSecretInput(projectSlug, envSlug, name, putReq)
		if err != nil {
			return nil, planAuditScope{}, err
		}
		secretPath := model.JoinSecretPath(folderPath, name)
		if err := v.authorizeOperation(ctx, caller, model.OperationSecretPut, auditAction, projectSlug, envSlug, secretPath, name); err != nil {
			return nil, planAuditScope{}, err
		}
		type canonicalSecretPut struct {
			Operation       model.PlanOperation `json:"operation"`
			Project         string              `json:"project"`
			Environment     string              `json:"environment"`
			Path            string              `json:"path"`
			Name            string              `json:"name"`
			RawValueBase64  string              `json:"raw_value_b64"`
			ContentType     string              `json:"content_type"`
			Notes           string              `json:"notes"`
			ExpectedVersion *int                `json:"expected_version,omitempty"`
			CreateFolders   bool                `json:"create_folders"`
		}
		canonical := canonicalSecretPut{
			Operation:       model.PlanOperationSecretPut,
			Project:         projectSlug,
			Environment:     envSlug,
			Path:            folderPath,
			Name:            name,
			RawValueBase64:  base64.StdEncoding.EncodeToString(rawBytes),
			ContentType:     putReq.ContentType,
			Notes:           putReq.Notes,
			ExpectedVersion: putReq.ExpectedVersion,
			CreateFolders:   putReq.CreateFolders,
		}
		return canonical, planAuditScope{project: projectSlug, env: envSlug, path: folderPath, secret: name}, nil

	case model.PlanOperationSecretDelete:
		input := request.SecretDelete
		projectSlug := strings.TrimSpace(input.Project)
		envSlug := strings.TrimSpace(input.Environment)
		name := strings.TrimSpace(input.Name)
		folderPath, err := validateSecretCoordinate(projectSlug, envSlug, input.Path, name)
		if err != nil {
			return nil, planAuditScope{}, err
		}
		secretPath := model.JoinSecretPath(folderPath, name)
		if err := v.authorizeOperation(ctx, caller, model.OperationSecretDelete, auditAction, projectSlug, envSlug, secretPath, name); err != nil {
			return nil, planAuditScope{}, err
		}
		canonical := struct {
			Operation   model.PlanOperation `json:"operation"`
			Project     string              `json:"project"`
			Environment string              `json:"environment"`
			Path        string              `json:"path"`
			Name        string              `json:"name"`
		}{
			Operation:   model.PlanOperationSecretDelete,
			Project:     projectSlug,
			Environment: envSlug,
			Path:        folderPath,
			Name:        name,
		}
		return canonical, planAuditScope{project: projectSlug, env: envSlug, path: folderPath, secret: name}, nil

	case model.PlanOperationSecretRollback:
		input := request.SecretRollback
		projectSlug := strings.TrimSpace(input.Project)
		envSlug := strings.TrimSpace(input.Environment)
		name := strings.TrimSpace(input.Name)
		rollbackReq := model.RollbackSecretRequest{
			Path:          input.Path,
			TargetVersion: input.TargetVersion,
			Notes:         strings.TrimSpace(input.Notes),
		}
		folderPath, err := validateRollbackSecretInput(projectSlug, envSlug, name, rollbackReq)
		if err != nil {
			return nil, planAuditScope{}, err
		}
		secretPath := model.JoinSecretPath(folderPath, name)
		if err := v.authorizeOperation(ctx, caller, model.OperationSecretRollback, auditAction, projectSlug, envSlug, secretPath, name); err != nil {
			return nil, planAuditScope{}, err
		}
		canonical := struct {
			Operation     model.PlanOperation `json:"operation"`
			Project       string              `json:"project"`
			Environment   string              `json:"environment"`
			Path          string              `json:"path"`
			Name          string              `json:"name"`
			TargetVersion int                 `json:"target_version"`
			Notes         string              `json:"notes"`
		}{
			Operation:     model.PlanOperationSecretRollback,
			Project:       projectSlug,
			Environment:   envSlug,
			Path:          folderPath,
			Name:          name,
			TargetVersion: rollbackReq.TargetVersion,
			Notes:         rollbackReq.Notes,
		}
		return canonical, planAuditScope{project: projectSlug, env: envSlug, path: folderPath, secret: name}, nil

	case model.PlanOperationProjectDelete:
		projectSlug := strings.TrimSpace(request.ProjectDelete.Project)
		if err := model.ValidateSlug(projectSlug); err != nil {
			return nil, planAuditScope{}, err
		}
		if err := v.authorizeAdmin(ctx, caller, auditAction, projectSlug, "*", "/"); err != nil {
			return nil, planAuditScope{}, err
		}
		canonical := struct {
			Operation model.PlanOperation `json:"operation"`
			Project   string              `json:"project"`
		}{
			Operation: model.PlanOperationProjectDelete,
			Project:   projectSlug,
		}
		return canonical, planAuditScope{project: projectSlug, path: "/"}, nil

	case model.PlanOperationEnvironmentDelete:
		projectSlug := strings.TrimSpace(request.EnvironmentDelete.Project)
		envSlug := strings.TrimSpace(request.EnvironmentDelete.Environment)
		if err := model.ValidateSlug(projectSlug); err != nil {
			return nil, planAuditScope{}, err
		}
		if err := model.ValidateSlug(envSlug); err != nil {
			return nil, planAuditScope{}, err
		}
		if err := v.authorizeAdmin(ctx, caller, auditAction, projectSlug, envSlug, "/"); err != nil {
			return nil, planAuditScope{}, err
		}
		canonical := struct {
			Operation   model.PlanOperation `json:"operation"`
			Project     string              `json:"project"`
			Environment string              `json:"environment"`
		}{
			Operation:   model.PlanOperationEnvironmentDelete,
			Project:     projectSlug,
			Environment: envSlug,
		}
		return canonical, planAuditScope{project: projectSlug, env: envSlug, path: "/"}, nil

	case model.PlanOperationFolderDelete:
		input := request.FolderDelete
		projectSlug := strings.TrimSpace(input.Project)
		envSlug := strings.TrimSpace(input.Environment)
		folderPath, err := validateDeleteFolderInput(projectSlug, envSlug, input.Path)
		if err != nil {
			return nil, planAuditScope{}, err
		}
		if err := v.authorizeOperation(ctx, caller, model.OperationFolderDelete, auditAction, projectSlug, envSlug, folderPath, ""); err != nil {
			return nil, planAuditScope{}, err
		}
		canonical := struct {
			Operation   model.PlanOperation `json:"operation"`
			Project     string              `json:"project"`
			Environment string              `json:"environment"`
			Path        string              `json:"path"`
			Recursive   bool                `json:"recursive"`
		}{
			Operation:   model.PlanOperationFolderDelete,
			Project:     projectSlug,
			Environment: envSlug,
			Path:        folderPath,
			Recursive:   input.Recursive,
		}
		return canonical, planAuditScope{project: projectSlug, env: envSlug, path: folderPath}, nil

	default:
		return nil, planAuditScope{}, fmt.Errorf("%w: unsupported plan operation %q", model.ErrInvalidInput, request.Operation)
	}
}

func (v *Vault) preparePlanLocked(
	ctx context.Context,
	caller *Caller,
	request model.PlanRequest,
	now time.Time,
	auditAction string,
) (preparedPlan, error) {
	canonicalInput, scope, err := v.authorizeAndCanonicalizePlanInputLocked(ctx, caller, request, auditAction)
	if err != nil {
		return preparedPlan{}, err
	}

	switch request.Operation {
	case model.PlanOperationIdentityApply:
		return v.prepareIdentityApplyPlanLocked(*request.IdentityApply, canonicalInput, now)
	case model.PlanOperationSecretPut:
		return v.prepareSecretPutPlanLocked(ctx, caller, *request.SecretPut, canonicalInput, scope, auditAction)
	case model.PlanOperationSecretDelete:
		return v.prepareSecretDeletePlanLocked(*request.SecretDelete, canonicalInput, scope)
	case model.PlanOperationSecretRollback:
		return v.prepareSecretRollbackPlanLocked(*request.SecretRollback, canonicalInput, scope)
	case model.PlanOperationProjectDelete:
		return v.prepareProjectDeletePlanLocked(*request.ProjectDelete, canonicalInput, scope)
	case model.PlanOperationEnvironmentDelete:
		return v.prepareEnvironmentDeletePlanLocked(*request.EnvironmentDelete, canonicalInput, scope)
	case model.PlanOperationFolderDelete:
		return v.prepareFolderDeletePlanLocked(ctx, caller, *request.FolderDelete, canonicalInput, scope, auditAction)
	default:
		return preparedPlan{}, fmt.Errorf("%w: unsupported plan operation %q", model.ErrInvalidInput, request.Operation)
	}
}

type canonicalIdentityApply struct {
	Operation       model.PlanOperation `json:"operation"`
	ID              string              `json:"id"`
	Name            string              `json:"name"`
	Description     string              `json:"description"`
	AuthType        model.AuthType      `json:"auth_type"`
	IsAdmin         bool                `json:"is_admin"`
	AgentAccess     *model.AgentAccess  `json:"agent_access,omitempty"`
	Disabled        *bool               `json:"disabled,omitempty"`
	NetworkScope    model.NetworkScope  `json:"network_scope"`
	AllowedCIDRs    []string            `json:"allowed_cidrs"`
	TokenTTLSeconds int                 `json:"token_ttl_seconds"`
	MaxTTLSeconds   int                 `json:"max_ttl_seconds"`
	Policies        []model.PolicyRule  `json:"policies"`
	OIDC            *model.OIDCConfig   `json:"oidc,omitempty"`
}

func (v *Vault) canonicalizeIdentityApplyInput(input model.PlanIdentityApplyInput) (canonicalIdentityApply, error) {
	name := strings.TrimSpace(input.Name)
	if name == "" {
		return canonicalIdentityApply{}, fmt.Errorf("%w: identity manifest requires 'name'", model.ErrInvalidInput)
	}
	id := strings.TrimSpace(input.ID)
	if id != "" {
		if err := model.ValidateSlug(id); err != nil {
			return canonicalIdentityApply{}, err
		}
	}

	authType := input.AuthType
	if authType == "" {
		switch {
		case input.OIDC != nil:
			authType = model.AuthTypeOIDC
		case input.IsAdmin:
			authType = model.AuthTypeAdmin
		default:
			authType = model.AuthTypeUniversal
		}
	}
	switch authType {
	case model.AuthTypeUniversal, model.AuthTypeOIDC, model.AuthTypeAdmin:
	default:
		return canonicalIdentityApply{}, fmt.Errorf("%w: unsupported auth_type %q (supported: universal, oidc, admin)", model.ErrInvalidInput, authType)
	}

	if input.TokenTTLSeconds < 0 || input.MaxTTLSeconds < 0 {
		return canonicalIdentityApply{}, fmt.Errorf("%w: token TTL values cannot be negative", model.ErrInvalidInput)
	}

	var agentAccessCopy *model.AgentAccess
	if input.AgentAccess != nil {
		trimmed := model.AgentAccess(strings.TrimSpace(string(*input.AgentAccess)))
		agentAccessCopy = &trimmed
	}
	var disabledCopy *bool
	if input.Disabled != nil {
		val := *input.Disabled
		disabledCopy = &val
	}

	var normalizedOIDC *model.OIDCConfig
	if input.OIDC != nil {
		if authType != model.AuthTypeOIDC {
			return canonicalIdentityApply{}, fmt.Errorf("%w: cannot set oidc config on %s identity", model.ErrInvalidInput, authType)
		}
		var err error
		normalizedOIDC, err = v.normalizeOIDCConfig(input.OIDC, v.config.Server.PublicURL)
		if err != nil {
			return canonicalIdentityApply{}, err
		}
	}

	allowedCIDRs := trimCIDRs(input.AllowedCIDRs)
	if allowedCIDRs == nil {
		allowedCIDRs = []string{}
	}
	policies := make([]model.PolicyRule, len(input.Policies))
	for index, rule := range input.Policies {
		policies[index] = clonePolicyRule(rule)
	}

	return canonicalIdentityApply{
		Operation:       model.PlanOperationIdentityApply,
		ID:              id,
		Name:            name,
		Description:     strings.TrimSpace(input.Description),
		AuthType:        authType,
		IsAdmin:         input.IsAdmin,
		AgentAccess:     agentAccessCopy,
		Disabled:        disabledCopy,
		NetworkScope:    input.NetworkScope,
		AllowedCIDRs:    allowedCIDRs,
		TokenTTLSeconds: input.TokenTTLSeconds,
		MaxTTLSeconds:   input.MaxTTLSeconds,
		Policies:        policies,
		OIDC:            normalizedOIDC,
	}, nil
}

func (v *Vault) resolveIdentityApplyTargetLocked(canonical canonicalIdentityApply) (*model.Identity, []string, error) {
	matchingNameIDs := make([]string, 0)
	for _, candidate := range v.identities {
		if candidate.Name == canonical.Name {
			matchingNameIDs = append(matchingNameIDs, candidate.ID)
		}
	}
	slices.Sort(matchingNameIDs)

	if canonical.ID != "" {
		return v.identities[canonical.ID], matchingNameIDs, nil
	}
	if len(matchingNameIDs) > 1 {
		return nil, nil, fmt.Errorf("%w: ambiguous identity name %q matches %d identities; specify 'id' explicitly", model.ErrInvalidInput, canonical.Name, len(matchingNameIDs))
	}
	if len(matchingNameIDs) == 1 {
		return v.identities[matchingNameIDs[0]], matchingNameIDs, nil
	}
	return nil, matchingNameIDs, nil
}

func buildCreateIdentityRequestFromCanonical(canonical canonicalIdentityApply) model.CreateIdentityRequest {
	agentAccess := model.AgentAccess("")
	if canonical.AgentAccess != nil {
		agentAccess = *canonical.AgentAccess
	}
	disabled := false
	if canonical.Disabled != nil {
		disabled = *canonical.Disabled
	}
	return model.CreateIdentityRequest{
		ID:              canonical.ID,
		Name:            canonical.Name,
		Description:     canonical.Description,
		AuthType:        canonical.AuthType,
		IsAdmin:         canonical.IsAdmin,
		AgentAccess:     agentAccess,
		Disabled:        disabled,
		NetworkScope:    canonical.NetworkScope,
		AllowedCIDRs:    append([]string(nil), canonical.AllowedCIDRs...),
		TokenTTLSeconds: canonical.TokenTTLSeconds,
		MaxTTLSeconds:   canonical.MaxTTLSeconds,
		Policies:        append([]model.PolicyRule(nil), canonical.Policies...),
		OIDC:            canonical.OIDC,
	}
}

func buildUpdateIdentityRequestFromCanonical(canonical canonicalIdentityApply) model.UpdateIdentityRequest {
	name := canonical.Name
	description := canonical.Description
	isAdmin := canonical.IsAdmin
	allowedCIDRs := append([]string(nil), canonical.AllowedCIDRs...)
	policies := append([]model.PolicyRule(nil), canonical.Policies...)

	request := model.UpdateIdentityRequest{
		Name:         &name,
		Description:  &description,
		IsAdmin:      &isAdmin,
		AgentAccess:  canonical.AgentAccess,
		Disabled:     canonical.Disabled,
		AllowedCIDRs: &allowedCIDRs,
		Policies:     &policies,
		OIDC:         canonical.OIDC,
	}
	if canonical.NetworkScope != "" {
		scope := canonical.NetworkScope
		request.NetworkScope = &scope
	}
	if canonical.TokenTTLSeconds > 0 {
		ttl := canonical.TokenTTLSeconds
		request.TokenTTLSeconds = &ttl
	}
	if canonical.MaxTTLSeconds > 0 {
		maxTTL := canonical.MaxTTLSeconds
		request.MaxTTLSeconds = &maxTTL
	}
	return request
}

func (v *Vault) prepareIdentityApplyPlanLocked(
	rawInput model.PlanIdentityApplyInput,
	canonicalAny any,
	now time.Time,
) (preparedPlan, error) {
	canonical, ok := canonicalAny.(canonicalIdentityApply)
	if !ok {
		return preparedPlan{}, fmt.Errorf("%w: invalid identity apply input", model.ErrInvalidInput)
	}

	existing, matchingNameIDs, err := v.resolveIdentityApplyTargetLocked(canonical)
	if err != nil {
		return preparedPlan{}, err
	}

	var desired *model.Identity
	var action string
	var target model.PlanTarget
	var changes []model.PlanChange

	if existing == nil {
		action = "create"
		createReq := buildCreateIdentityRequestFromCanonical(canonical)
		candidate, buildErr := v.buildCreateIdentityCandidate(createReq, now, false)
		if buildErr != nil {
			return preparedPlan{}, buildErr
		}
		if candidate.ID != "" {
			if _, idExists := v.identities[candidate.ID]; idExists {
				return preparedPlan{}, fmt.Errorf("%w: identity %q already exists; specify 'id' explicitly to update it", model.ErrAlreadyExists, candidate.ID)
			}
		}
		desired = candidate
		resourceName := desired.ID
		if resourceName == "" {
			resourceName = desired.Name
		}
		target = model.PlanTarget{
			IdentityID: desired.ID,
			Name:       desired.Name,
			Resource:   "identity/" + resourceName,
		}
		changes = diffIdentityChanges(nil, desired)
	} else {
		if rawInput.AuthType != "" && rawInput.AuthType != existing.AuthType {
			return preparedPlan{}, fmt.Errorf("%w: cannot change auth_type of identity %q from %q to %q", model.ErrInvalidInput, existing.ID, existing.AuthType, rawInput.AuthType)
		}
		updateReq := buildUpdateIdentityRequestFromCanonical(canonical)
		updated, _, buildErr := v.buildUpdateIdentityCandidate(existing, updateReq, now)
		if buildErr != nil {
			return preparedPlan{}, buildErr
		}
		desired = &updated
		target = model.PlanTarget{
			IdentityID: existing.ID,
			Name:       desired.Name,
			Resource:   "identity/" + existing.ID,
		}
		changes = diffIdentityChanges(existing, desired)
		if len(changes) == 0 {
			action = "no_op"
		} else {
			action = "update"
		}
	}

	noOp := existing != nil && len(changes) == 0
	escalation, escalationReasons, risk := v.evaluateIdentityEscalation(existing, desired, noOp)

	effects := []string{"access_change", "remote_write"}
	affected := model.PlanAffectedCounts{Identities: 1}
	requiresApproval := true
	if noOp {
		effects = []string{}
		affected = model.PlanAffectedCounts{}
		requiresApproval = false
	}

	desiredIDExists := desired.ID != "" && v.identities[desired.ID] != nil
	stateRevision := computeIdentityRevision(existing, canonical.ID, desired.ID, desiredIDExists, matchingNameIDs)
	return preparedPlan{
		response: model.PlanResponse{
			Operation:           model.PlanOperationIdentityApply,
			Action:              action,
			Target:              target,
			NoOp:                noOp,
			Changes:             changes,
			AffectedCounts:      affected,
			Risk:                risk,
			Effects:             effects,
			PrivilegeEscalation: escalation,
			EscalationReasons:   escalationReasons,
			RequiresApproval:    requiresApproval,
		},
		canonical:     canonical,
		stateRevision: stateRevision,
		auditPath:     "/",
	}, nil
}

func (v *Vault) prepareSecretPutPlanLocked(
	ctx context.Context,
	caller *Caller,
	input model.PlanSecretPutInput,
	canonical any,
	scope planAuditScope,
	auditAction string,
) (preparedPlan, error) {
	project, exists := v.projects[scope.project]
	if !exists {
		return preparedPlan{}, fmt.Errorf("%w: project %q", model.ErrNotFound, scope.project)
	}
	environment, envExists := project.Environments[scope.env]
	if !envExists {
		return preparedPlan{}, fmt.Errorf("%w: environment %q", model.ErrNotFound, scope.env)
	}

	target := model.PlanTarget{
		Project:     scope.project,
		Environment: scope.env,
		Path:        scope.path,
		Name:        scope.secret,
		Resource:    fmt.Sprintf("%s/%s%s", scope.project, scope.env, model.JoinSecretPath(scope.path, scope.secret)),
	}

	var missingFolders []string
	if !slices.Contains(environment.Folders, scope.path) {
		if !input.CreateFolders {
			return preparedPlan{
				response: model.PlanResponse{
					Operation:           model.PlanOperationSecretPut,
					Action:              "update",
					Target:              target,
					Blocked:             true,
					BlockedReasons:      []string{fmt.Sprintf("folder %q does not exist and create_folders is false", scope.path)},
					Changes:             []model.PlanChange{},
					AffectedCounts:      model.PlanAffectedCounts{},
					Risk:                model.PlanRiskMedium,
					Effects:             []string{"credential_access", "remote_write"},
					PrivilegeEscalation: model.PrivilegeEscalationFalse,
					RequiresApproval:    false,
				},
				canonical:    canonical,
				auditProject: scope.project,
				auditEnv:     scope.env,
				auditPath:    scope.path,
				auditSecret:  scope.secret,
			}, nil
		}
		if caller != nil && caller.Identity != nil && caller.Identity.AgentAccess != "" {
			if err := v.authorizeOperation(ctx, caller, model.OperationFolderCreate, auditAction, scope.project, scope.env, scope.path, ""); err != nil {
				return preparedPlan{}, err
			}
		}
		for _, ancestor := range model.AncestorFolders(scope.path) {
			if !slices.Contains(environment.Folders, ancestor) {
				missingFolders = append(missingFolders, ancestor)
			}
		}
		slices.Sort(missingFolders)
	}

	existing, secretExists := v.findSecretLocked(scope.project, scope.env, scope.path, scope.secret)
	currentVersion := 0
	if secretExists {
		currentVersion = existing.CurrentVersion
	}

	if input.ExpectedVersion != nil && *input.ExpectedVersion != currentVersion {
		return preparedPlan{
			response: model.PlanResponse{
				Operation:           model.PlanOperationSecretPut,
				Action:              "update",
				Target:              target,
				Blocked:             true,
				BlockedReasons:      []string{fmt.Sprintf("expected version %d does not match current version %d", *input.ExpectedVersion, currentVersion)},
				Changes:             []model.PlanChange{},
				AffectedCounts:      model.PlanAffectedCounts{},
				Risk:                model.PlanRiskMedium,
				Effects:             []string{"credential_access", "remote_write"},
				PrivilegeEscalation: model.PrivilegeEscalationFalse,
				RequiresApproval:    false,
			},
			canonical:    canonical,
			auditProject: scope.project,
			auditEnv:     scope.env,
			auditPath:    scope.path,
			auditSecret:  scope.secret,
		}, nil
	}

	changes := make([]model.PlanChange, 0, len(missingFolders)+4)
	for _, folder := range missingFolders {
		changes = append(changes, model.PlanChange{
			Field:  "folder",
			Action: "create",
			After:  folder,
		})
	}

	action := "create"
	nextVersion := currentVersion + 1
	trimmedContentType := strings.TrimSpace(input.ContentType)

	if secretExists {
		action = "update"
		changes = append(changes, model.PlanChange{
			Field:  "version",
			Action: "update",
			Before: fmt.Sprintf("v%d", currentVersion),
			After:  fmt.Sprintf("v%d", nextVersion),
		})
		changes = append(changes, model.PlanChange{
			Field:    "value",
			Action:   "update",
			Redacted: true,
			Detail:   "redacted",
		})
		if latest, ok := existing.LatestVersion(); ok {
			if latest.ContentType != trimmedContentType {
				changes = append(changes, model.PlanChange{
					Field:  "content_type",
					Action: "update",
					Before: latest.ContentType,
					After:  trimmedContentType,
				})
			}
			if latest.Notes != input.Notes {
				changes = append(changes, model.PlanChange{
					Field:  "notes",
					Action: "update",
					Before: latest.Notes,
					After:  input.Notes,
				})
			}
		}
	} else {
		changes = append(changes, model.PlanChange{
			Field:  "version",
			Action: "create",
			After:  "v1",
		})
		changes = append(changes, model.PlanChange{
			Field:    "value",
			Action:   "create",
			Redacted: true,
			Detail:   "redacted",
		})
		if trimmedContentType != "" {
			changes = append(changes, model.PlanChange{
				Field:  "content_type",
				Action: "create",
				After:  trimmedContentType,
			})
		}
		if input.Notes != "" {
			changes = append(changes, model.PlanChange{
				Field:  "notes",
				Action: "create",
				After:  input.Notes,
			})
		}
	}

	stateRevision := computeSecretPutRevision(project, environment, existing)
	return preparedPlan{
		response: model.PlanResponse{
			Operation: model.PlanOperationSecretPut,
			Action:    action,
			Target:    target,
			NoOp:      false,
			Changes:   changes,
			AffectedCounts: model.PlanAffectedCounts{
				Folders: len(missingFolders),
				Secrets: 1,
			},
			Risk:                model.PlanRiskMedium,
			Effects:             []string{"credential_access", "remote_write"},
			PrivilegeEscalation: model.PrivilegeEscalationFalse,
			RequiresApproval:    true,
		},
		canonical:     canonical,
		stateRevision: stateRevision,
		auditProject:  scope.project,
		auditEnv:      scope.env,
		auditPath:     scope.path,
		auditSecret:   scope.secret,
	}, nil
}

func (v *Vault) prepareSecretDeletePlanLocked(
	_ model.PlanSecretDeleteInput,
	canonical any,
	scope planAuditScope,
) (preparedPlan, error) {
	secretPath := model.JoinSecretPath(scope.path, scope.secret)
	existing, exists := v.findSecretLocked(scope.project, scope.env, scope.path, scope.secret)
	if !exists {
		return preparedPlan{}, fmt.Errorf("%w: secret %s", model.ErrNotFound, secretPath)
	}

	target := model.PlanTarget{
		Project:     scope.project,
		Environment: scope.env,
		Path:        scope.path,
		Name:        scope.secret,
		Resource:    fmt.Sprintf("%s/%s%s", scope.project, scope.env, secretPath),
	}

	changes := []model.PlanChange{
		{
			Field:  "secret",
			Action: "delete",
			Before: fmt.Sprintf("v%d", existing.CurrentVersion),
			Detail: fmt.Sprintf("deletes secret and %d stored version(s)", len(existing.Versions)),
		},
	}

	return preparedPlan{
		response: model.PlanResponse{
			Operation:           model.PlanOperationSecretDelete,
			Action:              "delete",
			Target:              target,
			NoOp:                false,
			Changes:             changes,
			AffectedCounts:      model.PlanAffectedCounts{Secrets: 1},
			Risk:                model.PlanRiskHigh,
			Effects:             []string{"destructive", "remote_write"},
			PrivilegeEscalation: model.PrivilegeEscalationFalse,
			RequiresApproval:    true,
		},
		canonical:     canonical,
		stateRevision: computeSecretRecordRevision(existing),
		auditProject:  scope.project,
		auditEnv:      scope.env,
		auditPath:     scope.path,
		auditSecret:   scope.secret,
	}, nil
}

func (v *Vault) prepareSecretRollbackPlanLocked(
	input model.PlanSecretRollbackInput,
	canonical any,
	scope planAuditScope,
) (preparedPlan, error) {
	secretPath := model.JoinSecretPath(scope.path, scope.secret)
	existing, exists := v.findSecretLocked(scope.project, scope.env, scope.path, scope.secret)
	if !exists {
		return preparedPlan{}, fmt.Errorf("%w: secret %s", model.ErrNotFound, secretPath)
	}

	var targetVersion model.SecretVersion
	found := false
	for _, version := range existing.Versions {
		if version.Version == input.TargetVersion {
			targetVersion = version
			found = true
			break
		}
	}
	if !found {
		return preparedPlan{}, fmt.Errorf("%w: secret %s version %d", model.ErrNotFound, secretPath, input.TargetVersion)
	}

	target := model.PlanTarget{
		Project:     scope.project,
		Environment: scope.env,
		Path:        scope.path,
		Name:        scope.secret,
		Resource:    fmt.Sprintf("%s/%s%s", scope.project, scope.env, secretPath),
	}

	trimmedNotes := strings.TrimSpace(input.Notes)
	noOp := targetVersion.Version == existing.CurrentVersion && trimmedNotes == ""

	if noOp {
		return preparedPlan{
			response: model.PlanResponse{
				Operation:           model.PlanOperationSecretRollback,
				Action:              "no_op",
				Target:              target,
				NoOp:                true,
				Changes:             []model.PlanChange{},
				AffectedCounts:      model.PlanAffectedCounts{},
				Risk:                model.PlanRiskLow,
				Effects:             []string{},
				PrivilegeEscalation: model.PrivilegeEscalationFalse,
				RequiresApproval:    false,
			},
			canonical:     canonical,
			stateRevision: computeSecretRecordRevision(existing),
			auditProject:  scope.project,
			auditEnv:      scope.env,
			auditPath:     scope.path,
			auditSecret:   scope.secret,
		}, nil
	}

	effectiveNotes := trimmedNotes
	if effectiveNotes == "" {
		effectiveNotes = fmt.Sprintf("rollback to version %d", targetVersion.Version)
	}

	changes := []model.PlanChange{
		{
			Field:  "version",
			Action: "rollback",
			Before: fmt.Sprintf("v%d", existing.CurrentVersion),
			After:  fmt.Sprintf("v%d", existing.CurrentVersion+1),
			Detail: fmt.Sprintf("restores historical version v%d", targetVersion.Version),
		},
		{
			Field:  "notes",
			Action: "update",
			After:  effectiveNotes,
		},
	}

	return preparedPlan{
		response: model.PlanResponse{
			Operation:           model.PlanOperationSecretRollback,
			Action:              "rollback",
			Target:              target,
			NoOp:                false,
			Changes:             changes,
			AffectedCounts:      model.PlanAffectedCounts{Secrets: 1},
			Risk:                model.PlanRiskMedium,
			Effects:             []string{"remote_write"},
			PrivilegeEscalation: model.PrivilegeEscalationFalse,
			RequiresApproval:    true,
		},
		canonical:     canonical,
		stateRevision: computeSecretRecordRevision(existing),
		auditProject:  scope.project,
		auditEnv:      scope.env,
		auditPath:     scope.path,
		auditSecret:   scope.secret,
	}, nil
}

func (v *Vault) prepareProjectDeletePlanLocked(
	_ model.PlanProjectDeleteInput,
	canonical any,
	scope planAuditScope,
) (preparedPlan, error) {
	project, exists := v.projects[scope.project]
	if !exists {
		return preparedPlan{}, fmt.Errorf("%w: project %q", model.ErrNotFound, scope.project)
	}

	envSlugs := make([]string, 0, len(project.Environments))
	for envSlug := range project.Environments {
		envSlugs = append(envSlugs, envSlug)
	}
	slices.Sort(envSlugs)

	folderCount := 0
	secretCount := 0
	changes := make([]model.PlanChange, 0, 1+len(envSlugs))
	changes = append(changes, model.PlanChange{
		Field:  "project",
		Action: "delete",
		Before: project.Slug,
		Detail: "permanently deletes project, environments, secrets, and project DEK",
	})
	for _, envSlug := range envSlugs {
		env := project.Environments[envSlug]
		envFolders := len(env.Folders)
		envSecrets := len(v.secrets[project.Slug][envSlug])
		folderCount += envFolders
		secretCount += envSecrets
		changes = append(changes, model.PlanChange{
			Field:  "environment",
			Action: "delete",
			Before: envSlug,
			Detail: fmt.Sprintf("%d folder(s), %d secret(s)", envFolders, envSecrets),
		})
	}

	target := model.PlanTarget{
		Project:  project.Slug,
		Resource: "project/" + project.Slug,
	}

	return preparedPlan{
		response: model.PlanResponse{
			Operation: model.PlanOperationProjectDelete,
			Action:    "delete",
			Target:    target,
			NoOp:      false,
			Changes:   changes,
			AffectedCounts: model.PlanAffectedCounts{
				Projects:     1,
				Environments: len(envSlugs),
				Folders:      folderCount,
				Secrets:      secretCount,
			},
			Risk:                model.PlanRiskHigh,
			Effects:             []string{"destructive", "remote_write"},
			PrivilegeEscalation: model.PrivilegeEscalationFalse,
			RequiresApproval:    true,
		},
		canonical:     canonical,
		stateRevision: v.computeProjectRevisionLocked(project),
		auditProject:  project.Slug,
		auditPath:     "/",
	}, nil
}

func (v *Vault) prepareEnvironmentDeletePlanLocked(
	_ model.PlanEnvironmentDeleteInput,
	canonical any,
	scope planAuditScope,
) (preparedPlan, error) {
	project, exists := v.projects[scope.project]
	if !exists {
		return preparedPlan{}, fmt.Errorf("%w: project %q", model.ErrNotFound, scope.project)
	}
	env, envExists := project.Environments[scope.env]
	if !envExists {
		return preparedPlan{}, fmt.Errorf("%w: environment %q in project %q", model.ErrNotFound, scope.env, scope.project)
	}

	secretCount := len(v.secrets[scope.project][scope.env])
	folderCount := len(env.Folders)

	changes := []model.PlanChange{
		{
			Field:  "environment",
			Action: "delete",
			Before: scope.env,
			Detail: fmt.Sprintf("permanently deletes environment (%d folder(s), %d secret(s))", folderCount, secretCount),
		},
	}

	target := model.PlanTarget{
		Project:     scope.project,
		Environment: scope.env,
		Resource:    fmt.Sprintf("%s/%s", scope.project, scope.env),
	}

	return preparedPlan{
		response: model.PlanResponse{
			Operation: model.PlanOperationEnvironmentDelete,
			Action:    "delete",
			Target:    target,
			NoOp:      false,
			Changes:   changes,
			AffectedCounts: model.PlanAffectedCounts{
				Environments: 1,
				Folders:      folderCount,
				Secrets:      secretCount,
			},
			Risk:                model.PlanRiskHigh,
			Effects:             []string{"destructive", "remote_write"},
			PrivilegeEscalation: model.PrivilegeEscalationFalse,
			RequiresApproval:    true,
		},
		canonical:     canonical,
		stateRevision: v.computeEnvironmentRevisionLocked(project, scope.env),
		auditProject:  scope.project,
		auditEnv:      scope.env,
		auditPath:     "/",
	}, nil
}

func (v *Vault) prepareFolderDeletePlanLocked(
	ctx context.Context,
	caller *Caller,
	input model.PlanFolderDeleteInput,
	canonical any,
	scope planAuditScope,
	auditAction string,
) (preparedPlan, error) {
	project, _, childFolders, affectedSecrets, err := v.collectFolderDeleteTargetsLocked(scope.project, scope.env, scope.path)
	if err != nil {
		return preparedPlan{}, err
	}

	target := model.PlanTarget{
		Project:     scope.project,
		Environment: scope.env,
		Path:        scope.path,
		Resource:    fmt.Sprintf("%s/%s%s", scope.project, scope.env, scope.path),
	}

	if !input.Recursive && (len(childFolders) > 0 || len(affectedSecrets) > 0) {
		// Show blocked precondition without leaking unauthorized child names or counts.
		return preparedPlan{
			response: model.PlanResponse{
				Operation:           model.PlanOperationFolderDelete,
				Action:              "delete",
				Target:              target,
				NoOp:                false,
				Blocked:             true,
				BlockedReasons:      []string{fmt.Sprintf("folder %q is not empty; pass --recursive to delete nested contents", scope.path)},
				Changes:             []model.PlanChange{},
				AffectedCounts:      model.PlanAffectedCounts{},
				Risk:                model.PlanRiskHigh,
				Effects:             []string{"destructive", "remote_write"},
				PrivilegeEscalation: model.PrivilegeEscalationFalse,
				RequiresApproval:    false,
			},
			canonical:    canonical,
			auditProject: scope.project,
			auditEnv:     scope.env,
			auditPath:    scope.path,
		}, nil
	}

	if input.Recursive {
		if err := v.authorizeFolderDescendantsLocked(ctx, caller, auditAction, scope.project, scope.env, scope.path, childFolders, affectedSecrets); err != nil {
			return preparedPlan{}, err
		}
	}

	changes := make([]model.PlanChange, 0, 1+len(childFolders)+len(affectedSecrets))
	changes = append(changes, model.PlanChange{
		Field:  "folder",
		Action: "delete",
		Before: scope.path,
	})
	if input.Recursive {
		for _, childFolder := range childFolders {
			changes = append(changes, model.PlanChange{
				Field:  "folder",
				Action: "delete",
				Before: childFolder,
			})
		}
		for _, record := range affectedSecrets {
			changes = append(changes, model.PlanChange{
				Field:  "secret",
				Action: "delete",
				Before: model.JoinSecretPath(record.Path, record.Name),
				Detail: fmt.Sprintf("v%d", record.CurrentVersion),
			})
		}
	}

	stateRevision := computeFolderDeleteRevision(project, scope.path, childFolders, affectedSecrets)
	affected := model.PlanAffectedCounts{
		Folders: 1,
	}
	if input.Recursive {
		affected.Folders += len(childFolders)
		affected.Secrets = len(affectedSecrets)
	}

	return preparedPlan{
		response: model.PlanResponse{
			Operation:           model.PlanOperationFolderDelete,
			Action:              "delete",
			Target:              target,
			NoOp:                false,
			Changes:             changes,
			AffectedCounts:      affected,
			Risk:                model.PlanRiskHigh,
			Effects:             []string{"destructive", "remote_write"},
			PrivilegeEscalation: model.PrivilegeEscalationFalse,
			RequiresApproval:    true,
		},
		canonical:     canonical,
		stateRevision: stateRevision,
		auditProject:  scope.project,
		auditEnv:      scope.env,
		auditPath:     scope.path,
	}, nil
}

func (v *Vault) buildNoOpReceiptLocked(planID string, request model.PlanRequest, target model.PlanTarget, now time.Time) model.PlanApplyResponse {
	receipt := model.PlanApplyResponse{
		PlanID:    planID,
		Operation: request.Operation,
		Action:    "no_op",
		Status:    model.PlanApplyStatusNoOp,
		Target:    target,
		AppliedAt: now,
	}
	switch request.Operation {
	case model.PlanOperationIdentityApply:
		if target.IdentityID != "" {
			if existing, ok := v.identities[target.IdentityID]; ok && existing != nil {
				sanitized := existing.Sanitized()
				receipt.Identity = &sanitized
			}
		}
	case model.PlanOperationSecretRollback:
		if record, ok := v.findSecretLocked(target.Project, target.Environment, target.Path, target.Name); ok {
			if latest, hasLatest := record.LatestVersion(); hasLatest {
				item := secretItemFromVersion(record, latest, false)
				meta := redactPlanReceiptSecretMetadata(item.SecretMetadata)
				receipt.Secret = &meta
			}
		}
	}
	return receipt
}

func redactPlanReceiptSecretMetadata(meta model.SecretMetadata) model.SecretMetadata {
	meta.SHA256 = ""
	return meta
}

func (v *Vault) executePlannedOperationLocked(
	ctx context.Context,
	caller *Caller,
	planID string,
	request model.PlanRequest,
	target model.PlanTarget,
	now time.Time,
) (model.PlanApplyResponse, error) {
	switch request.Operation {
	case model.PlanOperationIdentityApply:
		canonical, err := v.canonicalizeIdentityApplyInput(*request.IdentityApply)
		if err != nil {
			return model.PlanApplyResponse{}, err
		}
		existing, _, err := v.resolveIdentityApplyTargetLocked(canonical)
		if err != nil {
			return model.PlanApplyResponse{}, err
		}
		if existing == nil {
			createReq := buildCreateIdentityRequestFromCanonical(canonical)
			candidate, buildErr := v.buildCreateIdentityCandidate(createReq, now, true)
			if buildErr != nil {
				return model.PlanApplyResponse{}, buildErr
			}
			created, commitErr := v.commitCreateIdentityLocked(ctx, caller, candidate)
			if commitErr != nil {
				return model.PlanApplyResponse{}, commitErr
			}
			resolvedTarget := target
			resolvedTarget.IdentityID = created.ID
			resolvedTarget.Resource = "identity/" + created.ID
			return model.PlanApplyResponse{
				PlanID:    planID,
				Operation: request.Operation,
				Action:    "created",
				Status:    model.PlanApplyStatusApplied,
				Target:    resolvedTarget,
				AppliedAt: now,
				Identity:  &created,
			}, nil
		}
		updateReq := buildUpdateIdentityRequestFromCanonical(canonical)
		updatedCandidate, tokensRevoked, buildErr := v.buildUpdateIdentityCandidate(existing, updateReq, now)
		if buildErr != nil {
			return model.PlanApplyResponse{}, buildErr
		}
		updated, commitErr := v.commitUpdateIdentityLocked(ctx, caller, existing.ID, updatedCandidate, tokensRevoked)
		if commitErr != nil {
			return model.PlanApplyResponse{}, commitErr
		}
		return model.PlanApplyResponse{
			PlanID:    planID,
			Operation: request.Operation,
			Action:    "updated",
			Status:    model.PlanApplyStatusApplied,
			Target:    target,
			AppliedAt: now,
			Identity:  &updated,
		}, nil

	case model.PlanOperationSecretPut:
		input := request.SecretPut
		projectSlug := strings.TrimSpace(input.Project)
		envSlug := strings.TrimSpace(input.Environment)
		name := strings.TrimSpace(input.Name)
		putReq := model.PutSecretRequest{
			Path:            input.Path,
			Value:           input.Value,
			Encoding:        input.Encoding,
			ContentType:     strings.TrimSpace(input.ContentType),
			Notes:           input.Notes,
			ExpectedVersion: input.ExpectedVersion,
			CreateFolders:   input.CreateFolders,
		}
		folderPath, rawBytes, err := validatePutSecretInput(projectSlug, envSlug, name, putReq)
		if err != nil {
			return model.PlanApplyResponse{}, err
		}
		_, existedBefore := v.findSecretLocked(projectSlug, envSlug, folderPath, name)
		item, err := v.executePutSecretLocked(ctx, caller, projectSlug, envSlug, folderPath, name, rawBytes, putReq)
		if err != nil {
			return model.PlanApplyResponse{}, err
		}
		action := "created"
		if existedBefore {
			action = "updated"
		}
		meta := redactPlanReceiptSecretMetadata(item.SecretMetadata)
		return model.PlanApplyResponse{
			PlanID:    planID,
			Operation: request.Operation,
			Action:    action,
			Status:    model.PlanApplyStatusApplied,
			Target:    target,
			AppliedAt: now,
			Secret:    &meta,
		}, nil

	case model.PlanOperationSecretDelete:
		input := request.SecretDelete
		projectSlug := strings.TrimSpace(input.Project)
		envSlug := strings.TrimSpace(input.Environment)
		name := strings.TrimSpace(input.Name)
		folderPath, err := validateSecretCoordinate(projectSlug, envSlug, input.Path, name)
		if err != nil {
			return model.PlanApplyResponse{}, err
		}
		if err := v.executeDeleteSecretLocked(ctx, caller, projectSlug, envSlug, folderPath, name); err != nil {
			return model.PlanApplyResponse{}, err
		}
		return model.PlanApplyResponse{
			PlanID:    planID,
			Operation: request.Operation,
			Action:    "deleted",
			Status:    model.PlanApplyStatusApplied,
			Target:    target,
			AppliedAt: now,
			Deleted:   true,
		}, nil

	case model.PlanOperationSecretRollback:
		input := request.SecretRollback
		projectSlug := strings.TrimSpace(input.Project)
		envSlug := strings.TrimSpace(input.Environment)
		name := strings.TrimSpace(input.Name)
		rollbackReq := model.RollbackSecretRequest{
			Path:          input.Path,
			TargetVersion: input.TargetVersion,
			Notes:         strings.TrimSpace(input.Notes),
		}
		folderPath, err := validateRollbackSecretInput(projectSlug, envSlug, name, rollbackReq)
		if err != nil {
			return model.PlanApplyResponse{}, err
		}
		item, err := v.executeRollbackSecretLocked(ctx, caller, projectSlug, envSlug, folderPath, name, rollbackReq)
		if err != nil {
			return model.PlanApplyResponse{}, err
		}
		meta := redactPlanReceiptSecretMetadata(item.SecretMetadata)
		return model.PlanApplyResponse{
			PlanID:    planID,
			Operation: request.Operation,
			Action:    "rolled_back",
			Status:    model.PlanApplyStatusApplied,
			Target:    target,
			AppliedAt: now,
			Secret:    &meta,
		}, nil

	case model.PlanOperationProjectDelete:
		projectSlug := strings.TrimSpace(request.ProjectDelete.Project)
		if err := v.executeDeleteProjectLocked(ctx, caller, projectSlug); err != nil {
			return model.PlanApplyResponse{}, err
		}
		return model.PlanApplyResponse{
			PlanID:    planID,
			Operation: request.Operation,
			Action:    "deleted",
			Status:    model.PlanApplyStatusApplied,
			Target:    target,
			AppliedAt: now,
			Deleted:   true,
		}, nil

	case model.PlanOperationEnvironmentDelete:
		projectSlug := strings.TrimSpace(request.EnvironmentDelete.Project)
		envSlug := strings.TrimSpace(request.EnvironmentDelete.Environment)
		if err := v.executeDeleteEnvironmentLocked(ctx, caller, projectSlug, envSlug); err != nil {
			return model.PlanApplyResponse{}, err
		}
		return model.PlanApplyResponse{
			PlanID:    planID,
			Operation: request.Operation,
			Action:    "deleted",
			Status:    model.PlanApplyStatusApplied,
			Target:    target,
			AppliedAt: now,
			Deleted:   true,
		}, nil

	case model.PlanOperationFolderDelete:
		input := request.FolderDelete
		projectSlug := strings.TrimSpace(input.Project)
		envSlug := strings.TrimSpace(input.Environment)
		folderPath, err := validateDeleteFolderInput(projectSlug, envSlug, input.Path)
		if err != nil {
			return model.PlanApplyResponse{}, err
		}
		if err := v.executeDeleteFolderLocked(ctx, caller, projectSlug, envSlug, folderPath, input.Recursive); err != nil {
			return model.PlanApplyResponse{}, err
		}
		return model.PlanApplyResponse{
			PlanID:    planID,
			Operation: request.Operation,
			Action:    "deleted",
			Status:    model.PlanApplyStatusApplied,
			Target:    target,
			AppliedAt: now,
			Deleted:   true,
		}, nil

	default:
		return model.PlanApplyResponse{}, fmt.Errorf("%w: unsupported plan operation %q", model.ErrInvalidInput, request.Operation)
	}
}

func (v *Vault) computePlanInputMAC(canonicalInput any) ([]byte, error) {
	encoded, err := json.Marshal(canonicalInput)
	if err != nil {
		return nil, fmt.Errorf("encode canonical plan input: %w", err)
	}
	mac := hmac.New(sha256.New, v.planHMACKey)
	_, _ = mac.Write(encoded)
	return mac.Sum(nil), nil
}

func (v *Vault) computeEffectiveScopeHash(caller *Caller) string {
	identity := caller.Identity
	cidrs := append([]string(nil), identity.AllowedCIDRs...)
	slices.Sort(cidrs)

	var revokedUnix int64
	if identity.RevokedBefore != nil {
		revokedUnix = identity.RevokedBefore.UTC().UnixNano()
	}

	payload := struct {
		ActorID              string             `json:"actor_id"`
		AuthMethod           string             `json:"auth_method"`
		Listener             model.ListenerKind `json:"listener"`
		AllowAdminOnWorkload bool               `json:"allow_admin_on_workload"`
		IsAdmin              bool               `json:"is_admin"`
		AgentAccess          model.AgentAccess  `json:"agent_access"`
		Disabled             bool               `json:"disabled"`
		NetworkScope         model.NetworkScope `json:"network_scope"`
		AllowedCIDRs         []string           `json:"allowed_cidrs"`
		TokenGeneration      uint64             `json:"token_generation"`
		RevokedBeforeUnix    int64              `json:"revoked_before_unix"`
		Policies             []model.PolicyRule `json:"policies"`
	}{
		ActorID:              caller.actorID(),
		AuthMethod:           caller.AuthMethod,
		Listener:             caller.Listener,
		AllowAdminOnWorkload: v.config.Server.AllowAdminOnWorkload,
		IsAdmin:              identity.IsAdmin,
		AgentAccess:          identity.AgentAccess,
		Disabled:             identity.Disabled,
		NetworkScope:         identity.NetworkScope,
		AllowedCIDRs:         cidrs,
		TokenGeneration:      identity.TokenGeneration,
		RevokedBeforeUnix:    revokedUnix,
		Policies:             identity.Policies,
	}
	encoded, _ := json.Marshal(payload)
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

func (v *Vault) pruneExpiredPlansLocked(now time.Time) {
	for id, record := range v.plans {
		if !now.Before(record.expiresAt) {
			delete(v.plans, id)
		}
	}
}

func (v *Vault) storePlanLocked(record *storedPlan) {
	if v.plans == nil {
		v.plans = make(map[string]*storedPlan)
	}

	// Enforce bounded per-caller limit by evicting oldest records for this actor.
	var callerPlans []*storedPlan
	for _, existing := range v.plans {
		if existing.actorID == record.actorID {
			callerPlans = append(callerPlans, existing)
		}
	}
	if len(callerPlans) >= maxPlansPerCaller {
		slices.SortFunc(callerPlans, comparePlansOldestFirst)
		toEvict := len(callerPlans) - maxPlansPerCaller + 1
		for index := range toEvict {
			delete(v.plans, callerPlans[index].planID)
		}
	}

	// Enforce bounded global limit by evicting oldest records overall.
	if len(v.plans) >= maxTotalPlans {
		allPlans := make([]*storedPlan, 0, len(v.plans))
		for _, existing := range v.plans {
			allPlans = append(allPlans, existing)
		}
		slices.SortFunc(allPlans, comparePlansOldestFirst)
		toEvict := len(allPlans) - maxTotalPlans + 1
		for index := range toEvict {
			delete(v.plans, allPlans[index].planID)
		}
	}

	v.plans[record.planID] = record
}

func comparePlansOldestFirst(left, right *storedPlan) int {
	if timeCmp := left.createdAt.Compare(right.createdAt); timeCmp != 0 {
		return timeCmp
	}
	return cmp.Compare(left.planID, right.planID)
}

func diffIdentityChanges(existing, desired *model.Identity) []model.PlanChange {
	changes := make([]model.PlanChange, 0)
	if existing == nil {
		changes = append(changes, model.PlanChange{Field: "name", Action: "create", After: desired.Name})
		changes = append(changes, model.PlanChange{Field: "auth_type", Action: "create", After: string(desired.AuthType)})
		if desired.Description != "" {
			changes = append(changes, model.PlanChange{Field: "description", Action: "create", After: desired.Description})
		}
		changes = append(changes, model.PlanChange{Field: "is_admin", Action: "create", After: strconv.FormatBool(desired.IsAdmin)})
		if desired.AgentAccess != "" {
			changes = append(changes, model.PlanChange{Field: "agent_access", Action: "create", After: string(desired.AgentAccess)})
		}
		if desired.Disabled {
			changes = append(changes, model.PlanChange{Field: "disabled", Action: "create", After: "true"})
		}
		changes = append(changes, model.PlanChange{Field: "network_scope", Action: "create", After: string(desired.NetworkScope)})
		if len(desired.AllowedCIDRs) > 0 {
			changes = append(changes, model.PlanChange{Field: "allowed_cidrs", Action: "create", After: strings.Join(desired.AllowedCIDRs, ",")})
		}
		if desired.TokenTTLSeconds > 0 {
			changes = append(changes, model.PlanChange{Field: "token_ttl_seconds", Action: "create", After: strconv.Itoa(desired.TokenTTLSeconds)})
		}
		if desired.MaxTTLSeconds > 0 {
			changes = append(changes, model.PlanChange{Field: "max_ttl_seconds", Action: "create", After: strconv.Itoa(desired.MaxTTLSeconds)})
		}
		if len(desired.Policies) > 0 {
			changes = append(changes, model.PlanChange{Field: "policies", Action: "create", After: fmt.Sprintf("%d rule(s)", len(desired.Policies))})
		}
		if desired.OIDC != nil {
			changes = append(changes, model.PlanChange{Field: "oidc", Action: "create", After: summarizeOIDC(desired.OIDC)})
		}
		return changes
	}

	if existing.Name != desired.Name {
		changes = append(changes, model.PlanChange{Field: "name", Action: "update", Before: existing.Name, After: desired.Name})
	}
	if existing.Description != desired.Description {
		changes = append(changes, model.PlanChange{Field: "description", Action: "update", Before: existing.Description, After: desired.Description})
	}
	if existing.IsAdmin != desired.IsAdmin {
		changes = append(changes, model.PlanChange{Field: "is_admin", Action: "update", Before: strconv.FormatBool(existing.IsAdmin), After: strconv.FormatBool(desired.IsAdmin)})
	}
	if existing.AgentAccess != desired.AgentAccess {
		changes = append(changes, model.PlanChange{Field: "agent_access", Action: "update", Before: string(existing.AgentAccess), After: string(desired.AgentAccess)})
	}
	if existing.Disabled != desired.Disabled {
		changes = append(changes, model.PlanChange{Field: "disabled", Action: "update", Before: strconv.FormatBool(existing.Disabled), After: strconv.FormatBool(desired.Disabled)})
	}
	if existing.NetworkScope != desired.NetworkScope {
		changes = append(changes, model.PlanChange{Field: "network_scope", Action: "update", Before: string(existing.NetworkScope), After: string(desired.NetworkScope)})
	}
	if !slices.Equal(existing.AllowedCIDRs, desired.AllowedCIDRs) {
		changes = append(changes, model.PlanChange{Field: "allowed_cidrs", Action: "update", Before: strings.Join(existing.AllowedCIDRs, ","), After: strings.Join(desired.AllowedCIDRs, ",")})
	}
	if existing.TokenTTLSeconds != desired.TokenTTLSeconds {
		changes = append(changes, model.PlanChange{Field: "token_ttl_seconds", Action: "update", Before: strconv.Itoa(existing.TokenTTLSeconds), After: strconv.Itoa(desired.TokenTTLSeconds)})
	}
	if existing.MaxTTLSeconds != desired.MaxTTLSeconds {
		changes = append(changes, model.PlanChange{Field: "max_ttl_seconds", Action: "update", Before: strconv.Itoa(existing.MaxTTLSeconds), After: strconv.Itoa(desired.MaxTTLSeconds)})
	}
	if !policyRulesEqual(existing.Policies, desired.Policies) {
		changes = append(changes, model.PlanChange{
			Field:  "policies",
			Action: "update",
			Before: fmt.Sprintf("%d rule(s)", len(existing.Policies)),
			After:  fmt.Sprintf("%d rule(s)", len(desired.Policies)),
		})
	}
	if !oidcConfigEqual(existing.OIDC, desired.OIDC) {
		changes = append(changes, model.PlanChange{
			Field:  "oidc",
			Action: "update",
			Before: summarizeOIDC(existing.OIDC),
			After:  summarizeOIDC(desired.OIDC),
		})
	}
	return changes
}

func summarizeOIDC(cfg *model.OIDCConfig) string {
	if cfg == nil {
		return ""
	}
	parts := []string{"issuer=" + cfg.Issuer, "audience=" + cfg.Audience}
	if cfg.Subject != "" {
		parts = append(parts, "subject="+cfg.Subject)
	}
	if len(cfg.Claims) > 0 {
		keys := make([]string, 0, len(cfg.Claims))
		for key := range cfg.Claims {
			keys = append(keys, key)
		}
		slices.Sort(keys)
		parts = append(parts, "claims="+strings.Join(keys, ","))
	}
	return strings.Join(parts, " ")
}

func (v *Vault) evaluateIdentityEscalation(existing, desired *model.Identity, noOp bool) (model.PrivilegeEscalation, []string, model.PlanRisk) {
	if noOp {
		return model.PrivilegeEscalationFalse, nil, model.PlanRiskLow
	}

	var reasons []string
	escalated := false
	unknown := false

	if existing == nil {
		if desired.IsAdmin || desired.AuthType == model.AuthTypeAdmin {
			escalated = true
			reasons = append(reasons, "grants admin privileges")
		}
		if desired.NetworkScope == model.NetworkScopeAny {
			escalated = true
			reasons = append(reasons, "grants public network_scope=any")
		}
		for _, rule := range desired.Policies {
			if rule.Effect == model.PolicyEffectAllow {
				escalated = true
				reasons = append(reasons, "grants new policy allow rules")
				break
			}
		}
		slices.Sort(reasons)
		if escalated {
			return model.PrivilegeEscalationTrue, reasons, model.PlanRiskHigh
		}
		return model.PrivilegeEscalationFalse, nil, model.PlanRiskMedium
	}

	if !existing.IsAdmin && desired.IsAdmin {
		escalated = true
		reasons = append(reasons, "grants admin privileges")
	}
	if existing.Disabled && !desired.Disabled {
		escalated = true
		reasons = append(reasons, "re-enables disabled identity")
	}
	if existing.NetworkScope != model.NetworkScopeAny && desired.NetworkScope == model.NetworkScopeAny {
		escalated = true
		reasons = append(reasons, "broadens network_scope from private_only to any")
	}

	existingTokenTTL := effectiveTTLSeconds(existing.TokenTTLSeconds, v.config.Auth.DefaultTokenTTL)
	desiredTokenTTL := effectiveTTLSeconds(desired.TokenTTLSeconds, v.config.Auth.DefaultTokenTTL)
	if desiredTokenTTL > existingTokenTTL {
		escalated = true
		reasons = append(reasons, fmt.Sprintf("increases token_ttl_seconds from %d to %d", existingTokenTTL, desiredTokenTTL))
	}

	existingMaxTTL := effectiveTTLSeconds(existing.MaxTTLSeconds, v.config.Auth.DefaultMaxTTL)
	desiredMaxTTL := effectiveTTLSeconds(desired.MaxTTLSeconds, v.config.Auth.DefaultMaxTTL)
	if desiredMaxTTL > existingMaxTTL {
		escalated = true
		reasons = append(reasons, fmt.Sprintf("increases max_ttl_seconds from %d to %d", existingMaxTTL, desiredMaxTTL))
	}

	if cidrsBroadened(existing.AllowedCIDRs, desired.AllowedCIDRs) {
		escalated = true
		reasons = append(reasons, "broadens allowed_cidrs network restrictions")
	}

	if !policyRulesEqual(existing.Policies, desired.Policies) {
		switch comparePolicyRuleSets(existing.Policies, desired.Policies) {
		case policyComparisonBroadened:
			escalated = true
			reasons = append(reasons, "broadens policy access rules")
		case policyComparisonIncomparable:
			unknown = true
			reasons = append(reasons, "incomparable policy rule changes; manual review required")
		}
	}

	if !oidcConfigEqual(existing.OIDC, desired.OIDC) {
		switch compareOIDCConfigs(existing.OIDC, desired.OIDC) {
		case policyComparisonBroadened:
			escalated = true
			reasons = append(reasons, "broadens OIDC trust constraints")
		case policyComparisonIncomparable:
			unknown = true
			reasons = append(reasons, "incomparable OIDC trust configuration changes; manual review required")
		}
	}

	slices.Sort(reasons)
	if escalated {
		return model.PrivilegeEscalationTrue, reasons, model.PlanRiskHigh
	}
	if unknown {
		return model.PrivilegeEscalationUnknown, reasons, model.PlanRiskHigh
	}
	return model.PrivilegeEscalationFalse, nil, model.PlanRiskMedium
}

func effectiveTTLSeconds(configuredSeconds int, defaultDuration time.Duration) int {
	if configuredSeconds > 0 {
		return configuredSeconds
	}
	return int(defaultDuration.Seconds())
}

func cidrsBroadened(existing, desired []string) bool {
	if len(existing) == 0 {
		// Previously unrestricted; adding CIDRs can only narrow or keep equal.
		return false
	}
	if len(desired) == 0 {
		// Removing all CIDR restrictions broadens access.
		return true
	}
	existingPrefixes := parseCIDRPrefixes(existing)
	desiredPrefixes := parseCIDRPrefixes(desired)
	for _, candidate := range desiredPrefixes {
		covered := false
		for _, parent := range existingPrefixes {
			if prefixCovers(parent, candidate) {
				covered = true
				break
			}
		}
		if !covered {
			return true
		}
	}
	return false
}

func parseCIDRPrefixes(entries []string) []netip.Prefix {
	prefixes := make([]netip.Prefix, 0, len(entries))
	for _, entry := range entries {
		trimmed := strings.TrimSpace(entry)
		if prefix, err := netip.ParsePrefix(trimmed); err == nil {
			prefixes = append(prefixes, prefix.Masked())
			continue
		}
		if addr, err := netip.ParseAddr(trimmed); err == nil {
			unmapped := addr.Unmap()
			prefixes = append(prefixes, netip.PrefixFrom(unmapped, unmapped.BitLen()))
		}
	}
	return prefixes
}

func prefixCovers(parent, child netip.Prefix) bool {
	parent = parent.Masked()
	child = child.Masked()
	if parent.Addr().BitLen() != child.Addr().BitLen() {
		return false
	}
	return parent.Bits() <= child.Bits() && parent.Contains(child.Addr())
}

type policyComparison int

const (
	policyComparisonNarrowedOrEqual policyComparison = iota
	policyComparisonBroadened
	policyComparisonIncomparable
)

func comparePolicyRuleSets(existing, desired []model.PolicyRule) policyComparison {
	existingAllows, existingDenies := splitRulesByEffect(existing)
	desiredAllows, desiredDenies := splitRulesByEffect(desired)

	// Pure narrowing: every existing deny rule is preserved verbatim, and every
	// desired allow rule is covered by an existing allow rule (either identical or
	// provably narrower on every dimension).
	allExistingDeniesPreserved := true
	for _, existingDeny := range existingDenies {
		if !containsEqualRule(desiredDenies, existingDeny) {
			allExistingDeniesPreserved = false
			break
		}
	}
	allDesiredAllowsCovered := true
	for _, desiredAllow := range desiredAllows {
		if !anyRuleCovers(existingAllows, desiredAllow) {
			allDesiredAllowsCovered = false
			break
		}
	}
	if allExistingDeniesPreserved && allDesiredAllowsCovered {
		return policyComparisonNarrowedOrEqual
	}

	// Clear broadening: no new deny rules added and every existing allow rule is
	// covered by a desired allow rule, while either a deny rule was removed or
	// allow coverage expanded.
	noNewDenies := true
	for _, desiredDeny := range desiredDenies {
		if !containsEqualRule(existingDenies, desiredDeny) {
			noNewDenies = false
			break
		}
	}
	allExistingAllowsPreserved := true
	for _, existingAllow := range existingAllows {
		if !anyRuleCovers(desiredAllows, existingAllow) {
			allExistingAllowsPreserved = false
			break
		}
	}
	if noNewDenies && allExistingAllowsPreserved {
		return policyComparisonBroadened
	}

	return policyComparisonIncomparable
}

func splitRulesByEffect(rules []model.PolicyRule) (allows, denies []model.PolicyRule) {
	for _, rule := range rules {
		if rule.Effect == model.PolicyEffectDeny {
			denies = append(denies, rule)
		} else {
			allows = append(allows, rule)
		}
	}
	return allows, denies
}

func containsEqualRule(rules []model.PolicyRule, target model.PolicyRule) bool {
	for _, rule := range rules {
		if policyRulesEqual([]model.PolicyRule{rule}, []model.PolicyRule{target}) {
			return true
		}
	}
	return false
}

func anyRuleCovers(supersetCandidates []model.PolicyRule, target model.PolicyRule) bool {
	for _, candidate := range supersetCandidates {
		if ruleCovers(candidate, target) {
			return true
		}
	}
	return false
}

func ruleCovers(parent, child model.PolicyRule) bool {
	if parent.Effect != child.Effect {
		return false
	}
	return stringSetCovers(parent.Projects, child.Projects) &&
		stringSetCovers(parent.Environments, child.Environments) &&
		pathSetCovers(parent.Paths, child.Paths) &&
		actionSetCovers(parent.Actions, child.Actions)
}

func stringSetCovers(parent, child []string) bool {
	if slices.Contains(parent, "*") {
		return true
	}
	for _, entry := range child {
		if !slices.Contains(parent, entry) {
			return false
		}
	}
	return true
}

func pathSetCovers(parent, child []string) bool {
	if slices.Contains(parent, "/**") || slices.Contains(parent, "*") {
		return true
	}
	for _, entry := range child {
		if !slices.Contains(parent, entry) {
			return false
		}
	}
	return true
}

func actionSetCovers(parent, child []model.Action) bool {
	if slices.Contains(parent, model.ActionAll) {
		return true
	}
	for _, entry := range child {
		if !slices.Contains(parent, entry) {
			return false
		}
	}
	return true
}

func compareOIDCConfigs(existing, desired *model.OIDCConfig) policyComparison {
	if existing == nil && desired == nil {
		return policyComparisonNarrowedOrEqual
	}
	if existing == nil || desired == nil {
		return policyComparisonIncomparable
	}
	if existing.Issuer != desired.Issuer || existing.Audience != desired.Audience || existing.JWKSURL != desired.JWKSURL {
		return policyComparisonIncomparable
	}

	subjectBroadened := false
	subjectNarrowed := false
	if existing.Subject != desired.Subject {
		switch {
		case existing.Subject != "" && desired.Subject == "":
			subjectBroadened = true
		case existing.Subject == "" && desired.Subject != "":
			subjectNarrowed = true
		default:
			return policyComparisonIncomparable
		}
	}

	claimsBroadened := false
	claimsNarrowed := false
	for key, existingVals := range existing.Claims {
		desiredVals, ok := desired.Claims[key]
		if !ok || len(desiredVals) == 0 {
			claimsBroadened = true
			continue
		}
		if !stringSetCovers(existingVals, desiredVals) {
			if stringSetCovers(desiredVals, existingVals) {
				claimsBroadened = true
			} else {
				return policyComparisonIncomparable
			}
		} else if len(desiredVals) < len(existingVals) {
			claimsNarrowed = true
		}
	}
	for key, desiredVals := range desired.Claims {
		if _, ok := existing.Claims[key]; !ok && len(desiredVals) > 0 {
			claimsNarrowed = true
		}
	}

	if (subjectBroadened || claimsBroadened) && (subjectNarrowed || claimsNarrowed) {
		return policyComparisonIncomparable
	}
	if subjectBroadened || claimsBroadened {
		return policyComparisonBroadened
	}
	return policyComparisonNarrowedOrEqual
}

func computeIdentityRevision(existing *model.Identity, requestedID, desiredID string, desiredIDExists bool, matchingNameIDs []string) string {
	type identityRevPayload struct {
		Exists          bool            `json:"exists"`
		RequestedID     string          `json:"requested_id"`
		DesiredID       string          `json:"desired_id"`
		DesiredIDExists bool            `json:"desired_id_exists"`
		MatchingNameIDs []string        `json:"matching_name_ids"`
		Identity        *model.Identity `json:"identity,omitempty"`
		TokenGeneration uint64          `json:"token_generation,omitempty"`
		UpdatedAtUnix   int64           `json:"updated_at_unix,omitempty"`
	}
	payload := identityRevPayload{
		Exists:          existing != nil,
		RequestedID:     requestedID,
		DesiredID:       desiredID,
		DesiredIDExists: desiredIDExists,
		MatchingNameIDs: matchingNameIDs,
	}
	if existing != nil {
		sanitized := existing.Sanitized()
		payload.Identity = &sanitized
		payload.TokenGeneration = existing.TokenGeneration
		payload.UpdatedAtUnix = existing.UpdatedAt.UTC().UnixNano()
	}
	encoded, _ := json.Marshal(payload)
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

func computeSecretPutRevision(project *model.Project, env *model.Environment, existing *model.SecretRecord) string {
	folders := append([]string(nil), env.Folders...)
	slices.Sort(folders)
	payload := struct {
		ProjectUpdated int64    `json:"project_updated"`
		Folders        []string `json:"folders"`
		SecretRevision string   `json:"secret_revision"`
	}{
		ProjectUpdated: project.UpdatedAt.UTC().UnixNano(),
		Folders:        folders,
		SecretRevision: computeSecretRecordRevision(existing),
	}
	encoded, _ := json.Marshal(payload)
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

func computeSecretRecordRevision(record *model.SecretRecord) string {
	if record == nil {
		return "absent"
	}
	type versionMeta struct {
		Version     int    `json:"version"`
		SHA256      string `json:"sha256"`
		ContentType string `json:"content_type"`
		Notes       string `json:"notes"`
		CreatedAt   int64  `json:"created_at"`
	}
	versions := make([]versionMeta, len(record.Versions))
	for index, version := range record.Versions {
		versions[index] = versionMeta{
			Version:     version.Version,
			SHA256:      version.SHA256,
			ContentType: version.ContentType,
			Notes:       version.Notes,
			CreatedAt:   version.CreatedAt.UTC().UnixNano(),
		}
	}
	payload := struct {
		CurrentVersion int           `json:"current_version"`
		UpdatedAt      int64         `json:"updated_at"`
		Versions       []versionMeta `json:"versions"`
	}{
		CurrentVersion: record.CurrentVersion,
		UpdatedAt:      record.UpdatedAt.UTC().UnixNano(),
		Versions:       versions,
	}
	encoded, _ := json.Marshal(payload)
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

func (v *Vault) computeProjectRevisionLocked(project *model.Project) string {
	envSlugs := make([]string, 0, len(project.Environments))
	for envSlug := range project.Environments {
		envSlugs = append(envSlugs, envSlug)
	}
	slices.Sort(envSlugs)

	envRevisions := make([]string, len(envSlugs))
	for index, envSlug := range envSlugs {
		envRevisions[index] = envSlug + ":" + v.computeEnvironmentRevisionLocked(project, envSlug)
	}

	payload := struct {
		Slug         string   `json:"slug"`
		UpdatedAt    int64    `json:"updated_at"`
		Environments []string `json:"environments"`
	}{
		Slug:         project.Slug,
		UpdatedAt:    project.UpdatedAt.UTC().UnixNano(),
		Environments: envRevisions,
	}
	encoded, _ := json.Marshal(payload)
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

func (v *Vault) computeEnvironmentRevisionLocked(project *model.Project, envSlug string) string {
	env := project.Environments[envSlug]
	folders := append([]string(nil), env.Folders...)
	slices.Sort(folders)

	secretEntries := make([]string, 0, len(v.secrets[project.Slug][envSlug]))
	for _, record := range v.secrets[project.Slug][envSlug] {
		secretEntries = append(secretEntries, fmt.Sprintf("%s|%s|%d|%d", record.Path, record.Name, record.CurrentVersion, record.UpdatedAt.UTC().UnixNano()))
	}
	slices.Sort(secretEntries)

	payload := struct {
		ProjectUpdated int64    `json:"project_updated"`
		Folders        []string `json:"folders"`
		Secrets        []string `json:"secrets"`
	}{
		ProjectUpdated: project.UpdatedAt.UTC().UnixNano(),
		Folders:        folders,
		Secrets:        secretEntries,
	}
	encoded, _ := json.Marshal(payload)
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

func computeFolderDeleteRevision(project *model.Project, folderPath string, childFolders []string, affectedSecrets []*model.SecretRecord) string {
	secretEntries := make([]string, len(affectedSecrets))
	for index, record := range affectedSecrets {
		secretEntries[index] = fmt.Sprintf("%s|%s|%d|%d", record.Path, record.Name, record.CurrentVersion, record.UpdatedAt.UTC().UnixNano())
	}
	payload := struct {
		ProjectUpdated int64    `json:"project_updated"`
		FolderPath     string   `json:"folder_path"`
		ChildFolders   []string `json:"child_folders"`
		Secrets        []string `json:"secrets"`
	}{
		ProjectUpdated: project.UpdatedAt.UTC().UnixNano(),
		FolderPath:     folderPath,
		ChildFolders:   childFolders,
		Secrets:        secretEntries,
	}
	encoded, _ := json.Marshal(payload)
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

func clonePlanApplyResponse(source model.PlanApplyResponse) model.PlanApplyResponse {
	copied := source
	if source.Identity != nil {
		idCopy := source.Identity.Sanitized()
		copied.Identity = &idCopy
	}
	if source.Secret != nil {
		secretCopy := *source.Secret
		copied.Secret = &secretCopy
	}
	return copied
}
