// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package model

import (
	"fmt"
	"slices"
	"strings"
)

// AgentAccess defines the maximum operation ceiling enforced for a restricted agent identity.
type AgentAccess string

const (
	AgentAccessMetadata  AgentAccess = "metadata"
	AgentAccessRead      AgentAccess = "read"
	AgentAccessWrite     AgentAccess = "write"
	AgentAccessReadWrite AgentAccess = "read_write"
)

const (
	// AgentMaxTokenTTLSeconds is the maximum short-lived bearer token TTL for restricted identities (15m).
	AgentMaxTokenTTLSeconds = 900
	// AgentMaxLifetimeSeconds is the maximum renewable session lifetime for restricted identities (1h).
	AgentMaxLifetimeSeconds = 3600
)

// CapabilityAgentAccess is advertised in /v1/healthz, /v1/readyz, and /v1/admin/status
// when the server enforces restricted agent identities and operation-aware simulation.
const CapabilityAgentAccess = "agent_access"

// CapabilityPlans is advertised in /v1/healthz, /v1/readyz, and /v1/admin/status
// when the server supports preview/apply plans and atomic disabled identity creation.
const CapabilityPlans = "plans"

// ServerCapabilities returns the sorted list of capabilities supported by this server.
func ServerCapabilities() []string {
	return []string{CapabilityAgentAccess, CapabilityPlans}
}

// AllAgentAccessValues returns every valid agent_access wire value in canonical order.
func AllAgentAccessValues() []AgentAccess {
	return []AgentAccess{
		AgentAccessMetadata,
		AgentAccessRead,
		AgentAccessWrite,
		AgentAccessReadWrite,
	}
}

// ValidAgentAccess reports whether access is a recognized restricted agent ceiling.
func ValidAgentAccess(access AgentAccess) bool {
	switch access {
	case AgentAccessMetadata, AgentAccessRead, AgentAccessWrite, AgentAccessReadWrite:
		return true
	default:
		return false
	}
}

// AgentAccessAllowsWrite reports whether access permits secret writes.
func AgentAccessAllowsWrite(access AgentAccess) bool {
	return access == AgentAccessWrite || access == AgentAccessReadWrite
}

// AgentAccessPermitsTransition reports whether changing an identity's agent_access
// ceiling from current to next is permitted in place (converting ordinary -> restricted
// or narrowing/keeping a restricted ceiling; removing or broadening requires a fresh identity).
func AgentAccessPermitsTransition(current, next AgentAccess) bool {
	if current == "" {
		return next == "" || ValidAgentAccess(next)
	}
	if !ValidAgentAccess(current) || !ValidAgentAccess(next) {
		return false
	}
	if current == next {
		return true
	}
	switch current {
	case AgentAccessReadWrite:
		return next == AgentAccessRead || next == AgentAccessWrite || next == AgentAccessMetadata
	case AgentAccessRead, AgentAccessWrite:
		return next == AgentAccessMetadata
	case AgentAccessMetadata:
		return false
	default:
		return false
	}
}

// Operation identifies a canonical vault operation in the single-source-of-truth operation matrix.
type Operation string

const (
	OperationFolderList           Operation = "folder.list"
	OperationFolderCreate         Operation = "folder.create"
	OperationFolderDelete         Operation = "folder.delete"
	OperationSecretList           Operation = "secret.list"
	OperationSecretListValues     Operation = "secret.list_values"
	OperationSecretRead           Operation = "secret.read"
	OperationSecretPut            Operation = "secret.put"
	OperationSecretDelete         Operation = "secret.delete"
	OperationSecretVersions       Operation = "secret.versions"
	OperationSecretVersionsValues Operation = "secret.versions_values"
	OperationSecretRollback       Operation = "secret.rollback"
	OperationAdmin                Operation = "admin"
)

// OperationSpec defines the canonical policy action and agent_access ceiling rules
// for a single vault operation. Both live request authorization and policy simulation
// evaluate against this single matrix.
type OperationSpec struct {
	Operation            Operation
	PolicyAction         Action
	AllowedAgentAccesses []AgentAccess
}

// AllowsAgentAccess reports whether the operation is permitted under ceiling.
func (s OperationSpec) AllowsAgentAccess(ceiling AgentAccess) bool {
	if !ValidAgentAccess(ceiling) {
		return false
	}
	return slices.Contains(s.AllowedAgentAccesses, ceiling)
}

var operationMatrix = []OperationSpec{
	{
		Operation:            OperationFolderList,
		PolicyAction:         ActionList,
		AllowedAgentAccesses: []AgentAccess{AgentAccessMetadata, AgentAccessRead, AgentAccessWrite, AgentAccessReadWrite},
	},
	{
		Operation:            OperationFolderCreate,
		PolicyAction:         ActionWrite,
		AllowedAgentAccesses: nil,
	},
	{
		Operation:            OperationFolderDelete,
		PolicyAction:         ActionDelete,
		AllowedAgentAccesses: nil,
	},
	{
		Operation:            OperationSecretList,
		PolicyAction:         ActionList,
		AllowedAgentAccesses: []AgentAccess{AgentAccessMetadata, AgentAccessRead, AgentAccessWrite, AgentAccessReadWrite},
	},
	{
		Operation:            OperationSecretListValues,
		PolicyAction:         ActionRead,
		AllowedAgentAccesses: []AgentAccess{AgentAccessRead, AgentAccessReadWrite},
	},
	{
		Operation:            OperationSecretRead,
		PolicyAction:         ActionRead,
		AllowedAgentAccesses: []AgentAccess{AgentAccessRead, AgentAccessReadWrite},
	},
	{
		Operation:            OperationSecretPut,
		PolicyAction:         ActionWrite,
		AllowedAgentAccesses: []AgentAccess{AgentAccessWrite, AgentAccessReadWrite},
	},
	{
		Operation:            OperationSecretDelete,
		PolicyAction:         ActionDelete,
		AllowedAgentAccesses: nil,
	},
	{
		Operation:            OperationSecretVersions,
		PolicyAction:         ActionList,
		AllowedAgentAccesses: []AgentAccess{AgentAccessMetadata, AgentAccessRead, AgentAccessWrite, AgentAccessReadWrite},
	},
	{
		Operation:            OperationSecretVersionsValues,
		PolicyAction:         ActionRead,
		AllowedAgentAccesses: []AgentAccess{AgentAccessRead, AgentAccessReadWrite},
	},
	{
		Operation:            OperationSecretRollback,
		PolicyAction:         ActionWrite,
		AllowedAgentAccesses: nil,
	},
	{
		Operation:            OperationAdmin,
		PolicyAction:         ActionAdmin,
		AllowedAgentAccesses: nil,
	},
}

// AllOperationSpecs returns a copy of every entry in the canonical operation matrix.
func AllOperationSpecs() []OperationSpec {
	copied := make([]OperationSpec, len(operationMatrix))
	for index, spec := range operationMatrix {
		spec.AllowedAgentAccesses = append([]AgentAccess(nil), spec.AllowedAgentAccesses...)
		copied[index] = spec
	}
	return copied
}

// LookupOperation returns the OperationSpec for op if op is a recognized canonical operation.
func LookupOperation(op Operation) (OperationSpec, bool) {
	for _, spec := range operationMatrix {
		if spec.Operation == op {
			spec.AllowedAgentAccesses = append([]AgentAccess(nil), spec.AllowedAgentAccesses...)
			return spec, true
		}
	}
	return OperationSpec{}, false
}

// OperationsForAction returns every OperationSpec in the matrix backed by policy action.
func OperationsForAction(action Action) []OperationSpec {
	var matched []OperationSpec
	for _, spec := range operationMatrix {
		if spec.PolicyAction == action {
			spec.AllowedAgentAccesses = append([]AgentAccess(nil), spec.AllowedAgentAccesses...)
			matched = append(matched, spec)
		}
	}
	return matched
}

// ActionAmbiguousOperations returns the candidate operation names when action maps to
// multiple operations with differing agent_access ceilings (for example, write -> folder.create,
// secret.put, secret.rollback). It returns nil when every operation for action shares identical
// ceiling behavior.
func ActionAmbiguousOperations(action Action) []Operation {
	specs := OperationsForAction(action)
	if len(specs) <= 1 {
		return nil
	}
	reference := specs[0]
	ambiguous := false
	for _, spec := range specs[1:] {
		for _, ceiling := range AllAgentAccessValues() {
			if reference.AllowsAgentAccess(ceiling) != spec.AllowsAgentAccess(ceiling) {
				ambiguous = true
				break
			}
		}
		if ambiguous {
			break
		}
	}
	if !ambiguous {
		return nil
	}
	names := make([]Operation, 0, len(specs))
	for _, spec := range specs {
		names = append(names, spec.Operation)
	}
	return names
}

// ResolveSimulationOperation resolves a policy-check request's action and optional operation
// against the single operation matrix. It fails closed on unknown operations, action/operation
// mismatches, malformed persisted restrictions, and ambiguous action-only simulations on
// restricted identities.
func ResolveSimulationOperation(identity *Identity, action Action, operation Operation) (resolvedAction Action, resolvedOperation Operation, explicitOperation bool, err error) {
	trimmedOperation := Operation(strings.TrimSpace(string(operation)))
	trimmedAction := Action(strings.TrimSpace(string(action)))

	if trimmedOperation != "" {
		spec, ok := LookupOperation(trimmedOperation)
		if !ok {
			return "", "", false, fmt.Errorf("%w: unknown operation %q", ErrInvalidInput, trimmedOperation)
		}
		if trimmedAction != "" && trimmedAction != spec.PolicyAction {
			return "", "", false, fmt.Errorf("%w: operation %q requires action %q, got %q", ErrInvalidInput, spec.Operation, spec.PolicyAction, trimmedAction)
		}
		return spec.PolicyAction, spec.Operation, true, nil
	}

	if !ValidAction(trimmedAction) || trimmedAction == ActionAll {
		return "", "", false, fmt.Errorf("%w: invalid requested action %q", ErrInvalidInput, trimmedAction)
	}

	if identity == nil || identity.AgentAccess == "" {
		return trimmedAction, "", false, nil
	}
	if !ValidAgentAccess(identity.AgentAccess) {
		return "", "", false, fmt.Errorf("%w: identity has malformed agent_access %q", ErrInvalidInput, identity.AgentAccess)
	}

	if candidates := ActionAmbiguousOperations(trimmedAction); len(candidates) > 0 {
		candidateStrings := make([]string, len(candidates))
		for index, candidate := range candidates {
			candidateStrings[index] = string(candidate)
		}
		return "", "", false, fmt.Errorf(
			"%w: action %q is ambiguous for restricted agent identity; specify operation (%s)",
			ErrInvalidInput,
			trimmedAction,
			strings.Join(candidateStrings, ", "),
		)
	}

	specs := OperationsForAction(trimmedAction)
	if len(specs) == 0 {
		return "", "", false, fmt.Errorf("%w: no operations registered for action %q", ErrInvalidInput, trimmedAction)
	}
	return trimmedAction, specs[0].Operation, false, nil
}
