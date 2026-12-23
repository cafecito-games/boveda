// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package policy

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cafecito-games/boveda/server/internal/model"
)

func TestAgentAccessOperationMatrixEvaluation(t *testing.T) {
	t.Parallel()

	allowAllNonAdminActions := []model.PolicyRule{
		{
			Effect:       model.PolicyEffectAllow,
			Projects:     []string{"app"},
			Environments: []string{"prod"},
			Paths:        []string{"/cfg/**"},
			Actions:      []model.Action{model.ActionList, model.ActionRead, model.ActionWrite, model.ActionDelete},
		},
	}

	expected := map[model.Operation]map[model.AgentAccess]bool{
		model.OperationFolderList: {
			model.AgentAccessMetadata:  true,
			model.AgentAccessRead:      true,
			model.AgentAccessWrite:     true,
			model.AgentAccessReadWrite: true,
		},
		model.OperationSecretList: {
			model.AgentAccessMetadata:  true,
			model.AgentAccessRead:      true,
			model.AgentAccessWrite:     true,
			model.AgentAccessReadWrite: true,
		},
		model.OperationSecretVersions: {
			model.AgentAccessMetadata:  true,
			model.AgentAccessRead:      true,
			model.AgentAccessWrite:     true,
			model.AgentAccessReadWrite: true,
		},
		model.OperationSecretListValues: {
			model.AgentAccessMetadata:  false,
			model.AgentAccessRead:      true,
			model.AgentAccessWrite:     false,
			model.AgentAccessReadWrite: true,
		},
		model.OperationSecretRead: {
			model.AgentAccessMetadata:  false,
			model.AgentAccessRead:      true,
			model.AgentAccessWrite:     false,
			model.AgentAccessReadWrite: true,
		},
		model.OperationSecretVersionsValues: {
			model.AgentAccessMetadata:  false,
			model.AgentAccessRead:      true,
			model.AgentAccessWrite:     false,
			model.AgentAccessReadWrite: true,
		},
		model.OperationSecretPut: {
			model.AgentAccessMetadata:  false,
			model.AgentAccessRead:      false,
			model.AgentAccessWrite:     true,
			model.AgentAccessReadWrite: true,
		},
		model.OperationFolderCreate: {
			model.AgentAccessMetadata:  false,
			model.AgentAccessRead:      false,
			model.AgentAccessWrite:     false,
			model.AgentAccessReadWrite: false,
		},
		model.OperationSecretRollback: {
			model.AgentAccessMetadata:  false,
			model.AgentAccessRead:      false,
			model.AgentAccessWrite:     false,
			model.AgentAccessReadWrite: false,
		},
		model.OperationSecretDelete: {
			model.AgentAccessMetadata:  false,
			model.AgentAccessRead:      false,
			model.AgentAccessWrite:     false,
			model.AgentAccessReadWrite: false,
		},
		model.OperationFolderDelete: {
			model.AgentAccessMetadata:  false,
			model.AgentAccessRead:      false,
			model.AgentAccessWrite:     false,
			model.AgentAccessReadWrite: false,
		},
		model.OperationAdmin: {
			model.AgentAccessMetadata:  false,
			model.AgentAccessRead:      false,
			model.AgentAccessWrite:     false,
			model.AgentAccessReadWrite: false,
		},
	}

	specs := model.AllOperationSpecs()
	require.Len(t, specs, len(expected), "test table must cover every operation in model.AllOperationSpecs")

	for _, spec := range specs {
		ceilings, ok := expected[spec.Operation]
		require.True(t, ok, "missing expected entry for operation %s", spec.Operation)
		for _, ceiling := range model.AllAgentAccessValues() {
			wantAllowed := ceilings[ceiling]
			identity := &model.Identity{
				ID:           "agent-" + string(ceiling),
				AuthType:     model.AuthTypeUniversal,
				AgentAccess:  ceiling,
				NetworkScope: model.NetworkScopePrivateOnly,
				Policies:     allowAllNonAdminActions,
			}
			decision := Evaluate(Request{
				Identity:    identity,
				Action:      spec.PolicyAction,
				Operation:   spec.Operation,
				Project:     "app",
				Environment: "prod",
				Path:        "/cfg/API_KEY",
				Listener:    model.ListenerAdmin,
			})
			assert.Equal(t, wantAllowed, decision.Allowed, "operation=%s ceiling=%s reason=%s", spec.Operation, ceiling, decision.Reason)
			assert.Equal(t, ceiling, decision.AgentAccess)
		}
	}
}

func TestAgentAccessFailClosedEdgeCases(t *testing.T) {
	t.Parallel()

	basePolicy := []model.PolicyRule{
		{
			Effect:       model.PolicyEffectAllow,
			Projects:     []string{"app"},
			Environments: []string{"prod"},
			Paths:        []string{"/cfg/**"},
			Actions:      []model.Action{model.ActionList, model.ActionRead, model.ActionWrite},
		},
		{
			Effect:       model.PolicyEffectDeny,
			Projects:     []string{"app"},
			Environments: []string{"prod"},
			Paths:        []string{"/cfg/private/**"},
			Actions:      []model.Action{model.ActionAll},
		},
	}

	t.Run("malformed agent_access denies fail-closed", func(t *testing.T) {
		decision := Evaluate(Request{
			Identity: &model.Identity{
				ID:           "agent-bad",
				AuthType:     model.AuthTypeUniversal,
				AgentAccess:  model.AgentAccess("superadmin"),
				NetworkScope: model.NetworkScopePrivateOnly,
				Policies:     basePolicy,
			},
			Action:      model.ActionList,
			Operation:   model.OperationSecretList,
			Project:     "app",
			Environment: "prod",
			Path:        "/cfg/KEY",
			Listener:    model.ListenerAdmin,
		})
		assert.False(t, decision.Allowed)
		assert.Contains(t, decision.Reason, "malformed agent_access")
	})

	t.Run("restricted admin identity never bypasses ceiling", func(t *testing.T) {
		decision := Evaluate(Request{
			Identity: &model.Identity{
				ID:           "agent-admin",
				AuthType:     model.AuthTypeUniversal,
				IsAdmin:      true,
				AgentAccess:  model.AgentAccessMetadata,
				NetworkScope: model.NetworkScopePrivateOnly,
				Policies:     basePolicy,
			},
			Action:      model.ActionList,
			Operation:   model.OperationSecretList,
			Project:     "app",
			Environment: "prod",
			Path:        "/cfg/KEY",
			Listener:    model.ListenerAdmin,
		})
		assert.False(t, decision.Allowed)
		assert.Contains(t, decision.Reason, "admin")
	})

	t.Run("missing or unknown operation fails closed for restricted identity", func(t *testing.T) {
		identity := &model.Identity{
			ID:           "agent-meta",
			AuthType:     model.AuthTypeUniversal,
			AgentAccess:  model.AgentAccessMetadata,
			NetworkScope: model.NetworkScopePrivateOnly,
			Policies:     basePolicy,
		}
		decision := Evaluate(Request{
			Identity:    identity,
			Action:      model.ActionList,
			Project:     "app",
			Environment: "prod",
			Path:        "/cfg/KEY",
			Listener:    model.ListenerAdmin,
		})
		assert.False(t, decision.Allowed)

		unknown := Evaluate(Request{
			Identity:    identity,
			Action:      model.ActionList,
			Operation:   model.Operation("secret.unknown"),
			Project:     "app",
			Environment: "prod",
			Path:        "/cfg/KEY",
			Listener:    model.ListenerAdmin,
		})
		assert.False(t, unknown.Allowed)
	})

	t.Run("deny glob and CIDR still apply to restricted identity", func(t *testing.T) {
		identity := &model.Identity{
			ID:           "agent-rw",
			AuthType:     model.AuthTypeUniversal,
			AgentAccess:  model.AgentAccessReadWrite,
			NetworkScope: model.NetworkScopePrivateOnly,
			AllowedCIDRs: []string{"10.0.0.0/8"},
			Policies:     basePolicy,
		}

		deniedPath := Evaluate(Request{
			Identity:    identity,
			Action:      model.ActionRead,
			Operation:   model.OperationSecretRead,
			Project:     "app",
			Environment: "prod",
			Path:        "/cfg/private/TOKEN",
			Listener:    model.ListenerAdmin,
			SourceIP:    "10.1.2.3",
		})
		assert.False(t, deniedPath.Allowed)
		assert.NotNil(t, deniedPath.DeniedByRule)

		deniedCIDR := Evaluate(Request{
			Identity:    identity,
			Action:      model.ActionRead,
			Operation:   model.OperationSecretRead,
			Project:     "app",
			Environment: "prod",
			Path:        "/cfg/PUBLIC_KEY",
			Listener:    model.ListenerAdmin,
			SourceIP:    "192.168.1.5",
		})
		assert.False(t, deniedCIDR.Allowed)
		assert.Contains(t, deniedCIDR.Reason, "allowed_cidrs")
	})

	t.Run("restricted write identity rejected on workload listener even if network_scope mutated", func(t *testing.T) {
		identity := &model.Identity{
			ID:           "agent-write-public",
			AuthType:     model.AuthTypeOIDC,
			AgentAccess:  model.AgentAccessWrite,
			NetworkScope: model.NetworkScopeAny,
			Policies:     basePolicy,
		}
		decision := Evaluate(Request{
			Identity:    identity,
			Action:      model.ActionWrite,
			Operation:   model.OperationSecretPut,
			Project:     "app",
			Environment: "prod",
			Path:        "/cfg/KEY",
			Listener:    model.ListenerWorkload,
		})
		assert.False(t, decision.Allowed)
		assert.Contains(t, decision.Reason, "private_only")
	})

	t.Run("simulation disambiguation rejects ambiguous write on restricted identity", func(t *testing.T) {
		restricted := &model.Identity{ID: "agent-rw", AgentAccess: model.AgentAccessReadWrite}
		_, _, _, err := model.ResolveSimulationOperation(restricted, model.ActionWrite, "")
		require.ErrorIs(t, err, model.ErrInvalidInput)
		assert.Contains(t, err.Error(), "ambiguous")

		action, op, explicit, err := model.ResolveSimulationOperation(restricted, "", model.OperationSecretPut)
		require.NoError(t, err)
		assert.Equal(t, model.ActionWrite, action)
		assert.Equal(t, model.OperationSecretPut, op)
		assert.True(t, explicit)

		_, _, _, err = model.ResolveSimulationOperation(restricted, model.ActionRead, model.OperationSecretPut)
		require.ErrorIs(t, err, model.ErrInvalidInput)

		// Ordinary identity keeps action-only write simulation working.
		ordinary := &model.Identity{ID: "ordinary"}
		action, op, explicit, err = model.ResolveSimulationOperation(ordinary, model.ActionWrite, "")
		require.NoError(t, err)
		assert.Equal(t, model.ActionWrite, action)
		assert.Empty(t, op)
		assert.False(t, explicit)
	})
}

func TestValidateRestrictedIdentityRules(t *testing.T) {
	t.Parallel()

	valid := []model.PolicyRule{
		{
			Effect:       model.PolicyEffectAllow,
			Projects:     []string{"app"},
			Environments: []string{"prod"},
			Paths:        []string{"/deploy/**"},
			Actions:      []model.Action{model.ActionList, model.ActionRead},
		},
		{
			Effect:       model.PolicyEffectDeny,
			Projects:     []string{"*"},
			Environments: []string{"*"},
			Paths:        []string{"/deploy/private/**"},
			Actions:      []model.Action{model.ActionAll},
		},
	}
	require.NoError(t, ValidateRestrictedIdentityRules(valid))

	invalidCases := []struct {
		name  string
		rules []model.PolicyRule
	}{
		{
			name:  "empty policies missing path scope",
			rules: nil,
		},
		{
			name: "deny only without allow rule",
			rules: []model.PolicyRule{
				{
					Effect:       model.PolicyEffectDeny,
					Projects:     []string{"app"},
					Environments: []string{"prod"},
					Paths:        []string{"/private/**"},
					Actions:      []model.Action{model.ActionAll},
				},
			},
		},
		{
			name: "wildcard project in allow",
			rules: []model.PolicyRule{
				{
					Effect:       model.PolicyEffectAllow,
					Projects:     []string{"*"},
					Environments: []string{"prod"},
					Paths:        []string{"/deploy/**"},
					Actions:      []model.Action{model.ActionList},
				},
			},
		},
		{
			name: "glob project in allow",
			rules: []model.PolicyRule{
				{
					Effect:       model.PolicyEffectAllow,
					Projects:     []string{"app-*"},
					Environments: []string{"prod"},
					Paths:        []string{"/deploy/**"},
					Actions:      []model.Action{model.ActionList},
				},
			},
		},
		{
			name: "wildcard env in allow",
			rules: []model.PolicyRule{
				{
					Effect:       model.PolicyEffectAllow,
					Projects:     []string{"app"},
					Environments: []string{"prod?"},
					Paths:        []string{"/deploy/**"},
					Actions:      []model.Action{model.ActionList},
				},
			},
		},
		{
			name: "wildcard action in allow",
			rules: []model.PolicyRule{
				{
					Effect:       model.PolicyEffectAllow,
					Projects:     []string{"app"},
					Environments: []string{"prod"},
					Paths:        []string{"/deploy/**"},
					Actions:      []model.Action{model.ActionAll},
				},
			},
		},
		{
			name: "admin action in allow",
			rules: []model.PolicyRule{
				{
					Effect:       model.PolicyEffectAllow,
					Projects:     []string{"app"},
					Environments: []string{"prod"},
					Paths:        []string{"/deploy/**"},
					Actions:      []model.Action{model.ActionAdmin},
				},
			},
		},
	}

	for _, testCase := range invalidCases {
		t.Run(testCase.name, func(t *testing.T) {
			err := ValidateRestrictedIdentityRules(testCase.rules)
			require.ErrorIs(t, err, model.ErrInvalidInput)
		})
	}
}

func TestAgentAccessTransitions(t *testing.T) {
	t.Parallel()

	// Allowed transitions: ordinary -> any valid ceiling, identical, or strict narrowing.
	allowed := [][2]model.AgentAccess{
		{"", ""},
		{"", model.AgentAccessMetadata},
		{"", model.AgentAccessRead},
		{"", model.AgentAccessWrite},
		{"", model.AgentAccessReadWrite},
		{model.AgentAccessReadWrite, model.AgentAccessReadWrite},
		{model.AgentAccessReadWrite, model.AgentAccessRead},
		{model.AgentAccessReadWrite, model.AgentAccessWrite},
		{model.AgentAccessReadWrite, model.AgentAccessMetadata},
		{model.AgentAccessRead, model.AgentAccessRead},
		{model.AgentAccessRead, model.AgentAccessMetadata},
		{model.AgentAccessWrite, model.AgentAccessWrite},
		{model.AgentAccessWrite, model.AgentAccessMetadata},
		{model.AgentAccessMetadata, model.AgentAccessMetadata},
	}
	for _, pair := range allowed {
		assert.True(t, model.AgentAccessPermitsTransition(pair[0], pair[1]), "expected %q -> %q to be allowed", pair[0], pair[1])
	}

	// Disallowed transitions: removal, broadening, or incomparable switches.
	disallowed := [][2]model.AgentAccess{
		{model.AgentAccessMetadata, ""},
		{model.AgentAccessRead, ""},
		{model.AgentAccessWrite, ""},
		{model.AgentAccessReadWrite, ""},
		{model.AgentAccessMetadata, model.AgentAccessRead},
		{model.AgentAccessMetadata, model.AgentAccessWrite},
		{model.AgentAccessMetadata, model.AgentAccessReadWrite},
		{model.AgentAccessRead, model.AgentAccessWrite},
		{model.AgentAccessRead, model.AgentAccessReadWrite},
		{model.AgentAccessWrite, model.AgentAccessRead},
		{model.AgentAccessWrite, model.AgentAccessReadWrite},
		{"", model.AgentAccess("invalid")},
		{model.AgentAccessMetadata, model.AgentAccess("invalid")},
	}
	for _, pair := range disallowed {
		assert.False(t, model.AgentAccessPermitsTransition(pair[0], pair[1]), "expected %q -> %q to be rejected", pair[0], pair[1])
	}
}
