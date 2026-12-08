// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package policy

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cafecito-games/boveda/server/internal/model"
)

func TestMatchPathGlob(t *testing.T) {
	t.Parallel()

	cases := []struct {
		pattern string
		target  string
		want    bool
	}{
		{"/**", "/", true},
		{"/**", "", true},
		{"/**", "/a", true},
		{"/**", "/a/b/c", true},
		{"/", "/", true},
		{"/", "", true},
		{"/", "/a", false},
		{"/*", "/", false},
		{"/*", "/a", true},
		{"/*", "/a/b", false},
		{"/deploy", "/deploy", true},
		{"/deploy", "/deploy/", true},
		{"/deploy", "/deploy/a", false},
		{"/deploy", "/deployer", false},
		{"/deploy/*", "/deploy", false},
		{"/deploy/*", "/deploy/ghcr_token", true},
		{"/deploy/*", "/deploy/a/b", false},
		{"/deploy/**", "/deploy", true},
		{"/deploy/**", "/deploy/", true},
		{"/deploy/**", "/deploy/a", true},
		{"/deploy/**", "/deploy/a/b", true},
		{"/deploy/**", "/deploy/a/b/c", true},
		{"/deploy/**", "/deployer", false},
		{"/deploy/**", "/other/deploy", false},
		{"/deploy/**/token", "/deploy/token", true},
		{"/deploy/**/token", "/deploy/a/token", true},
		{"/deploy/**/token", "/deploy/a/b/token", true},
		{"/deploy/**/token", "/deploy/a/b/other", false},
		{"/deploy/app-*", "/deploy/app-1", true},
		{"/deploy/app-*", "/deploy/app-prod", true},
		{"/deploy/app-*", "/deploy/app-1/sub", false},
		{"/deploy/*/secret", "/deploy/prod/secret", true},
		{"/deploy/*/secret", "/deploy/secret", false},
		{"/deploy/*/secret", "/deploy/a/b/secret", false},
		{"/**/keys/*", "/keys/ssh", true},
		{"/**/keys/*", "/a/keys/ssh", true},
		{"/**/keys/*", "/a/b/keys/ssh", true},
		{"/**/keys/*", "/keys", false},
		{"/**/keys/*", "/a/keys/b/c", false},
		{"/**/**/**/**/x", "/a/b/c/d/e/x", true},
		{"/**/**/**/**/x", "/a/b/c/d/e/y", false},
		{"", "/", false},
	}

	for _, testCase := range cases {
		got := MatchPathGlob(testCase.pattern, testCase.target)
		assert.Equal(t, testCase.want, got, "MatchPathGlob(%q, %q)", testCase.pattern, testCase.target)
	}
}

func TestMatchGlob(t *testing.T) {
	t.Parallel()

	cases := []struct {
		pattern string
		value   string
		want    bool
	}{
		{"*", "", true},
		{"*", "anything/with:colons", true},
		{"uzir*", "uzirctl", true},
		{"uzir*", "control", false},
		{"prod-?", "prod-1", true},
		{"prod-?", "prod-12", false},
		{"repo:cafecito-games/uzir:*", "repo:cafecito-games/uzir:ref:refs/heads/main", true},
		{"repo:cafecito-games/uzir:*", "repo:other/uzir:ref:refs/heads/main", false},
		{"refs/heads/*", "refs/heads/feature/foo", true},
		{"exact", "exact", true},
		{"exact", "exact2", false},
	}

	for _, testCase := range cases {
		got := MatchGlob(testCase.pattern, testCase.value)
		assert.Equal(t, testCase.want, got, "MatchGlob(%q, %q)", testCase.pattern, testCase.value)
	}
}

func TestEvaluateIdentityAndNetworkChecks(t *testing.T) {
	t.Parallel()

	t.Run("nil identity denied", func(t *testing.T) {
		t.Parallel()
		decision := Evaluate(Request{
			Action:   model.ActionRead,
			Listener: model.ListenerAdmin,
		})
		assert.False(t, decision.Allowed, "expected deny for nil identity")
	})

	t.Run("disabled identity denied even when admin", func(t *testing.T) {
		t.Parallel()
		decision := Evaluate(Request{
			Identity: &model.Identity{
				ID:           "id-admin",
				IsAdmin:      true,
				Disabled:     true,
				NetworkScope: model.NetworkScopeAny,
			},
			Action:   model.ActionRead,
			Listener: model.ListenerAdmin,
		})
		assert.False(t, decision.Allowed, "expected deny for disabled identity")
	})

	t.Run("private_only and empty network scope denied on workload listener", func(t *testing.T) {
		t.Parallel()
		for _, scope := range []model.NetworkScope{model.NetworkScopePrivateOnly, ""} {
			decision := Evaluate(Request{
				Identity: &model.Identity{
					ID:           "id-private",
					IsAdmin:      true,
					NetworkScope: scope,
				},
				Action:   model.ActionRead,
				Listener: model.ListenerWorkload,
			})
			assert.False(t, decision.Allowed, "expected deny for scope %q on workload listener", scope)
			assert.Equal(t, "identity is restricted to private listener (network_scope=private_only)", decision.Reason)
		}
	})

	t.Run("private_only allowed on admin listener", func(t *testing.T) {
		t.Parallel()
		decision := Evaluate(Request{
			Identity: &model.Identity{
				ID:           "id-admin",
				IsAdmin:      true,
				NetworkScope: model.NetworkScopePrivateOnly,
			},
			Action:   model.ActionAdmin,
			Listener: model.ListenerAdmin,
		})
		assert.True(t, decision.Allowed)
		assert.Equal(t, "admin identity", decision.Reason)
	})
}

func TestEvaluateAllowedCIDRs(t *testing.T) {
	t.Parallel()

	identity := &model.Identity{
		ID:           "id-cidr",
		IsAdmin:      true,
		NetworkScope: model.NetworkScopeAny,
		AllowedCIDRs: []string{"10.20.0.0/16", "203.0.113.42", "2001:db8::/32"},
	}

	allowedIPs := []string{
		"10.20.1.5",
		"10.20.1.5:54321",
		"::ffff:10.20.9.9",
		"203.0.113.42",
		"203.0.113.42:443",
		"2001:db8::1",
		"[2001:db8::1]:8443",
	}
	for _, sourceIP := range allowedIPs {
		decision := Evaluate(Request{
			Identity: identity,
			Action:   model.ActionRead,
			Listener: model.ListenerWorkload,
			SourceIP: sourceIP,
		})
		assert.True(t, decision.Allowed, "expected source IP %q to be allowed, got reason %q", sourceIP, decision.Reason)
	}

	deniedIPs := []string{
		"",
		"not-an-ip",
		"10.21.0.1",
		"203.0.113.43",
		"2001:db9::1",
	}
	for _, sourceIP := range deniedIPs {
		decision := Evaluate(Request{
			Identity: identity,
			Action:   model.ActionRead,
			Listener: model.ListenerWorkload,
			SourceIP: sourceIP,
		})
		assert.False(t, decision.Allowed, "expected source IP %q to be denied", sourceIP)
	}
}

func TestEvaluatePolicyRules(t *testing.T) {
	t.Parallel()

	identity := &model.Identity{
		ID:           "id-ci",
		NetworkScope: model.NetworkScopeAny,
		Policies: []model.PolicyRule{
			{
				Effect:       model.PolicyEffectAllow,
				Projects:     []string{"uzirctl"},
				Environments: []string{"prod"},
				Paths:        []string{"/**"},
				Actions:      []model.Action{model.ActionRead, model.ActionList},
			},
			{
				Effect:       model.PolicyEffectDeny,
				Projects:     []string{"uzirctl"},
				Environments: []string{"prod"},
				Paths:        []string{"/uziredit/**", "/client/**"},
				Actions:      []model.Action{model.ActionAll},
			},
			{
				Effect:       model.PolicyEffectAllow,
				Projects:     []string{"uzirctl"},
				Environments: []string{"prod"},
				Paths:        []string{"/deploy/**"},
				Actions:      []model.Action{model.ActionWrite},
			},
		},
	}

	// Allowed read in /keys/ssh.
	decision := Evaluate(Request{
		Identity:    identity,
		Action:      model.ActionRead,
		Project:     "uzirctl",
		Environment: "prod",
		Path:        "/keys/ssh",
		Listener:    model.ListenerWorkload,
	})
	assert.True(t, decision.Allowed)
	assert.NotNil(t, decision.MatchedRule)
	assert.Nil(t, decision.DeniedByRule)

	// Explicit deny beats earlier allow.
	decision = Evaluate(Request{
		Identity:    identity,
		Action:      model.ActionRead,
		Project:     "uzirctl",
		Environment: "prod",
		Path:        "/uziredit/signing_key",
		Listener:    model.ListenerWorkload,
	})
	assert.False(t, decision.Allowed)
	assert.NotNil(t, decision.DeniedByRule)
	assert.Nil(t, decision.MatchedRule)

	// Read does not grant write outside /deploy/**.
	decision = Evaluate(Request{
		Identity:    identity,
		Action:      model.ActionWrite,
		Project:     "uzirctl",
		Environment: "prod",
		Path:        "/keys/ssh",
		Listener:    model.ListenerWorkload,
	})
	assert.False(t, decision.Allowed)

	// Write allowed in /deploy/**.
	decision = Evaluate(Request{
		Identity:    identity,
		Action:      model.ActionWrite,
		Project:     "uzirctl",
		Environment: "prod",
		Path:        "/deploy/release",
		Listener:    model.ListenerWorkload,
	})
	assert.True(t, decision.Allowed)
	assert.NotNil(t, decision.MatchedRule)

	// List and read are distinct actions.
	listOnly := &model.Identity{
		ID:           "id-list-only",
		NetworkScope: model.NetworkScopeAny,
		Policies: []model.PolicyRule{
			{
				Effect:       model.PolicyEffectAllow,
				Projects:     []string{"uzirctl"},
				Environments: []string{"prod"},
				Paths:        []string{"/**"},
				Actions:      []model.Action{model.ActionList},
			},
		},
	}
	assert.True(t, Evaluate(Request{Identity: listOnly, Action: model.ActionList, Project: "uzirctl", Environment: "prod", Path: "/a", Listener: model.ListenerWorkload}).Allowed)
	assert.False(t, Evaluate(Request{Identity: listOnly, Action: model.ActionRead, Project: "uzirctl", Environment: "prod", Path: "/a", Listener: model.ListenerWorkload}).Allowed)

	// Wildcard action "*" does not implicitly grant ActionAdmin.
	wildcardIdentity := &model.Identity{
		ID:           "id-wild",
		NetworkScope: model.NetworkScopeAny,
		Policies: []model.PolicyRule{
			{
				Effect:       model.PolicyEffectAllow,
				Projects:     []string{"*"},
				Environments: []string{"*"},
				Paths:        []string{"/**"},
				Actions:      []model.Action{model.ActionAll},
			},
		},
	}
	assert.False(t, Evaluate(Request{Identity: wildcardIdentity, Action: model.ActionAdmin, Listener: model.ListenerAdmin}).Allowed)
	assert.True(t, Evaluate(Request{Identity: wildcardIdentity, Action: model.ActionDelete, Project: "p", Environment: "e", Path: "/x", Listener: model.ListenerWorkload}).Allowed)

	// Explicit ActionAdmin rule grants admin action.
	explicitAdmin := &model.Identity{
		ID:           "id-explicit-admin",
		NetworkScope: model.NetworkScopePrivateOnly,
		Policies: []model.PolicyRule{
			{
				Effect:       model.PolicyEffectAllow,
				Projects:     []string{"*"},
				Environments: []string{"*"},
				Paths:        []string{"/**"},
				Actions:      []model.Action{model.ActionAdmin},
			},
		},
	}
	assert.True(t, Evaluate(Request{Identity: explicitAdmin, Action: model.ActionAdmin, Listener: model.ListenerAdmin}).Allowed)
}

func TestValidateRules(t *testing.T) {
	t.Parallel()

	valid := []model.PolicyRule{
		{
			Effect:       model.PolicyEffectAllow,
			Projects:     []string{"uzirctl"},
			Environments: []string{"prod"},
			Paths:        []string{"/**"},
			Actions:      []model.Action{model.ActionRead, model.ActionList},
		},
	}
	require.NoError(t, ValidateRules(valid))

	invalidCases := []struct {
		name string
		rule model.PolicyRule
	}{
		{
			name: "invalid effect",
			rule: model.PolicyRule{Effect: "permit", Projects: []string{"p"}, Environments: []string{"e"}, Paths: []string{"/"}, Actions: []model.Action{model.ActionRead}},
		},
		{
			name: "empty projects",
			rule: model.PolicyRule{Effect: model.PolicyEffectAllow, Environments: []string{"e"}, Paths: []string{"/"}, Actions: []model.Action{model.ActionRead}},
		},
		{
			name: "empty environments",
			rule: model.PolicyRule{Effect: model.PolicyEffectAllow, Projects: []string{"p"}, Paths: []string{"/"}, Actions: []model.Action{model.ActionRead}},
		},
		{
			name: "empty paths",
			rule: model.PolicyRule{Effect: model.PolicyEffectAllow, Projects: []string{"p"}, Environments: []string{"e"}, Actions: []model.Action{model.ActionRead}},
		},
		{
			name: "path missing leading slash",
			rule: model.PolicyRule{Effect: model.PolicyEffectAllow, Projects: []string{"p"}, Environments: []string{"e"}, Paths: []string{"deploy/**"}, Actions: []model.Action{model.ActionRead}},
		},
		{
			name: "path traversal segment",
			rule: model.PolicyRule{Effect: model.PolicyEffectAllow, Projects: []string{"p"}, Environments: []string{"e"}, Paths: []string{"/deploy/../secret"}, Actions: []model.Action{model.ActionRead}},
		},
		{
			name: "empty actions",
			rule: model.PolicyRule{Effect: model.PolicyEffectAllow, Projects: []string{"p"}, Environments: []string{"e"}, Paths: []string{"/**"}},
		},
		{
			name: "invalid action",
			rule: model.PolicyRule{Effect: model.PolicyEffectAllow, Projects: []string{"p"}, Environments: []string{"e"}, Paths: []string{"/**"}, Actions: []model.Action{"destroy"}},
		},
	}

	for _, testCase := range invalidCases {
		err := ValidateRules([]model.PolicyRule{testCase.rule})
		assert.ErrorIs(t, err, model.ErrInvalidInput, "ValidateRules(%s)", testCase.name)
	}
}

func TestParsePolicyFlag(t *testing.T) {
	t.Parallel()

	rule, err := ParsePolicyFlag(model.PolicyEffectAllow, "uzirctl:prod:/**=read,list")
	require.NoError(t, err)
	assert.Equal(t, model.PolicyEffectAllow, rule.Effect)
	assert.Equal(t, []string{"uzirctl"}, rule.Projects)
	assert.Equal(t, []string{"prod"}, rule.Environments)
	assert.Equal(t, []string{"/**"}, rule.Paths)
	assert.Equal(t, []model.Action{model.ActionRead, model.ActionList}, rule.Actions)

	denyRule, err := ParsePolicyFlag(model.PolicyEffectDeny, "uzirctl,control:prod,staging:/uziredit/**,/client/**=*")
	require.NoError(t, err)
	assert.Equal(t, model.PolicyEffectDeny, denyRule.Effect)
	assert.Len(t, denyRule.Projects, 2)
	assert.Len(t, denyRule.Environments, 2)
	assert.Len(t, denyRule.Paths, 2)
	assert.Equal(t, []model.Action{model.ActionAll}, denyRule.Actions)

	badSpecs := []string{
		"",
		"uzirctl:prod:/**",
		"uzirctl:prod=read",
		"uzirctl:prod:relative=read",
		"uzirctl:prod:/**=unknown",
		":prod:/**=read",
	}
	for _, spec := range badSpecs {
		_, parseErr := ParsePolicyFlag(model.PolicyEffectAllow, spec)
		require.ErrorIs(t, parseErr, model.ErrInvalidInput, "ParsePolicyFlag(%q)", spec)
	}

	_, parseErr := ParsePolicyFlag("bogus", "uzirctl:prod:/**=read")
	assert.ErrorContains(t, parseErr, "invalid policy effect")
}
