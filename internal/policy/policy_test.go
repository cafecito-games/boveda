// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package policy

import (
	"errors"
	"strings"
	"testing"

	"github.com/cafecito-games/boveda/internal/model"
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
		if got != testCase.want {
			t.Errorf("MatchPathGlob(%q, %q) = %v, want %v", testCase.pattern, testCase.target, got, testCase.want)
		}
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
		if got != testCase.want {
			t.Errorf("MatchGlob(%q, %q) = %v, want %v", testCase.pattern, testCase.value, got, testCase.want)
		}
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
		if decision.Allowed {
			t.Fatalf("expected deny for nil identity")
		}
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
		if decision.Allowed {
			t.Fatalf("expected deny for disabled identity")
		}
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
			if decision.Allowed {
				t.Fatalf("expected deny for scope %q on workload listener", scope)
			}
			if decision.Reason != "identity is restricted to private listener (network_scope=private_only)" {
				t.Fatalf("unexpected reason %q", decision.Reason)
			}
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
		if !decision.Allowed || decision.Reason != "admin identity" {
			t.Fatalf("expected allow for admin on admin listener, got %+v", decision)
		}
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
		if !decision.Allowed {
			t.Errorf("expected source IP %q to be allowed, got reason %q", sourceIP, decision.Reason)
		}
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
		if decision.Allowed {
			t.Errorf("expected source IP %q to be denied", sourceIP)
		}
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
	if !decision.Allowed || decision.MatchedRule == nil || decision.DeniedByRule != nil {
		t.Fatalf("expected allow for /keys/ssh read, got %+v", decision)
	}

	// Explicit deny beats earlier allow.
	decision = Evaluate(Request{
		Identity:    identity,
		Action:      model.ActionRead,
		Project:     "uzirctl",
		Environment: "prod",
		Path:        "/uziredit/signing_key",
		Listener:    model.ListenerWorkload,
	})
	if decision.Allowed || decision.DeniedByRule == nil || decision.MatchedRule != nil {
		t.Fatalf("expected explicit deny for /uziredit/signing_key, got %+v", decision)
	}

	// Read does not grant write outside /deploy/**.
	decision = Evaluate(Request{
		Identity:    identity,
		Action:      model.ActionWrite,
		Project:     "uzirctl",
		Environment: "prod",
		Path:        "/keys/ssh",
		Listener:    model.ListenerWorkload,
	})
	if decision.Allowed {
		t.Fatalf("expected write to /keys/ssh to be denied")
	}

	// Write allowed in /deploy/**.
	decision = Evaluate(Request{
		Identity:    identity,
		Action:      model.ActionWrite,
		Project:     "uzirctl",
		Environment: "prod",
		Path:        "/deploy/release",
		Listener:    model.ListenerWorkload,
	})
	if !decision.Allowed || decision.MatchedRule == nil {
		t.Fatalf("expected write to /deploy/release to be allowed, got %+v", decision)
	}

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
	if !Evaluate(Request{Identity: listOnly, Action: model.ActionList, Project: "uzirctl", Environment: "prod", Path: "/a", Listener: model.ListenerWorkload}).Allowed {
		t.Fatalf("expected list to be allowed")
	}
	if Evaluate(Request{Identity: listOnly, Action: model.ActionRead, Project: "uzirctl", Environment: "prod", Path: "/a", Listener: model.ListenerWorkload}).Allowed {
		t.Fatalf("expected read to be denied for list-only identity")
	}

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
	if Evaluate(Request{Identity: wildcardIdentity, Action: model.ActionAdmin, Listener: model.ListenerAdmin}).Allowed {
		t.Fatalf("expected wildcard '*' allow rule not to grant ActionAdmin")
	}
	if !Evaluate(Request{Identity: wildcardIdentity, Action: model.ActionDelete, Project: "p", Environment: "e", Path: "/x", Listener: model.ListenerWorkload}).Allowed {
		t.Fatalf("expected wildcard '*' allow rule to grant delete")
	}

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
	if !Evaluate(Request{Identity: explicitAdmin, Action: model.ActionAdmin, Listener: model.ListenerAdmin}).Allowed {
		t.Fatalf("expected explicit admin allow rule to grant ActionAdmin")
	}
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
	if err := ValidateRules(valid); err != nil {
		t.Fatalf("ValidateRules(valid) unexpected error: %v", err)
	}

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
		if err == nil {
			t.Errorf("ValidateRules(%s) expected error, got nil", testCase.name)
		} else if !errors.Is(err, model.ErrInvalidInput) {
			t.Errorf("ValidateRules(%s) expected ErrInvalidInput, got %v", testCase.name, err)
		}
	}
}

func TestParsePolicyFlag(t *testing.T) {
	t.Parallel()

	rule, err := ParsePolicyFlag(model.PolicyEffectAllow, "uzirctl:prod:/**=read,list")
	if err != nil {
		t.Fatalf("ParsePolicyFlag unexpected error: %v", err)
	}
	if rule.Effect != model.PolicyEffectAllow ||
		len(rule.Projects) != 1 || rule.Projects[0] != "uzirctl" ||
		len(rule.Environments) != 1 || rule.Environments[0] != "prod" ||
		len(rule.Paths) != 1 || rule.Paths[0] != "/**" ||
		len(rule.Actions) != 2 || rule.Actions[0] != model.ActionRead || rule.Actions[1] != model.ActionList {
		t.Fatalf("unexpected parsed rule: %+v", rule)
	}

	denyRule, err := ParsePolicyFlag(model.PolicyEffectDeny, "uzirctl,control:prod,staging:/uziredit/**,/client/**=*")
	if err != nil {
		t.Fatalf("ParsePolicyFlag deny unexpected error: %v", err)
	}
	if denyRule.Effect != model.PolicyEffectDeny || len(denyRule.Projects) != 2 || len(denyRule.Environments) != 2 || len(denyRule.Paths) != 2 || len(denyRule.Actions) != 1 || denyRule.Actions[0] != model.ActionAll {
		t.Fatalf("unexpected parsed deny rule: %+v", denyRule)
	}

	badSpecs := []string{
		"",
		"uzirctl:prod:/**",
		"uzirctl:prod=read",
		"uzirctl:prod:relative=read",
		"uzirctl:prod:/**=unknown",
		":prod:/**=read",
	}
	for _, spec := range badSpecs {
		if _, parseErr := ParsePolicyFlag(model.PolicyEffectAllow, spec); parseErr == nil {
			t.Errorf("ParsePolicyFlag(%q) expected error, got nil", spec)
		} else if !errors.Is(parseErr, model.ErrInvalidInput) {
			t.Errorf("ParsePolicyFlag(%q) expected ErrInvalidInput, got %v", spec, parseErr)
		}
	}

	if _, parseErr := ParsePolicyFlag("bogus", "uzirctl:prod:/**=read"); parseErr == nil || !strings.Contains(parseErr.Error(), "invalid policy effect") {
		t.Errorf("expected invalid policy effect error, got %v", parseErr)
	}
}
