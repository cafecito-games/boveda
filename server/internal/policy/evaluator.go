// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package policy

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/cafecito-games/boveda/server/internal/model"
)

// Request captures the full authorization context for a single vault operation.
type Request struct {
	Identity    *model.Identity
	Action      model.Action
	Operation   model.Operation
	Project     string
	Environment string
	Path        string
	Listener    model.ListenerKind
	SourceIP    string
}

// Decision describes the authorization outcome and the rule that determined it.
type Decision struct {
	Allowed      bool
	Reason       string
	Operation    model.Operation
	AgentAccess  model.AgentAccess
	MatchedRule  *model.PolicyRule
	DeniedByRule *model.PolicyRule
}

// Evaluate decides whether request is permitted under identity network scope, CIDR restrictions,
// restricted agent_access operation ceilings, and policy rules.
func Evaluate(request Request) Decision {
	if request.Identity == nil {
		return Decision{
			Allowed: false,
			Reason:  "no authenticated identity",
		}
	}
	if request.Identity.Disabled {
		return Decision{
			Allowed:     false,
			Reason:      "identity is disabled",
			Operation:   request.Operation,
			AgentAccess: request.Identity.AgentAccess,
		}
	}

	restricted := request.Identity.AgentAccess != ""
	if restricted {
		if !model.ValidAgentAccess(request.Identity.AgentAccess) {
			return Decision{
				Allowed:     false,
				Reason:      fmt.Sprintf("malformed agent_access restriction %q", request.Identity.AgentAccess),
				Operation:   request.Operation,
				AgentAccess: request.Identity.AgentAccess,
			}
		}
		if request.Identity.IsAdmin || request.Identity.AuthType == model.AuthTypeAdmin {
			return Decision{
				Allowed:     false,
				Reason:      "restricted agent identity cannot hold admin privileges",
				Operation:   request.Operation,
				AgentAccess: request.Identity.AgentAccess,
			}
		}
	}

	networkScope := request.Identity.NetworkScope
	if networkScope == "" {
		networkScope = model.NetworkScopePrivateOnly
	}
	if networkScope == model.NetworkScopePrivateOnly && request.Listener == model.ListenerWorkload {
		return Decision{
			Allowed:     false,
			Reason:      "identity is restricted to private listener (network_scope=private_only)",
			Operation:   request.Operation,
			AgentAccess: request.Identity.AgentAccess,
		}
	}
	if restricted && model.AgentAccessAllowsWrite(request.Identity.AgentAccess) && request.Listener == model.ListenerWorkload {
		return Decision{
			Allowed:     false,
			Reason:      fmt.Sprintf("restricted agent identity with agent_access=%s requires private listener (network_scope=private_only)", request.Identity.AgentAccess),
			Operation:   request.Operation,
			AgentAccess: request.Identity.AgentAccess,
		}
	}

	if len(request.Identity.AllowedCIDRs) > 0 {
		allowed, reason := checkAllowedCIDRs(request.SourceIP, request.Identity.AllowedCIDRs)
		if !allowed {
			return Decision{
				Allowed:     false,
				Reason:      reason,
				Operation:   request.Operation,
				AgentAccess: request.Identity.AgentAccess,
			}
		}
	}

	effectiveAction := request.Action
	resolvedOperation := request.Operation
	if restricted {
		if resolvedOperation == "" {
			return Decision{
				Allowed:     false,
				Reason:      "unknown or unspecified operation for restricted agent identity",
				AgentAccess: request.Identity.AgentAccess,
			}
		}
		spec, ok := model.LookupOperation(resolvedOperation)
		if !ok {
			return Decision{
				Allowed:     false,
				Reason:      fmt.Sprintf("unknown operation %q", resolvedOperation),
				Operation:   resolvedOperation,
				AgentAccess: request.Identity.AgentAccess,
			}
		}
		if effectiveAction != "" && effectiveAction != spec.PolicyAction {
			return Decision{
				Allowed:     false,
				Reason:      fmt.Sprintf("operation %s requires action %s, got %s", spec.Operation, spec.PolicyAction, effectiveAction),
				Operation:   spec.Operation,
				AgentAccess: request.Identity.AgentAccess,
			}
		}
		if !spec.AllowsAgentAccess(request.Identity.AgentAccess) {
			return Decision{
				Allowed:     false,
				Reason:      fmt.Sprintf("operation %s is denied by agent_access=%s", spec.Operation, request.Identity.AgentAccess),
				Operation:   spec.Operation,
				AgentAccess: request.Identity.AgentAccess,
			}
		}
		effectiveAction = spec.PolicyAction
	} else {
		if resolvedOperation != "" {
			spec, ok := model.LookupOperation(resolvedOperation)
			if !ok {
				return Decision{
					Allowed:   false,
					Reason:    fmt.Sprintf("unknown operation %q", resolvedOperation),
					Operation: resolvedOperation,
				}
			}
			if effectiveAction != "" && effectiveAction != spec.PolicyAction {
				return Decision{
					Allowed:   false,
					Reason:    fmt.Sprintf("operation %s requires action %s, got %s", spec.Operation, spec.PolicyAction, effectiveAction),
					Operation: spec.Operation,
				}
			}
			effectiveAction = spec.PolicyAction
		}
		if request.Identity.IsAdmin {
			return Decision{
				Allowed:   true,
				Reason:    "admin identity",
				Operation: resolvedOperation,
			}
		}
	}

	if !model.ValidAction(effectiveAction) || effectiveAction == model.ActionAll {
		return Decision{
			Allowed:     false,
			Reason:      fmt.Sprintf("invalid requested action %q", effectiveAction),
			Operation:   resolvedOperation,
			AgentAccess: request.Identity.AgentAccess,
		}
	}

	targetPath := normalizeTargetPath(request.Path)

	var firstAllow *model.PolicyRule
	for _, rule := range request.Identity.Policies {
		if !ruleMatches(rule, request.Project, request.Environment, targetPath, effectiveAction) {
			continue
		}
		switch rule.Effect {
		case model.PolicyEffectDeny:
			deniedCopy := cloneRule(rule)
			return Decision{
				Allowed:      false,
				Reason:       "denied by explicit policy rule",
				Operation:    resolvedOperation,
				AgentAccess:  request.Identity.AgentAccess,
				DeniedByRule: &deniedCopy,
			}
		case model.PolicyEffectAllow:
			if restricted && !allowRulePermittedForRestrictedAgent(rule) {
				continue
			}
			if firstAllow == nil {
				allowedCopy := cloneRule(rule)
				firstAllow = &allowedCopy
			}
		}
	}

	if firstAllow != nil {
		return Decision{
			Allowed:     true,
			Reason:      "allowed by policy rule",
			Operation:   resolvedOperation,
			AgentAccess: request.Identity.AgentAccess,
			MatchedRule: firstAllow,
		}
	}

	if effectiveAction == model.ActionAdmin {
		return Decision{
			Allowed:     false,
			Reason:      "admin action requires admin identity or explicit admin policy rule",
			Operation:   resolvedOperation,
			AgentAccess: request.Identity.AgentAccess,
		}
	}

	return Decision{
		Allowed:     false,
		Reason:      "default deny: no matching allow rule",
		Operation:   resolvedOperation,
		AgentAccess: request.Identity.AgentAccess,
	}
}

// ValidateRestrictedIdentityRules validates policy rules for a restricted agent identity.
// Restricted identities must declare at least one allow rule with explicit non-wildcard
// projects, explicit non-wildcard environments, explicit path scope, and no admin or
// wildcard allow actions. Deny rules are preserved as written.
func ValidateRestrictedIdentityRules(rules []model.PolicyRule) error {
	if err := ValidateRules(rules); err != nil {
		return err
	}

	allowRuleCount := 0
	for index, rule := range rules {
		if rule.Effect != model.PolicyEffectAllow {
			continue
		}
		allowRuleCount++
		for _, project := range rule.Projects {
			if strings.ContainsAny(strings.TrimSpace(project), "*?") {
				return fmt.Errorf("%w: restricted agent identity policy rule %d cannot use wildcard project %q", model.ErrInvalidInput, index, project)
			}
		}
		for _, environment := range rule.Environments {
			if strings.ContainsAny(strings.TrimSpace(environment), "*?") {
				return fmt.Errorf("%w: restricted agent identity policy rule %d cannot use wildcard environment %q", model.ErrInvalidInput, index, environment)
			}
		}
		if len(rule.Paths) == 0 {
			return fmt.Errorf("%w: restricted agent identity policy rule %d must specify explicit path scope", model.ErrInvalidInput, index)
		}
		for _, action := range rule.Actions {
			if action == model.ActionAdmin || action == model.ActionAll {
				return fmt.Errorf("%w: restricted agent identity policy rule %d cannot grant action %q", model.ErrInvalidInput, index, action)
			}
		}
	}

	if allowRuleCount == 0 {
		return fmt.Errorf("%w: restricted agent identity requires at least one allow rule with explicit path scope", model.ErrInvalidInput)
	}
	return nil
}

func allowRulePermittedForRestrictedAgent(rule model.PolicyRule) bool {
	if rule.Effect != model.PolicyEffectAllow || len(rule.Paths) == 0 {
		return false
	}
	for _, project := range rule.Projects {
		if strings.ContainsAny(strings.TrimSpace(project), "*?") {
			return false
		}
	}
	for _, environment := range rule.Environments {
		if strings.ContainsAny(strings.TrimSpace(environment), "*?") {
			return false
		}
	}
	for _, action := range rule.Actions {
		if action == model.ActionAdmin || action == model.ActionAll {
			return false
		}
	}
	return true
}

// ValidateRules validates a slice of policy rules fail-closed.
func ValidateRules(rules []model.PolicyRule) error {
	for index, rule := range rules {
		if rule.Effect != model.PolicyEffectAllow && rule.Effect != model.PolicyEffectDeny {
			return fmt.Errorf("%w: policy rule %d has invalid effect %q (must be allow or deny)", model.ErrInvalidInput, index, rule.Effect)
		}
		if len(rule.Projects) == 0 {
			return fmt.Errorf("%w: policy rule %d must specify at least one project", model.ErrInvalidInput, index)
		}
		for _, project := range rule.Projects {
			if strings.TrimSpace(project) == "" {
				return fmt.Errorf("%w: policy rule %d contains an empty project pattern", model.ErrInvalidInput, index)
			}
		}
		if len(rule.Environments) == 0 {
			return fmt.Errorf("%w: policy rule %d must specify at least one environment", model.ErrInvalidInput, index)
		}
		for _, environment := range rule.Environments {
			if strings.TrimSpace(environment) == "" {
				return fmt.Errorf("%w: policy rule %d contains an empty environment pattern", model.ErrInvalidInput, index)
			}
		}
		if len(rule.Paths) == 0 {
			return fmt.Errorf("%w: policy rule %d must specify at least one path", model.ErrInvalidInput, index)
		}
		for _, pathPattern := range rule.Paths {
			trimmedPath := strings.TrimSpace(pathPattern)
			if trimmedPath == "" {
				return fmt.Errorf("%w: policy rule %d contains an empty path pattern", model.ErrInvalidInput, index)
			}
			if !strings.HasPrefix(trimmedPath, "/") {
				return fmt.Errorf("%w: policy rule %d path pattern %q must start with '/'", model.ErrInvalidInput, index, pathPattern)
			}
			if strings.ContainsRune(trimmedPath, '\\') || strings.ContainsRune(trimmedPath, 0) {
				return fmt.Errorf("%w: policy rule %d path pattern %q contains disallowed characters", model.ErrInvalidInput, index, pathPattern)
			}
			for segment := range strings.SplitSeq(strings.Trim(trimmedPath, "/"), "/") {
				if segment == "." || segment == ".." {
					return fmt.Errorf("%w: policy rule %d path pattern %q contains invalid segment %q", model.ErrInvalidInput, index, pathPattern, segment)
				}
			}
		}
		if len(rule.Actions) == 0 {
			return fmt.Errorf("%w: policy rule %d must specify at least one action", model.ErrInvalidInput, index)
		}
		for _, action := range rule.Actions {
			if !model.ValidAction(action) {
				return fmt.Errorf("%w: policy rule %d has invalid action %q", model.ErrInvalidInput, index, action)
			}
		}
	}
	return nil
}

// ParsePolicyFlag parses shorthand CLI rule strings such as "uzirctl:prod:/**=read,list"
// or "uzirctl:prod:/uziredit/**=*" into a validated model.PolicyRule.
func ParsePolicyFlag(effect model.PolicyEffect, specification string) (model.PolicyRule, error) {
	if effect != model.PolicyEffectAllow && effect != model.PolicyEffectDeny {
		return model.PolicyRule{}, fmt.Errorf("%w: invalid policy effect %q", model.ErrInvalidInput, effect)
	}

	trimmed := strings.TrimSpace(specification)
	targetSpec, actionsSpec, found := strings.Cut(trimmed, "=")
	if !found || strings.TrimSpace(targetSpec) == "" || strings.TrimSpace(actionsSpec) == "" {
		return model.PolicyRule{}, fmt.Errorf("%w: policy rule %q must follow <project>:<env>:<path>=<actions>", model.ErrInvalidInput, specification)
	}

	parts := strings.SplitN(targetSpec, ":", 3)
	if len(parts) != 3 {
		return model.PolicyRule{}, fmt.Errorf("%w: policy target %q must follow <project>:<env>:<path>", model.ErrInvalidInput, targetSpec)
	}

	projects := splitCSV(parts[0])
	environments := splitCSV(parts[1])
	paths := splitCSV(parts[2])
	rawActions := splitCSV(actionsSpec)

	actions := make([]model.Action, 0, len(rawActions))
	for _, rawAction := range rawActions {
		actions = append(actions, model.Action(rawAction))
	}

	rule := model.PolicyRule{
		Effect:       effect,
		Projects:     projects,
		Environments: environments,
		Paths:        paths,
		Actions:      actions,
	}

	if err := ValidateRules([]model.PolicyRule{rule}); err != nil {
		return model.PolicyRule{}, err
	}
	return rule, nil
}

// MatchPathGlob matches a POSIX-style target path against a segment-aware glob pattern.
// Single "*" matches within one path segment; "**" matches zero or more path segments.
func MatchPathGlob(pattern, target string) bool {
	trimmedPattern := strings.TrimSpace(pattern)
	if trimmedPattern == "" {
		return false
	}

	patternSegments := splitPathSegments(trimmedPattern)
	targetSegments := splitPathSegments(normalizeTargetPath(target))

	patternCount := len(patternSegments)
	targetCount := len(targetSegments)

	// dp[p][t] reports whether patternSegments[p:] matches targetSegments[t:].
	dp := make([][]bool, patternCount+1)
	for index := range dp {
		dp[index] = make([]bool, targetCount+1)
	}
	dp[patternCount][targetCount] = true

	for patternIndex := patternCount - 1; patternIndex >= 0; patternIndex-- {
		if patternSegments[patternIndex] == "**" {
			dp[patternIndex][targetCount] = dp[patternIndex+1][targetCount]
		}
		for targetIndex := targetCount - 1; targetIndex >= 0; targetIndex-- {
			if patternSegments[patternIndex] == "**" {
				dp[patternIndex][targetIndex] = dp[patternIndex+1][targetIndex] || dp[patternIndex][targetIndex+1]
				continue
			}
			if MatchGlob(patternSegments[patternIndex], targetSegments[targetIndex]) {
				dp[patternIndex][targetIndex] = dp[patternIndex+1][targetIndex+1]
			}
		}
	}

	return dp[0][0]
}

// MatchGlob matches value against pattern where "*" matches any sequence of runes (including '/')
// and "?" matches any single rune.
func MatchGlob(pattern, value string) bool {
	patternRunes := []rune(pattern)
	valueRunes := []rune(value)

	patternIndex := 0
	valueIndex := 0
	starIndex := -1
	matchIndex := 0

	for valueIndex < len(valueRunes) {
		if patternIndex < len(patternRunes) && (patternRunes[patternIndex] == '?' || patternRunes[patternIndex] == valueRunes[valueIndex]) {
			patternIndex++
			valueIndex++
			continue
		}
		if patternIndex < len(patternRunes) && patternRunes[patternIndex] == '*' {
			starIndex = patternIndex
			matchIndex = valueIndex
			patternIndex++
			continue
		}
		if starIndex != -1 {
			patternIndex = starIndex + 1
			matchIndex++
			valueIndex = matchIndex
			continue
		}
		return false
	}

	for patternIndex < len(patternRunes) && patternRunes[patternIndex] == '*' {
		patternIndex++
	}
	return patternIndex == len(patternRunes)
}

func checkAllowedCIDRs(sourceIP string, allowedCIDRs []string) (bool, string) {
	addr, err := parseSourceIP(sourceIP)
	if err != nil {
		return false, err.Error()
	}

	unmapped := addr.Unmap()
	for _, entry := range allowedCIDRs {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			continue
		}
		if prefix, parseErr := netip.ParsePrefix(trimmed); parseErr == nil {
			if prefix.Contains(addr) || prefix.Contains(unmapped) {
				return true, ""
			}
			continue
		}
		if allowedAddr, parseErr := netip.ParseAddr(trimmed); parseErr == nil {
			if allowedAddr.Unmap() == unmapped {
				return true, ""
			}
		}
	}

	return false, fmt.Sprintf("source IP %s is not in allowed_cidrs", unmapped.String())
}

func parseSourceIP(rawSourceIP string) (netip.Addr, error) {
	trimmed := strings.TrimSpace(rawSourceIP)
	if trimmed == "" {
		return netip.Addr{}, fmt.Errorf("source IP is required by allowed_cidrs policy")
	}
	if addrPort, err := netip.ParseAddrPort(trimmed); err == nil {
		return addrPort.Addr(), nil
	}
	trimmed = strings.TrimPrefix(trimmed, "[")
	trimmed = strings.TrimSuffix(trimmed, "]")
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("source IP %q is invalid", rawSourceIP)
	}
	return addr, nil
}

func ruleMatches(rule model.PolicyRule, project, environment, targetPath string, action model.Action) bool {
	if !matchesAction(rule.Effect, rule.Actions, action) {
		return false
	}
	if !matchesAnyGlob(rule.Projects, project) {
		return false
	}
	if !matchesAnyGlob(rule.Environments, environment) {
		return false
	}
	for _, pathPattern := range rule.Paths {
		if MatchPathGlob(pathPattern, targetPath) {
			return true
		}
	}
	return false
}

func matchesAction(effect model.PolicyEffect, ruleActions []model.Action, requested model.Action) bool {
	for _, allowedAction := range ruleActions {
		if allowedAction == requested {
			return true
		}
		if allowedAction == model.ActionAll {
			// Wildcard actions grant all non-admin vault actions on allow rules,
			// while deny wildcard rules match every action including admin.
			if effect == model.PolicyEffectDeny || requested != model.ActionAdmin {
				return true
			}
		}
	}
	return false
}

func matchesAnyGlob(patterns []string, value string) bool {
	for _, pattern := range patterns {
		if MatchGlob(strings.TrimSpace(pattern), value) {
			return true
		}
	}
	return false
}

func normalizeTargetPath(rawPath string) string {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" || trimmed == "/" {
		return "/"
	}
	if !strings.HasPrefix(trimmed, "/") {
		trimmed = "/" + trimmed
	}
	trimmed = strings.TrimRight(trimmed, "/")
	if trimmed == "" {
		return "/"
	}
	return trimmed
}

func splitPathSegments(rawPath string) []string {
	trimmed := strings.Trim(strings.TrimSpace(rawPath), "/")
	if trimmed == "" {
		return nil
	}
	rawSegments := strings.Split(trimmed, "/")
	segments := make([]string, 0, len(rawSegments))
	for _, segment := range rawSegments {
		if segment != "" {
			segments = append(segments, segment)
		}
	}
	return segments
}

func splitCSV(raw string) []string {
	parts := strings.Split(raw, ",")
	values := make([]string, 0, len(parts))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			values = append(values, trimmed)
		}
	}
	return values
}

func cloneRule(rule model.PolicyRule) model.PolicyRule {
	return model.PolicyRule{
		Effect:       rule.Effect,
		Projects:     append([]string(nil), rule.Projects...),
		Environments: append([]string(nil), rule.Environments...),
		Paths:        append([]string(nil), rule.Paths...),
		Actions:      append([]model.Action(nil), rule.Actions...),
	}
}
