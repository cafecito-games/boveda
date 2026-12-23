// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

var errSecurityModeConflict = errors.New("conflicting flags")

const (
	// SecuritySchemaVersion is the current machine-readable schema version for
	// command security metadata published by `boveda describe --json`.
	SecuritySchemaVersion = 1
)

// SecurityRisk classifies the worst-case or effective risk level of a CLI command.
type SecurityRisk string

const (
	SecurityRiskLow    SecurityRisk = "low"
	SecurityRiskMedium SecurityRisk = "medium"
	SecurityRiskHigh   SecurityRisk = "high"
)

// SecurityEffect categorizes distinct security-relevant effects of a CLI command.
type SecurityEffect string

const (
	EffectMetadataRead     SecurityEffect = "metadata_read"
	EffectLocalWrite       SecurityEffect = "local_write"
	EffectRemoteWrite      SecurityEffect = "remote_write"
	EffectDestructive      SecurityEffect = "destructive"
	EffectCredentialAccess SecurityEffect = "credential_access"
	EffectAccessChange     SecurityEffect = "access_change"
	EffectServiceControl   SecurityEffect = "service_control"
	EffectChildExecution   SecurityEffect = "child_execution"
	EffectUnknown          SecurityEffect = "unknown"
)

var validSecurityEffects = map[SecurityEffect]struct{}{
	EffectMetadataRead:     {},
	EffectLocalWrite:       {},
	EffectRemoteWrite:      {},
	EffectDestructive:      {},
	EffectCredentialAccess: {},
	EffectAccessChange:     {},
	EffectServiceControl:   {},
	EffectChildExecution:   {},
}

var internalCobraHelpers = map[string]struct{}{
	"__complete":            {},
	"__completeNoDesc":      {},
	"completion":            {},
	"completion bash":       {},
	"completion fish":       {},
	"completion powershell": {},
	"completion zsh":        {},
	"help":                  {},
}

// SecurityFlagPredicate matches an effective parsed flag by boolean value,
// non-empty value presence, or explicit CLI supply (changed).
// Exactly one of Bool, Present, or Changed must be set.
// Overrides may use only Bool or Present; Conflicts may also use Changed when
// the command rejects an explicitly supplied flag even if its value is empty.
type SecurityFlagPredicate struct {
	Flag    string `json:"flag"`
	Bool    *bool  `json:"bool,omitempty"`
	Present *bool  `json:"present,omitempty"`
	Changed *bool  `json:"changed,omitempty"`
}

// SecurityModeConflict describes a contradictory flag combination that must be
// rejected before evaluating conditional overrides.
type SecurityModeConflict struct {
	Reason string                  `json:"reason"`
	AllOf  []SecurityFlagPredicate `json:"all_of"`
}

// SecurityOverride describes a conditional security classification selected when
// all predicates in AllOf match. Overrides are evaluated in declared order and the
// first complete match wins.
type SecurityOverride struct {
	Description          string                  `json:"description,omitempty"`
	AllOf                []SecurityFlagPredicate `json:"all_of"`
	MutatesState         bool                    `json:"mutates_state"`
	EmitsCredentials     bool                    `json:"emits_credentials"`
	RequiresAdmin        bool                    `json:"requires_admin"`
	SupportsSecureOutput bool                    `json:"supports_secure_output"`
	Risk                 SecurityRisk            `json:"risk"`
	Effects              []SecurityEffect        `json:"effects"`
}

// CommandSecurityMetadata defines the base (worst-case) security metadata and
// conditional flag overrides for an executable CLI command.
type CommandSecurityMetadata struct {
	MutatesState         bool                   `json:"mutates_state"`
	EmitsCredentials     bool                   `json:"emits_credentials"`
	RequiresAdmin        bool                   `json:"requires_admin"`
	SupportsSecureOutput bool                   `json:"supports_secure_output"`
	Risk                 SecurityRisk           `json:"risk"`
	Effects              []SecurityEffect       `json:"effects"`
	Conflicts            []SecurityModeConflict `json:"conflicts,omitempty"`
	Overrides            []SecurityOverride     `json:"overrides,omitempty"`
	Unknown              bool                   `json:"unknown,omitempty"`
}

// ResolvedCommandSecurity is the effective security classification of a command
// invocation after canonicalizing aliases, checking conflicting modes, and
// evaluating conditional overrides against effective parsed flags.
type ResolvedCommandSecurity struct {
	Path                 string           `json:"path"`
	CanonicalPath        string           `json:"canonical_path"`
	MutatesState         bool             `json:"mutates_state"`
	EmitsCredentials     bool             `json:"emits_credentials"`
	RequiresAdmin        bool             `json:"requires_admin"`
	SupportsSecureOutput bool             `json:"supports_secure_output"`
	Risk                 SecurityRisk     `json:"risk"`
	Effects              []SecurityEffect `json:"effects"`
	MatchedOverrideIndex int              `json:"matched_override_index"`
	InternalCobraHelper  bool             `json:"internal_cobra_helper,omitempty"`
	Unknown              bool             `json:"unknown,omitempty"`
}

// FlagInputValue represents a parsed flag value supplied to offline schema resolution.
type FlagInputValue struct {
	Changed bool
	Value   string
}

// CommandSecurityRegistry is the single typed registry shared by `boveda describe`
// and runtime command security resolution.
type CommandSecurityRegistry struct {
	byCommand    map[*cobra.Command]CommandSecurityMetadata
	aliasCommand map[*cobra.Command]string
	byPath       map[string]CommandSecurityMetadata
	commandByKey map[string]*cobra.Command
	aliases      map[string]string
}

func newCommandSecurityRegistry() *CommandSecurityRegistry {
	return &CommandSecurityRegistry{
		byCommand:    make(map[*cobra.Command]CommandSecurityMetadata),
		aliasCommand: make(map[*cobra.Command]string),
		byPath:       make(map[string]CommandSecurityMetadata),
		commandByKey: make(map[string]*cobra.Command),
		aliases:      make(map[string]string),
	}
}

func flagBool(flagName string, value bool) SecurityFlagPredicate {
	return SecurityFlagPredicate{
		Flag: flagName,
		Bool: new(value),
	}
}

func flagPresent(flagName string, present bool) SecurityFlagPredicate {
	return SecurityFlagPredicate{
		Flag:    flagName,
		Present: new(present),
	}
}

func flagChanged(flagName string, changed bool) SecurityFlagPredicate {
	return SecurityFlagPredicate{
		Flag:    flagName,
		Changed: new(changed),
	}
}

// InternalCobraHelperPaths returns the sorted list of internal Cobra helper command
// paths that have no Boveda application effects.
func InternalCobraHelperPaths() []string {
	paths := make([]string, 0, len(internalCobraHelpers))
	for path := range internalCobraHelpers {
		paths = append(paths, path)
	}
	slices.Sort(paths)
	return paths
}

// IsInternalCobraHelper reports whether commandPath is an explicitly documented
// internal Cobra helper command with no Boveda application effects.
func IsInternalCobraHelper(commandPath string) bool {
	_, ok := internalCobraHelpers[normalizeCommandPath(commandPath)]
	return ok
}

// UnknownCommandSecurityMetadata returns the fail-closed high-risk classification
// used whenever an executable command is unclassified or has invalid metadata.
func UnknownCommandSecurityMetadata() CommandSecurityMetadata {
	return CommandSecurityMetadata{
		MutatesState:         true,
		EmitsCredentials:     true,
		RequiresAdmin:        true,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskHigh,
		Effects:              []SecurityEffect{EffectUnknown},
		Unknown:              true,
	}
}

// UnknownCommandSecurity returns a fail-closed high-risk ResolvedCommandSecurity
// that safe consumers must deny.
func UnknownCommandSecurity(commandPath string) ResolvedCommandSecurity {
	normalizedPath := normalizeCommandPath(commandPath)
	return ResolvedCommandSecurity{
		Path:                 normalizedPath,
		CanonicalPath:        normalizedPath,
		MutatesState:         true,
		EmitsCredentials:     true,
		RequiresAdmin:        true,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskHigh,
		Effects:              []SecurityEffect{EffectUnknown},
		MatchedOverrideIndex: -1,
		Unknown:              true,
	}
}

func internalCobraHelperResolution(commandPath string) ResolvedCommandSecurity {
	normalizedPath := normalizeCommandPath(commandPath)
	return ResolvedCommandSecurity{
		Path:                 normalizedPath,
		CanonicalPath:        normalizedPath,
		MutatesState:         false,
		EmitsCredentials:     false,
		RequiresAdmin:        false,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskLow,
		Effects:              []SecurityEffect{},
		MatchedOverrideIndex: -1,
		InternalCobraHelper:  true,
	}
}

// Register attaches typed security metadata to a Cobra command constructor.
func (registry *CommandSecurityRegistry) Register(cmd *cobra.Command, metadata CommandSecurityMetadata) {
	if registry == nil || cmd == nil {
		return
	}
	registry.byCommand[cmd] = cloneAndNormalizeMetadata(metadata)
}

// RegisterAlias marks cmd as an alias command whose canonical security behavior
// is defined by canonicalPath.
func (registry *CommandSecurityRegistry) RegisterAlias(cmd *cobra.Command, canonicalPath string) {
	if registry == nil || cmd == nil {
		return
	}
	delete(registry.byCommand, cmd)
	registry.aliasCommand[cmd] = normalizeCommandPath(canonicalPath)
}

// Index walks root and builds canonical path lookups and alias mappings.
func (registry *CommandSecurityRegistry) Index(root *cobra.Command) {
	if registry == nil || root == nil {
		return
	}
	clear(registry.byPath)
	clear(registry.commandByKey)
	clear(registry.aliases)

	var walk func(cmd *cobra.Command, ancestorVariants []string)
	walk = func(cmd *cobra.Command, ancestorVariants []string) {
		for _, subcommand := range cmd.Commands() {
			canonicalPath := commandRelativePath(subcommand)
			registry.commandByKey[canonicalPath] = subcommand

			if targetPath, isAlias := registry.aliasCommand[subcommand]; isAlias {
				registry.aliases[canonicalPath] = targetPath
			} else if metadata, ok := registry.byCommand[subcommand]; ok {
				registry.byPath[canonicalPath] = cloneAndNormalizeMetadata(metadata)
			}

			names := make([]string, 0, 1+len(subcommand.Aliases))
			names = append(names, subcommand.Name())
			for _, alias := range subcommand.Aliases {
				trimmed := strings.TrimSpace(alias)
				if trimmed != "" {
					names = append(names, trimmed)
				}
			}

			nextVariants := make([]string, 0, len(ancestorVariants)*len(names))
			for _, prefix := range ancestorVariants {
				for _, name := range names {
					variant := name
					if prefix != "" {
						variant = prefix + " " + name
					}
					nextVariants = append(nextVariants, variant)
					if variant != canonicalPath {
						target := canonicalPath
						if aliasTarget, isAlias := registry.aliasCommand[subcommand]; isAlias {
							target = aliasTarget
						}
						registry.aliases[variant] = target
					}
				}
			}

			walk(subcommand, nextVariants)
		}
	}

	walk(root, []string{""})
}

// CommandAliases returns a deterministic copy of all executable command path aliases
// mapped to their canonical command paths.
func (registry *CommandSecurityRegistry) CommandAliases() map[string]string {
	if registry == nil || len(registry.aliases) == 0 {
		return nil
	}
	result := make(map[string]string, len(registry.aliases))
	for aliasPath, targetPath := range registry.aliases {
		resolved := registry.CanonicalPath(targetPath)
		if _, exists := registry.byPath[resolved]; exists {
			result[aliasPath] = resolved
		}
	}
	if len(result) == 0 {
		return nil
	}
	return result
}

// CanonicalPath resolves alias chains to the canonical command path.
func (registry *CommandSecurityRegistry) CanonicalPath(commandPath string) string {
	current := normalizeCommandPath(commandPath)
	if registry == nil || current == "" {
		return current
	}
	visited := make(map[string]struct{}, 4)
	for {
		if _, seen := visited[current]; seen {
			return current
		}
		visited[current] = struct{}{}
		next, ok := registry.aliases[current]
		if !ok || next == "" || next == current {
			return current
		}
		current = next
	}
}

// Lookup returns the security metadata and canonical path for cmd.
func (registry *CommandSecurityRegistry) Lookup(cmd *cobra.Command) (CommandSecurityMetadata, string, bool) {
	if registry == nil || cmd == nil {
		return CommandSecurityMetadata{}, "", false
	}
	path := commandRelativePath(cmd)
	if aliasTarget, isAlias := registry.aliasCommand[cmd]; isAlias {
		canonical := registry.CanonicalPath(aliasTarget)
		if metadata, ok := registry.byPath[canonical]; ok {
			return cloneAndNormalizeMetadata(metadata), canonical, true
		}
		return CommandSecurityMetadata{}, canonical, false
	}
	if metadata, ok := registry.byCommand[cmd]; ok {
		return cloneAndNormalizeMetadata(metadata), path, true
	}
	return registry.LookupByPath(path)
}

// LookupByPath returns the security metadata and canonical path for commandPath,
// resolving aliases to their canonical command.
func (registry *CommandSecurityRegistry) LookupByPath(commandPath string) (CommandSecurityMetadata, string, bool) {
	if registry == nil {
		return CommandSecurityMetadata{}, normalizeCommandPath(commandPath), false
	}
	canonical := registry.CanonicalPath(commandPath)
	metadata, ok := registry.byPath[canonical]
	if !ok {
		return CommandSecurityMetadata{}, canonical, false
	}
	return cloneAndNormalizeMetadata(metadata), canonical, true
}

// Resolve computes the effective security classification for cmd using its parsed
// local and inherited Cobra flags. Any unclassified command, invalid metadata,
// missing flag predicate, or conflicting mode fails closed by returning an error
// alongside an explicit unknown high-risk classification.
func (registry *CommandSecurityRegistry) Resolve(cmd *cobra.Command) (ResolvedCommandSecurity, error) {
	if cmd == nil {
		return UnknownCommandSecurity(""), errors.New("cannot resolve security metadata for nil command")
	}
	path := commandRelativePath(cmd)
	if IsInternalCobraHelper(path) {
		return internalCobraHelperResolution(path), nil
	}
	if registry == nil {
		return UnknownCommandSecurity(path), fmt.Errorf("security registry is nil for command %q", path)
	}

	metadata, canonicalPath, ok := registry.Lookup(cmd)
	if !ok {
		return UnknownCommandSecurity(path), fmt.Errorf("executable command %q has no registered security metadata", path)
	}

	resolved, err := resolveCommandMetadataWithLookup(
		path,
		canonicalPath,
		metadata,
		func(flagName string) (flagSpec, FlagInputValue, bool) {
			flag := lookupCommandFlag(cmd, flagName)
			if flag == nil {
				return flagSpec{}, FlagInputValue{}, false
			}
			return flagSpec{
					name:     flag.Name,
					flagType: flag.Value.Type(),
				}, FlagInputValue{
					Changed: flag.Changed,
					Value:   flag.Value.String(),
				}, true
		},
	)
	if err != nil {
		return UnknownCommandSecurity(path), err
	}
	return resolved, nil
}

// ResolveWithFlags resolves security metadata for commandPath using an explicit
// pflag.FlagSet. Aliases are resolved to their canonical command path.
func (registry *CommandSecurityRegistry) ResolveWithFlags(commandPath string, flags *pflag.FlagSet) (ResolvedCommandSecurity, error) {
	normalizedPath := normalizeCommandPath(commandPath)
	if IsInternalCobraHelper(normalizedPath) {
		return internalCobraHelperResolution(normalizedPath), nil
	}
	if registry == nil {
		return UnknownCommandSecurity(normalizedPath), fmt.Errorf("security registry is nil for command %q", normalizedPath)
	}
	metadata, canonicalPath, ok := registry.LookupByPath(normalizedPath)
	if !ok {
		return UnknownCommandSecurity(normalizedPath), fmt.Errorf("command %q has no registered security metadata", normalizedPath)
	}
	if flags != nil {
		if targetCmd := registry.commandByKey[canonicalPath]; targetCmd != nil {
			var unknownFlag string
			flags.Visit(func(flag *pflag.Flag) {
				if unknownFlag == "" && lookupCommandFlag(targetCmd, flag.Name) == nil {
					unknownFlag = flag.Name
				}
			})
			if unknownFlag != "" {
				return UnknownCommandSecurity(normalizedPath), fmt.Errorf("command %q received unrecognized flag %q", canonicalPath, unknownFlag)
			}
		}
	}
	return ResolveMetadataWithFlags(normalizedPath, canonicalPath, metadata, flags)
}

// ResolveMetadataWithFlags validates metadata and evaluates conflicts and overrides
// against flags, failing closed on any invalid metadata, missing flag, or conflict.
func ResolveMetadataWithFlags(
	commandPath string,
	canonicalPath string,
	metadata CommandSecurityMetadata,
	flags *pflag.FlagSet,
) (ResolvedCommandSecurity, error) {
	normalizedPath := normalizeCommandPath(commandPath)
	normalizedCanonical := normalizeCommandPath(canonicalPath)
	if normalizedCanonical == "" {
		normalizedCanonical = normalizedPath
	}

	resolved, err := resolveCommandMetadataWithLookup(
		normalizedPath,
		normalizedCanonical,
		metadata,
		func(flagName string) (flagSpec, FlagInputValue, bool) {
			if flags == nil {
				return flagSpec{}, FlagInputValue{}, false
			}
			flag := flags.Lookup(flagName)
			if flag == nil {
				return flagSpec{}, FlagInputValue{}, false
			}
			return flagSpec{
					name:     flag.Name,
					flagType: flag.Value.Type(),
				}, FlagInputValue{
					Changed: flag.Changed,
					Value:   flag.Value.String(),
				}, true
		},
	)
	if err != nil {
		return UnknownCommandSecurity(normalizedPath), err
	}
	return resolved, nil
}

// ValidateCommandTree verifies that every executable command in root (including
// hidden commands, aliases, and Cobra built-in helpers) is classified or explicitly
// documented as an internal Cobra helper, and that every security metadata invariant
// and flag predicate validates cleanly against registered Cobra flags.
func (registry *CommandSecurityRegistry) ValidateCommandTree(root *cobra.Command) error {
	if root == nil {
		return errors.New("root command is nil")
	}
	if registry == nil {
		return errors.New("security registry is nil")
	}

	var errs []error
	for aliasCmd, targetPath := range registry.aliasCommand {
		aliasPath := commandRelativePath(aliasCmd)
		canonical := registry.CanonicalPath(targetPath)
		if _, ok := registry.byPath[canonical]; !ok {
			errs = append(errs, fmt.Errorf("alias command %q references unknown canonical target %q", aliasPath, targetPath))
		}
	}

	var walk func(cmd *cobra.Command)
	walk = func(cmd *cobra.Command) {
		for _, subcommand := range cmd.Commands() {
			path := commandRelativePath(subcommand)
			if subcommand.Runnable() {
				if IsInternalCobraHelper(path) {
					walk(subcommand)
					continue
				}
				metadata, canonicalPath, ok := registry.Lookup(subcommand)
				if !ok {
					errs = append(errs, fmt.Errorf("unclassified executable command %q", path))
				} else {
					if err := ValidateCommandSecurityMetadata(canonicalPath, metadata, func(flagName string) (string, bool) {
						flag := lookupCommandFlag(subcommand, flagName)
						if flag == nil {
							return "", false
						}
						return flag.Value.Type(), true
					}); err != nil {
						errs = append(errs, fmt.Errorf("command %q (canonical %q): %w", path, canonicalPath, err))
					}
				}
			}
			walk(subcommand)
		}
	}

	walk(root)
	return errors.Join(errs...)
}

// ValidateCommandSecurityMetadata checks all structural, invariant, and flag-predicate
// requirements for metadata. If flagTypeLookup is non-nil, every predicate flag must
// exist and match the expected flag type.
func ValidateCommandSecurityMetadata(
	commandPath string,
	metadata CommandSecurityMetadata,
	flagTypeLookup func(flagName string) (flagType string, exists bool),
) error {
	if metadata.Unknown {
		return fmt.Errorf("command %q is marked unknown", commandPath)
	}
	if err := validateSecurityClassification(
		commandPath+" base",
		metadata.MutatesState,
		metadata.EmitsCredentials,
		metadata.Risk,
		metadata.Effects,
	); err != nil {
		return err
	}

	baseEffects := make(map[SecurityEffect]struct{}, len(metadata.Effects))
	for _, effect := range metadata.Effects {
		baseEffects[effect] = struct{}{}
	}

	for index, conflict := range metadata.Conflicts {
		if strings.TrimSpace(conflict.Reason) == "" {
			return fmt.Errorf("conflict[%d]: reason must not be empty", index)
		}
		if len(conflict.AllOf) < 2 {
			return fmt.Errorf("conflict[%d]: all_of must require at least two predicates", index)
		}
		for predIndex, predicate := range conflict.AllOf {
			if err := validateFlagPredicate(predicate, flagTypeLookup, true); err != nil {
				return fmt.Errorf("conflict[%d].all_of[%d]: %w", index, predIndex, err)
			}
		}
	}

	for index, override := range metadata.Overrides {
		if len(override.AllOf) == 0 {
			return fmt.Errorf("override[%d]: all_of must not be empty", index)
		}
		for predIndex, predicate := range override.AllOf {
			if err := validateFlagPredicate(predicate, flagTypeLookup, false); err != nil {
				return fmt.Errorf("override[%d].all_of[%d]: %w", index, predIndex, err)
			}
		}
		if err := validateSecurityClassification(
			fmt.Sprintf("%s override[%d]", commandPath, index),
			override.MutatesState,
			override.EmitsCredentials,
			override.Risk,
			override.Effects,
		); err != nil {
			return err
		}

		// Base booleans, risk, and effects must describe worst possible behavior.
		if securityRiskRank(override.Risk) > securityRiskRank(metadata.Risk) {
			return fmt.Errorf("override[%d]: risk %q exceeds base risk %q", index, override.Risk, metadata.Risk)
		}
		if override.MutatesState && !metadata.MutatesState {
			return fmt.Errorf("override[%d]: mutates_state=true exceeds base mutates_state=false", index)
		}
		if override.EmitsCredentials && !metadata.EmitsCredentials {
			return fmt.Errorf("override[%d]: emits_credentials=true exceeds base emits_credentials=false", index)
		}
		if override.RequiresAdmin && !metadata.RequiresAdmin {
			return fmt.Errorf("override[%d]: requires_admin=true exceeds base requires_admin=false", index)
		}
		for _, effect := range override.Effects {
			if _, ok := baseEffects[effect]; !ok {
				return fmt.Errorf("override[%d]: effect %q is not present in base effects", index, effect)
			}
		}
	}

	return nil
}

// DecodeAndValidateDescribeSchema strictly decodes a `boveda describe --json` payload,
// rejecting unknown fields, unsupported security schema versions, invalid effects,
// unknown predicates, or predicates referencing unregistered flags.
func DecodeAndValidateDescribeSchema(raw []byte) (describeSchema, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()

	var schema describeSchema
	if err := decoder.Decode(&schema); err != nil {
		return describeSchema{}, fmt.Errorf("decode describe schema: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return describeSchema{}, errors.New("decode describe schema: unexpected trailing JSON data")
	}
	if err := ValidateDescribeSchema(schema); err != nil {
		return describeSchema{}, err
	}
	return schema, nil
}

// ValidateDescribeSchema verifies schema version, command security metadata, aliases,
// and flag predicates against the flags declared in schema.
func ValidateDescribeSchema(schema describeSchema) error {
	if schema.SecuritySchemaVersion != SecuritySchemaVersion {
		return fmt.Errorf(
			"unsupported security_schema_version %d (expected %d)",
			schema.SecuritySchemaVersion,
			SecuritySchemaVersion,
		)
	}

	globalFlags := make(map[string]flagSchema, len(schema.GlobalFlags))
	for _, flag := range schema.GlobalFlags {
		globalFlags[flag.Name] = flag
	}

	commandMap := make(map[string]commandSchema)
	var collect func(commands []commandSchema) error
	collect = func(commands []commandSchema) error {
		for _, entry := range commands {
			path := normalizeCommandPath(entry.Path)
			if path == "" {
				return errors.New("command entry has empty path")
			}
			if _, duplicate := commandMap[path]; duplicate {
				return fmt.Errorf("duplicate command path %q in describe schema", path)
			}
			commandMap[path] = entry

			if entry.Security != nil {
				localFlags := make(map[string]flagSchema, len(entry.Flags))
				for _, flag := range entry.Flags {
					localFlags[flag.Name] = flag
				}
				if err := ValidateCommandSecurityMetadata(path, *entry.Security, func(flagName string) (string, bool) {
					if local, ok := localFlags[flagName]; ok {
						return local.Type, true
					}
					if global, ok := globalFlags[flagName]; ok {
						return global.Type, true
					}
					return "", false
				}); err != nil {
					return fmt.Errorf("command %q: %w", path, err)
				}
			}

			if err := collect(entry.Subcommands); err != nil {
				return err
			}
		}
		return nil
	}

	if err := collect(schema.Commands); err != nil {
		return err
	}

	for aliasPath, targetPath := range schema.CommandAliases {
		normalizedAlias := normalizeCommandPath(aliasPath)
		normalizedTarget := normalizeCommandPath(targetPath)
		if normalizedAlias == "" || normalizedTarget == "" {
			return fmt.Errorf("invalid command alias mapping %q -> %q", aliasPath, targetPath)
		}
		target, exists := commandMap[normalizedTarget]
		if !exists || target.Security == nil {
			return fmt.Errorf("command alias %q points to unclassified target %q", aliasPath, targetPath)
		}
	}

	return nil
}

// ResolveDescribeSchemaCommand resolves the effective security classification of
// commandPath using a decoded describeSchema and caller-supplied flag values.
// Any unknown schema version, missing command, invalid metadata, missing flag, or
// conflicting mode fails closed by returning an error and UnknownCommandSecurity.
func ResolveDescribeSchemaCommand(
	schema describeSchema,
	commandPath string,
	flagValues map[string]FlagInputValue,
) (ResolvedCommandSecurity, error) {
	normalizedPath := normalizeCommandPath(commandPath)
	if err := ValidateDescribeSchema(schema); err != nil {
		return UnknownCommandSecurity(normalizedPath), err
	}
	if IsInternalCobraHelper(normalizedPath) {
		return internalCobraHelperResolution(normalizedPath), nil
	}

	canonicalPath := canonicalizeSchemaAlias(schema.CommandAliases, normalizedPath)
	entry, found := findSchemaCommand(schema.Commands, canonicalPath)
	if !found || entry.Security == nil {
		return UnknownCommandSecurity(normalizedPath), fmt.Errorf("command %q (canonical %q) is not classified in describe schema", normalizedPath, canonicalPath)
	}

	globalFlags := make(map[string]flagSchema, len(schema.GlobalFlags))
	for _, flag := range schema.GlobalFlags {
		globalFlags[flag.Name] = flag
	}
	localFlags := make(map[string]flagSchema, len(entry.Flags))
	for _, flag := range entry.Flags {
		localFlags[flag.Name] = flag
	}

	// Fail closed on any caller-supplied flag absent from the schema's local and global flags.
	if len(flagValues) > 0 {
		suppliedNames := make([]string, 0, len(flagValues))
		for flagName := range flagValues {
			suppliedNames = append(suppliedNames, flagName)
		}
		slices.Sort(suppliedNames)
		for _, flagName := range suppliedNames {
			if _, isLocal := localFlags[flagName]; isLocal {
				continue
			}
			if _, isGlobal := globalFlags[flagName]; isGlobal {
				continue
			}
			return UnknownCommandSecurity(normalizedPath), fmt.Errorf(
				"command %q received unrecognized flag %q not declared in describe schema",
				canonicalPath,
				flagName,
			)
		}
	}

	resolved, err := resolveCommandMetadataWithLookup(
		normalizedPath,
		canonicalPath,
		*entry.Security,
		func(flagName string) (flagSpec, FlagInputValue, bool) {
			var declared flagSchema
			if local, ok := localFlags[flagName]; ok {
				declared = local
			} else if global, ok := globalFlags[flagName]; ok {
				declared = global
			} else {
				return flagSpec{}, FlagInputValue{}, false
			}

			input, provided := flagValues[flagName]
			if !provided {
				input = FlagInputValue{
					Changed: false,
					Value:   declared.Default,
				}
			}
			return flagSpec{
				name:     declared.Name,
				flagType: declared.Type,
			}, input, true
		},
	)
	if err != nil {
		return UnknownCommandSecurity(normalizedPath), err
	}
	return resolved, nil
}

type flagSpec struct {
	name     string
	flagType string
}

func resolveCommandMetadataWithLookup(
	commandPath string,
	canonicalPath string,
	metadata CommandSecurityMetadata,
	lookup func(flagName string) (flagSpec, FlagInputValue, bool),
) (ResolvedCommandSecurity, error) {
	normalized := cloneAndNormalizeMetadata(metadata)
	if err := ValidateCommandSecurityMetadata(canonicalPath, normalized, func(flagName string) (string, bool) {
		spec, _, ok := lookup(flagName)
		if !ok {
			return "", false
		}
		return spec.flagType, true
	}); err != nil {
		return UnknownCommandSecurity(commandPath), err
	}

	// Reject conflicting modes before override resolution.
	for _, conflict := range normalized.Conflicts {
		matched, err := predicatesMatchAll(conflict.AllOf, lookup, true)
		if err != nil {
			return UnknownCommandSecurity(commandPath), err
		}
		if matched {
			return UnknownCommandSecurity(commandPath), fmt.Errorf("%w for %q: %s", errSecurityModeConflict, canonicalPath, conflict.Reason)
		}
	}

	for index, override := range normalized.Overrides {
		matched, err := predicatesMatchAll(override.AllOf, lookup, false)
		if err != nil {
			return UnknownCommandSecurity(commandPath), err
		}
		if matched {
			return ResolvedCommandSecurity{
				Path:                 commandPath,
				CanonicalPath:        canonicalPath,
				MutatesState:         override.MutatesState,
				EmitsCredentials:     override.EmitsCredentials,
				RequiresAdmin:        override.RequiresAdmin,
				SupportsSecureOutput: override.SupportsSecureOutput,
				Risk:                 override.Risk,
				Effects:              slices.Clone(override.Effects),
				MatchedOverrideIndex: index,
			}, nil
		}
	}

	return ResolvedCommandSecurity{
		Path:                 commandPath,
		CanonicalPath:        canonicalPath,
		MutatesState:         normalized.MutatesState,
		EmitsCredentials:     normalized.EmitsCredentials,
		RequiresAdmin:        normalized.RequiresAdmin,
		SupportsSecureOutput: normalized.SupportsSecureOutput,
		Risk:                 normalized.Risk,
		Effects:              slices.Clone(normalized.Effects),
		MatchedOverrideIndex: -1,
	}, nil
}

func predicatesMatchAll(
	predicates []SecurityFlagPredicate,
	lookup func(flagName string) (flagSpec, FlagInputValue, bool),
	allowChanged bool,
) (bool, error) {
	for _, predicate := range predicates {
		matched, err := evaluateFlagPredicate(predicate, lookup, allowChanged)
		if err != nil {
			return false, err
		}
		if !matched {
			return false, nil
		}
	}
	return true, nil
}

func evaluateFlagPredicate(
	predicate SecurityFlagPredicate,
	lookup func(flagName string) (flagSpec, FlagInputValue, bool),
	allowChanged bool,
) (bool, error) {
	spec, input, exists := lookup(predicate.Flag)
	if !exists {
		return false, fmt.Errorf("predicate references unregistered flag %q", predicate.Flag)
	}
	if err := validateFlagPredicate(predicate, func(flagName string) (string, bool) {
		if flagName == spec.name {
			return spec.flagType, true
		}
		return "", false
	}, allowChanged); err != nil {
		return false, err
	}

	if predicate.Bool != nil {
		raw := strings.TrimSpace(input.Value)
		if raw == "" {
			raw = "false"
		}
		parsed, err := strconv.ParseBool(raw)
		if err != nil {
			return false, fmt.Errorf("invalid boolean value %q for flag %q: %w", input.Value, predicate.Flag, err)
		}
		return parsed == *predicate.Bool, nil
	}

	if predicate.Changed != nil {
		return input.Changed == *predicate.Changed, nil
	}

	present := isFlagInputPresent(spec.flagType, input)
	return present == *predicate.Present, nil
}

func isFlagInputPresent(flagType string, input FlagInputValue) bool {
	if !input.Changed {
		return false
	}
	switch flagType {
	case "string":
		return strings.TrimSpace(input.Value) != ""
	case "stringSlice", "stringArray":
		trimmed := strings.TrimSpace(input.Value)
		return trimmed != "" && trimmed != "[]"
	default:
		return true
	}
}

func validateFlagPredicate(
	predicate SecurityFlagPredicate,
	flagTypeLookup func(flagName string) (flagType string, exists bool),
	allowChanged bool,
) error {
	if strings.TrimSpace(predicate.Flag) == "" {
		return errors.New("predicate flag name must not be empty")
	}
	if predicate.Flag != strings.TrimSpace(predicate.Flag) {
		return fmt.Errorf("predicate flag name %q contains leading or trailing whitespace", predicate.Flag)
	}
	setCount := 0
	if predicate.Bool != nil {
		setCount++
	}
	if predicate.Present != nil {
		setCount++
	}
	if predicate.Changed != nil {
		if !allowChanged {
			return fmt.Errorf("changed predicate for flag %q is only valid in conflicts", predicate.Flag)
		}
		setCount++
	}
	if setCount != 1 {
		return fmt.Errorf("predicate for flag %q must set exactly one of bool, present, or changed", predicate.Flag)
	}
	if flagTypeLookup != nil {
		flagType, exists := flagTypeLookup(predicate.Flag)
		if !exists {
			return fmt.Errorf("predicate references unknown flag %q", predicate.Flag)
		}
		if predicate.Bool != nil && flagType != "bool" {
			return fmt.Errorf("bool predicate for flag %q requires bool flag type, got %q", predicate.Flag, flagType)
		}
	}
	return nil
}

func validateSecurityClassification(
	label string,
	mutatesState bool,
	emitsCredentials bool,
	risk SecurityRisk,
	effects []SecurityEffect,
) error {
	if securityRiskRank(risk) == 0 {
		return fmt.Errorf("%s: invalid risk %q", label, risk)
	}

	seen := make(map[SecurityEffect]struct{}, len(effects))
	for _, effect := range effects {
		if _, valid := validSecurityEffects[effect]; !valid {
			return fmt.Errorf("%s: invalid security effect %q", label, effect)
		}
		if _, duplicate := seen[effect]; duplicate {
			return fmt.Errorf("%s: duplicate security effect %q", label, effect)
		}
		seen[effect] = struct{}{}
	}

	hasEffect := func(effect SecurityEffect) bool {
		_, ok := seen[effect]
		return ok
	}

	if emitsCredentials {
		if risk != SecurityRiskHigh {
			return fmt.Errorf("%s: emits_credentials=true requires risk %q, got %q", label, SecurityRiskHigh, risk)
		}
		if !hasEffect(EffectCredentialAccess) {
			return fmt.Errorf("%s: emits_credentials=true requires %q effect", label, EffectCredentialAccess)
		}
	}

	for _, highRiskEffect := range []SecurityEffect{
		EffectChildExecution,
		EffectServiceControl,
		EffectDestructive,
		EffectAccessChange,
	} {
		if hasEffect(highRiskEffect) && risk != SecurityRiskHigh {
			return fmt.Errorf("%s: effect %q requires risk %q, got %q", label, highRiskEffect, SecurityRiskHigh, risk)
		}
	}

	if hasEffect(EffectDestructive) && !mutatesState {
		return fmt.Errorf("%s: effect %q requires mutates_state=true", label, EffectDestructive)
	}

	if (hasEffect(EffectLocalWrite) || hasEffect(EffectRemoteWrite)) && !mutatesState {
		return fmt.Errorf("%s: write effect requires mutates_state=true", label)
	}

	if mutatesState {
		if securityRiskRank(risk) < securityRiskRank(SecurityRiskMedium) {
			return fmt.Errorf("%s: mutates_state=true requires risk >= %q, got %q", label, SecurityRiskMedium, risk)
		}
		if !hasEffect(EffectLocalWrite) &&
			!hasEffect(EffectRemoteWrite) &&
			!hasEffect(EffectDestructive) &&
			!hasEffect(EffectAccessChange) &&
			!hasEffect(EffectServiceControl) {
			return fmt.Errorf("%s: mutates_state=true requires at least one mutating effect", label)
		}
	}

	if hasEffect(EffectCredentialAccess) && securityRiskRank(risk) < securityRiskRank(SecurityRiskMedium) {
		return fmt.Errorf("%s: effect %q requires risk >= %q, got %q", label, EffectCredentialAccess, SecurityRiskMedium, risk)
	}

	return nil
}

func securityRiskRank(risk SecurityRisk) int {
	switch risk {
	case SecurityRiskLow:
		return 1
	case SecurityRiskMedium:
		return 2
	case SecurityRiskHigh:
		return 3
	default:
		return 0
	}
}

func cloneAndNormalizeMetadata(metadata CommandSecurityMetadata) CommandSecurityMetadata {
	copied := metadata
	copied.Effects = normalizeEffects(metadata.Effects)

	if len(metadata.Conflicts) > 0 {
		copied.Conflicts = make([]SecurityModeConflict, len(metadata.Conflicts))
		for index, conflict := range metadata.Conflicts {
			copied.Conflicts[index] = SecurityModeConflict{
				Reason: conflict.Reason,
				AllOf:  clonePredicates(conflict.AllOf),
			}
		}
	}

	if len(metadata.Overrides) > 0 {
		copied.Overrides = make([]SecurityOverride, len(metadata.Overrides))
		for index, override := range metadata.Overrides {
			copiedOverride := override
			copiedOverride.AllOf = clonePredicates(override.AllOf)
			copiedOverride.Effects = normalizeEffects(override.Effects)
			copied.Overrides[index] = copiedOverride
		}
	}

	return copied
}

func normalizeEffects(effects []SecurityEffect) []SecurityEffect {
	if len(effects) == 0 {
		return []SecurityEffect{}
	}
	result := make([]SecurityEffect, 0, len(effects))
	for _, effect := range effects {
		if !slices.Contains(result, effect) {
			result = append(result, effect)
		}
	}
	slices.Sort(result)
	return result
}

func clonePredicates(predicates []SecurityFlagPredicate) []SecurityFlagPredicate {
	if len(predicates) == 0 {
		return nil
	}
	result := make([]SecurityFlagPredicate, len(predicates))
	for index, predicate := range predicates {
		copied := SecurityFlagPredicate{
			Flag: predicate.Flag,
		}
		if predicate.Bool != nil {
			value := *predicate.Bool
			copied.Bool = &value
		}
		if predicate.Present != nil {
			value := *predicate.Present
			copied.Present = &value
		}
		if predicate.Changed != nil {
			value := *predicate.Changed
			copied.Changed = &value
		}
		result[index] = copied
	}
	return result
}

func lookupCommandFlag(cmd *cobra.Command, name string) *pflag.Flag {
	if cmd == nil {
		return nil
	}
	if flag := cmd.Flags().Lookup(name); flag != nil {
		return flag
	}
	return cmd.InheritedFlags().Lookup(name)
}

func commandRelativePath(cmd *cobra.Command) string {
	if cmd == nil {
		return ""
	}
	path := strings.TrimSpace(strings.TrimPrefix(cmd.CommandPath(), "boveda"))
	if path == "" {
		path = cmd.Name()
	}
	return normalizeCommandPath(path)
}

func normalizeCommandPath(path string) string {
	return strings.Join(strings.Fields(strings.TrimSpace(path)), " ")
}

func canonicalizeSchemaAlias(aliases map[string]string, commandPath string) string {
	current := normalizeCommandPath(commandPath)
	if len(aliases) == 0 || current == "" {
		return current
	}
	visited := make(map[string]struct{}, 4)
	for {
		if _, seen := visited[current]; seen {
			return current
		}
		visited[current] = struct{}{}
		next, ok := aliases[current]
		if !ok || next == "" || next == current {
			return current
		}
		current = normalizeCommandPath(next)
	}
}

func findSchemaCommand(commands []commandSchema, targetPath string) (commandSchema, bool) {
	for _, entry := range commands {
		if normalizeCommandPath(entry.Path) == targetPath {
			return entry, true
		}
		if found, ok := findSchemaCommand(entry.Subcommands, targetPath); ok {
			return found, true
		}
	}
	return commandSchema{}, false
}
