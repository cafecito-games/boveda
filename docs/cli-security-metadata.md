# Boveda CLI Security Metadata (`boveda describe --json`)

`boveda describe --json` publishes deterministic, offline, machine-readable security metadata for every executable Boveda CLI command. Agent harnesses, policy gates, and CI wrappers can inspect command effects, credential exposure, administrative requirements, and flag-conditional overrides before invoking any command.

## Generating the Schema

```bash
boveda describe --json
```

Schema generation runs completely offline: it never contacts a Boveda server, unlocks the local credential vault, reads or writes configuration files, or embeds runtime arguments, tokens, or environment-derived defaults.

A representative schema generated directly from the CLI's typed registry is committed at [docs/examples/describe-security-example.json](examples/describe-security-example.json).

## Top-Level Additive Fields

`boveda describe --json` preserves all pre-existing keys (`name`, `version`, `commit`, `date`, `exit_codes`, `environment_vars`, `global_flags`, `policy_actions`, `network_scopes`, `auth_types`, `export_formats`, `commands`) and adds:

- `security_schema_version` (`int`): Currently `1`.
- `command_aliases` (`map[string]string`): Maps alternate executable command paths (including hidden aliases such as `whoami` and Cobra subcommand aliases such as `auth profile rm` and `auth profile delete`) to their canonical command path.
- `internal_cobra_helpers` (`[]string`): Explicitly documents internal Cobra helper commands (`__complete`, `__completeNoDesc`, `completion`, `completion bash`, `completion fish`, `completion powershell`, `completion zsh`, `help`) that have no Boveda application effects.

Each executable command entry in `commands` (and nested `subcommands`) includes:

- `aliases` (`[]string`, optional): Sorted Cobra subcommand aliases when defined.
- `security` (`object`): Present on every executable command (`cmd.Runnable()`). Omitted on non-executable parent group commands.

## Command `security` Object

```json
{
  "mutates_state": true,
  "emits_credentials": true,
  "requires_admin": false,
  "supports_secure_output": true,
  "risk": "high",
  "effects": [
    "credential_access",
    "local_write"
  ],
  "conflicts": [
    {
      "reason": "cannot combine --raw with --out-file",
      "all_of": [
        { "flag": "raw", "bool": true },
        { "flag": "out-file", "present": true }
      ]
    }
  ],
  "overrides": [
    {
      "description": "With --out-file and without --raw, secret bytes are written atomically to a local file and stdout prints metadata only.",
      "all_of": [
        { "flag": "out-file", "present": true },
        { "flag": "raw", "bool": false }
      ],
      "mutates_state": true,
      "emits_credentials": false,
      "requires_admin": false,
      "supports_secure_output": true,
      "risk": "medium",
      "effects": [
        "credential_access",
        "local_write"
      ]
    },
    {
      "description": "Without --out-file, secret get emits the secret value to stdout.",
      "all_of": [
        { "flag": "out-file", "present": false }
      ],
      "mutates_state": false,
      "emits_credentials": true,
      "requires_admin": false,
      "supports_secure_output": true,
      "risk": "high",
      "effects": [
        "credential_access"
      ]
    }
  ]
}
```

### Field Definitions

| Field | Type | Meaning |
| --- | --- | --- |
| `mutates_state` | `bool` | Whether the command mutates local or remote state. Base value describes worst possible behavior across all modes. |
| `emits_credentials` | `bool` | Whether the command outputs secret values, bearer tokens, client secrets, QR credentials, or generated key material to stdout/console or child processes. |
| `requires_admin` | `bool` | Whether an administrative caller is required, independent of listener. |
| `supports_secure_output` | `bool` | Whether the command supports protected non-console delivery (for example `--out-file` or a token sink file). |
| `risk` | `string` | `"low"`, `"medium"`, or `"high"`. Base value is the worst-case risk across all modes. |
| `effects` | `[]string` | Deterministically sorted set of effect categories (see below). |
| `conflicts` | `[]object` | Optional ordered list of contradictory flag combinations rejected before override resolution. |
| `overrides` | `[]object` | Optional ordered list of flag-conditional classifications. First complete match wins. |
| `unknown` | `bool` | Omitted for classified commands; `true` when an unclassified or invalid executable command falls back to fail-closed unknown high-risk classification. |

### Risk Levels

- `high`: Direct secret/credential value exposure (`emits_credentials: true`), child process execution (`child_execution`), service/daemon control (`service_control`), destructive mutations (`destructive`), or identity/policy/auth access changes (`access_change`).
- `medium`: Non-destructive local or remote writes (`local_write`, `remote_write`) or protected credential delivery without console emission (for example `secret get --out-file`, `export --out-file`, `admin backup --out-file`, `agent --once`).
- `low`: Metadata-only reads (`metadata_read`) with no credential exposure and no state mutation.

### Effect Categories

Effects are classified orthogonally so consumers can gate specific capabilities independently:

- `metadata_read`: Reads non-secret local or remote metadata.
- `local_write`: Writes local files, configuration, profiles, credential vault entries, or token sinks.
- `remote_write`: Creates or updates remote state on a Boveda server.
- `destructive`: Permanently deletes, revokes, overwrites, rekeys, or restores state.
- `credential_access`: Accesses, mints, exchanges, exports, or handles secret values, tokens, client secrets, or encryption keys.
- `access_change`: Modifies identities, policies, OIDC trust, client secrets, or token revocation state.
- `service_control`: Starts or runs a long-lived service or token-broker daemon.
- `child_execution`: Spawns an external child process with injected secrets.
- `unknown`: Fail-closed sentinel emitted only for unclassified or invalid commands; safe consumers must deny execution.

## Predicate & Resolution Semantics

Consumers MUST follow this resolution order and fail closed on any error:

1. **Validate schema version**: Require `security_schema_version == 1`. Reject unknown or missing versions.
2. **Decode strictly**: Reject unknown predicate fields, unknown risk values, unknown effects (including `unknown`), or predicates referencing flags absent from the command's local flags and `global_flags`.
3. **Canonicalize command path**: Resolve aliases via `command_aliases` (for example `whoami -> auth whoami`, `auth profile rm -> auth profile remove`, `auth profile delete -> auth profile remove`) before lookup so alternate spellings can never lower risk.
4. **Check internal Cobra helpers**: Commands in `internal_cobra_helpers` have no Boveda application effects (`risk: "low"`, `effects: []`).
5. **Reject unclassified commands and unrecognized flags**: Any executable command missing a valid `security` block or marked `unknown: true` MUST be denied, and any caller-supplied flag absent from the command's local flags and `global_flags` MUST fail closed. Never infer safe behavior from help text.
6. **Evaluate `conflicts` first**: Each conflict specifies `all_of` predicates over registered local or inherited persistent flags. Conflict predicates may use `bool`, `present`, or `changed` (`{ "flag": "<name>", "changed": true|false }`, matching whether the flag was explicitly supplied on the command line even when its value is empty or whitespace, such as `secret set --stdin --value=""`). If every predicate in a conflict matches, deny execution immediately before checking `overrides`.
7. **Evaluate `overrides` in order**: Override predicates support only:
   - `{ "flag": "<name>", "bool": true|false }`: Matches the effective parsed boolean value of a `bool` flag (defaults to `false` when unset).
   - `{ "flag": "<name>", "present": true|false }`: Matches whether a flag has a non-empty effective value (for `string` flags, requires a non-empty trimmed value so `--out-file ""` never downgrades console exposure).
   The first override whose `all_of` predicates all match supplies the effective classification.
8. **Fallback to base**: If no override matches, use the command's base `security` classification (which always describes worst-case behavior).

## Versioning and Compatibility Guidance

- **Backward compatibility within `security_schema_version: 1`**:
  - Pre-existing `boveda describe --json` keys remain unchanged so older clients continue to decode them.
  - New commands, new flags, and new optional metadata fields may be added while keeping `security_schema_version: 1`, provided existing field semantics, risk definitions, effect names, and predicate kinds (`bool`, `present`, and conflict-only `changed`) do not change incompatibly.
  - Safe consumers encountering an unrecognized command, flag, effect, or predicate MUST fail closed and deny execution rather than guessing.
- **When `security_schema_version` must be incremented**:
  - Introducing a new predicate operator beyond `bool`, `present`, and conflict-only `changed`.
  - Changing override matching semantics (such as changing from ordered first-match `all_of` or relaxing conflict-before-override evaluation).
  - Renaming or removing existing `security` fields, risk levels, or effect identifiers.
- Consumers pinning `security_schema_version == 1` MUST deny execution when `security_schema_version` is missing or greater than `1` until updated to support the new version.
