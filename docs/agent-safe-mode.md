# Agent-Safe Execution Mode (`--agent-safe` / `BOVEDA_AGENT_SAFE`)

Bóveda provides an opt-in, fail-closed CLI execution mode (`--agent-safe` or `BOVEDA_AGENT_SAFE=1`) designed for unattended AI agent sessions and restricted automation. When active, the CLI permits only known metadata queries, policy simulations, and redacted change previews by default; every other operation is denied before unsafe effects unless explicitly authorized by an operator-owned policy file.

> **Defense in depth:** `--agent-safe` is an opt-in local CLI guardrail that prevents accidental secret exposure and unintended writes. When an agent controls its own process or can invoke the HTTP API directly, pair it with server-enforced [Restricted Agent Identities (`agent_access`)](restricted-agent-identities.md).

## Activation

Enable agent-safe mode with either the persistent `--agent-safe` flag or the `BOVEDA_AGENT_SAFE` environment variable:

- Accepted boolean values (case-insensitive): `1`, `0`, `true`, `false`.
- **Either affirmative source enables the mode.**
- **Explicit false cannot override an enabled environment:** `BOVEDA_AGENT_SAFE=1 boveda --agent-safe=false ...` remains in agent-safe mode.
- **Malformed enablement fails closed:** any unrecognized value (for example `BOVEDA_AGENT_SAFE=yes` or `--agent-safe=maybe`) terminates with exit code `2` and a sanitized `agent_safe_invalid_enablement` error before authentication, secret retrieval, process spawn, or state mutation.

## Pre-Authentication Rejections

Before initializing debug logging, unlocking profile credentials, or contacting any server, agent-safe mode rejects:

- **Inline secrets:** `--value`, `--client-secret`, `--new-kek`, `BOVEDA_CLIENT_SECRET`, `BOVEDA_KEK`, `BOVEDA_VAULT_PASSPHRASE`
- **Literal tokens:** `--token`, `--jwt`, `--infisical-token`, `BOVEDA_TOKEN`, `BOVEDA_OIDC_JWT`, `BOVEDA_BOOTSTRAP_ADMIN_TOKEN`
- **Unsafe output / exposure flags:** `--raw`, `--reveal`, `--include-values`, `--qr`, `--stdout`, `--allow-unsafe-env-names`, `--allow-tracked`
- **Debug logging:** `--log-level debug`
- **Unsafe `run` options:** `--recursive`, `--no-inherit-env=false`
- **Conflicting flags:** evaluated directly from the shared [`boveda describe --json`](cli-security-metadata.md) security registry (`#85`)
- **HTTP redirects:** all HTTP clients in agent-safe mode disable automatic redirects fail-closed (`agent_safe_redirect_denied`)

Authenticate in agent-safe mode using `--token-file` / `BOVEDA_TOKEN_FILE` (for example from `boveda agent`), a saved vaulted profile (`--profile` / `BOVEDA_PROFILE`), or GitHub Actions OIDC (`--identity-id` / `BOVEDA_IDENTITY_ID`).

## Default-Allowed Operations (No Policy File Required)

When the operator policy file is absent, agent-safe mode permits only these read-only / preview operations (verified against `#85` command security metadata at Cobra dispatch, including aliases and flags in any position):

| Command | Canonical Path | Notes |
| --- | --- | --- |
| `boveda version` | `version` | Offline build metadata |
| `boveda describe` | `describe` | Offline CLI & security schema |
| `boveda doctor security` | `doctor security` | Read-only security diagnostics |
| `boveda auth whoami` / `boveda whoami` | `auth whoami` | Active identity, listener, and policy summary |
| `boveda folder list` | `folder list` | Folder metadata only |
| `boveda secret list` | `secret list` | Metadata only (`--reveal` denied) |
| `boveda secret versions` | `secret versions` | Metadata only (`--reveal` / `--include-values` denied) |
| `boveda identity policy check` | `identity policy check` | Dry-run path/operation policy simulation |
| `boveda identity oidc test` | `identity oidc test` | Synthetic OIDC claim simulation (`--jwt` denied) |
| `boveda identity apply --dry-run` | `identity apply` | Redacted change preview (`#88`) |
| `boveda secret set --dry-run` | `secret set` | Redacted change preview via `--from-file` or `--stdin` (`--value` denied) |
| `boveda secret delete --dry-run` | `secret delete` | Redacted change preview only |
| `boveda secret rollback --dry-run` | `secret rollback` | Redacted change preview only |
| `boveda project delete --dry-run` | `project delete` | Redacted change preview only |
| `boveda env delete --dry-run` | `env delete` | Redacted change preview only |
| `boveda folder delete --dry-run` | `folder delete` | Redacted change preview only |

All other commands — including `secret get`, `export`, destructive deletes, revocations, `admin backup/rekey/restore`, `import infisical`, `init`, `serve`, `agent`, `tui`, and profile/vault mutations — are denied fail-closed. Destructive operations, admin recovery, interactive tools, raw output, and unsafe environment variable names can **never** be enabled via policy.

## Operator-Owned Policy File

Protected exceptions require a versioned JSON policy file at a fixed, non-overridable system path:

- **POSIX (Linux / macOS):** `/etc/boveda/agent-safe.json`
- **Windows:** `%ProgramData%\Boveda\agent-safe.json` (resolved via the OS Known Folder API, ignoring workspace files and `ProgramData` environment overrides)

### Ownership and Integrity Requirements

Before reading the policy file, Bóveda verifies the file and **every ancestor directory**:

- **No symlinks or reparse points** on the policy file or any ancestor directory (except verified root-owned OS links such as `/etc -> private/etc` on macOS, whose resolved target and ancestors are also validated).
- **Trusted operator ownership:** `root` (UID `0`) on POSIX; `SYSTEM`, `Administrators`, or `TrustedInstaller` on Windows.
- **No caller, group, or world write access:** no `0022` write bits, no caller `W_OK`, and no extended ACLs (Linux POSIX ACLs, macOS ACLs, Windows DACLs) granting modification rights to untrusted principals.
- **Strict JSON schema:** `schema_version` must be `1`, unknown fields and trailing data are rejected, and every exception must specify an explicit RFC3339 `expires_at` timestamp.

### Protected Exception Categories

Every exception binds exact `server`, `listener` (`workload` or `admin`), `identity` (verified via live `whoami`, or `healthz` + verified token identity for `auth.login`), `operation`, `target`, and non-expired `expires_at`.

1. **Protected Credential Issuance (`identity.provision`, `identity.secret.create`, `auth.login`)**
   - Permits only `--save-profile <name>` (matching exact `save_profile`) or `--out-file <path>` (matching exact `out_file` or a direct child under private `0700` `out_file_dir`, no overwrite, no symlinks, untracked).
   - Pins exact issuance parameters (`provision`, `identity_secret_create`, or `auth_login`). Never prints the credential payload and never retries automatically.
2. **Approved Change Plans (`identity.apply`, `secret.put`, `secret.rollback`)**
   - Requires a live `#88` `--approve-plan <id>` whose `plan_id` is explicitly authorized in policy for the exact `server`, `listener`, `identity`, `operation`, and `target`.
   - A caller-supplied `--approve-plan` ID without a matching operator policy entry is denied before mutation. Destructive deletes are never permitted.
3. **Pinned `run` Consumer (`run`)**
   - Requires an approved absolute clean executable path, pinned lowercase 64-hex `sha256`, exact `args` vector, trusted operator-owned `working_dir` matching the current working directory, and exact `project`, `env`, `path`, and `prefix`.
   - Shell wrappers (`sh`, `bash`, `env`, `sudo`, `cmd`, `pwsh`, etc.) and `#!` shebang scripts are unconditionally forbidden.
   - Executable, ancestors, working directory, SHA-256, and `whoami` actor/listener are verified **before fetching any secrets**.
   - Parent environment inheritance is completely disabled, unsafe environment variable names are forbidden, child stdin/stdout/stderr are suppressed via `/dev/null`, and only the child exit status is reported. Never retries automatically.

See [docs/examples/agent-safe-policy.example.json](examples/agent-safe-policy.example.json) for a complete example policy covering all three exception categories.

### POSIX Setup Example

```sh
sudo install -d -o root -g root -m 0755 /etc/boveda
sudo install -o root -g root -m 0644 agent-safe.json /etc/boveda/agent-safe.json
```

### Windows Setup Example (Elevated PowerShell)

```powershell
$dir = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'Boveda'
New-Item -ItemType Directory -Path $dir -Force | Out-Null
Copy-Item .\agent-safe.json (Join-Path $dir 'agent-safe.json') -Force
icacls (Join-Path $dir 'agent-safe.json') /inheritance:r /grant:r 'SYSTEM:(F)' 'Administrators:(F)' 'Users:(R)'
```

## Exit Codes and Sanitized Reason Codes

In agent-safe mode, all errors — including flag parse errors, unknown flags, server errors, and child failures — are sanitized so secrets or untrusted arguments are never echoed. Standard exit codes are preserved (`0` success, `1` runtime/conflict/child failure, `2` usage/parse/conflict error, `3` policy/auth denial, `4` not found, or child exit code for `run`).

| Reason Code | Exit Code | Meaning |
| --- | --- | --- |
| `agent_safe_invalid_enablement` | `2` | Malformed `BOVEDA_AGENT_SAFE` or `--agent-safe` value |
| `agent_safe_parse_error` | `2` | Invalid command syntax, unknown command, or unknown/invalid flag |
| `agent_safe_usage_error` | `2` | Invalid or missing required arguments or flags |
| `agent_safe_conflicting_flags` | `2` | Conflicting flags rejected by `#85` command security metadata |
| `agent_safe_invalid_server_url` | `2` | Invalid server URL or URL containing embedded credentials/query/fragment |
| `agent_safe_remote_invalid_request` | `2` | Remote server returned HTTP 400/422 |
| `agent_safe_inline_secret_denied` | `3` | Inline secret flag or environment variable rejected pre-auth |
| `agent_safe_literal_token_denied` | `3` | Literal bearer token or JWT flag/env rejected pre-auth |
| `agent_safe_debug_logging_denied` | `3` | `--log-level debug` rejected pre-auth |
| `agent_safe_forbidden_flag` | `3` | Forbidden output/exposure/unsafe flag (`--raw`, `--reveal`, `--qr`, `--stdout`, `--recursive`, `--allow-unsafe-env-names`, etc.) |
| `agent_safe_unclassified_command` | `3` | Command lacks valid `#85` security metadata |
| `agent_safe_destructive_denied` | `3` | Destructive command denied fail-closed |
| `agent_safe_operation_denied` | `3` | Operation is neither default-allowed nor an authorized exception |
| `agent_safe_redirect_denied` | `3` | Server attempted an HTTP redirect |
| `agent_safe_policy_missing` | `3` | Operator policy file is absent (metadata and previews only) |
| `agent_safe_policy_invalid` | `3` | Operator policy failed strict JSON, schema version, or field validation |
| `agent_safe_policy_unreadable` | `3` | Operator policy file could not be opened or read |
| `agent_safe_policy_unverifiable` | `3` | Platform or path could not be verified for operator ownership |
| `agent_safe_policy_symlink` | `3` | Policy file or ancestor directory is an untrusted symlink/reparse point |
| `agent_safe_policy_untrusted_owner` | `3` | Policy file or ancestor directory is not owned by a trusted operator account |
| `agent_safe_policy_writable` | `3` | Policy file or ancestor directory is writable by caller, group, or world |
| `agent_safe_policy_unsafe_acl` | `3` | Policy file or ancestor directory has an ACL granting untrusted write access |
| `agent_safe_policy_acl_unavailable` | `3` | Extended ACL verification failed or is unsupported |
| `agent_safe_policy_expired` | `3` | Matching operator policy exception is expired (`now >= expires_at`) |
| `agent_safe_policy_no_match` | `3` | No operator policy exception matches the requested operation |
| `agent_safe_server_mismatch` | `3` | Resolved server URL does not match operator policy |
| `agent_safe_target_mismatch` | `3` | Canonical operation target does not match operator policy |
| `agent_safe_params_mismatch` | `3` | Issuance, plan, or run parameters do not match operator policy |
| `agent_safe_actor_mismatch` | `3` | Authenticated identity does not match operator policy |
| `agent_safe_listener_mismatch` | `3` | Active listener (`workload` / `admin`) does not match operator policy |
| `agent_safe_untrusted_path` | `3` | Required directory or path failed trust validation |
| `agent_safe_shell_wrapper_denied` | `3` | Shell wrapper or `#!` shebang script denied in `run` |
| `agent_safe_working_dir_mismatch` | `3` | Current working directory does not match approved `working_dir` |
| `agent_safe_working_dir_untrusted` | `3` | Approved `working_dir` failed ownership, symlink, or non-writable checks |
| `agent_safe_executable_symlink` | `3` | Approved executable is a symlink or reparse point |
| `agent_safe_executable_integrity` | `3` | Approved executable failed ownership, permission, ACL, or pre-exec re-verification |
| `agent_safe_executable_hash_mismatch` | `3` | Approved executable SHA-256 digest does not match policy |
| `agent_safe_unsafe_env_name` | `3` / `1` | Injected environment variable name is unsafe or duplicated |
| `agent_safe_auth_denied` | `3` | Local authentication configuration or credential retrieval failed |
| `agent_safe_remote_unauthorized` | `3` | Remote server returned HTTP 401 |
| `agent_safe_remote_forbidden` | `3` | Remote server returned HTTP 403 |
| `agent_safe_remote_not_found` | `4` | Remote server returned HTTP 404 |
| `agent_safe_remote_conflict` | `1` | Remote server returned HTTP 409 (for example stale or replayed plan conflict) |
| `agent_safe_remote_error` | `1` | Remote server returned another error status |
| `agent_safe_child_failed` | `<child>` | Approved `run` consumer exited with non-zero status (streams suppressed) |
| `agent_safe_child_exec_failed` | `1` | Approved `run` consumer could not be started |
| `agent_safe_execution_failed` | `1` | Sanitized runtime failure |
