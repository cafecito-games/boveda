# Security Doctor (`boveda doctor security`)

`boveda doctor security` performs repeatable, read-only security diagnostics across local Bóveda CLI credential storage, token broker sinks, endpoint transport configuration, binary installation provenance, and (optionally) active caller identity and policy scope.

## Core Guarantees

- **Read-only and idempotent**: Never modifies files, creates directories, updates timestamps, repairs permissions, migrates credentials, logs in, or renews tokens.
- **Offline by default**: Makes zero network requests unless `--online` is explicitly passed.
- **No keyring prompts**: Uses side-effect-free metadata probes only. Locked keyrings or backends that cannot be probed without risking an interactive unlock dialog are reported as `unknown`, never `pass`.
- **Fail-closed on unsafe paths and missing evidence**:
  - Symlinks, reparse points, non-regular credential files, malformed stores, unsafe permissions/ACLs, non-loopback HTTP, expired sessions, and receipt digest mismatches fail the affected check without following unsafe paths while independent checks continue.
  - Missing optional evidence (such as an absent verification receipt), unavailable ACL inspection, or locked backends report `unknown` and never count as `pass`.
- **Strict redaction**: Output on both `stdout` and `stderr` (including error paths) omits raw tokens, client secrets, vault passphrases, URLs with embedded credentials, full filesystem paths, raw backend error strings, and remote policy rule contents.
- **Single source of truth**: One typed check registry drives human text output, `--json` output, summary counts, overall severity, and exit codes using one captured clock per run.

## Usage

```sh
# Offline security posture check (default, zero network requests)
boveda doctor security
boveda doctor security --json

# Fail on warnings and unknowns in addition to failures
boveda doctor security --strict --json

# Inspect an operator-managed group-readable broker sink
boveda --token-file /run/boveda/token doctor security --broker-group boveda-readers --json

# Inspect a broker agent.yaml without starting the broker daemon
boveda doctor security --agent-config /etc/boveda/agent.yaml --broker-group boveda-readers --json

# Include one read-only GET /v1/auth/whoami check (no login, no refresh, no redirects)
boveda doctor security --online --expected-listener workload --json
```

### Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--online` | `false` | Perform at most one read-only `GET /v1/auth/whoami` request using an existing unexpired session token or token file without refresh, login fallback, or HTTP redirects. |
| `--strict` | `false` | Exit `1` if any check is `warn` or `unknown` in addition to `fail`. |
| `--expected-listener` | `""` | Expected Bóveda listener (`workload` or `admin`) for `--online` verification. Requires `--online`. |
| `--broker-group` | `""` | Expected operator-managed group name or numeric GID (or Windows group name/SID) allowed read-only access (`0640` file / `0750` directory) to a broker token sink. |
| `--receipt` | `""` | Optional path to an independently verified installation receipt JSON file (defaults to the standard verification receipt path in the CLI config directory). |
| `--agent-config` | `""` | Optional path to `agent.yaml` to inspect its configured `sink_path` and `server_url` without starting the daemon. |

## Output Schema and Exit Codes

Both human text and `--json` output are rendered from the same `doctorSecurityReport`:

- `schema_version`: Currently `1`.
- `mode`: `"offline"` or `"online"`.
- `strict`: Boolean indicating whether `--strict` was enabled.
- `checked_at`: Single RFC 3339 UTC timestamp captured once at check start.
- `overall`: Aggregate severity across checks (`fail` > `warn` > `unknown` > `pass`).
- `summary`: Counts for `total`, `pass`, `warn`, `fail`, `unknown`, and `skipped`.
- `checks`: Stable ordered list of check results containing `id`, `category`, `status`, `reason_code`, `summary`, optional `remediation`, and redacted `details`.

### Status Meanings

- `pass`: Check verified its security requirement.
- `warn`: Non-fatal security hygiene issue or elevated privilege posture detected.
- `fail`: Confirmed security violation, malformed store, unsafe path/permission/ACL, or digest mismatch.
- `unknown`: Evidence was missing, a backend was locked or could not be probed without prompting, platform ACL inspection was unavailable, or a requested `--online` check could not complete.
- `skipped`: Check did not apply to the current configuration (for example, no broker sink configured) or was not requested (`--online` omitted).

### Exit Codes

| Exit Code | Condition |
| --- | --- |
| `0` | Normal mode: zero `fail` checks and no incomplete requested `--online` check (warnings and offline unknowns exit `0`). Strict mode (`--strict`): zero `fail`, `warn`, and `unknown` checks. |
| `1` | Any check is `fail`, a requested `--online` check is incomplete (missing/expired session, locked backend, timeout, redirect, unauthorized, or transport error), or `--strict` is set and any check is `warn` or `unknown`. |
| `2` | Invalid CLI usage or invalid flag combination (for example, invalid `--expected-listener` or `--expected-listener` without `--online`). |

## Check Registry

Checks are always executed and emitted in the following deterministic order:

| # | Check ID | Category | What It Inspects | Thresholds & Rules |
| --- | --- | --- | --- | --- |
| 1 | `storage.vault_backend` | `storage` | Active vault backend mode (`BOVEDA_VAULT_BACKEND` / `profiles.json`), non-interactive backend availability/lock state, encrypted vault file structure, and profile backend references. | Fails on invalid mode, invalid backend reference, unavailable required keyring, or symlink/malformed encrypted vault file. Reports `unknown` on locked backend or Linux Secret Service/KWallet when probing lock state could prompt. |
| 2 | `storage.legacy_plaintext` | `storage` | `profiles.json` integrity, symlink safety, legacy plaintext `client_secret`/`token` fields, and multi-auth-method profile entries. | Fails on symlink/non-regular/malformed `profiles.json` or any plaintext credential. Warns on profiles storing multiple auth methods. |
| 3 | `storage.local_files` | `storage` | Ownership, permissions, symlink/reparse-point safety, and native platform ACLs of the CLI config directory, `config.yaml`, `profiles.json`, `token-cache.json`, `credentials.enc.json`, and configured vault key/passphrase files. | Fails on symlinks, wrong owner, any group/world access (`& 0077`) on private files/config dir, group/world-writable `config.yaml`, unauthorized ACLs, or malformed `token-cache.json`/`config.yaml`. Warns on group/world-readable `config.yaml`. |
| 4 | `broker.sink` | `broker` | Configured broker token sink (`--agent-config`, `--token-file`, `BOVEDA_TOKEN_FILE`, or profile `token_file`): file type, symlink safety, owner, permissions/ACLs, `--broker-group` match, and backing filesystem volatility. | Skipped when no sink is configured (or `unknown` if `--broker-group` was specified without a sink). Fails on missing sink, symlinks, non-regular files, world access, group write/exec, unexpected group access without `--broker-group`, wrong group, unsafe owner, or unsafe ACLs. Warns on persistent disk storage; `unknown` if filesystem volatility or ACL inspection is unavailable. |
| 5 | `network.endpoint_transport` | `network` | Effective endpoint URL (`--url` > `BOVEDA_URL` > active profile > default), optional `agent.yaml` `server_url`, and saved profile URLs. | Fails on invalid URLs, embedded URL credentials (`user:pass@host`), or non-loopback `http://`. Passes on `https://` and loopback `http://` (`localhost`, `127.0.0.0/8`, `::1`). |
| 6 | `auth.credential_overrides` | `auth` | Exposed CLI token flags and ambient secret environment variables. | Fails on `--token` CLI flag (exposed in process arguments/history). Warns on ambient secret environment variables (`BOVEDA_TOKEN`, `BOVEDA_CLIENT_SECRET`, `BOVEDA_OIDC_JWT`, `BOVEDA_KEK`, `BOVEDA_BOOTSTRAP_ADMIN_TOKEN`, `BOVEDA_VAULT_PASSPHRASE`, or incomplete `BOVEDA_CLIENT_ID`). |
| 7 | `auth.session_expiry` | `auth` | Local session/token expiration from active flag/env token, token file, session-only profile metadata, or `token-cache.json` using one captured clock. | Fails on expired session (`now >= expires_at`), missing/unsafe/empty token file, missing explicit profile, or malformed `token-cache.json`. Warns when remaining lifetime is `<= 5 minutes` (`300s`). Reports `unknown` for unparseable opaque tokens or vault-backed tokens without local expiry metadata. Skipped when no session is configured. |
| 8 | `binary.provenance` | `provenance` | Compares the running binary's SHA-256 digest against an independently verified installation receipt using `server/internal/releaseverify`. | Reports a match as **cached local evidence** (`cached_receipt_match`), never live attestation. Reports absent receipt as `unknown` (`receipt_missing`). Fails on invalid/untrusted/symlink receipt (`receipt_invalid`) or digest mismatch (`binary_digest_mismatch`). Never labels a version string verified. |
| 9 | `online.whoami` | `online` | `--online` only: executes at most one `GET /v1/auth/whoami` request using an existing unexpired session token or token file with retries and redirects disabled. | Skipped offline. Reports `unknown` (`incomplete: true`) and exits `1` if no unexpired session exists, the vault backend is locked, endpoint is insecure, request times out, redirects are returned, or the server returns `401`/`403`/error. Fails if server reports expired session; warns on `--expected-listener` mismatch or expiry within 5 minutes. Reports `agent_access` restrictions when present. |
| 10 | `online.policy_scope` | `online` | `--online` only: evaluates the `whoami` response for elevated privilege posture without printing policy contents. | Skipped offline or when `online.whoami` is incomplete. Warns on admin scope (`is_admin`, `auth_type=admin`, or `allow` `admin`), broad wildcard `allow` grants (`*`, `**`, `/*`, `/**`), or public writes (`network_scope=any` with effective write/delete/admin capability). Reports server-enforced `agent_access` restrictions when present. |

## Platform ACL Coverage and Limitations

- **Linux**: Inspects POSIX mode bits, ownership, ancestor/target symlinks via `O_NOFOLLOW`, and extended POSIX ACLs via `system.posix_acl_access` (`Lgetxattr`).
- **macOS**: Inspects POSIX mode bits, ownership, ancestor/target symlinks via `O_NOFOLLOW`, and extended macOS ACLs via `/bin/ls -led` (read-only metadata inspection).
- **Windows**: Inspects reparse points (`FILE_ATTRIBUTE_REPARSE_POINT`), owner SIDs, and DACL ACEs via native `GetNamedSecurityInfo` APIs.
- **Other platforms**: When native ownership or ACL inspection is unavailable, affected checks report `unknown` (`acl_inspection_unavailable`) and never report `pass`.
- **Binary provenance**: A cached verification receipt only confirms the running binary's SHA-256 still matches the digest recorded when an independent verifier (`cosign` + `gh attestation verify`) previously validated the release. A running binary cannot attest to itself; re-run independent verification after upgrades or if local trust is in doubt. See [Release Verification](release-verification.md).
- **Online check scope**: `--online` validates only the caller's own `/v1/auth/whoami` response. It does not perform a full server audit, rotate tokens, or refresh expired sessions.
