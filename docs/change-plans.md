# Change Plans (`--dry-run` and `--approve-plan`)

Bóveda supports server-computed, redacted change previews and single-use approved commits for sensitive mutations across the CLI, Go SDK, and HTTP API.

## Supported Operations

| CLI Command | Canonical Plan Operation | Listener / Permission |
| --- | --- | --- |
| `boveda identity apply` | `identity.apply` | Admin |
| `boveda secret set` | `secret.put` | Workload / Admin (`write`) |
| `boveda secret delete` | `secret.delete` | Workload / Admin (`delete`) |
| `boveda secret rollback` | `secret.rollback` | Workload / Admin (`write`) |
| `boveda project delete` | `project.delete` | Admin |
| `boveda env delete` | `environment.delete` | Admin |
| `boveda folder delete` | `folder.delete` | Workload / Admin (`delete`) |

Ordinary direct invocation without `--dry-run` or `--approve-plan` remains backward-compatible outside agent-safe mode.

## Workflow

1. **Preview (`--dry-run` -> `POST /v1/plans`)**:
   - Validates and normalizes the request server-side using the same operation builders as direct execution.
   - Evaluates live permissions before checking target existence or descendants.
   - Modifies zero domain records, credentials, versions, or storage objects.
   - Returns a deterministic redacted preview (`operation`, `action`, `target`, `no_op`, `blocked`, `changes`, `affected_counts`, `risk`, `effects`, `privilege_escalation`, `requires_approval`, `plan_id`, `created_at`, `expires_at`).
   - Never retains secret plaintext in plan bookkeeping and never emits secret values or reusable value digests in previews, responses, or logs.

2. **Apply (`--approve-plan <id>` -> `POST /v1/plans/{id}/apply`)**:
   - Resubmits the full request (file or stdin) alongside the opaque `plan_id`.
   - Inside the vault mutation critical section, re-verifies the live caller identity, permissions, effective scope, listener, vault instance, server-keyed HMAC over canonical input, and affected state revisions (including descendants).
   - Commits the change once and retains a sanitized completion receipt through plan expiry (5 minutes) so identical authorized retries return the recorded receipt (`replayed: true`) instead of duplicating mutations.
   - No-op plans perform zero storage writes.

## Privilege Escalation and Risk Classification

For `identity.apply`, the server marks `privilege_escalation` as:
- `true` (`risk: high`) when granting admin privileges, re-enabling a disabled identity, broadening `network_scope` from `private_only` to `any`, increasing effective `token_ttl_seconds` or `max_ttl_seconds`, broadening or removing `allowed_cidrs`, broadening policy access (adding allow rules or removing deny rules), or relaxing OIDC trust constraints.
- `unknown` (`risk: high`) for incomparable policy or OIDC trust rewrites that require manual review.
- `false` when narrowing or leaving privileges unchanged (`risk: low` for no-ops, `risk: medium` for non-escalating updates).

## Fail-Closed Guarantees

- **Capability negotiation**: Servers supporting change plans advertise `"plans"` in `GET /v1/healthz`, `GET /v1/readyz`, and `GET /v1/admin/status`. The SDK and CLI negotiate `"plans"` before sending `POST /v1/plans`, `POST /v1/plans/{id}/apply`, or `CreateIdentity` with `disabled=true`.
- **Stale, expired, forged, evicted, cross-actor, cross-listener, or post-restart plans**: Rejected with HTTP `409 Conflict` (`plan_conflict`) before mutation.
- **Uncertain storage commits**: If a storage write or delete fails mid-commit, the plan transitions to `indeterminate` and returns HTTP `409 Conflict` (`plan_indeterminate`). Retries are never blindly replayed; operators reconcile current state and run a fresh preview.
- **Disabled identity creation**: Creating a disabled identity commits `disabled: true` in the same single storage write so new disabled identities are never active transiently.
- **Strict input parsing**: Unknown fields, trailing JSON/YAML documents, ambiguous identity name resolution, and conflicting flags (`--dry-run` with `--approve-plan`) are rejected fail-closed.
