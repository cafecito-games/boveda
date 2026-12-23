# Restricted Agent Identities (`agent_access`)

Bóveda enforces optional server-side operation ceilings on machine identities via the `agent_access` field so unattended AI agents and narrow automation workloads can hold scoped credentials without relying on CLI-only guardrails.

Because `agent_access` is persisted on the identity record and evaluated on every API call by the server's single operation matrix, restrictions apply identically across the Bóveda CLI, the Go SDK, and direct HTTP clients on both listeners.

## Ceilings and Operation Matrix

Absence of `agent_access` preserves ordinary Universal Auth, OIDC, and Admin identities unchanged.

When `agent_access` is set, every vault operation is checked against the intersection of the ceiling, existing allow/deny path policies, `network_scope`, and `allowed_cidrs`:

| Operation | Policy Action | `metadata` | `read` | `write` | `read_write` |
| --- | --- | --- | --- | --- | --- |
| `folder.list` | `list` | Allow | Allow | Allow | Allow |
| `secret.list` (`include_values=false`) | `list` | Allow | Allow | Allow | Allow |
| `secret.versions` (`include_values=false`) | `list` | Allow | Allow | Allow | Allow |
| `secret.list_values` (`include_values=true`) | `read` | Deny | Allow | Deny | Allow |
| `secret.read` | `read` | Deny | Allow | Deny | Allow |
| `secret.versions_values` (`include_values=true`) | `read` | Deny | Allow | Deny | Allow |
| `secret.put` (existing folder only; no implicit folder creation) | `write` | Deny | Deny | Allow | Allow |
| `folder.create` (direct or implicit via `create_folders=true`) | `write` | Deny | Deny | Deny | Deny |
| `secret.rollback` | `write` | Deny | Deny | Deny | Deny |
| `secret.delete` | `delete` | Deny | Deny | Deny | Deny |
| `folder.delete` | `delete` | Deny | Deny | Deny | Deny |
| `admin` (all `/v1/admin/*` routes on either listener) | `admin` | Deny | Deny | Deny | Deny |

Self-service auth operations (`POST /v1/auth/universal/login`, `POST /v1/auth/oidc/login`, `GET /v1/auth/whoami`, `POST /v1/auth/token/renew`, and `POST /v1/auth/token/revoke`) remain permitted subject to existing disabled, revocation, network scope, CIDR, and TTL rules.

## Creation, Policy, Network, and TTL Rules

All invariants are enforced fail-closed before creation, update, token minting, vault hydration, and backup restore:

- **CLI preset (`--agent`)**: `boveda identity create --agent`, `boveda identity create-github-oidc --agent`, and `boveda identity provision --agent` default to:
  - `agent_access: metadata`
  - `network_scope: private_only`
  - `token_ttl_seconds: 900` (15m)
  - `max_ttl_seconds: 3600` (1h)
- **TTL ceilings**: Restricted identities cannot exceed `token_ttl_seconds <= 900` or `max_ttl_seconds <= 3600`.
- **Auth & network scope**:
  - Supported auth types: `universal` and `oidc`. Admin identities (`auth_type: admin` or `is_admin: true`) are rejected.
  - Universal Auth restricted identities require `network_scope: private_only`.
  - Any write ceiling (`write` or `read_write`) requires `network_scope: private_only`.
  - Hosted CI runners may explicitly configure `network_scope: any` for `oidc` identities with `agent_access: metadata` or `agent_access: read`.
- **Explicit path scope & deny rules**:
  - At least one `allow` rule with explicit non-wildcard `projects`, explicit non-wildcard `environments`, and explicit `paths` is required.
  - `allow` rules cannot grant `admin` or `*` actions.
  - `deny` rules (including wildcards and globs) are preserved and continue to take precedence over `allow` rules. Mixed allowed and denied folders never disclose denied entries.

## Narrowing, Broadening, and Session Revocation

- **In-place narrowing is permitted**: converting an ordinary identity to a restricted ceiling, or narrowing `read_write` to `read`/`write`/`metadata`, or `read`/`write` to `metadata`.
- **Broadening or removal is rejected**: removing `agent_access` or moving to a broader/incomparable ceiling (`metadata -> read`, `read -> write`, `write -> read_write`, etc.) requires creating a fresh identity.
- **Atomic invalidation**: converting an identity or modifying any restriction-enforcing property (`agent_access`, `policies`, `network_scope`, `allowed_cidrs`, TTLs, or `oidc` rules) validates the complete candidate before persisting the updated identity and revocation state together. Prior session tokens are immediately invalidated on both API access and renewal.
- **Idempotency**: repeating an identical update (or changing non-restriction metadata such as `description`) does not invalidate fresh tokens.

## Policy Simulation

Because policy action `write` maps to operations with distinct ceilings (`secret.put`, `folder.create`, and `secret.rollback`), simulating `action: "write"` on a restricted identity without an explicit `operation` fails closed with HTTP 400 (`invalid_input`). Specify `--operation` (CLI) or `operation` (API/SDK):

```sh
boveda identity policy check agent-writer \
  --operation secret.put \
  --project app --env prod --path /cfg/KEY \
  --listener admin
```

## Server-First Rollout and Downgrade Restrictions

1. **Upgrade the Bóveda server first** before creating restricted agent identities or passing `--agent` / `--agent-access` from the CLI or SDK.
2. **Positive capability negotiation**: Servers enforcing restricted agent identities advertise `"capabilities": ["agent_access"]` on `GET /v1/healthz`, `GET /v1/readyz`, and `GET /v1/admin/status`. Before sending any restricted `CreateIdentity`, `UpdateIdentity` (with `agent_access`), or operation-scoped `CheckPolicy` request, the Go SDK and CLI query `GET /v1/admin/status` and fail closed (`ErrUnsupportedCapability`) if `"agent_access"` is absent, preventing silent downgrade to an unrestricted identity on older servers.
3. **Do not downgrade the server binary after creating restricted identities**: Older Bóveda server binaries ignore unknown JSON fields (such as `agent_access` and `token_generation`) when hydrating persisted identity objects from storage, which would drop `agent_access` enforcement. Before any server downgrade to a version lacking `agent_access` support, you must delete or disable every restricted agent identity and revoke its credentials and tokens.
