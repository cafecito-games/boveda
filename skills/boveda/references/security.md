# Boveda Security, Policy Patterns & Operations Guide

## Agent Secret Hygiene

Follow the [authorization checks](../SKILL.md#before-using-the-cli) and
[secret hygiene rules](../SKILL.md#secret-hygiene-rules-mandatory). Check caller scope
with `boveda auth whoami --json` and test changed policies with `boveda identity policy check`.

**Agent-safe CLI mode (`--agent-safe` / `BOVEDA_AGENT_SAFE=1`):** When enabled, the CLI rejects inline secrets (`--value`, `--client-secret`, `BOVEDA_CLIENT_SECRET`), literal tokens (`--token`, `BOVEDA_TOKEN`, `--jwt`), `--raw`, `--reveal`, `--qr`, `--stdout`, `--log-level debug`, and HTTP redirects before authentication. Only metadata queries, policy simulations, and `--dry-run` change previews are allowed unless the host operator maintains a root/Administrator-owned, non-writable policy at `/etc/boveda/agent-safe.json` (`%ProgramData%\Boveda\agent-safe.json` on Windows) with expiring exceptions for protected issuance (`identity.provision`, `identity.secret.create`, `auth.login`), reviewed `#88` change plans (`identity.apply`, `secret.put`, `secret.rollback`), or pinned-SHA256 `boveda run` consumers (no shell wrappers, no inherited environment, suppressed child streams). Destructive deletes, admin recovery, and interactive tools are never permitted in agent-safe mode.

**Keep secret names usable as environment variables:** `boveda run` and `boveda export --format dotenv|shell` require names matching `[A-Za-z_][A-Za-z0-9_]*` and refuse loader or runtime control names (`LD_*`, `DYLD_*`, `BASH_ENV`, `NODE_OPTIONS`, `PYTHONPATH`, `PATH`, and similar), because a principal who can write a secret would otherwise choose what an operator's child process loads. Keep these checks enabled. Names that collide after `--prefix`, `--recursive`, or `--key-transform` are reported rather than silently collapsed. Use `--format json` with protected file output for names that are not valid identifiers.

## Network Scope: `private_only` vs `any`

| Scope | Allowed Listeners | When to Use |
|---|---|---|
| `private_only` (default) | Admin Listener only (Tailscale Serve / SSH tunnel / loopback) | All admin identities, write-capable operator/host identities (`app-operator-*`), CA/control-plane access, and tailnet-joined Linux agent boxes |
| `any` | Public Workload Listener (Caddy TLS 1.3) and Admin Listener | Read-only GitHub Actions OIDC identities used by ephemeral cloud runners (e.g. Blacksmith `infrastructure-plan.yml`) or off-tailnet workloads |

## Least-Privilege Policy Patterns

### Read-Only CI with Backup-Folder Exclusions

Allow reads across an environment while carving out release-signing or backup-only folders:

```yaml
policies:
  - effect: allow
    projects: ["app"]
    environments: ["prod"]
    paths: ["/**"]
    actions: ["list", "read"]
  - effect: deny
    projects: ["app"]
    environments: ["prod"]
    paths: ["/signing/**", "/backups/**"]
    actions: ["*"]
```

### Single-Folder Read-Only Agent Identity

Limit an AI coding agent box strictly to non-production client config:

```yaml
network_scope: private_only
policies:
  - effect: allow
    projects: ["agent-config"]
    environments: ["dev"]
    paths: ["/client", "/client/**"]
    actions: ["list", "read"]
```

### Per-Host Identities for Surgical Revocation

Use separate identities for each host so the operator can isolate a compromised
or retired host. Before any approved revocation, verify its identity ID and
affected consumers. Revoking active tokens interrupts requests and does not
prevent fresh logins while the credential remains valid.

## Local Token Broker (`boveda agent`)

Use a rotating token file already provided by the host operator. Verify the
expected path, owner and reader permissions using file metadata only. If the
broker is absent or permissions are wrong, ask the operator to resolve it.
Leave service installation, restarts, group membership and long-lived
credentials to the host operator.

Use `BOVEDA_TOKEN_FILE` with the sink path for the requested command. To save
a profile, first check `boveda auth profile list --json`. Prefer a new profile
because switching an existing profile to a token file clears its saved client
credentials. Once authorized, use `boveda auth profile set <name> --url <url> --token-file <sink-path> --json`.
Verify the profile with `boveda --profile <name> auth whoami --json` with conflicting
connection overrides cleared.

## Vault operations

Use `boveda admin status --json` on the private Admin Listener for health checks.
For recovery planning, confirm the operator has a tested backup and the
matching offline master key. Losing that key can make data unrecoverable.
A restore can prune records absent from the snapshot. Have the operator
assess the affected records and recovery plan before proceeding independently.
