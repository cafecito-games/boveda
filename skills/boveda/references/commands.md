# Boveda Command & Declarative YAML Reference

Always run `boveda describe --json` against the installed binary when verifying exact flags on a specific build.

## Global Flags & Exit Codes

| Flag | Environment Variable | Purpose |
|---|---|---|
| `--url` | `BOVEDA_URL` | Boveda server URL (Workload or Admin listener) |
| `--token` | `BOVEDA_TOKEN` | Bearer session token |
| `--token-file` | `BOVEDA_TOKEN_FILE` | Path to rotating token file written by `boveda agent` |
| `--profile` | `BOVEDA_PROFILE` | Named auth profile (broker sink or credential-vault-backed secret) |
| — | `BOVEDA_VAULT_BACKEND` | Credential vault mode override (`auto`, `keyring`, `file`) |
| — | `BOVEDA_VAULT_PASSPHRASE` | Passphrase for the XChaCha20-Poly1305 encrypted-file vault (`Argon2id`) |
| — | `BOVEDA_VAULT_PASSPHRASE_FILE` | Path to a `0600` file containing the encrypted-file vault passphrase |
| — | `BOVEDA_VAULT_KEY_FILE` | Path to a `0600` file containing a 32-byte hex/base64 vault key |
| `--json` | — | Emit structured JSON on `stdout` (logs/errors stay on `stderr`) |
| `--log-level` | — | `debug`, `info`, `warn`, `error` |
| `--log-format` | — | `text`, `json` |

Exit codes: `0` success, `1` runtime/API failure, `2` usage/flag error, `3` auth/permission denied, `4` not found.

## Command Tree

| Command | Listener | Purpose |
|---|---|---|
| `boveda init` | local | Generate 256-bit Master Key (KEK), starter `boveda.yaml`, and initial bootstrap admin token |
| `boveda serve --config <yaml>` | local | Start split Workload (`:8443`) + Admin (`:8444`) server with graceful drain and audit flush |
| `boveda tui` | Admin / Workload | Interactive 4-view Bubble Tea TUI (Explorer, Identities & Policies, Audit Log, Status & S3) — interactive human terminals only |
| `boveda agent --config <yaml>` | Workload / Admin | Local token-broker daemon renewing short-lived tokens into an atomic sink file (tmpfs on Linux; persistent disk or optional `hdiutil` RAM disk on macOS) |
| `boveda auth login\|enroll\|whoami\|revoke` | Workload / Admin | Universal Auth / OIDC login, enrollment (`--session-only`), inspect caller identity/policies, revoke active token |
| `boveda auth profile set\|list\|use\|remove` | local | Manage named client profiles (`--session-only`, broker sink, or credential-vault-backed secrets) |
| `boveda auth vault [status\|set\|migrate]` | local | Inspect/configure local credential vault (`auto`, `keyring`, `file`) and migrate legacy plaintext credentials |
| `boveda project list\|create\|delete` | Admin | Manage projects (each with an isolated per-project DEK) |
| `boveda env list\|create\|delete` | Admin | Manage environments (`prod`, `dev`, `staging`) inside a project |
| `boveda folder list\|create\|ensure\|delete` | Workload / Admin | List, create, ensure nested paths, or delete folders (`--project`, `--env`, `--path`, `--recursive`) |
| `boveda secret list` | Workload / Admin | List secret metadata (omits values by default; `--reveal` opts in; requires `list` or `read`) |
| `boveda secret get <name>` | Workload / Admin | Fetch exact secret bytes (`--raw`, `--out-file <path> --mode 0600`, `--version <n>`) |
| `boveda secret set <name>` | Workload / Admin | Create/update secret (`--from-file`, `--stdin`, `--trim-newline`, `--base64`, `--expected-version`, `--create-folders`, `--notes`) |
| `boveda secret delete <name>` | Workload / Admin | Delete a secret (`--project`, `--env`, `--path`) |
| `boveda secret versions <name>` | Workload / Admin | List version history metadata (`--include-values` opt-in) |
| `boveda secret rollback <name>` | Workload / Admin | Roll back to `--to-version <n>` (creates a new head version) |
| `boveda identity list\|get\|create\|update\|delete` | Admin | CRUD on machine and operator identities |
| `boveda identity apply -f <file\|->` | Admin | Declaratively create or update an identity from YAML/JSON |
| `boveda identity create-github-oidc` | Admin | Preset helper for creating a GitHub Actions OIDC identity |
| `boveda identity secret create\|revoke` | Admin | Mint (shown once) or revoke Universal Auth client secrets |
| `boveda identity oidc set\|test` | Admin | Configure OIDC trust or simulate claims/JWT line-by-line |
| `boveda identity policy set\|check` | Admin | Set policy rules or dry-run `(action, project, env, path, listener, source_ip)` |
| `boveda identity snippet <id>` | Admin | Generate ready-to-paste snippets (`--format github-actions-curl`, `github-actions-cli`, etc.) |
| `boveda identity revoke-tokens <id>` | Admin | Immediately invalidate all active tokens for an identity (`revoked_before`) |
| `boveda run --project <p> --env <e> --path </...> -- <cmd...>` | Workload / Admin | Inject secrets into child process env without writing files (`--recursive`, `--allow-unsafe-env-names`) |
| `boveda export --project <p> --env <e> --path </...>` | Workload / Admin | Export secrets as `--format dotenv\|json\|ini\|shell` (`--merge-file`, `--section`, `--out-file`, `--mode`, `--allow-unsafe-env-names`) |
| `boveda audit list` | Admin | Query audit log (`--since`, `--until`, `--actor`, `--project`, `--action`, `--outcome`, `--limit`) |
| `boveda admin status\|rekey\|backup\|restore` | Admin | Vault health, KEK rotation (`--rewrap-all`), encrypted snapshot backup/restore |
| `boveda import infisical` | Admin | Import projects/envs/folders from Infisical (`--dry-run`, `--verify`) |
| `boveda describe --json` | local | Full machine-readable CLI schema |
| `boveda version --json` | local | Binary version, commit, build date |

## Declarative Identity YAML Schema (`boveda identity apply -f`)

Matches `model.CreateIdentityRequest` / `model.Identity`:

```yaml
id: app-ci                      # optional slug; generated if omitted
name: app-ci                    # required
description: "CI read-only"     # optional
auth_type: oidc                 # "universal" | "oidc" | "admin"
is_admin: false                 # true only for admin identities (Admin Listener)
network_scope: any              # "private_only" (default) | "any"
allowed_cidrs: []               # optional list of IP/CIDR blocks
token_ttl_seconds: 7200         # per-token TTL in seconds (default 900)
max_ttl_seconds: 7200           # max renewable lifetime in seconds (default 7200)
oidc:                           # required when auth_type: oidc
  provider: github              # optional label ("github", "generic")
  issuer: https://token.actions.githubusercontent.com
  jwks_url: ""                  # optional override; discovered from issuer by default
  audience: https://boveda.example.com
  subject: "repo:example-org/example-app:environment:*"
  claims:
    repository:
      - "example-org/example-app"
    ref:
      - "refs/heads/main"
    environment:
      - "production"
      - "infrastructure-plan"
policies:
  - effect: allow               # "allow" | "deny" (default-deny; deny always wins)
    projects: ["app"]           # slug list or ["*"]
    environments: ["prod"]      # slug list or ["*"]
    paths: ["/**"]              # glob patterns: "*" single segment, "**" recursive
    actions: ["list", "read"]   # "list" | "read" | "write" | "delete" | "admin" | "*"
  - effect: deny
    projects: ["app"]
    environments: ["prod"]
    paths: ["/signing/**", "/backups/**"]
    actions: ["*"]
```

## Policy Evaluation Semantics

- **Default-deny:** Access is granted if and only if at least one `allow` rule matches `(project, env, path, action)` and **no** `deny` rule matches.
- **Canonical secret path:** A secret `ghcr_token` in folder `/deploy` matches `/deploy/ghcr_token`; a secret `linode_token` in root `/` matches `/linode_token`.
- **Network scope gate:** Evaluated before policies. An identity with `network_scope: private_only` is always rejected on the public Workload Listener, even with valid credentials.
- **Admin gate:** `admin` actions are only served on the Admin Listener (`server.allow_admin_on_workload: false`).

## HTTP REST Endpoints (`/v1/*`)

- **Workload & Admin Listeners:** `GET /v1/healthz`, `GET /v1/readyz`, `POST /v1/auth/universal/login`, `POST /v1/auth/oidc/login`, `POST /v1/auth/token/renew`, `POST /v1/auth/token/revoke`, `GET /v1/auth/whoami`, `GET/POST/DELETE /v1/projects/{project}/envs/{env}/folders`, `GET /v1/projects/{project}/envs/{env}/secrets`, `GET/PUT/DELETE /v1/projects/{project}/envs/{env}/secrets/{name}`, `GET .../versions`, `POST .../rollback`.
- **Admin Listener Only:** `GET /v1/admin/status`, `/v1/admin/projects*`, `/v1/admin/identities*`, `POST /v1/admin/policies/check`, `GET /v1/admin/audit`, `POST /v1/admin/rekey`, `POST /v1/admin/backup`.
