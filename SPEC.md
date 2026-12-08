# Boveda — Minimal Self-Hosted Secret Manager Specification

**Status:** Implemented v1.0  
**Runtime:** Go 1.26 (`CGO_ENABLED=0`), single static binary  
**Module:** `github.com/cafecito-games/boveda`

---

## 1. Purpose & Design Goals

Boveda is a minimal, zero-database, single-binary secret management server, local token-broker agent, CLI, and interactive TUI backed by S3-compatible object storage. It replaces hosted Infisical (and its per-identity / RBAC paywalls) across operator workstations, AI agent hosts, production VMs, and GitHub Actions CI while keeping infrastructure cost near zero on a single `$5/mo` Linode VM (or co-located on an existing small VM) plus Linode Object Storage.

### Goals
- **Full Infisical feature replacement for `uzir` workflows:** Projects, environments, arbitrary nested folders, secret version history and rollback, unlimited Universal Auth machine identities, GitHub Actions OIDC authentication, and a local rotating token-broker daemon (`boveda agent`).
- **True fine-grained authorization for free:** Per-identity allow/deny path policies scoped by `(project, environment, path glob, actions)` plus per-identity network scoping (`private_only` vs `any`) and optional CIDR allowlists.
- **Exact-byte secret fidelity:** Preserves trailing spaces, trailing newlines, multiline PEM blocks, and raw binary files without mutation or silent truncation.
- **Zero external database dependencies:** S3-compatible object storage (Linode Object Storage, AWS S3, Cloudflare R2, MinIO) is the durable source of truth via a pure-Go AWS Signature V4 client, with zero plaintext ever written to S3 (envelope encryption with `XChaCha20-Poly1305` and bound AAD).
- **Split-listener security boundary (no hard Tailscale requirement):** Public/workload HTTPS listener (terminated directly via Caddy TLS 1.3 on Linode so external/CI runners such as Blacksmith can fetch secrets without joining Tailscale) separated from a private/admin listener (bound to loopback/Tailscale via `tailscale serve` or SSH tunnel) where admin and TUI routes live exclusively.
- **CLI + TUI first (no custom Web UI):** Cobra CLI with universal `--json`, strict `stdout`/`stderr` separation, and `boveda describe --json`, paired with a Bubble Tea + Lip Gloss interactive TUI (`boveda tui`) modeled after `observe`.
- **AI-agent native:** Context-safe commands (`secret list` omits values by default, `secret get --out-file`, `boveda run`, `whoami --json`, `policy check --json`, `describe --json`) plus an installable `npx skills` package under `skills/boveda/` and a complete `uzir` migration guide.

### Non-Goals (v1)
- Web UI / browser dashboard (replaced by CLI + interactive TUI).
- Infisical wire-protocol compatibility shim (consumers migrate cleanly to Boveda's native `/v1/*` API and `sdk/go` Go SDK using `boveda import infisical` and `docs/uzir-migration.md`).
- Dynamic secret generation engines (e.g., Vault-style ephemeral PostgreSQL role creation or AWS STS minting).
- Secret reference interpolation (`${OTHER_SECRET}`) — stored values are always returned verbatim.
- Multi-node active-active clustering (deliberate single-instance simplicity; stateless VM recovery from S3 takes seconds).
- Manual Shamir split-key unseal on boot (replaced by unattended auto-unseal via root-owned `0400` keyfile / `systemd-creds` + explicit KEK rotation and offline recovery backup).

---

## 2. System Architecture & Network Boundary

```text
   GitHub Actions / Blacksmith CI         External VMs / Off-VPN Hosts
                 \                                    /
                  +----------------+-----------------+
                                   | HTTPS (TLS 1.3 direct)
                                   v
                       [Caddy Reverse Proxy :443]
                                   | HTTP (loopback)
                                   v
+------------------------------------------------------------------------------+
|                         boveda serve (single binary)                         |
|                                                                              |
|  [Workload Listener 127.0.0.1:8443]     [Admin Listener 127.0.0.1:8444]      |
|   - Public-facing (via Caddy)            - Private only (Tailscale Serve /   |
|   - Rate limited + brute-force guard       SSH tunnel / loopback)            |
|   - Auth: Universal / OIDC / Token       - Full Workload + Admin API         |
|   - Scoped secret/folder read & write    - Identity, Policy, Project CRUD    |
|   - Rejects `private_only` identities    - Audit Log queries & Rekey/Backup  |
|   - Admin routes NOT mounted (404)       - Optional Tailscale WhoIs admin    |
|                   \                             /                            |
|                    +-------------+-------------+                             |
|                                  v                                           |
|                 [Auth, Token Verifier & Policy Engine]                       |
|                  - Ed25519 signed short-lived tokens                         |
|                  - Revocation & `revoked_before` checks                      |
|                  - Allow/Deny path-glob + CIDR evaluation                    |
|                                  |                                           |
|                                  v                                           |
|                [Vault Engine (In-Memory Index + Write Lock)]                 |
|                 - Sub-ms reads from hydrated index                           |
|                 - Synchronous write-through mutations                        |
|                 - Envelope Crypto (KEK -> Project DEK -> XChaCha20-Poly1305) |
|                    /                               \                         |
|                   v                                 v                        |
|      [Pure-Go SigV4 S3 Store]             [Async Audit Batcher]              |
|       - Atomic per-object PutObject        - Never logs secret values        |
|       - S3 Versioning = free DR            - Periodic zstd JSONL flush       |
+------------------------------------------------------------------------------+
                                   |
                                   v
                   Linode Object Storage / AWS S3 / R2
```

### Split-Listener Deployment Model
1. **Workload Listener (`server.workload_listen`, e.g. `127.0.0.1:8443`):**
   - Exposed publicly as `https://boveda.<domain>` behind **Caddy** with automatic Let's Encrypt TLS 1.3 (DNS-only / grey-cloud in Cloudflare so no third party terminates TLS or inspects tokens/secrets in transit).
   - Mounts **only** `/v1/healthz`, `/v1/readyz`, `/v1/auth/*` (login/renew/revoke/whoami), and `/v1/projects/{project}/envs/{env}/(folders|secrets)*`.
   - Never mounts `/v1/admin/*`, identity management, policy management, or audit endpoints (returns `404`).
   - Automatically rejects any identity whose `network_scope` is `private_only`, even with valid credentials.
2. **Admin Listener (`server.admin_listen`, e.g. `127.0.0.1:8444`):**
   - Exposed privately over Tailscale via `tailscale serve --https=443 http://127.0.0.1:8444` (or accessed over SSH port-forwarding).
   - Mounts both workload routes and full admin routes (`/v1/admin/*`, project/env CRUD, identity CRUD, policy CRUD, audit queries, KEK status/rekey, backup export).
   - Accepts explicit admin identity tokens universally, plus optional Tailscale `WhoIs` auto-authentication (`auth.tailscale_whois`) when enabled on the private listener.
3. **Flexibility:** Either listener can be disabled in `boveda.yaml` (e.g., private-only for an air-gapped tailnet, or single-listener if desired) without code changes.

---

## 3. Domain Model, Identities & Authorization

### 3.1 Secret Hierarchy
- **Project:** Identified by URL-safe `slug` (e.g., `uzirctl`, `control`, `uzir-agents`), with a display name, description, and isolated per-project DEK.
- **Environment:** Scoped inside a project by `slug` (e.g., `prod`, `dev`, `staging`).
- **Folder:** POSIX-style normalized path starting with `/` (e.g., `/`, `/deploy`, `/keys`, `/control/nodes/latte`, `/client/ios`). Root `/` always exists. Intermediate folders can be auto-created via `ensure` or `create_folders=true` on secret writes.
- **Secret:** Identified by `(project, env, path, name)`.
  - Stores exact raw bytes (`[]byte`, base64-encoded on the JSON wire when `encoding: "base64"`, or UTF-8 string when valid UTF-8 with `encoding: "utf8"`).
  - Never strips leading/trailing spaces or newlines.
  - Maintains monotonic integer `version` (`1, 2, ...`) and bounded version history (default last `25` versions, configurable per server/project) with one-command rollback.
  - Stores non-secret metadata: `content_type`, `notes`, `byte_length`, `sha256` (of plaintext for drift checks without revealing values), `created_at`, `updated_at`, `created_by`, `updated_by`.

### 3.2 Identities & Authentication Methods
All identities are first-class objects stored encrypted in S3 (`vault/identities/<id>.enc`), with no cap on count:

1. **Universal Auth (`auth_type: "universal"`):**
   - Authenticates via `POST /v1/auth/universal/login` with `client_id` and `client_secret`.
   - Supports multiple active client secrets per identity (each with an ID, prefix, description, optional expiration, and Argon2id hash) for zero-downtime secret rotation.
2. **GitHub / Generic OIDC Auth (`auth_type: "oidc"`):**
   - Authenticates via `POST /v1/auth/oidc/login` with `identity_id` and `jwt`.
   - Validates signature against cached OIDC JWKS discovered via `/.well-known/openid-configuration` (default GitHub `https://token.actions.githubusercontent.com`), with automatic rate-limited JWKS refresh on unknown `kid`, `exp`/`nbf`/`iat` validation with bounded clock skew, exact `issuer`, exact `audience`, `subject` glob match, and required `claims` map (exact or glob match on e.g. `repository`, `ref`, `environment`, `job_workflow_ref`).
   - **Zero-config audience matching:** Defaults `audience` to `server.public_url` on both server and client/CLI unless overridden via `BOVEDA_OIDC_AUDIENCE`.
   - **Ergonomic setup & debugging:** Supports declarative `boveda identity apply -f <file.yaml>` (and stdin), a first-class `create-github-oidc` preset, a guided TUI wizard, `boveda identity snippet <id>` (generating GitHub Actions YAML or zero-`uses:` curl snippets), `boveda identity oidc test <id>` (offline/server dry-run claim simulator), and actionable mismatch reasons in the Admin Audit Log (while keeping public HTTP errors safely opaque).
   - **Guided agent setup:** The `skills/boveda` skill walks users through choosing repository, branches/environments, and path policies interactively, then constructs, dry-runs, and applies the exact CLI call.
3. **Admin / Operator Identities (`role: "admin"`):**
   - Can use Universal Auth (or a bootstrap admin token on initial setup) on the **Admin Listener**.
   - Optional **Tailscale `WhoIs` mapping** on the private listener: when enabled, verifies the peer directly against the local `tailscaled` Unix socket (`LocalClient.WhoIs`) or trusted local proxy headers from `tailscale serve` and maps listed Tailscale logins/tags to an admin identity.

### 3.3 Short-Lived Session Tokens
- Login returns an opaque signed bearer token (`bvd_tok_<base64url(payload)>.<base64url(ed25519_sig)>`) signed by an Ed25519 signing key stored in `vault/meta/keyring.enc`.
- Claims inside the token: `jti` (unique token ID), `sub` (identity ID), `iat`, `exp`, `max_exp`, `scope_net` (`public` | `private`).
- **Why signed + revocable:**
  - Zero S3 writes on every login/auth exchange (fast CI & agent logins, zero S3 write cost).
  - Active tokens survive `boveda serve` restarts and upgrades cleanly.
  - Every request still checks live identity state in memory (`disabled`, `revoked_before`, per-`jti` revocation list, and current policies), so revoking an identity or tightening a policy takes effect **immediately**.
- Per-identity `token_ttl` (default `15m`) and `max_ttl` (default `2h`). Renewable via `POST /v1/auth/token/renew` up to `max_exp`.

### 3.4 Fine-Grained Path Policies & Network Scope
Every identity specifies:
- `network_scope`: `"private_only"` (default) or `"any"`.
- `allowed_cidrs`: optional list of CIDR blocks checked against the client IP (respecting trusted proxy configuration for Caddy).
- `policies`: ordered list of rules:
  ```yaml
  - effect: allow # or deny
    projects: ["uzirctl"]
    environments: ["prod"]
    paths: ["/**"]
    actions: ["read", "list"]
  - effect: deny
    projects: ["uzirctl"]
    environments: ["prod"]
    paths: ["/uziredit/**", "/client/**"]
    actions: ["*"]
  ```
- **Evaluation semantics:** Default-deny. A request is permitted if and only if at least one `allow` rule matches `(project, env, path, action)` and **no** `deny` rule matches.
- **Actions:** `list` (list folders & secret metadata without values), `read` (read secret values), `write` (create/update secrets & folders), `delete` (delete secrets/folders), `admin` (manage projects, environments, identities, policies, audit logs, and vault operations — always requires the Admin Listener unless explicitly configured otherwise).

---

## 4. Cryptography & S3 Backing Store

### 4.1 Master Key (KEK) & Envelope Encryption
- **Master Key (KEK):** 32-byte random key loaded at startup from a root-owned `0400` keyfile (`storage.kek_file`, compatible with `systemd-creds` / `LoadCredential`) or environment variable (`BOVEDA_KEK`).
- **Keyring (`vault/meta/keyring.enc`):** Encrypted by the active KEK; holds:
  - Active and historical KEK metadata (`kek_id`) so `boveda admin rekey` can re-wrap the keyring under a new KEK without re-encrypting every secret object immediately (plus an optional `--rewrap-all` flag to rotate DEKs too).
  - Per-project 32-byte Data Encryption Keys (DEKs).
  - Vault-wide DEK for identity/metadata objects.
  - Ed25519 token-signing keypair.
- **Object Encryption:** Every encrypted S3 blob uses a self-describing binary/JSON envelope:
  - `format_version`, `key_id`, `nonce` (24 bytes CSPRNG), `ciphertext` (`XChaCha20-Poly1305`).
  - **Associated Data (AAD):** Deterministically binds object type and canonical coordinates (e.g. `secret:v1:<project>:<env>:<path>:<name>`), preventing ciphertext swapping or path tampering in S3.

### 4.2 S3 Object Layout
Pure-Go AWS Signature V4 client over `net/http` (supporting path-style and virtual-hosted-style URLs for Linode Object Storage / Ceph RGW, AWS S3, Cloudflare R2, and MinIO), plus a local `file://` backend for unit tests and local dev:

```text
<bucket>/<prefix>/
├── vault/
│   ├── meta/
│   │   └── keyring.enc
│   ├── projects/
│   │   └── <project_slug>/
│   │       ├── meta.enc                      # Project info, envs, explicit folder list
│   │       └── envs/
│   │           └── <env_slug>/
│   │               └── secrets/
│   │                   └── <sha256(path\0name)>.enc
│   ├── identities/
│   │   └── <identity_id>.enc
│   └── revocations/
│       └── tokens.enc                        # Explicit JTI revocations (pruned on expiry)
└── audit/
    └── YYYY/MM/DD/
        └── <timestamp>-<ulid>.jsonl.zst      # Batched zstd-compressed audit logs
```

- **Durability & Recovery:** Every mutation holds the server's in-process write mutex and executes a synchronous atomic `PutObject` to S3 before acknowledging `200`/`201`. Enabling S3 Bucket Versioning provides automatic immutable version history of every object write and delete.
- **Startup & Performance:** `boveda serve` lists objects once via `ListObjectsV2`, decrypts metadata/identities into memory (~100–200ms for typical vaults), and serves reads in sub-millisecond time.
- **Audit Logging:** Every auth attempt, token renewal/revocation, secret read/list/write/delete, and admin mutation emits a structured event (`timestamp`, `request_id`, `actor_id`, `actor_name`, `auth_method`, `listener`, `source_ip`, `action`, `project`, `env`, `path`, `secret_name`, `outcome`, `error_code`). Events are buffered in memory, queryable immediately via the Admin API, and flushed to S3 periodically (e.g. every 30s or 500 events) and on graceful shutdown. Secret values and raw bearer tokens are structurally excluded from audit records.

---

## 5. Native HTTP REST API (`/v1/*`) & Go SDK (`sdk/go/`)

### 5.1 Workload Endpoints (Workload & Admin Listeners)
- `GET /v1/healthz`, `GET /v1/readyz` — unauthenticated liveness/readiness probes.
- `POST /v1/auth/universal/login` — exchange `client_id` + `client_secret` for short-lived token.
- `POST /v1/auth/oidc/login` — exchange `identity_id` + OIDC `jwt` for short-lived token.
- `POST /v1/auth/token/renew` — renew current token up to `max_exp`.
- `POST /v1/auth/token/revoke` — immediately revoke current token.
- `GET /v1/auth/whoami` — returns caller identity metadata, token expiry, `network_scope`, and effective policy rules.
- `GET /v1/projects/{project}/envs/{env}/folders?path=/...&recursive=true` — list folders.
- `POST /v1/projects/{project}/envs/{env}/folders` — create/ensure folder path (creates intermediate segments atomically).
- `DELETE /v1/projects/{project}/envs/{env}/folders?path=/...&recursive=false` — delete folder.
- `GET /v1/projects/{project}/envs/{env}/secrets?path=/...&recursive=false&include_values=false` — list secrets in a folder (`include_values=false` requires only `list`; `include_values=true` requires `read`).
- `GET /v1/projects/{project}/envs/{env}/secrets/{name}?path=/...&version=latest` — fetch single secret (exact value + metadata).
- `PUT /v1/projects/{project}/envs/{env}/secrets/{name}` — atomic create-or-update (optional `expected_version` for optimistic concurrency, optional `create_folders: true`).
- `DELETE /v1/projects/{project}/envs/{env}/secrets/{name}?path=/...` — delete secret.
- `GET /v1/projects/{project}/envs/{env}/secrets/{name}/versions?path=/...` — list versions (metadata only unless `include_values=true`).
- `POST /v1/projects/{project}/envs/{env}/secrets/{name}/rollback` — create a new head version copied from a prior version.

### 5.2 Admin Endpoints (Admin Listener Only)
- `GET /v1/admin/status` — vault stats, active KEK ID, S3 bucket health, counts.
- `GET/POST /v1/admin/projects`, `GET/PATCH/DELETE /v1/admin/projects/{project}`
- `POST/DELETE /v1/admin/projects/{project}/envs/{env}`
- `GET/POST /v1/admin/identities`, `GET/PATCH/DELETE /v1/admin/identities/{id}`
- `POST /v1/admin/identities/{id}/secrets`, `DELETE /v1/admin/identities/{id}/secrets/{secret_id}` — mint/revoke Universal Auth client secrets (plaintext returned once on creation).
- `POST /v1/admin/identities/{id}/revoke-tokens` — invalidate all active tokens for an identity immediately.
- `POST /v1/admin/policies/check` — dry-run policy evaluation for any `(identity_id, action, project, env, path, listener, source_ip)`.
- `GET /v1/admin/audit` — filterable audit log query (`since`, `until`, `actor`, `project`, `action`, `outcome`, `limit`).
- `POST /v1/admin/rekey` — rotate KEK (and optionally re-wrap DEKs).
- `POST /v1/admin/backup` — stream encrypted portable vault snapshot for offline DR.

### 5.3 Public Go SDK (`sdk/go/`)
Designed for direct consumption by `uzirctl` and other Cafecito Games Go tools:
- Clean `Client` supporting `WithToken`, `WithTokenFile` (re-reads broker sink dynamically on every auth/401), `WithUniversalAuth`, and `WithGitHubOIDC` (`ACTIONS_ID_TOKEN_REQUEST_URL` / `ACTIONS_ID_TOKEN_REQUEST_TOKEN` or pre-minted `BOVEDA_OIDC_JWT`).
- Built-in exponential-backoff retries on transport errors, `429`, and `5xx`, plus automatic single re-auth on `401`.
- Optional per-folder secret cache helper for bulk consumers like `uzirctl`.

---

## 6. CLI, Token Broker Agent, Interactive TUI & Migration

### 6.1 Cobra CLI (`server/cmd/boveda`)
- **Global flags:** `--url` (`BOVEDA_URL`), `--token` (`BOVEDA_TOKEN`), `--token-file` (`BOVEDA_TOKEN_FILE`), `--profile` (`BOVEDA_PROFILE`), `--json`, `--log-level`, `--log-format`.
- **Exit codes:** `0` success, `1` runtime/API failure, `2` usage/flag error, `3` auth/permission denied, `4` not found.
- **Strict `stdout`/`stderr` separation** and full schema introspection via `boveda describe --json`.
- **Commands:**
  - `boveda init` — generate a fresh 256-bit KEK, starter `boveda.yaml`, and initial bootstrap admin credentials.
  - `boveda serve --config /etc/boveda/boveda.yaml` — run the split-listener server with graceful `SIGINT`/`SIGTERM` audit flush and drain.
  - `boveda tui` — launch the Bubble Tea interactive TUI.
  - `boveda agent --config /etc/boveda/agent.yaml` — local token-broker daemon replacing `infisical agent`: authenticates with a root/service-user-owned Universal Auth credential, renews the short-lived token before expiry, and atomically writes (`tmp` + `rename`, mode `0640`) to a tmpfs sink file (e.g., `/run/boveda/<profile>-token`).
  - `boveda auth` — `login`, `whoami`, `revoke`, `profile set/list/use/remove` (supports broker sink, macOS Keychain, or `0600` file).
  - `boveda project` / `boveda env` / `boveda folder` — `list`, `create`, `ensure`, `delete`.
  - `boveda secret` — `list` (metadata only by default; `--reveal` opt-in), `get` (`--raw`, `--out-file <path> --mode 0600`, `--version`), `set` (`--from-file`, `--stdin`, `--trim-newline`, `--base64`, `$EDITOR`, or masked prompt), `delete`, `versions`, `rollback`.
  - `boveda identity` — `list`, `create`, `get`, `update`, `delete`, `secret create/revoke`, `oidc set`, `policy set/check`, `revoke-tokens`.
  - `boveda run --project <p> --env <e> --path </...> [--recursive] -- <cmd...>` — inject secrets directly into a child process environment without writing `.env` files to disk.
  - `boveda export --project <p> --env <e> --path </...> --format dotenv|json|ini|shell [--merge-file ...]` — export secrets cleanly (supports replacing `uzir`'s `fetch-local-config.sh`).
  - `boveda audit list` — query audit events.
  - `boveda admin status|rekey|backup|restore` — vault administration and DR.
  - `boveda import infisical` — authenticate to Infisical (Universal Auth or token), export selected projects/envs/folders into Boveda, and verify byte-for-byte parity (with `--dry-run`).
  - `boveda describe`, `boveda version`.

### 6.2 Interactive TUI (`boveda tui`)
Pure-Go Bubble Tea + Lip Gloss keyboard-driven TUI modeled after `observe/internal/tui`:
1. **Explorer View:** Split pane with `Projects → Environments → Folders` tree on the left and secrets table on the right. Values stay masked (`••••••••`) by default; `r` toggles reveal, `c` copies to clipboard with auto-clear, `n` creates a secret, `e` edits inline or in `$EDITOR`, `f` creates a folder, `v` opens version history with one-key rollback, `d` deletes with confirmation, `/` fuzzy-searches across folders and keys.
2. **Identities & Policies View:** Browse Universal Auth & OIDC identities, inspect/edit path policies and `network_scope`, create new identities (`n`), mint/rotate client secrets (displayed once with copy prompt), configure GitHub OIDC claims, and revoke tokens/identities (`x`).
3. **Audit Log View:** Live-filterable stream of auth and secret access events by actor, project, action, and outcome.
4. **Status & S3 View:** Server health, active KEK ID, S3 bucket status, recent audit flush time, and counts.

---

## 7. AI-Agent Ergonomics & `npx skills` Package

Installed via `npx skills add cafecito-games/boveda` from `skills/boveda/`:
- `skills/boveda/SKILL.md` — concise orient-first guide (`boveda version --json`, `boveda describe --json`, `boveda whoami --json`), safe secret-handling workflow, and common tasks.
- `skills/boveda/references/commands.md` — complete command, flag, policy grammar, OIDC setup, and `boveda agent` reference.
- `skills/boveda/references/security.md` — agent hygiene rules (never print raw secrets into chat/logs/commits; prefer `boveda secret list --json`, `boveda secret get --out-file`, and `boveda run`; check `boveda whoami --json` and `boveda policy check --json` before mutating).
- `skills/boveda/references/uzir-migration.md` (and `docs/uzir-migration.md`) — end-to-end guide for an agent or operator to migrate `cafecito-games/uzir` (`uzirctl` backend, `fetch-local-config.sh`, credential bridge, `boveda agent` systemd unit, and GitHub Actions workflows including Blacksmith `infrastructure-plan.yml`) off Infisical onto Boveda.

---

## 8. Repository Structure, Tooling & Deployment

Matches `../observe`, `../luascript`, and `../bt`:

```text
boveda/
├── .github/workflows/
│   ├── pr-checks.yml          # build/vet, test -race, lint/format/header, goreleaser snapshot
│   └── release.yml            # verify + workflow_dispatch semver tag + goreleaser + homebrew-tap
├── .go-header.yml             # Copyright (c) 2026 Cafecito Games LLC / SPDX-License-Identifier: MIT
├── .golangci.yml              # golangci-lint v2 (goheader, modernize, revive, staticcheck, etc.)
├── AGENTS.md
├── Dockerfile                 # Multi-stage distroless/scratch static binary image
├── LICENSE                    # MIT
├── README.md
├── SPEC.md
├── Taskfile.yml               # Namespaced server:*, sdk:go:*, ios:* tasks + GOWORK=off gate
├── go.work                    # Go workspace wiring ./sdk/go and ./server
├── android/                   # Placeholder README for future Android client
├── api/                       # Language-neutral OpenAPI specs and shared test fixtures
├── docs/
│   ├── runbooks/releasing.md  # Two-step release order, tag formats, and GOWORK=off gate
│   └── uzir-migration.md      # Complete agent-ready migration guide for cafecito-games/uzir
├── sdk/
│   └── go/                    # Public Go SDK module (github.com/cafecito-games/boveda/sdk/go)
├── server/
│   ├── .goreleaser.yaml       # CGO_ENABLED=0 darwin/linux/windows amd64/arm64 + homebrew cask
│   ├── go.mod                 # Server/CLI module (github.com/cafecito-games/boveda/server)
│   ├── cmd/boveda/            # Cobra CLI + serve + tui + agent + import + describe
│   ├── configs/
│   │   ├── example.yaml       # Annotated boveda.yaml
│   │   ├── agent.example.yaml # Annotated boveda agent config
│   │   ├── Caddyfile.example  # Direct TLS 1.3 reverse proxy for workload listener
│   │   └── systemd/           # Example boveda.service & boveda-agent@.service units
│   └── internal/
│       ├── audit/             # Structured audit log ring + S3 zstd batch writer & query reader
│       ├── auth/              # Universal Auth, GitHub OIDC JWKS validator, Ed25519 tokens, WhoIs
│       ├── broker/            # Local token-broker daemon (`boveda agent`) with atomic sink writes
│       ├── config/            # Fail-closed YAML + env config loader
│       ├── crypto/            # KEK/DEK keyring & XChaCha20-Poly1305 AEAD envelope codec
│       ├── importer/          # Infisical API importer + parity verifier
│       ├── model/             # Shared domain types, API DTOs, error codes
│       ├── policy/            # Allow/Deny path-glob + CIDR + network_scope evaluator
│       ├── server/            # Split Workload + Admin HTTP servers, rate limiter, middleware
│       ├── storage/           # Storage interface + Pure-Go SigV4 S3 store + local file store
│       ├── telemetry/         # Observe Go SDK structured logging, metrics, and tracing
│       ├── tui/               # Bubble Tea + Lip Gloss interactive TUI
│       └── vault/             # Core vault engine, write serialization, versioning, backup/rekey
├── skills/boveda/             # npx skills installable agent skill
└── web/                       # Placeholder README for future web client
```

### Linode Cost & Deployment Profile
- **Compute:** Runs on a single `$5/mo` Linode Nanode (1 GB RAM / 25 GB SSD) or co-located on an existing small infra/observe VM alongside Caddy + `tailscaled`.
- **Storage:** Uses existing Linode Object Storage bucket (`$5/mo` shared across projects, with Bucket Versioning enabled).
- **TLS & Networking:** Caddy serves `https://boveda.<domain>` directly on `:443` (workload listener only); `tailscale serve` exposes the admin listener exclusively to your tailnet.
