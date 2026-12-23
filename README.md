<div align="center">

<img src="docs/assets/mascot.svg" alt="Bóveda mascot: a friendly bank vault" width="168">

# Bóveda

**Minimal self-hosted secrets.**<br>
One static binary. Zero database. S3-backed.

<a href="https://github.com/cafecito-games/boveda/actions/workflows/pr-checks.yml"><img src="https://github.com/cafecito-games/boveda/actions/workflows/pr-checks.yml/badge.svg" alt="PR Checks"></a>
<a href="https://pkg.go.dev/github.com/cafecito-games/boveda"><img src="https://pkg.go.dev/badge/github.com/cafecito-games/boveda.svg" alt="Go Reference"></a>
<img src="https://img.shields.io/badge/go-1.26%2B-00ADD8?logo=go&logoColor=white" alt="Go 1.26+">
<img src="https://img.shields.io/badge/cgo-disabled-2ea44f" alt="CGO_ENABLED=0">
<a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT License"></a>

[Demo](#demo) · [Install](#install) · [Quickstart](#quickstart) · [GitHub Actions](#github-actions) · [Docker](#docker) · [Security Model](#security-model) · [CLI](#cli-reference) · [Agent Setup](#let-an-agent-set-it-up-for-you) · [Spec](SPEC.md)

</div>

---

**Bóveda** is a minimal, zero-database, single-binary secret manager, local token-broker daemon
(`boveda agent`), CLI, interactive TUI, and Go SDK written in pure Go by
[Cafecito Games](https://github.com/cafecito-games).

It replaces hosted secret managers (and per-identity / RBAC paywalls) across operator workstations,
AI agent hosts, production VMs, and GitHub Actions CI on a single **$5/mo Linux VM** (or co-located
on an existing host) backed by any S3-compatible object store — Linode Object Storage, AWS S3,
Cloudflare R2, or MinIO.

### How it fits together

```text
  GitHub Actions / Blacksmith CI         Operators & Private Hosts
                │                                    │
                ▼ HTTPS (Caddy TLS 1.3)              ▼ Tailscale Serve / SSH
     [Workload Listener :8443]            [Admin Listener :8444]
      - Scoped secret/folder API           - Full Workload + Admin API
      - Rejects private_only IDs           - Identity, Policy & Project CRUD
      - Admin routes unmounted (404)       - Audit Log, Rekey & Backup
                └──────────────┬───────────────┘
                               ▼
              [Ed25519 Tokens · Allow/Deny Path Policy]
                               ▼
       [Envelope Crypto: KEK → Project DEK → XChaCha20-Poly1305]
                      ╱                 ╲
                     ▼                   ▼
        [Pure-Go SigV4 S3 Store]   [Async zstd Audit Archive]
         (S3 Versioning = DR)       (Zero secret values logged)
```

## Demo

<p align="center">
  <img src="demo/boveda-demo.gif" alt="Bóveda demo: CLI secret injection, GitHub OIDC dry-run, split-listener defense, and interactive TUI" width="100%">
</p>

Metadata-only listing, zero-`.env` `boveda run` injection, GitHub OIDC claim simulation, allow/deny
path policies, split-listener `private_only` enforcement, and a live tour of the four-view TUI
(fuzzy search, reveal, live version rollback `v3 -> v4`, OIDC snippet modal, client-secret minting,
and denied audit log filtering). Nothing in the recording is staged — it is driven end to end
against a real server by [`demo/record.sh`](demo/record.sh), and you can replay or re-record it
yourself:

```sh
asciinema play demo/boveda-demo.cast   # replay
demo/record.sh                         # re-record the .cast and .gif
```

See [demo/README.md](demo/README.md) for the seed script, storyboard, and recording options.

## Why Bóveda

| | What you get |
| --- | --- |
| **One binary, zero database** | A static `CGO_ENABLED=0` executable. Encrypted objects live in S3 with atomic `PutObject`; no Postgres, Redis, Raft, or Shamir ceremony. |
| **Fine-grained policies for free** | Unlimited Universal Auth and GitHub/generic OIDC machine identities, per-identity allow/deny path globs, CIDR allowlists, and `private_only` vs `any` network scoping. |
| **Split-listener boundary** | Public Workload Listener (`:8443` behind Caddy TLS 1.3) lets ephemeral CI runners fetch scoped secrets without Tailscale, while `/v1/admin/*` and `private_only` identities live exclusively on the private Admin Listener (`:8444` via `tailscale serve` or SSH). |
| **Exact-byte secret fidelity** | Preserves trailing spaces, trailing newlines, multiline PEM blocks, and raw binary files verbatim — with monotonic version history and one-command rollback. |
| **Local token broker included** | `boveda agent` holds long-lived Universal Auth credentials under a dedicated service user (Linux `systemd`) or root LaunchDaemon (macOS `launchd`), reports sink backing storage at startup, and writes rotating short-lived tokens atomically to a local sink (`BOVEDA_TOKEN_FILE`). |
| **CLI, TUI, SDK & agent-native** | Universal `--json`, strict stdout/stderr separation, `boveda describe --json`, a 4-view Bubble Tea TUI (`boveda tui`), a public Go SDK (`sdk/go`), and an installable `npx skills` package. |

## Install

```sh
# Verified release binary install (recommended: verifies Sigstore checksum signature,
# SPDX SBOM, and GitHub SLSA attestations for both archive and extracted binary)
./scripts/install-verified.sh \
  --version v0.5.0 --os linux --arch amd64 --commit <40-char-release-commit-sha>

# Homebrew (verifies archive SHA-256 against cafecito-games/homebrew-tap; does not run cosign/gh locally)
brew install cafecito-games/tap/boveda

# Go source build (verifies Go module sums via go.sum; binaries are local builds and do not match release attestations)
go install github.com/cafecito-games/boveda/server/cmd/boveda@latest

# Docker (multi-arch: linux/amd64, linux/arm64)
docker run -d --name boveda \
  -p 127.0.0.1:8443:8443 -p 127.0.0.1:8444:8444 \
  -v boveda-data:/var/lib/boveda \
  -v "$PWD/boveda.yaml:/etc/boveda/boveda.yaml:ro" \
  -v "$PWD/master.kek:/etc/boveda/master.kek:ro" \
  -e BOVEDA_S3_ACCESS_KEY -e BOVEDA_S3_SECRET_KEY -e BOVEDA_BOOTSTRAP_ADMIN_TOKEN \
  --stop-timeout 30 \
  ghcr.io/cafecito-games/boveda:latest

# AI coding agent skills (boveda + setup-boveda)
npx skills add cafecito-games/boveda
```

See [Docker](#docker) for the port-binding, KEK ownership, and shutdown details that matter, and
[docs/security/release-verification.md](docs/security/release-verification.md) for exact POSIX and
Windows verification commands (`scripts/install-verified.sh`, `scripts/install-verified.ps1`, and
manual `cosign` + `gh attestation verify` steps), dependencies, rollback, and what Homebrew and
source builds do and do not verify.

Prebuilt macOS, Linux, and Windows binaries (`amd64` / `arm64`), per-binary SPDX 2.3 JSON SBOMs,
and Sigstore-signed `checksums.txt` bundles are attached to every
[release](https://github.com/cafecito-games/boveda/releases).

Or hand the whole setup to a coding agent — there is a
[copy-paste prompt](#let-an-agent-set-it-up-for-you) that walks it through installing, configuring,
daemonizing, and verifying a server.

## Quickstart

**1. Initialize a Master Key (KEK) and config.** Start from [`server/configs/example.yaml`](server/configs/example.yaml)
or run `boveda init`:

```sh
boveda init --kek-file /etc/boveda/master.kek --config /etc/boveda/boveda.yaml
```

Back up `/etc/boveda/master.kek` offline immediately. S3 credentials and optional bootstrap tokens
are always loaded from environment variables (never inlined in YAML).

**2. Run the server.**

```sh
boveda serve --config /etc/boveda/boveda.yaml
```

Production deployments pair [`server/configs/systemd/boveda.service`](server/configs/systemd/boveda.service) with [`server/configs/Caddyfile.example`](server/configs/Caddyfile.example)
for the public Workload Listener (`127.0.0.1:8443`) and `tailscale serve --https=443 http://127.0.0.1:8444`
for the private Admin Listener. Both shipped systemd units enforce `ProtectHome=yes`; if `boveda` was
installed via Homebrew on Linux (`/home/linuxbrew/.linuxbrew/bin/boveda`), apply the matching Linuxbrew
drop-in override under [`server/configs/systemd/`](server/configs/systemd/README.md) or install a
root-owned copy outside `/home`.

The provider-free [`linux-host` OpenTofu module](deploy/tofu/modules/linux-host) renders the hardened
Bóveda cloud-init bootstrap. The opinionated [`Linode deployment`](deploy/tofu/linode) reuses it and
adds compute, a default-deny Cloud Firewall, DNS, and a versioned Object Storage bucket. Runtime
credentials and the host-generated KEK stay out of OpenTofu state and cloud-init metadata.

**3. Explore interactively with the TUI.**

```sh
export BOVEDA_URL="https://boveda.<your-tailnet>.ts.net"
export BOVEDA_TOKEN="$BOVEDA_BOOTSTRAP_ADMIN_TOKEN"
boveda tui
```

Four Bubble Tea views: **Explorer** (Projects -> Environments -> Folders -> masked secrets with
version history & rollback), **Identities & Policies**, **Audit Log**, and **Status & S3**.

**4. Create a project and a scoped GitHub OIDC identity declaratively.**

```sh
boveda project create app --display-name "App" --env prod

boveda identity apply -f - <<'YAML'
id: app-ci
name: app-ci
auth_type: oidc
network_scope: any
token_ttl_seconds: 3600
max_ttl_seconds: 3600
oidc:
  provider: github
  issuer: https://token.actions.githubusercontent.com
  audience: https://boveda.example.com
  subject: "repo:org/app:environment:*"
  claims:
    repository: ["org/app"]
    ref: ["refs/heads/main"]
    environment: ["production"]
policies:
  - effect: allow
    projects: ["app"]
    environments: ["prod"]
    paths: ["/**"]
    actions: ["list", "read"]
  - effect: deny
    projects: ["app"]
    environments: ["prod"]
    paths: ["/release-signing/**"]
    actions: ["*"]
YAML

# Dry-run OIDC claims, verify policies, and generate a ready-to-paste workflow snippet
boveda identity oidc test app-ci --claim iss=https://token.actions.githubusercontent.com \
  --claim aud=https://boveda.example.com --claim sub=repo:org/app:environment:production \
  --claim repository=org/app --claim ref=refs/heads/main --claim environment=production --json
boveda identity policy check app-ci --action read --project app --env prod --path /release-signing/key --listener workload --json
boveda identity snippet app-ci --format github-actions
```

**5. Store secrets and inject them without `.env` files.**

```sh
# Write from stdin or file (exact bytes preserved)
boveda secret set db_password --project app --env prod --path /db --create-folders --from-file ./db.pass

# List metadata safely (values omitted by default)
boveda secret list --project app --env prod --path /db --json

# Inject into a child process directly
boveda run --project app --env prod --path /db -- ./bin/migrate

# Export cleanly (with non-destructive merge for INI files)
boveda export --project app --env dev --path /client --format ini --merge-file ./local.cfg --out-file ./local.cfg --mode 0600
```

**6. Run the local token broker (`boveda agent`) on Linux or macOS.**

Configure `/etc/boveda/agent-app.yaml` from [`server/configs/agent.example.yaml`](server/configs/agent.example.yaml):

- **Linux (`systemd`):** install [`server/configs/systemd/boveda-agent@.service`](server/configs/systemd/boveda-agent@.service)
  with a tmpfs sink under `/run/boveda/` (if installed via Homebrew on Linux, also install
  [`server/configs/systemd/boveda-agent@.service.d/linuxbrew.conf`](server/configs/systemd/boveda-agent@.service.d/linuxbrew.conf)
  or copy the binary outside `/home` — see [`server/configs/systemd/README.md`](server/configs/systemd/README.md)).
- **macOS (`launchd`):** install [`server/configs/launchd/games.cafecito.boveda-agent.plist`](server/configs/launchd/games.cafecito.boveda-agent.plist)
  under `/Library/LaunchDaemons/` (not `~/Library/LaunchAgents`) so `0400 root:wheel` credentials stay
  isolated from the operator user. Because macOS has no `tmpfs`, `/var/run/boveda/` sits on persistent
  disk unless mounted on an optional `hdiutil` RAM disk — `boveda agent` inspects and reports the
  sink's backing filesystem at startup (see [`server/configs/launchd/README.md`](server/configs/launchd/README.md)).

```sh
boveda agent --config /etc/boveda/agent-app.yaml
```

Consumers point `BOVEDA_TOKEN_FILE` at the rotating sink (`/run/boveda/app-token` on Linux or
`/var/run/boveda/app-token` on macOS) and never hold the long-lived Universal Auth client secret.

## GitHub Actions (`cafecito-games/boveda/action`)

Consume secrets directly in GitHub Actions workflows without installing the CLI or maintaining shell scripts using the first-party [`action/`](action/README.md) Node 24 action:

```yaml
permissions:
  id-token: write
  contents: read

steps:
  - name: Fetch secrets from Bóveda
    uses: cafecito-games/boveda/action@action/v1
    with:
      url: https://boveda.example.com
      identity-id: app-ci
      project: app
      environment: prod
      path: /deploy
      write-files: |
        signing_key: certs/signing.p8
```

The action exchanges a GitHub OIDC JWT (or Universal Auth fallback) for a short-lived Bóveda token, masks single-line, multiline PEM, and base64/decoded values before exporting to `GITHUB_ENV` or writing mode-`0600` files inside `$RUNNER_TEMP`, and automatically revokes the session token and deletes temp files in its `post:` hook. Generate a ready-to-paste workflow step for any identity with `boveda identity snippet <id>` (or `--format github-actions-cli` / `--format github-actions-curl`). See [action/README.md](action/README.md) for all inputs, outputs, and examples.

## Security Model

- **Envelope encryption (`XChaCha20-Poly1305`):** A 256-bit Master Key (KEK) wraps the keyring
  (`vault/meta/keyring.enc`), which holds isolated per-project 256-bit DEKs and the Ed25519
  token-signing keypair. Every encrypted S3 object binds its canonical type and coordinates as AEAD
  Associated Data (AAD) to prevent ciphertext swapping or path tampering. Zero plaintext is ever
  written to S3.
- **Signed, immediately revocable tokens:** Short-lived bearer tokens (`bvd_tok_...`) are Ed25519
  signed so logins incur zero S3 writes and survive server restarts, while every request still
  checks live identity state (`disabled`, `revoked_before`, JTI revocations, and current policies)
  in memory.
- **Default-deny authorization:** A request succeeds only when the identity's `network_scope`
  permits the listener, at least one `allow` rule matches `(project, env, path, action)`, and no
  `deny` rule matches.
- **Secret-free audit trail:** Every auth attempt, secret operation, and admin mutation emits a
  structured event buffered in memory and flushed periodically as `zstd`-compressed JSONL to S3.
  Secret values and raw bearer tokens are structurally excluded.

## Docker

Every release publishes a multi-architecture (`linux/amd64`, `linux/arm64`) image to GHCR:

```sh
docker pull ghcr.io/cafecito-games/boveda:latest
```

Tags are `vX.Y.Z` and `X.Y.Z` (immutable), plus `X.Y` and `latest`, which only ever move to the
newest stable release. The runtime stage is `gcr.io/distroless/static:nonroot` — no shell, no
package manager, nothing but the static binary, CA certificates, and zoneinfo — and it runs as
uid `65532`.

The quickest correct deployment is [`docker-compose.yaml`](docker-compose.yaml) with
[`server/configs/container.yaml`](server/configs/container.yaml) as `boveda.yaml`:

```sh
curl -O https://raw.githubusercontent.com/cafecito-games/boveda/main/docker-compose.yaml
curl -o boveda.yaml https://raw.githubusercontent.com/cafecito-games/boveda/main/server/configs/container.yaml
openssl rand -hex 32 > master.kek
sudo chown 65532:65532 master.kek && chmod 0400 master.kek
cat > .env <<'EOF'
BOVEDA_S3_ACCESS_KEY=...
BOVEDA_S3_SECRET_KEY=...
BOVEDA_BOOTSTRAP_ADMIN_TOKEN=...
EOF
chmod 0600 .env
docker compose up -d
```

Four things are easy to get wrong, and all four fail silently or lock you out:

**Bind `:8443` and `:8444` inside the container, then restrict at the host.** [`server/configs/example.yaml`](server/configs/example.yaml)
binds both listeners to `127.0.0.1`, which is right for a host install and unreachable from outside
a container. Use [`server/configs/container.yaml`](server/configs/container.yaml) (`":8443"` and `":8444"`) and
publish both ports on loopback only (`127.0.0.1:8443:8443` for Caddy TLS, `127.0.0.1:8444:8444`
for `tailscale serve` or SSH) — never publish `:8444` on `0.0.0.0`.

**Keep `master.kek` readable by uid `65532` and backed up offline.** The distroless container runs
as `nonroot` (`65532:65532`), so a root-owned `0400` bind-mounted `master.kek` (or local `file`
data directory) fails to open unless chowned to `65532:65532` (or passed via `BOVEDA_KEK` in `.env`
with `kek_env: BOVEDA_KEK`). Losing `master.kek` permanently locks the S3 vault.

**Raise the stop timeout above 10 seconds.** On `SIGTERM`, Bóveda stops its listeners and flushes
buffered audit batches to S3 with a 15-second internal budget. Docker's default 10-second grace
period can `SIGKILL` mid-flush. Always pass `--stop-timeout 30` (compose: `stop_grace_period: 30s`).

**Probe `/v1/readyz` from outside.** Distroless has no shell or `curl`, so run readiness checks
against `http://127.0.0.1:8444/v1/readyz` from the host or reverse proxy.

`ENTRYPOINT` is the binary itself, so the same image runs one-off CLI commands against a running
container:

```sh
docker run --rm --network container:boveda ghcr.io/cafecito-games/boveda:latest \
  admin status --url http://127.0.0.1:8444 --token "$BOVEDA_TOKEN" --json
```

To build an image from a source checkout instead, [`Dockerfile`](Dockerfile) still works:

```sh
docker build -t boveda .
```

([`Dockerfile.goreleaser`](Dockerfile.goreleaser) is the runtime-only variant GoReleaser uses for
releases; it copies the already cross-compiled binaries and is not meant for `docker build`.)

### Full-stack Local Demo (LocalStack S3 + Caddy + Token Broker)

To see every moving part working together locally with zero cloud credentials — LocalStack S3
(with Bucket Versioning), split-listener `boveda`, Caddy fronting only the Workload Listener,
a seeded vault, `boveda agent` rotating tokens to a shared sink, and an unprivileged workload
consuming secrets via `BOVEDA_TOKEN_FILE`:

```sh
docker compose -f docker-compose.demo.yaml up --build
```

See [`demo/compose/README.md`](demo/compose/README.md) for commands to launch `boveda tui`,
inspect encrypted S3 envelopes and `.jsonl.zst` audit archives directly in LocalStack, and test
cold-restart durability.

## CLI Reference

| Command | Purpose |
| --- | --- |
| `init` | Generate a 256-bit KEK, starter `boveda.yaml`, and initial bootstrap admin token |
| `serve` | Run the split Workload (`:8443`) and Admin (`:8444`) HTTP servers |
| `tui` | Launch the 4-view interactive Bubble Tea TUI |
| `agent` | Run the local rotating token-broker daemon writing atomic token sinks (tmpfs on Linux; persistent disk or optional `hdiutil` RAM disk on macOS) |
| `auth` | `login`, `enroll`, `whoami`, `revoke`, and `profile set\|list\|use\|remove` |
| `project`, `env`, `folder` | Manage projects, environments, and nested folders |
| `secret` | `list` (metadata-only by default), `get`, `set`, `delete`, `versions`, `rollback` |
| `identity` | CRUD, `apply -f`, `create-github-oidc`, `secret`, `oidc set\|test`, `policy set\|check`, `snippet`, `revoke-tokens` |
| `run` | Inject secrets into a child process environment without writing files |
| `export` | Render secrets as `dotenv`, `json`, `ini`, or `shell` (with `--merge-file`) |
| `audit` | Query structured audit events by actor, project, action, outcome, and time window |
| `admin` | `status`, `rekey` (KEK/DEK rotation), `backup`, and `restore` |
| `import infisical` | Migrate projects, environments, folders, and secrets from Infisical with `--dry-run` and `--verify` |
| `describe`, `version` | Machine-readable CLI schema and build metadata |

Global flags: `--url` (`BOVEDA_URL`), `--token` (`BOVEDA_TOKEN`), `--token-file` (`BOVEDA_TOKEN_FILE`),
`--profile` (`BOVEDA_PROFILE`), `--json`, `--log-level`, `--log-format`.

### Saved CLI defaults

Save the project and environment you use with each auth profile in
`~/.config/boveda/config.yaml` (or `$XDG_CONFIG_HOME/boveda/config.yaml`):

```yaml
profiles:
  work:
    project: app
    env: development
```

With an existing profile named `work`, run `boveda auth profile use work` once.
Then `boveda secret list` uses `app/development`. Add `--env staging` to
target staging for a single call.

Profile selection follows `--profile`, `BOVEDA_PROFILE`, then the saved default
profile. For commands with both project and environment flags, each explicit
flag overrides its configured default independently. You can configure either
field on its own. Continue managing connection settings and credentials with
`boveda auth profile`.

## Go SDK (`github.com/cafecito-games/boveda/sdk/go`)

Install the standalone Go SDK module:

```bash
go get github.com/cafecito-games/boveda/sdk/go
```

Embed Bóveda directly in Go tools (CLIs, services, and internal automation) with automatic retries, single `401`
re-authentication, broker sink reloading, Universal Auth, and GitHub OIDC auto-detection:

```go
import client "github.com/cafecito-games/boveda/sdk/go"

c, err := client.New(
    "https://boveda.example.com",
    client.WithTokenFile("/run/boveda/app-token"),
)
```

## Observability ([Observe](https://github.com/cafecito-games/observe))

Both `boveda serve` and `boveda agent` integrate natively with the zero-dependency
[Observe Go SDK](https://github.com/cafecito-games/observe/tree/main/sdk/go) (`observe:` in
`boveda.yaml` / `agent.yaml`). When enabled, Bóveda exports:

- **Structured logs (`log/slog` via `slogobserve`)**: fans out to stderr and Observe with automatic
  `trace_id`/`span_id` correlation across HTTP access logs, mirrored vault audit events, startup
  hydration, storage failures, audit archive flush failures, and token-broker renewals. Sensitive
  keys and token patterns (`Bearer`, `bvd_tok_*`, `bvd_sec_*`) are redacted before emission.
- **Metrics**:
  - HTTP: `boveda.http.requests`, `boveda.http.request.duration_ms`, `boveda.http.requests_in_flight`,
    `boveda.http.response_bytes`, `boveda.http.rate_limited`, `boveda.http.panics`,
    `boveda.http.ratelimit.tracked_clients`.
  - Auth & Policy: `boveda.auth.attempts`, `boveda.auth.login.duration_ms`,
    `boveda.auth.tokens.issued`, `boveda.auth.tokens.renewed`, `boveda.auth.tokens.revoked`,
    `boveda.policy.evaluations`.
  - Vault & Audit: `boveda.vault.operations`, `boveda.vault.hydration.duration_ms`,
    `boveda.vault.rekey.duration_ms`, `boveda.vault.rekey.objects_rewrapped`,
    `boveda.vault.backup.duration_ms`, `boveda.vault.backup.bytes`, periodic inventory gauges
    (`boveda.vault.projects`, `boveda.vault.environments`, `boveda.vault.secrets`,
    `boveda.vault.secret_versions`, `boveda.vault.identities`, `boveda.vault.identities.disabled`,
    `boveda.vault.revoked_tokens`, `boveda.vault.uptime_seconds`), and audit archiver metrics
    (`boveda.audit.buffered_events`, `boveda.audit.ring_events`, `boveda.audit.flush.duration_ms`,
    `boveda.audit.flush.events`, `boveda.audit.flush.bytes`, `boveda.audit.dropped_events`).
  - Storage & Runtime: `boveda.storage.operations`, `boveda.storage.operation.duration_ms`,
    `boveda.storage.bytes`, and Go runtime gauges (`boveda.runtime.goroutines`,
    `boveda.runtime.memory.alloc_bytes`, `boveda.runtime.memory.sys_bytes`,
    `boveda.runtime.gc.pause_total_ms`).
  - Token Broker (`boveda agent`): `boveda.agent.auth.operations`, `boveda.agent.auth.duration_ms`,
    `boveda.agent.sink.writes`, `boveda.agent.token.ttl_seconds`.
- **Distributed traces & error capture**: W3C `traceparent` extraction on both HTTP listeners and
  injection from `boveda agent`, root `http.server` transactions with child spans across auth, OIDC
  JWT verification, vault operations, and storage calls, plus sanitized `CaptureError` events for
  5xx errors, recovered panics, storage errors, and audit archive failures.

```yaml
observe:
  enabled: true
  endpoint: "https://observe.example.com"
  project_id: "boveda"
  project_key_env: "OBSERVE_PROJECT_KEY"
  service: "boveda"
  environment: "production"
  metrics_interval: 30s
```

## Agent Skills

Two skills ship in [`skills/`](skills). Install both, or pick one:

```sh
npx skills add cafecito-games/boveda                         # choose from the list
npx skills add cafecito-games/boveda --skill setup-boveda    # just the server installer
```

| Skill | What it does |
| --- | --- |
| [`boveda`](skills/boveda) | Manage secrets, folders, projects, and machine identities safely, interactively guide GitHub OIDC and policy setup, inject secrets via `boveda run`, and migrate from Infisical. |
| [`setup-boveda`](skills/setup-boveda) | Install and stand up a Bóveda server: pick an install route, generate the Master Key (KEK) and bootstrap token, configure S3/local storage + Caddy TLS + Tailscale Admin Listener, run under `systemd`/`launchd`/Docker, and verify split-listener isolation end to end. |

### Connect a machine to an existing server

#### Admin provisioning

Use an authenticated admin profile on a machine that can reach the private Admin Listener.
Choose a unique identity ID per machine and identify the project, environment, path, and
actions it needs. The example grants only listing and reading under `/deploy` in
`app/dev`. Each `--allow` takes `<project>:<env>:<path>=<actions>` and can be repeated.

Set `ADMIN_URL` to the private Admin Listener URL used by the operator. Set
`ENROLLMENT_URL` to the private Admin Listener URL as reachable from the target machine.
Use the same URL when both machines reach the server the same way. For a machine
that can only reach the public Workload Listener, use that HTTPS URL for enrollment
and explicitly set `--network any` when issuing its scoped identity.

```sh
mkdir -m 0700 -p ./enroll
boveda --profile operator --url "$ADMIN_URL" identity provision workstation \
  --id workstation --network private_only --public-url "$ENROLLMENT_URL" \
  --allow 'app:dev:/deploy/**=list,read' --secret-ttl 30d \
  --out-file ./enroll/workstation.enrollment.json --json
```

> **Breaking CLI default (credential output protection):** `boveda identity provision`,
> `boveda identity secret create`, and `boveda auth login` refuse to mint or issue credentials
> unless an explicit destination is chosen: `--out-file <path>` (atomic no-replace `0600` file in a
> private `0700` directory; prints a metadata-only receipt), `--save-profile <name>` (saves into a
> new credential-vault-backed profile; prints a metadata-only receipt), or an explicit sensitive
> output mode (`--stdout`, terminal-only `provision --qr`, or `login --raw`). `--json` controls
> formatting only and never implies stdout consent.
>
> **Migrating from redirected JSON (`--json > file.json`):** Replace shell redirection such as
> `boveda identity provision ... --json > workstation.enrollment.json` or
> `boveda identity secret create <id> --json > cred.json` with `--out-file <private-dir>/<file> --json`
> (or `--save-profile <new-profile> --json`). Scripts that intentionally consume secrets on stdout
> must pass `--stdout` explicitly (for example, `--stdout --json` or `auth login --raw`).

Replace `operator` with your admin profile name. Provisioning creates a Universal Auth
identity and its client credential in one command. Choose `--secret-ttl` for how long
the machine should be able to authenticate before credential rotation. This expiration
applies to the installed credential as well as the copy in the enrollment file.

Before distributing the file, check the policy with a representative path and listener.
Expect the read to be allowed and the write to be denied.

```sh
boveda --profile operator --url "$ADMIN_URL" identity policy check workstation \
  --project app --env dev --path /deploy/config --action read --listener admin --json
boveda --profile operator --url "$ADMIN_URL" identity policy check workstation \
  --project app --env dev --path /deploy/config --action write --listener admin --json
```

Transfer the enrollment file through a secure channel. It contains the client secret.
Remove your transfer copy after the target machine verifies enrollment.

#### Target machine enrollment

Give your coding agent this prompt, substituting the local file path and, if you
changed it, the enrolled identity ID:

> Connect this machine to our existing Bóveda server. If Bóveda is missing or its CLI lacks
> `auth enroll`, install a release for this OS and architecture using the installation
> instructions in the Bóveda README. Use the enrollment file at
> `/path/to/workstation.enrollment.json` without displaying its contents. Run
> `boveda auth enroll --from-file /path/to/workstation.enrollment.json --default --json`
> and verify the connection with `boveda --profile workstation auth whoami --json`.
> Report the connected identity and listener. If the private endpoint is unreachable,
> report the network error so I can restore access.

Run the commands with any conflicting `BOVEDA_*` connection overrides unset.
Enrollment uses the identity ID as the profile name unless you pass `--name`.
It verifies the identity before saving a mode-`0600` profile with the client credential.
The first profile becomes the default automatically. Use `--default` to switch an
existing default. After verification, remove the transferred enrollment file.

### Let an agent set it up for you

Paste this into Claude Code, Codex, Cursor, or any agent with shell access:

```text
Set up a self-hosted Bóveda secret manager on this machine.

First read the setup skill and the reference files it links to, all under the same directory:
https://raw.githubusercontent.com/cafecito-games/boveda/main/skills/setup-boveda/SKILL.md

Then follow it exactly. In particular:
- Ask me what this server is for, which install route I want, which backing store (S3 or local
  file), how the public Workload and private Admin listeners should be exposed, and which initial
  projects/identities to create before you install anything.
- Generate the 256-bit Master Key (KEK) and bootstrap admin token yourself. Store them in
  0400/0600 files (never inline in boveda.yaml), do not print them back to me, and remind me to
  back up master.kek offline.
- Do not tell me it is working until every check in references/verify.md passes, including:
  1. /v1/admin/status returns 404 on the Workload listener even with a valid admin token,
  2. /v1/admin/status returns 401 without a token and 200 with the token on the Admin listener,
  3. a smoke secret round-trips byte-for-byte across a server restart, and
  4. a private_only identity is rejected (403) on the Workload listener.
```

The verification step is the point: it proves split-listener isolation, fail-closed admin auth,
exact-byte durability across restarts, and `network_scope` enforcement before declaring the vault
ready.

## Development

Requires Go 1.26+, [Task](https://taskfile.dev), and golangci-lint v2.

```sh
task ci               # format check, tidy, license headers, vet, lint, race tests, CGO_ENABLED=0 build
task build            # static CGO_ENABLED=0 build
task test             # full unit test suite, uncached
task test:race        # unit tests with race detector
task test:integration # LocalStack S3 integration tests (requires Docker or BOVEDA_TEST_S3_ENDPOINT)
task demo:up          # start the integrated LocalStack S3 + Bóveda + Caddy + Agent demo stack
task demo:down        # stop the demo stack and remove volumes
task format           # gofmt + go mod tidy
task action:build     # bundle official GitHub Action into action/dist/
task action:test      # typecheck and run GitHub Action unit + API fixture tests
task action:check-dist # verify committed action/dist/ has zero drift
```

Contributions follow [AGENTS.md](AGENTS.md): tabs, MixedCaps, no uncommon abbreviations, documented
exported symbols in `pkg/`, an MIT header on every Go file, and pure Go at runtime.

## Documentation

- [SPEC.md](SPEC.md) — full architecture, cryptography, S3 layout, REST API, and CLI/TUI specification.
- [docs/infisical-migration.md](docs/infisical-migration.md) — generic operator and agent runbook for migrating projects from Infisical to Bóveda.
- [server/configs/](server/configs/) — annotated `boveda.yaml`, `agent.yaml`, `Caddyfile`, hardened `systemd` units, and macOS `launchd` LaunchDaemon plist.
- [docs/security/release-verification.md](docs/security/release-verification.md) — signed release verification, POSIX/Windows verified install helpers, receipt schema, rollback, and verification scope by install route.
- [docs/runbooks/releasing.md](docs/runbooks/releasing.md) — monorepo release order, tag formats, signed/attested verify-before-promote pipeline, and `GOWORK=off` gate.

## License

MIT © Cafecito Games LLC. See [LICENSE](LICENSE).

<div align="center">
<br>
<img src="docs/assets/mascot.svg" alt="" width="56">
<br><br>
<sub>Built with ☕ by <a href="https://github.com/cafecito-games">Cafecito Games</a>.</sub>
</div>
