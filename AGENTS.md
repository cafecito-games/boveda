# Repository Guidelines

## Project Structure and Module Organization

Boveda is a polyglot monorepo with two Go modules wired together via `go.work` (`./server` and `./sdk/go`):

- `api/` holds the language-neutral OpenAPI specifications (`workload.openapi.yaml`, `admin.openapi.yaml`) and shared test fixtures.
- `sdk/go/` (`github.com/cafecito-games/boveda/sdk/go`) exposes the public Go HTTP client (`package client`) for Boveda's `/v1/*` API, Universal Auth, GitHub OIDC auto-detection, token-file sink loading, retries, and folder caching. It imports nothing from `server/internal/`.
- `server/` (`github.com/cafecito-games/boveda/server`) contains the server, CLI, TUI, broker, and configs:
  - `server/cmd/boveda/` contains the Cobra CLI (`init`, `serve`, `tui`, `agent`, `auth`, `project`, `env`, `folder`, `secret`, `identity`, `run`, `export`, `audit`, `admin`, `import`, `describe`, `version`) with universal `--json` output and strict stdout/stderr separation.
  - `server/configs/` contains annotated `boveda.yaml`, `agent.yaml`, `Caddyfile`, container config, and hardened systemd units.
  - `server/internal/model/` defines shared domain records, API request/response DTOs, normalized path helpers, and typed error codes.
  - `server/internal/config/` loads and fail-closed validates `boveda.yaml` and `agent.yaml`.
  - `server/internal/crypto/` implements KEK/DEK envelope encryption (`XChaCha20-Poly1305` with bound AAD), keyring rotation, and Argon2id client-secret hashing.
  - `server/internal/storage/` implements the object storage abstraction with pure-Go AWS Signature V4 S3 (Linode Object Storage, AWS S3, R2, MinIO), local filesystem, and in-memory backends.
  - `server/internal/policy/` implements allow/deny path-glob, CIDR, and `network_scope` policy evaluation with dry-run diagnostics.
  - `server/internal/auth/` implements Ed25519 signed revocable tokens, Universal Auth verification, GitHub/generic OIDC JWKS discovery and RS256/ES256/EdDSA JWT validation, OIDC claim simulation, snippet generation, and optional Tailscale WhoIs verification.
  - `server/internal/audit/` implements the structured audit ring buffer, secret-safe event sanitization, async `zstd`-compressed JSONL S3 batch archival, and audit log querying.
  - `server/internal/telemetry/` wraps the Observe Go SDK (`observe`, `slogobserve`) for secret-safe structured logging fanout, metrics, distributed tracing, instrumented object storage, and periodic runtime gauges.
  - `server/internal/vault/` implements the core vault engine coordinating storage, crypto, policy, auth, audit, secret version history/rollback, rekey, and encrypted backup/restore.
  - `server/internal/server/` wires the split Workload (`:8443`) and Admin (`:8444`) HTTP servers, rate limiting, trusted-proxy IP extraction, and graceful shutdown.
  - `server/internal/broker/` implements the local token-broker daemon (`boveda agent`) writing rotating short-lived tokens atomically to tmpfs sinks.
  - `server/internal/importer/` implements the Infisical migration importer with dry-run and byte-for-byte verification.
  - `server/internal/tui/` implements the Bubble Tea + Lip Gloss interactive TUI (`boveda tui`).
- `android/` and `web/` are placeholders for future native/web clients.
- `skills/boveda/` and `skills/setup-boveda/` contain the `npx skills` installable AI agent skills and setup guides.

## Build, Test, and Development Commands

Use Go 1.26 or later, Task, and golangci-lint v2. Run these commands from the repository root.

- `task ci` runs formatting checks, module tidiness, copyright header checks, vet, lint, race tests, `CGO_ENABLED=0` builds, and the `GOWORK=off` release-order gate across `sdk/go` and `server`.
- `task build` compiles all Go modules with `CGO_ENABLED=0` (`sdk:go:build`, `server:build`).
- `task test` runs the full test suite without caching; `task test:race` runs with `-race`.
- `task format` formats Go files and tidies module dependencies.
- `task header:fix` adds missing MIT copyright headers (`Copyright (c) 2026 Cafecito Games LLC` / `SPDX-License-Identifier: MIT`).
- `task check:release-order` verifies `server/go.mod` has no `replace` directives and builds/tests cleanly with `GOWORK=off`.

## Coding Style and Naming

Use tabs for Go indentation and standard Go naming. Use MixedCaps for identifiers, avoid uncommon abbreviations in variable names, and document exported symbols in `sdk/go/`. Every Go file must begin with the standard Cafecito Games LLC MIT license header. Keep all runtime code `CGO_ENABLED=0` pure Go. Never log secret values, raw bearer tokens, or KEK/DEK bytes.
