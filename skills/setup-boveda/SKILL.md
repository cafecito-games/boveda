---
name: setup-boveda
description: Install, configure, deploy, and verify a self-hosted Boveda secret manager server (github.com/cafecito-games/boveda) — pick an install route (Docker GHCR image, Homebrew, release archive, or go install), generate a 256-bit Master Key (KEK) and bootstrap admin token, configure S3 or local storage with Caddy direct TLS 1.3 and a private Tailscale/SSH Admin Listener, run persistently under systemd/launchd/Docker, optionally set up the boveda agent token broker, and verify split-listener isolation and secret persistence end to end. Use when asked to install, set up, deploy, self-host, or stand up a new Boveda server.
---

# Set up Boveda

Boveda is one static `CGO_ENABLED=0` binary with zero database dependencies and two HTTP listeners:
**Workload on `:8443`** (public behind Caddy direct TLS 1.3; serves auth and scoped secret/folder
endpoints, rejects `private_only` identities, and never mounts `/v1/admin/*`) and **Admin on
`:8444`** (private via `tailscale serve` or SSH tunnel; serves full workload and `/v1/admin/*`
management routes). Every object in storage is envelope-encrypted (`KEK -> Project DEK ->
XChaCha20-Poly1305`) before hitting S3-compatible object storage (or local files for trials).

Work through the four steps in order. Each has a reference file; read it before running its
commands rather than improvising from memory.

| Step | Reference |
|---|---|
| 1. Install the binary or pull the image | [references/install.md](references/install.md) |
| 2. Generate KEK/tokens, configure storage & listeners | [references/configure.md](references/configure.md) |
| 3. Keep it running across reboots (+ optional `boveda agent`) | [references/service.md](references/service.md) |
| 4. Prove split-listener isolation, auth & persistence work | [references/verify.md](references/verify.md) |

## Ask before you install

Five choices shape the entire deployment, and you cannot infer them from the host. Ask the user,
in one concise message, before installing anything:

1. **What is this for?** A local trial they will discard, or a production Linux/Linode server
   serving CI runners, agent hosts, and workstations? A trial can run locally with the `file`
   driver; a server needs S3 with Bucket Versioning, a service manager, and a strict listener
   boundary.
2. **Which install route?** Recommend **Docker** (`ghcr.io/cafecito-games/boveda:latest`) when the
   host already runs containers or nothing should touch the host toolchain, and the **release
   archive** (Linux) or **Homebrew** (macOS, or Linuxbrew with the Linuxbrew `systemd` drop-in)
   when running as a plain host service under `systemd`/`launchd`. See
   [references/install.md](references/install.md) for tradeoffs.
3. **Which backing store?** S3-compatible object storage (**Linode Object Storage**, AWS S3,
   Cloudflare R2, or MinIO) for production durability, or the local `file` driver for trials?
4. **What network exposure?** The standard **split-listener** layout (Caddy direct TLS 1.3 on
   `:443 -> 127.0.0.1:8443` for external/CI workloads + private `tailscale serve` or SSH tunnel to
   `127.0.0.1:8444` for Admin), or **private-only** (no public workload exposure)?
5. **Initial projects and identities?** Which projects/environments (e.g., `app`, `infrastructure`,
   `agents`) and initial identities (e.g., permanent operator admin, GitHub Actions OIDC
   repos, or host `boveda agent` brokers) should be created after verification?

Confirm the install command before running it, and confirm again before publishing any port on a
non-loopback address.

## Silent failure modes to guard against

Each of these leaves you with either a subtly broken setup, lost data, or an exposed admin plane:

**1. Losing the Master Key (`master.kek`) permanently locks the vault.** There is no recovery
backdoor and no Shamir reset. Every S3 object is wrapped by per-project DEKs inside
`vault/meta/keyring.enc`, which is encrypted with the 32-byte KEK. Starting with a mismatched KEK
fails with `chacha20poly1305: message authentication failed`. Back up `master.kek` offline
*immediately* before storing real secrets.

**2. Unset `bootstrap_admin_token_env` with no admin identity leaves you locked out.** Boveda
fails closed: if `BOVEDA_BOOTSTRAP_ADMIN_TOKEN` is not exported in the server environment and no
admin identity exists yet, `boveda serve` starts cleanly and answers every `/v1/admin/*` request
with `401`. Verify the token is loaded from the `0600` env file, create a permanent admin identity,
verify login with it, and then remove `BOVEDA_BOOTSTRAP_ADMIN_TOKEN` and restart.

**3. Container bind address trap.** [`server/configs/example.yaml`][example] binds `127.0.0.1:8443` and
`127.0.0.1:8444` — right for a host install behind local Caddy and `tailscale serve`, but
unreachable from outside a Docker container. Inside Docker, use
[`server/configs/container.yaml`][container] (`workload_listen: ":8443"`, `admin_listen: ":8444"`) and
publish `:8444` **only** on `127.0.0.1:8444:8444` or a Tailscale interface — **never**
`0.0.0.0:8444`.

**4. Bind-mounted `master.kek` and data directory permissions in Docker.** The distroless image
runs as nonroot uid **`65532`**. A `0400` root-owned `master.kek` (or root-owned `file_dir`)
cannot be opened by the container unless readable by uid `65532`, or passed via the `BOVEDA_KEK`
environment variable / Docker secret instead of a host bind mount.

**5. Shutdown grace period truncates audit flushes.** On `SIGTERM`, Boveda stops both listeners,
drains in-flight requests, and flushes buffered audit batches to S3 within `shutdown_timeout`
(default **15s**). Docker's default 10s stop timeout can `SIGKILL` mid-flush and silently drop the
newest audit records. Always set `--stop-timeout 30` / `stop_grace_period: 30s` /
`TimeoutStopSec=30s`.

**6. S3 Bucket Versioning disabled.** Boveda tracks per-secret version history while a secret
exists, but without Bucket Versioning enabled on the S3 bucket, deleting a secret or project has
no storage-layer undo. Enable Bucket Versioning before writing production secrets.

**7. `ProtectHome=yes` masks binaries under `/home` (including Linuxbrew).** Both shipped systemd
units (`boveda.service` and `boveda-agent@.service`) set `ProtectHome=yes`, which masks `/home`,
`/root`, and `/run/user`. Pointing `ExecStart` at `/home/linuxbrew/.linuxbrew/bin/boveda` — or
symlinking `/usr/local/bin/boveda` to it — fails with systemd `203/EXEC` (`No such file or
directory`). Always check `readlink -f "$(command -v boveda)"` before enabling a systemd unit;
for Linuxbrew installs, apply the shipped `linuxbrew.conf` drop-in (`ProtectHome=tmpfs` +
`BindReadOnlyPaths=/home/linuxbrew/.linuxbrew`) or install a root-owned copy outside `/home` (and
warn about `brew upgrade` drift). See [references/service.md](references/service.md).

## Secret hygiene

- **Never inline secrets in `boveda.yaml`.** Reference them via `kek_file` (or `kek_env`),
  `access_key_env`, `secret_key_env`, and `bootstrap_admin_token_env`. The literal `kek`,
  `access_key`, `secret_key`, and `bootstrap_admin_token` keys exist only for tests — do not use
  them.
- **Generate the KEK and bootstrap token yourself** (`openssl rand -hex 32`); never ask the user
  to invent them and never reuse example values.
- **Write secrets directly to locked-down files:** mode `0400` for `master.kek` and mode `0600`
  for `boveda.env` (owned by root or the service user). Note that `boveda init` prints the
  bootstrap token to stdout — in automated or agent sessions, either generate `master.kek` and
  `boveda.env` directly with `openssl` or redirect `boveda init` output so raw KEKs, S3 keys, and
  tokens are never echoed into chat, logs, shell history, or commits.

## When it is working

Hand back exactly this, and nothing secret:

- the config path (`boveda.yaml`), the `master.kek` path (with an explicit reminder to verify the
  offline KEK backup), the backing store (S3 bucket/prefix or `file_dir`), and how to restart the
  service;
- the **Workload URL** (`https://boveda.<domain>` or `http://127.0.0.1:8443`) vs the private
  **Admin URL** (`https://boveda.<tailnet>.ts.net` or `http://127.0.0.1:8444`);
- the CLI environment variables — `BOVEDA_URL` plus `BOVEDA_TOKEN` (or `BOVEDA_TOKEN_FILE` /
  `BOVEDA_CLIENT_ID` + `BOVEDA_CLIENT_SECRET`) — explicitly noting that the *server* reads its
  initial bootstrap secret from `BOVEDA_BOOTSTRAP_ADMIN_TOKEN` while the *CLI* reads
  `BOVEDA_TOKEN`, and reminding the user to remove `BOVEDA_BOOTSTRAP_ADMIN_TOKEN` once permanent
  admin identities are active.

For day-to-day secret operations, projects, folders, GitHub Actions OIDC, machine identities,
`boveda run`/`export`, and Infisical migrations, switch to the separate **`boveda`** skill.

[example]: https://github.com/cafecito-games/boveda/blob/main/server/configs/example.yaml
[container]: https://github.com/cafecito-games/boveda/blob/main/server/configs/container.yaml
