# Configuring Boveda

Boveda reads one YAML file (`boveda.yaml`), one 32-byte Master Key (KEK), and environment
variables for S3 and bootstrap credentials. Unknown YAML keys are rejected **fail-closed** at
startup (`KnownFields(true)`). Start from [`server/configs/example.yaml`][example] for a host install or
[`server/configs/container.yaml`][container] for Docker.

## 1. Generate the Master Key (KEK) and env file first

Never inline the KEK, S3 keys, or bootstrap admin token in `boveda.yaml`, and never echo them into
chat or shell history.

**Recommended (secret-safe, prints nothing to stdout):**

```sh
sudo install -d -m 0750 /etc/boveda
sudo sh -c 'umask 0377 && openssl rand -hex 32 > /etc/boveda/master.kek'

sudo install -m 0600 /dev/null /etc/boveda/boveda.env
sudo sh -c '
  umask 0177
  printf "BOVEDA_BOOTSTRAP_ADMIN_TOKEN=bvd_adm_%s\n" "$(openssl rand -hex 24)" >> /etc/boveda/boveda.env
  # For driver: "s3" add your S3 keypair (never commit or echo):
  # printf "BOVEDA_S3_ACCESS_KEY=...\nBOVEDA_S3_SECRET_KEY=...\n" >> /etc/boveda/boveda.env
'
```

**Alternative (`boveda init`):** generates `master.kek` (`0400`), a starter `boveda.yaml` (`0640`),
and a `bvd_adm_…` bootstrap token in one command:

```sh
boveda init --dir /etc/boveda --driver s3 --public-url https://boveda.example.com
```

> **Caution:** `boveda init` prints `bootstrap_admin_token` to stdout. In automated or agent
> sessions, prefer the `openssl` flow above or capture `boveda init --json` directly into your
> `0600` env file without printing it.

**Back up `master.kek` offline right now.** Copy `/etc/boveda/master.kek` into your password
manager or encrypted offline recovery vault before writing real secrets. Without this 32-byte key,
every encrypted object in S3 is permanently unrecoverable.

## 2. Prepare S3 storage (recommended for production)

Boveda uses a pure-Go AWS Signature V4 client compatible with **Linode Object Storage**, AWS S3,
Cloudflare R2, and MinIO.

1. Create a dedicated private bucket (e.g., `myorg-boveda-prod`) and a scoped S3 access keypair
   restricted to that bucket.
2. **Enable Bucket Versioning on the bucket** immediately. Every secret write is an atomic
   `PutObject` (`<prefix>/vault/...`), so Bucket Versioning gives you immutable object-level
   disaster recovery even if someone deletes a secret or whole project.
3. Keep `virtual_host_style: false` (path-style) for Linode Object Storage / Ceph RGW and MinIO;
   set `true` only if your provider requires virtual-hosted URLs.

For local trials or single-host setups without S3, use `driver: "file"` with an explicit
`file_dir` (e.g., `/var/lib/boveda/data`).

## 3. Write `boveda.yaml`

### Production S3 host config

```yaml
server:
  workload_listen: "127.0.0.1:8443"     # host install behind Caddy; in Docker use ":8443"
  admin_listen: "127.0.0.1:8444"        # host install behind tailscale serve/SSH; in Docker use ":8444"
  public_url: "https://boveda.example.com"
  trusted_proxies:
    - "127.0.0.1/32"
    - "::1/128"
  allow_admin_on_workload: false
  shutdown_timeout: 15s

storage:
  driver: "s3"
  endpoint: "https://us-east-1.linodeobjects.com"
  region: "us-east-1"
  bucket: "myorg-boveda-prod"
  prefix: "boveda"
  access_key_env: "BOVEDA_S3_ACCESS_KEY"
  secret_key_env: "BOVEDA_S3_SECRET_KEY"
  virtual_host_style: false
  kek_file: "/etc/boveda/master.kek"    # or /run/credentials/boveda.service/master.kek with systemd LoadCredential
  kek_id: "kek-v1"

auth:
  bootstrap_admin_token_env: "BOVEDA_BOOTSTRAP_ADMIN_TOKEN"
  default_token_ttl: 15m
  default_max_ttl: 2h

audit:
  ring_size: 2000
  flush_interval: 30s
  flush_batch_size: 500

log_level: "info"
log_format: "json"
```

### Minimal local trial config (`driver: "file"`)

```yaml
server:
  workload_listen: "127.0.0.1:8443"
  admin_listen: "127.0.0.1:8444"
  public_url: "http://127.0.0.1:8443"
  allow_admin_on_workload: false

storage:
  driver: "file"
  file_dir: "/var/lib/boveda/data"
  prefix: "boveda"
  kek_file: "/etc/boveda/master.kek"
  kek_id: "kek-v1"

auth:
  bootstrap_admin_token_env: "BOVEDA_BOOTSTRAP_ADMIN_TOKEN"

log_level: "info"
log_format: "text"
```

For a private-only deployment with no public Workload Listener, omit `workload_listen` (set it to
`""`) and bind only `admin_listen`.

## Field reference

### `server`

| Key | Default | Notes |
|---|---|---|
| `workload_listen` | `127.0.0.1:8443` | Public workload API (auth + scoped secrets/folders). **Set `:8443` in Docker.** |
| `admin_listen` | `127.0.0.1:8444` | Private admin + workload API. **Set `:8444` in Docker** and publish only on `127.0.0.1` or Tailscale. |
| `public_url` | — | Canonical public HTTPS URL; also used as the default OIDC `audience` claim for GitHub Actions. |
| `trusted_proxies` | `[]` | CIDRs/IPs trusted to pass `X-Forwarded-For` / `X-Real-IP` for rate limits, audit logs, and `allowed_cidrs`. |
| `allow_admin_on_workload` | `false` | **Keep `false` in production** so `/v1/admin/*` stays unmounted (`404`) on `:8443`. |
| `rate_limit_per_min` | `120` | Per-client-IP request budget per minute, enforced on both the Workload and Admin Listeners. |
| `admin_rate_limit_per_min` | `600` | Per-client-IP budget on the admin listener. Higher than `rate_limit_per_min` because one operator address drives batch work (import, export, folder walks). |
| `auth_rate_limit_per_min` | `10` | Tighter per-client-IP budget for `/v1/auth/universal/login` and `/v1/auth/oidc/login` on both listeners. Each attempt costs an Argon2id derivation. |
| `max_body_bytes` | `4194304` (4 MiB) | Maximum HTTP request body size. |
| `default_version_limit` | `25` | Retained versions per secret before oldest versions are pruned. |
| `shutdown_timeout` | `15s` | Graceful drain + final audit flush budget on `SIGINT`/`SIGTERM`. |

### `storage`

| Key | Default | Notes |
|---|---|---|
| `driver` | `s3` | `"s3"` (production), `"file"` (local), or `"memory"` (ephemeral tests). |
| `endpoint` / `region` / `bucket` / `prefix` | region `us-east-1` | Required for `s3` (`endpoint` and `bucket` fail closed if empty). |
| `access_key_env` / `secret_key_env` | — | Env var names for S3 credentials. Both must resolve non-empty for `s3`. |
| `virtual_host_style` | `false` | `false` = path-style (Linode/MinIO/R2); `true` = virtual-hosted-style. |
| `file_dir` | — | Required when `driver: "file"`. Must be writable by the service user (or uid `65532` in Docker). |
| `kek_file` / `kek_env` | — | 32-byte Master Key (64 hex chars or base64). Startup fails closed if missing or unreadable. |
| `max_object_bytes` | `67108864` (64 MiB) | Maximum bytes a single object read buffers. A larger stored object is refused with a typed error instead of being loaded. |
| `kek_id` | `kek-v1` | Key identifier recorded in `vault/meta/keyring.enc` (increment on `boveda admin rekey`). |

### `auth`, `audit`, and logging

| Key | Default | Notes |
|---|---|---|
| `auth.bootstrap_admin_token_env` | — | Env var name for the initial admin bearer token. Fails closed (`401`) if unset and no admin identity exists. Remove after bootstrapping a permanent admin identity. |
| `auth.default_token_ttl` / `default_max_ttl` | `15m` / `2h` | Default session token lifetime and renewable ceiling (`default_token_ttl <= default_max_ttl`). |
| `auth.oidc.allow_insecure_issuers` | `false` | Development only: permits plaintext `http://` OIDC issuer and JWKS URLs. With the default, issuer and JWKS URLs must use https, discovery metadata must declare the configured issuer exactly, redirects must stay on their original origin, and link-local/cloud-metadata destinations are refused after DNS resolution. Private and loopback addresses remain reachable for self-hosted providers. |
| `auth.tailscale_whois` | `enabled: false` | Optional admin auto-auth on the Admin Listener via `socket_path` (`/var/run/tailscale/tailscaled.sock`) or `trust_proxy_headers: true`. Requires non-empty `allowed_logins`, and `trust_proxy_headers` additionally requires `trusted_proxy_cidrs`. |
| `auth.tailscale_whois.trusted_proxy_cidrs` | `[]` | CIDRs/IPs the Tailscale Serve proxy connects from. `Tailscale-User-Login` headers are honored only from these peers; every other caller is rejected. Required when `trust_proxy_headers` is true. |
| `audit.ring_size` / `flush_interval` / `flush_batch_size` | `2000` / `30s` / `500` | In-memory query ring + async `zstd`-compressed JSONL batch archival to storage. |
| `log_level` / `log_format` | `info` / `text` | Logs go strictly to stderr; `log_format: "json"` is recommended for production services. |

## 4. Wire up the split-listener network boundary

### Public Workload Listener via Caddy (direct TLS 1.3)

Start from [`server/configs/Caddyfile.example`][caddy]. Point your DNS record (`boveda.example.com`)
directly at the server IP — **DNS-only** (grey cloud in Cloudflare) so no third-party proxy
terminates TLS or sees bearer tokens and secrets in transit.

```caddyfile
boveda.example.com {
	tls {
		protocols tls1.3
	}

	request_body {
		max_size 4MB
	}

	header {
		Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"
		X-Content-Type-Options "nosniff"
		X-Frame-Options "DENY"
		Referrer-Policy "no-referrer"
		Cache-Control "no-store"
		-Server
	}

	# Workload Listener ONLY — never proxy 127.0.0.1:8444 here.
	reverse_proxy 127.0.0.1:8443 {
		header_up X-Forwarded-For {remote_host}
		header_up X-Real-IP {remote_host}
		header_up X-Forwarded-Proto {scheme}
	}
}
```

### Private Admin Listener via Tailscale Serve (or SSH tunnel)

Expose `127.0.0.1:8444` **only** to your private tailnet:

```sh
sudo tailscale serve --bg --https=443 http://127.0.0.1:8444
tailscale serve status
```

Or without Tailscale, forward it over SSH from an operator workstation:

```sh
ssh -N -L 8444:127.0.0.1:8444 <operator>@<server>
```

### Optional: Tailscale WhoIs admin authentication

To let listed tailnet operators authenticate on the Admin Listener without a static bearer token,
enable `auth.tailscale_whois` in `boveda.yaml`:

```yaml
auth:
  tailscale_whois:
    enabled: true
    socket_path: "/var/run/tailscale/tailscaled.sock"
    trust_proxy_headers: true        # set true when arriving via local `tailscale serve`
    trusted_proxy_cidrs:             # required: addresses `tailscale serve` connects from
      - "127.0.0.1/32"
    allowed_logins:
      - "operator@example.com"
```

When using `systemd` hardening with direct socket WhoIs, uncomment
`ReadOnlyPaths=/var/run/tailscale` in `boveda.service`.

Prefer the authenticated tailscaled socket over header mode. With
`trust_proxy_headers`, the asserted identity is only as trustworthy as the
connection that carries it, so Boveda honors `Tailscale-User-Login` only from a
peer in `trusted_proxy_cidrs` and rejects it from everyone else. Loopback
binding alone is not a trust boundary: another local user, container, or
compromised process on the host can connect to the Admin Listener directly.
Configure the outer proxy to strip `Tailscale-User-*` headers from inbound
client requests, and on a shared host isolate the backend behind a permissioned
Unix socket or an authenticated proxy-to-backend channel.

## 5. Smoke-test the config in the foreground

There is no `--dry-run` flag; test by starting `boveda serve` in the foreground:

```sh
set -a; . /etc/boveda/boveda.env; set +a
boveda serve --config /etc/boveda/boveda.yaml
```

A valid config prints three `INFO` lines to stderr:

```text
level=INFO msg="starting boveda server" version=... storage_driver=s3 workload_listen=127.0.0.1:8443 admin_listen=127.0.0.1:8444
level=INFO msg="workload listener started" address=127.0.0.1:8443
level=INFO msg="admin listener started" address=127.0.0.1:8444
```

Confirm the storage driver and both bound addresses match what you intended, then stop it (`Ctrl+C`
prints `msg="boveda server stopped cleanly"`) and move on to [service.md](service.md).

## 6. Replace the bootstrap admin token (after first boot)

Once the service is running and verified, create a permanent `private_only` admin identity and
retire `BOVEDA_BOOTSTRAP_ADMIN_TOKEN`:

```sh
export BOVEDA_URL="http://127.0.0.1:8444"   # or your Tailscale Serve URL
# export BOVEDA_TOKEN from BOVEDA_BOOTSTRAP_ADMIN_TOKEN without echoing it

boveda identity create operator-admin --id operator-admin --admin --network private_only --json
boveda identity secret create operator-admin --description "primary workstation" --save-profile operator-admin --json
```

The minted client secret is saved directly into the new `operator-admin` profile in the local
credential vault without printing the secret to stdout (use `--out-file <private-dir>/cred.json`
instead if you need a `0600` transfer file). Verify admin access with
`boveda --profile operator-admin admin status --json`, then remove `BOVEDA_BOOTSTRAP_ADMIN_TOKEN`
from `/etc/boveda/boveda.env` and restart Boveda.

## 7. Optional: Local token broker (`boveda agent`) on Linux and macOS hosts

Run `boveda agent` to keep long-lived Universal Auth credentials isolated from operator and workload
processes while writing a rotating short-lived token atomically (`0640`) to a local sink readable by
the consumer group:

- **Linux (`systemd`):** run under the dedicated `boveda-agent` system user (`boveda-agent@.service`)
  with a tmpfs sink under `/run/boveda/` (`RuntimeDirectory=boveda`). Startup warns if `sink_path`
  is outside `tmpfs`/`ramfs`.
- **macOS (`launchd`):** install [`server/configs/launchd/games.cafecito.boveda-agent.plist`][launchd-agent]
  under `/Library/LaunchDaemons/` (never `~/Library/LaunchAgents`) with `0400 root:wheel`
  credentials under `0700 /etc/boveda/` and a dedicated reader group (`boveda-readers`) on
  `/var/run/boveda/`. Because macOS has no `tmpfs`, `/var/run/boveda/` sits on persistent disk
  unless backed by an optional `hdiutil` RAM disk; `boveda agent` reports the backing filesystem at
  startup. See [`server/configs/launchd/README.md`][launchd-readme].

Start from [`server/configs/agent.example.yaml`][agent]:

```yaml
url: "https://boveda-admin.tailnet.ts.net"    # or https://boveda.example.com for network_scope: any
client_id_file: "/etc/boveda/app.client-id"
client_secret_file: "/etc/boveda/app.client-secret"
sink_path: "/run/boveda/app-token"            # macOS: "/var/run/boveda/app-token"
sink_mode: 0640
renew_ratio: 0.7
retry_interval: 5s
request_timeout: 15s
```

Verify the broker configuration once before enabling the service (inspect `sink_filesystem` and
`sink_storage_class` in the JSON output):

```sh
boveda agent --config /etc/boveda/agent-app.yaml --once --json
```

Consumers then set `BOVEDA_TOKEN_FILE=/run/boveda/app-token` (or `/var/run/boveda/app-token` on
macOS) — or repoint an existing CLI profile with
`boveda auth profile set <name> --token-file /run/boveda/app-token --json`, which clears any stored
`client_id`/`client_secret` on that profile while preserving its `url` and default status — so they
never see the long-lived client secret. Verify with `boveda auth profile list --json` that
`has_client_secret` and `warnings` are absent. See [service.md](service.md) for the
`boveda-agent@.service` systemd unit and macOS `launchd` LaunchDaemon setup.

[example]: https://github.com/cafecito-games/boveda/blob/main/server/configs/example.yaml
[container]: https://github.com/cafecito-games/boveda/blob/main/server/configs/container.yaml
[caddy]: https://github.com/cafecito-games/boveda/blob/main/server/configs/Caddyfile.example
[agent]: https://github.com/cafecito-games/boveda/blob/main/server/configs/agent.example.yaml
[launchd-agent]: https://github.com/cafecito-games/boveda/blob/main/server/configs/launchd/games.cafecito.boveda-agent.plist
[launchd-readme]: https://github.com/cafecito-games/boveda/blob/main/server/configs/launchd/README.md
