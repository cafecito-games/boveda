# Verifying the setup

A healthy `/v1/readyz` alone does not prove your listener boundary is intact or that secrets
survive a restart. Run every check below in order before handing the server back.

Set these once for the verification shell (never echo the token):

```sh
export WORKLOAD_URL="http://127.0.0.1:8443"     # or https://boveda.example.com once Caddy is live
export ADMIN_URL="http://127.0.0.1:8444"        # or your private Tailscale Serve URL
export BOVEDA_URL="$ADMIN_URL"
export BOVEDA_TOKEN="$BOVEDA_BOOTSTRAP_ADMIN_TOKEN"   # same secret, different env var name
```

`BOVEDA_BOOTSTRAP_ADMIN_TOKEN` is what the *server* reads via `bootstrap_admin_token_env`;
`BOVEDA_TOKEN` is what the *CLI* reads.

## 1. Liveness and readiness on both listeners

Both `/v1/healthz` and `/v1/readyz` are unauthenticated. `/v1/readyz` also pings the backing store
(S3 or `file_dir`) and returns `503` if storage is unreachable:

```sh
curl -fsS "$WORKLOAD_URL/v1/healthz"    # {"status":"ok","listener":"workload","version":"..."}
curl -fsS "$WORKLOAD_URL/v1/readyz"     # {"status":"ready","listener":"workload","version":"..."}
curl -fsS "$ADMIN_URL/v1/healthz"       # {"status":"ok","listener":"admin","version":"..."}
curl -fsS "$ADMIN_URL/v1/readyz"        # {"status":"ready","listener":"admin","version":"..."}
```

Confirm `"listener":"workload"` on `:8443` and `"listener":"admin"` on `:8444`. If you swapped the
ports in Caddy or `tailscale serve`, you catch it right here.

## 2. Split-listener boundary gate

`/v1/admin/*` MUST NOT be reachable on the Workload Listener — **even with a valid admin token**:

```sh
curl -s -o /dev/null -w '%{http_code}\n' \
  -H "Authorization: Bearer $BOVEDA_TOKEN" \
  "$WORKLOAD_URL/v1/admin/status"       # MUST be 404
```

If this returns `200`, either `allow_admin_on_workload: true` is set or your proxy is pointing at
`:8444` instead of `:8443`. Fix that before continuing.

Also inspect host listening sockets to confirm `:8444` is not exposed publicly:

```sh
ss -ltnp | grep -E ':8443|:8444'        # macOS: lsof -nP -iTCP -sTCP:LISTEN | grep -E '8443|8444'
```

`:8444` must appear on `127.0.0.1` or a private/Tailscale address — never `0.0.0.0` or `*` on a
public interface.

## 3. Unauthenticated gate on the Admin Listener

Verify the Admin Listener rejects unauthenticated requests with `401` and accepts the admin token
with `200`:

```sh
curl -s -o /dev/null -w '%{http_code}\n' "$ADMIN_URL/v1/admin/status"      # MUST be 401
curl -s -o /dev/null -w '%{http_code}\n' \
  -H "Authorization: Bearer $BOVEDA_TOKEN" "$ADMIN_URL/v1/admin/status"    # MUST be 200
```

Then verify CLI connectivity, active KEK ID, storage driver, and caller identity:

```sh
boveda admin status --json
boveda auth whoami --json
```

Expect `active_kek_id: "kek-v1"`, your configured `storage_driver`, and `"is_admin": true`,
`"listener": "admin"`.

## 4. Secret round-trip, exact-byte fidelity, and restart durability

Create a temporary smoke project, write a value with a trailing space and newline via `--stdin`,
confirm metadata-only listing omits the value, restart the service/container, and verify exact
byte-for-byte SHA-256 parity after restart:

```sh
boveda project create smoke-verify --display-name "Smoke Verify" --env prod --json

EXPECTED_SHA=$(printf 'smoke-value-with-space \n' | sha256sum | awk '{print $1}')
# macOS: EXPECTED_SHA=$(printf 'smoke-value-with-space \n' | shasum -a 256 | awk '{print $1}')

printf 'smoke-value-with-space \n' | boveda secret set smoke_key \
  --project smoke-verify --env prod --path /smoke --create-folders --stdin --json

# Must return byte_length: 24 and sha256 — and NO "value" field:
boveda secret list --project smoke-verify --env prod --path /smoke --json
```

Now restart the server (for Docker, recreate the container with `docker compose down && docker compose up -d`
to prove persistence across container replacement):

```sh
sudo systemctl restart boveda       # or: docker compose down && docker compose up -d
sleep 2

ACTUAL_SHA=$(boveda secret get smoke_key --project smoke-verify --env prod --path /smoke --raw \
  | sha256sum | awk '{print $1}')
# macOS: ... | shasum -a 256 | awk '{print $1}'

test "$EXPECTED_SHA" = "$ACTUAL_SHA" && echo "EXACT BYTE MATCH OK"
```

Clean up the smoke project:

```sh
boveda project delete smoke-verify --json
```

## 5. Network scope gate and clean shutdown (recommended)

Prove that a `private_only` identity is blocked on the public Workload Listener both at login and
when presenting an already-minted token:

```sh
boveda identity apply -f - --json <<'YAML'
id: smoke-private
name: smoke-private
auth_type: universal
network_scope: private_only
token_ttl_seconds: 900
max_ttl_seconds: 3600
policies:
  - effect: allow
    projects: ["*"]
    environments: ["*"]
    paths: ["/**"]
    actions: ["list", "read"]
YAML

# Mint a disposable secret into a 0600 file inside a private 0700 temp directory (prints metadata receipt only)
TMP_CRED_DIR=$(mktemp -d) && chmod 0700 "$TMP_CRED_DIR"
TMP_CRED="$TMP_CRED_DIR/smoke-private.json"
boveda identity secret create smoke-private --description "smoke" --out-file "$TMP_CRED" --json
CID=$(jq -r .client_id "$TMP_CRED")
CSEC=$(jq -r .client_secret "$TMP_CRED")

# 1. Login on Workload Listener MUST return 403:
curl -s -w '\nHTTP %{http_code}\n' -X POST "$WORKLOAD_URL/v1/auth/universal/login" \
  -H 'Content-Type: application/json' \
  -d "{\"client_id\":\"$CID\",\"client_secret\":\"$CSEC\"}"
# Expected: {"error":"forbidden: identity is restricted to private listener (network_scope=private_only)","code":"forbidden",...} + HTTP 403

# 2. Login on Admin Listener succeeds, and presenting that token to Workload Listener MUST return 403:
PRIV_TOK=$(curl -fsS -X POST "$ADMIN_URL/v1/auth/universal/login" \
  -H 'Content-Type: application/json' \
  -d "{\"client_id\":\"$CID\",\"client_secret\":\"$CSEC\"}" | jq -r .access_token)
curl -s -w '\nHTTP %{http_code}\n' -H "Authorization: Bearer $PRIV_TOK" \
  "$WORKLOAD_URL/v1/auth/whoami"        # MUST be HTTP 403

# Clean up smoke identity and temp credentials
rm -rf "$TMP_CRED_DIR"
boveda identity delete smoke-private --json
```

Finally, verify graceful shutdown finishes cleanly rather than hitting `SIGKILL`:

```sh
time sudo systemctl stop boveda && sudo systemctl start boveda
# or: time docker stop boveda && docker start boveda
```

An idle server stops in under a second and logs `msg="boveda server stopped cleanly"`. If `docker stop`
takes ~10 seconds and exits `137`, `SIGKILL` won the race — raise `--stop-timeout` /
`stop_grace_period` to `30s`.

## Troubleshooting

Exact messages reproduced from `boveda`, and what each means:

| Message | Cause |
|---|---|
| `--config is required` (exit 2) | `boveda serve` or `boveda agent` was called without `--config`. |
| `read config "x.yaml": open x.yaml: no such file or directory` | Wrong `--config` path, or config file not bind-mounted into the container. |
| `decode config yaml: yaml: unmarshal errors: line N: field … not found in type config.…` | Unknown or misspelled key in `boveda.yaml`. Config parsing is strict (`KnownFields(true)`). |
| `decode config yaml: yaml: line N: …` | YAML syntax error at the reported line. |
| `config: master key is required via storage.kek_file, storage.kek_env, or storage.kek` | Neither `kek_file` nor `kek_env` (resolved non-empty) was provided. |
| `config: storage access_key and secret_key (or *_env) are required for s3 driver` | `BOVEDA_S3_ACCESS_KEY` or `BOVEDA_S3_SECRET_KEY` is not exported (`EnvironmentFile=` / `--env-file` missing). |
| `open vault: resolve master key: read master key file "…": open …: no such file or directory` (or `permission denied`) | Missing `kek_file`, wrong `LoadCredential` path (`/run/credentials/boveda.service/master.kek`), or bind-mounted `master.kek` not readable by Docker uid `65532`. |
| `open vault: resolve master key: master key must decode to exactly 32 bytes (64 hex chars or base64)` | Corrupted or truncated `master.kek` / `BOVEDA_KEK`. Regenerate with `openssl rand -hex 32`. |
| `open vault: unmarshal keyring: decrypt keyring: decrypt envelope: chacha20poly1305: message authentication failed` | **Wrong Master Key (KEK)** for an existing vault in S3/`file_dir`. Restore the original `master.kek` from backup. |
| `open storage: create file storage root directory "…": mkdir …: permission denied` | `file_dir` is not writable by the service user. Under systemd check `ReadWritePaths`; in Docker `chown 65532:65532` or use a named volume. |
| `listen workload on "…": listen tcp …: bind: address already in use` | Port already held (often a leftover foreground `boveda serve` run). |

Other symptoms:

| Symptom | Cause |
|---|---|
| `401` on `/v1/admin/status` right after startup | `BOVEDA_BOOTSTRAP_ADMIN_TOKEN` was not exported in the server env (Boveda fails closed), or `BOVEDA_TOKEN` in your shell does not match it. |
| `404` on `/v1/admin/*` or `boveda project`/`identity` commands | `BOVEDA_URL` points at the public Workload Listener (`:8443`) instead of the private Admin Listener (`:8444`). |
| `403` `identity is restricted to private listener (network_scope=private_only)` | Expected for `private_only` identities hitting `:8443`. Use the Admin Listener or set `network_scope: any` only for read-only CI/external workloads. |
| Container healthy in `docker logs`, but connection refused from host | `boveda.yaml` binds `127.0.0.1:8443`/`8444` inside the container. Switch to `:8443`/`:8444` (`server/configs/container.yaml`). |
| `docker exec … sh` fails with `executable file not found` | Expected — the distroless image has no shell. Use `docker logs` and `/v1/readyz` / Admin API. |
| `boveda version` reports `dev` / `none` / `unknown` | Installed via `go install`, which does not stamp release ldflags. Not a broken install. |
| Newest audit entries missing after container/service stop | Stop timeout cut short the 15s graceful audit flush. Raise `--stop-timeout` / `stop_grace_period` / `TimeoutStopSec` to `30s`. |
| systemd fails with `status=203/EXEC` (`No such file or directory`) on `boveda.service` or `boveda-agent@*.service` | `ProtectHome=yes` masks `/home`, `/root`, and `/run/user` — including `/home/linuxbrew/.linuxbrew/bin/boveda` and symlinks pointing under `/home`. Apply the shipped Linuxbrew drop-in (`boveda.service.d/linuxbrew.conf` or `boveda-agent@.service.d/linuxbrew.conf`) or install a root-owned copy at `/usr/local/bin/boveda` (see [service.md](service.md)). |
