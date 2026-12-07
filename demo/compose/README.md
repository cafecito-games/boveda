# Integrated Boveda + LocalStack S3 Demo Stack

`docker-compose.demo.yaml` runs every moving part of Boveda locally with zero cloud credentials:

* **`localstack`** (`http://127.0.0.1:4566`): S3-compatible backing store with `boveda-demo` bucket and S3 Bucket Versioning enabled automatically.
* **`boveda`**: Split-listener server backed by LocalStack S3 (`:8443` Workload Listener, `:8444` Admin Listener) with 10-second zstd audit archival.
* **`caddy`** (`http://127.0.0.1:8080`): Reverse proxy fronting **only** the Workload Listener (`:8443`) with security headers and forwarded client IP headers.
* **`boveda-seed`**: One-shot bootstrapper creating `demo-app` (`prod`, `dev`), multi-version secrets, and three identities (`demo-agent`, `demo-operator`, `demo-ci`).
* **`boveda-agent`**: Token broker daemon holding `demo-agent`'s Universal Auth credentials and atomically writing rotating short-lived bearer tokens to `/run/boveda/demo-token`.
* **`demo-workload`**: Unprivileged consumer mounting `/run/boveda` **read-only** (never seeing the client secret) and demonstrating `whoami`, metadata listing, `boveda run` injection, deny-policy enforcement, and split-listener `404` isolation.

## Start the Demo

```sh
docker compose -f docker-compose.demo.yaml up --build
```

(Or `task demo:up`.)

## Explore Live

```sh
export BOVEDA_URL=http://127.0.0.1:8444
export BOVEDA_TOKEN=bvd_adm_demo_bootstrap_token_local_only

# Inspect vault status (shows storage_driver=s3, bucket=boveda-demo)
boveda admin status --json

# Launch the interactive 4-view TUI
boveda tui

# Query audit events (including denied attempts flushed to S3)
boveda audit list --limit 20

# Test GitHub Actions OIDC claims & generate a workflow snippet
boveda identity oidc test demo-ci \
  --repo cafecito-games/demo-app \
  --ref refs/heads/main \
  --env production --json
boveda identity snippet demo-ci --format github-actions-curl
```

## Inspect Encrypted Objects & Audit Archives in LocalStack S3

```sh
# List every encrypted vault object and zstd audit archive in S3
docker compose -f docker-compose.demo.yaml exec localstack \
  awslocal s3 ls s3://boveda-demo/boveda/ --recursive

# Inspect a raw encrypted envelope (notice: zero plaintext secrets)
docker compose -f docker-compose.demo.yaml exec localstack \
  awslocal s3 cp s3://boveda-demo/boveda/vault/meta/keyring.enc -

# Verify durability across a Boveda restart (cold re-hydration from LocalStack S3)
docker compose -f docker-compose.demo.yaml restart boveda
boveda secret list --project demo-app --env prod --path /db --json
```

## Tear Down

```sh
docker compose -f docker-compose.demo.yaml down -v
```
