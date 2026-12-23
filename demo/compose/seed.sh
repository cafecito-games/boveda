#!/bin/sh
set -eu

ADMIN_URL="${BOVEDA_ADMIN_URL:-http://boveda:8444}"
WORKLOAD_URL="${BOVEDA_WORKLOAD_URL:-http://caddy:8080}"
export BOVEDA_URL="${ADMIN_URL}"

echo "[seed] Waiting for Boveda readiness (verifies LocalStack S3 connectivity)..."
attempt=0
until curl -sf "${ADMIN_URL}/v1/readyz" >/dev/null 2>&1 && curl -sf "${WORKLOAD_URL}/v1/readyz" >/dev/null 2>&1; do
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 60 ]; then
    echo "[seed] Timed out waiting for Boveda /v1/readyz" >&2
    exit 1
  fi
  sleep 1
done
echo "[seed] Boveda Admin (${ADMIN_URL}) and Caddy Workload (${WORKLOAD_URL}) are ready."

# Ensure shared directories are writable/readable by distroless nonroot (uid/gid 65532).
mkdir -p /creds /run/boveda
chown 65532:65532 /creds /run/boveda
chmod 0750 /creds
chmod 0755 /run/boveda

if ! boveda project get demo-app --json >/dev/null 2>&1; then
  echo "[seed] Creating project 'demo-app' with prod and dev environments..."
  boveda project create demo-app --display-name "Demo Application" --env prod,dev >/dev/null

  printf 'postgres://demo:v1_initial_pass@db.internal:5432/demo' | \
    boveda secret set --project demo-app --env prod --path /db --create-folders --stdin DATABASE_URL --notes "initial database credentials" >/dev/null
  printf 'postgres://demo:v2_rotated_pass@db.internal:5432/demo' | \
    boveda secret set --project demo-app --env prod --path /db --stdin DATABASE_URL --notes "rotated production credentials" >/dev/null
  printf 'rediss://:demo_cache_secret@redis.internal:6379/0' | \
    boveda secret set --project demo-app --env prod --path /db --stdin REDIS_URL --notes "session cache" >/dev/null

  printf 'whsec_demo_stripe_webhook_signing_key' | \
    boveda secret set --project demo-app --env prod --path /api --create-folders --stdin STRIPE_WEBHOOK_SECRET --notes "webhook HMAC key" >/dev/null

  printf 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj_DEMO_RELEASE_KEY' | \
    boveda secret set --project demo-app --env prod --path /release-signing --create-folders --stdin RELEASE_SIGNING_KEY --notes "restricted release signing key" >/dev/null

  printf 'dev_local_api_token_12345' | \
    boveda secret set --project demo-app --env dev --path /app --create-folders --stdin DEV_API_KEY --notes "development API key" >/dev/null
else
  echo "[seed] Project 'demo-app' already exists in S3; skipping secret seeding."
fi

# Identity 1: Scoped Universal Auth workload identity (`boveda agent` broker).
boveda identity apply -f - >/dev/null <<'YAML'
id: demo-agent
name: demo-agent
description: Scoped workload token broker (allows demo-app/prod/**, denies /release-signing/**)
auth_type: universal
network_scope: any
token_ttl_seconds: 120
max_ttl_seconds: 1800
policies:
  - effect: allow
    projects: ["demo-app"]
    environments: ["prod"]
    paths: ["/**"]
    actions: ["list", "read"]
  - effect: deny
    projects: ["demo-app"]
    environments: ["prod"]
    paths: ["/release-signing/**"]
    actions: ["*"]
YAML

if [ ! -s /creds/demo-agent.client-secret ]; then
  echo "[seed] Minting Universal Auth client secret for 'demo-agent'..."
  TMP_CRED_DIR="$(mktemp -d)"
  chmod 0700 "${TMP_CRED_DIR}"
  boveda identity secret create demo-agent --description "docker-compose demo broker" --out-file "${TMP_CRED_DIR}/demo-agent.json" --json >/dev/null
  CLIENT_SECRET="$(jq -r '.client_secret' "${TMP_CRED_DIR}/demo-agent.json")"
  rm -rf "${TMP_CRED_DIR}"
  printf 'demo-agent' > /creds/demo-agent.client-id
  printf '%s' "$CLIENT_SECRET" > /creds/demo-agent.client-secret
  chown 65532:65532 /creds/demo-agent.client-id /creds/demo-agent.client-secret
  chmod 0400 /creds/demo-agent.client-id /creds/demo-agent.client-secret
else
  echo "[seed] Existing 'demo-agent' credentials found in /creds; reusing."
fi

# Identity 2: Private-only operator identity (allowed on Admin :8444, rejected 403 on Workload :8080).
boveda identity apply -f - >/dev/null <<'YAML'
id: demo-operator
name: demo-operator
description: Private-only admin operator (blocked on public Workload listener)
auth_type: universal
network_scope: private_only
is_admin: true
token_ttl_seconds: 900
max_ttl_seconds: 7200
YAML

# Identity 3: GitHub Actions OIDC identity (ready for `boveda identity oidc test` and `snippet`).
boveda identity apply -f - >/dev/null <<'YAML'
id: demo-ci
name: demo-ci
description: GitHub Actions production deploy identity (OIDC)
auth_type: oidc
network_scope: any
token_ttl_seconds: 1800
max_ttl_seconds: 1800
oidc:
  provider: github
  issuer: https://token.actions.githubusercontent.com
  audience: http://127.0.0.1:8080
  subject: "repo:cafecito-games/demo-app:environment:production"
  claims:
    repository: ["cafecito-games/demo-app"]
    ref: ["refs/heads/main"]
    environment: ["production"]
policies:
  - effect: allow
    projects: ["demo-app"]
    environments: ["prod"]
    paths: ["/**"]
    actions: ["list", "read"]
  - effect: deny
    projects: ["demo-app"]
    environments: ["prod"]
    paths: ["/release-signing/**"]
    actions: ["*"]
YAML

echo ""
echo "========================================================================"
echo "  Boveda LocalStack S3 Demo Ready"
echo "========================================================================"
echo "  Workload (Caddy):   http://127.0.0.1:8080"
echo "  Admin (Private):    http://127.0.0.1:8444"
echo "  LocalStack S3:      http://127.0.0.1:4566  (bucket: boveda-demo)"
echo "  Admin Token:        ${BOVEDA_TOKEN}"
echo ""
echo "  Try from your host:"
echo "    export BOVEDA_URL=http://127.0.0.1:8444"
echo "    export BOVEDA_TOKEN=${BOVEDA_TOKEN}"
echo "    boveda tui"
echo "    boveda admin status --json"
echo "    boveda audit list --limit 20"
echo "    docker compose -f docker-compose.demo.yaml exec localstack awslocal s3 ls s3://boveda-demo/boveda/ --recursive"
echo "========================================================================"
