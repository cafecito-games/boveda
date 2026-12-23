#!/usr/bin/env bash
# Pre-seeds the throwaway demo vault before recording starts so the demo opens
# straight into realistic projects, multi-version secrets, and scoped identities
# without 60 seconds of repetitive boilerplate setup.

set -euo pipefail

export BOVEDA_URL="http://127.0.0.1:${ADMIN_PORT}"
export BOVEDA_TOKEN="${BOOTSTRAP_ADMIN_TOKEN}"

# Projects & environments
boveda project create platform --display-name "Platform Services" --env prod,dev >/dev/null
boveda project create billing  --display-name "Billing & Payments" --env prod >/dev/null
boveda project create pki      --display-name "Internal PKI" --env prod >/dev/null

# Rich secrets under platform/prod/deploy (6 secrets + 3 versions of GHCR_TOKEN)
printf 'ghp_initial_ci_token_v1' | boveda secret set --project platform --env prod --path /deploy --stdin GHCR_TOKEN --notes "initial CI token" >/dev/null
printf 'ghp_rotated_q3_token_v2' | boveda secret set --project platform --env prod --path /deploy --stdin GHCR_TOKEN --notes "Q3 scheduled rotation" >/dev/null
printf 'ghp_rotated_q4_token_v3' | boveda secret set --project platform --env prod --path /deploy --stdin GHCR_TOKEN --notes "Q4 rotation (active)" >/dev/null

printf 'cloud_api_v1_token'      | boveda secret set --project platform --env prod --path /deploy --stdin CLOUD_API_TOKEN --notes "Linode provisioning key" >/dev/null
printf 'cloud_api_v2_rotated'    | boveda secret set --project platform --env prod --path /deploy --stdin CLOUD_API_TOKEN --notes "rotated after audit" >/dev/null
printf 'postgres://app:s3cr3t@db.internal:5432/platform?sslmode=require' | boveda secret set --project platform --env prod --path /deploy --stdin DATABASE_URL --notes "primary pooler DSN" >/dev/null
printf 'rediss://:r3d1s_tok@cache.internal:6379/0' | boveda secret set --project platform --env prod --path /deploy --stdin REDIS_URL --notes "session cache cluster" >/dev/null
printf 'ed25519_jwt_key_v1'      | boveda secret set --project platform --env prod --path /deploy --stdin JWT_SIGNING_KEY --notes "auth signing key" >/dev/null
printf 'ed25519_jwt_key_v2_live' | boveda secret set --project platform --env prod --path /deploy --stdin JWT_SIGNING_KEY --notes "rotated Q4 signing key" >/dev/null
printf 'https://pub@observe.example.com/1' | boveda secret set --project platform --env prod --path /deploy --stdin SENTRY_DSN --notes "Observe ingest DSN" >/dev/null

# Additional folders & isolated projects
printf 'pg_admin_super_secret'   | boveda secret set --project platform --env prod --path /db --stdin POSTGRES_ADMIN_PASS --notes "superuser bootstrap" >/dev/null
printf 'pg_replica_secret'       | boveda secret set --project platform --env prod --path /db --stdin REPLICA_PASSWORD --notes "read-replica stream" >/dev/null
printf 'MIIK_release_signing_p12' | boveda secret set --project platform --env prod --path /release-signing --stdin APP_SIGNING_P12 --notes "CI-denied release cert" >/dev/null
printf 'apple_notary_api_key'    | boveda secret set --project platform --env prod --path /release-signing --stdin APPLE_NOTARY_KEY --notes "macOS notarization" >/dev/null
printf 'dev_client_endpoint_key' | boveda secret set --project platform --env dev  --path /client --stdin CLIENT_API_KEY --notes "agent dev box key" >/dev/null

printf 'sk_live_stripe_demo_key' | boveda secret set --project billing --env prod --path /stripe --stdin STRIPE_SECRET_KEY --notes "production checkout" >/dev/null
printf 'whsec_demo_webhook_sig'  | boveda secret set --project billing --env prod --path /stripe --stdin STRIPE_WEBHOOK_SECRET --notes "webhook HMAC secret" >/dev/null
printf 'root_ca_ed25519_pem'     | boveda secret set --project pki     --env prod --path /ca     --stdin ROOT_CA_PRIVATE_KEY --notes "isolated mTLS root CA" >/dev/null

# Four realistic identities spanning OIDC, Universal Auth, private_only, and any
boveda identity apply -f "$RUN_DIR/github-ci.yaml" >/dev/null
boveda identity create agent-dev      --auth-type universal --network any          --description "Read-only dev config for AI agents" --allow "platform:dev:/client/**=read,list" >/dev/null
boveda identity create deploy-bot     --auth-type universal --network private_only --description "Internal deploy runner over Tailscale" --allow "platform:prod:/deploy/**=read,list,write" >/dev/null
boveda identity create worker-us-east --auth-type universal --network private_only --description "Production worker (private listener only)" --allow "platform:prod:/db/**=read,list" >/dev/null

# Mint a credential for worker-us-east so the demo can trigger a real 403 network_scope audit event
chmod 0700 "$RUN_DIR"
boveda identity secret create worker-us-east --description "worker-us-east bootstrap" --out-file "$RUN_DIR/worker-us-east.cred.json" --json >/dev/null
WORKER_SECRET="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["client_secret"])' "$RUN_DIR/worker-us-east.cred.json")"
printf '%s' "$WORKER_SECRET" >"$RUN_DIR/worker-us-east.secret"
chmod 0600 "$RUN_DIR/worker-us-east.secret"
rm -f "$RUN_DIR/worker-us-east.cred.json"
