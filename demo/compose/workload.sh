#!/bin/sh
set -eu

echo "[demo-workload] Waiting for boveda-agent to write rotating token to ${BOVEDA_TOKEN_FILE}..."
attempt=0
until [ -s "${BOVEDA_TOKEN_FILE}" ]; do
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 60 ]; then
    echo "[demo-workload] Timed out waiting for token sink ${BOVEDA_TOKEN_FILE}" >&2
    exit 1
  fi
  sleep 1
done

echo "[demo-workload] 1. Token identity (via Caddy -> Workload Listener using BOVEDA_TOKEN_FILE only):"
boveda auth whoami --json | jq '{identity_id, auth_method, listener, expires_at}'

echo "[demo-workload] 2. Listing allowed metadata under demo-app/prod/db (values omitted by default):"
boveda secret list --project demo-app --env prod --path /db --json | jq '[.secrets[] | {name, version, byte_length}]'

echo "[demo-workload] 3. Injecting secrets into a child process via 'boveda run' (zero .env files):"
boveda run --project demo-app --env prod --path /db -- \
  /bin/sh -c 'echo "   DATABASE_URL length=${#DATABASE_URL}, REDIS_URL length=${#REDIS_URL} (injected in-memory only)"'

echo "[demo-workload] 4. Verifying explicit deny policy on /release-signing/RELEASE_SIGNING_KEY (expect 403):"
if boveda secret get RELEASE_SIGNING_KEY --project demo-app --env prod --path /release-signing >/dev/null 2>&1; then
  echo "[demo-workload] ERROR: expected 403 Forbidden on denied path!" >&2
  exit 1
else
  echo "   Denied as expected (emitted 'denied' audit event -> flushes to LocalStack S3)"
fi

echo "[demo-workload] 5. Verifying split-listener isolation on Caddy /v1/admin/status (expect 404):"
HTTP_CODE="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $(cat "${BOVEDA_TOKEN_FILE}")" "${BOVEDA_URL}/v1/admin/status")"
echo "   GET ${BOVEDA_URL}/v1/admin/status -> HTTP ${HTTP_CODE}"
if [ "${HTTP_CODE}" != "404" ]; then
  echo "[demo-workload] ERROR: expected 404 on Workload Listener admin route!" >&2
  exit 1
fi

echo "[demo-workload] All end-to-end checks passed. Staying alive and verifying rotated token every 60s..."
trap 'exit 0' TERM INT
while true; do
  sleep 60 &
  wait $! || exit 0
  EXPIRES="$(boveda auth whoami --json | jq -r '.expires_at')"
  echo "[demo-workload] Heartbeat OK (token valid until ${EXPIRES})"
done
