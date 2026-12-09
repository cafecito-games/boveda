#!/usr/bin/env bash
set -euo pipefail

usage() {
	cat >&2 <<'EOF'
Usage: BOVEDA_S3_ACCESS_KEY=... BOVEDA_S3_SECRET_KEY=... ./scripts/configure.sh

Optional environment variables:
  BOVEDA_BOOTSTRAP_ADMIN_TOKEN  Existing token; a strong token is generated otherwise.
  OBSERVE_PROJECT_KEY           Required when enable_observe=true.
  BOVEDA_SSH_HOST               Override `tofu output -raw ipv4_address`.
  BOVEDA_SSH_USER               SSH user (default: boveda-admin).
  BOVEDA_SSH_ARGS               Extra SSH arguments, for example "-i /path/to/key".
EOF
}

require_value() {
	local name=$1
	if [[ -z ${!name:-} ]]; then
		printf 'error: %s is required\n' "$name" >&2
		usage
		exit 2
	fi
}

require_env_safe() {
	local name=$1 value=${!1}
	if [[ ! $value =~ ^[A-Za-z0-9_./+=:@-]+$ ]]; then
		printf 'error: %s contains characters that cannot be written safely to a systemd environment file\n' "$name" >&2
		exit 2
	fi
}

require_value BOVEDA_S3_ACCESS_KEY
require_value BOVEDA_S3_SECRET_KEY
require_env_safe BOVEDA_S3_ACCESS_KEY
require_env_safe BOVEDA_S3_SECRET_KEY

ssh_host=${BOVEDA_SSH_HOST:-$(tofu output -raw ipv4_address)}
ssh_user=${BOVEDA_SSH_USER:-boveda-admin}
bootstrap_token=${BOVEDA_BOOTSTRAP_ADMIN_TOKEN:-$(openssl rand -hex 32)}
require_env_safe bootstrap_token

observe_enabled=$(tofu output -raw observe_enabled)
if [[ $observe_enabled == true ]]; then
	require_value OBSERVE_PROJECT_KEY
	require_env_safe OBSERVE_PROJECT_KEY
fi

ssh_args=(-o StrictHostKeyChecking=accept-new)
if [[ -n ${BOVEDA_SSH_ARGS:-} ]]; then
	# shellcheck disable=SC2206 # Intentional operator-supplied SSH argument splitting.
	ssh_args=($BOVEDA_SSH_ARGS)
fi

write_boveda_environment() {
	printf 'BOVEDA_S3_ACCESS_KEY=%s\n' "$BOVEDA_S3_ACCESS_KEY"
	printf 'BOVEDA_S3_SECRET_KEY=%s\n' "$BOVEDA_S3_SECRET_KEY"
	printf 'BOVEDA_BOOTSTRAP_ADMIN_TOKEN=%s\n' "$bootstrap_token"
	if [[ $observe_enabled == true ]]; then
		printf 'OBSERVE_PROJECT_KEY=%s\n' "$OBSERVE_PROJECT_KEY"
	fi
}

printf 'Waiting for the operator SSH account and cloud-init on %s...\n' "$ssh_host" >&2
connected=false
for _ in $(seq 1 60); do
	if ssh "${ssh_args[@]}" -o ConnectTimeout=5 "$ssh_user@$ssh_host" 'true' 2>/dev/null; then
		connected=true
		break
	fi
	sleep 5
done
if [[ $connected != true ]]; then
	printf 'error: SSH did not become ready within five minutes\n' >&2
	exit 1
fi
ssh "${ssh_args[@]}" "$ssh_user@$ssh_host" 'sudo cloud-init status --wait >/dev/null'

if ssh "${ssh_args[@]}" "$ssh_user@$ssh_host" 'sudo test -e /etc/boveda/.configured'; then
	printf 'error: this host is already configured; refusing to replace credentials\n' >&2
	exit 1
fi

write_boveda_environment | ssh "${ssh_args[@]}" "$ssh_user@$ssh_host" \
	'set -eu; tmp=$(mktemp); trap '\''rm -f "$tmp"'\'' EXIT; umask 077; cat >"$tmp"; sudo install -o root -g boveda -m 0640 "$tmp" /etc/boveda/boveda.env; sudo systemctl enable --now boveda'

if [[ $observe_enabled == true ]]; then
	printf 'OBSERVE_SCOUT_PROJECT_KEY=%s\n' "$OBSERVE_PROJECT_KEY" |
		ssh "${ssh_args[@]}" "$ssh_user@$ssh_host" \
			'set -eu; tmp=$(mktemp); trap '\''rm -f "$tmp"'\'' EXIT; umask 077; cat >"$tmp"; sudo install -o observe-scout -g observe-scout -m 0600 "$tmp" /etc/observe-scout/observe-scout.env; sudo -u observe-scout env OBSERVE_SCOUT_PROJECT_KEY="$(sed -n "s/^OBSERVE_SCOUT_PROJECT_KEY=//p" "$tmp")" /usr/bin/observe-scout validate --config /etc/observe-scout/observe-scout.yaml >/dev/null; sudo systemctl enable --now observe-scout'
fi

ssh "${ssh_args[@]}" "$ssh_user@$ssh_host" \
	'set -eu; for attempt in $(seq 1 30); do if curl --fail --silent http://127.0.0.1:8443/v1/readyz >/dev/null; then sudo touch /etc/boveda/.configured; exit 0; fi; sleep 2; done; sudo journalctl -u boveda --no-pager -n 50 >&2; exit 1'

printf '\nBoveda is ready. Save this bootstrap token now; it is not in OpenTofu state:\n%s\n' "$bootstrap_token"
printf '\nNext: run ./scripts/backup-kek.sh, then create a permanent admin identity and remove the bootstrap token from /etc/boveda/boveda.env.\n'
