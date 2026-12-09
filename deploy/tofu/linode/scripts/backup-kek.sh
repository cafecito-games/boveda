#!/usr/bin/env bash
set -euo pipefail

destination=${1:-./boveda-master.kek}
ssh_host=${BOVEDA_SSH_HOST:-$(tofu output -raw ipv4_address)}
ssh_user=${BOVEDA_SSH_USER:-boveda-admin}

if [[ -e $destination ]]; then
	printf 'error: refusing to overwrite existing %s\n' "$destination" >&2
	exit 1
fi

ssh_args=(-o StrictHostKeyChecking=accept-new)
if [[ -n ${BOVEDA_SSH_ARGS:-} ]]; then
	# shellcheck disable=SC2206 # Intentional operator-supplied SSH argument splitting.
	ssh_args=($BOVEDA_SSH_ARGS)
fi

umask 077
temporary=$(mktemp "${destination}.tmp.XXXXXX")
trap 'rm -f "$temporary"' EXIT
ssh "${ssh_args[@]}" "$ssh_user@$ssh_host" 'sudo cat /etc/boveda/master.kek' >"$temporary"

if [[ ! $(tr -d '\n' <"$temporary") =~ ^[0-9a-f]{64}$ ]]; then
	printf 'error: host returned an invalid master key; backup was not installed\n' >&2
	exit 1
fi

chmod 0600 "$temporary"
mv "$temporary" "$destination"
trap - EXIT
printf 'Master key saved to %s (mode 0600). Move it to encrypted offline storage.\n' "$destination"
