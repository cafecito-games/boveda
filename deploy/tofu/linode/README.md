# Boveda on Linode with OpenTofu

This root module creates one hardened Ubuntu host, a default-deny Linode Cloud Firewall, and a
private versioned Object Storage bucket. Caddy exposes only Boveda's Workload Listener over TLS;
the Admin Listener stays on loopback and is reached through an SSH tunnel.

Linode-specific infrastructure is kept in this root module. Host bootstrap behavior comes from the
provider-free [`linux-host` module](../modules/linux-host), which can also be attached to instances
from other cloud or virtualization providers that accept cloud-init user data.

Observe integration is optional. When enabled, Boveda sends its structured logs, application
metrics, traces, and sanitized errors through the Observe Go SDK. The same host also runs
`observe-scout` for Linux metrics and file-based SSH/authentication logs.

## Security model

OpenTofu state and Linode cloud-init metadata contain no Boveda credentials. The host generates
its KEK locally. A post-apply helper sends the Object Storage credentials, bootstrap admin token,
and optional Observe project key directly over SSH into permission-restricted environment files.

The bucket and instance have `prevent_destroy = true`, bucket versioning is enabled, and the
instance is enrolled in Linode Backups by default. Instance backups do **not** replace an offline
KEK backup or a tested Boveda backup.

## Prerequisites

- OpenTofu 1.9 or later.
- A Linode API token exported as `LINODE_TOKEN` (never put it in a `.tfvars` file).
- A globally unique Object Storage bucket name and a bucket-scoped read/write Object Storage key.
- A DNS hostname. You can let this module create records in an existing Linode DNS zone, or point
  external A/AAAA records at the output addresses after apply.
- An SSH public key and the operator's current public IP in CIDR form.
- For Observe: an HTTPS ingestion endpoint, project ID, and project ingestion key. Do not use the
  Observe query token as an ingestion key.

## Deploy

```sh
cd deploy/tofu/linode
cp terraform.tfvars.example terraform.tfvars
$EDITOR terraform.tfvars

read -rsp 'Linode API token: ' LINODE_TOKEN && printf '\n'
export LINODE_TOKEN
tofu init
tofu plan -out=boveda.tfplan
tofu apply boveda.tfplan
```

If this module does not manage DNS, create these records and wait for them to resolve before
expecting Caddy to obtain a certificate:

```sh
tofu output -raw ipv4_address
tofu output -raw ipv6_address
```

Create a limited Object Storage key with read/write access to only the new bucket. Then inject the
runtime secrets without placing them in OpenTofu state or shell arguments:

```sh
read -rsp 'Object Storage access key: ' BOVEDA_S3_ACCESS_KEY && printf '\n'
read -rsp 'Object Storage secret key: ' BOVEDA_S3_SECRET_KEY && printf '\n'
export BOVEDA_S3_ACCESS_KEY BOVEDA_S3_SECRET_KEY

# Only when enable_observe=true:
read -rsp 'Observe project key: ' OBSERVE_PROJECT_KEY && printf '\n'
export OBSERVE_PROJECT_KEY

./scripts/configure.sh
unset BOVEDA_S3_ACCESS_KEY BOVEDA_S3_SECRET_KEY OBSERVE_PROJECT_KEY
```

The helper waits for cloud-init, validates Scout when enabled, starts the services, waits for
Boveda readiness, and prints a one-time bootstrap admin token. It refuses to overwrite an already
configured host. SSH uses trust-on-first-use for the newly created IP and records its host key in
the operator's normal `known_hosts` file.

Immediately save the KEK somewhere encrypted and offline:

```sh
./scripts/backup-kek.sh /secure/removable-media/boveda-production.kek
```

Loss of both the host and this KEK makes every encrypted object in the bucket unrecoverable.

## Operate

Check the public health endpoint:

```sh
curl --fail "$(tofu output -raw public_url)/v1/healthz"
```

Open a private tunnel to the Admin Listener:

```sh
$(tofu output -raw admin_tunnel_command)
```

In another terminal, use `http://127.0.0.1:8444` as the admin URL. The SSH tunnel protects this
loopback-only HTTP connection. After creating a permanent
admin identity, remove `BOVEDA_BOOTSTRAP_ADMIN_TOKEN` from `/etc/boveda/boveda.env` and restart
Boveda.

Useful host checks:

```sh
ssh boveda-admin@"$(tofu output -raw ipv4_address)" \
  'systemctl --no-pager --full status boveda caddy observe-scout'
```

Omit `observe-scout` when Observe integration is disabled. Scout intentionally tails files rather
than journald; Boveda's own JSON logs reach Observe through its native SDK exporter, while Scout
ships `/var/log/auth.log` and host metrics.

## Updating

Change `boveda_version` or `observe_scout_version` only after reviewing the release. Cloud-init is
first-boot configuration, so version changes do not mutate an existing host. Upgrade the pinned
binary/package on the host, validate configuration, and restart the corresponding service. A
future immutable image replacement should first prove that the KEK backup and Boveda restore path
work.

## Destroying infrastructure

`tofu destroy` intentionally stops at both the Linode and Object Storage bucket. Before replacing
the host, verify the offline KEK backup and remove the instance's `prevent_destroy` lifecycle guard
in `main.tf`. Before deliberately removing the bucket, make and verify a Boveda backup, empty all
object versions, and separately remove the bucket guard.
