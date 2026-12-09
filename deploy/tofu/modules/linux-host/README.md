# Provider-free Boveda Linux host module

This module renders the complete, non-secret cloud-init bootstrap for a Boveda host. It has no
provider dependencies and creates no infrastructure. A provider-specific root module supplies an
existing private S3-compatible bucket and attaches either `cloud_init` or `cloud_init_base64` to a
Debian/Ubuntu host with systemd and cloud-init.

The bootstrap installs a pinned, checksum-verified Boveda release, Caddy, and optionally Observe
Scout. It creates the host-local KEK, keeps the Admin Listener on loopback, and deliberately leaves
Boveda stopped until storage and optional Observe credentials are injected over a separate secure
channel.

```hcl
module "boveda_host" {
  source = "./deploy/tofu/modules/linux-host"

  public_hostname         = "boveda.example.com"
  boveda_version          = "0.1.0"
  object_storage_endpoint = "https://s3.example.com"
  object_storage_region  = "region-1"
  object_storage_bucket  = "example-boveda-production"

  enable_observe        = true
  observe_endpoint      = "https://observe.example.com"
  observe_project_id    = "boveda"
  observe_scout_version = "0.4.0"
}

# Example only; use the user-data field expected by your provider.
# user_data = module.boveda_host.cloud_init
```

The consuming root module remains responsible for:

- compute lifecycle, SSH public keys, DNS, network firewalling, and public ports 80/443;
- creating and protecting the private versioned object bucket;
- ensuring port 8444 is not publicly reachable;
- injecting `BOVEDA_S3_ACCESS_KEY`, `BOVEDA_S3_SECRET_KEY`, the bootstrap token, and optional
  `OBSERVE_PROJECT_KEY` without placing them in state or instance metadata;
- backing up `/etc/boveda/master.kek` before the host can be replaced.

Both outputs contain no credential values, but cloud-init metadata is still readable to privileged
host processes and should be treated as operational configuration.

## Post-bootstrap activation contract

After cloud-init finishes, the provider wrapper or configuration-management layer must write this
root-owned environment file without routing its values through OpenTofu:

```text
/etc/boveda/boveda.env  root:boveda  0640
BOVEDA_S3_ACCESS_KEY=...
BOVEDA_S3_SECRET_KEY=...
BOVEDA_BOOTSTRAP_ADMIN_TOKEN=...
OBSERVE_PROJECT_KEY=...             # only when Observe is enabled
```

It can then run `systemctl enable --now boveda`. When Observe is enabled, it must separately write
`OBSERVE_SCOUT_PROJECT_KEY=...` to `/etc/observe-scout/observe-scout.env` as
`observe-scout:observe-scout` mode `0600`, validate the Scout configuration, and enable the
`observe-scout` service. The Linode wrapper's
[`scripts/configure.sh`](../../linode/scripts/configure.sh) is the reference implementation of this
activation contract.
