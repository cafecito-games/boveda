locals {
  manage_dns = var.dns_zone_id != null && var.dns_record_name != null
  tags       = ["boveda", "managed-by-opentofu"]

  # `ipv4` is a set containing both public and private addresses when
  # private_ip=true. Select the sole address that is not the regional private IP.
  public_ipv4 = one([
    for address in linode_instance.boveda.ipv4 : address
    if address != linode_instance.boveda.private_ip_address
  ])
}

module "linux_host" {
  source = "../modules/linux-host"

  public_hostname         = var.public_hostname
  boveda_version          = var.boveda_version
  object_storage_bucket   = linode_object_storage_bucket.boveda.label
  object_storage_endpoint = "https://${linode_object_storage_bucket.boveda.s3_endpoint}"
  object_storage_region   = var.object_storage_region

  enable_observe        = var.enable_observe
  observe_endpoint      = var.observe_endpoint
  observe_environment   = var.observe_environment
  observe_project_id    = var.observe_project_id
  observe_scout_version = var.observe_scout_version
}

check "dns_inputs" {
  assert {
    condition     = (var.dns_zone_id == null) == (var.dns_record_name == null)
    error_message = "dns_zone_id and dns_record_name must be set together or both left null."
  }
}

resource "linode_object_storage_bucket" "boveda" {
  region     = var.object_storage_region
  label      = var.object_storage_bucket
  acl        = "private"
  versioning = true

  lifecycle {
    # Vault data should never disappear because somebody ran `tofu destroy`.
    # Remove this guard deliberately only after a verified backup exists.
    prevent_destroy = true
  }
}

resource "linode_firewall" "boveda" {
  label = "${var.name}-firewall"
  tags  = local.tags

  inbound {
    label    = "allow-ssh-from-ipv4-operators"
    action   = "ACCEPT"
    protocol = "TCP"
    ports    = "22"
    ipv4     = var.ssh_ipv4_cidrs
  }

  dynamic "inbound" {
    for_each = length(var.ssh_ipv6_cidrs) > 0 ? [true] : []

    content {
      label    = "allow-ssh-from-ipv6-operators"
      action   = "ACCEPT"
      protocol = "TCP"
      ports    = "22"
      ipv6     = var.ssh_ipv6_cidrs
    }
  }

  inbound {
    label    = "allow-http-for-acme"
    action   = "ACCEPT"
    protocol = "TCP"
    ports    = "80"
    ipv4     = ["0.0.0.0/0"]
    ipv6     = ["::/0"]
  }

  inbound {
    label    = "allow-https-workload-api"
    action   = "ACCEPT"
    protocol = "TCP"
    ports    = "443"
    ipv4     = ["0.0.0.0/0"]
    ipv6     = ["::/0"]
  }

  inbound {
    label    = "allow-icmp"
    action   = "ACCEPT"
    protocol = "ICMP"
    ipv4     = ["0.0.0.0/0"]
    ipv6     = ["::/0"]
  }

  inbound_policy  = "DROP"
  outbound_policy = "ACCEPT"
}

resource "linode_instance" "boveda" {
  label           = var.name
  image           = var.image
  region          = var.region
  type            = var.instance_type
  authorized_keys = var.ssh_public_keys
  firewall_id     = linode_firewall.boveda.id
  backups_enabled = var.backups_enabled
  private_ip      = true
  swap_size       = 512
  tags            = local.tags

  metadata {
    # This template intentionally contains no credentials. Secrets are sent
    # directly over SSH by scripts/configure.sh after provisioning.
    user_data = module.linux_host.cloud_init_base64
  }

  lifecycle {
    # The only copy of a newly generated KEK starts on this disk. Require an
    # explicit operator decision before any replacement or destroy operation.
    prevent_destroy = true
  }
}

resource "linode_domain_record" "ipv4" {
  count = local.manage_dns ? 1 : 0

  domain_id   = var.dns_zone_id
  name        = var.dns_record_name
  record_type = "A"
  target      = local.public_ipv4
  ttl_sec     = 300
}

resource "linode_domain_record" "ipv6" {
  count = local.manage_dns ? 1 : 0

  domain_id   = var.dns_zone_id
  name        = var.dns_record_name
  record_type = "AAAA"
  target      = split("/", linode_instance.boveda.ipv6)[0]
  ttl_sec     = 300
}
