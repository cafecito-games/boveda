mock_provider "linode" {}

override_resource {
  target = linode_firewall.boveda
  values = {
    id = 12345
  }
}

override_resource {
  target = linode_instance.boveda
  values = {
    ipv4               = ["192.0.2.10", "192.168.128.10"]
    private_ip_address = "192.168.128.10"
    ipv6               = "2001:db8::10/128"
  }
}

run "secure_defaults_without_observe" {
  command = plan

  variables {
    object_storage_bucket = "example-boveda-production"
    public_hostname       = "boveda.example.com"
    ssh_public_keys       = ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestOnlyPublicKey operator@example.com"]
    ssh_ipv4_cidrs        = ["203.0.113.10/32"]
  }

  assert {
    condition     = linode_firewall.boveda.inbound_policy == "DROP"
    error_message = "The firewall must remain default-deny for inbound traffic."
  }

  assert {
    condition     = alltrue([for rule in linode_firewall.boveda.inbound : rule.ports != "8444"])
    error_message = "The Admin Listener must never be exposed by the Cloud Firewall."
  }

  assert {
    condition     = linode_instance.boveda.backups_enabled
    error_message = "Linode Backups must remain enabled by default."
  }

  assert {
    condition     = linode_object_storage_bucket.boveda.versioning
    error_message = "The vault bucket must have versioning enabled."
  }

  assert {
    condition     = output.public_url == "https://boveda.example.com"
    error_message = "The public URL must use the configured hostname and HTTPS."
  }

  assert {
    condition     = !strcontains(base64decode(linode_instance.boveda.metadata[0].user_data), "install-observe-scout-release")
    error_message = "Scout installation must be absent when Observe is disabled."
  }
}

run "observe_enabled" {
  command = plan

  variables {
    object_storage_bucket = "example-boveda-observed"
    public_hostname       = "vault.example.com"
    ssh_public_keys       = ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestOnlyPublicKey operator@example.com"]
    ssh_ipv4_cidrs        = ["203.0.113.10/32"]
    enable_observe        = true
    observe_endpoint      = "https://observe.example.com"
    observe_project_id    = "boveda"
  }

  assert {
    condition     = strcontains(base64decode(linode_instance.boveda.metadata[0].user_data), "install-observe-scout-release")
    error_message = "The Observe-enabled cloud-init must install Scout."
  }
}
