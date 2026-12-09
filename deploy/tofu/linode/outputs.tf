output "instance_id" {
  description = "Linode instance ID."
  value       = linode_instance.boveda.id
}

output "ipv4_address" {
  description = "Public IPv4 address."
  value       = local.public_ipv4
}

output "ipv6_address" {
  description = "Public IPv6 address without its prefix length."
  value       = split("/", linode_instance.boveda.ipv6)[0]
}

output "public_url" {
  description = "Boveda Workload API URL after DNS and Caddy certificate issuance complete."
  value       = "https://${var.public_hostname}"
}

output "object_storage_bucket" {
  description = "Versioned Object Storage bucket holding encrypted vault data."
  value       = linode_object_storage_bucket.boveda.label
}

output "object_storage_endpoint" {
  description = "S3 endpoint configured on the Boveda host."
  value       = "https://${linode_object_storage_bucket.boveda.s3_endpoint}"
}

output "ssh_command" {
  description = "SSH command for the dedicated operator account."
  value       = "ssh boveda-admin@${local.public_ipv4}"
}

output "admin_tunnel_command" {
  description = "SSH tunnel exposing the private Admin Listener only on the operator workstation."
  value       = "ssh -N -L 8444:127.0.0.1:8444 boveda-admin@${local.public_ipv4}"
}

output "observe_enabled" {
  description = "Whether the host was bootstrapped with native Observe export and Observe Scout."
  value       = module.linux_host.observe_enabled
}

output "next_steps" {
  description = "Post-apply action. No secret values are stored in OpenTofu state."
  value       = "Wait for cloud-init, create a bucket-scoped Object Storage key, then run ./scripts/configure.sh from this directory."
}
