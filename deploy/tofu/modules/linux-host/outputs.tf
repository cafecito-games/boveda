output "cloud_init" {
  description = "Plain-text cloud-init user data. This output contains configuration but no credentials."
  value       = local.cloud_init
}

output "cloud_init_base64" {
  description = "Base64-encoded cloud-init for providers whose metadata API requires encoded user data."
  value       = base64encode(local.cloud_init)
}

output "cloud_init_sha256" {
  description = "Digest useful for detecting bootstrap configuration changes in provider wrappers."
  value       = sha256(local.cloud_init)
}

output "admin_user" {
  description = "SSH operator username created by cloud-init."
  value       = var.admin_user
}

output "observe_enabled" {
  description = "Whether this bootstrap installs and configures Observe Scout."
  value       = var.enable_observe
}
