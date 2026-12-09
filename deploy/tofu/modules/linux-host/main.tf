locals {
  cloud_init = templatefile("${path.module}/cloud-init.yaml.tftpl", {
    admin_user              = var.admin_user
    boveda_version          = var.boveda_version
    enable_observe          = var.enable_observe
    object_storage_bucket   = var.object_storage_bucket
    object_storage_endpoint = trimsuffix(var.object_storage_endpoint, "/")
    object_storage_region   = var.object_storage_region
    observe_endpoint        = trimsuffix(var.observe_endpoint, "/")
    observe_environment     = var.observe_environment
    observe_project_id      = var.observe_project_id
    observe_scout_version   = var.observe_scout_version
    public_hostname         = var.public_hostname
  })
}

check "observe_inputs" {
  assert {
    condition = !var.enable_observe || (
      can(regex("^https://", var.observe_endpoint)) && length(trimspace(var.observe_project_id)) > 0
    )
    error_message = "enable_observe requires an HTTPS observe_endpoint and a non-empty observe_project_id."
  }
}
