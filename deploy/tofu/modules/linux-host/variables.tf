variable "admin_user" {
  description = "Dedicated sudo-capable SSH operator account created during bootstrap."
  type        = string
  default     = "boveda-admin"

  validation {
    condition     = can(regex("^[a-z_][a-z0-9_-]{0,31}$", var.admin_user))
    error_message = "admin_user must be a valid lowercase Linux username."
  }
}

variable "public_hostname" {
  description = "Public DNS name used by Caddy and Boveda."
  type        = string

  validation {
    condition     = can(regex("^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$", var.public_hostname))
    error_message = "public_hostname must be a fully qualified DNS hostname."
  }
}

variable "object_storage_endpoint" {
  description = "HTTPS S3-compatible endpoint used by Boveda."
  type        = string

  validation {
    condition     = can(regex("^https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?/?$", var.object_storage_endpoint))
    error_message = "object_storage_endpoint must be an HTTPS origin without a path."
  }
}

variable "object_storage_region" {
  description = "S3-compatible storage region."
  type        = string

  validation {
    condition     = can(regex("^[A-Za-z0-9._-]+$", var.object_storage_region))
    error_message = "object_storage_region may contain only letters, digits, dots, underscores, and hyphens."
  }
}

variable "object_storage_bucket" {
  description = "Existing private bucket used for encrypted Boveda data and audit archives."
  type        = string

  validation {
    condition     = can(regex("^[A-Za-z0-9][A-Za-z0-9._-]+[A-Za-z0-9]$", var.object_storage_bucket))
    error_message = "object_storage_bucket must be at least three safe bucket-name characters."
  }
}

variable "boveda_version" {
  description = "Pinned Boveda release version, without the leading v."
  type        = string

  validation {
    condition     = can(regex("^[0-9]+\\.[0-9]+\\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$", var.boveda_version))
    error_message = "boveda_version must be a semantic version without a leading v."
  }
}

variable "enable_observe" {
  description = "Enable Boveda's native Observe exporter and install Observe Scout."
  type        = bool
  default     = false
}

variable "observe_endpoint" {
  description = "Observe ingestion endpoint. Required when enable_observe is true."
  type        = string
  default     = ""

  validation {
    condition     = var.observe_endpoint == "" || can(regex("^https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?/?$", var.observe_endpoint))
    error_message = "observe_endpoint must be an HTTPS origin without a path."
  }
}

variable "observe_project_id" {
  description = "Observe project ID used by Boveda and Scout."
  type        = string
  default     = ""

  validation {
    condition     = var.observe_project_id == "" || can(regex("^[A-Za-z0-9._:-]+$", var.observe_project_id))
    error_message = "observe_project_id contains unsupported characters."
  }
}

variable "observe_environment" {
  description = "Environment attribute attached to Boveda and host telemetry."
  type        = string
  default     = "production"

  validation {
    condition     = can(regex("^[A-Za-z0-9._-]+$", var.observe_environment))
    error_message = "observe_environment contains unsupported characters."
  }
}

variable "observe_scout_version" {
  description = "Pinned Observe Scout release version, without the leading v."
  type        = string
  default     = "0.4.0"

  validation {
    condition     = can(regex("^[0-9]+\\.[0-9]+\\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$", var.observe_scout_version))
    error_message = "observe_scout_version must be a semantic version without a leading v."
  }
}
