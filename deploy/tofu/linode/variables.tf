variable "name" {
  description = "Base name used for the Linode, firewall, and tags."
  type        = string
  default     = "boveda"

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{1,30}[a-z0-9]$", var.name))
    error_message = "name must be 3-32 lowercase letters, digits, or hyphens and cannot start or end with a hyphen."
  }
}

variable "region" {
  description = "Linode region for the server."
  type        = string
  default     = "us-east"
}

variable "instance_type" {
  description = "Linode plan for Boveda. The shared 2 GB plan is a practical small-production default."
  type        = string
  default     = "g6-standard-1"
}

variable "image" {
  description = "Cloud-init-capable Linode Linux image."
  type        = string
  default     = "linode/ubuntu24.04"
}

variable "backups_enabled" {
  description = "Enroll the instance in Linode Backups (incurs an additional charge)."
  type        = bool
  default     = true
}

variable "public_hostname" {
  description = "Public DNS name used by Caddy and Boveda, for example boveda.example.com."
  type        = string

  validation {
    condition     = can(regex("^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$", var.public_hostname))
    error_message = "public_hostname must be a fully qualified DNS hostname."
  }
}

variable "ssh_public_keys" {
  description = "SSH public keys authorized for the boveda-admin operator account."
  type        = list(string)
  nullable    = false

  validation {
    condition     = length(var.ssh_public_keys) > 0 && alltrue([for key in var.ssh_public_keys : length(trimspace(key)) > 20])
    error_message = "Provide at least one non-empty SSH public key."
  }
}

variable "ssh_ipv4_cidrs" {
  description = "IPv4 networks allowed to SSH to the host. Use your exact public IP with /32."
  type        = list(string)
  nullable    = false

  validation {
    condition     = length(var.ssh_ipv4_cidrs) > 0 && alltrue([for cidr in var.ssh_ipv4_cidrs : can(cidrnetmask(cidr))])
    error_message = "Provide at least one valid IPv4 CIDR for SSH access."
  }
}

variable "ssh_ipv6_cidrs" {
  description = "Optional IPv6 networks allowed to SSH to the host."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for cidr in var.ssh_ipv6_cidrs : can(cidrhost(cidr, 0)) && strcontains(cidr, ":")])
    error_message = "Every ssh_ipv6_cidrs entry must be a valid IPv6 CIDR."
  }
}

variable "object_storage_region" {
  description = "Linode Object Storage region. This can differ from the Compute region name."
  type        = string
  default     = "us-east-1"
}

variable "object_storage_bucket" {
  description = "Globally unique Linode Object Storage bucket label for encrypted Boveda data and audit archives."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$", var.object_storage_bucket))
    error_message = "object_storage_bucket must be 3-63 lowercase letters, digits, or hyphens and cannot start or end with a hyphen."
  }
}

variable "dns_zone_id" {
  description = "Optional Linode DNS zone ID. When set with dns_record_name, this module creates A and AAAA records."
  type        = number
  default     = null
  nullable    = true
}

variable "dns_record_name" {
  description = "Record name inside dns_zone_id, such as boveda. Use an empty string for the zone apex."
  type        = string
  default     = null
  nullable    = true
}

variable "boveda_version" {
  description = "Pinned Boveda release version, without the leading v."
  type        = string
  default     = "0.1.0"

  validation {
    condition     = can(regex("^[0-9]+\\.[0-9]+\\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$", var.boveda_version))
    error_message = "boveda_version must be a semantic version without a leading v."
  }
}

variable "enable_observe" {
  description = "Enable Boveda's native Observe exporter and install Observe Scout for host telemetry."
  type        = bool
  default     = false
}

variable "observe_endpoint" {
  description = "Observe ingestion endpoint. Required when enable_observe is true."
  type        = string
  default     = ""
}

variable "observe_project_id" {
  description = "Observe project ID used by both Boveda and Scout. Required when enable_observe is true."
  type        = string
  default     = ""
}

variable "observe_environment" {
  description = "Environment attribute attached to Boveda and host telemetry."
  type        = string
  default     = "production"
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
