terraform {
  required_version = ">= 1.9.0"

  required_providers {
    linode = {
      source  = "linode/linode"
      version = "~> 4.10"
    }
  }
}

provider "linode" {
  # The provider reads LINODE_TOKEN. Temporary Object Storage credentials are
  # used only to enable bucket versioning and are never exposed as outputs.
  obj_use_temp_keys = true
}
