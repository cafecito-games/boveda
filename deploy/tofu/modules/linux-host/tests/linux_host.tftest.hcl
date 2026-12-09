run "observe_disabled" {
  command = plan

  variables {
    public_hostname         = "boveda.example.com"
    boveda_version          = "0.1.0"
    object_storage_endpoint = "https://s3.example.com"
    object_storage_region   = "region-1"
    object_storage_bucket   = "example-boveda"
  }

  assert {
    condition     = strcontains(output.cloud_init, "admin_listen: \"127.0.0.1:8444\"")
    error_message = "The Admin Listener must remain bound to loopback."
  }

  assert {
    condition     = !strcontains(output.cloud_init, "install-observe-scout-release")
    error_message = "Scout installation must be absent when Observe is disabled."
  }

  assert {
    condition     = !strcontains(output.cloud_init, "BOVEDA_S3_SECRET_KEY=")
    error_message = "Rendered cloud-init must never contain an Object Storage credential value."
  }

  assert {
    condition     = strcontains(output.cloud_init, "asset=\"boveda_$${version}_linux_$${arch}.tar.gz\"")
    error_message = "The Boveda release asset must preserve shell version and architecture expansion."
  }
}

run "observe_enabled" {
  command = plan

  variables {
    public_hostname         = "boveda.example.com"
    boveda_version          = "0.1.0"
    object_storage_endpoint = "https://s3.example.com/"
    object_storage_region   = "region-1"
    object_storage_bucket   = "example-boveda"
    enable_observe          = true
    observe_endpoint        = "https://observe.example.com/"
    observe_project_id      = "boveda"
  }

  assert {
    condition     = strcontains(output.cloud_init, "install-observe-scout-release")
    error_message = "The Observe-enabled bootstrap must install Scout."
  }

  assert {
    condition     = strcontains(output.cloud_init, "endpoint: \"https://observe.example.com\"")
    error_message = "Observe endpoint normalization must remove a trailing slash."
  }

  assert {
    condition     = strcontains(output.cloud_init, "asset=\"observe-scout_$${version}_linux_$${arch}.deb\"")
    error_message = "The Observe Scout asset must preserve shell version and architecture expansion."
  }
}

run "observe_requires_endpoint_and_project" {
  command = plan

  variables {
    public_hostname         = "boveda.example.com"
    boveda_version          = "0.1.0"
    object_storage_endpoint = "https://s3.example.com"
    object_storage_region   = "region-1"
    object_storage_bucket   = "example-boveda"
    enable_observe          = true
  }

  expect_failures = [check.observe_inputs]
}
