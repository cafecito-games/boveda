# Boveda API Contract

This directory holds the language-neutral HTTP API contract for Boveda:

- `workload.openapi.yaml` — OpenAPI specification for the Workload API (`/v1/*` on `:8443`).
- `admin.openapi.yaml` — OpenAPI specification for the Admin API (`/v1/admin/*` on `:8444`).
- `testdata/fixtures/` — Shared JSON fixtures used by the server and client SDKs.

`api/` intentionally lives outside every language module so Go, Swift, and future
clients consume a single source of truth without cross-module source imports.
