---
page_title: "Provider: Seponio"
description: |-
  Declarative OpenTofu and Terraform provider for Seponio backup and guarded data-vault tenants.
---

# Seponio Provider

Use the `seponio` provider to manage Seponio tenant settings (zero-knowledge `age` escrow recipients, Excubio alert webhook URL, single-admin governance mode), layered backup policies (`tenant`, `group`, `host`), Vault MCP Cedar 4.14 policies, and scoped automation API tokens declaratively.

See [examples/tenant](../examples/tenant/main.tf) for an end-to-end tenant configuration.

## Boundary

This provider manages tenant-level configuration, backup and Vault MCP policies, and scoped API tokens. Individual endpoint backup runs, snapshot restore operations, agent enrollment lifecycles, and immutable audit events remain operational and are not managed as OpenTofu resources.

## Example Usage

```hcl
terraform {
  required_version = ">= 1.12.0"

  required_providers {
    seponio = {
      source = "convexio/seponio"
    }
  }
}

provider "seponio" {
  endpoint = "https://app.seponio.com"
  token    = var.seponio_token
}
```

## Schema

### Optional

- `endpoint` (String) Seponio control-plane URL (e.g. `https://app.seponio.com`); default `SEPONIO_ENDPOINT`.
- `token` (String, Sensitive) Seponio control-plane API token (`spapi_...`); default `SEPONIO_TOKEN`.
- `tenant` (String) Optional tenant slug, UUID, or Billing `external_id` sent as `X-Seponio-Tenant`; default `SEPONIO_TENANT`.
- `approver_token` (String, Sensitive) Optional second-admin API token used to approve four-eyes policy change sets; default `SEPONIO_APPROVER_TOKEN`.
- `ca_cert_file` (String) Optional path to a PEM CA certificate bundle appended to system roots for self-hosted deployments; default `SEPONIO_CA_CERT`.
