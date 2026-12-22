# terraform-provider-seponio

Declarative OpenTofu and Terraform provider for **Seponio** SaaS and self-hosted tenants: tenant settings (zero-knowledge `age` escrow recipients, Excubio alert webhook URL, single-admin governance mode), layered backup policies (`tenant` / `group` / `host`), Vault MCP Cedar 4.14 policies, and scoped automation API tokens.

Source address: `registry.opentofu.org/convexio/seponio` (`convexio/seponio`).

## Configuration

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
  # Defaults to $SEPONIO_ENDPOINT, $SEPONIO_TOKEN, $SEPONIO_TENANT, $SEPONIO_APPROVER_TOKEN
  endpoint = "https://app.seponio.com"
  token    = var.seponio_token
}
```

## Resources

| Resource | Seponio API | Import ID |
| --- | --- | --- |
| `seponio_tenant_settings` | `GET /api/v1/tenant`, `PUT /api/v1/tenant/settings` | `<tenant_slug>` or `<tenant_id>` |
| `seponio_backup_policy` | `GET /api/v1/policies`, `POST /api/v1/policy-changes`, `POST .../approve`, `DELETE /api/v1/policies/{scope_kind}/{scope_key}` | `<scope_kind>/<scope_key>` (e.g. `group/workstations`) |
| `seponio_vault_mcp_policy` | `GET /api/v1/vault/policies`, `POST /api/v1/vault/policy-changes`, `POST .../approve` | `<tenant_slug>` or `<tenant_id>` |
| `seponio_api_token` | `GET/POST /api/v1/api-tokens`, `DELETE /api/v1/api-tokens/{id}` | `<token_id>` |

## Data Sources

- `seponio_tenant` — current tenant metadata (`id`, `slug`, `display_name`, `external_id`, `age_recipients`, `single_admin_mode`).
- `seponio_agents` — enrolled endpoint agents in the tenant.

## Four-Eyes Policy Governance

Seponio enforces Cedar 4.14 + PostgreSQL four-eyes separation on protection-weakening backup policy updates and Vault MCP policy updates whenever `single_admin_mode = false`:

- When `requires_four_eyes == false` (initial creation, strictly strengthening policy updates, or `single_admin_mode = true`), the provider proposes the change set and immediately approves it.
- When `requires_four_eyes == true`, the provider approves the change set with `approver_token` (a distinct second admin principal's token) if configured; otherwise it reuses any matching pending change set and returns an actionable error containing the `change_set_id` for a second admin to approve in `app.seponio.com` before re-running `tofu apply`.

## Build & Mirror

`mise run terraform-provider` (wrapping `packaging/build-terraform-provider`) builds reproducible static binaries for `linux_amd64`, `linux_arm64`, and `darwin_arm64` into `dist/terraform-provider/` with registry zips, `SHA256SUMS`, manifest, and a local `mirror/`.

## Testing

```bash
go test -race ./...
TF_ACC=1 TF_ACC_TERRAFORM_PATH=$(command -v tofu) go test -race -v ./...
```
