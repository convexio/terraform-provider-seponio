variable "seponio_token" {
  type      = string
  sensitive = true
}

provider "seponio" {
  endpoint = "https://app.seponio.com"
  token    = var.seponio_token
}

resource "seponio_tenant_settings" "this" {
  single_admin_mode = true
  age_recipients    = []
}

resource "seponio_backup_policy" "workstations" {
  scope_kind              = "group"
  scope_key               = "workstations"
  paths                   = ["/Users"]
  excludes                = ["**/.lima", "**/.colima"]
  interval_seconds        = 3600
  stale_after_secs        = 604800
  keep_daily              = 14
  keep_weekly             = 8
  keep_monthly            = 6
  keep_yearly             = 2
  apfs_snapshot           = true
  skip_on_battery         = true
  skip_on_metered_network = true

  depends_on = [seponio_tenant_settings.this]
}
