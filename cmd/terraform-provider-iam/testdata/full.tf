# すべてのリソースを、既定の値を省いたり、iam と違う書き方をしたりして作る。
terraform {
  required_providers {
    iam = { source = "imohiyoko/iam" }
  }
}

variable "user_id" { type = string }
variable "certificate" { type = string }

resource "iam_client" "shop" {
  name                       = " Shop "
  redirect_uris              = ["https://shop.example.com/b", "https://shop.example.com/a"]
  token_endpoint_auth_method = "client_secret"
}

resource "iam_client" "api" {
  name                                 = "API"
  redirect_uris                        = ["https://api.example.com/cb"]
  token_endpoint_auth_method           = "client_secret"
  id_token_signed_response_alg         = "ES256" # 既定と同じ
  frontchannel_logout_session_required = true    # URI が無いので効かない
}

resource "iam_client_token_exchange" "shop" {
  client_id = iam_client.shop.id
  audiences = [iam_client.api.id]
}

resource "iam_app_access" "nobody" {
  kind   = "client"
  app_id = iam_client.api.id
  orgs   = []
  groups = []
  users  = []
}

resource "iam_app_access" "acme" {
  kind   = "client"
  app_id = iam_client.shop.id
  orgs   = [iam_org.acme.id]
  groups = [iam_group.ops.id]
  users  = [var.user_id]
}

resource "iam_permission_catalog" "wiki" {
  prefix       = "wiki"
  display_name = "Wiki"
  permissions = [
    { name = "wiki.page:write" },
    { name = "wiki.page:read", description = "読む" },
  ]
}

resource "iam_role" "helpdesk" {
  name        = "helpdesk"
  permissions = ["users:read", "groups:manage"]
}

resource "iam_role_binding" "ops" {
  role           = iam_role.helpdesk.id
  principal_type = "group"
  principal_id   = iam_group.ops.id
  condition      = jsonencode({ auth_within = 300, attested = false })
  valid_until    = "2099-01-01T09:00:00+09:00"
}

resource "iam_group" "ops" {
  name = "ops"
}

resource "iam_group_member" "ci" {
  group_id       = iam_group.ops.id
  principal_type = "service_account"
  principal_id   = iam_service_account.ci.id
  valid_until    = "2099-01-01T09:00:00+09:00"
}

resource "iam_org" "acme" {
  name     = "Acme"
  owner_id = var.user_id
}

resource "iam_org_domain" "acme" {
  org_id = iam_org.acme.id
  domain = "Acme.example."
}

resource "iam_org_settings" "acme" {
  org_id               = iam_org.acme.id
  idle_timeout_seconds = 600
  login_policy = {
    require_sso              = false
    ip_allowlist             = ["192.0.2.7/24"]
    membership_email_domains = ["B.example", "a.example"]
  }
  requirements = {
    "app.payment:send" = jsonencode({ any = [{ factors_at_least = 2, attested = false }, { auth_within = 60 }] })
  }
}

resource "iam_attribute" "department" {
  key    = "department"
  type   = "enum"
  values = ["sales", "dev"]
}

resource "iam_service_account" "ci" {
  name = "ci"
}

resource "iam_service_account_credential" "ci" {
  service_account_id = iam_service_account.ci.id
  type               = "client_secret"
  expires_at         = "2099-01-01T09:00:00+09:00"
}

resource "iam_workload_identity_provider" "github" {
  name      = "GitHub"
  issuer    = "https://token.actions.githubusercontent.com"
  audiences = ["https://iam.example"]
}

resource "iam_workload_identity_binding" "github" {
  provider_id        = iam_workload_identity_provider.github.id
  service_account_id = iam_service_account.ci.id
  conditions         = [{ claim = "/repository", equals = "acme/app" }]
}

resource "iam_connection" "google" {
  slug          = "google"
  preset        = "google"
  client_id     = "cid"
  client_secret = "s3cret"
  redirect_uris = ["https://app.example/callback"]
}

resource "iam_event_subscription" "siem" {
  url         = "https://siem.example.com/通知"
  event_types = ["login.", "client."]
}

resource "iam_oauth_resource" "orders" {
  uri              = "https://orders.example.com"
  name             = "Orders"
  scopes           = ["orders:write", "orders:read"]
  service_accounts = [iam_service_account.ci.id]
}

resource "iam_saml_service_provider" "app" {
  entity_id            = "https://sp.example.com"
  name                 = "App"
  acs                  = [{ url = "https://sp.example.com/acs" }, { url = "https://sp.example.com/acs2", index = 1, default = true }]
  signing_certificates = [var.certificate]
  attributes           = [{ source = "email", name = "urn:oid:0.9.2342.19200300.100.1.3" }]
}

resource "iam_wsfed_relying_party" "sharepoint" {
  name       = "SharePoint"
  realm      = "urn:sharepoint:portal"
  reply_urls = ["https://sharepoint.example.com/_trust/"]
}

resource "iam_realm" "acme" {
  slug  = "acme"
  hosts = ["ACME.example.com"]
  settings = {
    timezone    = "Asia/Tokyo"
    quota_count = { invited = true }
  }
}

resource "iam_action_namespace" "payment" {
  name         = "app.payment"
  requirements = { "app.payment:send" = jsonencode({ factors_at_least = 2 }) }
}

resource "iam_risk_type" "fraud" {
  name    = "payment.fraud"
  enabled = true
}

resource "iam_personal_access_token_policy" "this" {
  max_lifetime_seconds = 86400
  allowed_scopes       = ["users:read"]
  require_expiry       = true
}

locals {
  jwk = { kty = "EC", crv = "P-256", x = "x2J5RpYs_qW3dMEn6lLbLYphn3rxof78kgTSQun1GbQ", y = "Ik5sgsH1g9R_lYqxjuSwLOCOZaY-u_gqCWTCGhT3NCc", kid = "k1", use = "sig", alg = "ES256" }
}

resource "iam_client" "batch" {
  name                       = "Batch"
  redirect_uris              = ["https://batch.example.com/cb"]
  token_endpoint_auth_method = "private_key_jwt"
  jwks                       = jsonencode({ keys = [local.jwk] })
}

resource "iam_service_account_credential" "key" {
  service_account_id = iam_service_account.ci.id
  type               = "private_key_jwt"
  alg                = "ES256"
  public_key         = jsonencode(local.jwk)
}

resource "iam_workload_identity_provider" "internal" {
  name      = "Internal"
  issuer    = "https://ci.example.com"
  audiences = ["https://iam.example"]
  jwks      = jsonencode({ keys = [local.jwk] })
}
