# iam の設定をコードで持つときの始め方。infra-iam のようなリポジトリの最初の形。
terraform {
  required_providers {
    iam = { source = "imohiyoko/iam" }
  }
}

# 接続先と認証は環境変数で渡す（IAM_ADMIN_URL と、IAM_SUBJECT_TOKEN_FILE か IAM_API_KEY）。
provider "iam" {}

variable "audience" {
  description = "GitHub Actions の JWT の宛先。iam の公開 URL にする"
  type        = string
}

variable "repository" {
  description = "この構成を動かす GitHub のリポジトリ（owner/name）"
  type        = string
}

variable "environment" {
  description = "apply を動かす GitHub の Environment。main からしか使えないようにしておく"
  type        = string
  default     = "live"
}

# この構成自身が iam を変えるためのサービスアカウント。鍵は作らず、GitHub Actions の JWT で入る（ADR 0116）。
resource "iam_service_account" "infra" {
  name = "infra-iam"

  lifecycle { prevent_destroy = true }
}

resource "iam_role_binding" "infra" {
  role           = "realm:owner"
  principal_type = "service_account"
  principal_id   = iam_service_account.infra.id

  lifecycle { prevent_destroy = true }
}

resource "iam_workload_identity_provider" "github" {
  name      = "GitHub Actions"
  issuer    = "https://token.actions.githubusercontent.com"
  audiences = [var.audience]

  lifecycle { prevent_destroy = true }
}

resource "iam_workload_identity_binding" "infra" {
  provider_id        = iam_workload_identity_provider.github.id
  service_account_id = iam_service_account.infra.id
  conditions = [
    { claim = "/repository", equals = var.repository },
    { claim = "/environment", equals = var.environment },
  ]

  lifecycle { prevent_destroy = true }
}
