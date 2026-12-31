// Command terraform-provider-iam は、iam の設定をコードで管理するための Terraform・OpenTofu のプロバイダ（ADR 0171）。
// 管理 API との違いの吸収と比較は sdk/admin が受け持ち、ここは Terraform の約束に合わせる。
package main

import (
	"context"
	"log"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
)

// version はビルド時に -ldflags "-X main.version=…" で埋め込む。
var version = "dev"

func main() {
	if err := providerserver.Serve(context.Background(), newProvider, providerserver.ServeOpts{Address: "registry.terraform.io/imohiyoko/iam"}); err != nil {
		log.Fatal(err)
	}
}
