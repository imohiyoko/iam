// Package admin は、iam の管理 API（api/admin.yaml）を Go から呼ぶ SDK（ADR 0170）。
//
// 設定をコードで管理する道具（Terraform・OpenTofu のプロバイダなど）の土台になるように、連携先・ロール・Group などの
// 設定を、どれも同じ形（Resource と Setting）で作成・取得・変更・削除・一覧・比較できる。
//
//	c, err := admin.New(admin.Config{
//		BaseURL: "https://iam-admin.example.com",
//		Auth:    admin.ClientCredentials(os.Getenv("IAM_CLIENT_ID"), os.Getenv("IAM_CLIENT_SECRET")),
//	})
//	role, outcome, err := c.Roles().Ensure(ctx,
//		func(r admin.Role) bool { return r.Name == "docs-reader" },
//		admin.RoleInput{Name: "docs-reader", Permissions: []string{"docs.doc:read"}})
//
// 要求と応答の型は api/admin.yaml から生成する。Resource と Setting に無い操作は、[API.Do] で直接呼ぶ。
package admin
