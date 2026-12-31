package main

import (
	"cmp"
	"context"
	"errors"
	"os"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/imohiyoko/iam/sdk/admin"
)

type iamProvider struct{}

func newProvider() provider.Provider { return iamProvider{} }

type providerConfig struct {
	BaseURL           types.String `tfsdk:"base_url"`
	APIKey            types.String `tfsdk:"api_key"`
	ClientID          types.String `tfsdk:"client_id"`
	ClientSecret      types.String `tfsdk:"client_secret"`
	SubjectTokenFile  types.String `tfsdk:"subject_token_file"`
	AllowInsecureHTTP types.Bool   `tfsdk:"allow_insecure_http"`
}

func (iamProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName, resp.Version = "iam", version
}

func (iamProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "iam の設定を管理する。認証は `api_key`、`client_id` と `client_secret`、`subject_token_file` のどれか 1 つ。",
		Attributes: map[string]schema.Attribute{
			"base_url": schema.StringAttribute{Optional: true, MarkdownDescription: "管理 API の URL（`/v1` は付けない）。環境変数 `IAM_ADMIN_URL` でもよい。"},
			"api_key":  schema.StringAttribute{Optional: true, Sensitive: true, MarkdownDescription: "サービスアカウントの API キー。環境変数 `IAM_API_KEY` でもよい。"},
			"client_id": schema.StringAttribute{Optional: true,
				MarkdownDescription: "サービスアカウントの ID。`subject_token_file` では、結び付けが 1 つに決まるなら省ける。環境変数 `IAM_CLIENT_ID` でもよい。"},
			"client_secret": schema.StringAttribute{Optional: true, Sensitive: true, MarkdownDescription: "サービスアカウントの client_secret。環境変数 `IAM_CLIENT_SECRET` でもよい。"},
			"subject_token_file": schema.StringAttribute{Optional: true,
				MarkdownDescription: "CI などの基盤が出した JWT のファイル。長く残る鍵を置かずに済む（ADR 0116）。トークンを取り直すたびに読む。環境変数 `IAM_SUBJECT_TOKEN_FILE` でもよい。"},
			"allow_insecure_http": schema.BoolAttribute{Optional: true, MarkdownDescription: "自分のマシン以外への http を許す。経路をほかの方法で守っているときだけ使う。"},
		},
	}
}

func (iamProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var c providerConfig
	resp.Diagnostics.Append(req.Config.Get(ctx, &c)...)
	if resp.Diagnostics.HasError() {
		return
	}
	for _, v := range []types.String{c.BaseURL, c.APIKey, c.ClientID, c.ClientSecret, c.SubjectTokenFile} {
		if v.IsUnknown() {
			return // 接続先がまだ決まらない。作る計画は立てられ、読むものがあれば api が断る
		}
	}
	if c.AllowInsecureHTTP.IsUnknown() {
		return
	}
	// 認証の方法は、書いてあればそれだけを使い、無ければ環境変数から選ぶ。混ぜると、どの権限で動いたかが分からなくなる。
	key, secret, file := c.APIKey.ValueString(), c.ClientSecret.ValueString(), c.SubjectTokenFile.ValueString()
	if key == "" && secret == "" && file == "" {
		key, secret, file = os.Getenv("IAM_API_KEY"), os.Getenv("IAM_CLIENT_SECRET"), os.Getenv("IAM_SUBJECT_TOKEN_FILE")
	}
	auth, err := chooseAuth(key, cmp.Or(c.ClientID.ValueString(), os.Getenv("IAM_CLIENT_ID")), secret, file)
	if err != nil {
		resp.Diagnostics.AddError("iam の認証が正しくありません", err.Error())
		return
	}
	api, err := admin.New(admin.Config{BaseURL: cmp.Or(c.BaseURL.ValueString(), os.Getenv("IAM_ADMIN_URL")), Auth: auth,
		UserAgent: "terraform-provider-iam/" + version, AllowInsecureHTTP: c.AllowInsecureHTTP.ValueBool()})
	if err != nil {
		resp.Diagnostics.AddError("iam の接続先が正しくありません", err.Error()+"（base_url か環境変数 IAM_ADMIN_URL）")
		return
	}
	resp.ResourceData = api
}

func chooseAuth(key, clientID, secret, file string) (admin.Auth, error) {
	n := 0
	for _, s := range []string{key, secret, file} {
		if s != "" {
			n++
		}
	}
	switch {
	case n != 1:
		return nil, errors.New("api_key、client_id と client_secret、subject_token_file のどれか 1 つを指定してください（環境変数は IAM_API_KEY、IAM_CLIENT_ID と IAM_CLIENT_SECRET、IAM_SUBJECT_TOKEN_FILE）")
	case key != "":
		return admin.APIKey(key), nil
	case secret != "":
		if clientID == "" {
			return nil, errors.New("client_secret には client_id（環境変数 IAM_CLIENT_ID）も要ります")
		}
		return admin.ClientCredentials(clientID, secret), nil
	}
	return admin.WorkloadIdentity(clientID, func(context.Context) (string, error) {
		b, err := os.ReadFile(file) // #nosec G304 G703 -- 使う人が指定したファイル
		return strings.TrimSpace(string(b)), err
	}), nil
}

func (iamProvider) DataSources(context.Context) []func() datasource.DataSource { return nil }

func (iamProvider) Resources(context.Context) []func() resource.Resource {
	var out []func() resource.Resource
	for _, k := range kinds() {
		out = append(out, func() resource.Resource { return &iamResource{kind: k} })
	}
	return out
}
