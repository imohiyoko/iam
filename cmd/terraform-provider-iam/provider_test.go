package main

import (
	"context"
	"maps"
	"path/filepath"
	"slices"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/imohiyoko/iam/sdk/admin"
)

// Terraform の決まり（予約された名前、入れ子の Computed など）に合う schema か。
func TestSchemas(t *testing.T) {
	ctx := context.Background()
	p := newProvider()
	var ps provider.SchemaResponse
	p.Schema(ctx, provider.SchemaRequest{}, &ps)
	if d := ps.Schema.ValidateImplementation(ctx); d.HasError() {
		t.Error(d)
	}
	for _, f := range p.Resources(ctx) {
		r := f()
		var m resource.MetadataResponse
		r.Metadata(ctx, resource.MetadataRequest{ProviderTypeName: "iam"}, &m)
		var s resource.SchemaResponse
		r.Schema(ctx, resource.SchemaRequest{}, &s)
		if d := s.Schema.ValidateImplementation(ctx); d.HasError() {
			t.Errorf("%s: %v", m.TypeName, d)
		}
	}
}

func TestChooseAuth(t *testing.T) {
	file := filepath.Join(t.TempDir(), "token")
	for _, c := range []struct {
		key, id, secret, file string
		ok                    bool
	}{
		{key: "k", ok: true}, {id: "sva_1", secret: "s", ok: true}, {file: file, ok: true}, {id: "sva_1", file: file, ok: true},
		{}, {id: "sva_1"}, {secret: "s"}, {key: "k", id: "sva_1", secret: "s"}, {key: "k", file: file},
	} {
		if _, err := chooseAuth(c.key, c.id, c.secret, c.file); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

// 値は、Terraform と JSON のあいだを行き来しても変わらない。
func TestRoundTrip(t *testing.T) {
	x := &typ{kind: 'o', fields: []field{{name: "n", typ: &typ{kind: 'i'}}, {name: "j", typ: &typ{kind: 'j'}}, {name: "none", typ: &typ{kind: 's'}},
		{name: "l", typ: &typ{kind: 'l', elem: &typ{kind: 's'}}}, {name: "m", typ: &typ{kind: 'm', elem: &typ{kind: 'b'}}}}}
	var in map[string]any
	if err := decode([]byte(`{"n":9007199254740993,"j":{"a":[1,{"b":null}]},"l":[],"m":{"x":false}}`), &in); err != nil {
		t.Fatal(err)
	}
	v, err := x.fromJSON(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := x.toJSON(v)
	if err != nil || !same(in, out) {
		t.Fatalf("%v %v", out, err)
	}
	l := tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{tftypes.NewValue(tftypes.String, nil)})
	if _, err := (&typ{kind: 'l', elem: &typ{kind: 's'}}).toJSON(l); err == nil {
		t.Error("配列の中の null を通した")
	}
}

// まだ決まらない値：作り直しの要る項目なら作り直しと見せ、作るときだけの項目では会社を作り直さない。
func TestUnknownInput(t *testing.T) {
	text := func(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }
	for _, k := range kinds() {
		r := &iamResource{kind: k}
		var d diag.Diagnostics
		switch k.name {
		case "org":
			prior := values{"id": text("org_1"), "name": text("Acme"), "owner_id": text("usr_1")}
			cfg := values{"name": text("Acme"), "owner_id": unknown()}
			if plan, replace := r.planUpdate(cfg, prior, r.inputs(cfg, &d), &d); d.HasError() || len(replace) != 0 || str(plan["id"]) != "org_1" {
				t.Errorf("org: %v %v %v", plan, replace, d)
			}
		case "org_domain":
			prior := values{"id": text("dom_1"), "org_id": text("org_1"), "domain": text("a.example"), "status": text("verified")}
			cfg := values{"org_id": unknown(), "domain": text("A.example")}
			plan, replace := r.planUpdate(cfg, prior, r.inputs(cfg, &d), &d)
			if d.HasError() || len(replace) != 1 || replace[0] != "org_id" || plan["id"].IsKnown() || plan["status"].IsKnown() {
				t.Errorf("org_domain: %v %v %v", plan, replace, d)
			}
		}
	}
}

// planned は、state が prior のときに cfg を計画し、そのまま反映した state を返す。iam には書かない場合だけを通す。
func planned(t *testing.T, name string, prior, cfg, resolved values) (plan, state values, d diag.Diagnostics) {
	t.Helper()
	ctx := context.Background()
	i := slices.IndexFunc(kinds(), func(k kind) bool { return k.name == name })
	r := &iamResource{kind: kinds()[i], api: &admin.API{}}
	var s resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &s)
	typ := s.Schema.Type().TerraformType(ctx).(tftypes.Object)
	full := func(m values) tftypes.Value {
		out := values{}
		for n, at := range typ.AttributeTypes {
			out[n] = tftypes.NewValue(at, nil)
		}
		maps.Copy(out, m)
		return tftypes.NewValue(typ, out)
	}
	mp := resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: s.Schema, Raw: full(cfg)}}
	r.ModifyPlan(ctx, resource.ModifyPlanRequest{Config: tfsdk.Config{Schema: s.Schema, Raw: full(cfg)},
		Plan: mp.Plan, State: tfsdk.State{Schema: s.Schema, Raw: full(prior)}}, &mp)
	plan, err := object(mp.Plan.Raw)
	if err != nil {
		t.Fatal(err)
	}
	if mp.Diagnostics.HasError() || resolved == nil {
		return plan, nil, mp.Diagnostics
	}
	done := maps.Clone(plan)
	maps.Copy(done, resolved)
	up := resource.UpdateResponse{State: tfsdk.State{Schema: s.Schema}}
	r.Update(ctx, resource.UpdateRequest{Plan: tfsdk.Plan{Schema: s.Schema, Raw: full(done)},
		State: tfsdk.State{Schema: s.Schema, Raw: full(prior)}}, &up)
	if up.Diagnostics.HasError() {
		t.Fatal(up.Diagnostics)
	}
	state, err = object(up.State.Raw)
	if err != nil {
		t.Fatal(err)
	}
	return plan, state, up.Diagnostics
}

func TestUpdateEdges(t *testing.T) {
	text := func(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }
	flag := func(b bool) tftypes.Value { return tftypes.NewValue(tftypes.Bool, b) }
	list := func(s ...string) tftypes.Value {
		l := []tftypes.Value{}
		for _, x := range s {
			l = append(l, text(x))
		}
		return tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, l)
	}
	with := func(m values, more values) values {
		m = maps.Clone(m)
		maps.Copy(m, more)
		return m
	}
	client := values{"name": text("Shop"), "redirect_uris": list("https://shop.example/cb")}

	// 決まってみたら同じ値だったとき、iam が二度と返さない秘密を state から消さない。
	method := values{"token_endpoint_auth_method": text("client_secret")}
	prior := with(client, with(method, values{"id": text("cli_1"), "client_secret": text("s3cret")}))
	plan, state, _ := planned(t, "client", prior, with(client, values{"token_endpoint_auth_method": unknown()}), method)
	if plan["client_secret"].IsKnown() || str(state["client_secret"]) != "s3cret" {
		t.Errorf("秘密: %v %v", plan["client_secret"], state["client_secret"])
	}

	// 今は効かない値も、効くようになる変更と一緒ならコードの値にする。
	prior = with(client, values{"id": text("cli_1"), "frontchannel_logout_session_required": flag(true)})
	uri := with(client, values{"frontchannel_logout_uri": text("https://shop.example/out")})
	if plan, _, _ = planned(t, "client", prior, uri, nil); !plan["frontchannel_logout_session_required"].IsNull() {
		t.Errorf("省いた項目: %v", plan["frontchannel_logout_session_required"])
	}
	plan, _, _ = planned(t, "client", prior, with(uri, values{"frontchannel_logout_session_required": flag(false)}), nil)
	if !plan["frontchannel_logout_session_required"].Equal(flag(false)) {
		t.Errorf("書いた項目: %v", plan["frontchannel_logout_session_required"])
	}

	// realm は消せないので、作り直しにしない。
	prior = values{"id": text("rlm_1"), "slug": text("acme"), "hosts": list("acme.example.com"), "issuer": text("https://acme.example.com")}
	if _, _, d := planned(t, "realm", prior, values{"slug": text("acme2"), "hosts": list("acme.example.com")}, nil); !d.HasError() {
		t.Error("realm の作り直しを通した")
	}

	if _, err := (&typ{kind: 'j'}).toJSON(text(`{"auth_within":300}{"attested":true}`)); err == nil {
		t.Error("JSON の後ろの余分な文字を通した")
	}
}
