package main

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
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
