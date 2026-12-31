package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/imohiyoko/iam/sdk/admin"
)

// iamResource は kind を Terraform のリソースにする。
//
// state の入力の項目には、コードに書いたとおりの値を入れる（省いた項目は null）。iam の応答で上書きするのは、SDK の比較で
// 違うと分かった項目だけ。既定の値や書き方の違いが、毎回の差分にならないようにするため。
type iamResource struct {
	kind kind
	api  *admin.API
}

var (
	_ resource.ResourceWithConfigure   = (*iamResource)(nil)
	_ resource.ResourceWithModifyPlan  = (*iamResource)(nil)
	_ resource.ResourceWithImportState = (*iamResource)(nil)
)

type values = map[string]tftypes.Value

func (r *iamResource) Metadata(_ context.Context, _ resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = "iam_" + r.kind.name
}

func (r *iamResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	merged := func(name string) bool { return slices.Contains(r.kind.merged, name) }
	fixed := "変えると作り直す。"
	if r.kind.keeps != "" {
		fixed = "後から変えられない。"
	}
	attrs := map[string]schema.Attribute{"id": schema.StringAttribute{Computed: true, MarkdownDescription: "ID。"}}
	for _, p := range r.kind.parents {
		attrs[p.name] = schema.StringAttribute{Required: true, MarkdownDescription: p.doc + fixed}
	}
	for _, f := range r.kind.in.fields {
		// 省ける項目を Computed にもするのは、取り込んだ値がコードで省いた既定の値と同じとき、差分にせず残すため。
		m := mode{required: f.required, optional: !f.required, computed: !f.required, sensitive: slices.Contains(r.kind.secrets, f.name)}
		d := describe(f)
		if r.kind.ops.replaces(f.name) && !slices.Contains(r.kind.createOnly, f.name) {
			d = sentence(d) + fixed
		}
		attrs[f.name] = f.typ.attribute(m, d, merged, f.name)
	}
	for _, o := range r.kind.outs {
		attrs[o.name] = schema.StringAttribute{Computed: true, Sensitive: o.sensitive, MarkdownDescription: o.doc}
	}
	resp.Schema = schema.Schema{MarkdownDescription: r.kind.doc, Attributes: attrs}
}

func (r *iamResource) Configure(_ context.Context, req resource.ConfigureRequest, _ *resource.ConfigureResponse) {
	r.api, _ = req.ProviderData.(*admin.API)
}

// client は接続先を返す。まだ決まっていなければ nil で、diags にエラーを足す。
func (r *iamResource) client(diags *diag.Diagnostics) *admin.API {
	if r.api == nil {
		diags.AddError("iam の接続先が決まっていません", "provider の設定に、apply するまで決まらない値があります。iam を動かす構成と、iam の設定の構成は分けてください。")
	}
	return r.api
}

// fail はエラーを足す。
func (r *iamResource) fail(diags *diag.Diagnostics, what string, err error) {
	detail := err.Error()
	if admin.HasCode(err, "member_exists") {
		detail += "\n\n既に入っています。import で取り込んでください。"
	}
	diags.AddError(r.kind.title+"を"+what, detail)
}

func object(v tftypes.Value) (values, error) {
	var m values
	if v.IsNull() {
		return nil, nil
	}
	return m, v.As(&m)
}

func str(v tftypes.Value) string {
	var s string
	if v.IsKnown() && !v.IsNull() {
		_ = v.As(&s)
	}
	return s
}

func (r *iamResource) parentsOf(m values) map[string]string {
	p := map[string]string{}
	for _, x := range r.kind.parents {
		p[x.name] = str(m[x.name])
	}
	return p
}

// inputs は m の入力の項目を JSON にする。まだ決まらない（unknown を含む）項目は省く。
func (r *iamResource) inputs(m values, diags *diag.Diagnostics) map[string]any {
	out := map[string]any{}
	for _, f := range r.kind.in.fields {
		if !m[f.name].IsFullyKnown() {
			continue
		}
		v, err := f.typ.toJSON(m[f.name])
		if err != nil {
			diags.AddAttributeError(path.Root(f.name), "値が正しくありません", err.Error())
		} else if v != nil {
			out[f.name] = v
		}
	}
	return out
}

func (r *iamResource) isImported(m values) bool {
	return !slices.ContainsFunc(r.kind.in.fields, func(f field) bool { return !m[f.name].IsNull() })
}

func (r *iamResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	d := &resp.Diagnostics
	if req.Plan.Raw.IsNull() {
		if r.kind.keeps != "" {
			d.AddWarning(r.kind.title+"は iam に残ります", r.kind.keeps+"ので、state から外すだけにします。")
		}
		return
	}
	cfg, err := object(req.Config.Raw)
	if err != nil {
		d.AddError("設定を読めません", err.Error())
		return
	}
	prior, err := object(req.State.Raw)
	if err != nil {
		d.AddError("state を読めません", err.Error())
		return
	}
	want := r.inputs(cfg, d)
	if d.HasError() {
		return
	}
	var plan values
	if prior == nil {
		plan = r.planCreate(cfg)
		r.warnOverwrite(ctx, cfg, d)
	} else {
		var replace []string
		plan, replace = r.planUpdate(cfg, prior, want, d)
		if len(replace) > 0 && r.kind.keeps != "" {
			d.AddAttributeError(path.Root(replace[0]), r.kind.title+"は作り直せません",
				r.kind.keeps+"ので、前のものが iam に残ります。新しく作るなら、別のリソースとして足してください。")
			return
		}
		for _, name := range replace {
			resp.RequiresReplace.Append(path.Root(name))
		}
	}
	if !d.HasError() {
		resp.Plan.Raw = tftypes.NewValue(req.Plan.Raw.Type(), plan)
	}
}

func unknown() tftypes.Value { return tftypes.NewValue(tftypes.String, tftypes.UnknownValue) }

func (r *iamResource) planCreate(cfg values) values {
	plan := maps.Clone(cfg)
	plan["id"] = unknown()
	for _, o := range r.kind.outs {
		plan[o.name] = unknown()
	}
	return plan
}

// warnOverwrite は、いつもある設定を初めて書くとき、画面などで決めた内容を上書きすることを知らせる。
func (r *iamResource) warnOverwrite(ctx context.Context, cfg values, d *diag.Diagnostics) {
	if !r.kind.setting || r.api == nil {
		return
	}
	p := r.parentsOf(cfg)
	for _, v := range p {
		if v == "" {
			return
		}
	}
	have, err := r.kind.ops.read(ctx, r.api, p, "")
	if err != nil {
		return // まだ設定していない。ほかのエラーなら apply で分かる
	}
	l, err := r.kind.ops.compare(nil, have.in)
	if err == nil && (len(l) > 0 || r.kind.absent) {
		d.AddWarning(r.kind.title+"は、もう決めてあります", "apply すると、今の内容をこのコードで置き換えます。今の内容から始めるなら、先に import してください。")
	}
}

// planUpdate は、今の state から変わる項目だけを変えた計画と、作り直しが要る項目を返す。
func (r *iamResource) planUpdate(cfg, prior values, want map[string]any, d *diag.Diagnostics) (values, []string) {
	have := r.inputs(prior, d)
	if d.HasError() {
		return nil, nil
	}
	l, err := r.kind.ops.compare(want, have)
	if err != nil {
		d.AddError("比べられません", err.Error())
		return nil, nil
	}
	// 今は効かないので違いにならない値も、ほかの項目を変えると効くことがある。そのときはコードの値にする。
	next := maps.Clone(prior)
	for _, f := range r.kind.in.fields {
		if c := cfg[f.name]; !c.IsFullyKnown() || r.kind.ops.writeOnly(f.name) {
			next[f.name] = c
		} else {
			next[f.name] = merge(f.typ, f.name, c, prior[f.name], l, r.kind.merged)
		}
	}
	more, err := r.kind.ops.compare(want, r.inputs(next, d))
	if err != nil {
		d.AddError("比べられません", err.Error())
		return nil, nil
	}
	l = append(l, more...)

	plan := maps.Clone(prior)
	var replace, changed []string
	for _, p := range r.kind.parents {
		plan[p.name] = cfg[p.name]
		if !cfg[p.name].Equal(prior[p.name]) {
			replace = append(replace, p.name)
		}
	}
	for _, f := range r.kind.in.fields {
		c, was := cfg[f.name], prior[f.name]
		fixed := r.kind.ops.replaces(f.name) && !slices.Contains(r.kind.createOnly, f.name)
		switch {
		case !c.IsFullyKnown():
			plan[f.name] = c
		case r.kind.ops.writeOnly(f.name):
			// iam が返さないので、前にコードに書いた値と比べる。取り込んだ直後は比べる値が無く、今のものが正しいとみなす。
			plan[f.name] = c
			fixed = fixed && !was.IsNull()
		default:
			plan[f.name] = merge(f.typ, f.name, c, was, l, r.kind.merged)
			fixed = fixed && differs(l, f.name)
		}
		if plan[f.name].Equal(was) {
			continue
		}
		changed = append(changed, f.name)
		if fixed {
			replace = append(replace, f.name)
		}
	}
	for _, o := range r.kind.outs {
		if len(replace) > 0 || slices.ContainsFunc(o.after, func(f string) bool { return slices.Contains(changed, f) }) {
			plan[o.name] = unknown()
		}
	}
	if len(replace) > 0 {
		plan["id"] = unknown()
	}
	return plan, replace
}

// differs は、項目 name（か、その中）に違いがあるか。
func differs(l []admin.Change, name string) bool {
	return slices.ContainsFunc(l, func(c admin.Change) bool { return c.Field == name || strings.HasPrefix(c.Field, name+".") })
}

// merge は項目 name の計画の値。違いが無ければ、書き方が違っても今の値のままにする（Terraform は、コードに書いた値か今の値なら認める）。
func merge(t *typ, name string, cfg, prior tftypes.Value, l []admin.Change, merged []string) tftypes.Value {
	switch {
	case prior.IsNull():
		return cfg
	case !differs(l, name):
		return prior
	case !slices.Contains(merged, name) || cfg.IsNull():
		return cfg
	}
	c, cerr := object(cfg)
	p, perr := object(prior)
	if cerr != nil || perr != nil {
		return cfg
	}
	out := values{}
	for _, f := range t.fields {
		out[f.name] = merge(f.typ, name+"."+f.name, c[f.name], p[f.name], l, merged)
	}
	return tftypes.NewValue(t.tf(), out)
}

// finish は、計画のうち決まっていなかった項目（ID など）を応答で埋める。
func (r *iamResource) finish(plan values, it item) values {
	out := maps.Clone(plan)
	if !out["id"].IsKnown() {
		out["id"] = tftypes.NewValue(tftypes.String, it.id)
	}
	for _, o := range r.kind.outs {
		if !out[o.name].IsKnown() {
			out[o.name] = outputValue(it, o.name)
		}
	}
	return out
}

func outputValue(it item, name string) tftypes.Value {
	if s, ok := it.out[name].(string); ok && s != "" {
		return tftypes.NewValue(tftypes.String, s)
	}
	return tftypes.NewValue(tftypes.String, nil)
}

func (r *iamResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	d := &resp.Diagnostics
	plan, err := object(req.Plan.Raw)
	if err != nil {
		d.AddError("計画を読めません", err.Error())
		return
	}
	in := r.inputs(plan, d)
	api := r.client(d)
	if d.HasError() {
		return
	}
	it, err := r.kind.ops.create(ctx, api, r.parentsOf(plan), in)
	if err != nil {
		r.fail(d, "作れません", err)
	}
	if it.id != "" {
		resp.State.Raw = tftypes.NewValue(req.Plan.Raw.Type(), r.finish(plan, it))
	}
}

func (r *iamResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	d := &resp.Diagnostics
	plan, err := object(req.Plan.Raw)
	prior, perr := object(req.State.Raw)
	if err := errors.Join(err, perr); err != nil {
		d.AddError("計画を読めません", err.Error())
		return
	}
	in, have := r.inputs(plan, d), r.inputs(prior, d)
	api := r.client(d)
	if d.HasError() {
		return
	}
	l, err := r.kind.ops.compare(in, have)
	if err != nil {
		d.AddError("比べられません", err.Error())
		return
	}
	// 既定の値を書き足しただけ、取り込んだ後に作るときだけの項目を書いただけなら、iam には何も書かない。
	write := len(l) > 0
	for _, f := range r.kind.in.fields {
		write = write || r.kind.ops.writeOnly(f.name) && !r.kind.ops.replaces(f.name) && !plan[f.name].Equal(prior[f.name])
	}
	var it item
	if write {
		if it, err = r.kind.ops.update(ctx, api, r.parentsOf(plan), str(prior["id"]), in); err != nil {
			r.fail(d, "変えられません", err)
			return
		}
	}
	out := r.finish(plan, it)
	for _, o := range r.kind.outs {
		// 計画のときは変わるかもしれなかったが、元の入力は変わらなかった。応答に無い秘密などは前の値を残す。
		if out[o.name].IsNull() && !slices.ContainsFunc(o.after, func(f string) bool {
			return differs(l, f) || r.kind.ops.writeOnly(f) && !plan[f].Equal(prior[f])
		}) {
			out[o.name] = prior[o.name]
		}
	}
	resp.State.Raw = tftypes.NewValue(req.Plan.Raw.Type(), out)
}

func (r *iamResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	d := &resp.Diagnostics
	prior, err := object(req.State.Raw)
	if err != nil {
		d.AddError("state を読めません", err.Error())
		return
	}
	api := r.client(d)
	if d.HasError() {
		return
	}
	it, err := r.kind.ops.read(ctx, api, r.parentsOf(prior), str(prior["id"]))
	if admin.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		r.fail(d, "読めません", err)
		return
	}
	if s, ok := it.out["deletion_scheduled_at"].(string); ok {
		d.AddWarning(r.kind.title+" "+it.id+" は削除が予約されています", s+" に消えます。残すなら予約を取り消し、消すならコードから外して state からも外してください。")
	}
	state, err := r.refresh(prior, it, d)
	if err != nil {
		d.AddError("応答を読めません", err.Error())
	}
	if !d.HasError() {
		resp.State.Raw = tftypes.NewValue(req.State.Raw.Type(), state)
	}
}

// refresh は、state のうち iam と違う項目を、iam の値に直す。取り込んだ直後（入力の項目がすべて空）なら、すべて写す。
func (r *iamResource) refresh(prior values, it item, d *diag.Diagnostics) (values, error) {
	have := map[string]any{}
	if r.isImported(prior) {
		for _, f := range r.kind.in.fields { // iam が返さない項目は、空の値ではなく「分からない」（null）にする
			if v, ok := it.in[f.name]; ok && !r.kind.ops.writeOnly(f.name) {
				have[f.name] = v
			}
		}
	} else {
		have = r.inputs(prior, d)
		l, err := r.kind.ops.compare(have, it.in)
		if err != nil {
			return nil, err
		}
		for _, c := range l {
			if !r.kind.ops.writeOnly(c.Field) {
				copyField(have, it.in, strings.Split(c.Field, "."))
			}
		}
	}
	out := maps.Clone(prior)
	for _, f := range r.kind.in.fields {
		v := have[f.name]
		if v == nil && f.required && f.typ.kind == 'l' {
			v = []any{}
		}
		tv, err := f.typ.fromJSON(v)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.name, err)
		}
		if old, err := f.typ.toJSON(prior[f.name]); err != nil || !same(old, v) { // JSON の文字列の書き方を保つ
			out[f.name] = tv
		}
	}
	for _, o := range r.kind.outs {
		if v := outputValue(it, o.name); !v.IsNull() {
			out[o.name] = v
		}
	}
	return out, nil
}

func same(a, b any) bool {
	x, xerr := json.Marshal(a)
	y, yerr := json.Marshal(b)
	return xerr == nil && yerr == nil && string(x) == string(y)
}

// copyField は、項目 p（入れ子なら上から順の名前）を from から to に写す。from に無ければ消す。
func copyField(to, from map[string]any, p []string) {
	if len(p) > 1 {
		t, ok1 := to[p[0]].(map[string]any)
		f, ok2 := from[p[0]].(map[string]any)
		if ok1 && ok2 {
			copyField(t, f, p[1:])
			return
		}
	}
	if v, ok := from[p[0]]; ok {
		to[p[0]] = v
	} else {
		delete(to, p[0])
	}
}

func (r *iamResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	d := &resp.Diagnostics
	prior, err := object(req.State.Raw)
	if err != nil {
		d.AddError("state を読めません", err.Error())
		return
	}
	api := r.client(d)
	if d.HasError() {
		return
	}
	if err := r.kind.ops.remove(ctx, api, r.parentsOf(prior), str(prior["id"])); err != nil {
		r.fail(d, "消せません", err)
	}
}

// importID は、取り込むときの ID の形。
func (r *iamResource) importID() string {
	var l []string
	for _, p := range r.kind.parents {
		l = append(l, "<"+p.name+">")
	}
	switch {
	case r.kind.name == "group_member":
		l = append(l, "<principal_type>", "<principal_id>")
	case !r.kind.setting:
		l = append(l, "<id>")
	case len(l) == 0:
		return r.kind.name
	}
	return strings.Join(l, "/")
}

func (r *iamResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	d := &resp.Diagnostics
	form := r.importID()
	parts := strings.Split(req.ID, "/")
	if len(parts) != strings.Count(form, "/")+1 || slices.Contains(parts, "") || r.kind.setting && len(r.kind.parents) == 0 && req.ID != form {
		d.AddError("import の ID が正しくありません", fmt.Sprintf("%s の形で指定してください: %q", form, req.ID))
		return
	}
	id := req.ID
	if !r.kind.setting {
		id = strings.Join(parts[len(r.kind.parents):], "/")
	}
	d.Append(resp.State.SetAttribute(ctx, path.Root("id"), id)...)
	for i, p := range r.kind.parents {
		d.Append(resp.State.SetAttribute(ctx, path.Root(p.name), parts[i])...)
	}
}
