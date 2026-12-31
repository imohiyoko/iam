package main

import (
	"bytes"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// typ は項目の型。SDK の型から作り、Terraform の型・値と、管理 API の JSON を行き来させる。
type typ struct {
	kind   byte // s: 文字列、b: 真偽、i: 整数、j: 形の決まらない JSON（文字列で書く）、l: 配列、m: 名前で引く表、o: オブジェクト
	elem   *typ
	fields []field
}

type field struct {
	name     string
	typ      *typ
	required bool
	doc      string // 説明を引くための名前（型の名前と項目の名前）
}

var textMarshaler = reflect.TypeFor[encoding.TextMarshaler]()

// typeOf は SDK の型 t を typ にする。at は名前の無い型の呼び名。
func typeOf(t reflect.Type, at string) *typ {
	switch {
	case t.Kind() == reflect.Pointer:
		return typeOf(t.Elem(), at)
	case t == reflect.TypeFor[time.Time](), t.Implements(textMarshaler), t.Kind() == reflect.String:
		return &typ{kind: 's'}
	case t.Kind() == reflect.Bool:
		return &typ{kind: 'b'}
	case t.Kind() == reflect.Int, t.Kind() == reflect.Int64:
		return &typ{kind: 'i'}
	case t.Kind() == reflect.Slice:
		return &typ{kind: 'l', elem: typeOf(t.Elem(), at)}
	case t.Kind() == reflect.Map && t.Elem().Kind() == reflect.Interface:
		return &typ{kind: 'j'}
	case t.Kind() == reflect.Map:
		return &typ{kind: 'm', elem: typeOf(t.Elem(), at)}
	case t.Kind() == reflect.Struct:
		if t.Name() != "" {
			at = t.Name()
		}
		o := &typ{kind: 'o'}
		for i := range t.NumField() {
			f := t.Field(i)
			name, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
			doc := at + "." + name
			o.fields = append(o.fields, field{name: name, typ: typeOf(f.Type, doc), required: !strings.Contains(opts, "omitempty"), doc: doc})
		}
		return o
	}
	panic(fmt.Sprintf("%s: 扱えない型 %s", at, t))
}

func (t *typ) field(name string) (field, bool) {
	i := slices.IndexFunc(t.fields, func(f field) bool { return f.name == name })
	if i < 0 {
		return field{}, false
	}
	return t.fields[i], true
}

// tf は Terraform の値の型。
func (t *typ) tf() tftypes.Type {
	switch t.kind {
	case 'b':
		return tftypes.Bool
	case 'i':
		return tftypes.Number
	case 'l':
		return tftypes.List{ElementType: t.elem.tf()}
	case 'm':
		return tftypes.Map{ElementType: t.elem.tf()}
	case 'o':
		m := map[string]tftypes.Type{}
		for _, f := range t.fields {
			m[f.name] = f.typ.tf()
		}
		return tftypes.Object{AttributeTypes: m}
	}
	return tftypes.String
}

func (t *typ) attrType() attr.Type {
	switch t.kind {
	case 'b':
		return types.BoolType
	case 'i':
		return types.Int64Type
	case 'l':
		return types.ListType{ElemType: t.elem.attrType()}
	case 'm':
		return types.MapType{ElemType: t.elem.attrType()}
	}
	return types.StringType
}

// mode は schema の項目の性質。
type mode struct{ required, optional, computed, sensitive bool }

func (t *typ) attribute(m mode, desc string, merged func(name string) bool, prefix string) schema.Attribute {
	r, o, c, s := m.required, m.optional, m.computed, m.sensitive
	switch t.kind {
	case 'b':
		return schema.BoolAttribute{Required: r, Optional: o, Computed: c, Sensitive: s, MarkdownDescription: desc}
	case 'i':
		return schema.Int64Attribute{Required: r, Optional: o, Computed: c, Sensitive: s, MarkdownDescription: desc}
	case 'l':
		if t.elem.kind == 'o' {
			return schema.ListNestedAttribute{Required: r, Optional: o, Computed: c, Sensitive: s, MarkdownDescription: desc,
				NestedObject: schema.NestedAttributeObject{Attributes: t.elem.attributes(merged, prefix)}}
		}
		return schema.ListAttribute{Required: r, Optional: o, Computed: c, Sensitive: s, MarkdownDescription: desc, ElementType: t.elem.attrType()}
	case 'm':
		if t.elem.kind == 'o' {
			return schema.MapNestedAttribute{Required: r, Optional: o, Computed: c, Sensitive: s, MarkdownDescription: desc,
				NestedObject: schema.NestedAttributeObject{Attributes: t.elem.attributes(merged, prefix)}}
		}
		return schema.MapAttribute{Required: r, Optional: o, Computed: c, Sensitive: s, MarkdownDescription: desc, ElementType: t.elem.attrType()}
	case 'o':
		return schema.SingleNestedAttribute{Required: r, Optional: o, Computed: c, Sensitive: s, MarkdownDescription: desc, Attributes: t.attributes(merged, prefix)}
	}
	return schema.StringAttribute{Required: r, Optional: o, Computed: c, Sensitive: s, MarkdownDescription: desc}
}

// attributes は中の項目。中の項目ごとに更新されるオブジェクトでは、省いた項目に今の値を残せるようにする。
func (t *typ) attributes(merged func(string) bool, prefix string) map[string]schema.Attribute {
	out := map[string]schema.Attribute{}
	for _, f := range t.fields {
		name := prefix + "." + f.name
		out[f.name] = f.typ.attribute(mode{required: f.required, optional: !f.required, computed: !f.required && merged(prefix)}, describe(f), merged, name)
	}
	return out
}

func describe(f field) string {
	d := descriptions[f.doc]
	if f.typ.kind == 'j' || f.typ.kind == 'm' && f.typ.elem.kind == 'j' {
		d = sentence(d) + "JSON の文字列で書く（`jsonencode`）。"
	}
	return d
}

// sentence は、後に文を続けられるように「。」で終える。
func sentence(s string) string {
	if s == "" || strings.HasSuffix(s, "。") {
		return s
	}
	return s + "。"
}

// toJSON は Terraform の値を管理 API の JSON にする。null の項目は省く。v に unknown があってはいけない。
func (t *typ) toJSON(v tftypes.Value) (any, error) {
	if v.IsNull() {
		return nil, nil
	}
	switch t.kind {
	case 'b':
		var b bool
		err := v.As(&b)
		return b, err
	case 'i':
		n := new(big.Float)
		if err := v.As(&n); err != nil {
			return nil, err
		}
		return json.Number(n.Text('f', -1)), nil
	case 'j':
		var s string
		if err := v.As(&s); err != nil {
			return nil, err
		}
		var m map[string]any
		if err := decode([]byte(s), &m); err != nil || m == nil {
			return nil, fmt.Errorf("JSON のオブジェクトではありません（%v）", err)
		}
		return m, nil
	case 'l':
		var l []tftypes.Value
		if err := v.As(&l); err != nil {
			return nil, err
		}
		out := make([]any, len(l))
		for i, e := range l {
			if e.IsNull() {
				return nil, fmt.Errorf("[%d] が null です", i)
			}
			x, err := t.elem.toJSON(e)
			if err != nil {
				return nil, fmt.Errorf("[%d]: %w", i, err)
			}
			out[i] = x
		}
		return out, nil
	case 'm', 'o':
		var m map[string]tftypes.Value
		if err := v.As(&m); err != nil {
			return nil, err
		}
		out := map[string]any{}
		for k, e := range m {
			et := t.elem
			if t.kind == 'o' {
				f, _ := t.field(k)
				et = f.typ
			}
			x, err := et.toJSON(e)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", k, err)
			}
			if x != nil {
				out[k] = x
			}
		}
		return out, nil
	}
	var s string
	err := v.As(&s)
	return s, err
}

// fromJSON は管理 API の JSON を Terraform の値にする。無い項目は null にする。
func (t *typ) fromJSON(v any) (tftypes.Value, error) {
	if v == nil {
		return tftypes.NewValue(t.tf(), nil), nil
	}
	bad := fmt.Errorf("思わぬ形の値です（%T）", v)
	switch t.kind {
	case 'b':
		if b, ok := v.(bool); ok {
			return tftypes.NewValue(tftypes.Bool, b), nil
		}
	case 'i':
		if n, ok := v.(json.Number); ok {
			f, _, err := big.ParseFloat(n.String(), 10, 512, big.ToNearestEven)
			return tftypes.NewValue(tftypes.Number, f), err
		}
	case 'j':
		b, err := json.Marshal(v)
		return tftypes.NewValue(tftypes.String, string(b)), err
	case 'l':
		if l, ok := v.([]any); ok {
			out := make([]tftypes.Value, len(l))
			for i, e := range l {
				var err error
				if out[i], err = t.elem.fromJSON(e); err != nil {
					return tftypes.Value{}, fmt.Errorf("[%d]: %w", i, err)
				}
			}
			return tftypes.NewValue(t.tf(), out), nil
		}
	case 'm', 'o':
		m, ok := v.(map[string]any)
		if !ok {
			break
		}
		out := map[string]tftypes.Value{}
		put := func(k string, et *typ) (err error) {
			if out[k], err = et.fromJSON(m[k]); err != nil {
				return fmt.Errorf("%s: %w", k, err)
			}
			return nil
		}
		if t.kind == 'm' {
			for k := range maps.Keys(m) {
				if err := put(k, t.elem); err != nil {
					return tftypes.Value{}, err
				}
			}
			return tftypes.NewValue(t.tf(), out), nil
		}
		for _, f := range t.fields {
			if err := put(f.name, f.typ); err != nil {
				return tftypes.Value{}, err
			}
		}
		return tftypes.NewValue(t.tf(), out), nil
	default:
		if s, ok := v.(string); ok {
			return tftypes.NewValue(tftypes.String, s), nil
		}
	}
	return tftypes.Value{}, bad
}

// decode は、大きな整数を丸めずに JSON を読む。
func decode(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err := d.Decode(v); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF { // 続きを黙って捨てると、書いた条件が抜ける
		return errors.New("JSON の値の後ろに余分な文字があります")
	}
	return nil
}

// toMap は SDK の値を JSON の項目の一覧にする。
func toMap(v any) (map[string]any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	return m, decode(b, &m)
}

// fromMap は JSON の項目の一覧を SDK の型にする。
func fromMap[T any](m map[string]any) (T, error) {
	var out T
	b, err := json.Marshal(m)
	if err == nil {
		err = json.Unmarshal(b, &out)
	}
	return out, err
}
