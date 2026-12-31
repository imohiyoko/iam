package admin

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"
)

// Change は、望む値と今の値の違い 1 つ。
type Change struct {
	// Field は API の項目の名前（`redirect_uris` など。入れ子は `settings.timezone`）。
	Field string
	// Have は今の値、Want は望む値。JSON を読んだ形（string・float64・bool・[]any・map[string]any）で、無ければ nil。
	Have, Want any
	// Replace は、変えるには作り直すしかない項目か。
	Replace bool
}

func (c Change) String() string {
	s := fmt.Sprintf("%s: %s -> %s", c.Field, compact(c.Have), compact(c.Want))
	if c.Replace {
		s += "（作り直しが必要）"
	}
	return s
}

func compact(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "?"
	}
	return string(b)
}

// rules は、比べるときの項目の扱い。
type rules struct {
	defaults  map[string]any // 省いたときに iam が入れる値
	sets      []string       // 順番に意味の無い配列
	fixed     []string       // 作った後は変えられない項目
	writeOnly []string       // iam が返さないので比べられない項目
	keepEmpty []string       // 空にすることと省くことの意味が違う項目（ほかの項目では、空なら既定の値になる）
	trimmed   []string       // iam が前後の空白を除いて保存する項目
	partial   bool           // 省いた項目は「今のまま」（部分更新の API）
	merged    []string       // partial のとき、中の項目ごとに更新されるオブジェクト（ほかは丸ごと置き換わる）
	immutable bool           // 変更の API が無い
	// normalize は、ほかの項目で決まる既定の値や、配列の中の既定の値を埋め、書き方をそろえる。
	normalize func(map[string]any)
}

// fields は v を JSON の項目の一覧にする。
func fields(v any) (map[string]any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	var m map[string]any
	if err := d.Decode(&m); err != nil {
		return nil, err
	}
	// 省いた項目は null にならないが、必須の配列が nil だと null になる。どちらも「無い」とみなす。
	maps.DeleteFunc(m, func(_ string, v any) bool { return v == nil })
	return m, nil
}

func (r rules) diff(want, have any) ([]Change, error) {
	w, err := fields(want)
	if err != nil {
		return nil, err
	}
	h, err := fields(have)
	if err != nil {
		return nil, err
	}
	for _, m := range []map[string]any{w, h} {
		r.fillDefaults(m)
		for _, k := range r.trimmed {
			tidy(m, k, strings.TrimSpace)
		}
		for _, k := range []string{"valid_from", "valid_until", "expires_at"} { // 望む内容にある時刻はこれだけ
			tidy(m, k, utc)
		}
		if r.normalize != nil {
			r.normalize(m)
		}
	}
	var out []Change
	r.compare("", w, h, &out)
	slices.SortFunc(out, func(a, b Change) int { return strings.Compare(a.Field, b.Field) })
	return out, nil
}

// utc は、時刻を UTC の書き方にそろえる。
func utc(s string) string {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return s
	}
	return t.UTC().Format(time.RFC3339Nano)
}

// fillDefaults は、省いた項目に既定の値を入れる。
func (r rules) fillDefaults(m map[string]any) {
	for k, d := range r.defaults {
		_, isBool := d.(bool)
		v, ok := m[k]
		if !ok || (!isBool && !slices.Contains(r.keepEmpty, k) && canonical(v, false) == nil) {
			m[k] = d
		}
	}
}

func (r rules) compare(prefix string, want, have map[string]any, out *[]Change) {
	keys := maps.Clone(want)
	if !r.partial {
		maps.Copy(keys, have)
	}
	for k := range keys {
		name := prefix + k
		if slices.Contains(r.writeOnly, name) {
			continue
		}
		w, h := want[k], have[k]
		if wm, ok := w.(map[string]any); ok && slices.Contains(r.merged, name) {
			hm, _ := h.(map[string]any)
			r.compare(name+".", wm, hm, out)
			continue
		}
		set := slices.Contains(r.sets, name)
		w, h = canonical(w, set), canonical(h, set)
		if !reflect.DeepEqual(w, h) {
			*out = append(*out, Change{Field: name, Have: h, Want: w, Replace: r.immutable || slices.Contains(r.fixed, name)})
		}
	}
}

// canonical は、書き方だけの違いを消す。空の値（false・0・空文字列・空の配列とオブジェクト）は、省いたのと同じとみなす。
func canonical(v any, set bool) any {
	switch x := v.(type) {
	case nil:
		return nil
	case string:
		if x == "" {
			return nil
		}
	case bool:
		if !x {
			return nil
		}
	case float64:
		if x == 0 {
			return nil
		}
	case []any:
		if len(x) == 0 {
			return nil
		}
		l := make([]any, len(x))
		for i, e := range x {
			l[i] = canonicalElement(e)
		}
		if set {
			slices.SortFunc(l, func(a, b any) int { return strings.Compare(compact(a), compact(b)) })
			l = slices.CompactFunc(l, reflect.DeepEqual)
		}
		return l
	case map[string]any:
		m := map[string]any{}
		for k, e := range x {
			if e != nil {
				m[k] = canonicalElement(e)
			}
		}
		if len(m) == 0 {
			return nil
		}
		return m
	default: // rules.defaults に書いた []string など
		var j any
		if b, err := json.Marshal(x); err == nil && json.Unmarshal(b, &j) == nil && reflect.TypeOf(j) != reflect.TypeOf(v) {
			return canonical(j, set)
		}
	}
	return v
}

// canonicalElement は配列とオブジェクトの中の値。中では false と「無い」は意味が違いうるので、空の値を消さない。
func canonicalElement(v any) any {
	if c := canonical(v, false); c != nil {
		return c
	}
	return v
}

// fill は、m に無いか空の項目を入れる。
func fill(m map[string]any, k string, v any) {
	if canonical(m[k], false) == nil {
		m[k] = v
	}
}

// each は、オブジェクトの配列 m[k] の要素ごとに f を呼ぶ。
func each(m map[string]any, k string, f func(map[string]any)) {
	l, _ := m[k].([]any)
	for _, e := range l {
		if o, ok := e.(map[string]any); ok {
			f(o)
		}
	}
}
