package admin

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// Resource は、ID を持つ設定 1 種類（連携先・ロールなど）への操作。In は望む内容、Out は iam が返す内容。
//
// 操作のうち管理 API に無いもの（ロールの付与の変更など）は [errors.ErrUnsupported] を返す。
type Resource[In, Out any] struct {
	api  *API
	spec spec
	err  error // 作るときに渡された ID が使えなかった
}

// spec は管理 API の口の違い。
type spec struct {
	rules
	name string // エラーに出す名前
	path string // 一覧と作成のパス
	list string // 一覧の応答の項目
	id   string // ID の項目
	// noGet は 1 つだけ取る口が無い（一覧から探す）。
	noGet bool
	// thin は作成の応答が一部の項目だけ（作った後に取り直す）。
	thin bool
	// update は変更のメソッド（PUT・PATCH）。空なら変更の口が無い。
	update   string
	noDelete bool
	// remove は消す操作の名前。空なら delete。
	remove string
	// deleting は、もう削除を予約してあることを表すエラーのコード。
	deleting string
	// gone は、取れても「無い」とみなすもの（削除の記録が残る種類）。
	gone func(map[string]any) bool
	// pending は、削除が予約されているか。
	pending func(map[string]any) bool
}

// check は ID をパスに入れてよいかを確かめる。空の ID は一覧の口に、`:` や `/` を含むものは別の口に届いてしまう。
func check(ids ...string) error {
	for _, id := range ids {
		ok := id != "" && id != "." && id != ".."
		for _, r := range id {
			ok = ok && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.')
		}
		if !ok {
			return fmt.Errorf("iam: ID が正しくありません: %q", id)
		}
	}
	return nil
}

func (r Resource[In, Out]) item(id string) (string, error) {
	if err := errors.Join(r.err, check(id)); err != nil {
		return "", err
	}
	return r.spec.path + "/" + id, nil
}

// ID は out の ID。Get・Update・Delete に渡す。
func (r Resource[In, Out]) ID(out Out) string {
	m, err := fields(out)
	if err != nil {
		return ""
	}
	id, _ := m[r.spec.id].(string)
	return id
}

// Input は、今の内容を望む内容の形にする。既にあるものをコードに取り込むときに使う。iam が返さない項目（秘密など）は空になる。
func (r Resource[In, Out]) Input(have Out) (In, error) { return convert[In](have) }

func convert[To any](v any) (To, error) {
	var out To
	b, err := json.Marshal(v)
	if err == nil {
		err = json.Unmarshal(b, &out)
	}
	return out, err
}

// Create は作る。1 度しか返らない秘密（連携先の client_secret など）は、この応答にだけ入っている。
//
// 名前の重複を許す種類（連携先・Group など）では、もう一度呼ぶともう 1 つできる。エラーでも、Out に ID が入っていれば作られている。
func (r Resource[In, Out]) Create(ctx context.Context, in In) (Out, error) {
	var out Out
	if r.err != nil {
		return out, r.err
	}
	if err := r.api.Do(ctx, http.MethodPost, r.spec.path, in, &out); err != nil {
		return out, err
	}
	if r.spec.thin {
		full, err := r.Get(ctx, r.ID(out))
		if err != nil {
			return out, err
		}
		return full, nil
	}
	return out, nil
}

// Get は 1 つ返す。無ければ [IsNotFound] のエラー。
func (r Resource[In, Out]) Get(ctx context.Context, id string) (Out, error) {
	var out Out
	if r.spec.noGet && id != "" { // パスに入れないので、組み込みのロール（`realm:owner` など）の ID も使える
		all, err := r.List(ctx)
		if err != nil {
			return out, err
		}
		for _, o := range all {
			if r.ID(o) == id {
				return o, nil
			}
		}
		return out, missing(r.spec.path + "/" + id)
	}
	path, err := r.item(id)
	if err != nil {
		return out, err
	}
	if err := r.api.Do(ctx, http.MethodGet, path, nil, &out); err != nil {
		return out, err
	}
	if r.isGone(out) {
		var zero Out
		return zero, missing(path)
	}
	return out, nil
}

func (r Resource[In, Out]) isGone(out Out) bool {
	if r.spec.gone == nil {
		return false
	}
	m, err := fields(out)
	return err == nil && r.spec.gone(m)
}

// Update は内容を in に置き換える。省いた項目は既定の値に戻る（realm だけは、省いた項目を変えない）。
// 作った後に変えられない項目は送らないので、先に [Resource.Diff] で Replace が無いことを確かめる。空の秘密も送らず、今の値を保つ。
func (r Resource[In, Out]) Update(ctx context.Context, id string, in In) (Out, error) {
	var out Out
	path, err := r.item(id)
	if err != nil {
		return out, err
	}
	if r.spec.update == "" {
		return out, unsupported(r.spec.name, "変更")
	}
	body, err := fields(in)
	if err != nil {
		return out, err
	}
	for _, f := range r.spec.fixed {
		delete(body, f)
	}
	for _, f := range r.spec.writeOnly {
		if body[f] == "" { // Input で取り込んだ内容では秘密が空になる。送って消してしまわない
			delete(body, f)
		}
	}
	if !r.spec.partial {
		// 省いた項目を「今のまま」とみなす口や項目でも、置き換えになるように既定の値を送る。
		r.spec.fillDefaults(body)
	}
	err = r.api.Do(ctx, r.spec.update, path, body, &out)
	return out, err
}

// Delete は消す。既に無ければ何もせず nil を返す。
func (r Resource[In, Out]) Delete(ctx context.Context, id string) error {
	path, err := r.item(id)
	if err != nil {
		return err
	}
	if r.spec.noDelete {
		return unsupported(r.spec.name, "削除")
	}
	if err := r.api.Do(ctx, http.MethodPost, path+":"+cmp.Or(r.spec.remove, "delete"), struct{}{}, nil); err != nil && !IsNotFound(err) && !HasCode(err, r.spec.deleting) {
		return err
	}
	return nil
}

// List はすべて返す（ページに分かれていれば最後まで読む）。
func (r Resource[In, Out]) List(ctx context.Context) ([]Out, error) {
	if r.err != nil {
		return nil, r.err
	}
	out := []Out{}
	cursor := ""
	for {
		path := r.spec.path
		if cursor != "" {
			path += "?after=" + url.QueryEscape(cursor)
		}
		var page map[string]json.RawMessage
		if err := r.api.Do(ctx, http.MethodGet, path, nil, &page); err != nil {
			return nil, err
		}
		raw, ok := page[r.spec.list]
		if !ok {
			return nil, fmt.Errorf("iam: GET %s の応答に %s がありません", r.spec.path, r.spec.list)
		}
		var items []Out
		if err := json.Unmarshal(raw, &items); err != nil {
			return nil, fmt.Errorf("iam: GET %s: %w", r.spec.path, err)
		}
		for _, o := range items {
			if !r.isGone(o) {
				out = append(out, o)
			}
		}
		var next string
		if raw, ok := page["next_cursor"]; ok {
			if err := json.Unmarshal(raw, &next); err != nil {
				return nil, fmt.Errorf("iam: GET %s: %w", r.spec.path, err)
			}
		}
		if next == "" {
			return out, nil
		}
		if next == cursor {
			return nil, fmt.Errorf("iam: GET %s: 一覧の続きが進みません", r.spec.path)
		}
		cursor = next
	}
}

// Diff は、望む内容と今の内容の違いを項目の名前の順に返す。違いが無ければ空。
//
// 省いた項目は iam の既定の値と比べる（realm だけは、省いた項目を比べない）。iam が返さない項目（秘密など）は比べられないので、違っていても出ない。
func (r Resource[In, Out]) Diff(want In, have Out) ([]Change, error) {
	h, err := r.Input(have)
	if err != nil {
		return nil, err
	}
	return r.Compare(want, h)
}

// Compare は [Resource.Diff] と同じ比べ方で、2 つの内容の違いを返す。
func (r Resource[In, Out]) Compare(want, have In) ([]Change, error) {
	rs := r.spec.rules
	rs.immutable = r.spec.update == ""
	return rs.diff(want, have)
}

// Replaces は、項目 field（API の名前）を変えるのに作り直しが要るか。
func (r Resource[In, Out]) Replaces(field string) bool {
	return r.spec.update == "" || slices.Contains(r.spec.fixed, field)
}

// WriteOnly は、項目 field が、iam が返さず比べられないもの（秘密など）か。
func (r Resource[In, Out]) WriteOnly(field string) bool {
	return slices.Contains(r.spec.writeOnly, field)
}

// Outcome は Ensure がしたこと。
type Outcome string

// Ensure の結果。
const (
	Unchanged Outcome = "unchanged"
	Created   Outcome = "created"
	Updated   Outcome = "updated"
)

// Ensure は、match に合うものを want の内容にそろえる。無ければ作り、違えば変え、同じなら何も書かない。何度呼んでも結果は同じ。
//
// 合うものが 2 つ以上あれば [ErrAmbiguous]、作り直しが要るなら [ErrReplace]、
// 削除が予約されていれば [ErrDeleting] を返し、どれも何も変えない。
// 一覧で探してから作るので、同時に 2 か所から呼ぶと 2 つできることがある。
func (r Resource[In, Out]) Ensure(ctx context.Context, match func(Out) bool, want In) (Out, Outcome, error) {
	var found Out
	all, err := r.List(ctx)
	if err != nil {
		return found, "", err
	}
	n := 0
	for _, o := range all {
		if match(o) {
			found = o
			n++
		}
	}
	switch {
	case n > 1:
		var zero Out
		return zero, "", fmt.Errorf("%w（%s、%d 件）", ErrAmbiguous, r.spec.name, n)
	case n == 0:
		out, err := r.Create(ctx, want)
		if err != nil {
			return out, "", err
		}
		return out, Created, nil
	}
	if m, err := fields(found); err == nil && r.spec.pending != nil && r.spec.pending(m) {
		return found, "", fmt.Errorf("%w（%s %s）", ErrDeleting, r.spec.name, r.ID(found))
	}
	changes, err := r.Diff(want, found)
	if err != nil {
		return found, "", err
	}
	if len(changes) == 0 {
		return found, Unchanged, nil
	}
	var replace []string
	for _, c := range changes {
		if c.Replace {
			replace = append(replace, c.Field)
		}
	}
	if len(replace) > 0 {
		return found, "", fmt.Errorf("%w（%s %s: %s）", ErrReplace, r.spec.name, r.ID(found), strings.Join(replace, ", "))
	}
	out, err := r.Update(ctx, r.ID(found), want)
	if err != nil {
		return found, "", err
	}
	return out, Updated, nil
}

// Setting は、作成も削除も無く、いつも 1 つある設定への操作。
type Setting[In, Out any] struct {
	api *API
	rules
	name, path string
	view       string // 応答のうち、内容の入っている項目（空なら全体）
	get        func(ctx context.Context) (Out, error)
	reset      bool
	err        error
}

// Get は今の内容を返す。設定していなければ [IsNotFound] のエラーになるものもある（[API.AppAccess]・[API.RiskType]）。
func (s Setting[In, Out]) Get(ctx context.Context) (Out, error) {
	var out Out
	if s.err != nil {
		return out, s.err
	}
	if s.get != nil {
		return s.get(ctx)
	}
	err := s.api.Do(ctx, http.MethodGet, s.path, nil, &out)
	return out, err
}

// Put は内容を in に置き換える。省いた項目は既定の値に戻る。
func (s Setting[In, Out]) Put(ctx context.Context, in In) (Out, error) {
	var out Out
	if s.err != nil {
		return out, s.err
	}
	err := s.api.Do(ctx, http.MethodPut, s.path, in, &out)
	return out, err
}

// Reset は設定をやめる。やめる口があるのは [API.AppAccess] だけ。
func (s Setting[In, Out]) Reset(ctx context.Context) error {
	if s.err != nil {
		return s.err
	}
	if !s.reset {
		return unsupported(s.name, "取り消し")
	}
	if err := s.api.Do(ctx, http.MethodPost, s.path+":delete", nil, nil); err != nil && !IsNotFound(err) {
		return err
	}
	return nil
}

// Input は、今の内容を望む内容の形にする。
func (s Setting[In, Out]) Input(have Out) (In, error) {
	if s.view == "" {
		return convert[In](have)
	}
	m, err := fields(have)
	if err != nil {
		var zero In
		return zero, err
	}
	return convert[In](m[s.view])
}

// Diff は [Resource.Diff] と同じ。
func (s Setting[In, Out]) Diff(want In, have Out) ([]Change, error) {
	h, err := s.Input(have)
	if err != nil {
		return nil, err
	}
	return s.Compare(want, h)
}

// Compare は [Resource.Compare] と同じ。
func (s Setting[In, Out]) Compare(want, have In) ([]Change, error) { return s.diff(want, have) }

// Ensure は今の内容を want にそろえ、書いたかを返す。
func (s Setting[In, Out]) Ensure(ctx context.Context, want In) (Out, Outcome, error) {
	have, err := s.Get(ctx)
	switch {
	case IsNotFound(err):
	case err != nil:
		return have, "", err
	default:
		changes, err := s.Diff(want, have)
		if err != nil {
			return have, "", err
		}
		if len(changes) == 0 {
			return have, Unchanged, nil
		}
	}
	out, err := s.Put(ctx, want)
	if err != nil {
		return have, "", err
	}
	return out, Updated, nil
}
