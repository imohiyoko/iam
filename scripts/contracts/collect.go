package main

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/imohiyoko/iam/adapters/push/webhook"
	"github.com/imohiyoko/iam/authn/attribute"
	"github.com/imohiyoko/iam/authn/provider"
	"github.com/imohiyoko/iam/server/config"
	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/port"
)

// ---- 型から分かるもの ----

// shapes は、Go の型がそのまま形になっているもの：Webhook の本文、監査ログのイベント、イントロスペクション、設定ファイル。
func shapes() []string {
	var out []string
	for prefix, v := range map[string]any{
		"webhook.notification": port.Notification{}, "webhook.push": webhook.Body{}, "webhook.hook.request": port.HookInput{},
		"webhook.hook.response": port.HookResult{}, "event": audit.Event{}, "introspection": provider.Introspection{},
	} {
		out = append(out, fields(prefix, reflect.TypeOf(v), "json")...)
	}
	return append(out, fields("config", reflect.TypeFor[config.Config](), "yaml")...)
}

var (
	jsonMarshaler = reflect.TypeFor[json.Marshaler]()
	leaves        = []reflect.Type{reflect.TypeFor[time.Time](), reflect.TypeFor[json.RawMessage](), reflect.TypeFor[yaml.Node]()}
)

// fields は t の項目を「prefix.名前 型」の行にする。付いているタグ（json か yaml）の名前で数え、出さない項目は飛ばす。
func fields(prefix string, t reflect.Type, tag string) []string {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if name, elem := container(t); elem != nil && structured(elem) {
		return fields(prefix+name, elem, tag)
	}
	if !structured(t) {
		return []string{prefix + " " + typeName(t)}
	}
	var out []string
	for i := range t.NumField() {
		f := t.Field(i)
		name, opts, _ := strings.Cut(f.Tag.Get(tag), ",")
		if !f.IsExported() || name == "-" {
			continue
		}
		if strings.Contains(opts, "inline") || f.Anonymous && name == "" {
			out = append(out, fields(prefix, f.Type, tag)...)
			continue
		}
		if name == "" {
			if name = f.Name; tag == "yaml" {
				name = strings.ToLower(name)
			}
		}
		out = append(out, fields(prefix+"."+name, f.Type, tag)...)
	}
	return out
}

func container(t reflect.Type) (string, reflect.Type) {
	switch t.Kind() {
	case reflect.Slice, reflect.Array:
		return "[]", deref(t.Elem())
	case reflect.Map:
		return "{}", deref(t.Elem())
	}
	return "", nil
}

func deref(t reflect.Type) reflect.Type {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t
}

func structured(t reflect.Type) bool {
	return t.Kind() == reflect.Struct && !slices.Contains(leaves, t) && !t.Implements(jsonMarshaler) && !scalarYAML(t)
}

// scalarYAML は、構造体でも 1 つの値として書く型（UnmarshalYAML を持つもの）か。
func scalarYAML(t reflect.Type) bool {
	_, ok := reflect.PointerTo(t).MethodByName("UnmarshalYAML")
	return ok
}

// typeName は書き方で分かる型の名前（Go の型の名前は約束ではないので出さない）。
func typeName(t reflect.Type) string {
	t = deref(t)
	switch t.Kind() {
	case reflect.String:
		return "string"
	case reflect.Bool:
		return "bool"
	case reflect.Float32, reflect.Float64:
		return "number"
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		if strings.HasSuffix(t.String(), "Duration") {
			return "duration"
		}
		return "integer"
	case reflect.Slice, reflect.Array:
		if t == reflect.TypeFor[json.RawMessage]() {
			return "any"
		}
		return "list<" + typeName(t.Elem()) + ">"
	case reflect.Map:
		return "map<" + typeName(t.Elem()) + ">"
	case reflect.Struct:
		if t == reflect.TypeFor[time.Time]() {
			return "time"
		}
		return "value"
	}
	return "any"
}

// ---- ソースから読むもの ----

// parse は root/dir の下の、テストでも生成コードでもない Go のファイルを読む。
func parse(root, dir string, each func(path string, f *ast.File) error) error {
	fset := token.NewFileSet()
	return filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); path != filepath.Join(root, dir) && (strings.HasPrefix(n, ".") || n == "node_modules" || n == "spikes" || n == "testdata" || strings.HasSuffix(n, "test")) {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || strings.HasSuffix(path, ".gen.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		return each(path, f)
	})
}

func text(e ast.Expr) (string, bool) {
	l, ok := e.(*ast.BasicLit)
	if !ok || l.Kind != token.STRING {
		return "", false
	}
	s, err := strconv.Unquote(l.Value)
	return s, err == nil
}

// features はフィーチャーの名前（shared/feature の定数）。
func features(root string) ([]string, error) {
	var out []string
	err := parse(root, "shared/feature", func(_ string, f *ast.File) error {
		for _, d := range f.Decls {
			g, ok := d.(*ast.GenDecl)
			if !ok || g.Tok != token.CONST {
				continue
			}
			for _, s := range g.Specs {
				for _, v := range s.(*ast.ValueSpec).Values {
					if n, ok := text(v); ok {
						out = append(out, "feature "+n)
					}
				}
			}
		}
		return nil
	})
	return out, need(err, out, "フィーチャーの名前")
}

var eventType = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z0-9_]+)+$`)

// events は監査ログのイベントの種類。audit.Event の Type に書いた文字列を読む。Type が引数なら、同じパッケージの呼び出しで渡している文字列を、
// 変数や式なら、その関数の中の、イベントの種類の形をした文字列を読む。どれでも分からなければ失敗する（一覧から黙って漏れないように）。
func events(root string) ([]string, error) {
	pkgs := map[string]*pack{}
	named := constants{}
	err := parse(root, ".", func(path string, f *ast.File) error {
		dir, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil {
			return err
		}
		dir = filepath.ToSlash(dir)
		p := pkgs[dir]
		if p == nil {
			p = &pack{name: f.Name.Name, consts: named, all: pkgs}
			pkgs[dir] = p
		}
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				if d.Body != nil {
					p.funcs = append(p.funcs, d)
				}
			case *ast.GenDecl:
				if d.Tok == token.CONST {
					named.add(p.name, d)
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	var out, unknown []string
	for dir, p := range pkgs {
		for _, fn := range p.funcs {
			ts, missed := p.carried(dir, fn)
			for _, t := range ts {
				out = append(out, "event-type "+t)
			}
			if missed && !strings.HasPrefix(dir, "adapters/") { // アダプタは保存した値を読み戻すだけ
				unknown = append(unknown, dir+": "+fn.Name.Name)
			}
			for _, e := range eventTypes(fn) {
				found := p.resolve(fn, e, 0)
				if (len(found) == 0 || slices.Contains(found, unresolved)) && !indirect[dir+": "+fn.Name.Name] {
					unknown = append(unknown, dir+": "+fn.Name.Name)
				}
				for _, t := range found {
					out = append(out, "event-type "+t)
				}
			}
		}
	}
	if len(unknown) > 0 {
		slices.Sort(unknown)
		return nil, fmt.Errorf("audit.Event の Type の値が分からない。文字列で書くか、引数で渡す：\n%s", strings.Join(unknown, "\n"))
	}
	return out, need(nil, out, "イベントの種類")
}

// unresolved は、値の分からなかった種類。
const unresolved = "?"

// eventTypes は fn の中の audit.Event の Type の式。
func eventTypes(fn *ast.FuncDecl) []ast.Expr {
	var out []ast.Expr
	ast.Inspect(fn, func(n ast.Node) bool {
		c, ok := n.(*ast.CompositeLit)
		if !ok || !isEvent(c.Type) {
			return true
		}
		for _, e := range c.Elts {
			if kv, ok := e.(*ast.KeyValueExpr); ok {
				if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "Type" {
					out = append(out, kv.Value)
				}
			}
		}
		return true
	})
	return out
}

// indirect は、ほかの型で運んだ種類を audit.Event に写す関数。種類は、運ぶ型の値を作るところ（carried）で読む。
var indirect = map[string]bool{"authn/credential: recordTx": true, "server/app: entOp": true, "shared/eventlog: Fire": true}

// carried は fn の中で、イベントの種類を運ぶ型（予定したイベント、方式のイベント、課金の操作）に入れた種類。
func (p *pack) carried(dir string, fn *ast.FuncDecl) (out []string, unknown bool) {
	ast.Inspect(fn, func(n ast.Node) bool {
		if a, ok := n.(*ast.AssignStmt); ok && len(a.Lhs) == len(a.Rhs) {
			// 作ったイベントの種類を後から変えるもの（e.Type = "app_access.denied"）。
			for i, l := range a.Lhs {
				if x, ok := l.(*ast.SelectorExpr); ok && x.Sel.Name == "Type" {
					if s, ok := p.value(a.Rhs[i]); ok && eventType.MatchString(s) {
						out = append(out, s)
					}
				}
			}
		}
		c, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		add := func(c *ast.CompositeLit, name, prefix string) {
			for i, e := range c.Elts {
				if kv, ok := e.(*ast.KeyValueExpr); ok {
					if k, ok := kv.Key.(*ast.Ident); !ok || !strings.EqualFold(k.Name, name) {
						continue
					}
					e = kv.Value
				} else if i > 0 {
					continue
				}
				found := p.resolve(fn, e, 0)
				for _, s := range found {
					out = append(out, prefix+s)
				}
				unknown = unknown || len(found) == 0 || slices.Contains(found, unresolved)
			}
		}
		method := func(c *ast.CompositeLit) {
			prefix := "method."
			if strings.HasPrefix(dir, "authn/method/") {
				prefix = "method." + p.consts[p.name+".Name"] + "."
			}
			add(c, "Type", prefix)
		}
		switch t := c.Type.(type) {
		case *ast.Ident:
			if t.Name == "entAudit" {
				add(c, "typ", "")
			}
		case *ast.SelectorExpr:
			switch t.Sel.Name {
			case "ScheduledEvent":
				add(c, "Type", "")
			case "MethodEvent":
				method(c)
			}
		case *ast.ArrayType:
			if s, ok := t.Elt.(*ast.SelectorExpr); ok && s.Sel.Name == "MethodEvent" {
				for _, e := range c.Elts {
					if l, ok := e.(*ast.CompositeLit); ok && l.Type == nil {
						method(l)
					}
				}
			}
		}
		return true
	})
	return out, unknown
}

// pack は 1 つのパッケージの関数と、全部のパッケージの文字列の定数。
type pack struct {
	name   string
	funcs  []*ast.FuncDecl
	consts constants
	all    map[string]*pack
}

// constants は「パッケージ名.定数名」→ 文字列。
type constants map[string]string

func (c constants) add(pkg string, d *ast.GenDecl) {
	for _, s := range d.Specs {
		v := s.(*ast.ValueSpec)
		for i, n := range v.Names {
			if i < len(v.Values) {
				if t, ok := text(v.Values[i]); ok {
					c[pkg+"."+n.Name] = t
				}
			}
		}
	}
}

// value は文字列か、文字列の定数の値。
func (p *pack) value(e ast.Expr) (string, bool) {
	if s, ok := text(e); ok {
		return s, true
	}
	name := ""
	switch x := e.(type) {
	case *ast.Ident:
		name = p.name + "." + x.Name
	case *ast.SelectorExpr:
		if pkg, ok := x.X.(*ast.Ident); ok {
			name = pkg.Name + "." + x.Sel.Name
		}
	}
	s, ok := p.consts[name]
	return s, ok
}

func (p *pack) resolve(fn *ast.FuncDecl, e ast.Expr, depth int) []string {
	if s, ok := p.value(e); ok {
		return []string{s}
	}
	if depth > 3 {
		return []string{unresolved}
	}
	var out []string
	if b, ok := e.(*ast.BinaryExpr); ok {
		// 停止・有効期間の対象の種類に、後ろの半分をつないだもの（t.label()+".suspension_started"）。
		tail, ok := p.value(b.Y)
		c, called := b.X.(*ast.CallExpr)
		if !ok || !called {
			return []string{unresolved}
		}
		label, _ := c.Fun.(*ast.SelectorExpr)
		conv, _ := c.Fun.(*ast.Ident) // string(sp.TargetType)
		if (label == nil || label.Sel.Name != "label") && (conv == nil || conv.Name != "string") {
			return []string{unresolved}
		}
		for name, v := range p.consts {
			if strings.HasPrefix(name, "port.SuspensionTarget") {
				out = append(out, v+tail)
			}
		}
		return out
	}
	if x, ok := e.(*ast.Ident); ok {
		if at := param(fn, x.Name); at >= 0 {
			for _, q := range p.all {
				for _, caller := range q.funcs {
					ast.Inspect(caller, func(n ast.Node) bool {
						if c, ok := n.(*ast.CallExpr); ok && at < len(c.Args) && p.calls(q, c, fn) {
							out = append(out, q.resolve(caller, c.Args[at], depth+1)...)
						}
						return true
					})
				}
			}
			return out
		}
	}
	ast.Inspect(fn, func(n ast.Node) bool {
		if x, ok := n.(ast.Expr); ok {
			if s, ok := p.value(x); ok && eventType.MatchString(s) {
				out = append(out, s)
			}
		}
		return true
	})
	return out
}

// param は fn の引数 name の位置。無ければ -1。
func param(fn *ast.FuncDecl, name string) int {
	i := 0
	for _, f := range fn.Type.Params.List {
		for _, n := range f.Names {
			if n.Name == name {
				return i
			}
			i++
		}
	}
	return -1
}

// calls は、パッケージ q の中の呼び出し c が、p の関数 fn の呼び出しか。ほかのパッケージからは、パッケージ名を付けた関数の呼び出しだけを見る。
func (p *pack) calls(q *pack, c *ast.CallExpr, fn *ast.FuncDecl) bool {
	switch f := c.Fun.(type) {
	case *ast.Ident:
		return p == q && f.Name == fn.Name.Name
	case *ast.SelectorExpr:
		if f.Sel.Name != fn.Name.Name {
			return false
		}
		x, ok := f.X.(*ast.Ident)
		return p == q || ok && x.Name == p.name
	}
	return false
}

func isEvent(e ast.Expr) bool {
	s, ok := e.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	x, ok := s.X.(*ast.Ident)
	return ok && x.Name == "audit" && s.Sel.Name == "Event"
}

// tokenFuncs は、変数 claims にクレームを入れる関数（authn/provider）と、そのトークン。
var tokenFuncs = map[string][]string{
	"idToken": {"id_token"}, "userClaims": {"id_token", "userinfo"}, "jwtAccessToken": {"access_token"}, "token": {"logout_token"},
}

// claims はトークンと UserInfo のクレーム。
func claims(root string) ([]string, error) {
	out := []string{}
	for _, c := range attribute.SupportedClaims() {
		out = append(out, "claim id_token "+c, "claim userinfo "+c)
	}
	seen := map[string]bool{}
	err := parse(root, "authn/provider", func(_ string, f *ast.File) error {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok {
				continue
			}
			names := claimNames(fn)
			tokens, known := tokenFuncs[fn.Name.Name]
			if !known {
				continue
			}
			seen[fn.Name.Name] = seen[fn.Name.Name] || len(names) > 0
			for _, t := range tokens {
				for _, n := range names {
					out = append(out, "claim "+t+" "+n)
				}
			}
		}
		return nil
	})
	for n := range tokenFuncs {
		if err == nil && !seen[n] {
			err = fmt.Errorf("authn/provider の %s にクレームが見つからない。名前を変えたなら tokenFuncs も直す", n)
		}
	}
	return out, err
}

// claimNames は fn の中で、変数 claims に入れるクレームの名前。
func claimNames(fn *ast.FuncDecl) []string {
	var out []string
	named := func(e ast.Expr) bool { i, ok := e.(*ast.Ident); return ok && i.Name == "claims" }
	ast.Inspect(fn, func(n ast.Node) bool {
		a, ok := n.(*ast.AssignStmt)
		if !ok {
			return true
		}
		for i, l := range a.Lhs {
			if x, ok := l.(*ast.IndexExpr); ok && named(x.X) {
				if s, ok := text(x.Index); ok {
					out = append(out, s)
				}
			}
			if c, ok := a.Rhs[min(i, len(a.Rhs)-1)].(*ast.CompositeLit); ok && named(l) {
				for _, e := range c.Elts {
					if kv, ok := e.(*ast.KeyValueExpr); ok {
						if s, ok := text(kv.Key); ok {
							out = append(out, s)
						}
					}
				}
			}
		}
		return true
	})
	return out
}

// flagKinds は flag.FlagSet のメソッドと、引数の型。
var flagKinds = map[string]string{"String": "string", "Bool": "bool", "Int": "integer", "Duration": "duration", "StringVar": "string",
	"BoolVar": "bool", "IntVar": "integer", "DurationVar": "duration", "Var": "value", "Func": "value"}

// commands は iam と iam-cli のコマンドの引数。FlagSet を作った関数の中の引数を、そのコマンドのものとする。
func commands(root string) ([]string, error) {
	var out []string
	for dir, bin := range map[string]string{"cmd/iam": "iam", "cli": "iam-cli"} {
		err := parse(root, dir, func(_ string, f *ast.File) error {
			for _, d := range f.Decls {
				fn, ok := d.(*ast.FuncDecl)
				if !ok {
					continue
				}
				name := fn.Name.Name
				var flags []string
				ast.Inspect(fn, func(n ast.Node) bool {
					c, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					s, ok := c.Fun.(*ast.SelectorExpr)
					if !ok {
						return true
					}
					x, _ := s.X.(*ast.Ident)
					switch {
					case x != nil && x.Name == "flag" && s.Sel.Name == "NewFlagSet":
						if v, ok := text(c.Args[0]); ok {
							name = v
						} else {
							name = "*"
						}
						out = append(out, "command "+bin+" "+name)
					case x != nil && x.Name == "fs" && flagKinds[s.Sel.Name] != "":
						for _, a := range c.Args[:min(2, len(c.Args))] {
							if v, ok := text(a); ok {
								flags = append(flags, "-"+v+" "+flagKinds[s.Sel.Name])
								break
							}
						}
					}
					return true
				})
				for _, l := range flags {
					out = append(out, "command "+bin+" "+name+" "+l)
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return out, need(nil, out, "コマンド")
}

func need(err error, found []string, what string) error {
	if err == nil && len(found) == 0 {
		return fmt.Errorf("%sが 1 つも見つからない", what)
	}
	return err
}
