// invariants は、docs/threat-model.md の不変条件とテストの対応を確かめる（design.md 13.5）。
//
//	go run ./scripts/invariants         docs/threat-model.sum と、今のテストが合うかを確かめる
//	go run ./scripts/invariants -write  docs/threat-model.sum を作り直す
//
// 表の各行は `ディレクトリ:テスト名` でテストを指す。テストの本体（注釈と空白を除く）のハッシュを threat-model.sum に置き、
// テストを消す・名前を変える・中身を変えると失敗する。作り直した threat-model.sum は差分に出るので、弱めていないかをレビューで見る。
package main

import (
	"bytes"
	"crypto/sha256"
	"flag"
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const (
	docFile = "docs/threat-model.md"
	sumFile = "docs/threat-model.sum"
	header  = "# docs/threat-model.md の不変条件と、守るテストの本体のハッシュ。`go run ./scripts/invariants -write` で作る。手で直さない\n"
	// minInvariants は不変条件の数の下限。表が読めていない・行を消したときに気付くため。
	minInvariants = 16
)

func main() {
	write := flag.Bool("write", false, "docs/threat-model.sum を作り直す")
	flag.Parse()
	if err := run(".", *write); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(root string, write bool) error {
	doc, err := os.ReadFile(filepath.Join(root, docFile)) // #nosec G304 -- 決まった名前
	if err != nil {
		return err
	}
	rows, err := parseDoc(string(doc))
	if err != nil {
		return err
	}
	if len(rows) < minInvariants {
		return fmt.Errorf("%s: 不変条件が %d 件しか無い（%d 件以上あるはず）", docFile, len(rows), minInvariants)
	}
	got, err := sums(root, rows)
	if err != nil {
		return err
	}
	name := filepath.Join(root, sumFile)
	if write {
		return os.WriteFile(name, []byte(header+strings.Join(got, "\n")+"\n"), 0o600)
	}
	b, err := os.ReadFile(name) // #nosec G304 -- 決まった名前
	if err != nil {
		return err
	}
	old := strings.Split(strings.TrimSuffix(strings.TrimPrefix(string(b), header), "\n"), "\n")
	if slices.Equal(old, got) {
		return nil
	}
	var out strings.Builder
	for _, l := range old {
		if !slices.Contains(got, l) {
			out.WriteString("- " + l + "\n")
		}
	}
	for _, l := range got {
		if !slices.Contains(old, l) {
			out.WriteString("+ " + l + "\n")
		}
	}
	return fmt.Errorf("不変条件を守るテストが変わった:\n%s弱めていないことを確かめてから `go run ./scripts/invariants -write` で %s を作り直す", out.String(), sumFile)
}

// invariant は表の 1 行。
type invariant struct {
	id    string
	tests []string // ディレクトリ:テスト名
}

var (
	row = regexp.MustCompile(`^\| (I\d+) \|`)
	ref = regexp.MustCompile("`([\\w./-]+:[Tt]est\\w+)`")
)

func parseDoc(doc string) ([]invariant, error) {
	var out []invariant
	for l := range strings.Lines(doc) {
		m := row.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		in := invariant{id: m[1]}
		if want := fmt.Sprintf("I%d", len(out)+1); in.id != want {
			return nil, fmt.Errorf("%s: %s の次が %s（番号は続ける。消した番号を詰めない）", docFile, want, in.id)
		}
		for _, r := range ref.FindAllStringSubmatch(l, -1) {
			in.tests = append(in.tests, r[1])
		}
		if len(in.tests) == 0 {
			return nil, fmt.Errorf("%s: %s を守るテストが無い", docFile, in.id)
		}
		out = append(out, in)
	}
	return out, nil
}

// sums は「不変条件 ディレクトリ:テスト名 ハッシュ」の行を、表の順に返す。
func sums(root string, rows []invariant) ([]string, error) {
	dirs := map[string]map[string]string{}
	var out []string
	for _, in := range rows {
		for _, t := range in.tests {
			dir, name, _ := strings.Cut(t, ":")
			if dirs[dir] == nil {
				fs, err := testFuncs(filepath.Join(root, dir))
				if err != nil {
					return nil, fmt.Errorf("%s: %w", in.id, err)
				}
				dirs[dir] = fs
			}
			h, ok := dirs[dir][name]
			if !ok {
				return nil, fmt.Errorf("%s: %s が無い（消したか、名前を変えたか、ビルドの条件が付いている）", in.id, t)
			}
			out = append(out, in.id+" "+t+" "+h)
		}
	}
	return out, nil
}

// ci は CI の go test が読むファイルを選ぶ条件（Linux、-race）。//go:build と、_windows などのファイル名の両方を見る。
var ci = build.Context{GOOS: "linux", GOARCH: "amd64", Compiler: "gc", CgoEnabled: true, BuildTags: []string{"race"}, ReleaseTags: build.Default.ReleaseTags}

// testFuncs は dir のテストの関数と、その本体のハッシュ。CI で動かないファイルは数えない。
// 契約テスト（storagetest）は普通のファイルにあるので、_test.go に限らない。
func testFuncs(dir string) (map[string]string, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("%s に Go のファイルが無い", dir)
	}
	out := map[string]string{}
	for _, name := range files {
		if ok, err := ci.MatchFile(dir, filepath.Base(name)); err != nil {
			return nil, err
		} else if !ok {
			continue
		}
		src, err := os.ReadFile(name) // #nosec G304 -- リポジトリの中のファイル
		if err != nil {
			return nil, err
		}
		fset := token.NewFileSet()
		// 注釈は読まない（変えてもハッシュは変わらない）。
		f, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || !strings.HasPrefix(strings.ToLower(fn.Name.Name), "test") {
				continue
			}
			// 大文字の Test は、_test.go に無ければ go test が動かさない。
			if strings.HasPrefix(fn.Name.Name, "Test") && !strings.HasSuffix(name, "_test.go") {
				continue
			}
			var b bytes.Buffer
			if err := printer.Fprint(&b, token.NewFileSet(), fn); err != nil {
				return nil, err
			}
			out[fn.Name.Name] = fmt.Sprintf("%x", sha256.Sum256(b.Bytes()))[:16]
		}
	}
	return out, nil
}
