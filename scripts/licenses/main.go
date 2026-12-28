// Command licenses は、ビルドしたバイナリに入っている依存先のライセンス文を 1 つのテキストに集める。
// 配布物（公式イメージとリリース）に入れる（design.md 13.8）。
//
//	go run ./scripts/licenses -o THIRD_PARTY_LICENSES.txt [-web licenses.txt]... binary...
//
// 依存の一覧は go.mod ではなくバイナリに埋め込まれたビルド情報から読むので、`iam build` で選んだ構成のとおりになる。
// ライセンス文は Go のモジュールキャッシュから読む。ライセンス文が見つからない依存があれば失敗する。
package main

import (
	"bytes"
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// ownModule は自分のモジュール。リポジトリの LICENSE で配るので一覧に入れない。
const ownModule = "github.com/imohiyoko/iam"

// licenseFile は集めるファイルの名前（LICENSE、LICENSE-MIT、COPYING.txt、NOTICE など）。license.go のようなソースは除く。
var licenseFile = regexp.MustCompile(`(?i)^(un)?(licen[cs]e|copying|copyright|notice|patents)([-._].*)?$`)

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(s string) error { *m = append(*m, s); return nil }

// component は一覧の 1 項目。
type component struct {
	name  string
	files []file
}

type file struct {
	name string
	text []byte
}

func main() {
	var web multiFlag
	out := flag.String("o", "THIRD_PARTY_LICENSES.txt", "出力するファイル")
	flag.Var(&web, "web", "画面のビルドが出したライセンスの一覧（複数回指定できる）")
	flag.Parse()
	if err := run(*out, web, flag.Args()); err != nil {
		fmt.Fprintln(os.Stderr, "licenses:", err)
		os.Exit(1)
	}
}

func run(out string, web, binaries []string) error {
	if len(binaries) == 0 {
		return errors.New("binary required")
	}
	mods, err := modules(binaries)
	if err != nil {
		return err
	}
	goroot, err := goOutput("env", "GOROOT")
	if err != nil {
		return err
	}
	std, err := collect("Go standard library and runtime", os.DirFS(strings.TrimSpace(string(goroot))), false)
	if err != nil {
		return err
	}
	comps := []component{std}
	for _, m := range mods {
		dir, err := moduleDir(m)
		if err != nil {
			return err
		}
		c, err := collect(m, os.DirFS(dir), true)
		if err != nil {
			return err
		}
		comps = append(comps, c)
	}
	var webTexts []file
	for _, p := range web {
		b, err := os.ReadFile(p) // #nosec G304 -- ビルドする人が指定するファイル
		if err != nil {
			return err
		}
		// 本人の画面と運営者の画面の依存が同じなら 1 度だけ載せる
		if !slices.ContainsFunc(webTexts, func(f file) bool { return bytes.Equal(f.text, b) }) {
			webTexts = append(webTexts, file{name: p, text: b})
		}
	}
	return os.WriteFile(out, render(comps, webTexts), 0o644) // #nosec G306 -- 配布するファイル。誰でも読める
}

// modules はバイナリに入っているモジュール（path@version）を重複なく返す。
func modules(binaries []string) ([]string, error) {
	var mods []string
	for _, b := range binaries {
		info, err := buildinfo.ReadFile(b)
		if err != nil {
			return nil, err
		}
		for _, d := range info.Deps {
			if d.Path == ownModule || strings.HasPrefix(d.Path, ownModule+"/") {
				continue
			}
			if d.Replace != nil {
				d = d.Replace
			}
			mods = append(mods, d.Path+"@"+d.Version)
		}
	}
	slices.Sort(mods)
	return slices.Compact(mods), nil
}

func moduleDir(mod string) (string, error) {
	b, err := goOutput("mod", "download", "-json", mod)
	if err != nil {
		return "", err
	}
	var m struct{ Dir string }
	if err := json.Unmarshal(b, &m); err != nil {
		return "", err
	}
	if m.Dir == "" {
		return "", fmt.Errorf("%s: module directory not found", mod)
	}
	return m.Dir, nil
}

func goOutput(args ...string) ([]byte, error) {
	cmd := exec.Command("go", args...) // #nosec G204 -- 引数はバイナリのビルド情報から作る
	cmd.Stderr = os.Stderr
	b, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go %s: %w", strings.Join(args, " "), err)
	}
	return b, nil
}

// collect は fsys のライセンス文を集める。deep なら、別の人のコードを取り込んだディレクトリのものも集める。
func collect(name string, fsys fs.FS, deep bool) (component, error) {
	c := component{name: name}
	root := false
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		base := d.Name()
		if d.IsDir() {
			// バイナリに入らないディレクトリ
			if p != "." && (!deep || base == "testdata" || base == "vendor" || strings.HasPrefix(base, "_") || strings.HasPrefix(base, ".")) {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || !licenseFile.MatchString(base) || path.Ext(base) == ".go" {
			return nil
		}
		b, err := fs.ReadFile(fsys, p)
		if err != nil {
			return err
		}
		root = root || path.Dir(p) == "."
		c.files = append(c.files, file{name: p, text: b})
		return nil
	})
	if err != nil {
		return c, err
	}
	if !root {
		return c, fmt.Errorf("%s: license file not found", name)
	}
	return c, nil
}

func render(comps []component, web []file) []byte {
	var b bytes.Buffer
	b.WriteString("Third-party licenses\n\nThis distribution includes the following third-party software.\n")
	for _, c := range comps {
		for _, f := range c.files {
			section(&b, c.name+" ("+f.name+")", f.text)
		}
	}
	for _, f := range web {
		section(&b, "JavaScript in the embedded screens ("+filepath.ToSlash(f.name)+")", f.text)
	}
	return b.Bytes()
}

func section(b *bytes.Buffer, title string, text []byte) {
	line := strings.Repeat("=", 80)
	fmt.Fprintf(b, "\n%s\n%s\n%s\n\n%s\n", line, title, line, bytes.TrimSpace(bytes.ReplaceAll(text, []byte("\r\n"), []byte("\n"))))
}
