// contracts は、OpenAPI のほかに約束しているもの（VERSIONING.md）の一覧 api/contracts.txt を、コードから作る CI 用のコマンド。
//
//	go run ./scripts/contracts              # 作り直す
//	go run ./scripts/contracts -base HEAD^  # 一覧がコードと合っているかと、元のコミットから消えた行が無いかを確かめる
//
// 1 行が 1 つの約束（Webhook の本文の項目、監査ログのイベントの種類、トークンのクレーム、設定の項目、コマンドの引数、フィーチャーの名前）。
// 行が増えるのは足すだけの変更、行が消える・型が変わるのは壊れる変更。消えた行があるのに、CHANGELOG.md の「未公開」に壊れる変更の行
// （「**変更**：」か「### 壊れる変更」の下）が増えていなければ失敗する。
//
// 見つけるのは名前と型だけ。値の意味の変化は見つけられないので、人が見る。
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
)

const (
	file      = "api/contracts.txt"
	changelog = "CHANGELOG.md"
	header    = `# OpenAPI のほかに約束しているもの（VERSIONING.md）。go run ./scripts/contracts が作る。手で直さない。
# 行が消えるか型が変わるのは壊れる変更で、CHANGELOG.md に書く。
`
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "contracts:", err)
		}
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	fl := flag.NewFlagSet("contracts", flag.ContinueOnError)
	base := fl.String("base", "", "比べる元のコミット。空なら比べずに一覧を作り直す")
	if err := fl.Parse(args); err != nil {
		return err
	}
	lines, err := collect(".")
	if err != nil {
		return err
	}
	now := header + strings.Join(lines, "\n") + "\n"
	if *base == "" {
		return os.WriteFile(file, []byte(now), 0o644) // #nosec G306 -- リポジトリに置く一覧
	}
	have, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	if string(have) != now {
		return fmt.Errorf("%s がコードと合っていない。go run ./scripts/contracts で作り直す", file)
	}
	old, err := show(*base, file)
	if err != nil {
		return err
	}
	gone := removed(old, now)
	if len(gone) == 0 {
		fmt.Fprintln(out, "壊れる変更はありません")
		return nil
	}
	fmt.Fprintf(out, "消えたか、形の変わった約束が %d 件あります\n\n%s\n\n", len(gone), strings.Join(gone, "\n"))
	before, err := show(*base, changelog)
	if err != nil {
		return err
	}
	after, err := os.ReadFile(changelog)
	if err != nil {
		return err
	}
	declared := removed(strings.Join(breaking(string(after)), "\n"), before)
	if len(declared) == 0 {
		return fmt.Errorf("壊さない形に直すか、わざと壊すなら %s の「未公開」に「**変更**：」で、何が変わり、使う側が何をすればよいかを書いてください", changelog)
	}
	fmt.Fprintf(out, "%s に書いてあるので通します\n\n%s\n", changelog, strings.Join(declared, "\n"))
	return nil
}

// show は base のコミットの name の中身。そのコミットに無ければ空。
func show(base, name string) (string, error) {
	if out, err := exec.Command("git", "rev-parse", "--verify", "--quiet", base+"^{commit}").CombinedOutput(); err != nil { // #nosec G204 -- CI が渡すコミット
		return "", fmt.Errorf("%s が無い（CI では checkout の fetch-depth: 2 が要る）: %s", base, out)
	}
	if exec.Command("git", "cat-file", "-e", base+":"+name).Run() != nil { // #nosec G204 -- 同上
		return "", nil
	}
	out, err := exec.Command("git", "show", base+":"+name).Output() // #nosec G204 -- 同上
	return string(out), err
}

// removed は old にあって now に無い行（# で始まる行と空行は除く）。
func removed(old, now string) []string {
	have := map[string]bool{}
	for l := range strings.Lines(now) {
		have[strings.TrimSpace(l)] = true
	}
	var out []string
	for l := range strings.Lines(old) {
		l = strings.TrimSpace(l)
		if l != "" && !strings.HasPrefix(l, "#") && !have[l] {
			out = append(out, l)
		}
	}
	return out
}

// breaking は、変更の記録の「未公開」にある壊れる変更の行。
func breaking(s string) []string {
	var out []string
	unreleased, section := false, false
	for l := range strings.Lines(s) {
		l = strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(l, "## "):
			unreleased, section = strings.HasPrefix(l, "## 未公開"), false
		case strings.HasPrefix(l, "### "):
			section = l == "### 壊れる変更"
		case unreleased && (strings.HasPrefix(l, "- **変更**") || section && strings.HasPrefix(l, "- ")):
			out = append(out, l)
		}
	}
	return out
}

// collect は root のコードから、約束の一覧を名前の順に返す。
func collect(root string) ([]string, error) {
	out := shapes()
	for _, f := range []func(string) ([]string, error){features, events, claims, commands} {
		ls, err := f(root)
		if err != nil {
			return nil, err
		}
		out = append(out, ls...)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}
