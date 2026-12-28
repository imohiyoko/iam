package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/imohiyoko/iam/authn/userimport"
	"github.com/imohiyoko/iam/server/app"
)

// importResult は -out に書く 1 行。メールアドレスとハッシュは書かない。
type importResult struct {
	File     string `json:"file"`
	Position int    `json:"position"`
	userimport.Result
	Notes []string `json:"notes,omitempty"`
}

// usersCmd は `iam users import`（ADR 0154）。他の認証基盤から書き出したファイルを読み、利用者をパスワードのハッシュごと取り込む。
func usersCmd(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	const use = "usage: iam users import -config iam.yaml [-format jsonl|keycloak|auth0] [-out results.jsonl] [-dry-run] [-realm slug] <file> [<file>...]"
	if len(args) == 0 || args[0] != "import" {
		return errors.New(use)
	}
	fs := flag.NewFlagSet("users import", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", userimport.FormatJSONL, "ファイルの形式（"+strings.Join(userimport.Formats, "、")+"）")
	out := fs.String("out", "", "1 人ずつの結果（前の ID と iam の ID の対応）を書き出すファイル（既にあれば失敗する）")
	dry := fs.Bool("dry-run", false, "書き込まずに、ファイルの形とハッシュの形式だけを確かめる（アドレスが使われているかは見ない）")
	realmSlug := fs.String("realm", "", "既定以外の realm の slug（複数 realm。空なら既定の realm）")
	cfg, err := loadConfig(fs, args[1:])
	if err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return errors.New(use)
	}
	// flag は最初のファイルの後ろのフラグを読まない。後ろに -dry-run と書いた人の取り込みを、本当に行わない。
	for _, name := range fs.Args() {
		if strings.HasPrefix(name, "-") {
			return fmt.Errorf("%s: put flags before the files\n%s", name, use)
		}
		if _, err := os.Stat(name); err != nil { // #nosec G703 -- 運営者が指定するファイル
			return err
		}
	}
	if !slices.Contains(userimport.Formats, *format) {
		return fmt.Errorf("unknown -format %q\n%s", *format, use)
	}
	load := func(_ context.Context, es []userimport.Entry) ([]userimport.Result, error) {
		rs := make([]userimport.Result, len(es))
		for i, e := range es {
			rs[i] = userimport.Result{ExternalID: e.ExternalID, Error: userimport.Check(e)}
		}
		return rs, nil
	}
	if !*dry {
		var a *app.App
		a, closeFn, err := openApp(ctx, cfg, stdout, stderr)
		if err != nil {
			return err
		}
		defer closeFn()
		if *realmSlug != "" {
			if a, err = a.RealmApp(*realmSlug); err != nil {
				return err
			}
		}
		load = a.ImportUsers
	}
	if *format == userimport.FormatAuth0 {
		fmt.Fprintln(stderr, "warning: the Auth0 password export does not say who is blocked. Mark them with \"blocked\": true first (docs/operations.md, section 10), or they will be able to sign in")
	}
	im := &importer{load: load, stdout: stdout, failed: map[string]int{}, notes: map[string]int{}}
	if *out != "" {
		f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 G703 -- 運営者が指定するファイル
		if err != nil {
			return err
		}
		defer f.Close()
		im.out = json.NewEncoder(f)
	}
	for _, name := range fs.Args() {
		if err := im.file(ctx, *format, name); err != nil {
			im.summary(*dry)
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	im.summary(*dry)
	if im.total != im.ok {
		return fmt.Errorf("%d of %d users were not imported", im.total-im.ok, im.total)
	}
	return nil
}

// importer は読み取った人を束にして取り込み、結果を書き出す。
type importer struct {
	load          func(context.Context, []userimport.Entry) ([]userimport.Result, error)
	stdout        io.Writer
	out           *json.Encoder
	batch         []userimport.Item
	total, ok     int
	failed, notes map[string]int
}

func (im *importer) file(ctx context.Context, format, name string) error {
	f, err := os.Open(name) // #nosec G304 G703 -- 運営者が指定するファイル
	if err != nil {
		return err
	}
	defer f.Close()
	var ferr error // 取り込みか結果の書き出しの失敗。残りは流さない
	perr := userimport.Parse(format, f, func(it userimport.Item) error {
		im.batch = append(im.batch, it)
		if len(im.batch) < userimport.MaxBatch {
			return nil
		}
		ferr = im.flush(ctx, name)
		return ferr
	})
	if ferr != nil {
		return ferr
	}
	// 途中で壊れていても、読めたところまでは取り込む（もう一度流せば email_exists になるだけなので、続きから進む）。
	if err := im.flush(ctx, name); err != nil {
		return err
	}
	return perr
}

func (im *importer) flush(ctx context.Context, name string) error {
	if len(im.batch) == 0 {
		return nil
	}
	batch := im.batch
	im.batch = nil
	es := make([]userimport.Entry, len(batch))
	for i, it := range batch {
		es[i] = it.Entry
	}
	rs, err := im.load(ctx, es)
	if err != nil {
		return err
	}
	for i, r := range rs {
		it := batch[i]
		im.total++
		if r.Error == "" {
			im.ok++
		} else {
			im.failed[r.Error]++
			fmt.Fprintf(im.stdout, "%s:%d: %s\n", name, it.Position, r.Error)
		}
		for _, n := range it.Notes {
			im.notes[n]++
		}
		if im.out != nil {
			if err := im.out.Encode(importResult{File: name, Position: it.Position, Result: r, Notes: it.Notes}); err != nil {
				return fmt.Errorf("write results (run the same files again to get every user_id): %w", err)
			}
		}
	}
	return ctx.Err()
}

func (im *importer) summary(dry bool) {
	what := "imported"
	if dry {
		what = "importable (dry run, nothing written)"
	}
	fmt.Fprintf(im.stdout, "%d of %d users %s\n", im.ok, im.total, what)
	for _, m := range []map[string]int{im.failed, im.notes} {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			fmt.Fprintf(im.stdout, "  %-34s %d\n", k, m[k])
		}
	}
}
