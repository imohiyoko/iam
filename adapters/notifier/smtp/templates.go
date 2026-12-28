package smtp

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	htmltemplate "html/template"
	"io/fs"
	"os"
	"regexp"
	"strings"
	texttemplate "text/template"
	"unicode"
)

// 文面のテンプレート。ファイル名は <種類>.<言語>.txt で、1行目が "Subject: 件名"、空行の後が本文（text/template）。
// 同じ名前の .html があれば、HTML の本文（html/template）も付ける。template_dir のファイルは組み込みのものに優先し、
// 種類と言語を足すこともできる。使える値は message.go の data。
//
//go:embed templates
var embedded embed.FS

var nameRE = regexp.MustCompile(`^([a-z_]+)\.([A-Za-z0-9-]+)\.(txt|html)$`)

type entry struct {
	subject, text *texttemplate.Template
	html          *htmltemplate.Template
}

// templates は「種類.言語（小文字）」ごとの文面。
type templates map[string]*entry

func loadTemplates(dir string) (templates, error) {
	t := templates{}
	sub, err := fs.Sub(embedded, "templates")
	if err != nil {
		return nil, err
	}
	if err := t.load(sub, "built-in"); err != nil {
		return nil, err
	}
	if dir != "" {
		if err := t.load(os.DirFS(dir), dir); err != nil {
			return nil, err
		}
	}
	// 一度描いて、テンプレートの誤りを起動時に見つける。値のある・なしの両方を通す。
	full := data{Product: "p", Code: "123456", Link: "https://example.com/#t", Org: "o", AccountURL: "https://example.com/", Category: "c", ExpiresAt: "x"}
	for k, e := range t {
		if e.text == nil {
			return nil, fmt.Errorf("notifier smtp: template %s has .html but no .txt", k)
		}
		for _, v := range []data{full, {Product: "p"}} {
			if _, _, _, err := e.render(v); err != nil {
				return nil, fmt.Errorf("notifier smtp: template %s: %w", k, err)
			}
		}
	}
	return t, nil
}

func (t templates) load(fsys fs.FS, from string) error {
	files, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return fmt.Errorf("notifier smtp: templates: %w", err)
	}
	for _, f := range files {
		m := nameRE.FindStringSubmatch(f.Name())
		if m == nil || f.IsDir() {
			if f.IsDir() || strings.HasPrefix(f.Name(), ".") {
				continue // Kubernetes の ConfigMap は "..data" などを置く
			}
			return fmt.Errorf("notifier smtp: %s: %q is not <type>.<locale>.txt or .html", from, f.Name())
		}
		src, err := fs.ReadFile(fsys, f.Name())
		if err != nil {
			return fmt.Errorf("notifier smtp: templates: %w", err)
		}
		k := m[1] + "." + strings.ToLower(m[2])
		if t[k] == nil {
			t[k] = &entry{}
		}
		if err := t[k].parse(m[3], string(src)); err != nil {
			return fmt.Errorf("notifier smtp: %s: %s: %w", from, f.Name(), err)
		}
	}
	return nil
}

func (e *entry) parse(ext, src string) (err error) {
	if ext == "html" {
		e.html, err = htmltemplate.New("html").Parse(src)
		return err
	}
	head, body, _ := strings.Cut(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	subject, ok := strings.CutPrefix(head, "Subject: ")
	body, blank := strings.CutPrefix(body, "\n")
	if !ok || !blank || strings.TrimSpace(subject) == "" {
		return errors.New(`must start with a "Subject: " line and a blank line`)
	}
	if e.subject, err = texttemplate.New("subject").Parse(subject); err != nil {
		return err
	}
	e.text, err = texttemplate.New("text").Parse(body)
	return err
}

// find は言語の完全一致、言語だけの一致（ja-JP → ja）、既定の言語、英語の順に探す。
func (t templates) find(typ, locale, def string) (*entry, bool) {
	locale = strings.ToLower(locale)
	base, _, _ := strings.Cut(locale, "-")
	for _, l := range []string{locale, base, strings.ToLower(def), "en"} {
		if e, ok := t[typ+"."+l]; ok && l != "" {
			return e, true
		}
	}
	return nil, false
}

func (t templates) hasLocale(l string) bool {
	for k := range t {
		if strings.HasSuffix(k, "."+strings.ToLower(l)) {
			return true
		}
	}
	return false
}

func (e *entry) render(v data) (subject, text, html string, err error) {
	var b bytes.Buffer
	if err := e.subject.Execute(&b, v); err != nil {
		return "", "", "", err
	}
	// 件名はヘッダーなので、改行と制御文字を空白にする。
	subject = strings.Join(strings.FieldsFunc(b.String(), func(r rune) bool { return r <= 0x20 || !printable(r) }), " ")
	b.Reset()
	if err := e.text.Execute(&b, v); err != nil {
		return "", "", "", err
	}
	text = b.String()
	if e.html != nil {
		b.Reset()
		if err := e.html.Execute(&b, v); err != nil {
			return "", "", "", err
		}
		html = b.String()
	}
	return subject, text, html, nil
}

// printable は見える文字と空白。制御文字と、向きを変える・見えない書式文字を除く。
func printable(r rune) bool { return unicode.IsPrint(r) || unicode.IsSpace(r) }
