package main

import (
	"os"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

func TestCollect(t *testing.T) {
	c, err := collect("example.com/m@v1.0.0", fstest.MapFS{
		"LICENSE":                    {Data: []byte("root")},
		"NOTICE.txt":                 {Data: []byte("notice")},
		"license.go":                 {Data: []byte("package m")},
		"licenses/x.txt":             {Data: []byte("no")},
		"internal/copied/COPYING":    {Data: []byte("copied")},
		"testdata/LICENSE":           {Data: []byte("no")},
		"vendor/example.com/COPYING": {Data: []byte("no")},
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range c.files {
		names = append(names, f.name)
	}
	if want := []string{"LICENSE", "NOTICE.txt", "internal/copied/COPYING"}; !slices.Equal(names, want) {
		t.Fatalf("files = %v, want %v", names, want)
	}
}

// ライセンス文の無い依存は、黙って抜かさずに失敗する。
func TestCollectMissing(t *testing.T) {
	if _, err := collect("example.com/m@v1.0.0", fstest.MapFS{"README.md": {}, "sub/LICENSE": {}}, true); err == nil {
		t.Fatal("want an error")
	}
}

// 自分のモジュールは一覧に入れない。テストのバイナリ自身を読む。
func TestModulesSkipsOwn(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	mods, err := modules([]string{exe, exe})
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range mods {
		if strings.HasPrefix(m, ownModule) {
			t.Fatalf("own module listed: %s", m)
		}
	}
}

func TestRender(t *testing.T) {
	out := string(render([]component{{name: "example.com/m@v1.0.0", files: []file{{"LICENSE", []byte("MIT\r\ntext\r\n")}}}},
		[]file{{"web.txt", []byte("react")}}))
	for _, want := range []string{"example.com/m@v1.0.0 (LICENSE)", "MIT\ntext\n", "web.txt", "react"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
}
