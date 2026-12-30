package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const body = "package x\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) {\n\tif 1 != 1 {\n\t\tt.Fatal()\n\t}\n}\n"

func repo(t *testing.T, test string) string {
	t.Helper()
	root := t.TempDir()
	var doc strings.Builder
	for i := range minInvariants {
		fmt.Fprintf(&doc, "| I%d | 条件 | `x:TestA` |\n", i+1)
	}
	put(t, root, docFile, doc.String())
	put(t, root, "x/x_test.go", test)
	return root
}

func put(t *testing.T, root, name, s string) {
	t.Helper()
	p := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestDetectsWeakenedTests(t *testing.T) {
	for name, c := range map[string]struct {
		test string
		ok   bool
	}{
		"unchanged":     {body, true},
		"comment only":  {strings.Replace(body, "\tif", "\t// 説明\n\n\tif", 1), true},
		"formatting":    {strings.Replace(body, "\tif", "\n\t if", 1), true},
		"removed":       {"package x\n", false},
		"renamed":       {strings.Replace(body, "TestA", "TestB", 1), false},
		"weakened":      {strings.Replace(body, "t.Fatal()", "t.Log()", 1), false},
		"skipped":       {strings.Replace(body, "\tif", "\tt.Skip()\n\tif", 1), false},
		"build tag":     {"//go:build never\n\n" + body, false},
		"race excluded": {"//go:build !race\n\n" + body, false},
	} {
		t.Run(name, func(t *testing.T) {
			root := repo(t, body)
			if err := run(root, true); err != nil {
				t.Fatal(err)
			}
			put(t, root, "x/x_test.go", c.test)
			if err := run(root, false); (err == nil) != c.ok {
				t.Fatalf("run = %v, want ok %v", err, c.ok)
			}
		})
	}
}

func TestDetectsFilesOutsideCI(t *testing.T) {
	for _, name := range []string{"x/x_windows_test.go", "x/x.go"} {
		root := repo(t, body)
		if err := run(root, true); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(filepath.Join(root, "x/x_test.go"), filepath.Join(root, name)); err != nil {
			t.Fatal(err)
		}
		if err := run(root, false); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestDetectsMissingRows(t *testing.T) {
	root := repo(t, body)
	b, _ := os.ReadFile(filepath.Join(root, docFile))
	rows := strings.SplitAfter(string(b), "\n")
	for name, doc := range map[string]string{
		"last row removed":   strings.Join(rows[:minInvariants-1], ""),
		"middle row removed": strings.Join(append(append([]string{}, rows[:3]...), rows[4:]...), "") + "| I17 | 条件 | `x:TestA` |\n",
		"no test":            strings.Replace(string(b), "`x:TestA`", "なし", 1),
	} {
		put(t, root, docFile, doc)
		if err := run(root, true); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
