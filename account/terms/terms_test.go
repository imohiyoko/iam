package terms

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/imohiyoko/iam/shared/port"
)

func TestNormalize(t *testing.T) {
	ok := Input{Document: "terms_of_service", Version: " 2026-01 ", Title: "利用規約", URL: "https://example.com/terms?v=1", SHA256: strings.Repeat("AB", 32)}
	got, err := ok.normalize()
	if err != nil || got.Version != "2026-01" || got.SHA256 != strings.Repeat("ab", 32) {
		t.Fatalf("normalize = %+v, %v", got, err)
	}
	for name, change := range map[string]func(*Input){
		"document empty":     func(in *Input) { in.Document = "" },
		"document uppercase": func(in *Input) { in.Document = "Terms" },
		"version empty":      func(in *Input) { in.Version = "  " },
		"version control":    func(in *Input) { in.Version = "1\n2" },
		"title too long":     func(in *Input) { in.Title = strings.Repeat("あ", maxTitle+1) },
		"title not utf-8":    func(in *Input) { in.Title = "\xff" },
		"hash short":         func(in *Input) { in.SHA256 = "abcd" },
		"url http":           func(in *Input) { in.URL = "http://example.com/" },
		"url javascript":     func(in *Input) { in.URL = "javascript:alert(1)" },
		"url no host":        func(in *Input) { in.URL = "https:///terms" },
		"url userinfo":       func(in *Input) { in.URL = "https://user:pw@example.com/" },
		"url too long":       func(in *Input) { in.URL = "https://example.com/" + strings.Repeat("a", maxURL) },
	} {
		in := ok
		change(&in)
		if _, err := in.normalize(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
}

// 今の版は、文書ごとに、取り下げておらず効き始めているもののうち、いちばん新しいもの。
func TestCurrent(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	at := func(d time.Duration) time.Time { return now.Add(d) }
	retired := now
	vs := []port.TermsVersion{
		{ID: "p2", Document: "privacy", EffectiveAt: at(time.Second)},
		{ID: "p1", Document: "privacy", EffectiveAt: now},
		{ID: "t3", Document: "terms", EffectiveAt: at(-time.Hour), RetiredAt: &retired},
		{ID: "t2", Document: "terms", EffectiveAt: at(-2 * time.Hour)},
		{ID: "t1", Document: "terms", EffectiveAt: at(-3 * time.Hour)},
		{ID: "x1", Document: "withdrawn", EffectiveAt: at(-time.Hour), RetiredAt: &retired},
	}
	var got []string
	for _, v := range Current(vs, now) {
		got = append(got, v.ID)
	}
	if strings.Join(got, ",") != "p1,t2" {
		t.Errorf("Current = %v, want [p1 t2]", got)
	}
}
