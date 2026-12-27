package main

import (
	"bufio"
	"context"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zalando/go-keyring"

	"github.com/imohiyoko/iam/cli"
)

func TestLockExcludesAndReleases(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "p.lock")
	unlock, err := lock(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	if _, err := lock(ctx, path); err != errCanceled {
		t.Fatalf("second lock: %v", err)
	}
	unlock()
	again, err := lock(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	again()
}

func TestKeyring(t *testing.T) {
	keyring.MockInit()
	k := osKeyring{}
	if _, err := k.Get("a"); err != cli.ErrNoSecret {
		t.Fatalf("missing: %v", err)
	}
	if err := k.Delete("a"); err != nil {
		t.Fatalf("delete missing: %v", err)
	}
	if err := k.Set("a", "v"); err != nil {
		t.Fatal(err)
	}
	if v, err := k.Get("a"); v != "v" || err != nil {
		t.Fatalf("get: %q %v", v, err)
	}
	if err := k.Delete("a"); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Get("a"); err != cli.ErrNoSecret {
		t.Fatalf("after delete: %v", err)
	}
}

func TestPasswordStdinReadsLines(t *testing.T) {
	p := &prompt{stdin: true, in: bufio.NewReader(strings.NewReader("pass word \r\n123456"))}
	if s, err := p.Secret(context.Background(), ""); s != "pass word " || err != nil {
		t.Fatalf("password: %q %v", s, err)
	}
	if s, err := p.Line(context.Background(), ""); s != "123456" || err != nil {
		t.Fatalf("code: %q %v", s, err)
	}
	if _, err := p.Line(context.Background(), ""); err == nil {
		t.Fatal("read past the end")
	}
	// 改行が届かなくても中断できる。
	r, w := io.Pipe()
	defer w.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := (&prompt{stdin: true, in: bufio.NewReader(r)}).Secret(ctx, ""); err != errCanceled {
		t.Fatalf("canceled: %v", err)
	}
}
