package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/imohiyoko/iam/adapters/storage/sqlite/entstore"
	"github.com/imohiyoko/iam/server/config"
)

// フィーチャー entitlements を有効にすると、省略した entitlements.storage は IAM の storage と同じ DB に
// entitlements_ の表を作る（ADR 0131）。有効にしなければ開かない。
func TestBuildOpensEntitlementsStorage(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "iam.db")
	if err := run(context.Background(), []string{"keys", "generate", "-out", filepath.Join(dir, "keys.json")}, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	for _, on := range []bool{false, true} {
		features := "[org]"
		if on {
			features = "[org, entitlements]"
		}
		cfg, err := config.Parse([]byte(fmt.Sprintf("dev: true\nstorage: {driver: sqlite, path: %q}\nkeystore: {driver: file, path: %q}\nfeatures: %s\n",
			path, filepath.Join(dir, "keys.json"), features)))
		if err != nil {
			t.Fatal(err)
		}
		d, closeFn, err := build(context.Background(), cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		if (d.Entitlements != nil) != on {
			t.Fatalf("on=%v: entitlements storage %v", on, d.Entitlements)
		}
		closeFn()
		// 自動で適用しなければ、未適用のマイグレーションがあると開けない。
		es, err := entstore.Open(context.Background(), path, entstore.Options{})
		if (err == nil) != on {
			t.Fatalf("on=%v: entitlements migrations applied=%v (%v)", on, err == nil, err)
		}
		if es != nil {
			_ = es.Close()
		}
	}
}
