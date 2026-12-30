package entstore_test

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/imohiyoko/iam/adapters/entitlements/storetest"
	iamsqlite "github.com/imohiyoko/iam/adapters/storage/sqlite"
	"github.com/imohiyoko/iam/adapters/storage/sqlite/entstore"
	"github.com/imohiyoko/iam/entitlements"
)

func open(t *testing.T, path string) *entstore.Store {
	t.Helper()
	s, err := entstore.Open(context.Background(), path, entstore.Options{AutoMigrate: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestContract(t *testing.T) {
	storetest.Run(t, func(t *testing.T) entitlements.Store { return open(t, filepath.Join(t.TempDir(), "ent.db")) })
}

// IAM の Storage と同じファイルに置いても、マイグレーションの版の表が分かれていて、どちらも開ける。
func TestSameFileAsIAMStorage(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "iam.db")
	iam, err := iamsqlite.Open(ctx, path, iamsqlite.Options{AutoMigrate: true})
	if err != nil {
		t.Fatal(err)
	}
	defer iam.DB().Close()
	s := open(t, path)
	if _, err := entstore.New(ctx, iam.DB(), iam.DB(), entstore.Options{}); err != nil {
		t.Fatalf("entitlements migrations are pending on the shared file: %v", err)
	}
	if _, err := iamsqlite.Open(ctx, path, iamsqlite.Options{}); err != nil {
		t.Fatalf("IAM migrations are pending after entitlements migrated: %v", err)
	}
	var n int
	if err := s.DB().QueryRowContext(ctx, `SELECT count(*) FROM `+entstore.VersionTable).Scan(&n); err != nil || n == 0 {
		t.Fatalf("version table: n=%d err=%v", n, err)
	}
}
