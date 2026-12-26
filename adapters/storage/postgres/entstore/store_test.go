package entstore_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"net/url"
	"os"
	"testing"

	"github.com/imohiyoko/iam/adapters/entitlements/storetest"
	iampg "github.com/imohiyoko/iam/adapters/storage/postgres"
	"github.com/imohiyoko/iam/adapters/storage/postgres/entstore"
	"github.com/imohiyoko/iam/entitlements"
)

// 試験は IAM_TEST_POSTGRES（postgres://... 。CREATEDB の権限）があるときだけ動く。試験ごとに DB を作って消す。
func testDSN(t *testing.T) string {
	t.Helper()
	base := os.Getenv("IAM_TEST_POSTGRES")
	if base == "" {
		t.Skip("IAM_TEST_POSTGRES is not set")
	}
	admin, err := sql.Open("pgx", base)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	name := "iam_test_ent_" + hex.EncodeToString(b)
	if _, err := admin.Exec(`CREATE DATABASE ` + name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		admin, err := sql.Open("pgx", base)
		if err != nil {
			return
		}
		defer admin.Close()
		_, _ = admin.Exec(`DROP DATABASE IF EXISTS ` + name + ` WITH (FORCE)`)
	})
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	q := u.Query()
	q.Del("dbname")
	q.Del("database")
	u.RawQuery = q.Encode()
	return u.String()
}

func open(t *testing.T, dsn string) *entstore.Store {
	t.Helper()
	s, err := entstore.Open(context.Background(), dsn, entstore.Options{AutoMigrate: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestContract(t *testing.T) {
	storetest.Run(t, func(t *testing.T) entitlements.Store { return open(t, testDSN(t)) })
}

// IAM の Storage と同じ DB に置いても、マイグレーションの版の表が分かれていて、どちらも開ける。
func TestSameDatabaseAsIAMStorage(t *testing.T) {
	ctx := context.Background()
	dsn := testDSN(t)
	iam, err := iampg.Open(ctx, dsn, iampg.Options{AutoMigrate: true})
	if err != nil {
		t.Fatal(err)
	}
	defer iam.Close()
	open(t, dsn)
	if _, err := entstore.New(ctx, iam.DB(), entstore.Options{}); err != nil {
		t.Fatalf("entitlements migrations are pending on the shared database: %v", err)
	}
	again, err := iampg.Open(ctx, dsn, iampg.Options{})
	if err != nil {
		t.Fatalf("IAM migrations are pending after entitlements migrated: %v", err)
	}
	_ = again.Close()
}
