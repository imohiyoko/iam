// Package entstore は entitlements の Storage のポート（entitlements.Store）の SQLite の実装（ADR 0131）。
//
// IAM の Storage（親のパッケージ sqlite）とは別の実装で、表は entitlements_ の接頭辞、マイグレーションの版は別の表
// （entitlements_goose_db_version）に置く。IAM と同じ DB ファイルにも、別のファイルにも置ける。書き込みを含む
// トランザクションは BEGIN IMMEDIATE で直列化する（シートの数の確認と割り当てを同じトランザクションで行うため）。
// SQL は sqlc で作り、PostgreSQL の側には cmd/pgport で写す（このファイルを除く）。
package entstore

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"io/fs"

	"github.com/pressly/goose/v3"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	iamsqlite "github.com/imohiyoko/iam/adapters/storage/sqlite"
	"github.com/imohiyoko/iam/adapters/storage/sqlite/entstore/db"
	"github.com/imohiyoko/iam/entitlements"
	"github.com/imohiyoko/iam/shared/errs"
)

//go:embed migrations/*.sql
var migrations embed.FS

// VersionTable はマイグレーションの版の表。IAM の Storage の版の表と分ける。
const VersionTable = "entitlements_goose_db_version"

// Options は Open の追加の設定。
type Options struct {
	// AutoMigrate は起動時に未適用のマイグレーションを適用するか。false なら未適用があると失敗する。
	AutoMigrate bool
}

// Store は SQLite の entitlements.Store。
type Store struct {
	db *sql.DB
	ro *sql.DB // View 用（書き込みを拒む）
}

var _ entitlements.Store = (*Store)(nil)

// Open は path の DB を開く。IAM の Storage と同じファイルを指してもよい。
func Open(ctx context.Context, path string, opt Options) (*Store, error) {
	d, err := sql.Open("sqlite", iamsqlite.DSN(path))
	if err != nil {
		return nil, err
	}
	ro, err := sql.Open("sqlite", iamsqlite.ReadDSN(path))
	if err != nil {
		_ = d.Close()
		return nil, err
	}
	s, err := New(ctx, d, ro, opt)
	if err != nil {
		_ = errors.Join(ro.Close(), d.Close())
		return nil, err
	}
	return s, nil
}

// New は開いた DB を使う。d は iamsqlite.DSN の設定（BEGIN IMMEDIATE）、ro は同じファイルを iamsqlite.ReadDSN の設定で開いていること。
func New(ctx context.Context, d, ro *sql.DB, opt Options) (*Store, error) {
	p, err := Migrations(d)
	if err != nil {
		return nil, err
	}
	if opt.AutoMigrate {
		if _, err := p.Up(ctx); err != nil {
			return nil, err
		}
	} else if pending, err := p.HasPending(ctx); err != nil {
		return nil, err
	} else if pending {
		return nil, errors.New("entitlements sqlite: pending migrations; run `iam migrate`")
	}
	return &Store{db: d, ro: ro}, nil
}

// Migrations は goose のプロバイダを返す。
func Migrations(d *sql.DB) (*goose.Provider, error) {
	sub, err := fs.Sub(migrations, "migrations")
	if err != nil {
		return nil, err
	}
	return goose.NewProvider(goose.DialectSQLite3, d, sub, goose.WithTableName(VersionTable))
}

// DB は内部の *sql.DB を返す（テスト用）。
func (s *Store) DB() *sql.DB { return s.db }

// Close は DB を閉じる。
func (s *Store) Close() error { return errors.Join(s.ro.Close(), s.db.Close()) }

// Tx は fn を 1 つのトランザクションで実行する。
func (s *Store) Tx(ctx context.Context, fn func(context.Context, entitlements.Tx) error) error {
	return run(ctx, s.db, fn)
}

// View は fn を読むだけのトランザクションで実行する。書き込みのロックを取らず、1 つの時点の内容を読む（ADR 0166）。
func (s *Store) View(ctx context.Context, fn func(context.Context, entitlements.Tx) error) error {
	return run(ctx, s.ro, fn)
}

func run(ctx context.Context, d *sql.DB, fn func(context.Context, entitlements.Tx) error) (err error) {
	t, err := d.BeginTx(ctx, nil)
	if err != nil {
		return mapErr(err)
	}
	defer func() {
		if p := recover(); p != nil {
			_ = t.Rollback()
			panic(p)
		}
		if err != nil {
			_ = t.Rollback()
			return
		}
		err = mapErr(t.Commit())
	}()
	return fn(ctx, &tx{q: db.New(t)})
}

func mapErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return errs.Wrap(errs.KindNotFound, err, "not found")
	}
	var se *sqlite.Error
	if errors.As(err, &se) {
		switch se.Code() {
		case sqlite3.SQLITE_CONSTRAINT_UNIQUE, sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY:
			return errs.Wrap(errs.KindConflict, err, "unique constraint")
		case sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED:
			return errs.Wrap(errs.KindUnavailable, err, "database busy")
		}
	}
	return err
}
