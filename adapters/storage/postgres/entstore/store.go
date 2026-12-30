// Package entstore は entitlements の Storage のポート（entitlements.Store）の PostgreSQL の実装（ADR 0131）。
//
// IAM の Storage（親のパッケージ postgres）とは別の実装で、表は entitlements_ の接頭辞、マイグレーションの版は別の表
// （entitlements_goose_db_version）に置く。IAM と同じ DB にも、別の DB にも置ける。トランザクションは始めに
// entitlements 用の advisory lock を取って直列にする（IAM の Storage のトランザクションとは待ち合わせない）。
// repo.go と SQL は SQLite の側から cmd/pgport で作る。このファイルは手で書く。
package entstore

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"io/fs"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib" // database/sql のドライバ "pgx"
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"

	"github.com/imohiyoko/iam/adapters/storage/postgres/entstore/db"
	"github.com/imohiyoko/iam/adapters/storage/postgres/internal/pgtx"
	"github.com/imohiyoko/iam/entitlements"
	"github.com/imohiyoko/iam/shared/errs"
)

//go:embed migrations/*.sql
var migrations embed.FS

// VersionTable はマイグレーションの版の表。IAM の Storage の版の表と分ける。
const VersionTable = "entitlements_goose_db_version"

// txLockKey はトランザクションを直列化する advisory lock の鍵（"ent" の ASCII）。IAM の Storage の鍵とは別。
const txLockKey = 0x656e74

// Options は Open の追加の設定。
type Options struct {
	// AutoMigrate は起動時に未適用のマイグレーションを適用するか。false なら未適用があると失敗する。
	AutoMigrate bool
	// MaxOpenConns は開いておく接続の上限（0 なら上限なし）。
	MaxOpenConns int
}

// Store は PostgreSQL の entitlements.Store。
type Store struct {
	db *sql.DB
	tx *pgtx.DB
}

var _ entitlements.Store = (*Store)(nil)

// Open は dsn の DB を開く。IAM の Storage と同じ DB を指してもよい。
func Open(ctx context.Context, dsn string, opt Options) (*Store, error) {
	d, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, err
	}
	d.SetMaxOpenConns(opt.MaxOpenConns)
	if opt.MaxOpenConns > 0 {
		d.SetMaxIdleConns(opt.MaxOpenConns)
	}
	d.SetConnMaxIdleTime(5 * time.Minute)
	if err := d.PingContext(ctx); err != nil {
		_ = d.Close()
		return nil, err
	}
	s, err := New(ctx, d, opt)
	if err != nil {
		_ = d.Close()
		return nil, err
	}
	return s, nil
}

// New は開いた DB を使う。
func New(ctx context.Context, d *sql.DB, opt Options) (*Store, error) {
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
		return nil, errors.New("entitlements postgres: pending migrations; run `iam migrate`")
	}
	return &Store{db: d, tx: pgtx.New(d, opt.MaxOpenConns, txLockKey, mapErr)}, nil
}

// Migrations は goose のプロバイダを返す。複数のインスタンスが同時に起動しても、セッションロックで 1 つずつ適用する。
func Migrations(d *sql.DB) (*goose.Provider, error) {
	sub, err := fs.Sub(migrations, "migrations")
	if err != nil {
		return nil, err
	}
	locker, err := lock.NewPostgresSessionLocker(lock.WithLockID(lock.DefaultLockID + 1))
	if err != nil {
		return nil, err
	}
	return goose.NewProvider(goose.DialectPostgres, d, sub, goose.WithTableName(VersionTable), goose.WithSessionLocker(locker))
}

// DB は内部の *sql.DB を返す（テスト用）。
func (s *Store) DB() *sql.DB { return s.db }

// Close は DB を閉じる。
func (s *Store) Close() error { return s.db.Close() }

// Tx は fn を 1 つのトランザクションで実行する。始めに advisory lock を取り、ほかの entitlements の Tx と直列にする。
func (s *Store) Tx(ctx context.Context, fn func(context.Context, entitlements.Tx) error) error {
	return s.tx.Tx(ctx, func(ctx context.Context, c *pgtx.Conn) error { return fn(ctx, &tx{q: db.New(c)}) })
}

// View は fn を読むだけのトランザクションで実行する。ロックを取らず、1 つの時点の内容を読む（ADR 0166）。
func (s *Store) View(ctx context.Context, fn func(context.Context, entitlements.Tx) error) error {
	return s.tx.View(ctx, func(ctx context.Context, c *pgtx.Conn) error { return fn(ctx, &tx{q: db.New(c)}) })
}

func mapErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return errs.Wrap(errs.KindNotFound, err, "not found")
	}
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		switch pe.Code {
		case "23505": // unique_violation
			return errs.Wrap(errs.KindConflict, err, "unique constraint")
		case "40001", "40P01", "55P03", "57P03", "53300": // 直列化の失敗・デッドロック・ロック待ち・起動中・接続数
			return errs.Wrap(errs.KindUnavailable, err, "database busy")
		}
	}
	return err
}
