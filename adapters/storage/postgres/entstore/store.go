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
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib" // database/sql のドライバ "pgx"
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"

	"github.com/imohiyoko/iam/adapters/storage/postgres/entstore/db"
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
	return &Store{db: d}, nil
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

// Tx は fn を 1 つのトランザクションで実行する。始めに advisory lock を取り、ほかの entitlements のトランザクションと直列にする。
func (s *Store) Tx(ctx context.Context, fn func(context.Context, entitlements.Tx) error) (err error) {
	t, err := s.db.BeginTx(ctx, nil)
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
	if _, err := t.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, txLockKey); err != nil {
		return mapErr(err)
	}
	return fn(ctx, &tx{q: db.New(stmtTx{t})})
}

// stmtTx は書き込みの文を SAVEPOINT で囲む。PostgreSQL では文の失敗でトランザクション全体が使えなくなるが、
// ポートでは一意制約の違反（errs.Conflict）を受けてから同じトランザクションを続けてよい（SQLite と同じ。IAM の Storage と同じ形）。
type stmtTx struct{ t *sql.Tx }

func (s stmtTx) ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error) {
	if !isWrite(q) {
		return s.t.ExecContext(ctx, q, args...)
	}
	if _, err := s.t.ExecContext(ctx, `SAVEPOINT ent_stmt`); err != nil {
		return nil, err
	}
	r, err := s.t.ExecContext(ctx, q, args...)
	if err != nil {
		if _, rerr := s.t.ExecContext(ctx, `ROLLBACK TO SAVEPOINT ent_stmt`); rerr != nil {
			return nil, errors.Join(err, rerr)
		}
	}
	if _, rerr := s.t.ExecContext(ctx, `RELEASE SAVEPOINT ent_stmt`); rerr != nil && err == nil {
		return nil, rerr
	}
	return r, err
}

func (s stmtTx) PrepareContext(ctx context.Context, q string) (*sql.Stmt, error) {
	return s.t.PrepareContext(ctx, q)
}

func (s stmtTx) QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error) {
	return s.t.QueryContext(ctx, q, args...)
}

func (s stmtTx) QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row {
	return s.t.QueryRowContext(ctx, q, args...)
}

// isWrite は sqlc のクエリ（先頭は "-- name: ..." の行）が INSERT・UPDATE・DELETE かを返す。
func isWrite(q string) bool {
	for {
		q = strings.TrimSpace(q)
		if !strings.HasPrefix(q, "--") {
			break
		}
		_, q, _ = strings.Cut(q, "\n")
	}
	head, _, _ := strings.Cut(q, " ")
	switch strings.ToUpper(head) {
	case "INSERT", "UPDATE", "DELETE":
		return true
	}
	return false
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
