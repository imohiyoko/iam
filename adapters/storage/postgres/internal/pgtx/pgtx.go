// Package pgtx は PostgreSQL のトランザクションの始め方と、書き込みの文の流し方（IAM の Storage と entitlements の Store で共通。
// ADR 0067、0166）。
//
//   - Tx は書き込みを含みうるトランザクション。始めに advisory lock を取り、同じ鍵の Tx と直列にする
//   - View は読むだけのトランザクション。ロックを取らず、始めの文の時点の確定した内容（REPEATABLE READ）を最後まで読む
//
// ロックは確定と同じ時に離れるので、Tx の中の DB との往復の回数が、全体で書き込める速さを決める。書き込みの文を囲む SAVEPOINT は
// 文と一緒に送り、1往復で済ませる。
package pgtx

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// DB は1つの DB のトランザクションの入口。
type DB struct {
	db      *sql.DB
	lockKey int64
	mapErr  func(error) error
	// writers はロックを持つか待つために接続を使ってよい Tx の数。待つだけの Tx が接続を使い切り、View が待たされるのを防ぐ。
	writers chan struct{}
}

// New は d のトランザクションの入口を作る。maxOpenConns は d の接続の上限（0 なら上限なし）、mapErr は始めと確定の誤りの変え方。
func New(d *sql.DB, maxOpenConns int, lockKey int64, mapErr func(error) error) *DB {
	// 1つが進み、もう1つが DB の側で次を待つ（確定してから次が始まるまでの往復を省く）。接続が少なければ1つだけにする。
	n := 2
	if maxOpenConns > 0 && maxOpenConns < 4 {
		n = 1
	}
	return &DB{db: d, lockKey: lockKey, mapErr: mapErr, writers: make(chan struct{}, n)}
}

// Tx は fn を、同じ鍵のほかの Tx と直列のトランザクションで実行する。
func (d *DB) Tx(ctx context.Context, fn func(context.Context, *Conn) error) error {
	select {
	case d.writers <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-d.writers }()
	return d.run(ctx, nil, func(ctx context.Context, c *Conn) error {
		// READ COMMITTED なので、この後の文はロックを取った時点までに確定した内容を読む。
		if _, err := c.tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, d.lockKey); err != nil {
			return d.mapErr(err)
		}
		return fn(ctx, c)
	})
}

// View は fn を読むだけのトランザクションで実行する。書き込みは DB が拒む。
func (d *DB) View(ctx context.Context, fn func(context.Context, *Conn) error) error {
	return d.run(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true}, fn)
}

func (d *DB) run(ctx context.Context, opt *sql.TxOptions, fn func(context.Context, *Conn) error) (err error) {
	conn, t, err := d.begin(ctx, opt)
	if err != nil {
		return d.mapErr(err)
	}
	defer func() { _ = conn.Close() }() // 接続をプールに返す（トランザクションを終えた後）
	defer func() {
		if p := recover(); p != nil {
			_ = t.Rollback()
			panic(p)
		}
		if err != nil {
			_ = t.Rollback()
			return
		}
		err = d.mapErr(t.Commit())
	}()
	return fn(ctx, &Conn{conn: conn, tx: t})
}

// begin は接続を取ってトランザクションを始める。切れていた接続に当たれば取り直す（sql.DB.BeginTx と同じ）。
func (d *DB) begin(ctx context.Context, opt *sql.TxOptions) (*sql.Conn, *sql.Tx, error) {
	const attempts = 3
	for i := 1; ; i++ {
		conn, err := d.db.Conn(ctx)
		if err != nil {
			return nil, nil, err
		}
		t, err := conn.BeginTx(ctx, opt)
		if err == nil {
			return conn, t, nil
		}
		_ = conn.Close()
		if i == attempts || !errors.Is(err, driver.ErrBadConn) {
			return nil, nil, err
		}
	}
}

// Conn はトランザクションの中の文の実行（sqlc の DBTX）。
//
// PostgreSQL では文の失敗でトランザクション全体が使えなくなるが、ポートでは一意制約の違反（errs.Conflict）を受けてから同じ
// トランザクションを続けてよい（SQLite と同じ）。そのため ExecContext の書き込みの文は SAVEPOINT で囲む。
// RETURNING つきの書き込み（QueryContext を通る）は囲まないので、一意制約に触れうる列を書き換えないこと。
type Conn struct {
	conn *sql.Conn
	tx   *sql.Tx
}

// ExecContext は文を実行する。
func (c *Conn) ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error) {
	if !isWrite(q) {
		return c.tx.ExecContext(ctx, q, args...)
	}
	var b Batch
	_, _ = b.ExecContext(ctx, q, args...)
	return c.send(ctx, &b)
}

// PrepareContext は文を用意する（sqlc の DBTX のため。使っていない）。
func (c *Conn) PrepareContext(ctx context.Context, q string) (*sql.Stmt, error) {
	return c.tx.PrepareContext(ctx, q)
}

// QueryContext は行を返す文を実行する。
func (c *Conn) QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error) {
	return c.tx.QueryContext(ctx, q, args...)
}

// QueryRowContext は1行を返す文を実行する。
func (c *Conn) QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row {
	return c.tx.QueryRowContext(ctx, q, args...)
}

// Batch は fn が b に渡した書き込みの文を、まとめて1往復で実行する。どれかが失敗したら、まとめた文をすべて取り消して誤りを返す。
// fn の中では結果を読めない（行数は 0 を返す）ので、結果を見ない文だけに使う。
func (c *Conn) Batch(ctx context.Context, fn func(b *Batch) error) error {
	var b Batch
	if err := fn(&b); err != nil {
		return err
	}
	if len(b.stmts) == 0 {
		return nil
	}
	_, err := c.send(ctx, &b)
	return err
}

// send は b の文を SAVEPOINT で囲んで送り、最後の文の結果を返す。
func (c *Conn) send(ctx context.Context, b *Batch) (sql.Result, error) {
	var last sql.Result
	var err error
	rawErr := c.conn.Raw(func(dc any) error {
		sc, ok := dc.(*stdlib.Conn)
		if !ok {
			return fmt.Errorf("storage postgres: unexpected driver connection %T", dc)
		}
		last, err = sendBatch(ctx, sc.Conn(), b)
		return nil
	})
	if rawErr != nil {
		return nil, rawErr
	}
	return last, err
}

func sendBatch(ctx context.Context, pc *pgx.Conn, b *Batch) (sql.Result, error) {
	pb := &pgx.Batch{}
	pb.Queue(`SAVEPOINT iam_stmt`)
	for _, s := range b.stmts {
		pb.Queue(s.q, s.args...)
	}
	pb.Queue(`RELEASE SAVEPOINT iam_stmt`)
	br := pc.SendBatch(ctx, pb)
	var last sql.Result
	var err error
	for i := range pb.Len() {
		tag, e := br.Exec()
		if e != nil {
			err = e // 失敗した文より後は実行されない
			break
		}
		if i > 0 && i <= len(b.stmts) {
			last = driver.RowsAffected(tag.RowsAffected())
		}
	}
	if e := br.Close(); err == nil {
		err = e
	}
	if err == nil {
		return last, nil
	}
	if _, rerr := pc.Exec(ctx, `ROLLBACK TO SAVEPOINT iam_stmt; RELEASE SAVEPOINT iam_stmt`, pgx.QueryExecModeSimpleProtocol); rerr != nil {
		return nil, errors.Join(err, rerr)
	}
	return nil, err
}

// Batch はまとめて送る書き込みの文をためる（sqlc の DBTX）。文は送るまで実行しない。
type Batch struct{ stmts []stmt }

type stmt struct {
	q    string
	args []any
}

// errBatchRead は Batch の中で結果を読もうとしたこと（呼び出し側の誤り）。
var errBatchRead = errors.New("storage postgres: a batch cannot return rows")

// ExecContext は文をためる。返す行数は 0。
func (b *Batch) ExecContext(_ context.Context, q string, args ...any) (sql.Result, error) {
	b.stmts = append(b.stmts, stmt{q, args})
	return driver.RowsAffected(0), nil
}

// PrepareContext は使えない。
func (b *Batch) PrepareContext(context.Context, string) (*sql.Stmt, error) {
	return nil, errBatchRead
}

// QueryContext は使えない。
func (b *Batch) QueryContext(context.Context, string, ...any) (*sql.Rows, error) {
	return nil, errBatchRead
}

// QueryRowContext は使えない（*sql.Row は誤りを持たせて作れないので panic する）。
func (b *Batch) QueryRowContext(context.Context, string, ...any) *sql.Row { panic(errBatchRead) }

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
