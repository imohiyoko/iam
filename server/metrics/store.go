package metrics

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"time"

	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/port"
)

const (
	outcomeOK         = "ok"
	outcomeRejected   = "rejected"
	outcomeCommitted  = "committed"
	outcomeRolledBack = "rolled_back"
	outcomeCanceled   = "canceled"
	outcomeError      = "error"
)

// トランザクションの種類（ラベル kind）：順番に進む Tx と、順番を待たない読むだけの View（ADR 0166）。
const (
	kindWrite = "write"
	kindRead  = "read"
)

// Storage は s のトランザクションの結果・待ち時間・時間と、確定した監査イベントを数える Storage を返す。
func (m *Metrics) Storage(s port.Storage) port.Storage { return storage{s, m} }

type storage struct {
	port.Storage
	m *Metrics
}

type eventKey struct{ typ, result string }

func (s storage) Tx(ctx context.Context, fn func(ctx context.Context, tx port.Tx) error) error {
	return s.observe(ctx, kindWrite, s.Storage.Tx, fn)
}

func (s storage) View(ctx context.Context, fn func(ctx context.Context, tx port.Tx) error) error {
	return s.observe(ctx, kindRead, s.Storage.View, fn)
}

type txFunc func(ctx context.Context, fn func(ctx context.Context, tx port.Tx) error) error

func (s storage) observe(ctx context.Context, kind string, run txFunc, fn func(ctx context.Context, tx port.Tx) error) error {
	s.m.storageInFlight.WithLabelValues(kind).Inc()
	defer s.m.storageInFlight.WithLabelValues(kind).Dec()
	start := time.Now()
	var turn time.Time
	var fnErr error
	var events []eventKey
	err := run(ctx, func(ctx context.Context, tx port.Tx) error {
		turn, events = time.Now(), nil
		fnErr = fn(ctx, countingTx{tx, &events})
		return fnErr
	})
	if turn.IsZero() {
		s.m.storageWait.WithLabelValues(kind).Observe(time.Since(start).Seconds()) // 始められなかった
	} else {
		s.m.storageWait.WithLabelValues(kind).Observe(turn.Sub(start).Seconds())
		s.m.storageDuration.WithLabelValues(kind).Observe(time.Since(turn).Seconds())
	}
	s.m.storageTx.WithLabelValues(txOutcome(err, fnErr)).Inc()
	if err == nil {
		for _, e := range events {
			s.m.events.WithLabelValues(e.typ, e.result).Inc()
		}
	}
	return err
}

// txOutcome はトランザクションの結果を分ける。fnErr は中の処理が返した誤りで、始めるときと確定のときの失敗は保存先の失敗。
func txOutcome(err, fnErr error) string {
	switch {
	case err == nil:
		return outcomeCommitted
	case errors.Is(err, context.Canceled):
		return outcomeCanceled
	case fnErr == nil || storeFailure(fnErr):
		return outcomeError
	}
	return outcomeRolledBack
}

// storeFailure は、処理の中の誤りが保存先の失敗によるものか（見つからない・重複・権限が無いなど、処理が断った結果でないか）を返す。
// アダプタは型を公開しないので、ドライバの誤りが持つメソッドで見分ける。
func storeFailure(err error) bool {
	if e, ok := errors.AsType[*errs.Error](err); ok && e.Kind != errs.KindInternal {
		return e.Kind == errs.KindUnavailable
	}
	if _, ok := errors.AsType[interface {
		error
		SQLState() string
	}](err); ok { // PostgreSQL（pgconn.PgError）
		return true
	}
	if _, ok := errors.AsType[interface {
		error
		Code() int
	}](err); ok { // SQLite（sqlite.Error）
		return true
	}
	return errors.Is(err, driver.ErrBadConn) || errors.Is(err, sql.ErrConnDone) || errors.Is(err, sql.ErrTxDone)
}

// countingTx は監査ログへの追記を覚える（確定したら数える）。
type countingTx struct {
	port.Tx
	events *[]eventKey
}

func (t countingTx) Audit() port.AuditRepo { return countingAudit{t.Tx.Audit(), t.events} }

type countingAudit struct {
	port.AuditRepo
	events *[]eventKey
}

func (a countingAudit) Append(ctx context.Context, r audit.Record) error {
	if err := a.AuditRepo.Append(ctx, r); err != nil {
		return err
	}
	if ix, err := audit.IndexOf(r.Payload); err == nil {
		*a.events = append(*a.events, eventKey{ix.Type, ix.Result})
	}
	return nil
}

// Ephemeral は s の操作の結果と時間を数える EphemeralStore を返す。
func (m *Metrics) Ephemeral(s port.EphemeralStore) port.EphemeralStore { return ephemeral{s, m} }

type ephemeral struct {
	port.EphemeralStore
	m *Metrics
}

func (e ephemeral) observe(op string, start time.Time, err error) {
	outcome := outcomeOK
	switch x, ok := errors.AsType[*errs.Error](err); {
	case err == nil:
	case errors.Is(err, context.Canceled):
		outcome = outcomeCanceled
	case ok && x.Kind != errs.KindInternal && x.Kind != errs.KindUnavailable:
		outcome = outcomeRejected
	default:
		outcome = outcomeError
	}
	e.m.ephemeralOps.WithLabelValues(op, outcome).Inc()
	e.m.ephemeralDuration.WithLabelValues(op).Observe(time.Since(start).Seconds())
}

func (e ephemeral) Get(ctx context.Context, key string) (v []byte, found bool, err error) {
	defer func(start time.Time) { e.observe("get", start, err) }(time.Now())
	return e.EphemeralStore.Get(ctx, key)
}

func (e ephemeral) Set(ctx context.Context, key string, value []byte, ttl time.Duration) (err error) {
	defer func(start time.Time) { e.observe("set", start, err) }(time.Now())
	return e.EphemeralStore.Set(ctx, key, value, ttl)
}

func (e ephemeral) Delete(ctx context.Context, key string) (err error) {
	defer func(start time.Time) { e.observe("delete", start, err) }(time.Now())
	return e.EphemeralStore.Delete(ctx, key)
}

func (e ephemeral) Take(ctx context.Context, key string) (v []byte, found bool, err error) {
	defer func(start time.Time) { e.observe("take", start, err) }(time.Now())
	return e.EphemeralStore.Take(ctx, key)
}

func (e ephemeral) Incr(ctx context.Context, key string, ttl time.Duration) (n int64, err error) {
	defer func(start time.Time) { e.observe("incr", start, err) }(time.Now())
	return e.EphemeralStore.Incr(ctx, key, ttl)
}
