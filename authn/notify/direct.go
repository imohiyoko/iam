package notify

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/imohiyoko/imohiyoko-go/trace"

	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/eventlog"
	"github.com/imohiyoko/iam/shared/port"
)

const (
	// directLease は1通の送信を1つのインスタンスに絞る時間。一時的に断られた通知を送り直す間隔も兼ねる。
	directLease = 2 * time.Minute
	// directTimeout は1通の送信の上限。lease が切れて別のインスタンスが送り始める前に必ず終える。
	directTimeout = 90 * time.Second
	// directMaxAttempts は一時的に断られ続ける通知を諦めるまでの回数（およそ 1 時間）。outbox の先頭を塞ぎ続けない。
	directMaxAttempts = 30
	// directMaxBackoff は送り先の障害の間、次に試すまでの最長の間隔。
	directMaxBackoff = time.Minute
)

// Direct は outbox の通知を、秘密と宛先を取り出して DirectNotifier に渡す（ADR 0156）。
//
// 秘密は送り終えてから消す。途中で落ちれば lease の後にもう一度送る（少なくとも1回）。複数のインスタンスが同じ通知を
// 読んでも、lease を取れた1つだけが送る。Deliver は1つの Relay からだけ呼ぶ（並行には呼ばない）。
type Direct struct {
	Notifier port.DirectNotifier
	Service  *Service
	Storage  port.Storage
	// Issuer は realm の外から見た URL を返す。
	Issuer func(ctx context.Context, tx port.Tx, realmID string) (string, error)
	Log    *slog.Logger

	backoff time.Duration
	resume  time.Time
	failure error // 間を空けている間に返す、直前の失敗
}

func leaseKey(n port.Notification) string   { return "deliver:v1:" + n.RealmID + ":" + n.ID }
func attemptKey(n port.Notification) string { return "deliver-try:v1:" + n.RealmID + ":" + n.ID }

// Deliver は eventlog.Relay の Deliver。送り終えたか、送っても届かない通知の ID を返す。
func (d *Direct) Deliver(ctx context.Context, msgs []port.OutboxMessage) ([]string, error) {
	if d.Service.Clock.Now().Before(d.resume) {
		// 待っている間も失敗として返す。成功にすると、障害の間もメトリクス（ADR 0157）が動いて見える。
		return nil, d.failure
	}
	var done []string
	for _, m := range msgs {
		var n port.Notification
		if err := json.Unmarshal(m.Payload, &n); err != nil {
			d.logger().ErrorContext(ctx, "skipping unreadable notification", "id", m.ID, "error", err)
			done = append(done, m.ID)
			continue
		}
		finished, err := d.one(trace.WithID(ctx, n.TraceID), n)
		if err != nil {
			// 送り先か自分のストアの障害。すぐに繰り返すと、送り先に認証の失敗などを浴びせるので間を空ける。
			d.backoff = min(max(d.backoff*2, time.Second), directMaxBackoff)
			d.resume = d.Service.Clock.Now().Add(d.backoff)
			d.failure = errors.Join(errors.New("notify: deliver "+m.ID), err)
			return done, d.failure
		}
		if finished {
			done = append(done, m.ID)
		}
	}
	d.backoff = 0
	return done, nil
}

// one は1件を送る。finished が偽なら outbox に残す。
func (d *Direct) one(ctx context.Context, n port.Notification) (finished bool, err error) {
	if n.ExpiresAt != nil && !d.Service.Clock.Now().Before(*n.ExpiresAt) {
		d.logger().WarnContext(ctx, "skipping expired notification", "id", n.ID, "type", n.Type)
		return true, d.record(ctx, n, "notification.undeliverable", "expired")
	}
	if !n.HasSecret {
		// アドレスを保存しない構成（index_only）の知らせ。宛先を決められるのは外部だけ。
		return true, d.record(ctx, n, "notification.undeliverable", "no_address")
	}
	cache := d.Service.Cache
	if held, err := cache.Incr(ctx, leaseKey(n), directLease); err != nil || held > 1 {
		return false, err
	}
	sec, err := d.Service.open(ctx, n.RealmID, n.ID, cache.Get)
	if errors.Is(err, ErrNotClaimable) {
		// 別のインスタンスが送り終えたか、claim されたか、EphemeralStore から失われた。
		d.logger().WarnContext(ctx, "notification secret is gone (already sent, claimed or lost)", "id", n.ID, "type", n.Type)
		return true, nil
	}
	var x port.Delivery
	if err == nil {
		x, err = d.delivery(ctx, n, sec)
	}
	if err == nil {
		sctx, cancel := context.WithTimeout(ctx, directTimeout)
		err = d.Notifier.Deliver(sctx, n, x)
		cancel()
	}
	switch {
	case err == nil:
		d.forget(ctx, n)
		return true, d.record(ctx, n, "notification.sent", "")
	case errors.Is(err, port.ErrDeliveryRejected):
		d.logger().ErrorContext(ctx, "notification rejected", "id", n.ID, "type", n.Type, "error", err)
		d.forget(ctx, n)
		return true, d.record(ctx, n, "notification.undeliverable", "rejected")
	case errors.Is(err, port.ErrDeliveryDeferred):
		tries, terr := cache.Incr(ctx, attemptKey(n), 2*directMaxAttempts*directLease)
		if terr != nil {
			return false, terr
		}
		d.logger().WarnContext(ctx, "notification deferred", "id", n.ID, "type", n.Type, "attempt", tries, "error", err)
		if tries >= directMaxAttempts {
			d.forget(ctx, n)
			return true, d.record(ctx, n, "notification.undeliverable", "deferred_too_long")
		}
		return false, nil // lease を残し、切れてから送り直す
	default:
		// 終了の途中（ctx の取り消し）でも lease を返し、次の起動がすぐ送れるようにする。
		if derr := cache.Delete(context.WithoutCancel(ctx), leaseKey(n)); derr != nil {
			err = errors.Join(err, derr)
		}
		return false, err
	}
}

// delivery は文面の材料をそろえる。
func (d *Direct) delivery(ctx context.Context, n port.Notification, sec Secret) (port.Delivery, error) {
	x := port.Delivery{To: sec.To, Code: sec.Code, Token: sec.Token}
	err := d.Storage.View(ctx, func(ctx context.Context, tx port.Tx) error {
		var err error
		if x.Issuer, err = d.Issuer(ctx, tx, n.RealmID); err != nil || n.OrgID == "" {
			return err
		}
		o, err := tx.Orgs().GetByPublicID(ctx, n.RealmID, n.OrgID)
		if errors.Is(err, errs.NotFound) {
			return nil
		}
		x.OrgName = o.Name
		return err
	})
	if errors.Is(err, errs.NotFound) {
		return x, errors.Join(port.ErrDeliveryRejected, err) // realm が無くなった
	}
	return x, err
}

// forget は秘密を消す。消せなくても期限で消えるので、送信の結果は変えない。
func (d *Direct) forget(ctx context.Context, n port.Notification) {
	if err := d.Service.Cache.Delete(context.WithoutCancel(ctx), claimKey(n.RealmID, n.ID)); err != nil {
		d.logger().WarnContext(ctx, "could not delete a delivered notification secret", "id", n.ID, "error", err)
	}
}

// record は結果を監査ログに残す（宛先は入れない）。残せなくても送り直さない（同じメールが繰り返し届くため）。
func (d *Direct) record(ctx context.Context, n port.Notification, typ, reason string) error {
	ctx = context.WithoutCancel(ctx)
	e := audit.Event{Type: typ, Result: audit.ResultSuccess, RealmID: n.RealmID, Actor: audit.Actor{Type: "system"},
		Details: map[string]any{"notification_id": n.ID, "notification_type": n.Type}}
	if n.UserID != "" {
		e.Details["user_id"] = n.UserID
	}
	if reason != "" {
		e.Result, e.Details["reason"] = audit.ResultFailure, reason
	}
	err := d.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		_, err := eventlog.Record(ctx, tx, d.Service.Clock, e)
		return err
	})
	if err != nil {
		d.logger().ErrorContext(ctx, "could not record a notification delivery", "id", n.ID, "type", typ, "error", err)
	}
	return nil
}

func (d *Direct) logger() *slog.Logger {
	if d.Log == nil {
		return slog.Default()
	}
	return d.Log
}
