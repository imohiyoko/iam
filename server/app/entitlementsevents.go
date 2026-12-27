package app

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/imohiyoko/iam/authn/merge"
	"github.com/imohiyoko/iam/authn/org"
	"github.com/imohiyoko/iam/entitlements"
	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/clock"
	"github.com/imohiyoko/iam/shared/eventlog"
	"github.com/imohiyoko/iam/shared/port"
)

// IAM の出来事の購読（フィーチャー entitlements。ADR 0131 の実装 4）。
//
// entitlements は IAM のモジュールを import せず、IAM の情報は出来事で受け取る。ここ（server の組み立て）が IAM の監査ログ
// （全 realm で 1 本）を読み進め、entitlements の操作を呼ぶ。読み進めた位置は entitlements の Storage に置く。出来事は
// 少なくとも 1 回届く（操作の後で位置を書く前に止まれば、次はもう一度届く）ので、操作はどれも何度呼んでも同じ結果になる。

// entEventsCursor は IAM の監査ログを読み進めた位置の名前。
const entEventsCursor = "iam_audit"

// IAM の出来事の種類（authn/org が監査ログに書くもの）。
const (
	eventOrgCreated      = "org.created"
	eventMembershipEnded = "membership.ended"
	eventInviteAccepted  = "org.invitation.accepted"
)

// entFollower は IAM の監査ログを読み、entitlements の写しとシートの割り当てを直す。
type entFollower struct {
	Storage  port.Storage
	Service  *entitlements.Service
	Interval time.Duration
	Batch    int
	Log      *slog.Logger
	Clock    clock.Clock
	// lastSweep は福利厚生の規則を最後に全部見直した時刻。
	lastSweep time.Time
	// lastSeatSweep は外していないシートを最後に全部見直した時刻。
	lastSeatSweep time.Time
}

// Run は Interval ごとに読み進める。読み切れなければ続けて読む。
func (f *entFollower) Run(ctx context.Context) {
	t := time.NewTicker(f.Interval)
	defer t.Stop()
	for {
		n, err := f.Flush(ctx)
		if err != nil && !errors.Is(err, context.Canceled) {
			f.Log.Warn("entitlements: following IAM events failed", "error", err)
		}
		// 期限の来た利用権（未払いの一時停止の日数・終わりの時刻）を終える。
		if err := f.expire(ctx); err != nil && !errors.Is(err, context.Canceled) {
			f.Log.Warn("entitlements: expiring entitlements failed", "error", err)
		}
		if now := f.Clock.Now(); now.Sub(f.lastSweep) >= benefitSweepEvery {
			if err := f.sweepBenefits(ctx, now); err != nil && !errors.Is(err, context.Canceled) {
				f.Log.Warn("entitlements: benefit sweep failed", "error", err)
			} else if err == nil {
				f.lastSweep = now
			}
		}
		if now := f.Clock.Now(); now.Sub(f.lastSeatSweep) >= seatSweepEvery {
			if err := f.sweepSeats(ctx, now); err != nil && !errors.Is(err, context.Canceled) {
				f.Log.Warn("entitlements: seat sweep failed", "error", err)
			} else if err == nil {
				f.lastSeatSweep = now
			}
		}
		if err == nil && n >= f.Batch {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Flush は位置の後の監査ログを最大 Batch 件読み、読んだ件数を返す。初めて動くときは、今の最後から読み始める
// （フィーチャーを有効にする前の出来事は、利用権が無かったので直すものが無い）。
func (f *entFollower) Flush(ctx context.Context) (int, error) {
	seq, ok, err := f.Service.Cursor(ctx, entEventsCursor)
	if err != nil {
		return 0, err
	}
	var rs []audit.Record
	err = f.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		if !ok {
			last, err := tx.Audit().Last(ctx)
			if last != nil {
				seq = last.Seq
			}
			return err
		}
		var err error
		rs, err = tx.Audit().Scan(ctx, seq+1, f.Batch)
		return err
	})
	if err != nil {
		return 0, err
	}
	if !ok {
		return 0, f.Service.SetCursor(ctx, entEventsCursor, seq)
	}
	if len(rs) == 0 {
		return 0, nil
	}
	for _, r := range rs {
		e, err := audit.Unmarshal(r.Payload)
		if err != nil {
			// 読めないレコードで止めない（チェーンの検証で見つかる）。
			f.Log.Error("entitlements: skipping unreadable audit record", "seq", r.Seq, "error", err)
			continue
		}
		if err := f.apply(ctx, e); err != nil {
			// ここまでの位置を残し、次はこの出来事からやり直す。
			if r.Seq-1 > seq {
				if serr := f.Service.SetCursor(ctx, entEventsCursor, r.Seq-1); serr != nil {
					return 0, serr
				}
			}
			return 0, err
		}
	}
	return len(rs), f.Service.SetCursor(ctx, entEventsCursor, rs[len(rs)-1].Seq)
}

// apply は 1 つの出来事を entitlements に反映する。関係の無い出来事は何もしない。
func (f *entFollower) apply(ctx context.Context, e audit.Event) error {
	if e.Result != audit.ResultSuccess || e.RealmID == "" {
		return nil
	}
	if e.Type == merge.EventUserMerged {
		// 統合元のシートを統合先に移す（Org を持たない出来事）。
		return f.transferMergedSeats(ctx, e)
	}
	if e.OrgID == "" {
		return nil
	}
	switch e.Type {
	case eventOrgCreated:
		// Org の種類の写し。付けるときにも写すので、ここは前もって入れておくだけ。
		kind, _ := e.Details["kind"].(string)
		if kind != string(entitlements.OrgPersonal) && kind != string(entitlements.OrgShared) {
			return nil
		}
		return f.Service.SyncOrg(ctx, entitlements.Org{ID: e.OrgID, RealmID: e.RealmID, Kind: entitlements.OrgKind(kind)})
	case eventMembershipEnded:
		// 所属が終わったら、その時刻にシートを空ける（停止は所属の終わりではないので、シートは残る）。
		userID, _ := e.Details["user_id"].(string)
		if userID == "" {
			return nil
		}
		if _, err := f.Service.ReleaseMemberSeats(ctx, e.RealmID, e.OrgID, userID, entitlements.SeatReleasedMembership); err != nil {
			return err
		}
		// 福利厚生は、所属の終わりの時刻に猶予を足した時刻で終える。
		personal, err := personalOrgOf(ctx, f.Storage, e.RealmID, userID)
		if err != nil || personal == "" {
			return err
		}
		_, err = f.Service.MemberLeft(ctx, e.RealmID, e.OrgID, personal, e.Time)
		return err
	case eventInviteAccepted:
		// 新しいメンバーに、その Org の福利厚生をすぐ付ける。
		return reconcileOrgBenefits(ctx, f.Storage, f.Service, f.Clock.Now(), e.RealmID, e.OrgID)
	case org.EventOrgDeleted:
		// Org を消したら、その Org の利用権を終える（シートも空く）。
		_, err := f.Service.EndOrgEntitlements(ctx, e.RealmID, e.OrgID)
		return err
	}
	return nil
}

// entSystemActor は entitlements が自分で行った変更の監査ログの主体。
var entSystemActor = audit.Actor{Type: "system", ID: "entitlements"}

// expire は期限の来た利用権を終え、監査ログ entitlement.ended に残す（理由 unpaid か expired）。
func (f *entFollower) expire(ctx context.Context) error {
	ended, err := f.Service.ExpireDue(ctx, f.Batch)
	if len(ended) > 0 {
		if rerr := f.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
			for _, e := range ended {
				reason := "expired"
				if e.SuspendReason == entitlements.SuspendUnpaid {
					reason = entitlements.SuspendUnpaid
				}
				d := entDetails(e)
				d["reason"] = reason
				if _, err := eventlog.Record(ctx, tx, f.Clock, audit.Event{Type: "entitlement.ended", Result: audit.ResultSuccess, RealmID: e.RealmID,
					Actor: entSystemActor, Details: d}); err != nil {
					return err
				}
			}
			return nil
		}); rerr != nil {
			return rerr
		}
	}
	return err
}
