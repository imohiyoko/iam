package app

import (
	"context"
	"errors"

	"github.com/imohiyoko/iam/entitlements"
	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/eventlog"
	"github.com/imohiyoko/iam/shared/id"
	"github.com/imohiyoko/iam/shared/port"
)

// entitlements が自分で行った変更（期限での利用権の終了、所属の見直しでのシートの解放）の監査ログ（ADR 0131）。
//
// entitlements の Storage と IAM の監査ログは別の Storage なので、1 つのトランザクションにできない。そこで entitlements は
// 変更と同じトランザクションで知らせ（entitlements_notices）を残し、ここで IAM の監査ログに書いてから消す。監査ログの
// イベント ID は知らせの ID から決めるので、書いた後で消す前に止まっても、次は同じイベントがあると分かって二重に書かない。

// noticeEventID は知らせの ID から決まる監査ログのイベント ID を返す。
func noticeEventID(n entitlements.Notice) (string, error) {
	u, err := id.Parse(id.Notice, n.ID)
	if err != nil {
		return "", err
	}
	return id.FromUUID(id.Event, u), nil
}

// deliverNotices は送信待ちの知らせを、無くなるまで IAM の監査ログに書いて消す。書けなければ残し、次の回にもう一度送る。
func (f *entFollower) deliverNotices(ctx context.Context) error {
	for {
		ns, err := f.Service.Notices(ctx, f.Batch)
		if err != nil {
			return err
		}
		for _, n := range ns {
			if err := f.deliverNotice(ctx, n); err != nil {
				return err
			}
			if err := f.Service.DeleteNotice(ctx, n.RealmID, n.ID); err != nil {
				return err
			}
		}
		if len(ns) < f.Batch {
			return nil
		}
	}
}

// deliverNotice は知らせ n を監査ログに書く（同じイベントが既にあれば書かない）。
func (f *entFollower) deliverNotice(ctx context.Context, n entitlements.Notice) error {
	ev, ok, err := f.noticeEvent(ctx, n)
	if err != nil || !ok {
		return err
	}
	return f.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		if _, err := tx.Audit().GetByEventID(ctx, ev.RealmID, ev.ID); err == nil {
			return nil
		} else if !errors.Is(err, errs.NotFound) {
			return err
		}
		_, err := eventlog.Record(ctx, tx, f.Clock, ev)
		return err
	})
}

// noticeEvent は知らせ n の監査ログのイベントを作る。種類が分からないか、対象が無くなっていれば ok は false（書かずに消す）。
func (f *entFollower) noticeEvent(ctx context.Context, n entitlements.Notice) (audit.Event, bool, error) {
	eventID, err := noticeEventID(n)
	if err != nil {
		f.Log.Error("entitlements: dropping notice with a malformed id", "notice_id", n.ID, "error", err)
		return audit.Event{}, false, nil
	}
	ev := audit.Event{ID: eventID, Time: n.CreatedAt, Result: audit.ResultSuccess, RealmID: n.RealmID, Actor: entSystemActor}
	switch n.Kind {
	case entitlements.NoticeEntitlementEnded:
		e, err := f.Service.Entitlement(ctx, n.RealmID, n.RefID)
		if errors.Is(err, errs.NotFound) {
			return ev, false, nil
		} else if err != nil {
			return ev, false, err
		}
		ev.Type, ev.Details = "entitlement.ended", entDetails(e)
		ev.Details["reason"] = n.Reason
	case entitlements.NoticeSeatReleased:
		a, err := f.Service.Seat(ctx, n.RealmID, n.RefID)
		if errors.Is(err, errs.NotFound) {
			return ev, false, nil
		} else if err != nil {
			return ev, false, err
		}
		e, err := f.Service.Entitlement(ctx, n.RealmID, a.EntitlementID)
		if err != nil && !errors.Is(err, errs.NotFound) {
			return ev, false, err
		}
		ev.Type, ev.OrgID = "entitlement_seat.released", e.OrgID
		ev.Details = map[string]any{"seat_id": a.ID, "entitlement_id": a.EntitlementID, "user_id": a.UserID, "reason": n.Reason}
	default:
		f.Log.Error("entitlements: dropping notice of an unknown kind", "notice_id", n.ID, "kind", n.Kind)
		return ev, false, nil
	}
	return ev, true, nil
}
