package app

import (
	"context"
	"errors"
	"time"

	"github.com/imohiyoko/iam/authn/org"
	"github.com/imohiyoko/iam/entitlements"
	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/eventlog"
	"github.com/imohiyoko/iam/shared/port"
)

// シートの割り当てを IAM の所属に合わせる（フィーチャー entitlements。ADR 0131）。
//
// 所属が終わる出来事（membership.ended）では、その時刻にシートを空ける（entitlementsevents.go）。出来事の無い変化は
// ここで拾う。
//   - アカウント統合（user.merged）: 統合元の Membership は統合先に引き継がれるので、シートも統合先に移す。
//   - 有効期間の終わりなど: 1 時間ごとに外していないシートを全部見て、Membership が使えなく（active で有効期間の中で
//     なく）なっていれば空け、監査ログ entitlement_seat.released に残す。

// seatSweepEvery は外していないシートを全部見直す間隔。
const seatSweepEvery = time.Hour

// transferMergedSeats は統合の出来事 e を受けて、統合元が引き継いだ Org のシートを統合先に移す。
func (f *entFollower) transferMergedSeats(ctx context.Context, e audit.Event) error {
	into, _ := e.Details["user_id"].(string)
	from, _ := e.Details["merged_user_id"].(string)
	if into == "" || from == "" {
		return nil
	}
	var orgs []string
	err := f.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		orgs = orgs[:0]
		u, err := tx.Users().GetByPublicID(ctx, e.RealmID, from)
		if errors.Is(err, errs.NotFound) {
			return nil
		} else if err != nil {
			return err
		}
		ms, err := tx.Memberships().ListByUser(ctx, e.RealmID, u.ID)
		if err != nil {
			return err
		}
		for _, m := range ms {
			if m.Status != port.MembershipEnded || m.EndedReason != org.EndedMerged {
				continue
			}
			o, err := tx.Orgs().Get(ctx, e.RealmID, m.OrgID)
			if errors.Is(err, errs.NotFound) {
				continue
			} else if err != nil {
				return err
			}
			orgs = append(orgs, o.PublicID)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, o := range orgs {
		if _, err := f.Service.TransferMemberSeats(ctx, e.RealmID, o, from, into); err != nil {
			return err
		}
	}
	return nil
}

// memberUsable はユーザー（外部 ID）が Org（外部 ID）の今使えるメンバーかを返す。個人 Org は持ち主、共有 Org は active で
// 有効期間の中の Membership（停止中の人も含む）。ユーザーが active でないか、ユーザー・Org が無いか、Org を削除していれば false。
func memberUsable(ctx context.Context, tx port.Tx, realmID, orgID, userID string, now time.Time) (bool, error) {
	o, err := liveOrg(ctx, tx, realmID, orgID)
	if errors.Is(err, errs.NotFound) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	u, err := tx.Users().GetByPublicID(ctx, realmID, userID)
	if errors.Is(err, errs.NotFound) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	if u.Status != port.UserActive {
		return false, nil
	}
	if o.Kind == port.OrgPersonal {
		return o.PersonalOwnerID == u.ID, nil
	}
	m, err := tx.Memberships().GetByUserOrg(ctx, realmID, u.ID, o.ID)
	if errors.Is(err, errs.NotFound) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	return usableMembership(m, now), nil
}

// sweepSeats は全 realm の外していないシートを見直し、Membership が使えなくなった人のシートを空ける。
func (f *entFollower) sweepSeats(ctx context.Context, now time.Time) error {
	afterRealm, afterID := "", ""
	for {
		page, err := f.Service.OpenSeats(ctx, afterRealm, afterID, f.Batch)
		if err != nil {
			return err
		}
		var stale []entitlements.MemberSeat
		if err := f.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
			stale = stale[:0]
			for _, a := range page {
				ok, err := memberUsable(ctx, tx, a.RealmID, a.OrgID, a.UserID, now)
				if err != nil {
					return err
				}
				if !ok {
					stale = append(stale, a)
				}
			}
			return nil
		}); err != nil {
			return err
		}
		for _, a := range stale {
			if err := f.releaseStaleSeat(ctx, a); err != nil {
				return err
			}
		}
		if len(page) < f.Batch {
			return nil
		}
		afterRealm, afterID = page[len(page)-1].RealmID, page[len(page)-1].ID
	}
}

// releaseStaleSeat はシート a を空け、監査ログに残す（既に外れていれば何もしない）。
func (f *entFollower) releaseStaleSeat(ctx context.Context, a entitlements.MemberSeat) error {
	out, err := f.Service.ReleaseSeat(ctx, a.RealmID, a.ID, entitlements.SeatReleasedMembership)
	if err != nil {
		return err
	}
	if out.EndReason != entitlements.SeatReleasedMembership {
		return nil
	}
	return f.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		_, err := eventlog.Record(ctx, tx, f.Clock, audit.Event{Type: "entitlement_seat.released", Result: audit.ResultSuccess, RealmID: a.RealmID,
			OrgID: a.OrgID, Actor: entSystemActor, Details: map[string]any{"seat_id": out.ID, "entitlement_id": out.EntitlementID,
				"user_id": out.UserID, "reason": out.EndReason}})
		return err
	})
}
