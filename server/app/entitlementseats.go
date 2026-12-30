package app

import (
	"context"
	"errors"
	"time"

	"github.com/imohiyoko/iam/authn/org"
	"github.com/imohiyoko/iam/entitlements"
	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/port"
)

// シートの割り当てを IAM の所属に合わせる（フィーチャー entitlements。ADR 0131）。
//
// 所属が終わる出来事（membership.ended）では、その時刻にシートを空ける（entitlementsevents.go）。出来事の無い変化は
// ここで拾う。
//   - アカウント統合（user.merged）: 統合元の Membership は統合先に引き継がれるので、シートも統合先に移す。
//   - 有効期間の終わりなど: 1 時間ごとに外していないシートを全部見て、Membership が使えなく（active で有効期間の中で
//     なく）なっていれば空け、監査ログ entitlement_seat.released に残す。
//   - サービスアカウントの枠（ADR 0148）: 同じ見直しで、サービスアカウントが削除・停止されたか、Org から外れていれば空ける。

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
	err := f.Storage.View(ctx, func(ctx context.Context, tx port.Tx) error {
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

// holderState はシートの持ち主の、Org での今の状態。
type holderState int

const (
	holderUnusable holderState = iota // 使えるメンバーでない（シートを空ける）
	holderUsable                      // 使えるメンバー
	holderMerged                      // 統合された（シートは統合の出来事で統合先に移すので、見直しでは空けない）
)

// memberState はユーザー（外部 ID）が Org（外部 ID）の今使えるメンバーかを返す。個人 Org は持ち主、共有 Org は active で
// 有効期間の中の Membership（停止中の人も含む）。ユーザーが統合されていれば holderMerged。ユーザーが active でないか、
// ユーザー・Org が無いか、Org を削除していれば holderUnusable。
func memberState(ctx context.Context, tx port.Tx, realmID, orgID, userID string, now time.Time) (holderState, error) {
	o, err := liveOrg(ctx, tx, realmID, orgID)
	if errors.Is(err, errs.NotFound) {
		return holderUnusable, nil
	} else if err != nil {
		return holderUnusable, err
	}
	u, err := tx.Users().GetByPublicID(ctx, realmID, userID)
	if errors.Is(err, errs.NotFound) {
		return holderUnusable, nil
	} else if err != nil {
		return holderUnusable, err
	}
	switch {
	case u.Status == port.UserMerged:
		return holderMerged, nil
	case u.Status != port.UserActive:
		return holderUnusable, nil
	case o.Kind == port.OrgPersonal:
		if o.PersonalOwnerID == u.ID {
			return holderUsable, nil
		}
		return holderUnusable, nil
	}
	m, err := tx.Memberships().GetByUserOrg(ctx, realmID, u.ID, o.ID)
	if errors.Is(err, errs.NotFound) {
		return holderUnusable, nil
	} else if err != nil {
		return holderUnusable, err
	}
	if usableMembership(m, now) {
		return holderUsable, nil
	}
	return holderUnusable, nil
}

// orgServiceAccountState はサービスアカウント（外部 ID）が Org（外部 ID）に属し、枠を持ち続けられる（削除しておらず、
// 自身の有効期間の中）かを返す（ADR 0148）。人のシートと同じく、サービスアカウントや Org の一時的な停止では false にしない
// （停止を解いたら元の枠で使えるように）。認証の可否（serviceaccount.Available）とは分ける。サービスアカウント・Org が
// 無いか、Org を削除していれば false。
func orgServiceAccountState(ctx context.Context, tx port.Tx, realmID, orgID, saID string, now time.Time) (bool, error) {
	o, err := liveOrg(ctx, tx, realmID, orgID)
	if errors.Is(err, errs.NotFound) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	sa, err := tx.ServiceAccounts().Get(ctx, realmID, saID)
	if errors.Is(err, errs.NotFound) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	switch {
	case sa.OrgID != o.ID, sa.DeletedAt != nil:
		return false, nil
	case sa.ValidFrom != nil && now.Before(*sa.ValidFrom), sa.ValidUntil != nil && !now.Before(*sa.ValidUntil):
		return false, nil
	}
	return true, nil
}

// seatHolderState はシートの持ち主の今の状態を返す。サービスアカウントは使えるか使えないかだけ（統合は無い）。
func seatHolderState(ctx context.Context, tx port.Tx, a entitlements.MemberSeat, now time.Time) (holderState, error) {
	if a.Holder() != entitlements.HolderServiceAccount {
		return memberState(ctx, tx, a.RealmID, a.OrgID, a.UserID, now)
	}
	ok, err := orgServiceAccountState(ctx, tx, a.RealmID, a.OrgID, a.UserID, now)
	if ok {
		return holderUsable, err
	}
	return holderUnusable, err
}

// memberUsable は memberState が holderUsable かを返す（統合されたユーザーは使えない）。
func memberUsable(ctx context.Context, tx port.Tx, realmID, orgID, userID string, now time.Time) (bool, error) {
	st, err := memberState(ctx, tx, realmID, orgID, userID, now)
	return st == holderUsable, err
}

// sweepSeats は全 realm の外していないシートを見直し、Membership が使えなくなった人のシートと、使えなくなったサービス
// アカウントの枠を空ける。判定の時刻はページ
// ごとに取り直す（見直しの間に割り当てたシートを、始めの時刻で判定しない）。統合されたユーザーのシートは空けない
// （統合の出来事をまだ読んでいなくても、統合先に移せるように）。
func (f *entFollower) sweepSeats(ctx context.Context) error {
	afterRealm, afterID := "", ""
	for {
		page, err := f.Service.OpenSeats(ctx, afterRealm, afterID, f.Batch)
		if err != nil {
			return err
		}
		var stale []entitlements.MemberSeat
		if err := f.Storage.View(ctx, func(ctx context.Context, tx port.Tx) error {
			stale = stale[:0]
			now := f.Clock.Now()
			for _, a := range page {
				st, err := seatHolderState(ctx, tx, a, now)
				if err != nil {
					return err
				}
				if st == holderUnusable {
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
			return f.deliverNotices(ctx)
		}
		afterRealm, afterID = page[len(page)-1].RealmID, page[len(page)-1].ID
	}
}

// releaseStaleSeat はシート a を空ける（既に外れていれば何もしない）。監査ログへは、同じトランザクションで残した知らせを
// deliverNotices が送る。
func (f *entFollower) releaseStaleSeat(ctx context.Context, a entitlements.MemberSeat) error {
	_, _, err := f.Service.ReleaseStaleSeat(ctx, a.RealmID, a.ID)
	return err
}
