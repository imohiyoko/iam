package entitlements

import (
	"context"
	"errors"

	"github.com/imohiyoko/iam/shared/id"

	"github.com/imohiyoko/iam/shared/errs"
)

// IAM の出来事を受けて写しと割り当てを直す操作（ADR 0131 の実装 4）。どれも何度呼んでも同じ結果になる（出来事は少なくとも
// 1 回届く）。

// ReleaseMemberSeats は Org orgID の利用権にある、ユーザー userID の有効なシートの割り当てを今終え、終えた数を返す
// （Membership の終わり。ADR 0131 の「シート」）。
func (s *Service) ReleaseMemberSeats(ctx context.Context, realmID, orgID, userID, reason string) (int, error) {
	n := 0
	err := s.Store.Tx(ctx, func(ctx context.Context, tx Tx) error {
		n = 0
		now := s.Clock.Now()
		ents, err := tx.ListEntitlementsByOrg(ctx, realmID, orgID)
		if err != nil {
			return err
		}
		for _, e := range ents {
			seats, err := tx.ListSeatsByEntitlement(ctx, realmID, e.ID)
			if err != nil {
				return err
			}
			for _, a := range seats {
				if a.Holder() != HolderUser || a.UserID != userID || !a.Active(now) {
					continue
				}
				a.EndsAt, a.EndReason = &now, reason
				if err := tx.UpdateSeat(ctx, a); err != nil {
					return err
				}
				n++
			}
		}
		return nil
	})
	return n, err
}

// TransferMemberSeats は Org orgID の利用権にある、ユーザー from の有効なシートの割り当てを今終え（理由 merged）、into に
// 同じ利用権のシートを割り当て直す（アカウント統合。Membership を into に引き継ぐのに合わせる）。into が既にその利用権の
// シートを持っていれば割り当て直さない（シートが 1 つ空く）。from の席を空けてから割り当てるので、シート数は超えない。
// 移した（終えた）数を返す。
func (s *Service) TransferMemberSeats(ctx context.Context, realmID, orgID, from, into string) (int, error) {
	n := 0
	err := s.Store.Tx(ctx, func(ctx context.Context, tx Tx) error {
		n = 0
		now := s.Clock.Now()
		ents, err := tx.ListEntitlementsByOrg(ctx, realmID, orgID)
		if err != nil {
			return err
		}
		for _, e := range ents {
			seats, err := tx.ListSeatsByEntitlement(ctx, realmID, e.ID)
			if err != nil {
				return err
			}
			moved, has := false, false
			for _, a := range seats {
				if a.Holder() != HolderUser || !a.Active(now) {
					continue
				}
				switch a.UserID {
				case into:
					has = true
				case from:
					a.EndsAt, a.EndReason = &now, SeatReleasedMerged
					if err := tx.UpdateSeat(ctx, a); err != nil {
						return err
					}
					moved = true
					n++
				}
			}
			if moved && !has && e.InEffect(now) {
				if err := tx.CreateSeat(ctx, SeatAssignment{ID: id.NewExternal(id.SeatAssignment), RealmID: realmID, EntitlementID: e.ID,
					HolderType: HolderUser, UserID: into, StartsAt: now}); err != nil {
					return err
				}
			}
		}
		return nil
	})
	return n, err
}

// MemberSeat は外していないシートの割り当てと、その利用権の Org（所属の見直しに使う）。
type MemberSeat struct {
	SeatAssignment
	OrgID string
}

// OpenSeats は全 realm の外していないシートの割り当てを、realm と ID の順に afterRealm・afterID の後から最大 limit 件、
// 利用権の Org と合わせて返す（所属の見直し。IAM の側で Membership が使えるかを確かめる）。
func (s *Service) OpenSeats(ctx context.Context, afterRealm, afterID string, limit int) ([]MemberSeat, error) {
	var out []MemberSeat
	err := s.Store.View(ctx, func(ctx context.Context, tx Tx) error {
		out = out[:0]
		seats, err := tx.ListOpenSeats(ctx, afterRealm, afterID, limit)
		if err != nil {
			return err
		}
		orgs := map[string]string{}
		for _, a := range seats {
			k := a.RealmID + "\x00" + a.EntitlementID
			org, ok := orgs[k]
			if !ok {
				e, err := tx.GetEntitlement(ctx, a.RealmID, a.EntitlementID)
				if err != nil {
					return err
				}
				org, orgs[k] = e.OrgID, e.OrgID
			}
			out = append(out, MemberSeat{SeatAssignment: a, OrgID: org})
		}
		return nil
	})
	return out, err
}

// ReleaseStaleSeat はシートの割り当てを今終え（理由は人なら membership_ended、サービスアカウントなら service_account_ended）、
// 同じトランザクションで知らせ（NoticeSeatReleased）を残す（所属の見直し）。既に終わっていれば何もせず、released は false。
func (s *Service) ReleaseStaleSeat(ctx context.Context, realmID, seatID string) (a SeatAssignment, released bool, err error) {
	err = s.Store.Tx(ctx, func(ctx context.Context, tx Tx) error {
		released = false
		now := s.Clock.Now()
		var err error
		if a, err = tx.GetSeat(ctx, realmID, seatID); err != nil {
			return err
		}
		if !a.Active(now) {
			return nil
		}
		a.EndsAt, a.EndReason = &now, SeatReleasedMembership
		if a.Holder() == HolderServiceAccount {
			a.EndReason = SeatReleasedServiceAccount
		}
		if err := tx.UpdateSeat(ctx, a); err != nil {
			return err
		}
		released = true
		return tx.CreateNotice(ctx, Notice{ID: id.NewExternal(id.Notice), RealmID: realmID, Kind: NoticeSeatReleased, RefID: a.ID,
			Reason: a.EndReason, CreatedAt: now})
	})
	return a, released, err
}

// Notices は送信待ちの知らせを、残した順に最大 limit 件返す。
func (s *Service) Notices(ctx context.Context, limit int) ([]Notice, error) {
	var out []Notice
	err := s.Store.View(ctx, func(ctx context.Context, tx Tx) error {
		var err error
		out, err = tx.ListNotices(ctx, limit)
		return err
	})
	return out, err
}

// DeleteNotice は送れた知らせを消す。
func (s *Service) DeleteNotice(ctx context.Context, realmID, id string) error {
	return s.Store.Tx(ctx, func(ctx context.Context, tx Tx) error { return tx.DeleteNotice(ctx, realmID, id) })
}

// EndOrgEntitlements は Org orgID の終わっていない利用権をすべて今終え、終えた数を返す（Org の削除）。
func (s *Service) EndOrgEntitlements(ctx context.Context, realmID, orgID string) (int, error) {
	var ids []string
	err := s.Store.View(ctx, func(ctx context.Context, tx Tx) error {
		ents, err := tx.ListEntitlementsByOrg(ctx, realmID, orgID)
		ids = ids[:0]
		for _, e := range ents {
			if e.Status != StatusEnded {
				ids = append(ids, e.ID)
			}
		}
		return err
	})
	if err != nil {
		return 0, err
	}
	n := 0
	for _, id := range ids {
		_, err := s.End(ctx, realmID, id)
		var e *errs.Error
		switch {
		case errors.As(err, &e) && e.Code == CodeEntitlementEnded:
			// 同時に終えられた。
		case err != nil:
			return n, err
		default:
			n++
		}
	}
	return n, nil
}

// Cursor は名前 name の読み進めた位置を返す。無ければ ok は false。
func (s *Service) Cursor(ctx context.Context, name string) (seq int64, ok bool, err error) {
	err = s.Store.View(ctx, func(ctx context.Context, tx Tx) error {
		seq, err = tx.GetCursor(ctx, name)
		return err
	})
	if errors.Is(err, errs.NotFound) {
		return 0, false, nil
	}
	return seq, err == nil, err
}

// SetCursor は名前 name の読み進めた位置を置き換える。
func (s *Service) SetCursor(ctx context.Context, name string, seq int64) error {
	return s.Store.Tx(ctx, func(ctx context.Context, tx Tx) error { return tx.PutCursor(ctx, name, seq) })
}
