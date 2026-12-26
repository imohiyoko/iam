package entitlements

import (
	"context"
	"errors"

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
				if a.UserID != userID || !a.Active(now) {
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

// EndOrgEntitlements は Org orgID の終わっていない利用権をすべて今終え、終えた数を返す（Org の削除）。
func (s *Service) EndOrgEntitlements(ctx context.Context, realmID, orgID string) (int, error) {
	var ids []string
	err := s.Store.Tx(ctx, func(ctx context.Context, tx Tx) error {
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
	err = s.Store.Tx(ctx, func(ctx context.Context, tx Tx) error {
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
