package entitlements

import (
	"context"
	"errors"
	"time"

	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/id"
)

// 福利厚生の規則（ADR 0131 の「福利厚生と退職」）。規則は「共有 Org A のメンバーに、その人の個人 Org でプラン P を A の負担で
// 使わせる」。どのメンバーが対象かは IAM の情報なので、呼び出し元（server）が IAM で今のメンバーの個人 Org を集めて
// ReconcileBenefit に渡す。ここはその集合と利用権を突き合わせるだけで、IAM を読まない。

// MaxBenefitGrace は福利厚生の所属の終わりの後の猶予の上限。
const MaxBenefitGrace = 365 * 24 * time.Hour

// CodeInvalidBenefitRule は福利厚生の規則の内容の誤り。
const CodeInvalidBenefitRule = "invalid_benefit_rule"

// CreateBenefitRule は規則を作る。負担する Org は共有 Org で、プランは個人 Org を対象にできること。Org の写しが無ければ
// errs.FailedPrecondition（呼び出し元が先に SyncOrg する）。
func (s *Service) CreateBenefitRule(ctx context.Context, r BenefitRule) (BenefitRule, error) {
	if r.RealmID == "" || r.OrgID == "" || r.PlanID == "" || r.Grace < 0 || r.Grace > MaxBenefitGrace {
		return r, errs.WithCode(errs.KindInvalid, CodeInvalidBenefitRule, "invalid benefit rule")
	}
	r.ID, r.EndedAt = id.NewExternal(id.BenefitRule), nil
	err := s.Store.Tx(ctx, func(ctx context.Context, tx Tx) error {
		r.CreatedAt = s.Clock.Now()
		o, err := tx.GetOrg(ctx, r.RealmID, r.OrgID)
		if err != nil {
			return errs.Wrap(errs.KindFailedPrecondition, err, "org")
		}
		if o.Kind != OrgShared {
			return errs.WithCode(errs.KindFailedPrecondition, CodeOrgKindNotAllowed, "benefits are paid by a shared org")
		}
		p, err := tx.GetPlan(ctx, r.RealmID, r.PlanID)
		if err != nil {
			return errs.Wrap(errs.KindInvalid, err, "plan")
		}
		if !p.Allows(OrgPersonal) {
			return errs.WithCode(errs.KindFailedPrecondition, CodeOrgKindNotAllowed, "plan does not allow personal orgs")
		}
		if p.SeatMode != SeatsAllMembers {
			// 個人 Org の利用権にシートを割り当てる人は持ち主だけなので、シート制のプランは配らない。
			return errs.WithCode(errs.KindInvalid, CodeInvalidBenefitRule, "benefit plans must be all_members")
		}
		return tx.CreateBenefitRule(ctx, r)
	})
	return r, err
}

// BenefitRule は規則を返す。
func (s *Service) BenefitRule(ctx context.Context, realmID, ruleID string) (BenefitRule, error) {
	var r BenefitRule
	err := s.Store.View(ctx, func(ctx context.Context, tx Tx) error {
		var err error
		r, err = tx.GetBenefitRule(ctx, realmID, ruleID)
		return err
	})
	return r, err
}

// OrgBenefitRules は負担する Org の規則を作成の順に返す（終えたものも含む）。
func (s *Service) OrgBenefitRules(ctx context.Context, realmID, orgID string) ([]BenefitRule, error) {
	var out []BenefitRule
	err := s.Store.View(ctx, func(ctx context.Context, tx Tx) error {
		var err error
		out, err = tx.ListBenefitRulesByOrg(ctx, realmID, orgID)
		return err
	})
	return out, err
}

// ActiveBenefitRules は全 realm の終えていない規則を、realm と ID の順に afterRealm・afterID の後から最大 limit 件返す。
func (s *Service) ActiveBenefitRules(ctx context.Context, afterRealm, afterID string, limit int) ([]BenefitRule, error) {
	var out []BenefitRule
	err := s.Store.View(ctx, func(ctx context.Context, tx Tx) error {
		var err error
		out, err = tx.ListActiveBenefitRules(ctx, afterRealm, afterID, limit)
		return err
	})
	return out, err
}

// EndBenefitRule は規則を終え、規則から作った利用権を今終える（データは個人 Org に結び付くので消さない）。終えていれば何もしない。
func (s *Service) EndBenefitRule(ctx context.Context, realmID, ruleID string) (BenefitRule, error) {
	var r BenefitRule
	err := s.Store.Tx(ctx, func(ctx context.Context, tx Tx) error {
		var err error
		if r, err = tx.GetBenefitRule(ctx, realmID, ruleID); err != nil || r.EndedAt != nil {
			return err
		}
		now := s.Clock.Now()
		r.EndedAt = &now
		if err := tx.UpdateBenefitRule(ctx, r); err != nil {
			return err
		}
		ents, err := tx.ListEntitlementsBySource(ctx, realmID, SourceBenefit, r.ID)
		if err != nil {
			return err
		}
		for _, e := range ents {
			if e.Status == StatusEnded {
				continue
			}
			if err := endNow(ctx, tx, &e, now); err != nil {
				return err
			}
		}
		return nil
	})
	return r, err
}

// endNow は利用権 e を now で終え、有効なシートの割り当ても終える（End と同じ。トランザクションの中で使う）。
func endNow(ctx context.Context, tx Tx, e *Entitlement, now time.Time) error {
	e.Status = StatusEnded
	if e.EndsAt == nil || e.EndsAt.After(now) {
		e.EndsAt = &now
	}
	if err := tx.UpdateEntitlement(ctx, *e); err != nil {
		return err
	}
	seats, err := tx.ListSeatsByEntitlement(ctx, e.RealmID, e.ID)
	if err != nil {
		return err
	}
	for _, a := range seats {
		if a.EndsAt == nil || a.EndsAt.After(now) {
			a.EndsAt, a.EndReason = &now, SeatReleasedEntitlement
			if err := tx.UpdateSeat(ctx, a); err != nil {
				return err
			}
		}
	}
	return nil
}

// BenefitChanges は ReconcileBenefit で変えた数。
type BenefitChanges struct {
	Granted   int // 新しく作った利用権
	Scheduled int // 所属が無くなり、猶予の後に終わるようにした利用権
	Restored  int // 猶予の間に戻ったので、終わりの予定を外した利用権
}

// ReconcileBenefit は規則 r の利用権を、今の対象（個人 Org の ID の集合）に合わせる。
//
//   - 対象で、使える利用権が無ければ作る（開始は今、終わりは無期限、負担は規則の Org）
//   - 対象で、所属の終わりで終わりを予定した利用権があれば、予定を外す（猶予の間に戻った）
//   - 対象でなく、終わりの予定が無い利用権は、今に猶予を足した時刻で終わるようにする（所属の終わりの時刻が分かるときは
//     MemberLeft が先にその時刻で予定する）
//
// 個人 Org の写しが無ければ作れないので、呼び出し元が先に SyncOrg する。終えた規則には何もしない。何度呼んでも同じ結果になる。
func (s *Service) ReconcileBenefit(ctx context.Context, realmID, ruleID string, targets map[string]bool) (BenefitChanges, error) {
	var ch BenefitChanges
	err := s.Store.Tx(ctx, func(ctx context.Context, tx Tx) error {
		ch = BenefitChanges{}
		now := s.Clock.Now()
		r, err := tx.GetBenefitRule(ctx, realmID, ruleID)
		if err != nil || r.EndedAt != nil {
			return err
		}
		ents, err := tx.ListEntitlementsBySource(ctx, realmID, SourceBenefit, r.ID)
		if err != nil {
			return err
		}
		covered := map[string]bool{}
		for _, e := range ents {
			if e.Status == StatusEnded || (e.EndsAt != nil && !now.Before(*e.EndsAt)) {
				continue
			}
			switch {
			case targets[e.OrgID] && e.EndsAt != nil:
				e.EndsAt = nil
				if err := tx.UpdateEntitlement(ctx, e); err != nil {
					return err
				}
				ch.Restored++
			case !targets[e.OrgID] && e.EndsAt == nil:
				end := now.Add(r.Grace)
				if r.Grace == 0 {
					if err := endNow(ctx, tx, &e, now); err != nil {
						return err
					}
				} else {
					e.EndsAt = &end
					if err := tx.UpdateEntitlement(ctx, e); err != nil {
						return err
					}
				}
				ch.Scheduled++
			}
			covered[e.OrgID] = true
		}
		for orgID, want := range targets {
			if !want || covered[orgID] {
				continue
			}
			o, err := tx.GetOrg(ctx, realmID, orgID)
			if errors.Is(err, errs.NotFound) {
				continue // 写しが無い Org は次の見直しで作る
			} else if err != nil {
				return err
			}
			if o.Kind != OrgPersonal {
				continue
			}
			e := Entitlement{ID: id.NewExternal(id.Entitlement), RealmID: realmID, OrgID: orgID, PlanID: r.PlanID, Source: SourceBenefit,
				SourceRef: r.ID, PayerOrgID: r.OrgID, StartsAt: now, Status: StatusActive, CreatedAt: now}
			if err := tx.CreateEntitlement(ctx, e); err != nil {
				return err
			}
			ch.Granted++
		}
		return nil
	})
	return ch, err
}

// MemberLeft は、負担する Org orgID の所属が時刻 at に終わった人の個人 Org personalOrgID について、その Org の規則の利用権の
// 終わりを at に猶予を足した時刻にする（すでにそれより早い終わりがあればそのまま）。その時刻が過ぎていれば今終える。
// 変えた数を返す。何度呼んでも同じ結果になる。
func (s *Service) MemberLeft(ctx context.Context, realmID, orgID, personalOrgID string, at time.Time) (int, error) {
	n := 0
	err := s.Store.Tx(ctx, func(ctx context.Context, tx Tx) error {
		n = 0
		now := s.Clock.Now()
		rules, err := tx.ListBenefitRulesByOrg(ctx, realmID, orgID)
		if err != nil {
			return err
		}
		for _, r := range rules {
			if r.EndedAt != nil {
				continue
			}
			ents, err := tx.ListEntitlementsBySource(ctx, realmID, SourceBenefit, r.ID)
			if err != nil {
				return err
			}
			end := at.Add(r.Grace)
			for _, e := range ents {
				if e.OrgID != personalOrgID || e.Status == StatusEnded || (e.EndsAt != nil && !e.EndsAt.After(end)) {
					continue
				}
				if !now.Before(end) {
					if err := endNow(ctx, tx, &e, end); err != nil {
						return err
					}
				} else {
					e.EndsAt = &end
					if err := tx.UpdateEntitlement(ctx, e); err != nil {
						return err
					}
				}
				n++
			}
		}
		return nil
	})
	return n, err
}
