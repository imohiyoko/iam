package app

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/imohiyoko/iam/entitlements"
	"github.com/imohiyoko/iam/server/adminapi"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/port"
)

// 福利厚生の規則（フィーチャー entitlements。ADR 0131 の実装 4b）。
//
// 規則の対象（負担する共有 Org の使えるメンバーの個人 Org）は IAM の情報なので、ここで IAM の Storage から集めて
// entitlements.ReconcileBenefit に渡す。合わせるのは、規則を作ったとき、IAM の出来事（招待の受け入れ・所属の終わり）、
// 1 時間ごとの見直し（有効期間の終わりなど、出来事の無い変化を拾う）。

// benefitSweepEvery は全部の規則を見直す間隔。
const benefitSweepEvery = time.Hour

// membersPage は規則の対象を集めるときの Membership のページの大きさ。
const membersPage = 500

// usableMembership は Membership m が now に active で有効期間の中かを返す（停止中の人も対象のまま。シートと同じ。ADR 0131）。
func usableMembership(m port.Membership, now time.Time) bool {
	return m.Status == port.MembershipActive && (m.ValidFrom == nil || !now.Before(*m.ValidFrom)) &&
		(m.ValidUntil == nil || now.Before(*m.ValidUntil))
}

// benefitTargets は共有 Org（外部 ID）の使えるメンバーの個人 Org の写しを返す。Org が無いか削除していれば空。
func benefitTargets(ctx context.Context, st port.Storage, realmID, orgPublicID string, now time.Time) ([]entitlements.Org, error) {
	var out []entitlements.Org
	err := st.View(ctx, func(ctx context.Context, tx port.Tx) error {
		out = out[:0]
		o, err := liveOrg(ctx, tx, realmID, orgPublicID)
		if errors.Is(err, errs.NotFound) {
			return nil
		} else if err != nil {
			return err
		}
		after := ""
		for {
			ms, err := tx.Memberships().ListByOrg(ctx, realmID, o.ID, after, membersPage)
			if err != nil {
				return err
			}
			for _, m := range ms {
				if !usableMembership(m, now) {
					continue
				}
				p, err := tx.Orgs().GetPersonal(ctx, realmID, m.UserID)
				if errors.Is(err, errs.NotFound) {
					continue
				} else if err != nil {
					return err
				}
				if p.DeletedAt == nil {
					out = append(out, entitlements.Org{ID: p.PublicID, RealmID: realmID, Kind: entitlements.OrgPersonal})
				}
			}
			if len(ms) < membersPage {
				return nil
			}
			after = ms[len(ms)-1].PublicID
		}
	})
	return out, err
}

// reconcileBenefitRule は規則 r の利用権を今のメンバーに合わせる。
func reconcileBenefitRule(ctx context.Context, st port.Storage, svc *entitlements.Service, now time.Time, r entitlements.BenefitRule) (entitlements.BenefitChanges, error) {
	orgs, err := benefitTargets(ctx, st, r.RealmID, r.OrgID, now)
	if err != nil {
		return entitlements.BenefitChanges{}, err
	}
	targets := make(map[string]bool, len(orgs))
	for _, o := range orgs {
		if err := svc.SyncOrg(ctx, o); err != nil {
			return entitlements.BenefitChanges{}, err
		}
		targets[o.ID] = true
	}
	return svc.ReconcileBenefit(ctx, r.RealmID, r.ID, targets)
}

// reconcileOrgBenefits は負担する Org（外部 ID）の終えていない規則をすべて合わせる。
func reconcileOrgBenefits(ctx context.Context, st port.Storage, svc *entitlements.Service, now time.Time, realmID, orgID string) error {
	rules, err := svc.OrgBenefitRules(ctx, realmID, orgID)
	if err != nil {
		return err
	}
	for _, r := range rules {
		if r.EndedAt != nil {
			continue
		}
		if _, err := reconcileBenefitRule(ctx, st, svc, now, r); err != nil {
			return err
		}
	}
	return nil
}

// sweepBenefits は全 realm の終えていない規則をすべて見直す。
func (f *entFollower) sweepBenefits(ctx context.Context, now time.Time) error {
	afterRealm, afterID := "", ""
	for {
		rules, err := f.Service.ActiveBenefitRules(ctx, afterRealm, afterID, f.Batch)
		if err != nil {
			return err
		}
		for _, r := range rules {
			if _, err := reconcileBenefitRule(ctx, f.Storage, f.Service, now, r); err != nil {
				return err
			}
		}
		if len(rules) < f.Batch {
			return nil
		}
		afterRealm, afterID = rules[len(rules)-1].RealmID, rules[len(rules)-1].ID
	}
}

// personalOrgOf はユーザー（外部 ID）の個人 Org の外部 ID を返す。無ければ空。
func personalOrgOf(ctx context.Context, st port.Storage, realmID, userPublicID string) (string, error) {
	var out string
	err := st.View(ctx, func(ctx context.Context, tx port.Tx) error {
		u, err := tx.Users().GetByPublicID(ctx, realmID, userPublicID)
		if errors.Is(err, errs.NotFound) {
			return nil
		} else if err != nil {
			return err
		}
		p, err := tx.Orgs().GetPersonal(ctx, realmID, u.ID)
		if errors.Is(err, errs.NotFound) {
			return nil
		} else if err != nil {
			return err
		}
		out = p.PublicID
		return nil
	})
	return out, err
}

// ---------------------------------------------------------------------------
// 管理 API。

func benefitRuleOut(r entitlements.BenefitRule) adminapi.BenefitRule {
	return adminapi.BenefitRule{Id: r.ID, OrgId: r.OrgID, PlanId: r.PlanID, GraceDays: int(r.Grace / (24 * time.Hour)), CreatedAt: r.CreatedAt,
		EndedAt: r.EndedAt}
}

func benefitDetails(r entitlements.BenefitRule) map[string]any {
	return map[string]any{"benefit_rule_id": r.ID, "org_id": r.OrgID, "plan_id": r.PlanID, "grace_days": int(r.Grace / (24 * time.Hour))}
}

func (s adminServer) CreateBenefitRule(ctx context.Context, req adminapi.CreateBenefitRuleRequestObject) (adminapi.CreateBenefitRuleResponseObject, error) {
	var out entitlements.BenefitRule
	o, err := s.entOp(ctx, func(ctx context.Context) (*entAudit, error) {
		b := req.Body
		if b == nil || (b.GraceDays != nil && (*b.GraceDays < 0 || *b.GraceDays > 365)) {
			return nil, errs.WithCode(errs.KindInvalid, entitlements.CodeInvalidBenefitRule, "plan_id is required and grace_days must be within [0, 365]")
		}
		if err := s.syncOrgs(ctx, req.OrgId); err != nil {
			return nil, err
		}
		r := entitlements.BenefitRule{RealmID: s.a.realm.ID, OrgID: req.OrgId, PlanID: b.PlanId, Grace: time.Duration(deref(b.GraceDays)) * 24 * time.Hour}
		var err error
		if out, err = s.a.entitlements.CreateBenefitRule(ctx, r); err != nil {
			return nil, err
		}
		// 今のメンバーにはすぐ付ける。失敗しても規則は残り、見直しで付く。
		if _, err := reconcileBenefitRule(ctx, s.a.deps.Storage, s.a.entitlements, s.a.deps.Clock.Now(), out); err != nil {
			s.a.deps.Logger.WarnContext(ctx, "entitlements: initial benefit reconcile failed", "benefit_rule_id", out.ID, "error", err)
		}
		return &entAudit{"benefit_rule.created", benefitDetails(out)}, nil
	})
	switch {
	case err != nil:
		return nil, err
	case o.status == http.StatusOK:
		return adminapi.CreateBenefitRule201JSONResponse(benefitRuleOut(out)), nil
	case o.status == http.StatusBadRequest:
		return adminapi.CreateBenefitRule400JSONResponse{ErrorJSONResponse: adminapi.ErrorJSONResponse(o.body)}, nil
	case o.status == http.StatusUnauthorized:
		return adminapi.CreateBenefitRule401JSONResponse(o.body), nil
	case o.status == http.StatusForbidden:
		return adminapi.CreateBenefitRule403JSONResponse(o.body), nil
	case o.status == http.StatusNotFound:
		return adminapi.CreateBenefitRule404JSONResponse(o.body), nil
	case o.status == http.StatusConflict:
		return adminapi.CreateBenefitRule409JSONResponse(o.body), nil
	}
	return nil, errUnexpected(o)
}

func (s adminServer) ListBenefitRules(ctx context.Context, req adminapi.ListBenefitRulesRequestObject) (adminapi.ListBenefitRulesResponseObject, error) {
	out := adminapi.BenefitRules{Rules: []adminapi.BenefitRule{}}
	o, err := s.entOp(ctx, func(ctx context.Context) (*entAudit, error) {
		if err := s.a.deps.Storage.View(ctx, func(ctx context.Context, tx port.Tx) error {
			_, err := liveOrg(ctx, tx, s.a.realm.ID, req.OrgId)
			return err
		}); err != nil {
			return nil, err
		}
		rs, err := s.a.entitlements.OrgBenefitRules(ctx, s.a.realm.ID, req.OrgId)
		for _, r := range rs {
			out.Rules = append(out.Rules, benefitRuleOut(r))
		}
		return nil, err
	})
	switch {
	case err != nil:
		return nil, err
	case o.status == http.StatusOK:
		return adminapi.ListBenefitRules200JSONResponse(out), nil
	case o.status == http.StatusUnauthorized:
		return adminapi.ListBenefitRules401JSONResponse{ErrorJSONResponse: adminapi.ErrorJSONResponse(o.body)}, nil
	case o.status == http.StatusForbidden:
		return adminapi.ListBenefitRules403JSONResponse(o.body), nil
	case o.status == http.StatusNotFound:
		return adminapi.ListBenefitRules404JSONResponse(o.body), nil
	}
	return nil, errUnexpected(o)
}

func (s adminServer) EndBenefitRule(ctx context.Context, req adminapi.EndBenefitRuleRequestObject) (adminapi.EndBenefitRuleResponseObject, error) {
	var out entitlements.BenefitRule
	o, err := s.entOp(ctx, func(ctx context.Context) (*entAudit, error) {
		prev, err := s.a.entitlements.BenefitRule(ctx, s.a.realm.ID, req.RuleId)
		if err != nil {
			return nil, err
		}
		if out, err = s.a.entitlements.EndBenefitRule(ctx, s.a.realm.ID, req.RuleId); err != nil || prev.EndedAt != nil {
			return nil, err
		}
		return &entAudit{"benefit_rule.ended", benefitDetails(out)}, nil
	})
	switch {
	case err != nil:
		return nil, err
	case o.status == http.StatusOK:
		return adminapi.EndBenefitRule200JSONResponse(benefitRuleOut(out)), nil
	case o.status == http.StatusUnauthorized:
		return adminapi.EndBenefitRule401JSONResponse{ErrorJSONResponse: adminapi.ErrorJSONResponse(o.body)}, nil
	case o.status == http.StatusForbidden:
		return adminapi.EndBenefitRule403JSONResponse(o.body), nil
	case o.status == http.StatusNotFound:
		return adminapi.EndBenefitRule404JSONResponse(o.body), nil
	}
	return nil, errUnexpected(o)
}
