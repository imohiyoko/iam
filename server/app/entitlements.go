package app

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/imohiyoko/iam/authz/check"
	"github.com/imohiyoko/iam/authz/permcatalog"
	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/entitlements"
	"github.com/imohiyoko/iam/server/adminapi"
	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/eventlog"
	"github.com/imohiyoko/iam/shared/id"
	"github.com/imohiyoko/iam/shared/port"
)

// 課金のプラン・利用権・シートの管理 API（フィーチャー entitlements。ADR 0131）。
//
// 利用権は entitlements の Storage にあり、IAM の Storage と 1 つのトランザクションにしない。IAM の情報（Org の種類、
// ユーザーと所属）は IAM の Storage で読んでから entitlements に渡す。Org とユーザーは外部 ID（トークンの org_id・sub と同じ）で
// 渡すので、判定の API は IAM を読まずに答えられる。監査ログは entitlements の変更をコミットした後で IAM の Storage に書く
// （書けなければ 500 を返すが、変更は残る）。

// codeEntitlementsDisabled はフィーチャー entitlements が動いていないときの誤りのコード。
const codeEntitlementsDisabled = "entitlements_disabled"

// codeNotAMember はシートを割り当てる人が Org の使えるメンバーでないときの誤りのコード。
const codeNotAMember = "not_a_member"

// entAudit は管理 API の操作の後で監査ログに残す出来事。
type entAudit struct {
	typ     string
	details map[string]any
}

// entOp は entitlements:manage を確かめ、フィーチャーが動いていれば fn を実行し、成功なら監査ログに残す。成功なら status は 200。
func (s adminServer) entOp(ctx context.Context, fn func(ctx context.Context) (*entAudit, error)) (outcome, error) {
	p, d, err := s.a.authorize(ctx, role.PermEntitlementsManage)
	if o, ok, err := outcomeOf(d, err); !ok {
		return o, err
	}
	if s.a.entitlements == nil {
		return failed(http.StatusNotFound, codeEntitlementsDisabled), nil
	}
	ev, err := fn(ctx)
	if o, ok, err := entOutcome(err); !ok {
		return o, err
	}
	if ev != nil {
		err := s.a.deps.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
			_, err := eventlog.Record(ctx, tx, s.a.deps.Clock, audit.Event{Type: ev.typ, Result: audit.ResultSuccess, RealmID: s.a.realm.ID,
				Actor: p.Actor, RequestID: requestID(ctx), Details: ev.details})
			return err
		})
		if err != nil {
			return outcome{}, fmt.Errorf("entitlements: record %s: %w", ev.typ, err)
		}
	}
	return outcome{status: http.StatusOK}, nil
}

// entOutcome は entitlements の誤りを応答の状態にする。ok は成功。
func entOutcome(err error) (outcome, bool, error) {
	var e *errs.Error
	switch {
	case err == nil:
		return outcome{}, true, nil
	case errors.Is(err, errs.NotFound):
		return failed(http.StatusNotFound, "not_found"), false, nil
	case errors.Is(err, errs.Invalid) && errors.As(err, &e):
		return outcome{status: http.StatusBadRequest, body: adminError(errCodeOr(err, "invalid_request"), e.Msg)}, false, nil
	case (errors.Is(err, errs.FailedPrecondition) || errors.Is(err, errs.Conflict)) && errCode(err) != "":
		return outcome{status: http.StatusConflict, body: adminError(errCode(err), "")}, false, nil
	}
	return outcome{}, false, err
}

func entPlanOut(p entitlements.Plan) adminapi.EntitlementPlan {
	out := adminapi.EntitlementPlan{Id: p.ID, Service: p.Service, Name: p.Name, Features: append([]string{}, p.Features...),
		Limits: map[string]int64{}, OrgKinds: []adminapi.EntitlementPlanOrgKinds{}, SeatMode: adminapi.EntitlementPlanSeatMode(p.SeatMode),
		MachineAccess: adminapi.EntitlementPlanMachineAccess(p.Machine()), MachineFeatures: append([]string{}, p.MachineFeatures...),
		MachineIncluded: p.MachineIncluded}
	for k, v := range p.Limits {
		out.Limits[k] = v
	}
	for _, k := range p.OrgKinds {
		out.OrgKinds = append(out.OrgKinds, adminapi.EntitlementPlanOrgKinds(k))
	}
	return out
}

// entOut は利用権を API の形にする。終えた利用権には、連携先がデータを残す期限を付ける（プランの連携先の日数。ADR 0131）。
// サービスアカウントに枠を割り当てるプランなら、無料枠を足した枠の数を付ける（ADR 0148）。
func (s adminServer) entOut(ctx context.Context, e entitlements.Entitlement) adminapi.Entitlement {
	out := adminapi.Entitlement{Id: e.ID, OrgId: e.OrgID, PlanId: e.PlanID, Seats: e.Seats, MachineSeats: e.MachineSeats,
		Source: adminapi.EntitlementSource(e.Source), PayerOrgId: e.PayerOrgID, StartsAt: e.StartsAt, EndsAt: e.EndsAt,
		Status: adminapi.EntitlementStatus(e.Status), SuspendedAt: e.SuspendedAt, CreatedAt: e.CreatedAt}
	if p, err := s.a.entitlements.Plan(ctx, e.RealmID, e.PlanID); err == nil {
		if e.Status == entitlements.StatusEnded {
			out.DataRetainedUntil = s.a.entitlements.DataRetainedUntil(p, e)
		}
		if p.Machine() == entitlements.MachineAssigned {
			n := s.a.entitlements.MachineIncluded(p) + e.MachineSeats
			out.MachineCapacity = &n
		}
	}
	if e.SourceRef != "" {
		out.SourceRef = &e.SourceRef
	}
	if e.SuspendReason != "" {
		out.SuspendReason = &e.SuspendReason
	}
	return out
}

func seatOut(a entitlements.SeatAssignment) adminapi.SeatAssignment {
	out := adminapi.SeatAssignment{Id: a.ID, EntitlementId: a.EntitlementID, HolderType: adminapi.SeatAssignmentHolderType(a.Holder()),
		StartsAt: a.StartsAt, EndsAt: a.EndsAt}
	if a.Holder() == entitlements.HolderServiceAccount {
		out.ServiceAccountId = &a.UserID
	} else {
		out.UserId = &a.UserID
	}
	if a.EndReason != "" {
		r := adminapi.SeatAssignmentEndReason(a.EndReason)
		out.EndReason = &r
	}
	return out
}

// seatDetails は監査ログに残すシートの割り当ての持ち主（人は user_id、サービスアカウントは service_account_id）。
func seatDetails(a entitlements.SeatAssignment, d map[string]any) map[string]any {
	if a.Holder() == entitlements.HolderServiceAccount {
		d["service_account_id"] = a.UserID
	} else {
		d["user_id"] = a.UserID
	}
	return d
}

func entDetails(e entitlements.Entitlement) map[string]any {
	return map[string]any{"entitlement_id": e.ID, "org_id": e.OrgID, "plan_id": e.PlanID, "status": string(e.Status)}
}

// liveOrg は IAM の Org（外部 ID）を読む。無いか削除していれば errs.NotFound。
func liveOrg(ctx context.Context, tx port.Tx, realmID, publicID string) (port.Org, error) {
	o, err := tx.Orgs().GetByPublicID(ctx, realmID, publicID)
	if err == nil && o.DeletedAt != nil {
		err = errs.New(errs.KindNotFound, "org deleted")
	}
	return o, err
}

// syncOrgs は Org（外部 ID）を IAM で確かめ、その種類を entitlements の写しに入れる。IAM の出来事の購読（ADR 0131 の実装 4）の
// 前でも、付けるときに写しがあるようにする。
func (s adminServer) syncOrgs(ctx context.Context, publicIDs ...string) error {
	var orgs []entitlements.Org
	err := s.a.deps.Storage.View(ctx, func(ctx context.Context, tx port.Tx) error {
		for _, pid := range publicIDs {
			o, err := liveOrg(ctx, tx, s.a.realm.ID, pid)
			if err != nil {
				return err
			}
			orgs = append(orgs, entitlements.Org{ID: o.PublicID, RealmID: s.a.realm.ID, Kind: entitlements.OrgKind(o.Kind)})
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, o := range orgs {
		if err := s.a.entitlements.SyncOrg(ctx, o); err != nil {
			return err
		}
	}
	return nil
}

// usableMember は、ユーザー（外部 ID）が Org（外部 ID）の使えるメンバーかを IAM で確かめる。個人 Org は持ち主だけ、共有 Org は
// active な Membership。使えなければ 409 not_a_member。ユーザーか Org が無ければ errs.NotFound。
func (s adminServer) usableMember(ctx context.Context, orgPublicID, userPublicID string) error {
	return s.a.deps.Storage.View(ctx, func(ctx context.Context, tx port.Tx) error {
		// Org・ユーザーが無ければ 404（見直しの memberUsable は false として扱う）。
		if _, err := liveOrg(ctx, tx, s.a.realm.ID, orgPublicID); err != nil {
			return err
		}
		if _, err := tx.Users().GetByPublicID(ctx, s.a.realm.ID, userPublicID); err != nil {
			return err
		}
		ok, err := memberUsable(ctx, tx, s.a.realm.ID, orgPublicID, userPublicID, s.a.deps.Clock.Now())
		if err == nil && !ok {
			err = errs.WithCode(errs.KindFailedPrecondition, codeNotAMember, "user is not a usable member of the org")
		}
		return err
	})
}

// usableOrgServiceAccount は、サービスアカウント（外部 ID）が Org（外部 ID）に属し、今使える（削除・停止されていない）かを
// IAM で確かめる（ADR 0148）。realm に属するものやほかの Org のものは 409 not_a_member。サービスアカウントか Org が無ければ
// errs.NotFound。
func (s adminServer) usableOrgServiceAccount(ctx context.Context, orgPublicID, saID string) error {
	return s.a.deps.Storage.View(ctx, func(ctx context.Context, tx port.Tx) error {
		if _, err := tx.ServiceAccounts().Get(ctx, s.a.realm.ID, saID); err != nil {
			return err
		}
		ok, err := orgServiceAccountState(ctx, tx, s.a.realm.ID, orgPublicID, saID, s.a.deps.Clock.Now())
		if err == nil && !ok {
			err = errs.WithCode(errs.KindFailedPrecondition, codeNotAMember, "service account is not usable in the org")
		}
		return err
	})
}

func (s adminServer) CreateEntitlementPlan(ctx context.Context, req adminapi.CreateEntitlementPlanRequestObject) (adminapi.CreateEntitlementPlanResponseObject, error) {
	var out entitlements.Plan
	o, err := s.entOp(ctx, func(ctx context.Context) (*entAudit, error) {
		b := req.Body
		if b == nil {
			return nil, errs.WithCode(errs.KindInvalid, entitlements.CodeInvalidPlan, "body is required")
		}
		// 連携先の名前は、登録済みのカタログの接頭辞の下に置く（ADR 0121・0131）。
		err := s.a.deps.Storage.View(ctx, func(ctx context.Context, tx port.Tx) error {
			_, err := tx.PermissionCatalogs().Get(ctx, s.a.realm.ID, b.Service)
			return err
		})
		if errors.Is(err, errs.NotFound) {
			return nil, errs.WithCode(errs.KindInvalid, entitlements.CodeInvalidPlan, "service is not a registered permission catalog")
		} else if err != nil {
			return nil, err
		}
		p := entitlements.Plan{RealmID: s.a.realm.ID, Service: b.Service, Name: b.Name, Features: b.Features, SeatMode: entitlements.SeatMode(b.SeatMode),
			MachineFeatures: deref(b.MachineFeatures), MachineIncluded: b.MachineIncluded}
		if b.MachineAccess != nil {
			p.MachineAccess = entitlements.MachineAccess(*b.MachineAccess)
		}
		if b.Limits != nil {
			p.Limits = *b.Limits
		}
		for _, k := range b.OrgKinds {
			p.OrgKinds = append(p.OrgKinds, entitlements.OrgKind(k))
		}
		if out, err = s.a.entitlements.RegisterPlan(ctx, p); err != nil {
			return nil, err
		}
		d := map[string]any{"plan_id": out.ID, "service": out.Service, "name": out.Name, "features": out.Features,
			"seat_mode": string(out.SeatMode), "machine_access": string(out.MachineAccess), "machine_features": out.MachineFeatures}
		if out.MachineIncluded != nil {
			d["machine_included"] = *out.MachineIncluded
		}
		return &entAudit{"entitlement_plan.created", d}, nil
	})
	switch {
	case err != nil:
		return nil, err
	case o.status == http.StatusOK:
		return adminapi.CreateEntitlementPlan201JSONResponse(entPlanOut(out)), nil
	case o.status == http.StatusBadRequest:
		return adminapi.CreateEntitlementPlan400JSONResponse{ErrorJSONResponse: adminapi.ErrorJSONResponse(o.body)}, nil
	case o.status == http.StatusUnauthorized:
		return adminapi.CreateEntitlementPlan401JSONResponse(o.body), nil
	case o.status == http.StatusForbidden:
		return adminapi.CreateEntitlementPlan403JSONResponse(o.body), nil
	case o.status == http.StatusNotFound:
		return adminapi.CreateEntitlementPlan404JSONResponse(o.body), nil
	}
	return nil, errUnexpected(o)
}

func (s adminServer) GetEntitlementPlan(ctx context.Context, req adminapi.GetEntitlementPlanRequestObject) (adminapi.GetEntitlementPlanResponseObject, error) {
	var out entitlements.Plan
	o, err := s.entOp(ctx, func(ctx context.Context) (*entAudit, error) {
		var err error
		out, err = s.a.entitlements.Plan(ctx, s.a.realm.ID, req.PlanId)
		return nil, err
	})
	switch {
	case err != nil:
		return nil, err
	case o.status == http.StatusOK:
		return adminapi.GetEntitlementPlan200JSONResponse(entPlanOut(out)), nil
	case o.status == http.StatusUnauthorized:
		return adminapi.GetEntitlementPlan401JSONResponse{ErrorJSONResponse: adminapi.ErrorJSONResponse(o.body)}, nil
	case o.status == http.StatusForbidden:
		return adminapi.GetEntitlementPlan403JSONResponse(o.body), nil
	case o.status == http.StatusNotFound:
		return adminapi.GetEntitlementPlan404JSONResponse(o.body), nil
	}
	return nil, errUnexpected(o)
}

func (s adminServer) GrantEntitlement(ctx context.Context, req adminapi.GrantEntitlementRequestObject) (adminapi.GrantEntitlementResponseObject, error) {
	var out entitlements.Entitlement
	o, err := s.entOp(ctx, func(ctx context.Context) (*entAudit, error) {
		b := req.Body
		if b == nil {
			return nil, errs.WithCode(errs.KindInvalid, entitlements.CodeInvalidEntitlement, "body is required")
		}
		e := entitlements.Entitlement{RealmID: s.a.realm.ID, OrgID: b.OrgId, PlanID: b.PlanId, Seats: deref(b.Seats),
			MachineSeats: deref(b.MachineSeats), Source: entitlements.Source(b.Source), SourceRef: deref(b.SourceRef), PayerOrgID: deref(b.PayerOrgId), EndsAt: b.EndsAt}
		if b.StartsAt != nil {
			e.StartsAt = *b.StartsAt
		}
		orgs := []string{e.OrgID}
		if e.PayerOrgID != "" && e.PayerOrgID != e.OrgID {
			orgs = append(orgs, e.PayerOrgID)
		}
		if err := s.syncOrgs(ctx, orgs...); err != nil {
			return nil, err
		}
		var err error
		if out, err = s.a.entitlements.Grant(ctx, e); err != nil {
			return nil, err
		}
		d := entDetails(out)
		d["source"], d["payer_org_id"], d["seats"], d["machine_seats"] = string(out.Source), out.PayerOrgID, out.Seats, out.MachineSeats
		return &entAudit{"entitlement.granted", d}, nil
	})
	switch {
	case err != nil:
		return nil, err
	case o.status == http.StatusOK:
		return adminapi.GrantEntitlement201JSONResponse(s.entOut(ctx, out)), nil
	case o.status == http.StatusBadRequest:
		return adminapi.GrantEntitlement400JSONResponse{ErrorJSONResponse: adminapi.ErrorJSONResponse(o.body)}, nil
	case o.status == http.StatusUnauthorized:
		return adminapi.GrantEntitlement401JSONResponse(o.body), nil
	case o.status == http.StatusForbidden:
		return adminapi.GrantEntitlement403JSONResponse(o.body), nil
	case o.status == http.StatusNotFound:
		return adminapi.GrantEntitlement404JSONResponse(o.body), nil
	case o.status == http.StatusConflict:
		return adminapi.GrantEntitlement409JSONResponse(o.body), nil
	}
	return nil, errUnexpected(o)
}

func (s adminServer) GetEntitlement(ctx context.Context, req adminapi.GetEntitlementRequestObject) (adminapi.GetEntitlementResponseObject, error) {
	var out entitlements.Entitlement
	o, err := s.entOp(ctx, func(ctx context.Context) (*entAudit, error) {
		var err error
		out, err = s.a.entitlements.Entitlement(ctx, s.a.realm.ID, req.EntitlementId)
		return nil, err
	})
	switch {
	case err != nil:
		return nil, err
	case o.status == http.StatusOK:
		return adminapi.GetEntitlement200JSONResponse(s.entOut(ctx, out)), nil
	case o.status == http.StatusUnauthorized:
		return adminapi.GetEntitlement401JSONResponse{ErrorJSONResponse: adminapi.ErrorJSONResponse(o.body)}, nil
	case o.status == http.StatusForbidden:
		return adminapi.GetEntitlement403JSONResponse(o.body), nil
	case o.status == http.StatusNotFound:
		return adminapi.GetEntitlement404JSONResponse(o.body), nil
	}
	return nil, errUnexpected(o)
}

func (s adminServer) ListOrgEntitlements(ctx context.Context, req adminapi.ListOrgEntitlementsRequestObject) (adminapi.ListOrgEntitlementsResponseObject, error) {
	out := adminapi.Entitlements{Entitlements: []adminapi.Entitlement{}}
	o, err := s.entOp(ctx, func(ctx context.Context) (*entAudit, error) {
		// 写しの無い Org も 404 にするため、IAM で確かめる（削除した Org の利用権は返さない）。
		if err := s.a.deps.Storage.View(ctx, func(ctx context.Context, tx port.Tx) error {
			_, err := liveOrg(ctx, tx, s.a.realm.ID, req.OrgId)
			return err
		}); err != nil {
			return nil, err
		}
		es, err := s.a.entitlements.OrgEntitlements(ctx, s.a.realm.ID, req.OrgId)
		for _, e := range es {
			out.Entitlements = append(out.Entitlements, s.entOut(ctx, e))
		}
		return nil, err
	})
	switch {
	case err != nil:
		return nil, err
	case o.status == http.StatusOK:
		return adminapi.ListOrgEntitlements200JSONResponse(out), nil
	case o.status == http.StatusUnauthorized:
		return adminapi.ListOrgEntitlements401JSONResponse{ErrorJSONResponse: adminapi.ErrorJSONResponse(o.body)}, nil
	case o.status == http.StatusForbidden:
		return adminapi.ListOrgEntitlements403JSONResponse(o.body), nil
	case o.status == http.StatusNotFound:
		return adminapi.ListOrgEntitlements404JSONResponse(o.body), nil
	}
	return nil, errUnexpected(o)
}

func (s adminServer) SuspendEntitlement(ctx context.Context, req adminapi.SuspendEntitlementRequestObject) (adminapi.SuspendEntitlementResponseObject, error) {
	var out entitlements.Entitlement
	o, err := s.entOp(ctx, func(ctx context.Context) (*entAudit, error) {
		if req.Body == nil {
			return nil, errs.WithCode(errs.KindInvalid, entitlements.CodeInvalidEntitlement, "body is required")
		}
		var err error
		if out, err = s.a.entitlements.Suspend(ctx, s.a.realm.ID, req.EntitlementId, req.Body.Reason); err != nil {
			return nil, err
		}
		d := entDetails(out)
		d["reason"] = out.SuspendReason
		return &entAudit{"entitlement.suspended", d}, nil
	})
	switch {
	case err != nil:
		return nil, err
	case o.status == http.StatusOK:
		return adminapi.SuspendEntitlement200JSONResponse(s.entOut(ctx, out)), nil
	case o.status == http.StatusBadRequest:
		return adminapi.SuspendEntitlement400JSONResponse{ErrorJSONResponse: adminapi.ErrorJSONResponse(o.body)}, nil
	case o.status == http.StatusUnauthorized:
		return adminapi.SuspendEntitlement401JSONResponse(o.body), nil
	case o.status == http.StatusForbidden:
		return adminapi.SuspendEntitlement403JSONResponse(o.body), nil
	case o.status == http.StatusNotFound:
		return adminapi.SuspendEntitlement404JSONResponse(o.body), nil
	case o.status == http.StatusConflict:
		return adminapi.SuspendEntitlement409JSONResponse(o.body), nil
	}
	return nil, errUnexpected(o)
}

func (s adminServer) ResumeEntitlement(ctx context.Context, req adminapi.ResumeEntitlementRequestObject) (adminapi.ResumeEntitlementResponseObject, error) {
	var out entitlements.Entitlement
	o, err := s.entOp(ctx, func(ctx context.Context) (*entAudit, error) {
		var err error
		if out, err = s.a.entitlements.Resume(ctx, s.a.realm.ID, req.EntitlementId); err != nil {
			return nil, err
		}
		return &entAudit{"entitlement.resumed", entDetails(out)}, nil
	})
	switch {
	case err != nil:
		return nil, err
	case o.status == http.StatusOK:
		return adminapi.ResumeEntitlement200JSONResponse(s.entOut(ctx, out)), nil
	case o.status == http.StatusUnauthorized:
		return adminapi.ResumeEntitlement401JSONResponse{ErrorJSONResponse: adminapi.ErrorJSONResponse(o.body)}, nil
	case o.status == http.StatusForbidden:
		return adminapi.ResumeEntitlement403JSONResponse(o.body), nil
	case o.status == http.StatusNotFound:
		return adminapi.ResumeEntitlement404JSONResponse(o.body), nil
	case o.status == http.StatusConflict:
		return adminapi.ResumeEntitlement409JSONResponse(o.body), nil
	}
	return nil, errUnexpected(o)
}

func (s adminServer) EndEntitlement(ctx context.Context, req adminapi.EndEntitlementRequestObject) (adminapi.EndEntitlementResponseObject, error) {
	var out entitlements.Entitlement
	o, err := s.entOp(ctx, func(ctx context.Context) (*entAudit, error) {
		var err error
		if out, err = s.a.entitlements.End(ctx, s.a.realm.ID, req.EntitlementId); err != nil {
			return nil, err
		}
		return &entAudit{"entitlement.ended", entDetails(out)}, nil
	})
	switch {
	case err != nil:
		return nil, err
	case o.status == http.StatusOK:
		return adminapi.EndEntitlement200JSONResponse(s.entOut(ctx, out)), nil
	case o.status == http.StatusUnauthorized:
		return adminapi.EndEntitlement401JSONResponse{ErrorJSONResponse: adminapi.ErrorJSONResponse(o.body)}, nil
	case o.status == http.StatusForbidden:
		return adminapi.EndEntitlement403JSONResponse(o.body), nil
	case o.status == http.StatusNotFound:
		return adminapi.EndEntitlement404JSONResponse(o.body), nil
	case o.status == http.StatusConflict:
		return adminapi.EndEntitlement409JSONResponse(o.body), nil
	}
	return nil, errUnexpected(o)
}

func (s adminServer) SetEntitlementSeats(ctx context.Context, req adminapi.SetEntitlementSeatsRequestObject) (adminapi.SetEntitlementSeatsResponseObject, error) {
	var out entitlements.Entitlement
	o, err := s.entOp(ctx, func(ctx context.Context) (*entAudit, error) {
		if req.Body == nil {
			return nil, errs.WithCode(errs.KindInvalid, entitlements.CodeInvalidEntitlement, "body is required")
		}
		prev, err := s.a.entitlements.Entitlement(ctx, s.a.realm.ID, req.EntitlementId)
		if err != nil {
			return nil, err
		}
		c := entitlements.SeatCounts{Seats: req.Body.Seats, MachineSeats: req.Body.MachineSeats}
		if out, err = s.a.entitlements.SetSeats(ctx, s.a.realm.ID, req.EntitlementId, c); err != nil {
			return nil, err
		}
		d := entDetails(out)
		d["seats"], d["previous_seats"] = out.Seats, prev.Seats
		d["machine_seats"], d["previous_machine_seats"] = out.MachineSeats, prev.MachineSeats
		return &entAudit{"entitlement.seats_changed", d}, nil
	})
	switch {
	case err != nil:
		return nil, err
	case o.status == http.StatusOK:
		return adminapi.SetEntitlementSeats200JSONResponse(s.entOut(ctx, out)), nil
	case o.status == http.StatusBadRequest:
		return adminapi.SetEntitlementSeats400JSONResponse{ErrorJSONResponse: adminapi.ErrorJSONResponse(o.body)}, nil
	case o.status == http.StatusUnauthorized:
		return adminapi.SetEntitlementSeats401JSONResponse(o.body), nil
	case o.status == http.StatusForbidden:
		return adminapi.SetEntitlementSeats403JSONResponse(o.body), nil
	case o.status == http.StatusNotFound:
		return adminapi.SetEntitlementSeats404JSONResponse(o.body), nil
	case o.status == http.StatusConflict:
		return adminapi.SetEntitlementSeats409JSONResponse(o.body), nil
	}
	return nil, errUnexpected(o)
}

func (s adminServer) ListSeatAssignments(ctx context.Context, req adminapi.ListSeatAssignmentsRequestObject) (adminapi.ListSeatAssignmentsResponseObject, error) {
	out := adminapi.SeatAssignments{Seats: []adminapi.SeatAssignment{}}
	o, err := s.entOp(ctx, func(ctx context.Context) (*entAudit, error) {
		as, err := s.a.entitlements.Seats(ctx, s.a.realm.ID, req.EntitlementId)
		for _, a := range as {
			out.Seats = append(out.Seats, seatOut(a))
		}
		return nil, err
	})
	switch {
	case err != nil:
		return nil, err
	case o.status == http.StatusOK:
		return adminapi.ListSeatAssignments200JSONResponse(out), nil
	case o.status == http.StatusUnauthorized:
		return adminapi.ListSeatAssignments401JSONResponse{ErrorJSONResponse: adminapi.ErrorJSONResponse(o.body)}, nil
	case o.status == http.StatusForbidden:
		return adminapi.ListSeatAssignments403JSONResponse(o.body), nil
	case o.status == http.StatusNotFound:
		return adminapi.ListSeatAssignments404JSONResponse(o.body), nil
	}
	return nil, errUnexpected(o)
}

func (s adminServer) AssignSeat(ctx context.Context, req adminapi.AssignSeatRequestObject) (adminapi.AssignSeatResponseObject, error) {
	var out entitlements.SeatAssignment
	o, err := s.entOp(ctx, func(ctx context.Context) (*entAudit, error) {
		b := req.Body
		if b == nil || (b.UserId == nil) == (b.ServiceAccountId == nil) {
			return nil, errs.WithCode(errs.KindInvalid, "invalid_request", "exactly one of user_id and service_account_id is required")
		}
		e, err := s.a.entitlements.Entitlement(ctx, s.a.realm.ID, req.EntitlementId)
		if err != nil {
			return nil, err
		}
		// シートは Org の使えるメンバーに、枠はその Org の使えるサービスアカウントにだけ割り当てる。所属が後で終われば、
		// IAM の出来事か 1 時間ごとの見直しで外す（ADR 0131・0148）。
		holder, holderID := entitlements.HolderUser, deref(b.UserId)
		if b.ServiceAccountId != nil {
			holder, holderID = entitlements.HolderServiceAccount, *b.ServiceAccountId
			err = s.usableOrgServiceAccount(ctx, e.OrgID, holderID)
		} else {
			err = s.usableMember(ctx, e.OrgID, holderID)
		}
		if err != nil {
			return nil, err
		}
		if out, err = s.a.entitlements.AssignSeat(ctx, s.a.realm.ID, e.ID, holder, holderID); err != nil {
			return nil, err
		}
		return &entAudit{"entitlement_seat.assigned", seatDetails(out, map[string]any{"seat_id": out.ID, "entitlement_id": e.ID,
			"org_id": e.OrgID})}, nil
	})
	switch {
	case err != nil:
		return nil, err
	case o.status == http.StatusOK:
		return adminapi.AssignSeat201JSONResponse(seatOut(out)), nil
	case o.status == http.StatusBadRequest:
		return adminapi.AssignSeat400JSONResponse{ErrorJSONResponse: adminapi.ErrorJSONResponse(o.body)}, nil
	case o.status == http.StatusUnauthorized:
		return adminapi.AssignSeat401JSONResponse(o.body), nil
	case o.status == http.StatusForbidden:
		return adminapi.AssignSeat403JSONResponse(o.body), nil
	case o.status == http.StatusNotFound:
		return adminapi.AssignSeat404JSONResponse(o.body), nil
	case o.status == http.StatusConflict:
		return adminapi.AssignSeat409JSONResponse(o.body), nil
	}
	return nil, errUnexpected(o)
}

func (s adminServer) ReleaseSeat(ctx context.Context, req adminapi.ReleaseSeatRequestObject) (adminapi.ReleaseSeatResponseObject, error) {
	var out entitlements.SeatAssignment
	o, err := s.entOp(ctx, func(ctx context.Context) (*entAudit, error) {
		var err error
		if out, err = s.a.entitlements.ReleaseSeat(ctx, s.a.realm.ID, req.SeatId, entitlements.SeatReleasedByAdmin); err != nil {
			return nil, err
		}
		return &entAudit{"entitlement_seat.released", seatDetails(out, map[string]any{"seat_id": out.ID, "entitlement_id": out.EntitlementID,
			"reason": out.EndReason})}, nil
	})
	switch {
	case err != nil:
		return nil, err
	case o.status == http.StatusOK:
		return adminapi.ReleaseSeat200JSONResponse(seatOut(out)), nil
	case o.status == http.StatusUnauthorized:
		return adminapi.ReleaseSeat401JSONResponse{ErrorJSONResponse: adminapi.ErrorJSONResponse(o.body)}, nil
	case o.status == http.StatusForbidden:
		return adminapi.ReleaseSeat403JSONResponse(o.body), nil
	case o.status == http.StatusNotFound:
		return adminapi.ReleaseSeat404JSONResponse(o.body), nil
	}
	return nil, errUnexpected(o)
}

// CheckEntitlement は判定の API（ADR 0131）。呼び出し元は機能の接頭辞（連携先）のカタログの authz:check か、realm 全体の
// authz:check を持つこと（ADR 0121 と同じ。連携先にはほかの連携先の利用権を問い合わせさせない）。
func (s adminServer) CheckEntitlement(ctx context.Context, req adminapi.CheckEntitlementRequestObject) (adminapi.CheckEntitlementResponseObject, error) {
	// 形の誤りは、どのカタログの判定かが決まらないので、認証だけを確かめて 400 にする（カタログの単位の authz:check しか
	// 持たない連携先にも、403 ではなく誤りを返す）。
	code, svc := entCheckInput(req.Body)
	if code != "" {
		if _, authed := ctx.Value(adminKey{}).(adminPrincipal); !authed {
			return adminapi.CheckEntitlement401JSONResponse(adminError(errs.CodeAuthenticationFailed, "")), nil
		}
		return adminapi.CheckEntitlement400JSONResponse{ErrorJSONResponse: adminapi.ErrorJSONResponse(adminError(code, ""))}, nil
	}
	_, d, err := s.a.authorizeOn(ctx, role.PermAuthzCheck, check.Resource{Type: permcatalog.ResourceType, ID: svc}, true)
	switch {
	case err != nil:
		return nil, err
	case d != nil && d.Status == http.StatusUnauthorized:
		return adminapi.CheckEntitlement401JSONResponse(d.Body), nil
	case d != nil:
		return adminapi.CheckEntitlement403JSONResponse(d.Body), nil
	case s.a.entitlements == nil:
		return adminapi.CheckEntitlement404JSONResponse(adminError(codeEntitlementsDisabled, "")), nil
	}
	dec, err := s.a.entitlements.Check(ctx, s.a.realm.ID, req.Body.OrgId, holderOf(req.Body.UserId), req.Body.UserId, req.Body.Feature)
	if err != nil {
		return nil, err
	}
	stale := s.a.entitlements.Settings.For(svc).StaleIfError
	out := adminapi.EntitlementCheckResult{Allowed: dec.Allowed, EntitlementIds: append([]string{}, dec.EntitlementIDs...), Limits: dec.Limits,
		StaleIfError: int(stale / time.Second)}
	if out.Limits == nil {
		out.Limits = map[string]int64{}
	}
	if dec.Reason != "" {
		r := adminapi.EntitlementCheckResultReason(dec.Reason)
		out.Reason = &r
	}
	return adminapi.CheckEntitlement200JSONResponse(out), nil
}

// holderOf は判定する主体の外部 ID の接頭辞から種類を決める（ADR 0148）。IAM の外部 ID は種類ごとに接頭辞が決まっているので、
// IAM を読まずに決まる。サービスアカウント（sva_）でなければ人として判定する（今までどおり）。
func holderOf(subjectID string) entitlements.HolderType {
	if strings.HasPrefix(subjectID, string(id.ServiceAccount)+"_") {
		return entitlements.HolderServiceAccount
	}
	return entitlements.HolderUser
}

// entCheckIDMax は判定の API の org_id・user_id の長さの上限（API の定義の maxLength）。
const entCheckIDMax = 64

// entCheckInput は判定の API の入力を確かめ、誤りのコード（正しければ空）と機能の接頭辞を返す。
func entCheckInput(b *adminapi.EntitlementCheckRequest) (code, service string) {
	if b == nil || b.OrgId == "" || b.UserId == "" || utf8.RuneCountInString(b.OrgId) > entCheckIDMax ||
		utf8.RuneCountInString(b.UserId) > entCheckIDMax {
		return "invalid_request", ""
	}
	svc, ok := entitlements.ServiceOf(b.Feature)
	if !ok {
		return "invalid_feature", ""
	}
	return "", svc
}
