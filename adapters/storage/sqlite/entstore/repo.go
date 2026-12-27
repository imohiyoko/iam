package entstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/imohiyoko/iam/adapters/storage/sqlite/entstore/db"
	"github.com/imohiyoko/iam/entitlements"
	"github.com/imohiyoko/iam/shared/errs"
)

// timeFormat は固定長の RFC 3339（UTC、ナノ秒）。文字列の順が時刻の順になる（IAM の Storage と同じ）。
const timeFormat = "2006-01-02T15:04:05.000000000Z"

func formatTime(t time.Time) string { return t.UTC().Format(timeFormat) }

func parseTime(s string) (time.Time, error) { return time.Parse(timeFormat, s) }

func formatOptTime(t *time.Time) sql.NullString {
	if t == nil {
		return sql.NullString{}
	}
	return sql.NullString{String: formatTime(*t), Valid: true}
}

func parseOptTime(s sql.NullString) (*time.Time, error) {
	if !s.Valid {
		return nil, nil
	}
	t, err := parseTime(s.String)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

type tx struct{ q *db.Queries }

var _ entitlements.Tx = (*tx)(nil)

func notFoundIfNone(n int64, what string) error {
	if n == 0 {
		return errs.New(errs.KindNotFound, "%s not found", what)
	}
	return nil
}

func (t *tx) GetPlan(ctx context.Context, realmID, id string) (entitlements.Plan, error) {
	r, err := t.q.GetPlan(ctx, db.GetPlanParams{RealmID: realmID, ID: id})
	if err != nil {
		return entitlements.Plan{}, mapErr(err)
	}
	p := entitlements.Plan{ID: r.ID, RealmID: r.RealmID, Service: r.Service, Name: r.Name, SeatMode: entitlements.SeatMode(r.SeatMode),
		MachineAccess: entitlements.MachineAccess(r.MachineAccess)}
	if r.MachineIncluded.Valid {
		n := int(r.MachineIncluded.Int64)
		p.MachineIncluded = &n
	}
	if err := json.Unmarshal([]byte(r.MachineFeatures), &p.MachineFeatures); err != nil {
		return p, err
	}
	if err := json.Unmarshal([]byte(r.Features), &p.Features); err != nil {
		return p, err
	}
	if err := json.Unmarshal([]byte(r.Limits), &p.Limits); err != nil {
		return p, err
	}
	if err := json.Unmarshal([]byte(r.OrgKinds), &p.OrgKinds); err != nil {
		return p, err
	}
	return p, nil
}

func (t *tx) PutPlan(ctx context.Context, p entitlements.Plan) error {
	features, err := json.Marshal(nonNil(p.Features))
	if err != nil {
		return err
	}
	limits := p.Limits
	if limits == nil {
		limits = map[string]int64{}
	}
	lim, err := json.Marshal(limits)
	if err != nil {
		return err
	}
	kinds, err := json.Marshal(nonNil(p.OrgKinds))
	if err != nil {
		return err
	}
	mfeats, err := json.Marshal(nonNil(p.MachineFeatures))
	if err != nil {
		return err
	}
	var included sql.NullInt64
	if p.MachineIncluded != nil {
		included = sql.NullInt64{Int64: int64(*p.MachineIncluded), Valid: true}
	}
	return mapErr(t.q.PutPlan(ctx, db.PutPlanParams{RealmID: p.RealmID, ID: p.ID, Service: p.Service, Name: p.Name,
		Features: string(features), Limits: string(lim), OrgKinds: string(kinds), SeatMode: string(p.SeatMode),
		MachineAccess: string(p.Machine()), MachineFeatures: string(mfeats), MachineIncluded: included}))
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func (t *tx) GetOrg(ctx context.Context, realmID, id string) (entitlements.Org, error) {
	r, err := t.q.GetOrg(ctx, db.GetOrgParams{RealmID: realmID, ID: id})
	if err != nil {
		return entitlements.Org{}, mapErr(err)
	}
	return entitlements.Org{ID: r.ID, RealmID: r.RealmID, Kind: entitlements.OrgKind(r.Kind)}, nil
}

func (t *tx) PutOrg(ctx context.Context, o entitlements.Org) error {
	return mapErr(t.q.PutOrg(ctx, db.PutOrgParams{RealmID: o.RealmID, ID: o.ID, Kind: string(o.Kind)}))
}

func toEntitlement(r db.EntitlementsEntitlement) (entitlements.Entitlement, error) {
	e := entitlements.Entitlement{ID: r.ID, RealmID: r.RealmID, OrgID: r.OrgID, PlanID: r.PlanID, Seats: int(r.Seats),
		MachineSeats: int(r.MachineSeats), Source: entitlements.Source(r.Source), SourceRef: r.SourceRef, PayerOrgID: r.PayerOrgID,
		Status: entitlements.Status(r.Status), SuspendReason: r.SuspendReason}
	var err error
	if e.StartsAt, err = parseTime(r.StartsAt); err != nil {
		return e, err
	}
	if e.EndsAt, err = parseOptTime(r.EndsAt); err != nil {
		return e, err
	}
	if e.SuspendedAt, err = parseOptTime(r.SuspendedAt); err != nil {
		return e, err
	}
	if e.CreatedAt, err = parseTime(r.CreatedAt); err != nil {
		return e, err
	}
	return e, nil
}

func (t *tx) GetEntitlement(ctx context.Context, realmID, id string) (entitlements.Entitlement, error) {
	r, err := t.q.GetEntitlement(ctx, db.GetEntitlementParams{RealmID: realmID, ID: id})
	if err != nil {
		return entitlements.Entitlement{}, mapErr(err)
	}
	return toEntitlement(r)
}

func (t *tx) CreateEntitlement(ctx context.Context, e entitlements.Entitlement) error {
	return mapErr(t.q.CreateEntitlement(ctx, db.CreateEntitlementParams{RealmID: e.RealmID, ID: e.ID, OrgID: e.OrgID, PlanID: e.PlanID,
		Seats: int64(e.Seats), MachineSeats: int64(e.MachineSeats), Source: string(e.Source), SourceRef: e.SourceRef, PayerOrgID: e.PayerOrgID,
		StartsAt: formatTime(e.StartsAt), EndsAt: formatOptTime(e.EndsAt), Status: string(e.Status),
		SuspendReason: e.SuspendReason, SuspendedAt: formatOptTime(e.SuspendedAt), CreatedAt: formatTime(e.CreatedAt)}))
}

func (t *tx) UpdateEntitlement(ctx context.Context, e entitlements.Entitlement) error {
	n, err := t.q.UpdateEntitlement(ctx, db.UpdateEntitlementParams{OrgID: e.OrgID, PlanID: e.PlanID,
		Seats: int64(e.Seats), MachineSeats: int64(e.MachineSeats), Source: string(e.Source), SourceRef: e.SourceRef, PayerOrgID: e.PayerOrgID,
		StartsAt: formatTime(e.StartsAt), EndsAt: formatOptTime(e.EndsAt), Status: string(e.Status),
		SuspendReason: e.SuspendReason, SuspendedAt: formatOptTime(e.SuspendedAt), CreatedAt: formatTime(e.CreatedAt), RealmID: e.RealmID, ID: e.ID})
	if err != nil {
		return mapErr(err)
	}
	return notFoundIfNone(n, "entitlement")
}

func (t *tx) ListEntitlementsByOrg(ctx context.Context, realmID, orgID string) ([]entitlements.Entitlement, error) {
	rows, err := t.q.ListEntitlementsByOrg(ctx, db.ListEntitlementsByOrgParams{RealmID: realmID, OrgID: orgID})
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]entitlements.Entitlement, 0, len(rows))
	for _, r := range rows {
		e, err := toEntitlement(r)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}

func toSeat(r db.EntitlementsSeat) (entitlements.SeatAssignment, error) {
	a := entitlements.SeatAssignment{ID: r.ID, RealmID: r.RealmID, EntitlementID: r.EntitlementID,
		HolderType: entitlements.HolderType(r.HolderType), UserID: r.UserID, EndReason: r.EndReason}
	var err error
	if a.StartsAt, err = parseTime(r.StartsAt); err != nil {
		return a, err
	}
	if a.EndsAt, err = parseOptTime(r.EndsAt); err != nil {
		return a, err
	}
	return a, nil
}

func (t *tx) GetSeat(ctx context.Context, realmID, id string) (entitlements.SeatAssignment, error) {
	r, err := t.q.GetSeat(ctx, db.GetSeatParams{RealmID: realmID, ID: id})
	if err != nil {
		return entitlements.SeatAssignment{}, mapErr(err)
	}
	return toSeat(r)
}

func (t *tx) CreateSeat(ctx context.Context, a entitlements.SeatAssignment) error {
	return mapErr(t.q.CreateSeat(ctx, db.CreateSeatParams{RealmID: a.RealmID, ID: a.ID, EntitlementID: a.EntitlementID,
		HolderType: string(a.Holder()), UserID: a.UserID,
		StartsAt: formatTime(a.StartsAt), EndsAt: formatOptTime(a.EndsAt), EndReason: a.EndReason}))
}

func (t *tx) UpdateSeat(ctx context.Context, a entitlements.SeatAssignment) error {
	n, err := t.q.UpdateSeat(ctx, db.UpdateSeatParams{EntitlementID: a.EntitlementID, HolderType: string(a.Holder()), UserID: a.UserID,
		StartsAt: formatTime(a.StartsAt), EndsAt: formatOptTime(a.EndsAt), EndReason: a.EndReason, RealmID: a.RealmID, ID: a.ID})
	if err != nil {
		return mapErr(err)
	}
	return notFoundIfNone(n, "seat")
}

func (t *tx) ListSeatsByEntitlement(ctx context.Context, realmID, entID string) ([]entitlements.SeatAssignment, error) {
	rows, err := t.q.ListSeatsByEntitlement(ctx, db.ListSeatsByEntitlementParams{RealmID: realmID, EntitlementID: entID})
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]entitlements.SeatAssignment, 0, len(rows))
	for _, r := range rows {
		a, err := toSeat(r)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

func (t *tx) ListOpenSeats(ctx context.Context, afterRealm, afterID string, limit int) ([]entitlements.SeatAssignment, error) {
	rows, err := t.q.ListOpenSeats(ctx, db.ListOpenSeatsParams{AfterRealm: afterRealm, AfterID: afterID, Lim: int64(limit)})
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]entitlements.SeatAssignment, 0, len(rows))
	for _, r := range rows {
		a, err := toSeat(r)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

func (t *tx) CreateNotice(ctx context.Context, n entitlements.Notice) error {
	return mapErr(t.q.CreateNotice(ctx, db.CreateNoticeParams{RealmID: n.RealmID, ID: n.ID, Kind: string(n.Kind), RefID: n.RefID, Reason: n.Reason,
		CreatedAt: formatTime(n.CreatedAt)}))
}

func (t *tx) ListNotices(ctx context.Context, limit int) ([]entitlements.Notice, error) {
	rows, err := t.q.ListNotices(ctx, int64(limit))
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]entitlements.Notice, 0, len(rows))
	for _, r := range rows {
		at, err := parseTime(r.CreatedAt)
		if err != nil {
			return nil, err
		}
		out = append(out, entitlements.Notice{ID: r.ID, RealmID: r.RealmID, Kind: entitlements.NoticeKind(r.Kind), RefID: r.RefID, Reason: r.Reason,
			CreatedAt: at})
	}
	return out, nil
}

func (t *tx) DeleteNotice(ctx context.Context, realmID, id string) error {
	return mapErr(t.q.DeleteNotice(ctx, db.DeleteNoticeParams{RealmID: realmID, ID: id}))
}

func (t *tx) GetCursor(ctx context.Context, name string) (int64, error) {
	seq, err := t.q.GetCursor(ctx, name)
	return seq, mapErr(err)
}

func (t *tx) PutCursor(ctx context.Context, name string, seq int64) error {
	return mapErr(t.q.PutCursor(ctx, db.PutCursorParams{Name: name, Seq: seq}))
}

func (t *tx) ListEntitlementsBySource(ctx context.Context, realmID string, source entitlements.Source, ref string) ([]entitlements.Entitlement, error) {
	rows, err := t.q.ListEntitlementsBySource(ctx, db.ListEntitlementsBySourceParams{RealmID: realmID, Source: string(source), SourceRef: ref})
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]entitlements.Entitlement, 0, len(rows))
	for _, r := range rows {
		e, err := toEntitlement(r)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}

func toBenefitRule(r db.EntitlementsBenefitRule) (entitlements.BenefitRule, error) {
	b := entitlements.BenefitRule{ID: r.ID, RealmID: r.RealmID, OrgID: r.OrgID, PlanID: r.PlanID, Grace: time.Duration(r.GraceSeconds) * time.Second}
	var err error
	if b.CreatedAt, err = parseTime(r.CreatedAt); err != nil {
		return b, err
	}
	if b.EndedAt, err = parseOptTime(r.EndedAt); err != nil {
		return b, err
	}
	return b, nil
}

func toBenefitRules(rows []db.EntitlementsBenefitRule) ([]entitlements.BenefitRule, error) {
	out := make([]entitlements.BenefitRule, 0, len(rows))
	for _, r := range rows {
		b, err := toBenefitRule(r)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}

func (t *tx) GetBenefitRule(ctx context.Context, realmID, id string) (entitlements.BenefitRule, error) {
	r, err := t.q.GetBenefitRule(ctx, db.GetBenefitRuleParams{RealmID: realmID, ID: id})
	if err != nil {
		return entitlements.BenefitRule{}, mapErr(err)
	}
	return toBenefitRule(r)
}

func (t *tx) CreateBenefitRule(ctx context.Context, b entitlements.BenefitRule) error {
	return mapErr(t.q.CreateBenefitRule(ctx, db.CreateBenefitRuleParams{RealmID: b.RealmID, ID: b.ID, OrgID: b.OrgID, PlanID: b.PlanID,
		GraceSeconds: int64(b.Grace / time.Second), CreatedAt: formatTime(b.CreatedAt), EndedAt: formatOptTime(b.EndedAt)}))
}

func (t *tx) UpdateBenefitRule(ctx context.Context, b entitlements.BenefitRule) error {
	n, err := t.q.UpdateBenefitRule(ctx, db.UpdateBenefitRuleParams{GraceSeconds: int64(b.Grace / time.Second), EndedAt: formatOptTime(b.EndedAt),
		RealmID: b.RealmID, ID: b.ID})
	if err != nil {
		return mapErr(err)
	}
	return notFoundIfNone(n, "benefit rule")
}

func (t *tx) ListBenefitRulesByOrg(ctx context.Context, realmID, orgID string) ([]entitlements.BenefitRule, error) {
	rows, err := t.q.ListBenefitRulesByOrg(ctx, db.ListBenefitRulesByOrgParams{RealmID: realmID, OrgID: orgID})
	if err != nil {
		return nil, mapErr(err)
	}
	return toBenefitRules(rows)
}

func (t *tx) ListActiveBenefitRules(ctx context.Context, afterRealm, afterID string, limit int) ([]entitlements.BenefitRule, error) {
	rows, err := t.q.ListActiveBenefitRules(ctx, db.ListActiveBenefitRulesParams{AfterRealm: afterRealm, AfterID: afterID, Lim: int64(limit)})
	if err != nil {
		return nil, mapErr(err)
	}
	return toBenefitRules(rows)
}

func (t *tx) ListDueEntitlements(ctx context.Context, now time.Time, afterRealm, afterID string, limit int) ([]entitlements.Entitlement, error) {
	rows, err := t.q.ListDueEntitlements(ctx, db.ListDueEntitlementsParams{Now: sql.NullString{String: formatTime(now), Valid: true},
		AfterRealm: afterRealm, AfterID: afterID, Lim: int64(limit)})
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]entitlements.Entitlement, 0, len(rows))
	for _, r := range rows {
		e, err := toEntitlement(r)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}
