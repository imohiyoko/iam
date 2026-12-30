// Package memory は entitlements の Storage のポート（entitlements.Store）のインメモリの参照実装（ADR 0131、design.md 12章）。
//
// IAM の Storage（adapters/storage/memory）とは別の実装で、状態を共有しない。トランザクションは 1 つのロックで直列化し、
// 写しの上で操作して、成功したときだけ差し替える。
package memory

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/imohiyoko/iam/entitlements"
	"github.com/imohiyoko/iam/shared/errs"
)

type state struct {
	plans map[string]entitlements.Plan
	orgs  map[string]entitlements.Org
	ents  map[string]entitlements.Entitlement
	seats map[string]entitlements.SeatAssignment
	curs  map[string]int64
	rules map[string]entitlements.BenefitRule
	notes map[string]entitlements.Notice
}

func (s state) clone() state {
	return state{plans: maps.Clone(s.plans), orgs: maps.Clone(s.orgs), ents: maps.Clone(s.ents), seats: maps.Clone(s.seats),
		curs: maps.Clone(s.curs), rules: maps.Clone(s.rules), notes: maps.Clone(s.notes)}
}

// Store はインメモリの entitlements.Store。
type Store struct {
	mu sync.Mutex
	s  state
}

// New は空の Store を返す。
func New() *Store {
	return &Store{s: state{
		plans: map[string]entitlements.Plan{},
		orgs:  map[string]entitlements.Org{},
		ents:  map[string]entitlements.Entitlement{},
		seats: map[string]entitlements.SeatAssignment{},
		curs:  map[string]int64{},
		rules: map[string]entitlements.BenefitRule{},
		notes: map[string]entitlements.Notice{},
	}}
}

// Tx は fn を直列に実行し、誤りが無ければ変更を残す。
func (st *Store) Tx(ctx context.Context, fn func(context.Context, entitlements.Tx) error) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	t := &tx{s: st.s.clone()}
	if err := fn(ctx, t); err != nil {
		return err
	}
	st.s = t.s
	return nil
}

// View は fn を写しの上で実行し、写しは捨てる。書き込みがあれば誤りを返す（ほかのアダプタは DB が書き込みを拒む）。
func (st *Store) View(ctx context.Context, fn func(context.Context, entitlements.Tx) error) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	t := &tx{s: st.s.clone()}
	if err := fn(ctx, t); err != nil {
		return err
	}
	if !reflect.DeepEqual(t.s, st.s) {
		return errors.New("entitlements memory: write in a read-only transaction")
	}
	return nil
}

type tx struct{ s state }

func key(realmID, id string) string { return realmID + "/" + id }

func notFound(what string) error { return errs.New(errs.KindNotFound, "%s not found", what) }

func clonePlan(p entitlements.Plan) entitlements.Plan {
	p.Features = slices.Clone(p.Features)
	p.Limits = maps.Clone(p.Limits)
	p.OrgKinds = slices.Clone(p.OrgKinds)
	p.MachineFeatures = slices.Clone(p.MachineFeatures)
	if p.MachineIncluded != nil {
		n := *p.MachineIncluded
		p.MachineIncluded = &n
	}
	return p
}

func cloneTime(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	v := *t
	return &v
}

func (t *tx) GetPlan(_ context.Context, realmID, id string) (entitlements.Plan, error) {
	p, ok := t.s.plans[key(realmID, id)]
	if !ok {
		return p, notFound("plan")
	}
	return clonePlan(p), nil
}

func (t *tx) PutPlan(_ context.Context, p entitlements.Plan) error {
	t.s.plans[key(p.RealmID, p.ID)] = clonePlan(p)
	return nil
}

func (t *tx) GetOrg(_ context.Context, realmID, id string) (entitlements.Org, error) {
	o, ok := t.s.orgs[key(realmID, id)]
	if !ok {
		return o, notFound("org")
	}
	return o, nil
}

func (t *tx) PutOrg(_ context.Context, o entitlements.Org) error {
	t.s.orgs[key(o.RealmID, o.ID)] = o
	return nil
}

func cloneEnt(e entitlements.Entitlement) entitlements.Entitlement {
	e.EndsAt, e.SuspendedAt = cloneTime(e.EndsAt), cloneTime(e.SuspendedAt)
	return e
}

func (t *tx) GetEntitlement(_ context.Context, realmID, id string) (entitlements.Entitlement, error) {
	e, ok := t.s.ents[key(realmID, id)]
	if !ok {
		return e, notFound("entitlement")
	}
	return cloneEnt(e), nil
}

func (t *tx) CreateEntitlement(_ context.Context, e entitlements.Entitlement) error {
	k := key(e.RealmID, e.ID)
	if _, ok := t.s.ents[k]; ok {
		return errs.New(errs.KindConflict, "entitlement exists")
	}
	t.s.ents[k] = cloneEnt(e)
	return nil
}

func (t *tx) UpdateEntitlement(_ context.Context, e entitlements.Entitlement) error {
	k := key(e.RealmID, e.ID)
	if _, ok := t.s.ents[k]; !ok {
		return notFound("entitlement")
	}
	t.s.ents[k] = cloneEnt(e)
	return nil
}

func (t *tx) ListEntitlementsByOrg(_ context.Context, realmID, orgID string) ([]entitlements.Entitlement, error) {
	var out []entitlements.Entitlement
	for _, e := range t.s.ents {
		if e.RealmID == realmID && e.OrgID == orgID {
			out = append(out, cloneEnt(e))
		}
	}
	slices.SortFunc(out, func(a, b entitlements.Entitlement) int {
		return cmp.Or(a.CreatedAt.Compare(b.CreatedAt), cmp.Compare(a.ID, b.ID))
	})
	return out, nil
}

func cloneSeat(a entitlements.SeatAssignment) entitlements.SeatAssignment {
	a.EndsAt = cloneTime(a.EndsAt)
	return a
}

func (t *tx) GetSeat(_ context.Context, realmID, id string) (entitlements.SeatAssignment, error) {
	a, ok := t.s.seats[key(realmID, id)]
	if !ok {
		return a, notFound("seat")
	}
	return cloneSeat(a), nil
}

func (t *tx) CreateSeat(_ context.Context, a entitlements.SeatAssignment) error {
	k := key(a.RealmID, a.ID)
	if _, ok := t.s.seats[k]; ok {
		return errs.New(errs.KindConflict, "seat exists")
	}
	t.s.seats[k] = cloneSeat(a)
	return nil
}

func (t *tx) UpdateSeat(_ context.Context, a entitlements.SeatAssignment) error {
	k := key(a.RealmID, a.ID)
	if _, ok := t.s.seats[k]; !ok {
		return notFound("seat")
	}
	t.s.seats[k] = cloneSeat(a)
	return nil
}

func (t *tx) ListSeatsByEntitlement(_ context.Context, realmID, entID string) ([]entitlements.SeatAssignment, error) {
	var out []entitlements.SeatAssignment
	for _, a := range t.s.seats {
		if a.RealmID == realmID && a.EntitlementID == entID {
			out = append(out, cloneSeat(a))
		}
	}
	slices.SortFunc(out, func(a, b entitlements.SeatAssignment) int {
		return cmp.Or(a.StartsAt.Compare(b.StartsAt), cmp.Compare(a.ID, b.ID))
	})
	return out, nil
}

func (t *tx) CreateNotice(_ context.Context, n entitlements.Notice) error {
	k := key(n.RealmID, n.ID)
	if _, ok := t.s.notes[k]; ok {
		return errs.New(errs.KindConflict, "notice exists")
	}
	t.s.notes[k] = n
	return nil
}

func (t *tx) ListNotices(_ context.Context, limit int) ([]entitlements.Notice, error) {
	out := slices.Collect(maps.Values(t.s.notes))
	slices.SortFunc(out, func(a, b entitlements.Notice) int {
		return cmp.Or(a.CreatedAt.Compare(b.CreatedAt), cmp.Compare(a.RealmID, b.RealmID), cmp.Compare(a.ID, b.ID))
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (t *tx) DeleteNotice(_ context.Context, realmID, id string) error {
	delete(t.s.notes, key(realmID, id))
	return nil
}

func (t *tx) GetCursor(_ context.Context, name string) (int64, error) {
	seq, ok := t.s.curs[name]
	if !ok {
		return 0, notFound("cursor")
	}
	return seq, nil
}

func (t *tx) PutCursor(_ context.Context, name string, seq int64) error {
	t.s.curs[name] = seq
	return nil
}

func (t *tx) ListEntitlementsBySource(_ context.Context, realmID string, source entitlements.Source, ref string) ([]entitlements.Entitlement, error) {
	var out []entitlements.Entitlement
	for _, e := range t.s.ents {
		if e.RealmID == realmID && e.Source == source && e.SourceRef == ref {
			out = append(out, cloneEnt(e))
		}
	}
	slices.SortFunc(out, func(a, b entitlements.Entitlement) int {
		return cmp.Or(a.CreatedAt.Compare(b.CreatedAt), cmp.Compare(a.ID, b.ID))
	})
	return out, nil
}

func cloneRule(r entitlements.BenefitRule) entitlements.BenefitRule {
	r.EndedAt = cloneTime(r.EndedAt)
	return r
}

func (t *tx) GetBenefitRule(_ context.Context, realmID, id string) (entitlements.BenefitRule, error) {
	r, ok := t.s.rules[key(realmID, id)]
	if !ok {
		return entitlements.BenefitRule{}, notFound("benefit rule")
	}
	return cloneRule(r), nil
}

func (t *tx) CreateBenefitRule(_ context.Context, r entitlements.BenefitRule) error {
	k := key(r.RealmID, r.ID)
	if _, ok := t.s.rules[k]; ok {
		return errs.New(errs.KindConflict, "benefit rule exists")
	}
	t.s.rules[k] = cloneRule(r)
	return nil
}

func (t *tx) UpdateBenefitRule(_ context.Context, r entitlements.BenefitRule) error {
	k := key(r.RealmID, r.ID)
	cur, ok := t.s.rules[k]
	if !ok {
		return notFound("benefit rule")
	}
	cur.Grace, cur.EndedAt = r.Grace, cloneTime(r.EndedAt)
	t.s.rules[k] = cur
	return nil
}

func (t *tx) ListBenefitRulesByOrg(_ context.Context, realmID, orgID string) ([]entitlements.BenefitRule, error) {
	var out []entitlements.BenefitRule
	for _, r := range t.s.rules {
		if r.RealmID == realmID && r.OrgID == orgID {
			out = append(out, cloneRule(r))
		}
	}
	slices.SortFunc(out, func(a, b entitlements.BenefitRule) int {
		return cmp.Or(a.CreatedAt.Compare(b.CreatedAt), cmp.Compare(a.ID, b.ID))
	})
	return out, nil
}

func (t *tx) ListActiveBenefitRules(_ context.Context, afterRealm, afterID string, limit int) ([]entitlements.BenefitRule, error) {
	var out []entitlements.BenefitRule
	for _, r := range t.s.rules {
		if r.EndedAt == nil && (r.RealmID > afterRealm || (r.RealmID == afterRealm && r.ID > afterID)) {
			out = append(out, cloneRule(r))
		}
	}
	slices.SortFunc(out, func(a, b entitlements.BenefitRule) int {
		return cmp.Or(cmp.Compare(a.RealmID, b.RealmID), cmp.Compare(a.ID, b.ID))
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (t *tx) ListOpenSeats(_ context.Context, afterRealm, afterID string, limit int) ([]entitlements.SeatAssignment, error) {
	var out []entitlements.SeatAssignment
	for _, a := range t.s.seats {
		if a.EndsAt == nil && (a.RealmID > afterRealm || (a.RealmID == afterRealm && a.ID > afterID)) {
			out = append(out, cloneSeat(a))
		}
	}
	slices.SortFunc(out, func(a, b entitlements.SeatAssignment) int {
		return cmp.Or(cmp.Compare(a.RealmID, b.RealmID), cmp.Compare(a.ID, b.ID))
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (t *tx) ListDueEntitlements(_ context.Context, now time.Time, afterRealm, afterID string, limit int) ([]entitlements.Entitlement, error) {
	var out []entitlements.Entitlement
	for _, e := range t.s.ents {
		due := e.Status == entitlements.StatusSuspended || (e.EndsAt != nil && !e.EndsAt.After(now))
		if e.Status != entitlements.StatusEnded && due && (e.RealmID > afterRealm || (e.RealmID == afterRealm && e.ID > afterID)) {
			out = append(out, cloneEnt(e))
		}
	}
	slices.SortFunc(out, func(a, b entitlements.Entitlement) int {
		return cmp.Or(cmp.Compare(a.RealmID, b.RealmID), cmp.Compare(a.ID, b.ID))
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}
