package entitlements

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/imohiyoko/iam/shared/clock"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/id"
)

// 判定の理由のコード（ADR 0131）。連携先は「権限がない」（IAM）とこれらを分けて表示する。
const (
	// ReasonNotInPlan はその Org の利用権のどれにも機能が無い（上位プランの案内）。
	ReasonNotInPlan = "not_in_plan"
	// ReasonPaymentRequired は機能を含む利用権が一時停止中（支払いの案内）。
	ReasonPaymentRequired = "payment_required"
	// ReasonNoSeat は機能を含む利用権はあるが、この人にシートが無い（管理者への依頼）。
	ReasonNoSeat = "no_seat"
	// ReasonNotForServiceAccounts は機能を含む利用権はあるが、どれもサービスアカウントにその機能を開いていない（ADR 0148）。
	ReasonNotForServiceAccounts = "not_for_service_accounts"
)

// 操作の誤りのコード。
const (
	CodeInvalidPlan        = "invalid_plan"
	CodeInvalidEntitlement = "invalid_entitlement"
	CodeOrgKindNotAllowed  = "org_kind_not_allowed"
	CodeSeatsExhausted     = "seats_exhausted"
	CodeSeatAssigned       = "seat_already_assigned"
	CodeNotSeatBased       = "not_seat_based"
	CodeEntitlementEnded   = "entitlement_ended"
)

// MaxSeats は 1 つの利用権のシート数の上限。
const MaxSeats = 1_000_000

// Service は利用権の操作と判定。
type Service struct {
	Store Store
	Clock clock.Clock
	// Settings は日数の設定（連携先ごとに上書きできる）。空なら既定値。
	Settings Settings
}

// Decision は判定の結果。
type Decision struct {
	Allowed bool
	// Reason は拒んだときの理由のコード（Reason…）。許したときは空。
	Reason string
	// EntitlementIDs は機能を含み、この人が今使える利用権。
	EntitlementIDs []string
	// Limits はこの人が今使える同じ連携先の利用権の上限。名前ごとに大きい方を取る（足し算にはしない）。
	Limits map[string]int64
}

func invalidPlan(msg string) error { return errs.WithCode(errs.KindInvalid, CodeInvalidPlan, msg) }
func invalidEnt(msg string) error {
	return errs.WithCode(errs.KindInvalid, CodeInvalidEntitlement, msg)
}

// RegisterPlan はプランを登録する。ID は振り直す。一度登録したプランは変えない（変えるときは新しいプランにし、利用権を移す）。
func (s *Service) RegisterPlan(ctx context.Context, p Plan) (Plan, error) {
	p.Name = strings.TrimSpace(p.Name)
	if p.RealmID == "" || p.Name == "" || len(p.Name) > 128 {
		return p, invalidPlan("invalid name")
	}
	if !ValidService(p.Service) {
		return p, invalidPlan("invalid service")
	}
	feats := slices.Clone(p.Features)
	slices.Sort(feats)
	feats = slices.Compact(feats)
	for _, f := range feats {
		if svc, ok := ServiceOf(f); !ok || svc != p.Service {
			return p, invalidPlan("invalid feature " + f)
		}
	}
	for k, v := range p.Limits {
		if svc, ok := ServiceOf(k); !ok || svc != p.Service || v < 0 {
			return p, invalidPlan("invalid limit " + k)
		}
	}
	kinds := slices.Clone(p.OrgKinds)
	slices.Sort(kinds)
	kinds = slices.Compact(kinds)
	if len(kinds) == 0 {
		return p, invalidPlan("org_kinds is empty")
	}
	for _, k := range kinds {
		if k != OrgPersonal && k != OrgShared {
			return p, invalidPlan("invalid org kind " + string(k))
		}
	}
	if p.SeatMode != SeatsAllMembers && p.SeatMode != SeatsAssigned {
		return p, invalidPlan("invalid seat_mode")
	}
	mfeats, err := machineFields(&p, feats)
	if err != nil {
		return p, err
	}
	p.ID = id.NewExternal(id.Plan)
	p.MachineFeatures = mfeats
	p.Features = feats
	p.Limits = maps.Clone(p.Limits)
	p.OrgKinds = kinds
	err = s.Store.Tx(ctx, func(ctx context.Context, tx Tx) error { return tx.PutPlan(ctx, p) })
	return p, err
}

// machineFields はプランのサービスアカウントの項目を確かめ、並べ直した MachineFeatures を返す（ADR 0148）。空の
// MachineAccess は MachineNone にする。MachineNone なら機能も無料枠も持たない。それ以外は機能を 1 つ以上、Features の中から。
func machineFields(p *Plan, feats []string) ([]string, error) {
	p.MachineAccess = p.Machine()
	mfeats := slices.Clone(p.MachineFeatures)
	slices.Sort(mfeats)
	mfeats = slices.Compact(mfeats)
	switch p.MachineAccess {
	case MachineNone:
		if len(mfeats) > 0 || p.MachineIncluded != nil {
			return nil, invalidPlan("machine_features and machine_included require machine_access")
		}
		return []string{}, nil
	case MachineAll:
		if p.MachineIncluded != nil {
			return nil, invalidPlan("machine_included requires machine_access assigned")
		}
	case MachineAssigned:
		if p.MachineIncluded != nil && (*p.MachineIncluded < 0 || *p.MachineIncluded > MaxSeats) {
			return nil, invalidPlan("invalid machine_included")
		}
	default:
		return nil, invalidPlan("invalid machine_access")
	}
	if len(mfeats) == 0 {
		return nil, invalidPlan("machine_features is empty")
	}
	for _, f := range mfeats {
		if _, ok := slices.BinarySearch(feats, f); !ok {
			return nil, invalidPlan("machine feature is not in features: " + f)
		}
	}
	if p.MachineIncluded != nil {
		n := *p.MachineIncluded
		p.MachineIncluded = &n
	}
	return mfeats, nil
}

// SyncOrg は IAM の Org の写しを登録・更新する。Org の種類は作成の後に変わらない（ADR 0013）ので、変わる更新は拒む。
func (s *Service) SyncOrg(ctx context.Context, o Org) error {
	if o.RealmID == "" || o.ID == "" || (o.Kind != OrgPersonal && o.Kind != OrgShared) {
		return errs.New(errs.KindInvalid, "invalid org")
	}
	return s.Store.Tx(ctx, func(ctx context.Context, tx Tx) error {
		cur, err := tx.GetOrg(ctx, o.RealmID, o.ID)
		switch {
		case err == nil && cur.Kind != o.Kind:
			return errs.New(errs.KindConflict, "org kind changed")
		case err == nil:
			return nil
		case !errors.Is(err, errs.NotFound):
			return err
		}
		return tx.PutOrg(ctx, o)
	})
}

// Grant は利用権を作る。プランの対象にない種類の Org には作れない（個人 Org だけのプランなど）。
// StartsAt が空なら今から、PayerOrgID が空なら対象の Org の負担。
func (s *Service) Grant(ctx context.Context, e Entitlement) (Entitlement, error) {
	switch e.Source {
	case SourceSubscription, SourceBenefit, SourceTrial, SourceManual:
	default:
		return e, invalidEnt("invalid source")
	}
	if e.PayerOrgID == "" {
		e.PayerOrgID = e.OrgID
	}
	e.ID = id.NewExternal(id.Entitlement)
	e.Status = StatusActive
	e.SuspendReason, e.SuspendedAt = "", nil
	startsAt := e.StartsAt
	err := s.Store.Tx(ctx, func(ctx context.Context, tx Tx) error {
		now := s.Clock.Now()
		e.StartsAt, e.CreatedAt = startsAt, now
		if e.StartsAt.IsZero() {
			e.StartsAt = now
		}
		if e.EndsAt != nil && !e.EndsAt.After(e.StartsAt) {
			return invalidEnt("ends_at must be after starts_at")
		}
		p, err := tx.GetPlan(ctx, e.RealmID, e.PlanID)
		if err != nil {
			return errs.Wrap(errs.KindInvalid, err, "plan")
		}
		o, err := tx.GetOrg(ctx, e.RealmID, e.OrgID)
		if err != nil {
			return errs.Wrap(errs.KindFailedPrecondition, err, "org")
		}
		if !p.Allows(o.Kind) {
			return errs.WithCode(errs.KindFailedPrecondition, CodeOrgKindNotAllowed, "plan does not allow this org kind")
		}
		switch {
		case p.SeatMode == SeatsAssigned && (e.Seats < 1 || e.Seats > MaxSeats):
			return invalidEnt("invalid seats")
		case p.SeatMode == SeatsAllMembers && e.Seats != 0:
			return invalidEnt("seats must be 0 for all_members")
		case p.Machine() == MachineAssigned && (e.MachineSeats < 0 || e.MachineSeats > MaxSeats):
			return invalidEnt("invalid machine_seats")
		case p.Machine() != MachineAssigned && e.MachineSeats != 0:
			return invalidEnt("machine_seats must be 0 unless machine_access is assigned")
		}
		return tx.CreateEntitlement(ctx, e)
	})
	return e, err
}

// change は終了していない利用権を読み、fn で変えて書く。fn に渡す時刻はトランザクションの中で取る（直列化した順と
// 時刻の順を揃え、先にコミットした変更を見落とさないため）。
func (s *Service) change(ctx context.Context, realmID, entID string, fn func(context.Context, Tx, *Entitlement, time.Time) error) (Entitlement, error) {
	var out Entitlement
	err := s.Store.Tx(ctx, func(ctx context.Context, tx Tx) error {
		now := s.Clock.Now()
		e, err := tx.GetEntitlement(ctx, realmID, entID)
		if err != nil {
			return err
		}
		if e.Status == StatusEnded {
			return errs.WithCode(errs.KindFailedPrecondition, CodeEntitlementEnded, "entitlement has ended")
		}
		if err := fn(ctx, tx, &e, now); err != nil {
			return err
		}
		out = e
		return tx.UpdateEntitlement(ctx, e)
	})
	return out, err
}

// Suspend は利用権を一時停止する（未払いなど）。機能は止まるが、シートの割り当てとデータは残る。
func (s *Service) Suspend(ctx context.Context, realmID, entID, reason string) (Entitlement, error) {
	if reason == "" {
		return Entitlement{}, invalidEnt("reason is required")
	}
	return s.change(ctx, realmID, entID, func(_ context.Context, _ Tx, e *Entitlement, now time.Time) error {
		// 停止中にもう一度止めても、未払いの日数は最初の停止から数える。
		if e.Status != StatusSuspended || e.SuspendedAt == nil {
			e.SuspendedAt = &now
		}
		e.Status, e.SuspendReason = StatusSuspended, reason
		return nil
	})
}

// Resume は一時停止を解き、同じ利用権を元どおりにする。
func (s *Service) Resume(ctx context.Context, realmID, entID string) (Entitlement, error) {
	return s.change(ctx, realmID, entID, func(_ context.Context, _ Tx, e *Entitlement, _ time.Time) error {
		e.Status, e.SuspendReason, e.SuspendedAt = StatusActive, "", nil
		return nil
	})
}

// End は利用権を今終える。有効なシートの割り当ても今終える。データは Org に結び付くので、ここでは何も消さない。
func (s *Service) End(ctx context.Context, realmID, entID string) (Entitlement, error) {
	return s.change(ctx, realmID, entID, func(ctx context.Context, tx Tx, e *Entitlement, now time.Time) error {
		e.Status = StatusEnded
		if e.EndsAt == nil || e.EndsAt.After(now) {
			e.EndsAt = &now
		}
		seats, err := tx.ListSeatsByEntitlement(ctx, realmID, e.ID)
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
	})
}

// SeatCounts は SetSeats で変える数。nil の項目は変えない。
type SeatCounts struct {
	// Seats は人のシート数（プランが assigned のとき）。
	Seats *int
	// MachineSeats は買い足したサービスアカウントの枠の数（プランが MachineAssigned のとき。0 にもできる）。
	MachineSeats *int
}

// SetSeats は人のシート数と、買い足したサービスアカウントの枠の数を変える。どちらも今の割り当ての数より減らすことはできない
// （黙って誰かを外さない。先に外すものを選ぶ）。枠は無料枠を足した数で比べる。いつ減らすか（次の更新日など）は契約の側が決め、
// その時刻にこれを呼ぶ。
func (s *Service) SetSeats(ctx context.Context, realmID, entID string, c SeatCounts) (Entitlement, error) {
	if c.Seats == nil && c.MachineSeats == nil {
		return Entitlement{}, invalidEnt("seats or machine_seats is required")
	}
	return s.change(ctx, realmID, entID, func(ctx context.Context, tx Tx, e *Entitlement, now time.Time) error {
		p, err := tx.GetPlan(ctx, realmID, e.PlanID)
		if err != nil {
			return err
		}
		if c.Seats != nil && p.SeatMode != SeatsAssigned {
			return errs.WithCode(errs.KindFailedPrecondition, CodeNotSeatBased, "plan is not seat based")
		}
		if c.MachineSeats != nil && p.Machine() != MachineAssigned {
			return errs.WithCode(errs.KindFailedPrecondition, CodeNotSeatBased, "plan does not assign service account seats")
		}
		if c.Seats != nil && (*c.Seats < 1 || *c.Seats > MaxSeats) {
			return invalidEnt("invalid seats")
		}
		if c.MachineSeats != nil && (*c.MachineSeats < 0 || *c.MachineSeats > MaxSeats) {
			return invalidEnt("invalid machine_seats")
		}
		list, err := tx.ListSeatsByEntitlement(ctx, realmID, e.ID)
		if err != nil {
			return err
		}
		if c.Seats != nil {
			if activeSeats(list, HolderUser, now) > *c.Seats {
				return errs.WithCode(errs.KindFailedPrecondition, CodeSeatsExhausted, "more seats are assigned than the new count")
			}
			e.Seats = *c.Seats
		}
		if c.MachineSeats != nil {
			if activeSeats(list, HolderServiceAccount, now) > s.MachineIncluded(p)+*c.MachineSeats {
				return errs.WithCode(errs.KindFailedPrecondition, CodeSeatsExhausted, "more service accounts are assigned than the new count")
			}
			e.MachineSeats = *c.MachineSeats
		}
		return nil
	})
}

// activeSeats は list のうち、持ち主の種類が h で時刻 t に有効な割り当ての数を返す。
func activeSeats(list []SeatAssignment, h HolderType, t time.Time) int {
	n := 0
	for _, a := range list {
		if a.Holder() == h && a.Active(t) {
			n++
		}
	}
	return n
}

// AssignSeat は持ち主（種類 holder、外部 ID holderID）にシートを割り当てる。人はシート数まで、サービスアカウントは無料枠と
// 買い足した枠の和まで（ADR 0148）で、足りなければ seats_exhausted で拒む（待機列は持たない）。持ち主が Org の使える
// メンバー・サービスアカウントであることは呼び出し元が IAM で確かめる。一時停止中の利用権にも割り当てられる（支払いの後に
// そのまま使えるように）。割り当てとシートの数の確認は同じトランザクションで行うので、同時に割り当ててもシート数を超えない。
func (s *Service) AssignSeat(ctx context.Context, realmID, entID string, holder HolderType, holderID string) (SeatAssignment, error) {
	a := SeatAssignment{ID: id.NewExternal(id.SeatAssignment), RealmID: realmID, EntitlementID: entID, HolderType: holder, UserID: holderID}
	if holder != HolderUser && holder != HolderServiceAccount {
		return a, invalidEnt("invalid holder_type")
	}
	if holderID == "" {
		return a, invalidEnt("holder id is required")
	}
	err := s.Store.Tx(ctx, func(ctx context.Context, tx Tx) error {
		now := s.Clock.Now()
		a.StartsAt = now
		e, err := tx.GetEntitlement(ctx, realmID, entID)
		if err != nil {
			return err
		}
		if !e.InEffect(now) {
			return errs.WithCode(errs.KindFailedPrecondition, CodeEntitlementEnded, "entitlement is not in effect")
		}
		p, err := tx.GetPlan(ctx, realmID, e.PlanID)
		if err != nil {
			return err
		}
		limit := e.Seats
		switch {
		case holder == HolderUser && p.SeatMode != SeatsAssigned:
			return errs.WithCode(errs.KindFailedPrecondition, CodeNotSeatBased, "plan is not seat based")
		case holder == HolderServiceAccount && p.Machine() != MachineAssigned:
			return errs.WithCode(errs.KindFailedPrecondition, CodeNotSeatBased, "plan does not assign service account seats")
		case holder == HolderServiceAccount:
			limit = s.MachineIncluded(p) + e.MachineSeats
		}
		list, err := tx.ListSeatsByEntitlement(ctx, realmID, entID)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(list, func(x SeatAssignment) bool { return x.Holder() == holder && x.UserID == holderID && x.Active(now) }) {
			return errs.WithCode(errs.KindConflict, CodeSeatAssigned, "already has a seat")
		}
		if activeSeats(list, holder, now) >= limit {
			return errs.WithCode(errs.KindFailedPrecondition, CodeSeatsExhausted, "no seat left")
		}
		return tx.CreateSeat(ctx, a)
	})
	return a, err
}

// ReleaseSeat はシートの割り当てを今終え、終えた後の割り当てを返す。終わっていれば何もしない。
func (s *Service) ReleaseSeat(ctx context.Context, realmID, seatID, reason string) (SeatAssignment, error) {
	if reason == "" {
		reason = SeatReleasedByAdmin
	}
	var a SeatAssignment
	err := s.Store.Tx(ctx, func(ctx context.Context, tx Tx) error {
		now := s.Clock.Now()
		var err error
		if a, err = tx.GetSeat(ctx, realmID, seatID); err != nil {
			return err
		}
		if !a.Active(now) {
			return nil
		}
		a.EndsAt, a.EndReason = &now, reason
		return tx.UpdateSeat(ctx, a)
	})
	return a, err
}

// Plan はプランを返す。
func (s *Service) Plan(ctx context.Context, realmID, planID string) (Plan, error) {
	var p Plan
	err := s.Store.View(ctx, func(ctx context.Context, tx Tx) error {
		var err error
		p, err = tx.GetPlan(ctx, realmID, planID)
		return err
	})
	return p, err
}

// Entitlement は利用権を返す。
func (s *Service) Entitlement(ctx context.Context, realmID, entID string) (Entitlement, error) {
	var e Entitlement
	err := s.Store.View(ctx, func(ctx context.Context, tx Tx) error {
		var err error
		e, err = tx.GetEntitlement(ctx, realmID, entID)
		return err
	})
	return e, err
}

// OrgEntitlements は Org の利用権を作成の順に返す（終了したものも含む）。
func (s *Service) OrgEntitlements(ctx context.Context, realmID, orgID string) ([]Entitlement, error) {
	var out []Entitlement
	err := s.Store.View(ctx, func(ctx context.Context, tx Tx) error {
		var err error
		out, err = tx.ListEntitlementsByOrg(ctx, realmID, orgID)
		return err
	})
	return out, err
}

// Seat はシートの割り当てを返す。無ければ errs.NotFound。
func (s *Service) Seat(ctx context.Context, realmID, seatID string) (SeatAssignment, error) {
	var out SeatAssignment
	err := s.Store.View(ctx, func(ctx context.Context, tx Tx) error {
		var err error
		out, err = tx.GetSeat(ctx, realmID, seatID)
		return err
	})
	return out, err
}

// Seats は利用権のシートの割り当てを開始の順に返す（終えたものも含む）。利用権が無ければ errs.NotFound。
func (s *Service) Seats(ctx context.Context, realmID, entID string) ([]SeatAssignment, error) {
	var out []SeatAssignment
	err := s.Store.View(ctx, func(ctx context.Context, tx Tx) error {
		if _, err := tx.GetEntitlement(ctx, realmID, entID); err != nil {
			return err
		}
		var err error
		out, err = tx.ListSeatsByEntitlement(ctx, realmID, entID)
		return err
	})
	return out, err
}

// Check は、Org orgID の主体（種類 holder、外部 ID subjectID）が機能 feature を今使えるかを判定する。主体が Org の使える
// メンバー・サービスアカウントであることは呼び出し元が IAM（トークンの org_id）で確かめている前提で、ここではプランとシート
// だけを見る。
//
// 人の理由の順：機能を含む利用権が無ければ not_in_plan。この人が使える（all_members か、シートがある）有効な利用権があれば
// 許す。この人が使える利用権が一時停止中だけか、機能を含む有効な利用権が無ければ payment_required。それ以外は no_seat。
//
// サービスアカウントは、機能をサービスアカウントに開いている（MachineHas）利用権だけを使えるものとして数える（ADR 0148）。
// MachineAll なら Org のサービスアカウントすべて、MachineAssigned なら枠を割り当てたものだけが使える。機能を含む利用権は
// あるが、どれも開いていなければ not_for_service_accounts。人のシートとサービスアカウントの枠は、互いの判定に数えない。
func (s *Service) Check(ctx context.Context, realmID, orgID string, holder HolderType, subjectID, feature string) (Decision, error) {
	if holder != HolderUser && holder != HolderServiceAccount {
		return Decision{}, errs.New(errs.KindInvalid, "invalid holder_type")
	}
	svc, ok := ServiceOf(feature)
	if !ok {
		return Decision{}, errs.New(errs.KindInvalid, "invalid feature")
	}
	var d Decision
	err := s.Store.View(ctx, func(ctx context.Context, tx Tx) error {
		now := s.Clock.Now()
		ents, err := tx.ListEntitlementsByOrg(ctx, realmID, orgID)
		if err != nil {
			return err
		}
		// covering は機能を含む利用権、open はそのうちこの主体の種類に機能を開いているもの。
		var covering, open, reachable, reachableActive, openActive int
		d = Decision{Limits: map[string]int64{}}
		for _, e := range ents {
			if !e.InEffect(now) {
				continue
			}
			p, err := tx.GetPlan(ctx, realmID, e.PlanID)
			if err != nil {
				return err
			}
			if p.Service != svc {
				continue
			}
			usable, err := s.reaches(ctx, tx, p, e, holder, subjectID, now)
			if err != nil {
				return err
			}
			active := e.Status == StatusActive
			if usable && active {
				for k, v := range p.Limits {
					if cur, ok := d.Limits[k]; !ok || v > cur {
						d.Limits[k] = v
					}
				}
			}
			if !p.Has(feature) {
				continue
			}
			covering++
			if holder == HolderServiceAccount && !p.MachineHas(feature) {
				continue
			}
			open++
			if active {
				openActive++
			}
			if usable {
				reachable++
				if active {
					reachableActive++
					d.EntitlementIDs = append(d.EntitlementIDs, e.ID)
				}
			}
		}
		switch {
		case covering == 0:
			d.Reason = ReasonNotInPlan
		case reachableActive > 0:
			d.Allowed = true
		case open == 0:
			d.Reason = ReasonNotForServiceAccounts
		case reachable > 0 || openActive == 0:
			d.Reason = ReasonPaymentRequired
		default:
			d.Reason = ReasonNoSeat
		}
		return nil
	})
	return d, err
}

// reaches は主体（種類 holder、外部 ID subjectID）が利用権 e（プラン p）を時刻 now に使える立場にあるか（機能は問わない）を
// 返す。人は all_members か人のシート、サービスアカウントは MachineAll かサービスアカウントの枠。
func (s *Service) reaches(ctx context.Context, tx Tx, p Plan, e Entitlement, holder HolderType, subjectID string, now time.Time) (bool, error) {
	switch {
	case holder == HolderUser && p.SeatMode == SeatsAllMembers:
		return true, nil
	case holder == HolderServiceAccount && p.Machine() == MachineAll:
		return true, nil
	case holder == HolderServiceAccount && p.Machine() == MachineNone:
		return false, nil
	}
	seats, err := tx.ListSeatsByEntitlement(ctx, e.RealmID, e.ID)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(seats, func(a SeatAssignment) bool {
		return a.Holder() == holder && a.UserID == subjectID && a.Active(now)
	}), nil
}
