package entitlements

import (
	"context"
	"time"

	"github.com/imohiyoko/iam/shared/id"
)

// Timing は連携先ごとに変えられる日数（ADR 0131 の「日数の設定」）と無料のサービスアカウントの枠（ADR 0148）。0 の日数と
// nil の枠は上の段（全体の値、無ければ既定値）を使う。
type Timing struct {
	// UnpaidSuspension は未払いの一時停止から終了までの長さ。
	UnpaidSuspension time.Duration
	// DataRetention は終了の後に連携先がデータを残す長さ（連携先に知らせる。entitlements はデータを持たない）。
	DataRetention time.Duration
	// StaleIfError は entitlements が応えないときに、連携先が手元の写しを使い続けてよい長さ。
	StaleIfError time.Duration
	// MachineIncluded は無料のサービスアカウントの枠の数（ADR 0148）。日数と違い 0 も意味を持つので、nil を上の段とする。
	MachineIncluded *int
}

// DefaultMachineIncluded は無料のサービスアカウントの枠の既定の数（ADR 0148）。
const DefaultMachineIncluded = 3

// DefaultTiming は全体の既定値（ADR 0131）。
var DefaultTiming = Timing{UnpaidSuspension: 7 * 24 * time.Hour, DataRetention: 30 * 24 * time.Hour, StaleIfError: 24 * time.Hour}

// Settings は全体の値と、連携先（プランの service）ごとの上書き。引く順は「連携先の値 → 全体の値 → 既定値」。
type Settings struct {
	Default  Timing
	Services map[string]Timing
}

func (t Timing) or(base Timing) Timing {
	if t.UnpaidSuspension == 0 {
		t.UnpaidSuspension = base.UnpaidSuspension
	}
	if t.DataRetention == 0 {
		t.DataRetention = base.DataRetention
	}
	if t.StaleIfError == 0 {
		t.StaleIfError = base.StaleIfError
	}
	if t.MachineIncluded == nil {
		t.MachineIncluded = base.MachineIncluded
	}
	return t
}

// For は連携先 service の日数を返す。
func (s Settings) For(service string) Timing {
	return s.Services[service].or(s.Default.or(DefaultTiming))
}

// Timing は利用権のプランの連携先の日数を返す。
func (s *Service) Timing(p Plan) Timing { return s.Settings.For(p.Service) }

// MachineIncluded はプラン p の無料のサービスアカウントの枠の数を返す。引く順は「プランの上書き → 連携先の値 → 全体の値 →
// 既定値」（ADR 0148）。p が MachineAssigned でなければ 0。
func (s *Service) MachineIncluded(p Plan) int {
	switch {
	case p.Machine() != MachineAssigned:
		return 0
	case p.MachineIncluded != nil:
		return *p.MachineIncluded
	}
	if n := s.Settings.For(p.Service).MachineIncluded; n != nil {
		return *n
	}
	return DefaultMachineIncluded
}

// DataRetainedUntil は、終えた利用権 e のデータを連携先が残す期限を返す（終えていなければ nil）。
func (s *Service) DataRetainedUntil(p Plan, e Entitlement) *time.Time {
	if e.Status != StatusEnded || e.EndsAt == nil {
		return nil
	}
	t := e.EndsAt.Add(s.Timing(p).DataRetention)
	return &t
}

// ExpireDue は期限の来た利用権を終え、終えた利用権を返す（全 realm。スケジュールの処理）。
//
//   - 終わりの時刻（EndsAt）が過ぎた利用権を、その時刻で終える（福利厚生の猶予の後など）
//   - 未払い（理由 unpaid）の一時停止が連携先の日数だけ続いた利用権を、その時刻で終える（ADR 0131 の「未払い」。データは
//     Org に結び付くので消さない。保持の期限は DataRetainedUntil）
//
// 終えた利用権ごとに、同じトランザクションで知らせ（NoticeEntitlementEnded、理由 unpaid か expired）を残す。
// 1 件ずつトランザクションで読み直してから終えるので、同時に解除・終了されても食い違わない。何度呼んでも同じ結果になる。
func (s *Service) ExpireDue(ctx context.Context, batch int) ([]Entitlement, error) {
	var out []Entitlement
	afterRealm, afterID := "", ""
	for {
		var page []Entitlement
		if err := s.Store.View(ctx, func(ctx context.Context, tx Tx) error {
			var err error
			page, err = tx.ListDueEntitlements(ctx, s.Clock.Now(), afterRealm, afterID, batch)
			return err
		}); err != nil {
			return out, err
		}
		for _, cand := range page {
			var ended *Entitlement
			if err := s.Store.Tx(ctx, func(ctx context.Context, tx Tx) error {
				ended = nil
				now := s.Clock.Now()
				e, err := tx.GetEntitlement(ctx, cand.RealmID, cand.ID)
				if err != nil || e.Status == StatusEnded {
					return err
				}
				at, due := e.EndsAt, e.EndsAt != nil && !now.Before(*e.EndsAt)
				if !due && e.Status == StatusSuspended && e.SuspendReason == SuspendUnpaid && e.SuspendedAt != nil {
					p, err := tx.GetPlan(ctx, e.RealmID, e.PlanID)
					if err != nil {
						return err
					}
					deadline := e.SuspendedAt.Add(s.Timing(p).UnpaidSuspension)
					at, due = &deadline, !now.Before(deadline)
				}
				if !due {
					return nil
				}
				reason := "expired"
				if e.SuspendReason == SuspendUnpaid {
					reason = SuspendUnpaid
				}
				if err := endNow(ctx, tx, &e, *at); err != nil {
					return err
				}
				// 監査ログに送る知らせを、終えるのと同じトランザクションで残す（送るのは IAM の側）。
				if err := tx.CreateNotice(ctx, Notice{ID: id.NewExternal(id.Notice), RealmID: e.RealmID, Kind: NoticeEntitlementEnded, RefID: e.ID,
					Reason: reason, CreatedAt: now}); err != nil {
					return err
				}
				ended = &e
				return nil
			}); err != nil {
				return out, err
			}
			if ended != nil {
				out = append(out, *ended)
			}
		}
		if len(page) < batch {
			return out, nil
		}
		afterRealm, afterID = page[len(page)-1].RealmID, page[len(page)-1].ID
	}
}
