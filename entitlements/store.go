package entitlements

import (
	"context"
	"time"
)

// Store は entitlements の Storage のポート。IAM のほかのモジュールの Storage（port.Storage）とは別のインターフェースで、
// アダプタは別の接続を指せる（ADR 0131）。表は entitlements_ の接頭辞で、ほかの表と JOIN・外部キーを持たない。
type Store interface {
	// Tx は fn を 1 つのトランザクションで実行する。トランザクションは直列で、fn が誤りを返せば何も残さない。
	Tx(ctx context.Context, fn func(context.Context, Tx) error) error
	// View は読むだけの fn を、ある1時点の確定した内容で実行する。Tx の順番を待たない。書き込めば誤りになり何も残らない
	// （IAM の Storage の View と同じ。ADR 0166）。
	View(ctx context.Context, fn func(context.Context, Tx) error) error
}

// Tx はトランザクションの中の操作。見つからなければ errs.NotFound を返す。
type Tx interface {
	GetPlan(ctx context.Context, realmID, id string) (Plan, error)
	PutPlan(ctx context.Context, p Plan) error

	GetOrg(ctx context.Context, realmID, id string) (Org, error)
	PutOrg(ctx context.Context, o Org) error

	GetEntitlement(ctx context.Context, realmID, id string) (Entitlement, error)
	CreateEntitlement(ctx context.Context, e Entitlement) error
	UpdateEntitlement(ctx context.Context, e Entitlement) error
	// ListEntitlementsByOrg は Org の利用権を、終了したものも含めて作成の順に返す。
	ListEntitlementsByOrg(ctx context.Context, realmID, orgID string) ([]Entitlement, error)

	GetSeat(ctx context.Context, realmID, id string) (SeatAssignment, error)
	CreateSeat(ctx context.Context, a SeatAssignment) error
	UpdateSeat(ctx context.Context, a SeatAssignment) error
	// ListSeatsByEntitlement は利用権のシートの割り当てを、終わったものも含めて開始の順に返す。
	ListSeatsByEntitlement(ctx context.Context, realmID, entitlementID string) ([]SeatAssignment, error)

	// ListOpenSeats は全 realm の、終わりの時刻が無い（外していない）シートの割り当てを、realm と ID の順に
	// afterRealm・afterID の後から最大 limit 件返す（所属の見直し）。
	ListOpenSeats(ctx context.Context, afterRealm, afterID string, limit int) ([]SeatAssignment, error)

	// ListEntitlementsBySource は出どころ source・参照 ref の利用権を、終了したものも含めて作成の順に返す（福利厚生の規則の利用権）。
	ListEntitlementsBySource(ctx context.Context, realmID string, source Source, ref string) ([]Entitlement, error)

	// ListDueEntitlements は全 realm の、一時停止中か、終わりの時刻が now 以前で終えていない利用権を、realm と ID の順に
	// afterRealm・afterID の後から最大 limit 件返す（期限の処理）。
	ListDueEntitlements(ctx context.Context, now time.Time, afterRealm, afterID string, limit int) ([]Entitlement, error)

	GetBenefitRule(ctx context.Context, realmID, id string) (BenefitRule, error)
	CreateBenefitRule(ctx context.Context, r BenefitRule) error
	// UpdateBenefitRule は猶予と終えた時刻を置き換える。無ければ errs.NotFound。
	UpdateBenefitRule(ctx context.Context, r BenefitRule) error
	// ListBenefitRulesByOrg は負担する Org の規則を、終えたものも含めて作成の順に返す。
	ListBenefitRulesByOrg(ctx context.Context, realmID, orgID string) ([]BenefitRule, error)
	// ListActiveBenefitRules は全 realm の終えていない規則を、realm と ID の順に afterRealm・afterID より後から最大 limit 件返す。
	ListActiveBenefitRules(ctx context.Context, afterRealm, afterID string, limit int) ([]BenefitRule, error)

	// CreateNotice は送信待ちの知らせを残す。
	CreateNotice(ctx context.Context, n Notice) error
	// ListNotices は全 realm の送信待ちの知らせを、残した時刻の順（同時刻は realm と ID の順）に最大 limit 件返す。
	ListNotices(ctx context.Context, limit int) ([]Notice, error)
	// DeleteNotice は知らせを消す。無ければ何もしない。
	DeleteNotice(ctx context.Context, realmID, id string) error

	// GetCursor は名前 name の読み進めた位置（IAM の監査ログの seq）を返す。無ければ errs.NotFound。
	GetCursor(ctx context.Context, name string) (int64, error)
	// PutCursor は名前 name の位置を置き換える（無ければ作る）。
	PutCursor(ctx context.Context, name string, seq int64) error
}
