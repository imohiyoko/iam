package entitlements

import "context"

// Store は entitlements の Storage のポート。IAM のほかのモジュールの Storage（port.Storage）とは別のインターフェースで、
// アダプタは別の接続を指せる（ADR 0131）。表は entitlements_ の接頭辞で、ほかの表と JOIN・外部キーを持たない。
type Store interface {
	// Tx は fn を 1 つのトランザクションで実行する。トランザクションは直列で、fn が誤りを返せば何も残さない。
	Tx(ctx context.Context, fn func(context.Context, Tx) error) error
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

	// GetCursor は名前 name の読み進めた位置（IAM の監査ログの seq）を返す。無ければ errs.NotFound。
	GetCursor(ctx context.Context, name string) (int64, error)
	// PutCursor は名前 name の位置を置き換える（無ければ作る）。
	PutCursor(ctx context.Context, name string, seq int64) error
}
