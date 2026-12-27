package port

import (
	"context"
	"time"
)

// なりすましの依頼の承認の経路（ImpersonationRequest.Approval。ADR 0135）。
const (
	// ImpersonationApprovalUser は本人の承認で承認済みになる依頼。
	ImpersonationApprovalUser = "user"
	// ImpersonationApprovalOperators は依頼者・本人以外の運営者の承認の数で承認済みになる依頼（本人の許諾なし）。
	ImpersonationApprovalOperators = "operators"
)

// ImpersonationRequest は authn_impersonation_requests の1行（なりすまし・代理ログインの依頼。ADR 0135）。
// 状態（承認待ち・承認済み・拒否・取り消し・期限切れ）は時刻の列から決める。
type ImpersonationRequest struct {
	ID       string // 内部 ID。外に出さない
	PublicID string
	RealmID  string
	// RequesterID は依頼した運営者、UserID はなりすます本人、ClientID は使う連携先（どれも内部 ID）。
	RequesterID string
	UserID      string
	ClientID    string
	// Reason は理由（必須）、Reference は根拠の参照（問い合わせや令状の番号など。任意）。
	Reason    string
	Reference string
	// Approval は承認の経路（ImpersonationApprovalUser・ImpersonationApprovalOperators）。
	Approval string
	// Window は承認済みになってから代理できる時間。
	Window time.Duration
	// Approvals は運営者の承認（承認の経路が operators のとき。同じ運営者は1回だけ）。
	Approvals []ImpersonationApproval
	CreatedAt time.Time
	// PendingUntil は承認待ちの期限。これより後には承認できない。
	PendingUntil time.Time
	// ApprovedAt は承認済みになった時刻、EndsAt は代理できる時間の終わり（ApprovedAt + Window）。
	ApprovedAt *time.Time
	EndsAt     *time.Time
	// ConsentedAt は本人が承認した時刻（承認の経路が user のとき）。
	ConsentedAt *time.Time
	// DeniedAt は本人が拒否した時刻。
	DeniedAt *time.Time
	// RevokedAt は取り消した時刻、RevokedBy は取り消した主体（監査ログの行為者の "<種類>:<公開 ID>"）。
	RevokedAt *time.Time
	RevokedBy string
	// NotifyHoldUntil は本人への通知を保留する期限（承認の経路が operators のときだけ）。nil なら保留しない。
	NotifyHoldUntil *time.Time
}

// ImpersonationApproval は運営者の承認の1件。
type ImpersonationApproval struct {
	UserID string    `json:"user_id"` // 内部 ID
	At     time.Time `json:"at"`
}

// ImpersonationRequestRepo は authn_impersonation_requests の Repository。
type ImpersonationRequestRepo interface {
	// Create は ID か (realm, PublicID) が重複すれば errs.Conflict を返す。
	Create(ctx context.Context, r ImpersonationRequest) error
	Get(ctx context.Context, realmID, id string) (ImpersonationRequest, error)
	GetByPublicID(ctx context.Context, realmID, publicID string) (ImpersonationRequest, error)
	// Update は承認・拒否・取り消しの列（Approvals・ApprovedAt・EndsAt・ConsentedAt・DeniedAt・RevokedAt・RevokedBy）を
	// 置き換える。無ければ errs.NotFound。
	Update(ctx context.Context, r ImpersonationRequest) error
	// Latest は依頼者・本人・連携先が同じ依頼のうち、いちばん新しいもの（作成時刻、同時刻は ID の降順）を返す。無ければ
	// errs.NotFound。終わっていない依頼は同じ組に 1 つまでで、それより前の依頼は終わっているので、これだけを見ればよい。
	Latest(ctx context.Context, realmID, requesterID, userID, clientID string) (ImpersonationRequest, error)
	// ListByUser は本人 userID への依頼を作成時刻の降順（同時刻は ID の降順）に最大 limit 件返す。
	ListByUser(ctx context.Context, realmID, userID string, limit int) ([]ImpersonationRequest, error)
	// ListByRequester は依頼者 requesterID の依頼を作成時刻の降順（同時刻は ID の降順）に最大 limit 件返す。
	ListByRequester(ctx context.Context, realmID, requesterID string, limit int) ([]ImpersonationRequest, error)
	// DeleteByUser は userID が本人か依頼者の依頼をすべて消し、消した数を返す（ユーザーの消去）。
	DeleteByUser(ctx context.Context, realmID, userID string) (int, error)
	// Count は全 realm の依頼の数（フィーチャーの無効化）。
	Count(ctx context.Context) (int, error)
	// Purge は全 realm の依頼を最大 limit 件消し、消した件数を返す（フィーチャーの無効化）。
	Purge(ctx context.Context, limit int) (int, error)
}
