package port

import (
	"context"
	"time"
)

// AccessReviewStatus はアクセスの棚卸しの状態（ADR 0139）。
type AccessReviewStatus string

const (
	AccessReviewOpen AccessReviewStatus = "open"
	// AccessReviewCompleted は、すべての項目を見直して終えた。
	AccessReviewCompleted AccessReviewStatus = "completed"
	// AccessReviewExpired は、見直していない項目を残して期限が来た。
	AccessReviewExpired AccessReviewStatus = "expired"
	// AccessReviewCancelled は、途中でやめた。
	AccessReviewCancelled AccessReviewStatus = "cancelled"
)

// AccessReviewDefault は期限までに見直されなかった項目の扱い。
type AccessReviewDefault string

const (
	AccessReviewKeep   AccessReviewDefault = "keep"
	AccessReviewRemove AccessReviewDefault = "remove"
)

// AccessReview は access_reviews の1行。Org の付与と Group の所属を見直す1回分。
type AccessReview struct {
	ID         string
	PublicID   string // 外部 ID。realm 内で一意
	RealmID    string
	OrgID      string // 内部 ID
	Name       string
	Unreviewed AccessReviewDefault
	Status     AccessReviewStatus
	// CreatedByType・CreatedBy は始めた主体（監査ログの主体と同じ公開 ID）。
	CreatedByType string
	CreatedBy     string
	CreatedAt     time.Time
	DueAt         time.Time
	ClosedAt      *time.Time
}

// AccessReviewKind は棚卸しの項目の種類。
type AccessReviewKind string

const (
	ReviewRoleBinding AccessReviewKind = "role_binding"
	ReviewGroupMember AccessReviewKind = "group_member"
)

// AccessReviewState は項目の結果。
type AccessReviewState string

const (
	ReviewPending AccessReviewState = "pending"
	ReviewKept    AccessReviewState = "kept"
	ReviewRemoved AccessReviewState = "removed"
	// ReviewGone は、見直す前に別の操作か期限で無くなっていた。
	ReviewGone AccessReviewState = "gone"
	// ReviewUnreviewedKept・ReviewUnreviewedRemoved は、見直されないまま期限が来て残した・外した。
	ReviewUnreviewedKept    AccessReviewState = "unreviewed_kept"
	ReviewUnreviewedRemoved AccessReviewState = "unreviewed_removed"
)

// AccessReviewItem は access_review_items の1行。棚卸しを始めたときの付与か所属の写し。ID は公開 ID で持ち、対象が消えても残る。
type AccessReviewItem struct {
	RealmID  string
	ReviewID string // 内部 ID
	Seq      int    // 棚卸しの中の番号（1 から）
	Kind     AccessReviewKind
	// BindingID・Role・RoleName・ResourceType・ResourceID は付与のとき。Role は組み込みの名前か独自のロールの公開 ID。
	BindingID    string
	Role         string
	RoleName     string
	ResourceType string
	ResourceID   string
	// GroupID・GroupName は所属のとき。
	GroupID       string
	GroupName     string
	PrincipalType PrincipalType
	PrincipalID   string // 公開 ID
	Valid         Period
	// GrantedAt は付与・所属を作った時刻。外して付け直した所属を見分けるのにも使う。
	GrantedAt time.Time

	State AccessReviewState
	// DecidedByType・DecidedBy は見直した主体（公開 ID）。期限で決まったものは空。
	DecidedByType string
	DecidedBy     string
	DecidedAt     *time.Time
	Comment       string
}

// AccessReviewRepo は access_reviews と access_review_items の Repository。
type AccessReviewRepo interface {
	// Create は棚卸しと項目を作る。その Org に開いている棚卸しがあれば errs.Conflict を返す。
	Create(ctx context.Context, r AccessReview, items []AccessReviewItem) error
	// Get は Org の棚卸しを公開 ID で返す。別の Org のものは errs.NotFound。
	Get(ctx context.Context, realmID, orgID, publicID string) (AccessReview, error)
	// GetByPublicID は Org を問わずに返す（期限の後始末）。
	GetByPublicID(ctx context.Context, realmID, publicID string) (AccessReview, error)
	// List は Org の棚卸しを新しい順に最大 limit 件返す。
	List(ctx context.Context, realmID, orgID string, limit int) ([]AccessReview, error)
	// Close は開いている棚卸しを閉じる。無いか閉じていれば errs.NotFound。
	Close(ctx context.Context, realmID, id string, status AccessReviewStatus, at time.Time) error
	// ListItems は Seq が after より大きい項目を、番号の順に最大 limit 件返す。state が空ならすべて。
	ListItems(ctx context.Context, realmID, reviewID string, state AccessReviewState, after, limit int) ([]AccessReviewItem, error)
	GetItem(ctx context.Context, realmID, reviewID string, seq int) (AccessReviewItem, error)
	// SetDecision は項目の State・DecidedBy・DecidedAt・Comment を置き換える。無ければ errs.NotFound。
	SetDecision(ctx context.Context, i AccessReviewItem) error
	// CountItems は状態ごとの項目の数を返す（無い状態は入らない）。
	CountItems(ctx context.Context, realmID, reviewID string) (map[AccessReviewState]int, error)
	// DeleteByOrg は Org の棚卸しをすべて消す（Org の削除）。
	DeleteByOrg(ctx context.Context, realmID, orgID string) error
	// Count はすべての realm の棚卸しと項目の数を返す（フィーチャーの無効化。11.12）。
	Count(ctx context.Context) (int, error)
	// Purge は項目を、その後に棚卸しを、合わせて最大 limit 件消し、消した数を返す。
	Purge(ctx context.Context, limit int) (int, error)
}
