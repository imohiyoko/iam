package port

import (
	"context"
	"time"
)

// SCIMKind は SCIM が扱うものの種類。
type SCIMKind string

const (
	SCIMUser  SCIMKind = "user"
	SCIMGroup SCIMKind = "group"
)

// SCIMResource は scim_resources の1行。Org の人事システムが SCIM で扱うユーザーか Group（ADR 0137）。
// SCIM からは、ここに載っているものだけが見え、変えられる。
type SCIMResource struct {
	RealmID    string
	OrgID      string // 内部 ID
	Kind       SCIMKind
	ResourceID string // ユーザーか Group の内部 ID
	// ExternalID は人事システムの側の ID（社員番号など）。(realm, org, kind) の中で一意。空なら無し。
	ExternalID string
	CreatedAt  time.Time
	UpdatedAt  time.Time
}

// SCIMResourceRepo は scim_resources の Repository。
type SCIMResourceRepo interface {
	// Create は同じ (realm, org, kind, ResourceID) か、空でない ExternalID が重複すれば errs.Conflict を返す。
	Create(ctx context.Context, r SCIMResource) error
	Get(ctx context.Context, realmID, orgID string, kind SCIMKind, resourceID string) (SCIMResource, error)
	GetByExternalID(ctx context.Context, realmID, orgID string, kind SCIMKind, externalID string) (SCIMResource, error)
	// SetExternalID は ExternalID（空なら外す）と更新時刻を置き換える。無ければ errs.NotFound、重複すれば errs.Conflict。
	SetExternalID(ctx context.Context, realmID, orgID string, kind SCIMKind, resourceID, externalID string, at time.Time) error
	// List は作成時刻の順（同時刻は ResourceID の順）に、offset 件を飛ばして最大 limit 件返す。
	List(ctx context.Context, realmID, orgID string, kind SCIMKind, offset, limit int) ([]SCIMResource, error)
	Count(ctx context.Context, realmID, orgID string, kind SCIMKind) (int, error)
	// Delete は対応を消す（ユーザー・Group は消さない）。無ければ errs.NotFound。
	Delete(ctx context.Context, realmID, orgID string, kind SCIMKind, resourceID string) error
	// CountAll はすべての realm の数を返す（フィーチャーの無効化。11.12）。
	CountAll(ctx context.Context) (int, error)
	// Purge はすべての realm から最大 limit 件消し、消した数を返す。
	Purge(ctx context.Context, limit int) (int, error)
}
