package port

import (
	"context"
	"time"
)

// 連携先ごとに使える会社・Group・人を絞る設定（ADR 0149）の Repository。

// AppKind は絞る連携先の種類。
type AppKind string

const (
	AppClient  AppKind = "client"   // OIDC の連携先（clients）。AppRef.ID は内部 ID
	AppSAMLSP  AppKind = "saml_sp"  // SAML の SP（authn_saml_service_providers）
	AppWSFedRP AppKind = "wsfed_rp" // WS-Federation の RP（authn_wsfed_relying_parties）
)

// AppRef は連携先 1 つを指す。
type AppRef struct {
	Kind AppKind
	ID   string
}

// AppSubjectType は連携先を使える相手の種類。
type AppSubjectType string

const (
	AppSubjectOrg   AppSubjectType = "org"
	AppSubjectGroup AppSubjectType = "group"
	AppSubjectUser  AppSubjectType = "user"
)

// AppSubject は連携先を使える相手（ID は内部 ID）。
type AppSubject struct {
	Type AppSubjectType
	ID   string
}

// AppAccess は連携先の絞り込み（authn_app_access の1行と authn_app_access_subjects）。行があれば Subjects の相手だけが使え、
// Subjects が空ならだれも使えない。行が無ければ絞らない。
type AppAccess struct {
	RealmID string
	App     AppRef
	// Subjects は種類・ID の順。
	Subjects  []AppSubject
	CreatedAt time.Time
	UpdatedAt time.Time
}

// AppAccessRepo は連携先の絞り込みの Repository。
type AppAccessRepo interface {
	// Get は連携先の絞り込みを返す。絞っていなければ errs.NotFound。
	Get(ctx context.Context, realmID string, app AppRef) (AppAccess, error)
	// Put は絞り込みを置く（あれば相手と更新時刻を置き換え、作成時刻は変えない）。Subjects に重複があれば1つにする。
	Put(ctx context.Context, a AppAccess) error
	// Delete は絞り込みを外す。無ければ errs.NotFound。
	Delete(ctx context.Context, realmID string, app AppRef) error
	// MoveSubject は相手 from を to に付け替え（to が既にあれば1つにする）、付け替えた連携先の数を返す（アカウントの統合）。
	MoveSubject(ctx context.Context, realmID string, from, to AppSubject) (int, error)
	// DeleteSubject は相手をすべての連携先から外し、その数を返す（ユーザー・Group・Org の削除）。絞り込みそのものは残る。
	DeleteSubject(ctx context.Context, realmID string, s AppSubject) (int, error)
	// Count は全 realm の、種類 kind の絞り込みの数（フィーチャーの無効化）。
	Count(ctx context.Context, kind AppKind) (int, error)
	// Purge は全 realm の、種類 kind の絞り込みを最大 limit 件消し、その数を返す（フィーチャーの無効化）。
	Purge(ctx context.Context, kind AppKind, limit int) (int, error)
}
