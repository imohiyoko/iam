package port

import (
	"context"
	"time"
)

// TermsVersion は terms_versions の1行（フィーチャー terms。ADR 0154）。規約・プライバシーポリシーなどの文書の、ある版。
// 文面は持たず、置き場所（URL）と、任意で文面のハッシュだけを持つ。登録した後は取り下げ（RetiredAt）しか変えない。
type TermsVersion struct {
	ID       string
	PublicID string
	RealmID  string
	// Document は文書の種類（"terms_of_service" など、realm が決める名前）。Version は版の名前で、文書の中で一意。
	Document string
	Version  string
	Title    string
	URL      string
	// SHA256 は文面の SHA-256（16 進の小文字）。空なら登録していない。
	SHA256 string
	// EffectiveAt はこの版が効き始める時刻。
	EffectiveAt time.Time
	// CreatedBy は登録した主体の公開 ID。
	CreatedBy string
	CreatedAt time.Time
	// RetiredAt は取り下げた時刻。取り下げた版は今の版にならない。
	RetiredAt *time.Time
}

// TermsAcceptance は terms_acceptances の1行。ユーザーがある版に同意した記録。版ごとに1つで、書き換えない。
type TermsAcceptance struct {
	RealmID    string
	UserID     string
	VersionID  string // TermsVersion.ID
	AcceptedAt time.Time
}

// TermsRepo は terms_versions と terms_acceptances の Repository。
type TermsRepo interface {
	// CreateVersion は ID・(realm, PublicID)・(realm, document, version) が重複すれば errs.Conflict を返す。
	CreateVersion(ctx context.Context, v TermsVersion) error
	// GetVersion は無ければ errs.NotFound。
	GetVersion(ctx context.Context, realmID, publicID string) (TermsVersion, error)
	// ListVersions は realm の版を、文書の名前の順、その中で EffectiveAt の新しい順（同時刻は CreatedAt・ID の新しい順）に返す。
	ListVersions(ctx context.Context, realmID string) ([]TermsVersion, error)
	// RetireVersion は at に取り下げる。既に取り下げていれば何もしない。無ければ errs.NotFound。
	RetireVersion(ctx context.Context, realmID, id string, at time.Time) error
	// Accept は同意を足す。同じユーザーと版の同意が既にあれば書き換えずに false を返す。
	Accept(ctx context.Context, a TermsAcceptance) (bool, error)
	// ListAcceptances はユーザーの同意を AcceptedAt の順（同時刻は VersionID の順）に返す。
	ListAcceptances(ctx context.Context, realmID, userID string) ([]TermsAcceptance, error)
	// MoveAcceptances は fromUserID の同意を toUserID に付け替え、付け替えた数を返す（統合。11.6）。同じ版に両方が同意していれば
	// 早い方の時刻を残す（数に含める）。
	MoveAcceptances(ctx context.Context, realmID, fromUserID, toUserID string) (int, error)
	// Count は全 realm の版と同意の数の合計（フィーチャーの無効化。11.12）。
	Count(ctx context.Context) (int, error)
	// Purge は全 realm から同意、次に版を、合わせて最大 limit 件消し、消した件数を返す（フィーチャーの無効化）。
	Purge(ctx context.Context, limit int) (int, error)
}
