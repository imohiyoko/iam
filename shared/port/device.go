package port

import (
	"context"
	"time"
)

// KnownDevice は authn_known_devices の1行（ADR 0105）。本人がログインした端末を、端末の Cookie の乱数のブラインドインデックス
// （Lookup）で覚える。Data は端末の詳細（User-Agent・IP・場所など。形は authn/device）で、ユーザーのデータ鍵で暗号化する。
// ID は内部 ID で、API に出すのは PublicID（ADR 0045）。
type KnownDevice struct {
	ID         string
	PublicID   string
	RealmID    string
	UserID     string
	Lookup     []byte
	Data       []byte
	CreatedAt  time.Time
	LastSeenAt time.Time
}

// KnownDeviceRepo は authn_known_devices の Repository。
type KnownDeviceRepo interface {
	// Create は (realm, PublicID) か (realm, UserID, Lookup) が重複すれば errs.Conflict を返す（原子的に判定する）。
	Create(ctx context.Context, d KnownDevice) error
	// ListByUser はユーザーの端末を作成時刻の順（同時刻は ID の順）に返す。
	ListByUser(ctx context.Context, realmID, userID string) ([]KnownDevice, error)
	// Seen はデータと最終の利用時刻を置き換える。無ければ errs.NotFound。
	Seen(ctx context.Context, realmID, id string, data []byte, at time.Time) error
	// Delete は端末を消す。無ければ errs.NotFound。
	Delete(ctx context.Context, realmID, id string) error
	// DeleteByUser はユーザーの端末をすべて消し、消した数を返す（統合。11.6）。
	DeleteByUser(ctx context.Context, realmID, userID string) (int, error)
	// Count は全 realm の端末の数（フィーチャーの無効化。11.12）。
	Count(ctx context.Context) (int, error)
	// Purge は全 realm から最大 limit 件消し、消した件数を返す（フィーチャーの無効化）。
	Purge(ctx context.Context, limit int) (int, error)
}

// NetworkProfile は authn_network_profiles の1行（フィーチャー session_binding。ADR 0128）。ユーザーが普段使う接続元の
// ネットワークと、そこで使うブラウザの種類の一覧。Data の形は authn/sessionbinding で、ユーザーのデータ鍵で暗号化する。
type NetworkProfile struct {
	RealmID   string
	UserID    string
	Data      []byte
	UpdatedAt time.Time
}

// NetworkProfileRepo は authn_network_profiles の Repository。ユーザーごとに 1 行。
type NetworkProfileRepo interface {
	// Get はユーザーの一覧を返す。無ければ errs.NotFound。
	Get(ctx context.Context, realmID, userID string) (NetworkProfile, error)
	// Put は作るか置き換える。
	Put(ctx context.Context, p NetworkProfile) error
	// Delete はユーザーの一覧を消す。無くてもエラーにしない。
	Delete(ctx context.Context, realmID, userID string) error
	// Count は全 realm の行の数（フィーチャーの無効化。11.12）。
	Count(ctx context.Context) (int, error)
	// Purge は全 realm から最大 limit 件消し、消した件数を返す（フィーチャーの無効化）。
	Purge(ctx context.Context, limit int) (int, error)
}

// DeviceBlock は authn_device_blocks の1行（フィーチャー takeover_response。ADR 0133）。本人が「自分ではない」と報告した
// セッションの端末を、そのアカウントに限って締め出す。同じブラウザでほかのアカウントに入るのは止めない。
type DeviceBlock struct {
	ID       string
	PublicID string
	RealmID  string
	UserID   string
	// Lookup は端末の Cookie のブラインドインデックス（authn_known_devices の Lookup と同じ値）。端末の記録を忘れても締め出しは残る。
	Lookup []byte
	// DeviceID は締め出したときの端末の公開 ID（表示用。端末の記録は後で消えていることがある）。
	DeviceID string
	// ReportedSID は報告した系列の ID、TargetStartedAt はその系列の始まりの時刻。解除のときに、この時点で持っていた認証手段を求める。
	ReportedSID     string
	TargetStartedAt time.Time
	CreatedAt       time.Time
	ExpiresAt       time.Time
}

// DeviceBlockRepo は authn_device_blocks の Repository。
type DeviceBlockRepo interface {
	// Create は (realm, PublicID) か (realm, UserID, Lookup) が重複すれば errs.Conflict を返す。
	Create(ctx context.Context, b DeviceBlock) error
	// ListByUser はユーザーの締め出しを作成時刻の順（同時刻は ID の順）に返す（期限の切れたものも含む）。
	ListByUser(ctx context.Context, realmID, userID string) ([]DeviceBlock, error)
	// Find はユーザーの、端末 lookup の締め出しを返す（期限の切れたものも含む）。無ければ errs.NotFound。
	Find(ctx context.Context, realmID, userID string, lookup []byte) (DeviceBlock, error)
	// GetByPublicID は公開 ID で引く。無ければ errs.NotFound。
	GetByPublicID(ctx context.Context, realmID, publicID string) (DeviceBlock, error)
	// Delete は締め出しを消す。無ければ errs.NotFound。
	Delete(ctx context.Context, realmID, id string) error
	// DeleteByUser はユーザーの締め出しをすべて消し、消した数を返す（統合。11.6）。
	DeleteByUser(ctx context.Context, realmID, userID string) (int, error)
	// Count は全 realm の行の数（フィーチャーの無効化。11.12）。
	Count(ctx context.Context) (int, error)
	// Purge は全 realm から最大 limit 件消し、消した件数を返す（フィーチャーの無効化）。
	Purge(ctx context.Context, limit int) (int, error)
}
