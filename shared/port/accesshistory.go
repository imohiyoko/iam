package port

import (
	"context"
	"time"
)

// AccessHistoryEntry は authn_access_history の1行（フィーチャー access_history。ADR 0132）。本人に見せるアクセス履歴の
// 1 件で、監査ログのイベント（Seq）から作る。Data は接続元の詳細（切り詰めた IP・User-Agent の大分類・地域・回線・認証手段・
// 兆候など。形は authn/accesshistory）で、ユーザーのデータ鍵で暗号化する。絞り込みに使う列だけを平文で持つ。
type AccessHistoryEntry struct {
	ID      string
	RealmID string
	UserID  string
	// Seq は元の監査ログのイベントの seq。全 realm で一意で、同じイベントから 2 度作らない。
	Seq  int64
	Kind string
	// SID は本人のログインの系列の ID（port.Session.SID）。系列に属さない（なりすましなど）なら空。
	SID string
	// ClientID は連携先の公開 ID（サービスの利用のとき）。無ければ空。
	ClientID string
	// Proxy は本人以外（運営者のなりすまし・代理ログイン）の操作か。
	Proxy bool
	// Unusual は普段と違う（兆候を伴う）か。
	Unusual    bool
	Data       []byte
	OccurredAt time.Time
}

// AccessHistoryQuery はユーザーの履歴の照会。
type AccessHistoryQuery struct {
	RealmID string
	UserID  string
	// BeforeSeq が正なら、Seq がこれより小さいものだけを返す（ページング）。
	BeforeSeq int64
	// Since・Until は OccurredAt の範囲（ゼロなら制限なし。両端を含む）。
	Since, Until time.Time
	// Kind・ClientID が空でなければ一致するものだけ。
	Kind     string
	ClientID string
	// ProxyOnly・UnusualOnly が真なら、その印のものだけ。
	ProxyOnly   bool
	UnusualOnly bool
	Limit       int
}

// AccessHistoryRepo は authn_access_history の Repository。
type AccessHistoryRepo interface {
	// Add は 1 件足す。同じ Seq の行が既にあれば何もしない（複数のインスタンスが同じイベントを読んでもよい）。
	Add(ctx context.Context, e AccessHistoryEntry) error
	// List は条件に合うユーザーの履歴を Seq の降順（新しい順）に最大 q.Limit 件返す。
	List(ctx context.Context, q AccessHistoryQuery) ([]AccessHistoryEntry, error)
	// LastBySID はユーザーのログインの系列 sid の、種類 kind で Seq が beforeSeq より小さい行のうち、いちばん新しいものを返す。
	// 無ければ errs.NotFound。
	LastBySID(ctx context.Context, realmID, userID, sid, kind string, beforeSeq int64) (AccessHistoryEntry, error)
	// MaxSeq は全 realm の行の Seq の最大（無ければ 0）。読み始めの位置に使う。
	MaxSeq(ctx context.Context) (int64, error)
	// PurgeBefore は OccurredAt が before より前の行を全 realm から最大 limit 件消し、消した件数を返す（保持期間）。
	PurgeBefore(ctx context.Context, before time.Time, limit int) (int, error)
	// DeleteByUser はユーザーの行をすべて消し、消した数を返す（統合。11.6）。
	DeleteByUser(ctx context.Context, realmID, userID string) (int, error)
	// Count は全 realm の行の数（フィーチャーの無効化。11.12）。
	Count(ctx context.Context) (int, error)
	// Purge は全 realm から最大 limit 件消し、消した件数を返す（フィーチャーの無効化）。読んだ位置も消す。
	Purge(ctx context.Context, limit int) (int, error)
	// Position は監査ログを読んだ位置（無ければゼロ値）。
	Position(ctx context.Context) (AccessHistoryPosition, error)
	// SavePosition は読んだ位置を書く。今の位置より進んでいる（Next が大きい、同じ Next で Failures が多い）ときだけ書き換える
	// （遅れたインスタンスが位置を戻さない）。
	SavePosition(ctx context.Context, p AccessHistoryPosition) error
}

// AccessHistoryPosition はアクセス履歴を作るために監査ログを読んだ位置。
type AccessHistoryPosition struct {
	Next     int64 // 次に読む seq（0 なら未記録）
	FailSeq  int64 // 失敗が続いているイベントの seq
	Failures int   // FailSeq の続けての失敗の回数
}
