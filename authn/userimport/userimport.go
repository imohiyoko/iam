// Package userimport は、他の認証基盤の利用者をパスワードのハッシュごと取り込む（フィーチャー user_import。ADR 0154）。
//
// セキュリティ上重要なコード（13.2）。取り込みは「このメールの持ち主は、このハッシュのパスワードを知る人」という運営者の
// 申し立てなので、メールの確認が済んでいないもの・止められているものは取り込まず、既にいるユーザーには触れない（自動リンク
// しない。4.2）。ハッシュとメールアドレスは、エラー・ログ・監査ログに出さない。
package userimport

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"

	"github.com/imohiyoko/iam/authn/account"
	"github.com/imohiyoko/iam/authn/method"
	"github.com/imohiyoko/iam/authn/method/password"
	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/clock"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/eventlog"
	"github.com/imohiyoko/iam/shared/feature"
	"github.com/imohiyoko/iam/shared/pii"
	"github.com/imohiyoko/iam/shared/port"
)

// Feature は利用者の取り込みの宣言（既定オフ）。持つデータは無い（取り込んだパスワードは password のデータ）。
var Feature = feature.Feature{Name: feature.UserImport, DataVersion: 1, Requires: []string{feature.Password}}

// MaxBatch は 1 回の要求で取り込める人数の上限。
const MaxBatch = 100

// MaxExternalID は external_id の長さの上限（バイト）。
const MaxExternalID = 255

// 取り込めなかった理由。
const (
	CodeInvalidEmail     = "invalid_email"
	CodeInvalidExternal  = "invalid_external_id"
	CodeEmailNotVerified = "email_not_verified"
	CodeUserDisabled     = "user_disabled"
	CodeEmailExists      = "email_exists"
	CodeUnavailable      = "unavailable"
)

// Entry は取り込む 1 人。
type Entry struct {
	// ExternalID は前の基盤での ID。保存せず、結果にそのまま返す（前の ID と iam の ID の対応を作るため）。
	ExternalID string `json:"external_id,omitempty"`
	Email      string `json:"email"`
	// EmailVerified は前の基盤で所有の確認が済んでいること。偽なら取り込まない。
	EmailVerified bool `json:"email_verified"`
	// Disabled は前の基盤で止められていること。真なら取り込まない（取り込むと使えるようになるため）。
	Disabled bool `json:"disabled,omitempty"`
	// PasswordHash はハッシュ（password.CheckImport の形式）。空ならパスワードなしで作る。
	PasswordHash string `json:"password_hash,omitempty"`
}

// Result は 1 人の結果。Error が空なら取り込んだ（Check では取り込める）。
type Result struct {
	ExternalID string `json:"external_id,omitempty"`
	// UserID は公開 ID。CodeEmailExists なら、そのアドレスの既にいるユーザー（途中で止まった取り込みの続きで、対応を失わないため）。
	UserID string `json:"user_id,omitempty"`
	Error  string `json:"error,omitempty"`
}

// Service は利用者を取り込む。
type Service struct {
	Storage  port.Storage
	Accounts *account.Service
	Crypter  *pii.Crypter
	Clock    clock.Clock
	// Method はパスワードの方式の宣言。
	Method port.MethodInfo
	Log    *slog.Logger
}

// Check は書き込まずに、項目だけで分かる誤りを返す（アドレスが使われているかは見ない）。取り込めるなら空。
func Check(e Entry) string {
	_, code := check(e)
	return code
}

// check は誤りのコードと、ハッシュの方式の名前（無ければ空）を返す。
func check(e Entry) (algorithm, code string) {
	if len(e.ExternalID) > MaxExternalID {
		return "", CodeInvalidExternal
	}
	if e.Disabled {
		return "", CodeUserDisabled
	}
	if _, err := account.NormalizeEmail(e.Email); err != nil {
		return "", CodeInvalidEmail
	}
	if !e.EmailVerified {
		return "", CodeEmailNotVerified
	}
	if e.PasswordHash == "" {
		return "", ""
	}
	algorithm, err := password.CheckImport(e.PasswordHash)
	if err != nil {
		return "", password.CodeHashUnsupported
	}
	return algorithm, ""
}

// Import は entries を 1 人ずつ別のトランザクションで取り込み、同じ順に結果を返す。ある人の失敗は、ほかの人に影響しない。
// realm の verified_via に admin が無ければ、だれも取り込まずに account.ErrViaNotAllowed。
func (s *Service) Import(ctx context.Context, realmID string, entries []Entry, actor audit.Actor, requestID string) ([]Result, error) {
	if !s.Accounts.Allows(port.VerifiedViaAdmin) {
		return nil, account.ErrViaNotAllowed
	}
	out := make([]Result, len(entries))
	for i, e := range entries {
		out[i] = s.one(ctx, realmID, e, actor, requestID)
	}
	return out, nil
}

func (s *Service) one(ctx context.Context, realmID string, e Entry, actor audit.Actor, requestID string) Result {
	r := Result{ExternalID: e.ExternalID}
	algorithm, code := check(e)
	if code != "" {
		if code == CodeInvalidExternal {
			r.ExternalID = "" // 長すぎる値をそのまま返さない
		}
		r.Error = code
		return r
	}
	err := s.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		c, err := s.Accounts.CreateWithEmail(ctx, tx, realmID, e.Email, port.VerifiedViaAdmin, actor, requestID)
		if err != nil {
			return err
		}
		r.UserID = c.User.PublicID
		if algorithm == "" {
			return nil
		}
		return s.setPassword(ctx, tx, realmID, c.User, e.PasswordHash, algorithm, actor, requestID)
	})
	if err == nil {
		return r
	}
	r.UserID = ""
	if errors.Is(err, errs.Conflict) {
		r.Error = CodeEmailExists
		r.UserID, err = s.existing(ctx, realmID, e.Email)
	}
	if err != nil {
		// 1 人の失敗で要求の全体を失敗にすると、それまでに作った人の ID を返せない。
		s.Log.ErrorContext(ctx, "user import failed", "error", err)
		r.Error = CodeUnavailable
	}
	return r
}

// existing は email の持ち主の公開 ID を返す。
func (s *Service) existing(ctx context.Context, realmID, email string) (publicID string, err error) {
	if email, err = account.NormalizeEmail(email); err != nil {
		return "", err
	}
	err = s.Storage.View(ctx, func(ctx context.Context, tx port.Tx) error {
		m, err := s.Accounts.FindByEmail(ctx, tx, realmID, email)
		if err != nil {
			return err
		}
		u, err := tx.Users().Get(ctx, realmID, m.UserID)
		publicID = u.PublicID
		return err
	})
	return publicID, err
}

// setPassword は作ったばかりのユーザーに、取り込んだハッシュのパスワードを置く。
func (s *Service) setPassword(ctx context.Context, tx port.Tx, realmID string, u port.User, hash, algorithm string, actor audit.Actor, requestID string) error {
	raw, err := json.Marshal(password.Data{Hash: hash})
	if err != nil {
		return err
	}
	st := &method.Store{Tx: tx, Crypter: s.Crypter, RealmID: realmID, Info: s.Method, Now: s.Clock.Now()}
	c, err := st.Create(ctx, u.ID, "", raw)
	if err != nil {
		return err
	}
	_, err = eventlog.Record(ctx, tx, s.Clock, audit.Event{
		Type: "credential.registered", Result: audit.ResultSuccess, RealmID: realmID, Actor: actor, RequestID: requestID,
		Details: map[string]any{"user_id": u.PublicID, "credential_id": c.PublicID, "method": password.Name, "imported": true, "hash": algorithm},
	})
	return err
}
