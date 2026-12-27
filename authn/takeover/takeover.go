// Package takeover は、本人が乗っ取りに気づいて止める仕組み（フィーチャー takeover_response。ADR 0133）。
//
// 乗っ取った人も本人と同じ操作ができるので、「先にいた方を守る」：自分より後に始まったログインの系列はいつでも切れるが、
// 自分より先に始まった系列を切るには、その系列が始まる前から持っていた認証手段でのログインを求める。乗っ取った人が後から
// 足した passkey やメールでは、本人のセッションを先に切れない。
package takeover

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/imohiyoko/iam/authn/method"
	"github.com/imohiyoko/iam/authn/session"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/feature"
	"github.com/imohiyoko/iam/shared/id"
	"github.com/imohiyoko/iam/shared/port"
)

// Feature はフィーチャーの宣言（features/takeoverresponse が登録する）。端末の記録（device_recognition）で端末を見分ける。
var Feature = feature.Feature{Name: feature.TakeoverResponse, DataVersion: 1, Requires: []string{feature.DeviceRecognition}}

// CodeOlderCredentialRequired は、対象の系列が始まる前から持っていた認証手段でのログインが要ること。
const CodeOlderCredentialRequired = "older_credential_required" // #nosec G101 -- エラーのコードで、秘密ではない

// ErrOlderCredentialRequired は CodeOlderCredentialRequired のエラー。
var ErrOlderCredentialRequired = errs.WithCode(errs.KindPermissionDenied, CodeOlderCredentialRequired, "a credential older than the target lineage is required")

// passwordAMR はパスワードの amr（RFC 8176）。
const passwordAMR = "pwd"

// Senior は target の系列が caller の系列より先に始まったかを返す。同じ系列なら false。
func Senior(caller, target port.Session) bool {
	if caller.SID != "" && caller.SID == target.SID {
		return false
	}
	return session.LineageStart(target).Before(session.LineageStart(caller))
}

// CanEnd は caller のセッションが target の系列を終わらせてよいかを確かめる。target が caller より先に始まっていれば、
// caller が target の始まりの時点で持っていた認証手段でログインしたことを求める（無ければ ErrOlderCredentialRequired）。
// 直近の認証（max_auth_age）は呼び出し側が確かめる。
func CanEnd(ctx context.Context, tx port.Tx, caller, target port.Session) error {
	if !Senior(caller, target) {
		return nil
	}
	ok, err := CredentialsPredate(ctx, tx, caller, session.LineageStart(target))
	if err != nil {
		return err
	}
	if !ok {
		return ErrOlderCredentialRequired
	}
	return nil
}

// Stale は target の系列が now まで staleAfter 以上使われていないかを返す（系列の今のセッションの最後の利用で見る）。
// 長く使われていない先の系列は、前からの認証手段が無くても切れる（認証手段を入れ替えた本人が、古い端末のセッションを
// 片付けられるように。ADR 0133）。
func Stale(ctx context.Context, tx port.Tx, target port.Session, staleAfter time.Duration, now time.Time) (bool, error) {
	sid := target.SID
	if sid == "" {
		sid = target.ID
	}
	cur, err := tx.Sessions().GetCurrentBySID(ctx, target.RealmID, sid)
	if errors.Is(err, errs.NotFound) {
		cur, err = target, nil
	}
	if err != nil {
		return false, err
	}
	last := cur.LastSeenAt
	if target.LastSeenAt.After(last) {
		last = target.LastSeenAt
	}
	return !now.Before(last.Add(staleAfter)), nil
}

// CredentialsPredate は、セッション s のログインに使った認証手段のどれかが before の時点（同じ時刻を含む）で本人のものだったかを返す。
// 同じ時刻を含めるのは、登録と同時に始まった系列（新規登録のログイン）を、そのとき確かめたメールで切れるようにするため。
//
//   - 汎用の認証情報（passkey・TOTP など）と外部 ID の結び付き：作った時刻
//   - メール（パスワード・メールのコードやリンクのログインは、引き当てたメールに結び付く）：確かめた時刻。パスワードで
//     入ったなら、今のパスワードも before より前に設定したものに限る（乗っ取った人が設定し直したパスワードを数えない）
//
// 無効化したものは数えない。
func CredentialsPredate(ctx context.Context, tx port.Tx, s port.Session, before time.Time) (bool, error) {
	var (
		creds      []port.Credential
		identities []port.Identity
		emails     []port.UserEmail
		loaded     = map[string]bool{}
	)
	load := func(kind string, fn func() error) error {
		if loaded[kind] {
			return nil
		}
		loaded[kind] = true
		return fn()
	}
	for _, c := range s.AuthCredentialIDs {
		switch {
		case strings.HasPrefix(c, string(id.Credential)+"_"):
			if err := load("credential", func() (err error) {
				creds, err = tx.Credentials().ListByUser(ctx, s.RealmID, s.PrincipalID, "")
				return err
			}); err != nil {
				return false, err
			}
			if slices.ContainsFunc(creds, func(x port.Credential) bool {
				return x.ID == c && x.RevokedAt == nil && !x.CreatedAt.After(before)
			}) {
				return true, nil
			}
		case strings.HasPrefix(c, string(id.Identity)+"_"):
			if err := load("identity", func() (err error) {
				identities, err = tx.Identities().ListByUser(ctx, s.RealmID, s.PrincipalID)
				return err
			}); err != nil {
				return false, err
			}
			if slices.ContainsFunc(identities, func(x port.Identity) bool {
				return x.ID == c && x.RevokedAt == nil && !x.CreatedAt.After(before)
			}) {
				return true, nil
			}
		case strings.HasPrefix(c, string(id.Email)+"_"):
			if err := load("email", func() (err error) {
				emails, err = tx.Emails().ListByUser(ctx, s.RealmID, s.PrincipalID)
				return err
			}); err != nil {
				return false, err
			}
			if !slices.ContainsFunc(emails, func(x port.UserEmail) bool {
				return x.ID == c && x.VerifiedAt != nil && !x.VerifiedAt.After(before)
			}) {
				continue
			}
			if !slices.Contains(s.AuthMethods, passwordAMR) {
				return true, nil
			}
			ok, err := passwordPredates(ctx, tx, s, before)
			if err != nil || ok {
				return ok, err
			}
		}
	}
	return false, nil
}

// passwordPredates は今のパスワードが before の時点（同じ時刻を含む）で設定済みだったかを返す。
func passwordPredates(ctx context.Context, tx port.Tx, s port.Session, before time.Time) (bool, error) {
	pw, err := tx.Credentials().ListByUser(ctx, s.RealmID, s.PrincipalID, method.Password)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(pw, func(x port.Credential) bool { return x.RevokedAt == nil && !x.CreatedAt.After(before) }), nil
}
