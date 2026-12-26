// Package state はアカウントが使えるかの判定を持つ（design.md 4.7〜4.9、ADR 0129）。
//
// 読むだけのパッケージで、認証（セッション・トークンの検証、ログイン）と Org はアカウント管理の実装ではなくここを import する。
// アカウント管理を同期で呼ばず、Storage から状態を自分で読む（ADR 0091）。
package state

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/imohiyoko/iam/shared/port"
)

// 停止の種別（design.md 4.7）。realm で足せる（account.Service.ExtraCategories）。
const (
	CategoryTOSViolation    = "tos_violation"
	CategoryCustomerRequest = "customer_request"
	CategorySecurityRisk    = "security_risk"
	CategoryBilling         = "billing"
)

// BuiltinCategories は組み込みの停止の種別。
var BuiltinCategories = []string{CategoryTOSViolation, CategoryCustomerRequest, CategorySecurityRisk, CategoryBilling}

// CodeOutsideValidity は有効期間の外の拒否理由（4.9）。
const CodeOutsideValidity = "outside_validity"

// SuspendedCode は停止の拒否理由のコード（`suspended.<category>`）。
func SuspendedCode(category string) string { return "suspended." + category }

// RecoveryIgnores は復旧（4.12）で見ない停止の種別。security_risk で止められた本人は、復旧で認証手段を入れ替える。
var RecoveryIgnores = []string{CategorySecurityRisk}

// IgnoreSelfReleasable を ignore に渡すと、本人が解除できる停止（SelfRelease のあるもの）を見ない（ADR 0130。解除のきっかけ
// だけができるセッションと、そこへ至る2要素目の段）。種別の名前には `*` を使えないので、種別と取り違えない。
const IgnoreSelfReleasable = "*self_release"

// ErrInactive は削除・統合済みのユーザー。理由は返さない（本人の状態ではなく、もう本人がいない）。
var ErrInactive = errors.New("account: user is not active")

// UnavailableError はユーザーが有効期間の外か停止中であること。本人確認の後なので理由のコードを返す（4.9）。
// reason（内部向けの理由）は含めない。
type UnavailableError struct {
	Codes []string
}

func (e *UnavailableError) Error() string {
	return "account unavailable: " + strings.Join(e.Codes, ",")
}

// Reasons は拒否理由のコード。
func (e *UnavailableError) Reasons() []string { return append([]string(nil), e.Codes...) }

// Check はユーザーが now に使えるかを時刻から計算する（4.7、4.8）。削除・統合済みなら ErrInactive、有効期間の外か
// 停止中なら *UnavailableError を返す。since は判定の始まりで、[since, now] に重なる停止も停止中とみなす。
// セッションの検証では認証の時刻を渡し、停止の後に解除しても、停止をまたいだセッションは戻らない（ログインは now を渡す）。
// ignore の種別の停止は見ない（復旧専用のセッション。RecoveryIgnores）。
// next は now より後で可否が次に変わりうる最も早い時刻（予約した停止の開始、有効期間の終わり）で、無ければ nil。
func Check(ctx context.Context, tx port.Tx, u port.User, since, now time.Time, ignore ...string) (*time.Time, error) {
	if u.Status != port.UserActive {
		return nil, ErrInactive
	}
	return CheckWindow(ctx, tx, u.RealmID, port.SuspensionTargetUser, u.ID, u.ValidFrom, u.ValidUntil, since, now, ignore...)
}

// CheckWindow は対象（ユーザー・Org・Membership）の有効期間と停止を、Check と同じ規則で時刻から計算する。
// 有効期間の外か停止中なら *UnavailableError を返す。
func CheckWindow(ctx context.Context, tx port.Tx, realmID string, t port.SuspensionTarget, targetID string, from, until *time.Time, since, now time.Time, ignore ...string) (*time.Time, error) {
	var codes []string
	var next *time.Time
	if (from != nil && now.Before(*from)) || (until != nil && !now.Before(*until)) {
		codes = append(codes, CodeOutsideValidity)
	} else if until != nil {
		next = earliest(next, *until)
	}
	ss, err := tx.Suspensions().ListByTarget(ctx, realmID, t, targetID)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, s := range ss {
		if slices.Contains(ignore, s.Category) || !s.BlocksLogin() || (len(s.SelfRelease) > 0 && slices.Contains(ignore, IgnoreSelfReleasable)) {
			// 範囲を限った停止はログインとセッションを止めない（CheckClient・LockedNamespaces）。印だけの停止は何も止めない（ADR 0130）。
			continue
		}
		active, starts := effective(s, since, now)
		if starts != nil {
			next = earliest(next, *starts)
		}
		if c := SuspendedCode(s.Category); active && !seen[c] {
			seen[c] = true
			codes = append(codes, c)
		}
	}
	if len(codes) > 0 {
		slices.Sort(codes)
		return nil, &UnavailableError{Codes: codes}
	}
	return next, nil
}

// Remediation は、本人が解除できるロックだけで止まっているユーザーの、そのロック（ADR 0130）。
type Remediation struct {
	// Since はロックの最も早い開始。解除のきっかけだけができるセッションは、これより前に登録した認証手段でのログインに限る。
	Since time.Time
	// Triggers はどれかのロックを外せるきっかけ（重複なし、名前の順）。
	Triggers []string
}

// SelfReleaseOnly は、u が now に全体の停止で止まっていて、その停止がすべて本人で解除できる（SelfRelease がある）とき、
// その停止をまとめて返す。止まっていない、有効期間の外、本人で解除できない停止がある、のどれかなら nil。
func SelfReleaseOnly(ctx context.Context, tx port.Tx, u port.User, now time.Time) (*Remediation, error) {
	if u.Status != port.UserActive || (u.ValidFrom != nil && now.Before(*u.ValidFrom)) || (u.ValidUntil != nil && !now.Before(*u.ValidUntil)) {
		return nil, nil
	}
	ss, err := tx.Suspensions().ListByTarget(ctx, u.RealmID, port.SuspensionTargetUser, u.ID)
	if err != nil {
		return nil, err
	}
	var r *Remediation
	for _, s := range ss {
		if !s.BlocksLogin() {
			continue
		}
		if active, _ := effective(s, now, now); !active {
			continue
		}
		if len(s.SelfRelease) == 0 {
			return nil, nil
		}
		if r == nil {
			r = &Remediation{Since: s.StartsAt}
		} else if s.StartsAt.Before(r.Since) {
			r.Since = s.StartsAt
		}
		for _, t := range s.SelfRelease {
			if !slices.Contains(r.Triggers, t) {
				r.Triggers = append(r.Triggers, t)
			}
		}
	}
	if r != nil {
		slices.Sort(r.Triggers)
	}
	return r, nil
}

// effective は停止 s が [since, now] に効いているかと、未来に始まる予約ならその開始の時刻を返す。
func effective(s port.Suspension, since, now time.Time) (bool, *time.Time) {
	end := s.EndsAt
	if s.LiftedAt != nil && (end == nil || s.LiftedAt.Before(*end)) {
		end = s.LiftedAt
	}
	if end != nil && !end.After(since) {
		return false, nil // since より前に終わった
	}
	if s.StartsAt.After(now) {
		if end == nil || end.After(s.StartsAt) {
			return false, &s.StartsAt // 予約
		}
		return false, nil
	}
	if end != nil && !end.After(s.StartsAt) {
		return false, nil // 始まる前に解除された
	}
	return true, nil
}

// CheckClient は、ユーザーに連携先 clientID（内部 ID）を範囲にした停止が [since, now] に効いているかを確かめる（ADR 0130）。
// 効いていれば *UnavailableError、無ければ次に可否が変わりうる時刻（予約の開始）を返す。全体の停止は見ない（Check で見る）。
// 連携先への認可・トークンの発行と、発行済みのトークンの検証に使う。
func CheckClient(ctx context.Context, tx port.Tx, realmID, userID, clientID string, since, now time.Time) (*time.Time, error) {
	ss, err := tx.Suspensions().ListByTarget(ctx, realmID, port.SuspensionTargetUser, userID)
	if err != nil {
		return nil, err
	}
	var codes []string
	var next *time.Time
	for _, s := range ss {
		if !slices.Contains(s.Scope.Clients, clientID) {
			continue
		}
		active, starts := effective(s, since, now)
		if starts != nil {
			next = earliest(next, *starts)
		}
		if c := SuspendedCode(s.Category); active && !slices.Contains(codes, c) {
			codes = append(codes, c)
		}
	}
	if len(codes) > 0 {
		slices.Sort(codes)
		return nil, &UnavailableError{Codes: codes}
	}
	return next, nil
}

// LockedNamespaces は、ユーザーに now に効いている、操作の名前空間を範囲にした停止の名前空間を返す（ADR 0130）。
// 認可の判定で、その名前空間の操作を拒む。
func LockedNamespaces(ctx context.Context, tx port.Tx, realmID, userID string, now time.Time) ([]string, error) {
	ss, err := tx.Suspensions().ListByTarget(ctx, realmID, port.SuspensionTargetUser, userID)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, s := range ss {
		if len(s.Scope.Namespaces) == 0 {
			continue
		}
		if active, _ := effective(s, now, now); active {
			out = append(out, s.Scope.Namespaces...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

func earliest(a *time.Time, b time.Time) *time.Time {
	if a == nil || b.Before(*a) {
		return &b
	}
	return a
}
