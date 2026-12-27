// Package lifetime は、セッションを結んだ認証の強さごとの寿命の上限を決める（ADR 0134）。
//
// 基本は AAL（ADR 0093 の acr.AAL で amr から求める）ごとの値。細かい段階（クラス。同期型のパスキー、端末に固定した
// パスキー、特定のプロバイダーなど）は任意で、それぞれ必ず 1 つの AAL に属し、その AAL の値を項目ごとに上書きする。
// クラスは AAL を変えない（acr・step-up の判定は 0093 のまま）。クラスを書かなければ AAL だけで決まる。
package lifetime

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/imohiyoko/iam/authn/method/passkey"
	"github.com/imohiyoko/iam/authn/method/passkey/attestation"
	"github.com/imohiyoko/iam/shared/acr"
	"github.com/imohiyoko/iam/shared/id"
	"github.com/imohiyoko/iam/shared/pii"
	"github.com/imohiyoko/iam/shared/port"
)

// Limits は寿命の上限。realm・Org で決まる値（と oidc.offline_*）より短いときだけ効く。0 の項目は上限を置かない。
type Limits struct {
	// AbsoluteLifetime と IdleTimeout はセッションの寿命の上限。
	AbsoluteLifetime, IdleTimeout time.Duration
	// OfflineIdleTTL と OfflineMaxTTL は offline_access の認可（ADR 0126）の上限。
	OfflineIdleTTL, OfflineMaxTTL time.Duration
}

// over は l の項目を、o で 0 でない項目で上書きしたもの。
func (l Limits) over(o Limits) Limits {
	pick := func(a, b time.Duration) time.Duration {
		if b > 0 {
			return b
		}
		return a
	}
	return Limits{AbsoluteLifetime: pick(l.AbsoluteLifetime, o.AbsoluteLifetime), IdleTimeout: pick(l.IdleTimeout, o.IdleTimeout),
		OfflineIdleTTL: pick(l.OfflineIdleTTL, o.OfflineIdleTTL), OfflineMaxTTL: pick(l.OfflineMaxTTL, o.OfflineMaxTTL)}
}

// Class は AAL の中の細かい段階。認証の AAL が AAL と同じで、Passkey を満たせば当たる。
type Class struct {
	Name string
	AAL  int
	// Passkey は、この認証で使ったパスキーのどれかが満たす条件。
	Passkey PasskeyCond
	// Limits は AAL の値を項目ごとに上書きする（0 の項目は AAL の値のまま）。
	Limits Limits
}

// PasskeyCond はパスキーの条件。書いた項目をすべて満たすこと（何も書かなければ、パスキーを使ったこと）。
type PasskeyCond struct {
	// AAGUIDs はプロバイダー（認証器の機種）の AAGUID（小文字の UUID）。空なら見ない。attestation を確かめていない
	// パスキーの AAGUID は自己申告である（ADR 0096）。強制するなら Attested と組み合わせる。
	AAGUIDs []string
	// Attested は登録のときに attestation を信頼の起点まで確かめたパスキーに限る（フィーチャー passkey_attestation）。
	Attested bool
	// DeviceBound は同期できない（BE フラグが立っていない）パスキーに限る。
	DeviceBound bool
}

// Passkey はこの認証で使ったパスキーの事実。
type Passkey struct {
	AAGUID         string // 小文字の UUID。分からなければ空
	Attested       bool
	BackupEligible bool
}

// Facts は段階を決める材料。
type Facts struct {
	AMR      []string
	Passkeys []Passkey
}

func (c PasskeyCond) met(p Passkey) bool {
	if len(c.AAGUIDs) > 0 && (p.AAGUID == "" || !slices.Contains(c.AAGUIDs, p.AAGUID)) {
		return false
	}
	if c.Attested && !p.Attested {
		return false
	}
	if c.DeviceBound && p.BackupEligible {
		return false
	}
	return true
}

// Policy は AAL ごとの値と、細かい段階。
type Policy struct {
	// ByAAL は AAL（0〜3）ごとの値。
	ByAAL map[int]Limits
	// Classes は細かい段階。同じ AAL の中では弱い順に並べ、条件を満たす一番後ろのものが当たる。
	Classes []Class
}

// Empty は何も設定していないか（今までどおり）。
func (p Policy) Empty() bool { return len(p.ByAAL) == 0 && len(p.Classes) == 0 }

// Result は決まった段階。
type Result struct {
	// AAL は認証の AAL。Class は当たった細かい段階の名前（無ければ空）。
	AAL   int
	Class string
	Limits
}

// Label は段階の名前（細かい段階が当たればその名前、無ければ aal<n>）。監査ログに残す。
func (r Result) Label() string {
	if r.Class != "" {
		return r.Class
	}
	return "aal" + strconv.Itoa(r.AAL)
}

// Pick は f の段階を決める。当たる AAL の値もクラスも無ければ false（上限なし）。
func (p Policy) Pick(f Facts) (Result, bool) {
	aal := acr.AAL(f.AMR)
	base, ok := p.ByAAL[aal]
	r := Result{AAL: aal, Limits: base}
	for i := len(p.Classes) - 1; i >= 0; i-- {
		c := p.Classes[i]
		if c.AAL == aal && slices.ContainsFunc(f.Passkeys, c.Passkey.met) {
			r.Class, r.Limits, ok = c.Name, base.over(c.Limits), true
			break
		}
	}
	return r, ok
}

// needsPasskeys はクラスがあるか（無ければパスキーを読まない）。
func (p Policy) needsPasskeys() bool { return len(p.Classes) > 0 }

// Resolver は認証の段階を決める。nil なら上限を置かない。
type Resolver struct {
	Policy Policy
	// Crypter はパスキーの方式のデータ（ユーザーのデータ鍵で暗号化）を読むのに使う。
	Crypter *pii.Crypter
}

// Resolve は、ユーザー userID が amr・認証情報 credIDs で結んだ認証の段階を返す。段階が無ければ false。
// 細かい段階があるときだけ、credIDs のうちパスキーの認証情報を読む（無効化したものも、使ったときの事実として読む）。
func (r *Resolver) Resolve(ctx context.Context, tx port.Tx, realmID, userID string, amr, credIDs []string) (Result, bool, error) {
	if r == nil || r.Policy.Empty() {
		return Result{}, false, nil
	}
	f := Facts{AMR: amr}
	if r.Policy.needsPasskeys() && slices.ContainsFunc(credIDs, isCredential) {
		creds, err := tx.Credentials().ListByUser(ctx, realmID, userID, passkey.Name)
		if err != nil {
			return Result{}, false, err
		}
		for _, c := range creds {
			if !slices.Contains(credIDs, c.ID) {
				continue
			}
			_, d, err := passkey.Read(ctx, tx, r.Crypter, c)
			if err != nil {
				return Result{}, false, err
			}
			f.Passkeys = append(f.Passkeys, Passkey{AAGUID: attestation.FormatAAGUID(d.AAGUID), Attested: d.Attested, BackupEligible: d.BackupEligible()})
		}
	}
	res, ok := r.Policy.Pick(f)
	return res, ok, nil
}

func isCredential(s string) bool { return strings.HasPrefix(s, string(id.Credential)+"_") }
