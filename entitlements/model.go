// Package entitlements は課金のプランと利用権、シートの割り当てを持ち、「この Org でこの機能を使えるか、この人にシートが
// あるか」を判定する（ADR 0131）。
//
// IAM の認可（authz）とは別のモジュールで、authn・account・authz を import しない（internal/archtest）。IAM から受け取る
// のは Org・ユーザーの ID と Org の種類だけで、ロールは知らない。判定に使う記録は利用権（Entitlement）とシートの割り当て
// （SeatAssignment）の 2 つだけで、場面ごとの分岐は持たない。
package entitlements

import (
	"regexp"
	"slices"
	"time"
)

// OrgKind は Org の種類。IAM の orgs.kind の写し（ADR 0013）。
type OrgKind string

const (
	OrgPersonal OrgKind = "personal"
	OrgShared   OrgKind = "shared"
)

// SeatMode はプランのシートの方式。
type SeatMode string

const (
	// SeatsAllMembers は Org の使えるメンバー全員が使える（シート制でない）。メンバーかどうかは IAM が確かめる。
	SeatsAllMembers SeatMode = "all_members"
	// SeatsAssigned は割り当てた人だけが使える。割り当てはシート数まで。
	SeatsAssigned SeatMode = "assigned"
)

// MachineAccess はプランをサービスアカウントにどう開くか（ADR 0147）。
type MachineAccess string

const (
	// MachineNone はサービスアカウントは使えない（既定）。
	MachineNone MachineAccess = "none"
	// MachineAll は Org に属するサービスアカウントはすべて使える。
	MachineAll MachineAccess = "all"
	// MachineAssigned は枠を割り当てたサービスアカウントだけが使える。枠は無料枠と買い足した数（MachineSeats）まで。
	MachineAssigned MachineAccess = "assigned"
)

// HolderType はシートの持ち主の種類（ADR 0147）。人のシートとサービスアカウントの枠を同じ記録で持ち、種類ごとに数える。
type HolderType string

const (
	HolderUser           HolderType = "user"
	HolderServiceAccount HolderType = "service_account"
)

// Source は利用権の出どころ。判定には使わない（記録と表示のため）。
type Source string

const (
	SourceSubscription Source = "subscription"
	SourceBenefit      Source = "benefit"
	SourceTrial        Source = "trial"
	SourceManual       Source = "manual"
)

// Status は利用権の状態。
type Status string

const (
	StatusActive Status = "active"
	// StatusSuspended は一時停止。機能は止めるが、利用権・シートの割り当て・データは残し、active に戻せば元どおりになる。
	StatusSuspended Status = "suspended"
	// StatusEnded は終了。戻さない（契約し直すときは新しい利用権を作る）。
	StatusEnded Status = "ended"
)

// 停止の理由。
const SuspendUnpaid = "unpaid"

// シートの割り当ての終了の理由。
const (
	SeatReleasedByAdmin     = "released"
	SeatReleasedMembership  = "membership_ended"
	SeatReleasedEntitlement = "entitlement_ended"
	SeatReleasedMerged      = "merged" // アカウント統合で統合先のユーザーに移した
	// SeatReleasedServiceAccount はサービスアカウントが削除・停止されたか、Org から外れた（ADR 0147）。
	SeatReleasedServiceAccount = "service_account_ended"
)

// Plan はプランの定義。連携先（サービス）が登録する。
type Plan struct {
	ID      string
	RealmID string
	// Service は連携先の識別子。権限のカタログの接頭辞（ADR 0121）と同じ形で、Features と Limits はすべてこの接頭辞の下。
	Service  string
	Name     string
	Features []string
	// Limits は数の上限（`docs.projects` → 10）。今の数と比べる判定は連携先が行う。
	Limits   map[string]int64
	OrgKinds []OrgKind
	SeatMode SeatMode
	// MachineAccess はサービスアカウントへの開き方（ADR 0147）。空は MachineNone として扱う。
	MachineAccess MachineAccess
	// MachineFeatures はサービスアカウントが使える機能（Features の一部）。MachineNone なら空。
	MachineFeatures []string
	// MachineIncluded は無料の枠の数の上書き（MachineAssigned のとき）。nil なら連携先の設定（Settings.MachineIncludedFor）。
	MachineIncluded *int
}

// Machine は p のサービスアカウントへの開き方を返す（空は MachineNone）。
func (p Plan) Machine() MachineAccess {
	if p.MachineAccess == "" {
		return MachineNone
	}
	return p.MachineAccess
}

// MachineHas は p がサービスアカウントに機能 f を開いているかを返す。
func (p Plan) MachineHas(f string) bool {
	return p.Machine() != MachineNone && slices.Contains(p.MachineFeatures, f)
}

// Has は p が機能 f を含むかを返す。
func (p Plan) Has(f string) bool { return slices.Contains(p.Features, f) }

// Allows は p を種類 k の Org に付けてよいかを返す。
func (p Plan) Allows(k OrgKind) bool { return slices.Contains(p.OrgKinds, k) }

// Entitlement は利用権。対象の Org でプランを使える期間と状態を表す。
type Entitlement struct {
	ID      string
	RealmID string
	OrgID   string
	PlanID  string
	// Seats はシート数。プランが assigned のときだけ使う（all_members なら 0）。
	Seats int
	// MachineSeats は買い足したサービスアカウントの枠の数。プランが MachineAssigned のときだけ使う（それ以外は 0）。
	// 使える枠は無料枠（Service.MachineIncluded）とこの数の和（ADR 0147）。
	MachineSeats int
	Source       Source
	SourceRef    string
	// PayerOrgID は負担する Org。福利厚生では個人 Org の利用権を別の Org が負担する。
	PayerOrgID    string
	StartsAt      time.Time
	EndsAt        *time.Time // nil は無期限
	Status        Status
	SuspendReason string
	// SuspendedAt は今の一時停止の始まり（未払いの日数を数える）。一時停止中でなければ nil。
	SuspendedAt *time.Time
	CreatedAt   time.Time
}

// InEffect は時刻 t に e が期間の中で、終了していないかを返す（一時停止中も true）。
func (e Entitlement) InEffect(t time.Time) bool {
	if e.Status == StatusEnded || t.Before(e.StartsAt) {
		return false
	}
	return e.EndsAt == nil || t.Before(*e.EndsAt)
}

// SeatAssignment はシートの割り当て。
type SeatAssignment struct {
	ID            string
	RealmID       string
	EntitlementID string
	// HolderType は持ち主の種類。空は HolderUser として扱う。
	HolderType HolderType
	// UserID は持ち主の外部 ID（HolderType が service_account ならサービスアカウントの sva_ の ID）。
	UserID    string
	StartsAt  time.Time
	EndsAt    *time.Time // nil は外すまで
	EndReason string
}

// Active は時刻 t に a が有効かを返す。
func (a SeatAssignment) Active(t time.Time) bool {
	return !t.Before(a.StartsAt) && (a.EndsAt == nil || t.Before(*a.EndsAt))
}

// Holder は a の持ち主の種類を返す（空は HolderUser）。
func (a SeatAssignment) Holder() HolderType {
	if a.HolderType == "" {
		return HolderUser
	}
	return a.HolderType
}

// NoticeKind は監査ログに残す知らせの種類。
type NoticeKind string

const (
	NoticeEntitlementEnded NoticeKind = "entitlement_ended" // 期限で利用権を終えた（Reason は unpaid か expired）
	NoticeSeatReleased     NoticeKind = "seat_released"     // 所属の見直しでシートを空けた（Reason はシートの終了の理由）
)

// Notice は IAM の監査ログに送る前の知らせ（送信待ち）。entitlements が自分で行った変更と同じトランザクションで残し、
// IAM の監査ログに書けたら消す。監査ログは別の Storage なので、書いた後で消す前に止まれば、もう一度送る（少なくとも 1 回）。
type Notice struct {
	ID      string
	RealmID string
	Kind    NoticeKind
	// RefID は知らせの対象（利用権かシートの割り当ての ID）。
	RefID     string
	Reason    string
	CreatedAt time.Time
}

// BenefitRule は福利厚生の規則。共有 Org（負担する Org）のメンバーごとに、その人の個人 Org へプランの利用権を作る
// （source benefit、参照は規則の ID）。所属が終われば、その時刻に Grace を足した時刻で利用権を終える（ADR 0131）。
type BenefitRule struct {
	ID      string
	RealmID string
	// OrgID は負担する共有 Org（IAM の外部 ID）。
	OrgID  string
	PlanID string
	// Grace は所属の終わりから利用権の終わりまでの猶予（既定 0）。
	Grace     time.Duration
	CreatedAt time.Time
	// EndedAt は規則を終えた時刻。終えた規則の利用権は終えてある。
	EndedAt *time.Time
}

// Org は IAM の Org の写し。IAM のイベントで受け取る（ADR 0131）。
type Org struct {
	ID      string
	RealmID string
	Kind    OrgKind
}

var (
	serviceRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	nameRE    = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`) // 権限のカタログのリソースと同じ形（ADR 0121）
)

// ValidService は連携先の識別子の形かを返す（権限のカタログの接頭辞と同じ形）。
func ValidService(s string) bool { return serviceRE.MatchString(s) }

// ServiceOf は機能・上限の名前（`<連携先>.<名前>`。名前にも `.` を使える：`docs.doc.export`）の連携先を返す。形が違えば false。
func ServiceOf(name string) (string, bool) {
	for i := 0; i < len(name); i++ {
		if name[i] == '.' {
			svc, rest := name[:i], name[i+1:]
			return svc, ValidService(svc) && nameRE.MatchString(rest)
		}
	}
	return "", false
}
