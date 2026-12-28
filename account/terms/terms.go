// Package terms は規約・プライバシーポリシーなどの版と、本人の同意の記録を扱う（フィーチャー terms。ADR 0158）。
//
// 文面は持たない。運営者は文書の名前・版・題名・置き場所（URL）・効き始める時刻と、任意で文面の SHA-256 を登録する。
// 登録した版は変えられず、取り下げだけができる。だれが・どの版に・いつ同意したかが後から変わらないようにするため。
//
// 文書ごとの「今の版」は、取り下げておらず、効き始める時刻が過ぎたもののうち、いちばん新しいものである。本人は今の版にだけ
// 新しく同意できる。同意していない人のログインは止めない。
package terms

import (
	"context"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/clock"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/eventlog"
	"github.com/imohiyoko/iam/shared/feature"
	"github.com/imohiyoko/iam/shared/id"
	"github.com/imohiyoko/iam/shared/port"
)

// Feature は規約の版と同意の記録（既定オフ）。
var Feature = feature.Feature{Name: feature.Terms, DataVersion: 1}

// 監査ログのイベント。
const (
	EventVersionCreated = "terms.version_created"
	EventVersionRetired = "terms.version_retired"
	EventAccepted       = "terms.accepted"
)

const (
	maxVersion = 64
	maxTitle   = 200
	maxURL     = 2048
)

var (
	// ErrInvalid は版の内容が正しくないこと。
	ErrInvalid = errs.WithCode(errs.KindInvalid, "invalid_terms", "invalid terms version")
	// ErrExists は同じ文書に同じ名前の版があること。
	ErrExists = errs.WithCode(errs.KindConflict, "terms_version_exists", "the version already exists")
	// ErrNotCurrent は今の版ではないものに同意しようとしたこと（読み直して、今の版を見せる）。
	ErrNotCurrent = errs.WithCode(errs.KindConflict, "terms_not_current", "the version is not current")
)

var (
	documentRE = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
	sha256RE   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Service は版の登録・取り下げと、同意の記録。
type Service struct{ Clock clock.Clock }

// Input は登録する版の内容。
type Input struct {
	Document, Version, Title, URL, SHA256 string
	// EffectiveAt がゼロなら今。過去でもよい（IAM を入れる前から効いている規約を登録するため）。
	EffectiveAt time.Time
}

func validText(s string, limit int) bool {
	return s != "" && utf8.ValidString(s) && utf8.RuneCountInString(s) <= limit && !strings.ContainsFunc(s, unicode.IsControl)
}

func (in Input) normalize() (Input, error) {
	in.Version, in.Title, in.SHA256 = strings.TrimSpace(in.Version), strings.TrimSpace(in.Title), strings.ToLower(in.SHA256)
	if !documentRE.MatchString(in.Document) || !validText(in.Version, maxVersion) || !validText(in.Title, maxTitle) ||
		(in.SHA256 != "" && !sha256RE.MatchString(in.SHA256)) {
		return in, ErrInvalid
	}
	// 本人の画面がリンクにするので https に限る（javascript: などを入れさせない）。
	u, err := url.Parse(in.URL)
	if err != nil || len(in.URL) > maxURL || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return in, ErrInvalid
	}
	return in, nil
}

// Create は版を登録する。
func (s *Service) Create(ctx context.Context, tx port.Tx, realmID string, in Input, actor audit.Actor, requestID string) (port.TermsVersion, error) {
	in, err := in.normalize()
	if err != nil {
		return port.TermsVersion{}, err
	}
	now := s.Clock.Now()
	if in.EffectiveAt.IsZero() {
		in.EffectiveAt = now
	}
	vs, err := tx.Terms().ListVersions(ctx, realmID)
	if err != nil {
		return port.TermsVersion{}, err
	}
	for _, v := range vs {
		if v.Document == in.Document && v.Version == in.Version {
			return port.TermsVersion{}, ErrExists
		}
	}
	v := port.TermsVersion{ID: id.New(id.TermsVersion), PublicID: id.NewExternal(id.TermsVersion), RealmID: realmID, Document: in.Document,
		Version: in.Version, Title: in.Title, URL: in.URL, SHA256: in.SHA256, EffectiveAt: in.EffectiveAt.UTC(), CreatedBy: actor.ID, CreatedAt: now}
	if err := tx.Terms().CreateVersion(ctx, v); err != nil {
		return port.TermsVersion{}, err
	}
	d := details(v)
	d["title"], d["url"], d["effective_at"] = v.Title, v.URL, v.EffectiveAt.Format(time.RFC3339Nano)
	return v, s.record(ctx, tx, realmID, EventVersionCreated, actor, requestID, d)
}

// Retire は版を取り下げる（誤って登録した、文書をやめた）。前の版があれば、それが今の版に戻る。同意の記録は残る。
func (s *Service) Retire(ctx context.Context, tx port.Tx, realmID, publicID string, actor audit.Actor, requestID string) (port.TermsVersion, error) {
	v, err := tx.Terms().GetVersion(ctx, realmID, publicID)
	if err != nil || v.RetiredAt != nil {
		return v, err
	}
	now := s.Clock.Now()
	if err := tx.Terms().RetireVersion(ctx, realmID, v.ID, now); err != nil {
		return port.TermsVersion{}, err
	}
	v.RetiredAt = &now
	return v, s.record(ctx, tx, realmID, EventVersionRetired, actor, requestID, details(v))
}

// Current は文書ごとの今の版を、文書の名前の順に返す。vs は ListVersions の順（文書ごとに新しい順）。
func Current(vs []port.TermsVersion, now time.Time) []port.TermsVersion {
	var out []port.TermsVersion
	for _, v := range vs {
		if v.RetiredAt != nil || v.EffectiveAt.After(now) || (len(out) > 0 && out[len(out)-1].Document == v.Document) {
			continue
		}
		out = append(out, v)
	}
	return out
}

// Accepted は同意した版と、その時刻。
type Accepted struct {
	port.TermsVersion
	AcceptedAt time.Time
}

// Status はユーザーの同意の状態。
type Status struct {
	// Current は今の版。AcceptedAt がゼロならまだ同意していない。
	Current []Accepted
	// History はこれまでの同意（古い版と、取り下げた版を含む）。同意した順。
	History []Accepted
}

// StatusOf はユーザーの同意の状態を返す。
func (s *Service) StatusOf(ctx context.Context, tx port.Tx, realmID, userID string) (Status, error) {
	vs, err := tx.Terms().ListVersions(ctx, realmID)
	if err != nil {
		return Status{}, err
	}
	as, err := tx.Terms().ListAcceptances(ctx, realmID, userID)
	if err != nil {
		return Status{}, err
	}
	byID := make(map[string]port.TermsVersion, len(vs))
	for _, v := range vs {
		byID[v.ID] = v
	}
	var st Status
	at := make(map[string]time.Time, len(as))
	for _, a := range as {
		at[a.VersionID] = a.AcceptedAt
		st.History = append(st.History, Accepted{TermsVersion: byID[a.VersionID], AcceptedAt: a.AcceptedAt})
	}
	for _, v := range Current(vs, s.Clock.Now()) {
		st.Current = append(st.Current, Accepted{TermsVersion: v, AcceptedAt: at[v.ID]})
	}
	return st, nil
}

// Accept は本人が版 publicID に同意したことを記録する。既に同意していれば、前の記録をそのまま返す（監査ログにも残さない）。
// 今の版でなければ ErrNotCurrent。
func (s *Service) Accept(ctx context.Context, tx port.Tx, realmID, userID, publicID string, actor audit.Actor, requestID string) (Accepted, error) {
	st, err := s.StatusOf(ctx, tx, realmID, userID)
	if err != nil {
		return Accepted{}, err
	}
	for _, a := range st.History {
		if a.PublicID == publicID {
			return a, nil
		}
	}
	for _, c := range st.Current {
		if c.PublicID != publicID {
			continue
		}
		c.AcceptedAt = s.Clock.Now()
		if _, err := tx.Terms().Accept(ctx, port.TermsAcceptance{RealmID: realmID, UserID: userID, VersionID: c.ID, AcceptedAt: c.AcceptedAt}); err != nil {
			return Accepted{}, err
		}
		return c, s.record(ctx, tx, realmID, EventAccepted, actor, requestID, details(c.TermsVersion))
	}
	if _, err := tx.Terms().GetVersion(ctx, realmID, publicID); err != nil {
		return Accepted{}, err
	}
	return Accepted{}, ErrNotCurrent
}

// details は監査ログに残す版の内容。文面のハッシュも残し、記録だけで何に同意したかを示せるようにする。
func details(v port.TermsVersion) map[string]any {
	d := map[string]any{"terms_version_id": v.PublicID, "document": v.Document, "version": v.Version}
	if v.SHA256 != "" {
		d["sha256"] = v.SHA256
	}
	return d
}

func (s *Service) record(ctx context.Context, tx port.Tx, realmID, typ string, actor audit.Actor, requestID string, d map[string]any) error {
	_, err := eventlog.Record(ctx, tx, s.Clock, audit.Event{Type: typ, Result: audit.ResultSuccess, RealmID: realmID, Actor: actor,
		RequestID: requestID, Details: d})
	return err
}
