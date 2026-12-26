// Package accesshistory は本人に見せるアクセス履歴を、監査ログから作る（フィーチャー access_history。ADR 0132）。
//
// 履歴の 1 件は「いつ・どのサービスに・どこから（地域・回線）・何で（ブラウザ）」で、次の監査ログのイベントから作る。
//
//   - session.created（制限の無いユーザーのセッション。バックチャネルを除く）：ログイン
//   - oidc.authorized（認可コードの交換）：サービスの利用。場所と端末は同じ系列のログインの行から写す（交換は連携先の
//     サーバーから来るため、要求の接続元は本人のものではない）
//   - oidc.impersonated（運営者のなりすまし）：本人以外の操作。運営者の接続元は本人に見せない
//   - session.anomaly_detected（session_binding の兆候）：普段と違う使われ方
//
// 監査ログを seq の順に後から読む（Projector）ので、ログインや各サービスの経路は何も待たない。読めない・書けないときは
// 次の回に同じ位置から読み直す。履歴は本人に見せるための写しで、正は監査ログにある。
package accesshistory

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/clock"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/feature"
	"github.com/imohiyoko/iam/shared/id"
	"github.com/imohiyoko/iam/shared/pii"
	"github.com/imohiyoko/iam/shared/port"
)

// Feature は本人に見せるアクセス履歴（既定オフ）。地域・回線は GeoIP があるときだけ、端末の ID は device_recognition が
// 動いているときだけ付く。
var Feature = feature.Feature{Name: feature.AccessHistory, DataVersion: 1}

// 履歴の種類。
const (
	// KindLogin はログイン（制限の無いセッションの発行）。
	KindLogin = "login"
	// KindService はサービス（連携先）の利用（認可コードの交換）。
	KindService = "service"
	// KindAnomaly は普段と違う使われ方（session_binding の兆候）。
	KindAnomaly = "anomaly"
)

// Kinds は履歴の種類の一覧。
var Kinds = []string{KindLogin, KindService, KindAnomaly}

// 元にする監査ログのイベント。
const (
	eventSessionCreated = "session.created"
	eventAuthorized     = "oidc.authorized"
	eventImpersonated   = "oidc.impersonated"
	eventAnomaly        = "session.anomaly_detected"
)

// Data は履歴の 1 件の詳細（ユーザーのデータ鍵で暗号化して置く）。
type Data struct {
	// SessionID はその時の公開のセッション ID。
	SessionID string `json:"session_id,omitempty"`
	// DeviceID は端末の公開 ID（/v1/me/devices の id）。
	DeviceID string `json:"device_id,omitempty"`
	// Network は接続元の IP を切り詰めたもの（IPv4 /24・IPv6 /48。監査ログと同じ）。
	Network string `json:"network,omitempty"`
	// Browser は User-Agent のブラウザと OS の大分類（"Chrome on Windows" など）。
	Browser string `json:"browser,omitempty"`
	// Country・Region・ASN・ASNOrg は接続元の場所と回線（GeoIP）。
	Country string `json:"country,omitempty"`
	Region  string `json:"region,omitempty"`
	ASN     uint32 `json:"asn,omitempty"`
	ASNOrg  string `json:"asn_org,omitempty"`
	// Inherited は接続元をその系列のログインの行から写したか（サービスの利用）。
	Inherited bool `json:"inherited,omitempty"`
	// Methods は使った認証手段（amr。ログイン）。
	Methods []string `json:"methods,omitempty"`
	// Signal は兆候の種類（普段と違う使われ方）。
	Signal string `json:"signal,omitempty"`
	// ActorID は本人以外の操作の行為者（運営者の公開 ID）。本人の API には出さない。
	ActorID string `json:"actor_id,omitempty"`
}

// Entry は復号した履歴の 1 件。
type Entry struct {
	ID         string
	Seq        int64
	Kind       string
	SID        string
	ClientID   string
	Proxy      bool
	Unusual    bool
	OccurredAt time.Time
	Data
}

// Config は設定。
type Config struct {
	// Retention は履歴を残す期間。
	Retention time.Duration
	// Interval は監査ログの続きを読みに行く間隔。
	Interval time.Duration
	// Batch は 1 回に読むイベントの数。
	Batch int
}

// 既定の値。
const (
	DefaultRetention = 90 * 24 * time.Hour
	DefaultInterval  = 5 * time.Second
	DefaultBatch     = 500
	// purgeEvery は保持期間の掃除の間隔。
	purgeEvery = time.Hour
	purgeBatch = 1000
	// maxAttempts は 1 件のイベントに固有の失敗で、飛ばすまでに試す回数（回ごとに interval をあける）。
	maxAttempts = 3
	// maxOtherAttempts はそのほかの失敗（Storage・KeyStore の障害、1 人の鍵の取り出しの不具合）で飛ばすまでに試す回数。
	// 既定の interval で約 1 時間。障害が続いても、1 件のために全員の履歴を止め続けない。
	maxOtherAttempts = 720
	// leaseSlot は 1 つのインスタンスが作る時間枠。
	leaseSlot = time.Minute
	// maxCursor はカーソルの長さの上限。
	maxCursor = 256
	// defaultPage は照会の件数を省いたときの数。
	defaultPage = 50
)

func aad(userID string) string { return "authn.access_history." + userID }

// Service は履歴を作り（Projector）、本人に読ませる。
type Service struct {
	Storage port.Storage
	// GeoIP は接続元の地域と回線を引く。nil なら付けない。
	GeoIP   port.GeoIP
	Crypter *pii.Crypter
	Clock   clock.Clock
	Log     *slog.Logger
	Config  Config

	// Cache は複数のインスタンスのうち 1 つだけが作るための印（lease）を置く。nil か共有しない実装なら、どのインスタンスも作る
	// （結果は同じだが、同じ系列のログインより先にサービスの利用を書いて接続元を写せないことがある）。
	Cache port.EphemeralStore
	// ClientIP は監査ログのイベントの接続元の全文を読む（eventlog.ClientSealer.Open）。nil か読めなければ、切り詰めた値で
	// 場所を引く。
	ClientIP func(ctx context.Context, tx port.Tx, e audit.Event) (ip, userAgent string, err error)

	// next は次に読む監査ログの seq（0 ならまだ決めていない）。lastPurge は最後に掃除した時刻。failSeq・failures は同じイベントで
	// 続けて失敗した回数。Run の goroutine だけが触る。
	next      int64
	lastPurge time.Time
	failSeq   int64
	failures  int
	// last は履歴の最後の seq（共有の位置が今も使えるかの判断に使う）。
	last int64
	// until は今の時間枠の終わり（ゼロなら枠なし）。過ぎたら読むのをやめ、位置も書かない。
	until time.Time
	// leased は今の時間枠の印を持っているか。持っていない間に進んだ分は、取り直したときに履歴の最後の位置から読み直す。
	leased    bool
	leaseSlot int64
}

func (s *Service) logger() *slog.Logger {
	if s.Log == nil {
		return slog.Default()
	}
	return s.Log
}

func (s *Service) retention() time.Duration {
	if s.Config.Retention <= 0 {
		return DefaultRetention
	}
	return s.Config.Retention
}

func (s *Service) batch() int {
	if s.Config.Batch <= 0 {
		return DefaultBatch
	}
	return s.Config.Batch
}

// Run は ctx が終わるまで、間隔ごとに監査ログの続きを読んで履歴を作り、保持期間を過ぎたものを消す。
// 失敗はログに残して次の回に読み直す（ログインや各サービスを止めない）。
func (s *Service) Run(ctx context.Context) {
	every := s.Config.Interval
	if every <= 0 {
		every = DefaultInterval
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if _, err := s.Flush(ctx); err != nil && ctx.Err() == nil {
			s.logger().WarnContext(ctx, "access history projection failed", "error", err)
		}
		if err := s.purgeDue(ctx); err != nil && ctx.Err() == nil {
			s.logger().WarnContext(ctx, "access history purge failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Flush は監査ログの今の末尾まで読み、作った履歴の件数を返す。ほかのインスタンスが今の時間枠の印を持っていれば何もしない。
func (s *Service) Flush(ctx context.Context) (int, error) {
	until, ok, err := s.lease(ctx)
	if err != nil || !ok {
		return 0, err
	}
	s.until = until
	if err := s.start(ctx); err != nil {
		return 0, err
	}
	defer s.savePosition(ctx)
	total := 0
	for {
		if s.expired() {
			return total, nil // 時間枠が終わった（次の枠の持ち主が続きを読む）
		}
		n, more, err := s.step(ctx)
		total += n
		if err != nil || !more {
			return total, err
		}
		if ctx.Err() != nil {
			return total, ctx.Err()
		}
	}
}

// lease は今の時間枠（leaseSlot）の印を取る。取れれば枠の終わりの時刻を返す（Cache が無ければゼロの時刻と真）。
// 枠ごとのカウンタが 1 になったインスタンスだけが持つ。前の枠を持っていなかったなら、読む位置を履歴の最後から決め直す。
func (s *Service) lease(ctx context.Context) (time.Time, bool, error) {
	if s.Cache == nil || !s.Cache.Shared() {
		return time.Time{}, true, nil
	}
	now := s.Clock.Now()
	slot := now.UnixNano() / int64(leaseSlot)
	end := time.Unix(0, (slot+1)*int64(leaseSlot))
	if s.leased && s.leaseSlot == slot {
		return end, true, nil
	}
	n, err := s.Cache.Incr(ctx, fmt.Sprintf("access_history:lease:%d", slot), 2*leaseSlot)
	if err != nil {
		return time.Time{}, false, err
	}
	continuous := s.leased && s.leaseSlot == slot-1
	s.leased, s.leaseSlot = n == 1, slot
	if !s.leased {
		return time.Time{}, false, nil
	}
	if !continuous {
		// 間にほかのインスタンスが進めたかもしれない。位置と失敗の回数は start で読み直す。
		s.next, s.failSeq, s.failures = 0, 0, 0
	}
	return end, true, nil
}

// position は読んだ位置。共有の EphemeralStore に置き、時間枠の次の持ち主が引き継ぐ（履歴の行の無いイベントを読み直さず、
// 失敗の回数も数え直さない）。消えていれば、履歴の最後の seq の次から読む。
type position struct {
	Next int64 `json:"next"`
	// Last は書いたときの履歴の最後の seq。今の最後より大きければ、その後に履歴を消した（無効にした、保持期間が過ぎた）ので
	// 位置は使わずに作り直す。
	Last     int64 `json:"last"`
	FailSeq  int64 `json:"fail_seq,omitempty"`
	Failures int   `json:"failures,omitempty"`
}

const (
	positionKey = "access_history:position"
	positionTTL = 24 * time.Hour
)

// expired は今の時間枠が過ぎたか。
func (s *Service) expired() bool { return !s.until.IsZero() && !s.Clock.Now().Before(s.until) }

// savePosition は読んだ位置を書く。枠が過ぎていれば書かない（次の持ち主の進めた位置を、古い位置で上書きしない）。
func (s *Service) savePosition(ctx context.Context) {
	if s.Cache == nil || !s.Cache.Shared() || s.next <= 0 || s.expired() {
		return
	}
	b, _ := json.Marshal(position{Next: s.next, Last: s.last, FailSeq: s.failSeq, Failures: s.failures})
	if err := s.Cache.Set(context.WithoutCancel(ctx), positionKey, b, positionTTL); err != nil {
		s.logger().WarnContext(ctx, "access history: saving the position failed", "error", err)
	}
}

func (s *Service) loadPosition(ctx context.Context, last int64) {
	s.last = last
	if s.Cache == nil || !s.Cache.Shared() {
		return
	}
	b, ok, err := s.Cache.Get(ctx, positionKey)
	if err != nil {
		s.logger().WarnContext(ctx, "access history: loading the position failed", "error", err)
		return
	}
	var p position
	if !ok || json.Unmarshal(b, &p) != nil || p.Next < s.next || p.Last > last {
		return
	}
	s.next, s.failSeq, s.failures = p.Next, p.FailSeq, p.Failures
}

// start は読み始めの位置を決める。履歴の最後の seq の次から読む。履歴が空なら監査ログの先頭（切り詰めた後はその続き）から
// 読み、保持期間より前のイベントは飛ばす。複数のインスタンスが同じイベントを読んでも、同じ seq の行は 1 つしかできない。
func (s *Service) start(ctx context.Context) error {
	if s.next > 0 {
		return nil
	}
	var last int64
	if err := s.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		var err error
		if last, err = tx.AccessHistory().MaxSeq(ctx); err != nil {
			return err
		}
		if last > 0 {
			s.next = last + 1
			return nil
		}
		s.next = 1
		cp, err := tx.Audit().Checkpoint(ctx)
		if cp != nil {
			s.next = cp.Seq + 1
		}
		return err
	}); err != nil {
		s.next = 0
		return err
	}
	s.loadPosition(ctx, last)
	return nil
}

// step は 1 回分（batch）読んで履歴を作る。読んだ数が batch に届けば more を返す。
//
// イベントごとに短いトランザクション（読み取りと書き込み）に分け、GeoIP はトランザクションの外で引く（Storage のロックを長く
// 持たず、ログインを待たせない）。1 件の失敗は次の回に読み直し、同じイベントで maxAttempts 回続けて失敗したら飛ばして先に進む
// （1 人の鍵の不具合などで、全員の履歴を止めない）。Storage の障害は飛ばさずに読み直す。
func (s *Service) step(ctx context.Context) (n int, more bool, err error) {
	var rs []audit.Record
	if err := s.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		var err error
		rs, err = tx.Audit().Scan(ctx, s.next, s.batch())
		return err
	}); err != nil {
		return 0, false, err
	}
	if len(rs) == 0 {
		return 0, false, nil
	}
	cutoff := s.Clock.Now().Add(-s.retention())
	for _, r := range rs {
		if s.expired() {
			return n, false, nil
		}
		ok, err := s.project(ctx, r, cutoff)
		if err != nil {
			// このイベントに固有の失敗（鍵・暗号・壊れた行）は maxAttempts 回、ほかの失敗（Storage・KeyStore の障害など）は
			// maxOtherAttempts 回試してから飛ばす。
			limit := maxOtherAttempts
			if _, own := errors.AsType[*eventError](err); own {
				limit = maxAttempts
			}
			if s.failSeq != r.Seq {
				s.failSeq, s.failures = r.Seq, 0
			}
			s.failures++
			if s.failures < limit || ctx.Err() != nil {
				return n, false, fmt.Errorf("audit seq %d: %w", r.Seq, err)
			}
			s.logger().ErrorContext(ctx, "access history: skipping an audit event after repeated failures", "seq", r.Seq, "error", err)
		}
		if ok {
			n++
		}
		s.next = r.Seq + 1
	}
	return n, len(rs) >= s.batch(), nil
}

func isUnmarshal(err error) bool {
	_, ok := errors.AsType[*json.UnmarshalTypeError](err)
	return ok
}

// eventError はイベント（とその本人）に固有の失敗（鍵・暗号・壊れた行）。続けば飛ばす。ほかの失敗（Storage の障害など）は
// 飛ばさずに読み直す。
type eventError struct{ err error }

func (e *eventError) Error() string { return e.err.Error() }
func (e *eventError) Unwrap() error { return e.err }

// candidate は監査ログのイベントから読み取った、履歴の 1 件の元。
type candidate struct {
	userPublicID string
	kind         string
	sid          string
	clientID     string
	proxy        bool
	unusual      bool
	locate       bool // 要求の接続元から場所を引くか
	inherit      bool // 同じ系列のログインの行から接続元と端末を写すか
	lookupSID    bool // セッション（data.SessionID）から系列の ID を引くか
	data         Data
}

// classify は監査ログのイベントが履歴になるかを判定し、なるなら元を返す。
func classify(e audit.Event) (candidate, bool) {
	if e.Result != audit.ResultSuccess {
		return candidate{}, false
	}
	str := func(k string) string { v, _ := e.Details[k].(string); return v }
	userActor := e.Actor.Type == "user" && e.Actor.ID != ""
	switch e.Type {
	case eventSessionCreated:
		if !userActor || str("restriction") != "" || e.Details["backchannel"] == true {
			return candidate{}, false
		}
		// sid の無い古いイベント（ADR 0132 より前）は、セッションから系列を引く（project）。
		c := candidate{userPublicID: e.Actor.ID, kind: KindLogin, sid: str("sid"), lookupSID: str("sid") == "" && e.SessionID != "", locate: true,
			data: Data{SessionID: e.SessionID, DeviceID: str("device_id"), Network: e.IP, Browser: e.UserAgent}}
		if amr, ok := e.Details["amr"].([]any); ok {
			for _, m := range amr {
				if v, ok := m.(string); ok {
					c.data.Methods = append(c.data.Methods, v)
				}
			}
		}
		return c, true
	case eventAuthorized:
		if !userActor || str("client_id") == "" {
			return candidate{}, false
		}
		return candidate{userPublicID: e.Actor.ID, kind: KindService, sid: e.SessionID, clientID: str("client_id"), inherit: e.SessionID != ""}, true
	case eventImpersonated:
		if str("user_id") == "" || str("client_id") == "" {
			return candidate{}, false
		}
		return candidate{userPublicID: str("user_id"), kind: KindService, clientID: str("client_id"), proxy: true,
			data: Data{ActorID: e.Actor.ID}}, true
	case eventAnomaly:
		user := str("user_id")
		if user == "" && userActor {
			user = e.Actor.ID
		}
		if user == "" {
			return candidate{}, false
		}
		return candidate{userPublicID: user, kind: KindAnomaly, sid: str("sid"), unusual: true, locate: true,
			data: Data{SessionID: e.SessionID, Network: e.IP, Browser: e.UserAgent, Signal: str("signal")}}, true
	}
	return candidate{}, false
}

// project は監査ログの 1 件から履歴を作る。作れば真。本人がもういない（削除済み・統合済み）・鍵が無いものは作らずに飛ばす。
func (s *Service) project(ctx context.Context, r audit.Record, cutoff time.Time) (bool, error) {
	var e audit.Event
	if err := json.Unmarshal(r.Payload, &e); err != nil {
		// 読めないイベントで後ろを止めない（チェーンの検証は監査ログの側で行う）。
		s.logger().WarnContext(ctx, "access history: unreadable audit event", "seq", r.Seq, "error", err)
		return false, nil
	}
	if e.Time.Before(cutoff) {
		return false, nil
	}
	c, ok := classify(e)
	if !ok {
		return false, nil
	}
	// 読み取り：本人、同じ系列のログイン、場所を引くための全文の IP。
	var u port.User
	var fullIP string
	skip := false
	if err := s.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		var err error
		u, err = tx.Users().GetByPublicID(ctx, e.RealmID, c.userPublicID)
		if errors.Is(err, errs.NotFound) || (err == nil && u.Status != port.UserActive) {
			skip = true
			return nil
		}
		if err != nil {
			return err
		}
		if c.lookupSID {
			// セッションが掃除で消えていれば、系列は分からないままにする（セッションの ID を系列と取り違えない）。
			ses, err := tx.Sessions().Get(ctx, e.RealmID, e.SessionID)
			if err != nil && !errors.Is(err, errs.NotFound) {
				return err
			}
			if err == nil && ses.PrincipalID == u.ID {
				c.sid = ses.SID
			}
		}
		if c.inherit {
			if err := s.inherit(ctx, tx, e.RealmID, u.ID, r.Seq, &c); err != nil {
				return err
			}
		}
		if c.locate && s.ClientIP != nil && e.Client != "" {
			// 全文は監査ログの保持の鍵が残っている間だけ読める。読めなければ切り詰めた値で引く。
			if ip, _, err := s.ClientIP(ctx, tx, e); err == nil {
				fullIP = ip
			}
		}
		return nil
	}); err != nil || skip {
		return false, err
	}
	if c.locate {
		s.locate(ctx, &c.data, fullIP)
	}
	b, err := json.Marshal(c.data)
	if err != nil {
		return false, err
	}
	// 書き込み。読み取りの後に統合・削除されていれば作らない（統合で消した履歴を作り直さない）。
	err = s.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		cur, err := tx.Users().Get(ctx, e.RealmID, u.ID)
		if errors.Is(err, errs.NotFound) || (err == nil && cur.Status != port.UserActive) {
			skip = true
			return nil
		}
		if err != nil {
			return err
		}
		ct, err := s.Crypter.Encrypt(ctx, tx.DataKeys(), u.ID, b, aad(u.ID))
		if errors.Is(err, pii.ErrShredded) {
			skip = true
			return nil
		}
		if errors.Is(err, pii.ErrDecrypt) {
			// 本人のデータ鍵を取り出せない（壊れている）。KeyStore・Storage の障害は飛ばさずに読み直す。
			return &eventError{err}
		}
		if err != nil {
			return err
		}
		return tx.AccessHistory().Add(ctx, port.AccessHistoryEntry{ID: id.NewExternal(id.AccessEntry), RealmID: e.RealmID, UserID: u.ID,
			Seq: r.Seq, Kind: c.kind, SID: c.sid, ClientID: c.clientID, Proxy: c.proxy, Unusual: c.unusual, Data: ct, OccurredAt: e.Time})
	})
	if err == nil && !skip {
		s.last = max(s.last, r.Seq)
	}
	return err == nil && !skip, err
}

// inherit は同じ系列の、このイベントより前のログインの行から、接続元（地域・回線・ブラウザ）と端末を写す。行が無ければ（フィーチャーを有効にする前の
// ログインなど）何もしない。
func (s *Service) inherit(ctx context.Context, tx port.Tx, realmID, userID string, seq int64, c *candidate) error {
	// このイベントより前のログインだけを見る（同じ系列の後の再ログインの接続元を写さない）。
	row, err := tx.AccessHistory().LastBySID(ctx, realmID, userID, c.sid, KindLogin, seq)
	if errors.Is(err, errs.NotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	d, err := s.open(ctx, tx, row)
	if errors.Is(err, pii.ErrShredded) || errors.Is(err, pii.ErrDecrypt) {
		return nil
	}
	if _, bad := errors.AsType[*json.SyntaxError](err); bad || isUnmarshal(err) {
		return &eventError{err}
	}
	if err != nil {
		return err
	}
	c.data.SessionID, c.data.DeviceID, c.data.Network, c.data.Browser = d.SessionID, d.DeviceID, d.Network, d.Browser
	c.data.Country, c.data.Region, c.data.ASN, c.data.ASNOrg, c.data.Inherited = d.Country, d.Region, d.ASN, d.ASNOrg, true
	return nil
}

// locate は接続元から地域と回線を引く。全文の IP（fullIP）があればそれで、無ければ切り詰めた範囲の先頭のアドレスで引く
// （GeoIP の表が /24 より細かいと、範囲の先頭の行に当たる）。引けなければ（GeoIP が無い・障害）付けずに続ける。
// 残すのは引いた結果と切り詰めた値だけで、全文の IP は残さない。
func (s *Service) locate(ctx context.Context, d *Data, fullIP string) {
	if s.GeoIP == nil || d.Network == "" {
		return
	}
	ip := fullIP
	if ip == "" {
		p, err := netip.ParsePrefix(d.Network)
		if err != nil {
			return
		}
		ip = p.Addr().String()
	}
	loc, ok, err := s.GeoIP.Lookup(ctx, ip)
	if err != nil {
		s.logger().WarnContext(ctx, "access history: geoip lookup failed", "error", err)
		return
	}
	if ok {
		d.Country, d.Region, d.ASN, d.ASNOrg = loc.Country, loc.Region, loc.ASN, loc.ASNOrg
	}
}

func (s *Service) open(ctx context.Context, tx port.Tx, row port.AccessHistoryEntry) (Data, error) {
	pt, err := s.Crypter.Decrypt(ctx, tx.DataKeys(), row.UserID, row.Data, aad(row.UserID))
	if err != nil {
		return Data{}, err
	}
	var d Data
	if err := json.Unmarshal(pt, &d); err != nil {
		return Data{}, err
	}
	return d, nil
}

// purgeDue は前の掃除から purgeEvery 経っていれば、保持期間を過ぎた履歴を消す。
func (s *Service) purgeDue(ctx context.Context) error {
	now := s.Clock.Now()
	if !s.lastPurge.IsZero() && now.Sub(s.lastPurge) < purgeEvery {
		return nil
	}
	_, err := s.Purge(ctx)
	if err == nil {
		s.lastPurge = now
	}
	return err
}

// Purge は保持期間を過ぎた履歴を消し、消した件数を返す。
func (s *Service) Purge(ctx context.Context) (int, error) {
	before := s.Clock.Now().Add(-s.retention())
	total := 0
	for {
		var n int
		err := s.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
			var err error
			n, err = tx.AccessHistory().PurgeBefore(ctx, before, purgeBatch)
			return err
		})
		total += n
		if err != nil || n < purgeBatch {
			return total, err
		}
	}
}

// Query は本人の履歴の照会。
type Query struct {
	// After は前の照会が返したカーソル（空なら新しいものから）。
	After       string
	Since       time.Time
	Until       time.Time
	Kind        string
	ClientID    string
	ProxyOnly   bool
	UnusualOnly bool
	Limit       int
}

// ErrInvalidCursor はカーソルが読めないこと（ほかの人のカーソル、壊れた値）。
var ErrInvalidCursor = errors.New("accesshistory: invalid cursor")

func cursorAAD(userID string) string { return "authn.access_history.cursor." + userID }

// カーソルは位置（監査ログの seq）を本人のデータ鍵で暗号化したもの。seq は全 realm の通し番号なので、そのまま見せると
// 全体の監査ログの量が分かってしまう。
func (s *Service) encodeCursor(ctx context.Context, tx port.Tx, userID string, seq int64) (string, error) {
	ct, err := s.Crypter.Encrypt(ctx, tx.DataKeys(), userID, []byte(strconv.FormatInt(seq, 10)), cursorAAD(userID))
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(ct), nil
}

func (s *Service) decodeCursor(ctx context.Context, tx port.Tx, userID, c string) (int64, error) {
	ct, err := base64.RawURLEncoding.DecodeString(c)
	if err != nil || len(c) > maxCursor {
		return 0, ErrInvalidCursor
	}
	pt, err := s.Crypter.Decrypt(ctx, tx.DataKeys(), userID, ct, cursorAAD(userID))
	if errors.Is(err, pii.ErrDecrypt) || errors.Is(err, pii.ErrShredded) {
		return 0, ErrInvalidCursor
	}
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseInt(string(pt), 10, 64)
	if err != nil || n <= 0 {
		return 0, ErrInvalidCursor
	}
	return n, nil
}

// List は本人の履歴を新しい順に返す。復号できない行（鍵が無いなど）は飛ばす。続きがあれば next にカーソルを返す。
// カーソルが読めなければ ErrInvalidCursor。
func (s *Service) List(ctx context.Context, tx port.Tx, realmID, userID string, q Query) (out []Entry, next string, err error) {
	limit := q.Limit
	if limit <= 0 {
		limit = defaultPage
	}
	var before int64
	if q.After != "" {
		if before, err = s.decodeCursor(ctx, tx, userID, q.After); err != nil {
			return nil, "", err
		}
	}
	rows, err := tx.AccessHistory().List(ctx, port.AccessHistoryQuery{RealmID: realmID, UserID: userID, BeforeSeq: before,
		Since: q.Since, Until: q.Until, Kind: q.Kind, ClientID: q.ClientID, ProxyOnly: q.ProxyOnly, UnusualOnly: q.UnusualOnly, Limit: limit + 1})
	if err != nil {
		return nil, "", err
	}
	if len(rows) > limit {
		rows = rows[:limit]
		if next, err = s.encodeCursor(ctx, tx, userID, rows[limit-1].Seq); err != nil {
			return nil, "", err
		}
	}
	out = make([]Entry, 0, len(rows))
	for _, r := range rows {
		d, err := s.open(ctx, tx, r)
		if err != nil {
			s.logger().WarnContext(ctx, "access history: unreadable entry", "id", r.ID, "error", err)
			continue
		}
		out = append(out, Entry{ID: r.ID, Seq: r.Seq, Kind: r.Kind, SID: r.SID, ClientID: r.ClientID, Proxy: r.Proxy, Unusual: r.Unusual,
			OccurredAt: r.OccurredAt, Data: d})
	}
	return out, next, nil
}

// ValidKind は履歴の種類として知っているか。
func ValidKind(k string) bool { return slices.Contains(Kinds, k) }
