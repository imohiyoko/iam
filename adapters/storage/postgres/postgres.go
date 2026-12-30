// Package postgres は PostgreSQL の Storage アダプタ（pgx の database/sql ドライバを使う。design.md 2.4、ADR 0067）。
//
// 複数のインスタンスから同じ DB を使える。Storage ポートの約束（書き込みを含むトランザクションは直列化される。ADR 0042）は、
// Tx の始めにトランザクション単位の advisory lock を取って満たす。読むだけの View はロックを取らない（ADR 0166）。SQL と Repository の実装は SQLite の
// アダプタから cmd/pgport で作る（スキーマと時刻の表し方も SQLite と同じ）。マイグレーションは goose で管理する。
package postgres

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib" // database/sql のドライバ "pgx"
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"

	"github.com/imohiyoko/iam/adapters/storage/postgres/db"
	"github.com/imohiyoko/iam/adapters/storage/postgres/internal/pgtx"
	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/plugin"
	"github.com/imohiyoko/iam/shared/port"
)

//go:embed migrations/*.sql
var migrations embed.FS

func init() {
	plugin.RegisterStorage("postgres", func(ctx context.Context, cfg plugin.Config) (port.Storage, error) {
		if err := cfg.CheckOptions("dsn", "auto_migrate", "max_open_conns"); err != nil {
			return nil, err
		}
		dsn := cfg.Option("dsn", "")
		if dsn == "" {
			return nil, errors.New("storage postgres: dsn is required")
		}
		maxOpen, err := strconv.Atoi(cfg.Option("max_open_conns", defaultMaxOpenConns))
		if err != nil || maxOpen < 0 {
			return nil, fmt.Errorf("storage postgres: max_open_conns must be a non-negative integer: %q", cfg.Option("max_open_conns", ""))
		}
		return Open(ctx, dsn, Options{AutoMigrate: cfg.Option("auto_migrate", "true") == "true", MaxOpenConns: maxOpen})
	})
}

// timeFormat は固定長の RFC 3339（UTC、ナノ秒）。文字列の順（COLLATE "C"）が時刻の順になる。SQLite と同じ。
const timeFormat = "2006-01-02T15:04:05.000000000Z"

func formatTime(t time.Time) string { return t.UTC().Format(timeFormat) }

func parseTime(s string) (time.Time, error) { return time.Parse(timeFormat, s) }

// txLockKey はトランザクションを直列化する advisory lock の鍵（"iam" の ASCII）。
const txLockKey = 0x69616d

// Options は Open の追加の設定。
type Options struct {
	// AutoMigrate は起動時に未適用のマイグレーションを適用するか。false なら未適用があると Open が失敗する。
	AutoMigrate bool
	// MaxOpenConns は開いておく接続の上限（0 なら上限なし）。インスタンスを増やしても PostgreSQL の
	// max_connections に達しないよう、設定ファイルからは既定で defaultMaxOpenConns に抑える。Tx は advisory lock で1つずつ
	// 進むので同時に使う接続は2つまでで（pgtx）、残りは View が使う。
	MaxOpenConns int
}

// defaultMaxOpenConns は設定ファイルで max_open_conns を省いたときの接続の上限。
const defaultMaxOpenConns = "10"

// Storage は PostgreSQL の Storage。
type Storage struct {
	db *sql.DB
	tx *pgtx.DB
}

var _ port.Storage = (*Storage)(nil)

// Open は dsn（postgres://... か key=value の形）の DB を開く。
func Open(ctx context.Context, dsn string, opt Options) (*Storage, error) {
	d, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, err
	}
	d.SetMaxOpenConns(opt.MaxOpenConns)
	if opt.MaxOpenConns > 0 {
		d.SetMaxIdleConns(opt.MaxOpenConns)
	}
	d.SetConnMaxIdleTime(5 * time.Minute)
	s := &Storage{db: d, tx: pgtx.New(d, opt.MaxOpenConns, txLockKey, mapErr)}
	if err := d.PingContext(ctx); err != nil {
		_ = d.Close()
		return nil, err
	}
	if err := s.migrate(ctx, opt.AutoMigrate); err != nil {
		_ = d.Close()
		return nil, err
	}
	return s, nil
}

// DB は内部の *sql.DB を返す（テストと CLI 用）。
func (s *Storage) DB() *sql.DB { return s.db }

func (s *Storage) migrate(ctx context.Context, apply bool) error {
	p, err := Migrations(s.db)
	if err != nil {
		return err
	}
	if apply {
		_, err := p.Up(ctx)
		return err
	}
	pending, err := p.HasPending(ctx)
	if err != nil {
		return err
	}
	if pending {
		return errors.New("storage postgres: pending migrations; run `iam migrate`")
	}
	return nil
}

// Migrations は goose のプロバイダを返す（`iam migrate` 用）。複数のインスタンスが同時に起動しても、
// goose のセッションロックで1つずつ適用する。
func Migrations(d *sql.DB) (*goose.Provider, error) {
	locker, err := lock.NewPostgresSessionLocker()
	if err != nil {
		return nil, err
	}
	return goose.NewProvider(goose.DialectPostgres, d, mustSub(migrations, "migrations"), goose.WithSessionLocker(locker))
}

// Tx は fn を1つのトランザクションで実行する。始めに advisory lock を取り、ほかの Tx と直列にする（ADR 0042、0067）。
func (s *Storage) Tx(ctx context.Context, fn func(context.Context, port.Tx) error) error {
	return s.tx.Tx(ctx, func(ctx context.Context, c *pgtx.Conn) error { return fn(ctx, newTx(c)) })
}

// View は fn を読むだけのトランザクションで実行する。ロックを取らず、1つの時点の内容を読む（ADR 0166）。
func (s *Storage) View(ctx context.Context, fn func(context.Context, port.Tx) error) error {
	return s.tx.View(ctx, func(ctx context.Context, c *pgtx.Conn) error { return fn(ctx, newTx(c)) })
}

func (s *Storage) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

func (s *Storage) Now(ctx context.Context) (time.Time, error) {
	var v time.Time
	if err := s.db.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&v); err != nil {
		return time.Time{}, err
	}
	return v.UTC(), nil
}

func (s *Storage) Close() error { return s.db.Close() }

// mapErr は PostgreSQL のエラーを errs の分類に変える。
func mapErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return errs.Wrap(errs.KindNotFound, err, "not found")
	}
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		switch pe.Code {
		case "23505": // unique_violation
			return errs.Wrap(errs.KindConflict, err, "unique constraint")
		case "40001", "40P01", "55P03", "57P03", "53300": // 直列化の失敗・デッドロック・ロック待ち・起動中・接続数
			return errs.Wrap(errs.KindUnavailable, err, "database busy")
		}
	}
	return err
}

type tx struct {
	q *db.Queries
	c *pgtx.Conn

	// 同じトランザクションの中で繰り返し読むものを覚えて、ロックを持つ間の往復を減らす（ADR 0166）。Tx はほかの書き込みと
	// 直列で、View は1つの時点を読むので、自分が書くまで変わらない。
	dataKeyMemo, auditKeyMemo keyMemo
	last                      lastMemo
}

// keyMemo は読んだ鍵（持ち主 → 鍵）。無かったことは覚えない。
type keyMemo map[string]port.DataKey

// lastMemo は監査ログの最後のレコード。
type lastMemo struct {
	known bool
	rec   *audit.Record // 空なら nil
}

func newTx(c *pgtx.Conn) *tx {
	return &tx{q: db.New(c), c: c, dataKeyMemo: keyMemo{}, auditKeyMemo: keyMemo{}}
}

func (t *tx) Realms() port.RealmRepo       { return realms{t.q} }
func (t *tx) Features() port.FeatureLedger { return features{t.q} }
func (t *tx) DataKeys() port.DataKeyRepo   { return dataKeys{t.q, t.dataKeyMemo} }
func (t *tx) AuditKeys() port.DataKeyRepo  { return auditKeys{t.q, t.auditKeyMemo} }
func (t *tx) Audit() port.AuditRepo        { return auditRepo{t.q, t.c, &t.last} }
func (t *tx) Outbox() port.OutboxRepo      { return outbox{t.q, t.c} }
func (t *tx) EventSubscriptions() port.EventSubscriptionRepo {
	return eventSubs{t.q}
}

func (t *tx) Users() port.UserRepo                                 { return users{t.q} }
func (t *tx) Emails() port.EmailRepo                               { return emails{t.q} }
func (t *tx) Identities() port.IdentityRepo                        { return identities{t.q} }
func (t *tx) DirectoryGroups() port.DirectoryGroupRepo             { return dirGroups{t.q} }
func (t *tx) SCIMResources() port.SCIMResourceRepo                 { return scimResources{t.q} }
func (t *tx) AccessReviews() port.AccessReviewRepo                 { return accessReviews{t.q} }
func (t *tx) Credentials() port.CredentialRepo                     { return authnCredentials{t.q} }
func (t *tx) KnownDevices() port.KnownDeviceRepo                   { return knownDevices{t.q} }
func (t *tx) NetworkProfiles() port.NetworkProfileRepo             { return networkProfiles{t.q} }
func (t *tx) AccessHistory() port.AccessHistoryRepo                { return accessHistory{t.q} }
func (t *tx) ImpersonationRequests() port.ImpersonationRequestRepo { return impersonationRequests{t.q} }
func (t *tx) DeviceBlocks() port.DeviceBlockRepo                   { return deviceBlocks{t.q} }
func (t *tx) RecoveryCodes() port.RecoveryCodeRepo                 { return recoveryCodes{t.q} }
func (t *tx) Suspensions() port.SuspensionRepo                     { return suspensions{t.q} }
func (t *tx) ScheduledEvents() port.ScheduledEventRepo             { return scheduledEvents{t.q} }
func (t *tx) Connections() port.ConnectionRepo                     { return connections{t.q} }
func (t *tx) Sessions() port.SessionRepo                           { return sessions{t.q} }
func (t *tx) Orgs() port.OrgRepo                                   { return orgs{t.q} }
func (t *tx) Memberships() port.MembershipRepo                     { return memberships{t.q} }
func (t *tx) Invitations() port.InvitationRepo                     { return invitations{t.q} }
func (t *tx) QuotaGrants() port.QuotaGrantRepo                     { return quotaGrants{t.q} }
func (t *tx) OrgDomains() port.OrgDomainRepo                       { return orgDomains{t.q} }
func (t *tx) ServiceAccounts() port.ServiceAccountRepo             { return accounts{t.q} }
func (t *tx) RoleBindings() port.RoleBindingRepo                   { return roleBindings{t.q} }
func (t *tx) Roles() port.RoleRepo                                 { return roles{t.q} }
func (t *tx) Groups() port.GroupRepo                               { return groups{t.q} }
func (t *tx) Attributes() port.AttributeRepo                       { return attributes{t.q} }
func (t *tx) RiskTypes() port.RiskTypeRepo                         { return riskTypes{t.q} }
func (t *tx) ActionNamespaces() port.ActionNamespaceRepo           { return actionNamespaces{t.q} }
func (t *tx) PermissionCatalogs() port.PermissionCatalogRepo       { return permissionCatalogs{t.q} }
func (t *tx) Clients() port.ClientRepo                             { return clients{t.q} }
func (t *tx) SigningKeys() port.SigningKeyRepo                     { return signingKeys{t.q} }
func (t *tx) Grants() port.GrantRepo                               { return grants{t.q} }
func (t *tx) OIDCTokens() port.OIDCTokenRepo                       { return oidcTokens{t.q} }
func (t *tx) WSFed() port.WSFedRepo                                { return wsfed{t.q} }

// OAuthResources は自前の API（リソースサーバー）の登録（ADR 0112）。
func (t *tx) OAuthResources() port.OAuthResourceRepo { return oauthResources{t.q} }

// WorkloadIdentity は Workload Identity Federation の発行者と結び付け（ADR 0116）。
func (t *tx) WorkloadIdentity() port.WorkloadIdentityRepo { return workloadIdentity{t.q} }

// SSFStreams・SSFTransmitters・DevicePostures は OpenID Shared Signals Framework の送信側と受信側（ADR 0118）。
func (t *tx) SSFStreams() port.SSFStreamRepo           { return ssfStreams{t.q} }
func (t *tx) SSFTransmitters() port.SSFTransmitterRepo { return ssfTransmitters{t.q} }
func (t *tx) DevicePostures() port.DevicePostureRepo   { return devicePostures{t.q} }

// PersonalAccessTokens は本人の Personal Access Token（ADR 0109）。
func (t *tx) PersonalAccessTokens() port.PersonalAccessTokenRepo { return pats{t.q} }

// SAMLIdP は SAML の SP の登録と IdP の署名の証明書（ADR 0115）。
func (t *tx) SAMLIdP() port.SAMLIdPRepo { return samlIdP{t.q} }

// AppAccess は連携先ごとに使える会社・Group・人の絞り込み（ADR 0149）。
func (t *tx) AppAccess() port.AppAccessRepo { return appAccess{t.q} }

// Terms は規約の版と本人の同意の記録（ADR 0158）。
func (t *tx) Terms() port.TermsRepo { return terms{t.q} }

// VCI は OpenID4VCI の資格情報の定義と発行の記録（ADR 0119）。
func (t *tx) VCI() port.VCIRepo { return vci{t.q} }

// ---------------------------------------------------------------------------

type realms struct{ q *db.Queries }

func (r realms) Create(ctx context.Context, v port.Realm) error {
	updated := v.UpdatedAt
	if updated.IsZero() {
		updated = v.CreatedAt
	}
	if err := r.q.CreateRealm(ctx, db.CreateRealmParams{ID: v.ID, Slug: v.Slug, Settings: nonNil(v.Settings), CreatedAt: formatTime(v.CreatedAt),
		UpdatedAt: formatTime(updated)}); err != nil {
		return mapErr(err)
	}
	return r.addHosts(ctx, v.ID, v.Hosts)
}

func (r realms) addHosts(ctx context.Context, realmID string, hosts []string) error {
	for i, h := range hosts {
		if err := r.q.AddRealmHost(ctx, db.AddRealmHostParams{Host: h, RealmID: realmID, Position: int64(i)}); err != nil {
			return mapErr(err)
		}
	}
	return nil
}

func (r realms) Get(ctx context.Context, id string) (port.Realm, error) {
	row, err := r.q.GetRealm(ctx, id)
	if err != nil {
		return port.Realm{}, mapErr(err)
	}
	return r.withHosts(ctx, row)
}

func (r realms) GetBySlug(ctx context.Context, slug string) (port.Realm, error) {
	row, err := r.q.GetRealmBySlug(ctx, slug)
	if err != nil {
		return port.Realm{}, mapErr(err)
	}
	return r.withHosts(ctx, row)
}

func (r realms) GetByHost(ctx context.Context, host string) (port.Realm, error) {
	row, err := r.q.GetRealmByHost(ctx, host)
	if err != nil {
		return port.Realm{}, mapErr(err)
	}
	return r.withHosts(ctx, row)
}

func (r realms) withHosts(ctx context.Context, row db.AuthnRealm) (port.Realm, error) {
	v, err := toRealm(row)
	if err != nil {
		return port.Realm{}, err
	}
	hosts, err := r.q.ListHostsOfRealm(ctx, v.ID)
	if err != nil {
		return port.Realm{}, mapErr(err)
	}
	if len(hosts) > 0 {
		v.Hosts = hosts
	}
	return v, nil
}

func (r realms) List(ctx context.Context) ([]port.Realm, error) {
	rows, err := r.q.ListRealms(ctx)
	if err != nil {
		return nil, mapErr(err)
	}
	hosts, err := r.q.ListRealmHosts(ctx)
	if err != nil {
		return nil, mapErr(err)
	}
	byRealm := map[string][]string{}
	for _, h := range hosts {
		byRealm[h.RealmID] = append(byRealm[h.RealmID], h.Host)
	}
	out := make([]port.Realm, 0, len(rows))
	for _, row := range rows {
		v, err := toRealm(row)
		if err != nil {
			return nil, err
		}
		v.Hosts = byRealm[v.ID]
		out = append(out, v)
	}
	return out, nil
}

func (r realms) Update(ctx context.Context, v port.Realm) error {
	n, err := r.q.UpdateRealm(ctx, db.UpdateRealmParams{Settings: nonNil(v.Settings), UpdatedAt: formatTime(v.UpdatedAt), ID: v.ID})
	if err != nil {
		return mapErr(err)
	}
	if n == 0 {
		return errs.New(errs.KindNotFound, "realm %s", v.ID)
	}
	if err := r.q.DeleteRealmHosts(ctx, v.ID); err != nil {
		return mapErr(err)
	}
	return r.addHosts(ctx, v.ID, v.Hosts)
}

// toRealm は行を realm にする。更新時刻の無い行（複数 realm の前に作った realm）は作成時刻を使う。
func toRealm(row db.AuthnRealm) (port.Realm, error) {
	t, err := parseTime(row.CreatedAt)
	if err != nil {
		return port.Realm{}, err
	}
	u := t
	if row.UpdatedAt != "" {
		if u, err = parseTime(row.UpdatedAt); err != nil {
			return port.Realm{}, err
		}
	}
	return port.Realm{ID: row.ID, Slug: row.Slug, Settings: row.Settings, CreatedAt: t, UpdatedAt: u}, nil
}

// ---------------------------------------------------------------------------

type features struct{ q *db.Queries }

func (f features) List(ctx context.Context) ([]port.FeatureRecord, error) {
	rows, err := f.q.ListFeatures(ctx)
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]port.FeatureRecord, 0, len(rows))
	for _, row := range rows {
		t, err := parseTime(row.UpdatedAt)
		if err != nil {
			return nil, err
		}
		out = append(out, port.FeatureRecord{Feature: row.Feature, State: port.FeatureState(row.State), DataVersion: int(row.DataVersion), UpdatedAt: t})
	}
	return out, nil
}

func (f features) Put(ctx context.Context, r port.FeatureRecord) error {
	return mapErr(f.q.PutFeature(ctx, db.PutFeatureParams{Feature: r.Feature, State: string(r.State), DataVersion: int64(r.DataVersion), UpdatedAt: formatTime(r.UpdatedAt)}))
}

func (f features) Delete(ctx context.Context, name string) error {
	return mapErr(f.q.DeleteFeature(ctx, name))
}

// ---------------------------------------------------------------------------

type dataKeys struct {
	q    *db.Queries
	memo keyMemo
}

func (d dataKeys) Create(ctx context.Context, k port.DataKey) error {
	return mapErr(d.q.CreateDataKey(ctx, db.CreateDataKeyParams{UserID: k.UserID, WrappedKey: k.WrappedKey, KeyID: k.KeyID, CreatedAt: formatTime(k.CreatedAt)}))
}

func (d dataKeys) Get(ctx context.Context, userID string) (port.DataKey, error) {
	if k, ok := d.memo[userID]; ok {
		return k, nil
	}
	row, err := d.q.GetDataKey(ctx, userID)
	if err != nil {
		return port.DataKey{}, mapErr(err)
	}
	t, err := parseTime(row.CreatedAt)
	if err != nil {
		return port.DataKey{}, err
	}
	k := port.DataKey{UserID: row.UserID, WrappedKey: row.WrappedKey, KeyID: row.KeyID, CreatedAt: t}
	d.memo[userID] = k
	return k, nil
}

func (d dataKeys) Delete(ctx context.Context, userID string) error {
	delete(d.memo, userID)
	return mapErr(d.q.DeleteDataKey(ctx, userID))
}

type auditKeys struct {
	q    *db.Queries
	memo keyMemo
}

func (d auditKeys) Create(ctx context.Context, k port.DataKey) error {
	return mapErr(d.q.CreateAuditKey(ctx, db.CreateAuditKeyParams{Owner: k.UserID, WrappedKey: k.WrappedKey, KeyID: k.KeyID, CreatedAt: formatTime(k.CreatedAt)}))
}

func (d auditKeys) Get(ctx context.Context, owner string) (port.DataKey, error) {
	if k, ok := d.memo[owner]; ok {
		return k, nil
	}
	row, err := d.q.GetAuditKey(ctx, owner)
	if err != nil {
		return port.DataKey{}, mapErr(err)
	}
	t, err := parseTime(row.CreatedAt)
	if err != nil {
		return port.DataKey{}, err
	}
	k := port.DataKey{UserID: row.Owner, WrappedKey: row.WrappedKey, KeyID: row.KeyID, CreatedAt: t}
	d.memo[owner] = k
	return k, nil
}

func (d auditKeys) Delete(ctx context.Context, owner string) error {
	delete(d.memo, owner)
	return mapErr(d.q.DeleteAuditKey(ctx, owner))
}

// ---------------------------------------------------------------------------

type auditRepo struct {
	q    *db.Queries
	c    *pgtx.Conn
	last *lastMemo
}

func (a auditRepo) Last(ctx context.Context) (*audit.Record, error) {
	if !a.last.known {
		row, err := a.q.LastAuditEvent(ctx)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			a.last.rec = nil
		case err != nil:
			return nil, mapErr(err)
		default:
			a.last.rec = &audit.Record{Seq: row.Seq, RealmID: row.RealmID, PrevHash: row.PrevHash, Hash: row.Hash, Payload: row.Payload, KeyID: row.KeyID}
		}
		a.last.known = true
	}
	if a.last.rec == nil {
		return nil, nil
	}
	r := *a.last.rec
	return &r, nil
}

func (a auditRepo) Append(ctx context.Context, r audit.Record) error {
	// レコードと照会の索引を1往復で書く（ADR 0166）。
	err := a.c.Batch(ctx, func(b *pgtx.Batch) error { return appendAudit(ctx, db.New(b), r) })
	// 書けたレコードが次の Last になるのは、今の最後より後のときだけ。ほかは DB から読み直す。
	if err == nil && a.last.known && (a.last.rec == nil || r.Seq > a.last.rec.Seq) {
		a.last.rec = &r
	} else {
		*a.last = lastMemo{}
	}
	return mapErr(err)
}

func (a auditRepo) Query(ctx context.Context, q port.AuditQuery) ([]audit.Record, error) {
	return queryAudit(ctx, a.q, q)
}

func (a auditRepo) GetByEventID(ctx context.Context, realmID, eventID string) (audit.Record, error) {
	return auditByEventID(ctx, a.q, realmID, eventID)
}

func (a auditRepo) Scan(ctx context.Context, fromSeq int64, limit int) ([]audit.Record, error) {
	rows, err := a.q.ScanAuditEvents(ctx, db.ScanAuditEventsParams{Seq: fromSeq, Limit: int64(limit)})
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]audit.Record, 0, len(rows))
	for _, r := range rows {
		out = append(out, audit.Record{Seq: r.Seq, RealmID: r.RealmID, PrevHash: r.PrevHash, Hash: r.Hash, Payload: r.Payload, KeyID: r.KeyID})
	}
	return out, nil
}

func (a auditRepo) ListByRealm(ctx context.Context, realmID string, fromSeq int64, limit int) ([]audit.Record, error) {
	rows, err := a.q.ListAuditEventsByRealm(ctx, db.ListAuditEventsByRealmParams{RealmID: realmID, Seq: fromSeq, Limit: int64(limit)})
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]audit.Record, 0, len(rows))
	for _, r := range rows {
		out = append(out, audit.Record{Seq: r.Seq, RealmID: r.RealmID, PrevHash: r.PrevHash, Hash: r.Hash, Payload: r.Payload, KeyID: r.KeyID})
	}
	return out, nil
}

func (a auditRepo) Checkpoint(ctx context.Context) (*audit.Checkpoint, error) {
	row, err := a.q.GetAuditCheckpoint(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, mapErr(err)
	}
	t, err := parseTime(row.CreatedAt)
	return &audit.Checkpoint{Seq: row.Seq, Hash: row.Hash, At: t, KeyID: row.KeyID}, err
}

func (a auditRepo) Truncate(ctx context.Context, cp audit.Checkpoint) error {
	*a.last = lastMemo{}
	if err := truncateAudit(ctx, a.q, cp.Seq); err != nil {
		return err
	}
	return mapErr(a.q.PutAuditCheckpoint(ctx, db.PutAuditCheckpointParams{Seq: cp.Seq, Hash: cp.Hash, CreatedAt: formatTime(cp.At), KeyID: cp.KeyID}))
}

// ---------------------------------------------------------------------------

type outbox struct {
	q *db.Queries
	c *pgtx.Conn
}

func (o outbox) DeleteDelivered(ctx context.Context, before time.Time, limit int) (int, error) {
	n, err := o.q.DeleteDeliveredOutbox(ctx, db.DeleteDeliveredOutboxParams{Before: nullTime(&before), Lim: int64(limit)})
	return int(n), mapErr(err)
}

func (o outbox) Add(ctx context.Context, m port.OutboxMessage) error {
	return mapErr(o.q.AddOutbox(ctx, db.AddOutboxParams{ID: m.ID, Topic: m.Topic, Payload: nonNil(m.Payload), CreatedAt: formatTime(m.CreatedAt)}))
}

func (o outbox) Pending(ctx context.Context, topic string, limit int) ([]port.OutboxMessage, error) {
	rows, err := o.q.PendingOutbox(ctx, db.PendingOutboxParams{Topic: topic, Limit: int64(limit)})
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]port.OutboxMessage, 0, len(rows))
	for _, r := range rows {
		t, err := parseTime(r.CreatedAt)
		if err != nil {
			return nil, err
		}
		out = append(out, port.OutboxMessage{ID: r.ID, Topic: r.Topic, Payload: r.Payload, CreatedAt: t})
	}
	return out, nil
}

func (o outbox) MarkDelivered(ctx context.Context, ids []string, at time.Time) error {
	ts := sql.NullString{String: formatTime(at), Valid: true}
	return mapErr(o.c.Batch(ctx, func(b *pgtx.Batch) error {
		q := db.New(b)
		for _, id := range ids {
			if err := q.MarkOutboxDelivered(ctx, db.MarkOutboxDeliveredParams{DeliveredAt: ts, ID: id}); err != nil {
				return err
			}
		}
		return nil
	}))
}

func nonNil(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}

func mustSub(f embed.FS, dir string) fs.FS {
	sub, err := fs.Sub(f, dir)
	if err != nil {
		panic(err)
	}
	return sub
}
