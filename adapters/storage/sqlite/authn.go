package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"time"

	"github.com/imohiyoko/iam/adapters/storage/sqlite/db"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/port"
)

func nullTime(t *time.Time) sql.NullString {
	if t == nil {
		return sql.NullString{}
	}
	return sql.NullString{String: formatTime(*t), Valid: true}
}

// times は文字列の時刻をまとめて読む。最初のエラーを返す。
type times struct{ err error }

func (p *times) at(s string) time.Time {
	t, err := parseTime(s)
	if err != nil && p.err == nil {
		p.err = err
	}
	return t
}

func (p *times) null(s sql.NullString) *time.Time {
	if !s.Valid {
		return nil
	}
	t := p.at(s.String)
	return &t
}

func boolInt(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

// rows は sqlc の行の一覧を変換する。
func rows[R, V any](rs []R, err error, conv func(R) (V, error)) ([]V, error) {
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]V, 0, len(rs))
	for _, r := range rs {
		v, err := conv(r)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func one[R, V any](r R, err error, conv func(R) (V, error)) (V, error) {
	if err != nil {
		var zero V
		return zero, mapErr(err)
	}
	return conv(r)
}

// affected は更新した行が無ければ NotFound にする（別の realm の行も含む）。
func affected(n int64, err error, what string) error {
	if err != nil {
		return mapErr(err)
	}
	if n == 0 {
		return errs.New(errs.KindNotFound, "%s", what)
	}
	return nil
}

// ---------------------------------------------------------------------------

type users struct{ q *db.Queries }

func toUser(r db.AuthnUser) (port.User, error) {
	var p times
	u := port.User{ID: r.ID, PublicID: r.PublicID, RealmID: r.RealmID, Status: port.UserStatus(r.Status),
		ValidFrom: p.null(r.ValidFrom), ValidUntil: p.null(r.ValidUntil), DeletionScheduledAt: p.null(r.DeletionScheduledAt),
		LegalHold: r.LegalHold != 0, ManagedOrgID: r.ManagedOrgID.String, ManagedAt: p.null(r.ManagedAt), MergedInto: r.MergedInto.String,
		CreatedAt: p.at(r.CreatedAt), UpdatedAt: p.at(r.UpdatedAt)}
	return u, p.err
}

func (r users) Create(ctx context.Context, u port.User) error {
	return mapErr(r.q.CreateUser(ctx, db.CreateUserParams{ID: u.ID, PublicID: u.PublicID, RealmID: u.RealmID, Status: string(u.Status),
		ValidFrom: nullTime(u.ValidFrom), ValidUntil: nullTime(u.ValidUntil), CreatedAt: formatTime(u.CreatedAt), UpdatedAt: formatTime(u.UpdatedAt)}))
}

func (r users) Get(ctx context.Context, realmID, id string) (port.User, error) {
	row, err := r.q.GetUser(ctx, db.GetUserParams{RealmID: realmID, ID: id})
	return one(row, err, toUser)
}

func (r users) GetByPublicID(ctx context.Context, realmID, publicID string) (port.User, error) {
	row, err := r.q.GetUserByPublicID(ctx, db.GetUserByPublicIDParams{RealmID: realmID, PublicID: publicID})
	return one(row, err, toUser)
}

func (r users) List(ctx context.Context, realmID, afterID string, limit int) ([]port.User, error) {
	rs, err := r.q.ListUsers(ctx, db.ListUsersParams{RealmID: realmID, After: afterID, Lim: int64(limit)})
	return rows(rs, err, toUser)
}

func (r users) Search(ctx context.Context, realmID string, f port.UserSearch) ([]port.User, error) {
	rs, err := r.q.SearchUsers(ctx, db.SearchUsersParams{RealmID: realmID, After: f.After, UserID: f.UserID, Status: string(f.Status),
		CreatedFrom: optTime(f.CreatedFrom), CreatedBefore: optTime(f.CreatedBefore), OrgID: f.OrgID, Suspended: tristate(f.Suspended),
		Now: formatTime(f.Now), Lim: int64(f.Limit)})
	return rows(rs, err, toUser)
}

// optTime は検索の時刻の引数（nil は空の文字列で、絞り込まない）。
func optTime(t *time.Time) string {
	if t == nil {
		return ""
	}
	return formatTime(*t)
}

// tristate は検索の「問わない・はい・いいえ」の引数（空・yes・no）。
func tristate(t port.Tristate) string {
	switch t {
	case port.TriYes:
		return "yes"
	case port.TriNo:
		return "no"
	}
	return ""
}

// ---------------------------------------------------------------------------

type emails struct{ q *db.Queries }

func toEmail(r db.AuthnUserEmail) (port.UserEmail, error) {
	var p times
	e := port.UserEmail{ID: r.ID, PublicID: r.PublicID, RealmID: r.RealmID, UserID: r.UserID, Ciphertext: r.Ciphertext, Index: r.EmailIndex,
		DomainIndex: r.DomainIndex, IndexKeyID: r.IndexKeyID, VerifiedAt: p.null(r.VerifiedAt), VerifiedVia: port.VerifiedVia(r.VerifiedVia),
		IsPrimary: r.IsPrimary != 0, CreatedAt: p.at(r.CreatedAt)}
	return e, p.err
}

func (r emails) Create(ctx context.Context, e port.UserEmail) error {
	return mapErr(r.q.CreateEmail(ctx, db.CreateEmailParams{ID: e.ID, PublicID: e.PublicID, RealmID: e.RealmID, UserID: e.UserID, Ciphertext: nonNil(e.Ciphertext),
		EmailIndex: nonNil(e.Index), DomainIndex: nonNil(e.DomainIndex), IndexKeyID: e.IndexKeyID, VerifiedAt: nullTime(e.VerifiedAt),
		VerifiedVia: string(e.VerifiedVia), IsPrimary: boolInt(e.IsPrimary), CreatedAt: formatTime(e.CreatedAt)}))
}

func (r emails) GetByIndex(ctx context.Context, realmID string, index []byte) (port.UserEmail, error) {
	row, err := r.q.GetEmailByIndex(ctx, db.GetEmailByIndexParams{RealmID: realmID, EmailIndex: nonNil(index)})
	return one(row, err, toEmail)
}

func (r emails) GetByPublicID(ctx context.Context, realmID, publicID string) (port.UserEmail, error) {
	row, err := r.q.GetEmailByPublicID(ctx, db.GetEmailByPublicIDParams{RealmID: realmID, PublicID: publicID})
	return one(row, err, toEmail)
}

func (r emails) SetPrimary(ctx context.Context, realmID, userID, id string) error {
	e, err := r.q.GetEmail(ctx, db.GetEmailParams{RealmID: realmID, ID: id})
	if err != nil {
		return mapErr(err)
	}
	if e.UserID != userID {
		return errs.New(errs.KindNotFound, "email %s", id)
	}
	return mapErr(r.q.SetPrimaryEmail(ctx, db.SetPrimaryEmailParams{ID: id, RealmID: realmID, UserID: userID}))
}

func (r emails) Delete(ctx context.Context, realmID, id string) error {
	n, err := r.q.DeleteEmail(ctx, db.DeleteEmailParams{RealmID: realmID, ID: id})
	return affected(n, err, "email")
}

func (r emails) ClearCiphertexts(ctx context.Context, realmID string, limit int) (int, error) {
	n, err := r.q.ClearEmailCiphertexts(ctx, db.ClearEmailCiphertextsParams{Empty: []byte{}, RealmID: realmID, Lim: int64(limit)})
	return int(n), mapErr(err)
}

func (r emails) ListByUser(ctx context.Context, realmID, userID string) ([]port.UserEmail, error) {
	rs, err := r.q.ListEmailsByUser(ctx, db.ListEmailsByUserParams{RealmID: realmID, UserID: userID})
	return rows(rs, err, toEmail)
}

// ---------------------------------------------------------------------------

type identities struct{ q *db.Queries }

func toIdentity(r db.AuthnUserIdentity) (port.Identity, error) {
	var p times
	i := port.Identity{ID: r.ID, PublicID: r.PublicID, RealmID: r.RealmID, UserID: r.UserID, ConnectionID: r.ConnectionID,
		ProviderSubject: r.ProviderSubject, CreatedAt: p.at(r.CreatedAt), RevokedAt: p.null(r.RevokedAt), RevokeReason: r.RevokeReason}
	return i, p.err
}

func (r identities) Create(ctx context.Context, i port.Identity) error {
	return mapErr(r.q.CreateIdentity(ctx, db.CreateIdentityParams{ID: i.ID, PublicID: i.PublicID, RealmID: i.RealmID, UserID: i.UserID,
		ConnectionID: i.ConnectionID, ProviderSubject: i.ProviderSubject, CreatedAt: formatTime(i.CreatedAt), RevokedAt: nullTime(i.RevokedAt),
		RevokeReason: i.RevokeReason}))
}

func (r identities) GetByPublicID(ctx context.Context, realmID, publicID string) (port.Identity, error) {
	row, err := r.q.GetIdentityByPublicID(ctx, db.GetIdentityByPublicIDParams{RealmID: realmID, PublicID: publicID})
	return one(row, err, toIdentity)
}

func (r identities) Get(ctx context.Context, realmID, id string) (port.Identity, error) {
	row, err := r.q.GetIdentity(ctx, db.GetIdentityParams{RealmID: realmID, ID: id})
	return one(row, err, toIdentity)
}

func (r identities) RevokeByConnection(ctx context.Context, realmID, connectionID string, at time.Time, reason string) (int, error) {
	n, err := r.q.RevokeIdentitiesByConnection(ctx, db.RevokeIdentitiesByConnectionParams{RevokedAt: nullTime(&at), RevokeReason: reason,
		RealmID: realmID, ConnectionID: connectionID})
	return int(n), mapErr(err)
}

func (r identities) Revoke(ctx context.Context, realmID, id string, at time.Time, reason string) error {
	if _, err := r.q.GetIdentity(ctx, db.GetIdentityParams{RealmID: realmID, ID: id}); err != nil {
		return mapErr(err)
	}
	return mapErr(r.q.RevokeIdentity(ctx, db.RevokeIdentityParams{RevokedAt: nullTime(&at), RevokeReason: reason, RealmID: realmID, ID: id}))
}

func (r identities) GetBySubject(ctx context.Context, realmID, connectionID, subject string) (port.Identity, error) {
	row, err := r.q.GetIdentityBySubject(ctx, db.GetIdentityBySubjectParams{RealmID: realmID, ConnectionID: connectionID, ProviderSubject: subject})
	return one(row, err, toIdentity)
}

func (r identities) ListByUser(ctx context.Context, realmID, userID string) ([]port.Identity, error) {
	rs, err := r.q.ListIdentitiesByUser(ctx, db.ListIdentitiesByUserParams{RealmID: realmID, UserID: userID})
	return rows(rs, err, toIdentity)
}

func (r identities) CountActiveByConnection(ctx context.Context, realmID, connectionID string) (int, error) {
	n, err := r.q.CountActiveIdentitiesByConnection(ctx, db.CountActiveIdentitiesByConnectionParams{RealmID: realmID, ConnectionID: connectionID})
	return int(n), mapErr(err)
}

// ---------------------------------------------------------------------------

type connections struct{ q *db.Queries }

func toConnection(r db.AuthnConnection) (port.Connection, error) {
	t, err := parseTime(r.CreatedAt)
	return port.Connection{ID: r.ID, RealmID: r.RealmID, Slug: r.Slug, Type: r.Type, Config: r.Config, CreatedAt: t, OwnerOrgID: r.OwnerOrgID}, err
}

func (r connections) Create(ctx context.Context, c port.Connection) error {
	return mapErr(r.q.CreateConnection(ctx, db.CreateConnectionParams{ID: c.ID, RealmID: c.RealmID, Slug: c.Slug, Type: c.Type,
		Config: nonNil(c.Config), CreatedAt: formatTime(c.CreatedAt), OwnerOrgID: c.OwnerOrgID}))
}

func (r connections) Get(ctx context.Context, realmID, id string) (port.Connection, error) {
	row, err := r.q.GetConnection(ctx, db.GetConnectionParams{RealmID: realmID, ID: id})
	return one(row, err, toConnection)
}

func (r connections) GetBySlug(ctx context.Context, realmID, slug string) (port.Connection, error) {
	row, err := r.q.GetConnectionBySlug(ctx, db.GetConnectionBySlugParams{RealmID: realmID, Slug: slug})
	return one(row, err, toConnection)
}

func (r connections) List(ctx context.Context, realmID string) ([]port.Connection, error) {
	rs, err := r.q.ListConnections(ctx, realmID)
	return rows(rs, err, toConnection)
}

func (r connections) ListByOwner(ctx context.Context, realmID, orgID string) ([]port.Connection, error) {
	rs, err := r.q.ListConnectionsByOwner(ctx, db.ListConnectionsByOwnerParams{RealmID: realmID, OwnerOrgID: orgID})
	return rows(rs, err, toConnection)
}

func (r connections) CountOwned(ctx context.Context, realmID string) (int, error) {
	n, err := r.q.CountOwnedConnections(ctx, realmID)
	return int(n), mapErr(err)
}

func (r connections) UpdateConfig(ctx context.Context, realmID, id string, config []byte) error {
	n, err := r.q.UpdateConnectionConfig(ctx, db.UpdateConnectionConfigParams{Config: nonNil(config), RealmID: realmID, ID: id})
	return affected(n, err, "connection")
}

func (r connections) Delete(ctx context.Context, realmID, id string) error {
	n, err := r.q.DeleteConnection(ctx, db.DeleteConnectionParams{RealmID: realmID, ID: id})
	return affected(n, err, "connection")
}

// ---------------------------------------------------------------------------

type sessions struct{ q *db.Queries }

func toSession(r db.AuthnSession) (port.Session, error) {
	var p times
	s := port.Session{ID: r.ID, RealmID: r.RealmID, PrincipalType: port.PrincipalType(r.PrincipalType), PrincipalID: r.PrincipalID,
		ActiveOrgID: r.ActiveOrgID, TokenHash: r.TokenHash, Warnings: r.Warnings, Risk: emptyNil(r.Risk), IP: r.Ip, UserAgent: r.UserAgent,
		AuthenticatedAt: p.at(r.AuthenticatedAt), CreatedAt: p.at(r.CreatedAt), LastSeenAt: p.at(r.LastSeenAt), ExpiresAt: p.at(r.ExpiresAt), RevokedAt: p.null(r.RevokedAt),
		RevokeReason: r.RevokeReason, Restriction: port.SessionRestriction(r.Restriction), SID: r.Sid, DeviceID: r.DeviceID}
	if t := p.null(r.LineageStartedAt); t != nil {
		s.LineageStartedAt = *t
	}
	if p.err != nil {
		return s, p.err
	}
	if err := json.Unmarshal([]byte(r.AuthMethods), &s.AuthMethods); err != nil {
		return s, err
	}
	return s, json.Unmarshal([]byte(r.AuthCredentialIds), &s.AuthCredentialIDs)
}

func jsonList(v []string) string {
	if v == nil {
		v = []string{}
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func (r sessions) Create(ctx context.Context, s port.Session) error {
	return mapErr(r.q.CreateSession(ctx, db.CreateSessionParams{ID: s.ID, RealmID: s.RealmID, PrincipalType: string(s.PrincipalType),
		PrincipalID: s.PrincipalID, ActiveOrgID: s.ActiveOrgID, TokenHash: nonNil(s.TokenHash), AuthMethods: jsonList(s.AuthMethods),
		AuthCredentialIds: jsonList(s.AuthCredentialIDs), Warnings: nonNil(s.Warnings), Ip: nonNil(s.IP), UserAgent: nonNil(s.UserAgent),
		AuthenticatedAt: formatTime(s.AuthenticatedAt), CreatedAt: formatTime(s.CreatedAt), LastSeenAt: formatTime(s.LastSeenAt), ExpiresAt: formatTime(s.ExpiresAt),
		RevokedAt: nullTime(s.RevokedAt), RevokeReason: s.RevokeReason, Restriction: string(s.Restriction), Sid: s.SID, Risk: nonNil(s.Risk),
		DeviceID: s.DeviceID, LineageStartedAt: nullTime(nonZero(s.LineageStartedAt))}))
}

// nonZero は時刻が零なら nil を返す（NULL の列に書く）。
func nonZero(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// emptyNil は空のバイト列を nil にする（列の既定値の空を「無し」として返す）。
func emptyNil(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	return b
}

func (r sessions) SetRisk(ctx context.Context, realmID, id string, risk []byte) error {
	n, err := r.q.SetSessionRisk(ctx, db.SetSessionRiskParams{Risk: nonNil(risk), RealmID: realmID, ID: id})
	return affected(n, err, "session")
}

func (r sessions) Get(ctx context.Context, realmID, id string) (port.Session, error) {
	row, err := r.q.GetSession(ctx, db.GetSessionParams{RealmID: realmID, ID: id})
	return one(row, err, toSession)
}

func (r sessions) GetCurrentBySID(ctx context.Context, realmID, sid string) (port.Session, error) {
	row, err := r.q.GetCurrentSessionBySID(ctx, db.GetCurrentSessionBySIDParams{RealmID: realmID, Sid: sid})
	return one(row, err, toSession)
}

func (r sessions) ListByPrincipal(ctx context.Context, realmID string, t port.PrincipalType, principalID string) ([]port.Session, error) {
	rs, err := r.q.ListSessionsByPrincipal(ctx, db.ListSessionsByPrincipalParams{RealmID: realmID, PrincipalType: string(t), PrincipalID: principalID})
	return rows(rs, err, toSession)
}

func (r sessions) Touch(ctx context.Context, realmID, id string, at time.Time) error {
	n, err := r.q.TouchSession(ctx, db.TouchSessionParams{At: formatTime(at), RealmID: realmID, ID: id})
	return affected(n, err, "session")
}

func (r sessions) Revoke(ctx context.Context, realmID, id string, at time.Time, reason string) error {
	n, err := r.q.RevokeSession(ctx, db.RevokeSessionParams{At: nullTime(&at), Reason: reason, RealmID: realmID, ID: id})
	return affected(n, err, "session")
}

func (r sessions) RevokeByPrincipal(ctx context.Context, realmID string, t port.PrincipalType, principalID, exceptID string, at time.Time, reason string) ([]string, error) {
	ids, err := r.q.RevokeSessionsByPrincipal(ctx, db.RevokeSessionsByPrincipalParams{At: nullTime(&at), Reason: reason, RealmID: realmID,
		PrincipalType: string(t), PrincipalID: principalID, ExceptID: exceptID})
	return ids, mapErr(err)
}

func (r sessions) DeleteEnded(ctx context.Context, before time.Time, limit int) (int, error) {
	n, err := r.q.DeleteEndedSessions(ctx, db.DeleteEndedSessionsParams{Before: formatTime(before), Lim: int64(limit)})
	return int(n), mapErr(err)
}

func (r sessions) MoveOrg(ctx context.Context, realmID, userID, fromOrgID, toOrgID string) ([]string, error) {
	ids, err := r.q.MoveSessionsOrg(ctx, db.MoveSessionsOrgParams{ToOrgID: toOrgID, RealmID: realmID, UserID: userID, FromOrgID: fromOrgID})
	slices.Sort(ids)
	return ids, mapErr(err)
}

// ---------------------------------------------------------------------------

type accounts struct{ q *db.Queries }

func toServiceAccount(r db.AuthnServiceAccount) (port.ServiceAccount, error) {
	var p times
	a := port.ServiceAccount{ID: r.ID, RealmID: r.RealmID, OrgID: r.OrgID, Name: r.Name, ValidFrom: p.null(r.ValidFrom),
		ValidUntil: p.null(r.ValidUntil), DeletedAt: p.null(r.DeletedAt), CreatedBy: r.CreatedBy, CreatedAt: p.at(r.CreatedAt)}
	return a, p.err
}

func toCredential(r db.AuthnServiceAccountCredential) (port.ServiceAccountCredential, error) {
	var p times
	c := port.ServiceAccountCredential{ID: r.ID, RealmID: r.RealmID, ServiceAccountID: r.ServiceAccountID, Type: r.Type,
		SecretHash: nilEmpty(r.SecretHash), PublicKey: nilEmpty(r.PublicKey), Alg: r.Alg, CreatedAt: p.at(r.CreatedAt), ExpiresAt: p.null(r.ExpiresAt),
		RevokedAt: p.null(r.RevokedAt)}
	return c, p.err
}

// nilEmpty は空の列を nil に戻す（書くときは nonNil で空にする）。
func nilEmpty(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	return b
}

func toSAToken(r db.AuthnServiceAccountToken) (port.ServiceAccountToken, error) {
	var p times
	t := port.ServiceAccountToken{ID: r.ID, RealmID: r.RealmID, ServiceAccountID: r.ServiceAccountID, CredentialID: r.CredentialID,
		Hash: r.TokenHash, CreatedAt: p.at(r.CreatedAt), ExpiresAt: p.at(r.ExpiresAt), Audience: r.Audience,
		JKT: r.Jkt}
	if p.err != nil {
		return port.ServiceAccountToken{}, p.err
	}
	if err := json.Unmarshal([]byte(r.Scopes), &t.Scopes); err != nil {
		return port.ServiceAccountToken{}, err
	}
	if len(t.Scopes) == 0 {
		t.Scopes = nil
	}
	return t, nil
}

func (r accounts) Create(ctx context.Context, a port.ServiceAccount) error {
	return mapErr(r.q.CreateServiceAccount(ctx, db.CreateServiceAccountParams{ID: a.ID, RealmID: a.RealmID, OrgID: a.OrgID, Name: a.Name,
		ValidFrom: nullTime(a.ValidFrom), ValidUntil: nullTime(a.ValidUntil), CreatedBy: a.CreatedBy, CreatedAt: formatTime(a.CreatedAt)}))
}

func (r accounts) Get(ctx context.Context, realmID, id string) (port.ServiceAccount, error) {
	row, err := r.q.GetServiceAccount(ctx, db.GetServiceAccountParams{RealmID: realmID, ID: id})
	return one(row, err, toServiceAccount)
}

func (r accounts) List(ctx context.Context, realmID, afterID string, limit int) ([]port.ServiceAccount, error) {
	rs, err := r.q.ListServiceAccounts(ctx, db.ListServiceAccountsParams{RealmID: realmID, After: afterID, Lim: int64(limit)})
	return rows(rs, err, toServiceAccount)
}

func (r accounts) ListByOrg(ctx context.Context, realmID, orgID, afterID string, limit int) ([]port.ServiceAccount, error) {
	rs, err := r.q.ListOrgServiceAccounts(ctx, db.ListOrgServiceAccountsParams{RealmID: realmID, OrgID: orgID, After: afterID, Lim: int64(limit)})
	return rows(rs, err, toServiceAccount)
}

func (r accounts) CountByOrg(ctx context.Context, realmID, orgID string) (int, error) {
	n, err := r.q.CountOrgServiceAccounts(ctx, db.CountOrgServiceAccountsParams{RealmID: realmID, OrgID: orgID})
	return int(n), mapErr(err)
}

func (r accounts) SetDeleted(ctx context.Context, realmID, id string, at time.Time) error {
	n, err := r.q.DeleteServiceAccount(ctx, db.DeleteServiceAccountParams{At: nullTime(&at), RealmID: realmID, ID: id})
	return affected(n, err, "service account")
}

func (r accounts) CreateCredential(ctx context.Context, c port.ServiceAccountCredential) error {
	// 同じ realm のサービスアカウントにだけ付ける。
	if _, err := r.Get(ctx, c.RealmID, c.ServiceAccountID); err != nil {
		return err
	}
	return mapErr(r.q.CreateServiceAccountCredential(ctx, db.CreateServiceAccountCredentialParams{ID: c.ID, RealmID: c.RealmID,
		ServiceAccountID: c.ServiceAccountID, Type: c.Type, SecretHash: nonNil(c.SecretHash), PublicKey: nonNil(c.PublicKey), Alg: c.Alg,
		CreatedAt: formatTime(c.CreatedAt), ExpiresAt: nullTime(c.ExpiresAt), RevokedAt: nullTime(c.RevokedAt)}))
}

func (r accounts) GetCredential(ctx context.Context, realmID, id string) (port.ServiceAccountCredential, error) {
	row, err := r.q.GetServiceAccountCredential(ctx, db.GetServiceAccountCredentialParams{RealmID: realmID, ID: id})
	return one(row, err, toCredential)
}

func (r accounts) ListCredentials(ctx context.Context, realmID, serviceAccountID string) ([]port.ServiceAccountCredential, error) {
	rs, err := r.q.ListServiceAccountCredentials(ctx, db.ListServiceAccountCredentialsParams{RealmID: realmID, ServiceAccountID: serviceAccountID})
	return rows(rs, err, toCredential)
}

func (r accounts) RevokeCredential(ctx context.Context, realmID, id string, at time.Time) error {
	n, err := r.q.RevokeServiceAccountCredential(ctx, db.RevokeServiceAccountCredentialParams{At: nullTime(&at), RealmID: realmID, ID: id})
	return affected(n, err, "credential")
}

func (r accounts) CreateToken(ctx context.Context, t port.ServiceAccountToken) error {
	return mapErr(r.q.CreateServiceAccountToken(ctx, db.CreateServiceAccountTokenParams{ID: t.ID, RealmID: t.RealmID,
		ServiceAccountID: t.ServiceAccountID, CredentialID: t.CredentialID, TokenHash: nonNil(t.Hash), CreatedAt: formatTime(t.CreatedAt),
		ExpiresAt: formatTime(t.ExpiresAt), Audience: t.Audience, Scopes: jsonList(t.Scopes), Jkt: t.JKT}))
}

func (r accounts) GetToken(ctx context.Context, realmID, id string) (port.ServiceAccountToken, error) {
	row, err := r.q.GetServiceAccountToken(ctx, db.GetServiceAccountTokenParams{RealmID: realmID, ID: id})
	return one(row, err, toSAToken)
}

func (r accounts) CountBoundTokens(ctx context.Context) (int, error) {
	n, err := r.q.CountBoundServiceAccountTokens(ctx)
	return int(n), mapErr(err)
}

func (r accounts) PurgeBoundTokens(ctx context.Context, limit int) (int, error) {
	n, err := r.q.PurgeBoundServiceAccountTokens(ctx, int64(limit))
	return int(n), mapErr(err)
}

func (r accounts) DeleteExpiredTokens(ctx context.Context, before time.Time, limit int) (int, error) {
	n, err := r.q.DeleteExpiredServiceAccountTokens(ctx, db.DeleteExpiredServiceAccountTokensParams{Before: formatTime(before), Lim: int64(limit)})
	return int(n), mapErr(err)
}

// ---------------------------------------------------------------------------

func (r users) SetValidity(ctx context.Context, realmID, id string, from, until *time.Time, updatedAt time.Time) error {
	n, err := r.q.SetUserValidity(ctx, db.SetUserValidityParams{ValidFrom: nullTime(from), ValidUntil: nullTime(until),
		UpdatedAt: formatTime(updatedAt), RealmID: realmID, ID: id})
	if err != nil {
		return mapErr(err)
	}
	if n == 0 {
		return errs.New(errs.KindNotFound, "user")
	}
	return nil
}

func (r users) SetDeletion(ctx context.Context, realmID, id string, scheduledAt *time.Time, updatedAt time.Time) error {
	n, err := r.q.SetUserDeletion(ctx, db.SetUserDeletionParams{DeletionScheduledAt: nullTime(scheduledAt), UpdatedAt: formatTime(updatedAt),
		RealmID: realmID, ID: id})
	return affected(n, err, "user")
}

func (r users) SetLegalHold(ctx context.Context, realmID, id string, hold bool, updatedAt time.Time) error {
	var v int64
	if hold {
		v = 1
	}
	n, err := r.q.SetUserLegalHold(ctx, db.SetUserLegalHoldParams{LegalHold: v, UpdatedAt: formatTime(updatedAt), RealmID: realmID, ID: id})
	return affected(n, err, "user")
}

func (r users) SetMerged(ctx context.Context, realmID, id, into string, at time.Time) error {
	n, err := r.q.SetUserMerged(ctx, db.SetUserMergedParams{MergedInto: sql.NullString{String: into, Valid: true}, UpdatedAt: formatTime(at),
		RealmID: realmID, ID: id})
	return affected(n, err, "user")
}

func (r users) SetManagedOrg(ctx context.Context, realmID, id, orgID string, at time.Time) error {
	p := db.SetUserManagedOrgParams{UpdatedAt: formatTime(at), RealmID: realmID, ID: id}
	if orgID != "" {
		p.ManagedOrgID, p.ManagedAt = sql.NullString{String: orgID, Valid: true}, nullTime(&at)
	}
	n, err := r.q.SetUserManagedOrg(ctx, p)
	return affected(n, err, "user")
}

func (r users) ListManagedByOrg(ctx context.Context, realmID, orgID, afterID string, limit int) ([]port.User, error) {
	rs, err := r.q.ListUsersManagedByOrg(ctx, db.ListUsersManagedByOrgParams{RealmID: realmID, ManagedOrgID: sql.NullString{String: orgID, Valid: true},
		After: afterID, Lim: int64(limit)})
	return rows(rs, err, toUser)
}

func (r users) CountManaged(ctx context.Context) (int, error) {
	n, err := r.q.CountManagedUsers(ctx)
	return int(n), mapErr(err)
}

func (r users) ReleaseManaged(ctx context.Context, limit int, at time.Time) (int, error) {
	n, err := r.q.ReleaseManagedUsers(ctx, db.ReleaseManagedUsersParams{UpdatedAt: formatTime(at), Lim: int64(limit)})
	return int(n), mapErr(err)
}

func (r users) Erase(ctx context.Context, realmID, id string, at time.Time) error {
	n, err := r.q.MarkUserDeleted(ctx, db.MarkUserDeletedParams{UpdatedAt: formatTime(at), RealmID: realmID, ID: id})
	if err := affected(n, err, "user"); err != nil {
		return err
	}
	q := r.q
	for _, err := range []error{
		q.EraseUserEmails(ctx, db.EraseUserEmailsParams{RealmID: realmID, UserID: id}),
		q.EraseUserIdentities(ctx, db.EraseUserIdentitiesParams{RealmID: realmID, UserID: id}),
		q.EraseUserCredentials(ctx, db.EraseUserCredentialsParams{RealmID: realmID, UserID: id}),
		q.EraseUserRecoveryCodes(ctx, db.EraseUserRecoveryCodesParams{RealmID: realmID, UserID: id}),
		q.EraseUserSessions(ctx, db.EraseUserSessionsParams{RealmID: realmID, PrincipalID: id}),
		q.EraseUserRoleBindings(ctx, db.EraseUserRoleBindingsParams{RealmID: realmID, PrincipalID: id}),
		q.EraseUserGroupMembers(ctx, db.EraseUserGroupMembersParams{RealmID: realmID, UserID: id}),
		q.EraseUserAttributes(ctx, db.EraseUserAttributesParams{RealmID: realmID, UserID: id}),
		q.EraseUserGrantTokens(ctx, db.EraseUserGrantTokensParams{RealmID: realmID, UserID: id}),
		q.EraseUserGrants(ctx, db.EraseUserGrantsParams{RealmID: realmID, UserID: id}),
	} {
		if err != nil {
			return mapErr(err)
		}
	}
	if _, err := q.DeleteKnownDevicesByUser(ctx, db.DeleteKnownDevicesByUserParams{RealmID: realmID, UserID: id}); err != nil {
		return mapErr(err)
	}
	if err := q.DeleteNetworkProfile(ctx, db.DeleteNetworkProfileParams{RealmID: realmID, UserID: id}); err != nil {
		return mapErr(err)
	}
	if _, err := q.DeleteAccessHistoryByUser(ctx, db.DeleteAccessHistoryByUserParams{RealmID: realmID, UserID: id}); err != nil {
		return mapErr(err)
	}
	if _, err := q.DeleteImpersonationRequestsByUser(ctx, db.DeleteImpersonationRequestsByUserParams{RealmID: realmID, UserID: id}); err != nil {
		return mapErr(err)
	}
	if _, err := q.DeleteDeviceBlocksByUser(ctx, db.DeleteDeviceBlocksByUserParams{RealmID: realmID, UserID: id}); err != nil {
		return mapErr(err)
	}
	if _, err := q.DeleteTermsAcceptancesByUser(ctx, db.DeleteTermsAcceptancesByUserParams{RealmID: realmID, UserID: id}); err != nil {
		return mapErr(err)
	}
	_, err = q.DeletePATsByUser(ctx, db.DeletePATsByUserParams{RealmID: realmID, UserID: id})
	return mapErr(err)
}
