package sqlite

import (
	"context"
	"encoding/json"
	"time"

	"github.com/imohiyoko/iam/adapters/storage/sqlite/db"
	"github.com/imohiyoko/iam/shared/port"
)

// OIDC Provider（design.md 3.1、5.5、9.3）。

type clients struct{ q *db.Queries }

func stringsJSON(ss []string) (string, error) {
	if ss == nil {
		ss = []string{}
	}
	b, err := json.Marshal(ss)
	return string(b), err
}

func toClient(r db.AuthnClient) (port.Client, error) {
	var p times
	c := port.Client{ID: r.ID, PublicID: r.PublicID, RealmID: r.RealmID, Name: r.Name, TrustLevel: r.TrustLevel, AuthMethod: r.AuthMethod,
		SecretHash: r.SecretHash, JWKS: r.Jwks, IDTokenAlg: r.IDTokenAlg, BackchannelLogoutURI: r.BackchannelLogoutUri, DeviceGrant: r.DeviceGrant != 0,
		FrontchannelLogoutURI: r.FrontchannelLogoutUri, FrontchannelLogoutSessionRequired: r.FrontchannelLogoutSessionRequired != 0,
		TokenExchange: r.TokenExchange, RequirePAR: r.RequirePar != 0, CreatedAt: p.at(r.CreatedAt), UpdatedAt: p.at(r.UpdatedAt),
		CIBAMode: r.CibaMode, CIBANotificationEndpoint: r.CibaNotificationEndpoint, DPoPBoundAccessTokens: r.DpopBoundAccessTokens != 0,
		TLSBoundAccessTokens: r.TlsBoundAccessTokens != 0, TLSAuthField: r.TlsAuthField, TLSAuthValue: r.TlsAuthValue,
		FAPI2: r.Fapi2SecurityProfile != 0, JWTAccessTokens: r.JwtAccessTokens != 0, OfflineAccess: r.OfflineAccess != 0,
		OrgListing: r.OrgListing != 0, PKCEOptional: r.PkceOptional != 0}
	if p.err != nil {
		return port.Client{}, p.err
	}
	if err := json.Unmarshal([]byte(r.RedirectUris), &c.RedirectURIs); err != nil {
		return port.Client{}, err
	}
	return c, json.Unmarshal([]byte(r.PostLogoutRedirectUris), &c.PostLogoutRedirectURIs)
}

func (r clients) Create(ctx context.Context, c port.Client) error {
	redirect, err := stringsJSON(c.RedirectURIs)
	if err != nil {
		return err
	}
	logout, err := stringsJSON(c.PostLogoutRedirectURIs)
	if err != nil {
		return err
	}
	return mapErr(r.q.CreateClient(ctx, db.CreateClientParams{ID: c.ID, PublicID: c.PublicID, RealmID: c.RealmID, Name: c.Name,
		TrustLevel: c.TrustLevel, RedirectUris: redirect, PostLogoutRedirectUris: logout, AuthMethod: c.AuthMethod, SecretHash: c.SecretHash,
		Jwks: c.JWKS, IDTokenAlg: c.IDTokenAlg, BackchannelLogoutUri: c.BackchannelLogoutURI, DeviceGrant: boolInt(c.DeviceGrant), FrontchannelLogoutUri: c.FrontchannelLogoutURI,
		FrontchannelLogoutSessionRequired: boolInt(c.FrontchannelLogoutSessionRequired), CreatedAt: formatTime(c.CreatedAt),
		UpdatedAt: formatTime(c.UpdatedAt), TokenExchange: c.TokenExchange, CibaMode: c.CIBAMode, CibaNotificationEndpoint: c.CIBANotificationEndpoint,
		RequirePar: boolInt(c.RequirePAR), DpopBoundAccessTokens: boolInt(c.DPoPBoundAccessTokens), TlsBoundAccessTokens: boolInt(c.TLSBoundAccessTokens),
		TlsAuthField: c.TLSAuthField, TlsAuthValue: c.TLSAuthValue, Fapi2SecurityProfile: boolInt(c.FAPI2), JwtAccessTokens: boolInt(c.JWTAccessTokens),
		OfflineAccess: boolInt(c.OfflineAccess), OrgListing: boolInt(c.OrgListing), PkceOptional: boolInt(c.PKCEOptional)}))
}

func (r clients) Get(ctx context.Context, realmID, id string) (port.Client, error) {
	row, err := r.q.GetClient(ctx, db.GetClientParams{RealmID: realmID, ID: id})
	return one(row, err, toClient)
}

func (r clients) GetByPublicID(ctx context.Context, realmID, publicID string) (port.Client, error) {
	row, err := r.q.GetClientByPublicID(ctx, db.GetClientByPublicIDParams{RealmID: realmID, PublicID: publicID})
	return one(row, err, toClient)
}

func (r clients) List(ctx context.Context, realmID string) ([]port.Client, error) {
	rs, err := r.q.ListClients(ctx, realmID)
	return rows(rs, err, toClient)
}

func (r clients) Update(ctx context.Context, c port.Client) error {
	redirect, err := stringsJSON(c.RedirectURIs)
	if err != nil {
		return err
	}
	logout, err := stringsJSON(c.PostLogoutRedirectURIs)
	if err != nil {
		return err
	}
	n, err := r.q.UpdateClient(ctx, db.UpdateClientParams{Name: c.Name, TrustLevel: c.TrustLevel, RedirectUris: redirect,
		PostLogoutRedirectUris: logout, AuthMethod: c.AuthMethod, SecretHash: c.SecretHash, Jwks: c.JWKS, IDTokenAlg: c.IDTokenAlg,
		BackchannelLogoutUri: c.BackchannelLogoutURI, FrontchannelLogoutUri: c.FrontchannelLogoutURI,
		FrontchannelLogoutSessionRequired: boolInt(c.FrontchannelLogoutSessionRequired), UpdatedAt: formatTime(c.UpdatedAt),
		TokenExchange: c.TokenExchange, DeviceGrant: boolInt(c.DeviceGrant), CibaMode: c.CIBAMode,
		CibaNotificationEndpoint: c.CIBANotificationEndpoint, RequirePar: boolInt(c.RequirePAR), DpopBoundAccessTokens: boolInt(c.DPoPBoundAccessTokens),
		TlsBoundAccessTokens: boolInt(c.TLSBoundAccessTokens), TlsAuthField: c.TLSAuthField, TlsAuthValue: c.TLSAuthValue,
		Fapi2SecurityProfile: boolInt(c.FAPI2), JwtAccessTokens: boolInt(c.JWTAccessTokens), OfflineAccess: boolInt(c.OfflineAccess),
		OrgListing: boolInt(c.OrgListing), PkceOptional: boolInt(c.PKCEOptional), RealmID: c.RealmID, ID: c.ID})
	return affected(n, err, "client")
}

func (r clients) Delete(ctx context.Context, realmID, id string) error {
	n, err := r.q.DeleteClient(ctx, db.DeleteClientParams{RealmID: realmID, ID: id})
	if err := affected(n, err, "client"); err != nil {
		return err
	}
	if err := r.q.DeleteClientGrantTokens(ctx, db.DeleteClientGrantTokensParams{RealmID: realmID, ClientID: id}); err != nil {
		return mapErr(err)
	}
	if err := r.q.DeleteClientImpersonationRequests(ctx, db.DeleteClientImpersonationRequestsParams{RealmID: realmID, ClientID: id}); err != nil {
		return mapErr(err)
	}
	return mapErr(r.q.DeleteClientGrants(ctx, db.DeleteClientGrantsParams{RealmID: realmID, ClientID: id}))
}

// ---------------------------------------------------------------------------

type signingKeys struct{ q *db.Queries }

func toSigningKey(r db.AuthnSigningKey) (port.SigningKey, error) {
	var p times
	k := port.SigningKey{ID: r.ID, RealmID: r.RealmID, Alg: r.Alg, Public: r.PublicKey, Private: r.PrivateKey, CreatedAt: p.at(r.CreatedAt),
		RetiredAt: p.null(r.RetiredAt)}
	return k, p.err
}

func (r signingKeys) Create(ctx context.Context, k port.SigningKey) error {
	return mapErr(r.q.CreateSigningKey(ctx, db.CreateSigningKeyParams{ID: k.ID, RealmID: k.RealmID, Alg: k.Alg, PublicKey: k.Public,
		PrivateKey: k.Private, CreatedAt: formatTime(k.CreatedAt), RetiredAt: nullTime(k.RetiredAt)}))
}

func (r signingKeys) List(ctx context.Context, realmID string) ([]port.SigningKey, error) {
	rs, err := r.q.ListSigningKeys(ctx, realmID)
	return rows(rs, err, toSigningKey)
}

func (r signingKeys) Retire(ctx context.Context, realmID, id string, at time.Time) error {
	n, err := r.q.RetireSigningKey(ctx, db.RetireSigningKeyParams{RetiredAt: nullTime(&at), RealmID: realmID, ID: id})
	return affected(n, err, "signing key")
}

func (r signingKeys) Delete(ctx context.Context, realmID, id string) error {
	n, err := r.q.DeleteSigningKey(ctx, db.DeleteSigningKeyParams{RealmID: realmID, ID: id})
	return affected(n, err, "signing key")
}

// ---------------------------------------------------------------------------

type grants struct{ q *db.Queries }

func toGrant(r db.AuthnOidcGrant) (port.Grant, error) {
	var p times
	g := port.Grant{ID: r.ID, RealmID: r.RealmID, ClientID: r.ClientID, UserID: r.UserID, OrgID: r.OrgID, SID: r.Sid,
		AuthTime: p.at(r.AuthTime), CreatedAt: p.at(r.CreatedAt), ExpiresAt: p.at(r.ExpiresAt), RevokedAt: p.null(r.RevokedAt),
		RevokeReason: r.RevokeReason, ACR: r.Acr, Exchange: r.Exchange, ParentID: r.ParentID, ActorUserID: r.ActorUserID, Act: r.Act,
		Offline: r.Offline != 0, ImpersonationRequestID: r.ImpersonationRequestID}
	if p.err != nil {
		return g, p.err
	}
	if err := json.Unmarshal([]byte(r.AuthCredentialIds), &g.AuthCredentialIDs); err != nil {
		return g, err
	}
	if len(g.AuthCredentialIDs) == 0 {
		g.AuthCredentialIDs = nil
	}
	if err := json.Unmarshal([]byte(r.Scopes), &g.Scopes); err != nil {
		return g, err
	}
	if err := json.Unmarshal([]byte(r.Audiences), &g.Audiences); err != nil {
		return g, err
	}
	if len(g.Audiences) == 0 {
		g.Audiences = nil
	}
	return g, json.Unmarshal([]byte(r.AuthMethods), &g.AuthMethods)
}

func (r grants) Create(ctx context.Context, g port.Grant) error {
	return mapErr(r.q.CreateGrant(ctx, db.CreateGrantParams{ID: g.ID, RealmID: g.RealmID, ClientID: g.ClientID, UserID: g.UserID, OrgID: g.OrgID,
		Sid: g.SID, Scopes: jsonList(g.Scopes), AuthMethods: jsonList(g.AuthMethods), AuthTime: formatTime(g.AuthTime),
		CreatedAt: formatTime(g.CreatedAt), ExpiresAt: formatTime(g.ExpiresAt), RevokedAt: nullTime(g.RevokedAt), RevokeReason: g.RevokeReason,
		Acr: g.ACR, Exchange: g.Exchange, ParentID: g.ParentID, ActorUserID: g.ActorUserID, Act: g.Act, Audiences: jsonList(g.Audiences),
		Offline: boolInt(g.Offline), AuthCredentialIds: jsonList(g.AuthCredentialIDs), ImpersonationRequestID: g.ImpersonationRequestID}))
}

func (r grants) Get(ctx context.Context, realmID, id string) (port.Grant, error) {
	row, err := r.q.GetGrant(ctx, db.GetGrantParams{RealmID: realmID, ID: id})
	return one(row, err, toGrant)
}

func (r grants) ListBySID(ctx context.Context, realmID, sid string) ([]port.Grant, error) {
	rs, err := r.q.ListGrantsBySID(ctx, db.ListGrantsBySIDParams{RealmID: realmID, Sid: sid})
	return rows(rs, err, toGrant)
}

func (r grants) Revoke(ctx context.Context, realmID, id string, at time.Time, reason string) error {
	n, err := r.q.RevokeGrant(ctx, db.RevokeGrantParams{At: nullTime(&at), Reason: reason, RealmID: realmID, ID: id})
	return affected(n, err, "grant")
}

func (r grants) CountExchanged(ctx context.Context, exchange string) (int, error) {
	n, err := r.q.CountExchangedGrants(ctx, exchange)
	return int(n), mapErr(err)
}

func (r grants) PurgeExchanged(ctx context.Context, exchange string, limit int) (int, error) {
	if err := r.q.PurgeExchangedGrantTokens(ctx, db.PurgeExchangedGrantTokensParams{Exchange: exchange, Lim: int64(limit)}); err != nil {
		return 0, mapErr(err)
	}
	n, err := r.q.PurgeExchangedGrants(ctx, db.PurgeExchangedGrantsParams{Exchange: exchange, Lim: int64(limit)})
	return int(n), mapErr(err)
}

func (r grants) ListOfflineByUser(ctx context.Context, realmID, userID string) ([]port.Grant, error) {
	rs, err := r.q.ListOfflineGrantsByUser(ctx, db.ListOfflineGrantsByUserParams{RealmID: realmID, UserID: userID})
	return rows(rs, err, toGrant)
}

func (r grants) CountOffline(ctx context.Context) (int, error) {
	n, err := r.q.CountOfflineGrants(ctx)
	return int(n), mapErr(err)
}

func (r grants) PurgeOffline(ctx context.Context, limit int) (int, error) {
	if err := r.q.PurgeOfflineGrantTokens(ctx, int64(limit)); err != nil {
		return 0, mapErr(err)
	}
	n, err := r.q.PurgeOfflineGrants(ctx, int64(limit))
	return int(n), mapErr(err)
}

// ---------------------------------------------------------------------------

type oidcTokens struct{ q *db.Queries }

func toOIDCToken(r db.AuthnOidcToken) (port.OIDCToken, error) {
	var p times
	t := port.OIDCToken{ID: r.ID, RealmID: r.RealmID, GrantID: r.GrantID, Kind: r.Kind, Hash: r.TokenHash, CreatedAt: p.at(r.CreatedAt),
		ExpiresAt: p.at(r.ExpiresAt), UsedAt: p.null(r.UsedAt), JKT: r.Jkt, X5T: r.X5t}
	return t, p.err
}

func (r oidcTokens) Create(ctx context.Context, t port.OIDCToken) error {
	return mapErr(r.q.CreateOIDCToken(ctx, db.CreateOIDCTokenParams{ID: t.ID, RealmID: t.RealmID, GrantID: t.GrantID, Kind: t.Kind,
		TokenHash: nonNil(t.Hash), CreatedAt: formatTime(t.CreatedAt), ExpiresAt: formatTime(t.ExpiresAt), UsedAt: nullTime(t.UsedAt),
		Jkt: t.JKT, X5t: t.X5T}))
}

func (r oidcTokens) Get(ctx context.Context, realmID, id string) (port.OIDCToken, error) {
	row, err := r.q.GetOIDCToken(ctx, db.GetOIDCTokenParams{RealmID: realmID, ID: id})
	return one(row, err, toOIDCToken)
}

func (r oidcTokens) Use(ctx context.Context, realmID, id string, at time.Time) (bool, error) {
	n, err := r.q.UseOIDCToken(ctx, db.UseOIDCTokenParams{UsedAt: nullTime(&at), RealmID: realmID, ID: id})
	if err != nil {
		return false, mapErr(err)
	}
	if n == 1 {
		return true, nil
	}
	if _, err := r.Get(ctx, realmID, id); err != nil {
		return false, err
	}
	return false, nil
}

func (r oidcTokens) Extend(ctx context.Context, realmID, id string, expiresAt time.Time) error {
	n, err := r.q.ExtendOIDCToken(ctx, db.ExtendOIDCTokenParams{ExpiresAt: formatTime(expiresAt), RealmID: realmID, ID: id})
	if err != nil {
		return mapErr(err)
	}
	if n == 0 {
		_, err = r.Get(ctx, realmID, id)
	}
	return err
}

func (r oidcTokens) CountBound(ctx context.Context, binding string) (int, error) {
	var n int64
	var err error
	switch binding {
	case port.BindingDPoP:
		n, err = r.q.CountDPoPBoundOIDCTokens(ctx)
	case port.BindingMTLS:
		n, err = r.q.CountMTLSBoundOIDCTokens(ctx)
	}
	return int(n), mapErr(err)
}

func (r oidcTokens) PurgeBound(ctx context.Context, binding string, limit int) (int, error) {
	var n int64
	var err error
	switch binding {
	case port.BindingDPoP:
		n, err = r.q.PurgeDPoPBoundOIDCTokens(ctx, int64(limit))
	case port.BindingMTLS:
		n, err = r.q.PurgeMTLSBoundOIDCTokens(ctx, int64(limit))
	}
	return int(n), mapErr(err)
}
