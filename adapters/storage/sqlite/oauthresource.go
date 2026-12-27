package sqlite

import (
	"context"
	"encoding/json"

	"github.com/imohiyoko/iam/adapters/storage/sqlite/db"
	"github.com/imohiyoko/iam/shared/port"
)

// oauthResources は自前の API（リソースサーバー）の登録（authn_oauth_resources。RFC 8707、ADR 0112）。
type oauthResources struct{ q *db.Queries }

func toOAuthResource(r db.AuthnOauthResource) (port.OAuthResource, error) {
	var p times
	out := port.OAuthResource{ID: r.ID, RealmID: r.RealmID, URI: r.Uri, Name: r.Name, OrgServiceAccounts: r.OrgServiceAccounts != 0,
		CreatedAt: p.at(r.CreatedAt), UpdatedAt: p.at(r.UpdatedAt)}
	if p.err != nil {
		return port.OAuthResource{}, p.err
	}
	for _, f := range []struct {
		raw string
		dst *[]string
	}{{r.Scopes, &out.Scopes}, {r.Clients, &out.Clients}, {r.ServiceAccounts, &out.ServiceAccounts}, {r.IntrospectionClients, &out.IntrospectionClients}} {
		if err := json.Unmarshal([]byte(f.raw), f.dst); err != nil {
			return port.OAuthResource{}, err
		}
	}
	return out, nil
}

func (r oauthResources) Create(ctx context.Context, x port.OAuthResource) error {
	return mapErr(r.q.CreateOAuthResource(ctx, db.CreateOAuthResourceParams{ID: x.ID, RealmID: x.RealmID, Uri: x.URI, Name: x.Name,
		Scopes: jsonList(x.Scopes), Clients: jsonList(x.Clients), ServiceAccounts: jsonList(x.ServiceAccounts), IntrospectionClients: jsonList(x.IntrospectionClients),
		OrgServiceAccounts: boolInt(x.OrgServiceAccounts),
		CreatedAt:          formatTime(x.CreatedAt), UpdatedAt: formatTime(x.UpdatedAt)}))
}

func (r oauthResources) Get(ctx context.Context, realmID, id string) (port.OAuthResource, error) {
	row, err := r.q.GetOAuthResource(ctx, db.GetOAuthResourceParams{RealmID: realmID, ID: id})
	return one(row, err, toOAuthResource)
}

func (r oauthResources) GetByURI(ctx context.Context, realmID, uri string) (port.OAuthResource, error) {
	row, err := r.q.GetOAuthResourceByURI(ctx, db.GetOAuthResourceByURIParams{RealmID: realmID, Uri: uri})
	return one(row, err, toOAuthResource)
}

func (r oauthResources) List(ctx context.Context, realmID string) ([]port.OAuthResource, error) {
	rs, err := r.q.ListOAuthResources(ctx, realmID)
	return rows(rs, err, toOAuthResource)
}

func (r oauthResources) Update(ctx context.Context, x port.OAuthResource) error {
	n, err := r.q.UpdateOAuthResource(ctx, db.UpdateOAuthResourceParams{Uri: x.URI, Name: x.Name, Scopes: jsonList(x.Scopes),
		Clients: jsonList(x.Clients), ServiceAccounts: jsonList(x.ServiceAccounts), IntrospectionClients: jsonList(x.IntrospectionClients),
		OrgServiceAccounts: boolInt(x.OrgServiceAccounts), UpdatedAt: formatTime(x.UpdatedAt), RealmID: x.RealmID, ID: x.ID})
	return affected(n, err, "oauth resource")
}

func (r oauthResources) Delete(ctx context.Context, realmID, id string) error {
	n, err := r.q.DeleteOAuthResource(ctx, db.DeleteOAuthResourceParams{RealmID: realmID, ID: id})
	return affected(n, err, "oauth resource")
}

func (r oauthResources) Count(ctx context.Context) (int, error) {
	n, err := r.q.CountOAuthResources(ctx)
	return int(n), mapErr(err)
}

func (r oauthResources) Purge(ctx context.Context, limit int) (int, error) {
	n, err := r.q.PurgeOAuthResources(ctx, int64(limit))
	return int(n), mapErr(err)
}
