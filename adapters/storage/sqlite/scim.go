package sqlite

import (
	"context"
	"database/sql"
	"time"

	"github.com/imohiyoko/iam/adapters/storage/sqlite/db"
	"github.com/imohiyoko/iam/shared/port"
)

// scimResources は SCIM が扱うユーザーと Group（authn_scim_resources。ADR 0137）。
type scimResources struct{ q *db.Queries }

func toSCIMResource(r db.AuthnScimResource) (port.SCIMResource, error) {
	var p times
	x := port.SCIMResource{RealmID: r.RealmID, OrgID: r.OrgID, Kind: port.SCIMKind(r.Kind), ResourceID: r.ResourceID, ExternalID: r.ExternalID.String,
		CreatedAt: p.at(r.CreatedAt), UpdatedAt: p.at(r.UpdatedAt)}
	return x, p.err
}

func nullExternalID(s string) sql.NullString { return sql.NullString{String: s, Valid: s != ""} }

func (r scimResources) Create(ctx context.Context, x port.SCIMResource) error {
	return mapErr(r.q.CreateSCIMResource(ctx, db.CreateSCIMResourceParams{RealmID: x.RealmID, OrgID: x.OrgID, Kind: string(x.Kind), ResourceID: x.ResourceID,
		ExternalID: nullExternalID(x.ExternalID), CreatedAt: formatTime(x.CreatedAt), UpdatedAt: formatTime(x.UpdatedAt)}))
}

func (r scimResources) Get(ctx context.Context, realmID, orgID string, kind port.SCIMKind, resourceID string) (port.SCIMResource, error) {
	row, err := r.q.GetSCIMResource(ctx, db.GetSCIMResourceParams{RealmID: realmID, OrgID: orgID, Kind: string(kind), ResourceID: resourceID})
	return one(row, err, toSCIMResource)
}

func (r scimResources) GetByExternalID(ctx context.Context, realmID, orgID string, kind port.SCIMKind, externalID string) (port.SCIMResource, error) {
	row, err := r.q.GetSCIMResourceByExternalID(ctx, db.GetSCIMResourceByExternalIDParams{RealmID: realmID, OrgID: orgID, Kind: string(kind),
		ExternalID: sql.NullString{String: externalID, Valid: true}})
	return one(row, err, toSCIMResource)
}

func (r scimResources) SetExternalID(ctx context.Context, realmID, orgID string, kind port.SCIMKind, resourceID, externalID string, at time.Time) error {
	n, err := r.q.SetSCIMExternalID(ctx, db.SetSCIMExternalIDParams{ExternalID: nullExternalID(externalID), UpdatedAt: formatTime(at), RealmID: realmID,
		OrgID: orgID, Kind: string(kind), ResourceID: resourceID})
	return affected(n, err, "scim resource")
}

func (r scimResources) List(ctx context.Context, realmID, orgID string, kind port.SCIMKind, offset, limit int) ([]port.SCIMResource, error) {
	rs, err := r.q.ListSCIMResources(ctx, db.ListSCIMResourcesParams{RealmID: realmID, OrgID: orgID, Kind: string(kind), Off: int64(offset), Lim: int64(limit)})
	return rows(rs, err, toSCIMResource)
}

func (r scimResources) Count(ctx context.Context, realmID, orgID string, kind port.SCIMKind) (int, error) {
	n, err := r.q.CountSCIMResources(ctx, db.CountSCIMResourcesParams{RealmID: realmID, OrgID: orgID, Kind: string(kind)})
	return int(n), mapErr(err)
}

func (r scimResources) Delete(ctx context.Context, realmID, orgID string, kind port.SCIMKind, resourceID string) error {
	n, err := r.q.DeleteSCIMResource(ctx, db.DeleteSCIMResourceParams{RealmID: realmID, OrgID: orgID, Kind: string(kind), ResourceID: resourceID})
	return affected(n, err, "scim resource")
}

func (r scimResources) CountAll(ctx context.Context) (int, error) {
	n, err := r.q.CountAllSCIMResources(ctx)
	return int(n), mapErr(err)
}

func (r scimResources) Purge(ctx context.Context, limit int) (int, error) {
	n, err := r.q.PurgeSCIMResources(ctx, int64(limit))
	return int(n), mapErr(err)
}
