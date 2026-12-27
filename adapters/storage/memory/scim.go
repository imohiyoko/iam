package memory

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/port"
)

// SCIM が扱うユーザーと Group（ADR 0137）。

type scimResources struct{ t *tx }

func scimKey(realmID, orgID string, kind port.SCIMKind, resourceID string) string {
	return strings.Join([]string{realmID, orgID, string(kind), resourceID}, "\x00")
}

func (r scimResources) sorted(ok func(port.SCIMResource) bool) []port.SCIMResource {
	out := []port.SCIMResource{}
	for _, x := range r.t.s.scimResources {
		if ok(x) {
			out = append(out, x)
		}
	}
	slices.SortFunc(out, func(a, b port.SCIMResource) int {
		return cmp.Or(a.CreatedAt.Compare(b.CreatedAt), strings.Compare(a.ResourceID, b.ResourceID))
	})
	return out
}

func (r scimResources) in(realmID, orgID string, kind port.SCIMKind) []port.SCIMResource {
	return r.sorted(func(x port.SCIMResource) bool { return x.RealmID == realmID && x.OrgID == orgID && x.Kind == kind })
}

// free は externalID を self 以外が使っていないか。
func (r scimResources) free(realmID, orgID string, kind port.SCIMKind, externalID, self string) error {
	for _, x := range r.in(realmID, orgID, kind) {
		if externalID != "" && x.ExternalID == externalID && x.ResourceID != self {
			return errs.New(errs.KindConflict, "scim external id exists")
		}
	}
	return nil
}

func (r scimResources) Create(_ context.Context, x port.SCIMResource) error {
	k := scimKey(x.RealmID, x.OrgID, x.Kind, x.ResourceID)
	if _, ok := r.t.s.scimResources[k]; ok {
		return errs.New(errs.KindConflict, "scim resource exists")
	}
	if err := r.free(x.RealmID, x.OrgID, x.Kind, x.ExternalID, x.ResourceID); err != nil {
		return err
	}
	setKey(r.t, r.t.s.scimResources, k, x)
	return nil
}

func (r scimResources) Get(_ context.Context, realmID, orgID string, kind port.SCIMKind, resourceID string) (port.SCIMResource, error) {
	x, ok := r.t.s.scimResources[scimKey(realmID, orgID, kind, resourceID)]
	if !ok {
		return port.SCIMResource{}, errs.New(errs.KindNotFound, "scim resource")
	}
	return x, nil
}

func (r scimResources) GetByExternalID(_ context.Context, realmID, orgID string, kind port.SCIMKind, externalID string) (port.SCIMResource, error) {
	for _, x := range r.in(realmID, orgID, kind) {
		if externalID != "" && x.ExternalID == externalID {
			return x, nil
		}
	}
	return port.SCIMResource{}, errs.New(errs.KindNotFound, "scim resource")
}

func (r scimResources) SetExternalID(ctx context.Context, realmID, orgID string, kind port.SCIMKind, resourceID, externalID string, at time.Time) error {
	x, err := r.Get(ctx, realmID, orgID, kind, resourceID)
	if err != nil {
		return err
	}
	if err := r.free(realmID, orgID, kind, externalID, resourceID); err != nil {
		return err
	}
	x.ExternalID, x.UpdatedAt = externalID, at
	setKey(r.t, r.t.s.scimResources, scimKey(realmID, orgID, kind, resourceID), x)
	return nil
}

func (r scimResources) List(_ context.Context, realmID, orgID string, kind port.SCIMKind, offset, limit int) ([]port.SCIMResource, error) {
	xs := r.in(realmID, orgID, kind)
	xs = xs[min(offset, len(xs)):]
	return xs[:min(limit, len(xs))], nil
}

func (r scimResources) Count(_ context.Context, realmID, orgID string, kind port.SCIMKind) (int, error) {
	return len(r.in(realmID, orgID, kind)), nil
}

func (r scimResources) Delete(ctx context.Context, realmID, orgID string, kind port.SCIMKind, resourceID string) error {
	if _, err := r.Get(ctx, realmID, orgID, kind, resourceID); err != nil {
		return err
	}
	deleteKey(r.t, r.t.s.scimResources, scimKey(realmID, orgID, kind, resourceID))
	return nil
}

func (r scimResources) CountAll(context.Context) (int, error) { return len(r.t.s.scimResources), nil }

func (r scimResources) Purge(_ context.Context, limit int) (int, error) {
	xs := r.sorted(func(port.SCIMResource) bool { return true })
	xs = xs[:min(limit, len(xs))]
	for _, x := range xs {
		deleteKey(r.t, r.t.s.scimResources, scimKey(x.RealmID, x.OrgID, x.Kind, x.ResourceID))
	}
	return len(xs), nil
}
