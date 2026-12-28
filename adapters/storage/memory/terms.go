package memory

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"time"

	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/port"
)

// terms は規約の版と同意の記録（ADR 0158）。版のキーは ID。
type terms struct{ t *tx }

type termsKey struct{ realmID, userID, versionID string }

func cloneTermsVersion(v port.TermsVersion) port.TermsVersion {
	if v.RetiredAt != nil {
		at := *v.RetiredAt
		v.RetiredAt = &at
	}
	return v
}

func (r terms) CreateVersion(_ context.Context, v port.TermsVersion) error {
	for _, x := range r.t.s.termsVersions {
		if x.ID == v.ID || (x.RealmID == v.RealmID && (x.PublicID == v.PublicID || (x.Document == v.Document && x.Version == v.Version))) {
			return errs.New(errs.KindConflict, "terms version")
		}
	}
	setKey(r.t, r.t.s.termsVersions, v.ID, cloneTermsVersion(v))
	return nil
}

func (r terms) GetVersion(_ context.Context, realmID, publicID string) (port.TermsVersion, error) {
	for _, x := range r.t.s.termsVersions {
		if x.RealmID == realmID && x.PublicID == publicID {
			return cloneTermsVersion(x), nil
		}
	}
	return port.TermsVersion{}, errs.New(errs.KindNotFound, "terms version")
}

func (r terms) ListVersions(_ context.Context, realmID string) ([]port.TermsVersion, error) {
	var out []port.TermsVersion
	for _, x := range r.t.s.termsVersions {
		if x.RealmID == realmID {
			out = append(out, cloneTermsVersion(x))
		}
	}
	slices.SortFunc(out, func(a, b port.TermsVersion) int {
		return cmp.Or(cmp.Compare(a.Document, b.Document), b.EffectiveAt.Compare(a.EffectiveAt), b.CreatedAt.Compare(a.CreatedAt), cmp.Compare(b.ID, a.ID))
	})
	return out, nil
}

func (r terms) RetireVersion(_ context.Context, realmID, id string, at time.Time) error {
	v, ok := r.t.s.termsVersions[id]
	if !ok || v.RealmID != realmID {
		return errs.New(errs.KindNotFound, "terms version")
	}
	if v.RetiredAt == nil {
		v.RetiredAt = &at
		setKey(r.t, r.t.s.termsVersions, id, v)
	}
	return nil
}

func (r terms) Accept(_ context.Context, a port.TermsAcceptance) (bool, error) {
	k := termsKey{a.RealmID, a.UserID, a.VersionID}
	if _, ok := r.t.s.termsAcceptances[k]; ok {
		return false, nil
	}
	setKey(r.t, r.t.s.termsAcceptances, k, a)
	return true, nil
}

func (r terms) ListAcceptances(_ context.Context, realmID, userID string) ([]port.TermsAcceptance, error) {
	var out []port.TermsAcceptance
	for _, a := range r.t.s.termsAcceptances {
		if a.RealmID == realmID && a.UserID == userID {
			out = append(out, a)
		}
	}
	slices.SortFunc(out, func(a, b port.TermsAcceptance) int {
		return cmp.Or(a.AcceptedAt.Compare(b.AcceptedAt), cmp.Compare(a.VersionID, b.VersionID))
	})
	return out, nil
}

func (r terms) MoveAcceptances(ctx context.Context, realmID, fromUserID, toUserID string) (int, error) {
	if fromUserID == toUserID {
		return 0, nil
	}
	as, err := r.ListAcceptances(ctx, realmID, fromUserID)
	if err != nil {
		return 0, err
	}
	for _, a := range as {
		deleteKey(r.t, r.t.s.termsAcceptances, termsKey{realmID, fromUserID, a.VersionID})
		a.UserID = toUserID
		k := termsKey{realmID, toUserID, a.VersionID}
		if cur, ok := r.t.s.termsAcceptances[k]; !ok || a.AcceptedAt.Before(cur.AcceptedAt) {
			setKey(r.t, r.t.s.termsAcceptances, k, a)
		}
	}
	return len(as), nil
}

func (r terms) deleteByUser(realmID, userID string) {
	for _, k := range slices.Collect(maps.Keys(r.t.s.termsAcceptances)) {
		if k.realmID == realmID && k.userID == userID {
			deleteKey(r.t, r.t.s.termsAcceptances, k)
		}
	}
}

func (r terms) Count(context.Context) (int, error) {
	return len(r.t.s.termsVersions) + len(r.t.s.termsAcceptances), nil
}

func (r terms) Purge(_ context.Context, limit int) (int, error) {
	n := 0
	for _, k := range slices.Collect(maps.Keys(r.t.s.termsAcceptances)) {
		if n >= limit {
			return n, nil
		}
		deleteKey(r.t, r.t.s.termsAcceptances, k)
		n++
	}
	for _, k := range slices.Collect(maps.Keys(r.t.s.termsVersions)) {
		if n >= limit {
			return n, nil
		}
		deleteKey(r.t, r.t.s.termsVersions, k)
		n++
	}
	return n, nil
}
