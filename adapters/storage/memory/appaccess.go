package memory

import (
	"cmp"
	"context"
	"slices"

	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/port"
)

// 連携先ごとに使える会社・Group・人の絞り込み（ADR 0149）。

type appAccess struct{ t *tx }

type appAccessKey struct {
	realmID string
	app     port.AppRef
}

func sortSubjects(ss []port.AppSubject) []port.AppSubject {
	out := append([]port.AppSubject{}, ss...)
	slices.SortFunc(out, func(a, b port.AppSubject) int { return cmp.Or(cmp.Compare(a.Type, b.Type), cmp.Compare(a.ID, b.ID)) })
	return slices.Compact(out)
}

func (r appAccess) Get(_ context.Context, realmID string, app port.AppRef) (port.AppAccess, error) {
	a, ok := r.t.s.appAccess[appAccessKey{realmID, app}]
	if !ok {
		return port.AppAccess{}, errs.New(errs.KindNotFound, "app access")
	}
	a.Subjects = append([]port.AppSubject{}, a.Subjects...)
	return a, nil
}

func (r appAccess) Put(_ context.Context, a port.AppAccess) error {
	k := appAccessKey{a.RealmID, a.App}
	if old, ok := r.t.s.appAccess[k]; ok {
		a.CreatedAt = old.CreatedAt
	}
	a.Subjects = sortSubjects(a.Subjects)
	setKey(r.t, r.t.s.appAccess, k, a)
	return nil
}

func (r appAccess) Delete(_ context.Context, realmID string, app port.AppRef) error {
	k := appAccessKey{realmID, app}
	if _, ok := r.t.s.appAccess[k]; !ok {
		return errs.New(errs.KindNotFound, "app access")
	}
	deleteKey(r.t, r.t.s.appAccess, k)
	return nil
}

// replace は相手 from をすべての連携先から外し、to があれば代わりに足す。
func (r appAccess) replace(realmID string, from port.AppSubject, to *port.AppSubject) int {
	n := 0
	for k, a := range r.t.s.appAccess {
		if k.realmID != realmID || !slices.Contains(a.Subjects, from) {
			continue
		}
		ss := slices.DeleteFunc(slices.Clone(a.Subjects), func(s port.AppSubject) bool { return s == from })
		if to != nil {
			ss = append(ss, *to)
		}
		a.Subjects = sortSubjects(ss)
		setKey(r.t, r.t.s.appAccess, k, a)
		n++
	}
	return n
}

func (r appAccess) MoveSubject(_ context.Context, realmID string, from, to port.AppSubject) (int, error) {
	if from == to {
		return 0, nil
	}
	return r.replace(realmID, from, &to), nil
}

func (r appAccess) DeleteSubject(_ context.Context, realmID string, s port.AppSubject) (int, error) {
	return r.replace(realmID, s, nil), nil
}

func (r appAccess) keys(kind port.AppKind) []appAccessKey {
	var ks []appAccessKey
	for k := range r.t.s.appAccess {
		if k.app.Kind == kind {
			ks = append(ks, k)
		}
	}
	slices.SortFunc(ks, func(a, b appAccessKey) int {
		return cmp.Or(cmp.Compare(a.realmID, b.realmID), cmp.Compare(a.app.ID, b.app.ID))
	})
	return ks
}

func (r appAccess) Count(_ context.Context, kind port.AppKind) (int, error) {
	return len(r.keys(kind)), nil
}

func (r appAccess) Purge(_ context.Context, kind port.AppKind, limit int) (int, error) {
	ks := r.keys(kind)
	if limit >= 0 && len(ks) > limit {
		ks = ks[:limit]
	}
	for _, k := range ks {
		deleteKey(r.t, r.t.s.appAccess, k)
	}
	return len(ks), nil
}
