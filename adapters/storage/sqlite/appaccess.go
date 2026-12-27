package sqlite

import (
	"context"

	"github.com/imohiyoko/iam/adapters/storage/sqlite/db"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/port"
)

// appAccess は連携先ごとに使える会社・Group・人の絞り込み（authn_app_access・authn_app_access_subjects。ADR 0149）。
type appAccess struct{ q *db.Queries }

func (r appAccess) Get(ctx context.Context, realmID string, app port.AppRef) (port.AppAccess, error) {
	x, err := r.q.GetAppAccess(ctx, db.GetAppAccessParams{RealmID: realmID, Kind: string(app.Kind), AppID: app.ID})
	if err != nil {
		return port.AppAccess{}, mapErr(err)
	}
	ss, err := r.q.ListAppAccessSubjects(ctx, db.ListAppAccessSubjectsParams{RealmID: realmID, Kind: string(app.Kind), AppID: app.ID})
	if err != nil {
		return port.AppAccess{}, mapErr(err)
	}
	var p times
	out := port.AppAccess{RealmID: realmID, App: app, Subjects: make([]port.AppSubject, 0, len(ss)), CreatedAt: p.at(x.CreatedAt), UpdatedAt: p.at(x.UpdatedAt)}
	for _, s := range ss {
		out.Subjects = append(out.Subjects, port.AppSubject{Type: port.AppSubjectType(s.SubjectType), ID: s.SubjectID})
	}
	return out, p.err
}

func (r appAccess) Put(ctx context.Context, a port.AppAccess) error {
	kind := string(a.App.Kind)
	if err := r.q.PutAppAccess(ctx, db.PutAppAccessParams{RealmID: a.RealmID, Kind: kind, AppID: a.App.ID, CreatedAt: formatTime(a.CreatedAt),
		UpdatedAt: formatTime(a.UpdatedAt)}); err != nil {
		return mapErr(err)
	}
	if err := r.q.DeleteAppAccessSubjects(ctx, db.DeleteAppAccessSubjectsParams{RealmID: a.RealmID, Kind: kind, AppID: a.App.ID}); err != nil {
		return mapErr(err)
	}
	for _, s := range a.Subjects {
		if err := r.add(ctx, a.RealmID, kind, a.App.ID, s); err != nil {
			return err
		}
	}
	return nil
}

func (r appAccess) add(ctx context.Context, realmID, kind, appID string, s port.AppSubject) error {
	return mapErr(r.q.AddAppAccessSubject(ctx, db.AddAppAccessSubjectParams{RealmID: realmID, Kind: kind, AppID: appID, SubjectType: string(s.Type),
		SubjectID: s.ID}))
}

func (r appAccess) Delete(ctx context.Context, realmID string, app port.AppRef) error {
	if err := r.q.DeleteAppAccessSubjects(ctx, db.DeleteAppAccessSubjectsParams{RealmID: realmID, Kind: string(app.Kind), AppID: app.ID}); err != nil {
		return mapErr(err)
	}
	n, err := r.q.DeleteAppAccess(ctx, db.DeleteAppAccessParams{RealmID: realmID, Kind: string(app.Kind), AppID: app.ID})
	if err != nil {
		return mapErr(err)
	}
	if n == 0 {
		return errs.New(errs.KindNotFound, "app access")
	}
	return nil
}

func (r appAccess) MoveSubject(ctx context.Context, realmID string, from, to port.AppSubject) (int, error) {
	if from == to {
		return 0, nil
	}
	xs, err := r.q.ListAppAccessBySubject(ctx, db.ListAppAccessBySubjectParams{RealmID: realmID, SubjectType: string(from.Type), SubjectID: from.ID})
	if err != nil {
		return 0, mapErr(err)
	}
	for _, x := range xs {
		if err := r.add(ctx, realmID, x.Kind, x.AppID, to); err != nil {
			return 0, err
		}
	}
	return r.DeleteSubject(ctx, realmID, from)
}

func (r appAccess) DeleteSubject(ctx context.Context, realmID string, s port.AppSubject) (int, error) {
	n, err := r.q.DeleteAppAccessBySubject(ctx, db.DeleteAppAccessBySubjectParams{RealmID: realmID, SubjectType: string(s.Type), SubjectID: s.ID})
	return int(n), mapErr(err)
}

func (r appAccess) Count(ctx context.Context, kind port.AppKind) (int, error) {
	n, err := r.q.CountAppAccess(ctx, string(kind))
	return int(n), mapErr(err)
}

func (r appAccess) Purge(ctx context.Context, kind port.AppKind, limit int) (int, error) {
	xs, err := r.q.ListAppAccessByKind(ctx, db.ListAppAccessByKindParams{Kind: string(kind), Lim: int64(limit)})
	if err != nil {
		return 0, mapErr(err)
	}
	for _, x := range xs {
		if err := r.Delete(ctx, x.RealmID, port.AppRef{Kind: port.AppKind(x.Kind), ID: x.AppID}); err != nil {
			return 0, err
		}
	}
	return len(xs), nil
}
