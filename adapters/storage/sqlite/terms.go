package sqlite

import (
	"context"
	"time"

	"github.com/imohiyoko/iam/adapters/storage/sqlite/db"
	"github.com/imohiyoko/iam/shared/port"
)

// terms は規約の版と同意の記録（terms_versions・terms_acceptances。ADR 0154）。
type terms struct{ q *db.Queries }

func toTermsVersion(r db.TermsVersion) (port.TermsVersion, error) {
	var p times
	v := port.TermsVersion{ID: r.ID, PublicID: r.PublicID, RealmID: r.RealmID, Document: r.Document, Version: r.Version, Title: r.Title,
		URL: r.Url, SHA256: r.Sha256, EffectiveAt: p.at(r.EffectiveAt), CreatedBy: r.CreatedBy, CreatedAt: p.at(r.CreatedAt), RetiredAt: p.null(r.RetiredAt)}
	return v, p.err
}

func toTermsAcceptance(r db.TermsAcceptance) (port.TermsAcceptance, error) {
	var p times
	a := port.TermsAcceptance{RealmID: r.RealmID, UserID: r.UserID, VersionID: r.VersionID, AcceptedAt: p.at(r.AcceptedAt)}
	return a, p.err
}

func (r terms) CreateVersion(ctx context.Context, v port.TermsVersion) error {
	return mapErr(r.q.CreateTermsVersion(ctx, db.CreateTermsVersionParams{ID: v.ID, PublicID: v.PublicID, RealmID: v.RealmID, Document: v.Document,
		Version: v.Version, Title: v.Title, Url: v.URL, Sha256: v.SHA256, EffectiveAt: formatTime(v.EffectiveAt), CreatedBy: v.CreatedBy,
		CreatedAt: formatTime(v.CreatedAt), RetiredAt: nullTime(v.RetiredAt)}))
}

func (r terms) GetVersion(ctx context.Context, realmID, publicID string) (port.TermsVersion, error) {
	row, err := r.q.GetTermsVersion(ctx, db.GetTermsVersionParams{RealmID: realmID, PublicID: publicID})
	return one(row, err, toTermsVersion)
}

func (r terms) ListVersions(ctx context.Context, realmID string) ([]port.TermsVersion, error) {
	rs, err := r.q.ListTermsVersions(ctx, realmID)
	return rows(rs, err, toTermsVersion)
}

func (r terms) RetireVersion(ctx context.Context, realmID, id string, at time.Time) error {
	n, err := r.q.RetireTermsVersion(ctx, db.RetireTermsVersionParams{RetiredAt: nullTime(&at), RealmID: realmID, ID: id})
	return affected(n, err, "terms version")
}

func (r terms) Accept(ctx context.Context, a port.TermsAcceptance) (bool, error) {
	n, err := r.q.AcceptTerms(ctx, db.AcceptTermsParams{RealmID: a.RealmID, UserID: a.UserID, VersionID: a.VersionID, AcceptedAt: formatTime(a.AcceptedAt)})
	return n > 0, mapErr(err)
}

func (r terms) ListAcceptances(ctx context.Context, realmID, userID string) ([]port.TermsAcceptance, error) {
	rs, err := r.q.ListTermsAcceptances(ctx, db.ListTermsAcceptancesParams{RealmID: realmID, UserID: userID})
	return rows(rs, err, toTermsAcceptance)
}

func (r terms) MoveAcceptances(ctx context.Context, realmID, fromUserID, toUserID string) (int, error) {
	if fromUserID == toUserID {
		return 0, nil
	}
	rs, err := r.q.ListTermsAcceptances(ctx, db.ListTermsAcceptancesParams{RealmID: realmID, UserID: fromUserID})
	if err != nil {
		return 0, mapErr(err)
	}
	for _, x := range rs {
		if err := r.q.MergeTermsAcceptance(ctx, db.MergeTermsAcceptanceParams{RealmID: realmID, UserID: toUserID, VersionID: x.VersionID,
			AcceptedAt: x.AcceptedAt}); err != nil {
			return 0, mapErr(err)
		}
	}
	n, err := r.q.DeleteTermsAcceptancesByUser(ctx, db.DeleteTermsAcceptancesByUserParams{RealmID: realmID, UserID: fromUserID})
	return int(n), mapErr(err)
}

func (r terms) Count(ctx context.Context) (int, error) {
	v, err := r.q.CountTermsVersions(ctx)
	if err != nil {
		return 0, mapErr(err)
	}
	a, err := r.q.CountTermsAcceptances(ctx)
	return int(v + a), mapErr(err)
}

func (r terms) Purge(ctx context.Context, limit int) (int, error) {
	rs, err := r.q.ListTermsAcceptancesToPurge(ctx, int64(limit))
	if err != nil {
		return 0, mapErr(err)
	}
	for _, x := range rs {
		if err := r.q.DeleteTermsAcceptance(ctx, db.DeleteTermsAcceptanceParams{RealmID: x.RealmID, UserID: x.UserID, VersionID: x.VersionID}); err != nil {
			return 0, mapErr(err)
		}
	}
	// 同意が残っている間は版を消さない（同意は版を参照する）。
	if len(rs) >= limit {
		return len(rs), nil
	}
	n, err := r.q.PurgeTermsVersions(ctx, int64(limit-len(rs)))
	return len(rs) + int(n), mapErr(err)
}
