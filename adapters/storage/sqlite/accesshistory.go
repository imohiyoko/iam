package sqlite

import (
	"context"
	"errors"
	"math"
	"time"

	"github.com/imohiyoko/iam/adapters/storage/sqlite/db"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/port"
)

// accessHistory は本人に見せるアクセス履歴（authn_access_history。ADR 0132）。
type accessHistory struct{ q *db.Queries }

// accessHistoryUntil は照会の上限を省いたときの値（時刻の文字列はどれもこれより小さい）。
const accessHistoryUntil = "9999-12-31T23:59:59.999999999Z"

func toAccessHistory(r db.AuthnAccessHistory) (port.AccessHistoryEntry, error) {
	var p times
	e := port.AccessHistoryEntry{ID: r.ID, RealmID: r.RealmID, UserID: r.UserID, Seq: r.Seq, Kind: r.Kind, SID: r.Sid,
		ClientID: r.ClientID, Proxy: r.Proxy != 0, Unusual: r.Unusual != 0, Data: r.Data, OccurredAt: p.at(r.OccurredAt)}
	return e, p.err
}

func (r accessHistory) Add(ctx context.Context, e port.AccessHistoryEntry) error {
	return mapErr(r.q.AddAccessHistory(ctx, db.AddAccessHistoryParams{ID: e.ID, RealmID: e.RealmID, UserID: e.UserID, Seq: e.Seq,
		Kind: e.Kind, Sid: e.SID, ClientID: e.ClientID, Proxy: boolInt(e.Proxy), Unusual: boolInt(e.Unusual),
		Data: nonNil(e.Data), OccurredAt: formatTime(e.OccurredAt)}))
}

func (r accessHistory) List(ctx context.Context, q port.AccessHistoryQuery) ([]port.AccessHistoryEntry, error) {
	p := db.ListAccessHistoryParams{RealmID: q.RealmID, UserID: q.UserID, BeforeSeq: math.MaxInt64, Until: accessHistoryUntil,
		Kind: q.Kind, ClientID: q.ClientID, MinProxy: boolInt(q.ProxyOnly), MinUnusual: boolInt(q.UnusualOnly), Lim: int64(q.Limit)}
	if q.BeforeSeq > 0 {
		p.BeforeSeq = q.BeforeSeq
	}
	if !q.Since.IsZero() {
		p.Since = formatTime(q.Since)
	}
	if !q.Until.IsZero() {
		p.Until = formatTime(q.Until)
	}
	rs, err := r.q.ListAccessHistory(ctx, p)
	return rows(rs, err, toAccessHistory)
}

func (r accessHistory) LastBySID(ctx context.Context, realmID, userID, sid, kind string, beforeSeq int64) (port.AccessHistoryEntry, error) {
	row, err := r.q.LastAccessHistoryBySID(ctx, db.LastAccessHistoryBySIDParams{RealmID: realmID, UserID: userID, Sid: sid, Kind: kind,
		BeforeSeq: beforeSeq})
	return one(row, err, toAccessHistory)
}

func (r accessHistory) MaxSeq(ctx context.Context) (int64, error) {
	n, err := r.q.MaxAccessHistorySeq(ctx)
	return n, mapErr(err)
}

func (r accessHistory) PurgeBefore(ctx context.Context, before time.Time, limit int) (int, error) {
	n, err := r.q.PurgeAccessHistoryBefore(ctx, db.PurgeAccessHistoryBeforeParams{Before: formatTime(before), Lim: int64(limit)})
	return int(n), mapErr(err)
}

func (r accessHistory) DeleteByUser(ctx context.Context, realmID, userID string) (int, error) {
	n, err := r.q.DeleteAccessHistoryByUser(ctx, db.DeleteAccessHistoryByUserParams{RealmID: realmID, UserID: userID})
	return int(n), mapErr(err)
}

func (r accessHistory) Count(ctx context.Context) (int, error) {
	n, err := r.q.CountAccessHistory(ctx)
	return int(n), mapErr(err)
}

func (r accessHistory) Purge(ctx context.Context, limit int) (int, error) {
	if err := r.q.DeleteAccessHistoryPosition(ctx); err != nil {
		return 0, mapErr(err)
	}
	n, err := r.q.PurgeAccessHistory(ctx, int64(limit))
	return int(n), mapErr(err)
}

func (r accessHistory) Position(ctx context.Context) (port.AccessHistoryPosition, error) {
	p, err := r.q.GetAccessHistoryPosition(ctx)
	if err = mapErr(err); errors.Is(err, errs.NotFound) {
		return port.AccessHistoryPosition{}, nil
	}
	if err != nil {
		return port.AccessHistoryPosition{}, err
	}
	return port.AccessHistoryPosition{Next: p.Next, FailSeq: p.FailSeq, Failures: int(p.Failures)}, nil
}

func (r accessHistory) SavePosition(ctx context.Context, p port.AccessHistoryPosition) error {
	return mapErr(r.q.SaveAccessHistoryPosition(ctx, db.SaveAccessHistoryPositionParams{Next: p.Next, FailSeq: p.FailSeq,
		Failures: int64(p.Failures)}))
}
