package memory

import (
	"bytes"
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/port"
)

// accessHistory は本人に見せるアクセス履歴（ADR 0132）。キーは ID。
type accessHistory struct{ t *tx }

func cloneAccessEntry(e port.AccessHistoryEntry) port.AccessHistoryEntry {
	e.Data = bytes.Clone(e.Data)
	return e
}

func (r accessHistory) Add(_ context.Context, e port.AccessHistoryEntry) error {
	for _, x := range r.t.s.accessHistory {
		if x.Seq == e.Seq {
			return nil
		}
	}
	setKey(r.t, r.t.s.accessHistory, e.ID, cloneAccessEntry(e))
	return nil
}

// sorted は条件に合う行を Seq の降順に返す。
func (r accessHistory) sorted(match func(port.AccessHistoryEntry) bool) []port.AccessHistoryEntry {
	var out []port.AccessHistoryEntry
	for _, e := range r.t.s.accessHistory {
		if match(e) {
			out = append(out, cloneAccessEntry(e))
		}
	}
	slices.SortFunc(out, func(a, b port.AccessHistoryEntry) int { return cmp.Compare(b.Seq, a.Seq) })
	return out
}

func (r accessHistory) List(_ context.Context, q port.AccessHistoryQuery) ([]port.AccessHistoryEntry, error) {
	out := r.sorted(func(e port.AccessHistoryEntry) bool {
		return e.RealmID == q.RealmID && e.UserID == q.UserID && (q.BeforeSeq <= 0 || e.Seq < q.BeforeSeq) &&
			(q.Since.IsZero() || !e.OccurredAt.Before(q.Since)) && (q.Until.IsZero() || !e.OccurredAt.After(q.Until)) &&
			(q.Kind == "" || e.Kind == q.Kind) && (q.ClientID == "" || e.ClientID == q.ClientID) &&
			(!q.ProxyOnly || e.Proxy) && (!q.UnusualOnly || e.Unusual)
	})
	if len(out) > q.Limit {
		out = out[:max(q.Limit, 0)]
	}
	return out, nil
}

func (r accessHistory) LastBySID(_ context.Context, realmID, userID, sid, kind string, beforeSeq int64) (port.AccessHistoryEntry, error) {
	out := r.sorted(func(e port.AccessHistoryEntry) bool {
		return e.RealmID == realmID && e.UserID == userID && e.SID == sid && e.Kind == kind && e.Seq < beforeSeq
	})
	if len(out) == 0 {
		return port.AccessHistoryEntry{}, errs.New(errs.KindNotFound, "access history")
	}
	return out[0], nil
}

func (r accessHistory) MaxSeq(context.Context) (int64, error) {
	var n int64
	for _, e := range r.t.s.accessHistory {
		n = max(n, e.Seq)
	}
	return n, nil
}

// purge は条件に合う行を、順 less の先頭から最大 limit 件消す。
func (r accessHistory) purge(limit int, match func(port.AccessHistoryEntry) bool, less func(a, b port.AccessHistoryEntry) int) int {
	var xs []port.AccessHistoryEntry
	for _, e := range r.t.s.accessHistory {
		if match(e) {
			xs = append(xs, e)
		}
	}
	slices.SortFunc(xs, less)
	if len(xs) > limit {
		xs = xs[:max(limit, 0)]
	}
	for _, e := range xs {
		deleteKey(r.t, r.t.s.accessHistory, e.ID)
	}
	return len(xs)
}

func byID(a, b port.AccessHistoryEntry) int { return strings.Compare(a.ID, b.ID) }

func (r accessHistory) PurgeBefore(_ context.Context, before time.Time, limit int) (int, error) {
	return r.purge(limit, func(e port.AccessHistoryEntry) bool { return e.OccurredAt.Before(before) },
		func(a, b port.AccessHistoryEntry) int { return a.OccurredAt.Compare(b.OccurredAt) }), nil
}

func (r accessHistory) DeleteByUser(_ context.Context, realmID, userID string) (int, error) {
	return r.purge(len(r.t.s.accessHistory), func(e port.AccessHistoryEntry) bool { return e.RealmID == realmID && e.UserID == userID }, byID), nil
}

func (r accessHistory) Count(context.Context) (int, error) { return len(r.t.s.accessHistory), nil }

func (r accessHistory) Position(context.Context) (port.AccessHistoryPosition, error) {
	return r.t.s.accessHistoryPosition[""], nil
}

func (r accessHistory) SavePosition(_ context.Context, p port.AccessHistoryPosition) error {
	cur, ok := r.t.s.accessHistoryPosition[""]
	if !ok || p.Next > cur.Next || (p.Next == cur.Next && p.Failures > cur.Failures) {
		setKey(r.t, r.t.s.accessHistoryPosition, "", p)
	}
	return nil
}

func (r accessHistory) Purge(_ context.Context, limit int) (int, error) {
	if _, ok := r.t.s.accessHistoryPosition[""]; ok {
		deleteKey(r.t, r.t.s.accessHistoryPosition, "")
	}
	return r.purge(limit, func(port.AccessHistoryEntry) bool { return true }, byID), nil
}
