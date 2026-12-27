package sqlite

import (
	"context"
	"encoding/json"
	"math"
	"time"

	"github.com/imohiyoko/iam/adapters/storage/sqlite/db"
	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/port"
)

// 監査ログの照会の索引と、イベントの Webhook の購読（ADR 0100）。

// appendAudit はレコードと照会の索引（audit.IndexOf。ハッシュの対象外）を書く。
func appendAudit(ctx context.Context, q *db.Queries, r audit.Record) error {
	ix, err := audit.IndexOf(r.Payload)
	if err != nil {
		return err
	}
	if err := q.AppendAuditEvent(ctx, db.AppendAuditEventParams{Seq: r.Seq, RealmID: r.RealmID, PrevHash: r.PrevHash, Hash: r.Hash, Payload: r.Payload, KeyID: r.KeyID,
		EventID: ix.EventID, OccurredUnix: ix.Unix, EventType: ix.Type, Result: ix.Result, ActorType: ix.ActorType, ActorID: ix.ActorID,
		OrgID: ix.OrgID}); err != nil {
		return mapErr(err)
	}
	for _, ref := range ix.Refs {
		if err := q.AddAuditRef(ctx, db.AddAuditRefParams{RealmID: r.RealmID, RefID: ref, Seq: r.Seq}); err != nil {
			return mapErr(err)
		}
	}
	return nil
}

// truncateAudit は seq 以下のレコードと索引を消す。
func truncateAudit(ctx context.Context, q *db.Queries, seq int64) error {
	if err := q.TruncateAuditRefs(ctx, seq); err != nil {
		return mapErr(err)
	}
	return mapErr(q.TruncateAuditEvents(ctx, seq))
}

// queryAudit は索引で絞り込む。時刻は秒の単位で境界の秒を含める（呼び出し側がペイロードで確かめ直す）。
func queryAudit(ctx context.Context, q *db.Queries, aq port.AuditQuery) ([]audit.Record, error) {
	p := db.QueryAuditEventsParams{RealmID: aq.RealmID, BeforeSeq: math.MaxInt64, SinceUnix: math.MinInt64, UntilUnix: math.MaxInt64,
		EventType: aq.Type, TypePrefix: aq.TypePrefix, Result: string(aq.Result), ActorType: aq.ActorType, ActorID: aq.ActorID,
		OrgID: aq.OrgID, RefID: aq.IndexRef(), Lim: int64(aq.Limit)}
	if aq.BeforeSeq > 0 {
		p.BeforeSeq = aq.BeforeSeq
	}
	if !aq.Since.IsZero() {
		p.SinceUnix = aq.Since.Unix()
	}
	if !aq.Until.IsZero() {
		p.UntilUnix = aq.Until.Unix()
	}
	rs, err := q.QueryAuditEvents(ctx, p)
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]audit.Record, 0, len(rs))
	for _, r := range rs {
		out = append(out, audit.Record{Seq: r.Seq, RealmID: r.RealmID, PrevHash: r.PrevHash, Hash: r.Hash, Payload: r.Payload, KeyID: r.KeyID})
	}
	return out, nil
}

func auditByEventID(ctx context.Context, q *db.Queries, realmID, eventID string) (audit.Record, error) {
	r, err := q.GetAuditEventByID(ctx, db.GetAuditEventByIDParams{RealmID: realmID, EventID: eventID})
	if err != nil {
		return audit.Record{}, mapErr(err)
	}
	return audit.Record{Seq: r.Seq, RealmID: r.RealmID, PrevHash: r.PrevHash, Hash: r.Hash, Payload: r.Payload, KeyID: r.KeyID}, nil
}

type eventSubs struct{ q *db.Queries }

func toEventSub(r db.SharedEventSubscription) (port.EventSubscription, error) {
	var p times
	s := port.EventSubscription{ID: r.ID, RealmID: r.RealmID, URL: r.Url, PII: r.Pii, Enabled: r.Enabled != 0, SecretCiphertext: r.SecretCiphertext,
		CreatedBy: r.CreatedBy, CreatedAt: p.at(r.CreatedAt), UpdatedAt: p.at(r.UpdatedAt),
		EventSubscriptionDelivery: port.EventSubscriptionDelivery{CursorSeq: r.CursorSeq, Failures: int(r.Failures), NextAttemptAt: p.null(r.NextAttemptAt),
			LastError: r.LastError, LastDeliveredAt: p.null(r.LastDeliveredAt)}}
	if err := json.Unmarshal([]byte(r.EventTypes), &s.EventTypes); err != nil {
		return port.EventSubscription{}, err
	}
	return s, p.err
}

func (r eventSubs) Create(ctx context.Context, s port.EventSubscription) error {
	types, err := enumValues(s.EventTypes)
	if err != nil {
		return err
	}
	return mapErr(r.q.CreateEventSubscription(ctx, db.CreateEventSubscriptionParams{ID: s.ID, RealmID: s.RealmID, Url: s.URL, EventTypes: types,
		Pii: s.PII, Enabled: boolInt(s.Enabled), SecretCiphertext: s.SecretCiphertext, CreatedBy: s.CreatedBy, CreatedAt: formatTime(s.CreatedAt),
		UpdatedAt: formatTime(s.UpdatedAt), CursorSeq: s.CursorSeq, Failures: int64(s.Failures), NextAttemptAt: nullTime(s.NextAttemptAt),
		LastError: s.LastError, LastDeliveredAt: nullTime(s.LastDeliveredAt)}))
}

func (r eventSubs) Get(ctx context.Context, realmID, id string) (port.EventSubscription, error) {
	row, err := r.q.GetEventSubscription(ctx, db.GetEventSubscriptionParams{RealmID: realmID, ID: id})
	return one(row, err, toEventSub)
}

func (r eventSubs) List(ctx context.Context, realmID string) ([]port.EventSubscription, error) {
	rs, err := r.q.ListEventSubscriptions(ctx, realmID)
	return rows(rs, err, toEventSub)
}

func (r eventSubs) Update(ctx context.Context, s port.EventSubscription) error {
	types, err := enumValues(s.EventTypes)
	if err != nil {
		return err
	}
	n, err := r.q.UpdateEventSubscription(ctx, db.UpdateEventSubscriptionParams{Url: s.URL, EventTypes: types, Pii: s.PII, Enabled: boolInt(s.Enabled),
		SecretCiphertext: s.SecretCiphertext, UpdatedAt: formatTime(s.UpdatedAt), RealmID: s.RealmID, ID: s.ID})
	return affected(n, err, "event subscription")
}

func (r eventSubs) SetDelivery(ctx context.Context, realmID, id string, d port.EventSubscriptionDelivery) error {
	n, err := r.q.SetEventSubscriptionDelivery(ctx, db.SetEventSubscriptionDeliveryParams{CursorSeq: d.CursorSeq, Failures: int64(d.Failures),
		NextAttemptAt: nullTime(d.NextAttemptAt), LastError: d.LastError, LastDeliveredAt: nullTime(d.LastDeliveredAt), RealmID: realmID, ID: id})
	return affected(n, err, "event subscription")
}

func (r eventSubs) Delete(ctx context.Context, realmID, id string) error {
	n, err := r.q.DeleteEventSubscription(ctx, db.DeleteEventSubscriptionParams{RealmID: realmID, ID: id})
	return affected(n, err, "event subscription")
}

func (r eventSubs) Due(ctx context.Context, now time.Time, limit int) ([]port.EventSubscription, error) {
	rs, err := r.q.DueEventSubscriptions(ctx, db.DueEventSubscriptionsParams{Now: nullTime(&now), Lim: int64(limit)})
	return rows(rs, err, toEventSub)
}

func (r eventSubs) Count(ctx context.Context) (int, error) {
	n, err := r.q.CountEventSubscriptions(ctx)
	return int(n), mapErr(err)
}

func (r eventSubs) Purge(ctx context.Context, limit int) ([]string, error) {
	ids, err := r.q.PurgeEventSubscriptions(ctx, int64(limit))
	if ids == nil {
		ids = []string{}
	}
	return ids, mapErr(err)
}
