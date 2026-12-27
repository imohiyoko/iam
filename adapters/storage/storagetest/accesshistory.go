package storagetest

import (
	"context"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/imohiyoko/iam/shared/id"
	"github.com/imohiyoko/iam/shared/port"
)

// 本人に見せるアクセス履歴（authn_access_history。ADR 0132）の契約。

func newAccessEntry(realmID, userID string, seq int64, kind, sid string, at time.Time) port.AccessHistoryEntry {
	return port.AccessHistoryEntry{ID: id.NewExternal(id.AccessEntry), RealmID: realmID, UserID: userID, Seq: seq, Kind: kind, SID: sid,
		Data: []byte("ct"), OccurredAt: at}
}

func accessSeqs(es []port.AccessHistoryEntry) []int64 {
	out := []int64{}
	for _, e := range es {
		out = append(out, e.Seq)
	}
	return out
}

func testAccessHistory(t *testing.T, h Harness) {
	s, _ := open(t, h)
	r, r2, u, other := id.New(id.Realm), id.New(id.Realm), id.New(id.User), id.New(id.User)
	var base int64
	var all []port.AccessHistoryEntry
	tx(t, s, func(ctx context.Context, tx port.Tx) error {
		repo := tx.AccessHistory()
		var err error
		if base, err = repo.MaxSeq(ctx); err != nil {
			return err
		}
		login := newAccessEntry(r, u, base+1, "login", "ses_1", T0)
		svc := newAccessEntry(r, u, base+2, "service", "ses_1", T0.Add(time.Minute))
		svc.ClientID = "cli_a"
		proxy := newAccessEntry(r, u, base+3, "service", "", T0.Add(2*time.Minute))
		proxy.ClientID, proxy.Proxy = "cli_b", true
		odd := newAccessEntry(r, u, base+4, "anomaly", "ses_1", T0.Add(3*time.Minute))
		odd.Unusual = true
		login2 := newAccessEntry(r, u, base+5, "login", "ses_1", T0.Add(4*time.Minute))
		all = []port.AccessHistoryEntry{login, svc, proxy, odd, login2,
			newAccessEntry(r, other, base+6, "login", "ses_2", T0), newAccessEntry(r2, u, base+7, "login", "ses_3", T0)}
		for _, e := range all {
			if err := repo.Add(ctx, e); err != nil {
				return err
			}
		}
		// 同じ seq はもう一度足しても何もしない。
		dup := newAccessEntry(r, u, base+1, "service", "ses_9", T0)
		if err := repo.Add(ctx, dup); err != nil {
			return fmt.Errorf("duplicate seq: %w", err)
		}
		if n, err := repo.MaxSeq(ctx); err != nil || n != base+7 {
			return fmt.Errorf("max seq = %d, %v", n, err)
		}
		got, err := repo.List(ctx, port.AccessHistoryQuery{RealmID: r, UserID: u, Limit: 100})
		if err != nil {
			return err
		}
		if want := []int64{base + 5, base + 4, base + 3, base + 2, base + 1}; !reflect.DeepEqual(accessSeqs(got), want) {
			return fmt.Errorf("list = %v, want %v", accessSeqs(got), want)
		}
		if !reflect.DeepEqual(got[3], svc) || !reflect.DeepEqual(got[2], proxy) {
			return fmt.Errorf("round trip = %+v / %+v", got[3], got[2])
		}
		cases := []struct {
			name string
			q    port.AccessHistoryQuery
			want []int64
		}{
			{"limit", port.AccessHistoryQuery{Limit: 2}, []int64{base + 5, base + 4}},
			{"before", port.AccessHistoryQuery{BeforeSeq: base + 4, Limit: 100}, []int64{base + 3, base + 2, base + 1}},
			{"since", port.AccessHistoryQuery{Since: T0.Add(3 * time.Minute), Limit: 100}, []int64{base + 5, base + 4}},
			{"until", port.AccessHistoryQuery{Until: T0.Add(time.Minute), Limit: 100}, []int64{base + 2, base + 1}},
			{"kind", port.AccessHistoryQuery{Kind: "service", Limit: 100}, []int64{base + 3, base + 2}},
			{"client", port.AccessHistoryQuery{ClientID: "cli_a", Limit: 100}, []int64{base + 2}},
			{"proxy", port.AccessHistoryQuery{ProxyOnly: true, Limit: 100}, []int64{base + 3}},
			{"unusual", port.AccessHistoryQuery{UnusualOnly: true, Limit: 100}, []int64{base + 4}},
		}
		for _, c := range cases {
			c.q.RealmID, c.q.UserID = r, u
			got, err := repo.List(ctx, c.q)
			if err != nil {
				return fmt.Errorf("%s: %w", c.name, err)
			}
			if !reflect.DeepEqual(accessSeqs(got), c.want) {
				return fmt.Errorf("%s = %v, want %v", c.name, accessSeqs(got), c.want)
			}
		}
		if e, err := repo.LastBySID(ctx, r, u, "ses_1", "login", base+100); err != nil || e.Seq != base+5 {
			return fmt.Errorf("last by sid = %+v, %v", e, err)
		}
		// 後のログインは写さない（Seq より前の行だけ）。
		if e, err := repo.LastBySID(ctx, r, u, "ses_1", "login", base+5); err != nil || e.Seq != base+1 {
			return fmt.Errorf("last by sid before = %+v, %v", e, err)
		}
		if err := notFound("before the first", second(repo.LastBySID(ctx, r, u, "ses_1", "login", base+1))); err != nil {
			return err
		}
		if err := notFound("other user's sid", second(repo.LastBySID(ctx, r, other, "ses_1", "login", base+100))); err != nil {
			return err
		}
		if err := notFound("missing kind", second(repo.LastBySID(ctx, r, u, "ses_1", "logout", base+100))); err != nil {
			return err
		}
		return nil
	})
	// 保持期間：OccurredAt が前のものから消す。
	tx(t, s, func(ctx context.Context, tx port.Tx) error {
		repo := tx.AccessHistory()
		n, err := repo.PurgeBefore(ctx, T0.Add(time.Minute), 100)
		if err != nil {
			return err
		}
		if n < 3 { // r/u の login、other、r2 の 3 件（ほかの試験の行があればそれ以上）
			return fmt.Errorf("purge before = %d", n)
		}
		got, err := repo.List(ctx, port.AccessHistoryQuery{RealmID: r, UserID: u, Limit: 100})
		if err != nil {
			return err
		}
		if want := []int64{base + 5, base + 4, base + 3, base + 2}; !reflect.DeepEqual(accessSeqs(got), want) {
			return fmt.Errorf("after purge = %v, want %v", accessSeqs(got), want)
		}
		if n, err := repo.DeleteByUser(ctx, r, u); err != nil || n != 4 {
			return fmt.Errorf("delete by user = %d, %v", n, err)
		}
		if got, err := repo.List(ctx, port.AccessHistoryQuery{RealmID: r, UserID: u, Limit: 100}); err != nil || len(got) != 0 {
			return fmt.Errorf("after delete = %v, %v", accessSeqs(got), err)
		}
		return nil
	})
	// 読んだ位置。進むときだけ書き換える。
	tx(t, s, func(ctx context.Context, tx port.Tx) error {
		repo := tx.AccessHistory()
		if p, err := repo.Position(ctx); err != nil || p != (port.AccessHistoryPosition{}) {
			return fmt.Errorf("initial position = %+v, %v", p, err)
		}
		steps := []struct{ save, want port.AccessHistoryPosition }{
			{port.AccessHistoryPosition{Next: 10, FailSeq: 10, Failures: 1}, port.AccessHistoryPosition{Next: 10, FailSeq: 10, Failures: 1}},
			{port.AccessHistoryPosition{Next: 10, FailSeq: 10, Failures: 3}, port.AccessHistoryPosition{Next: 10, FailSeq: 10, Failures: 3}},
			{port.AccessHistoryPosition{Next: 10, FailSeq: 10, Failures: 2}, port.AccessHistoryPosition{Next: 10, FailSeq: 10, Failures: 3}},
			{port.AccessHistoryPosition{Next: 12}, port.AccessHistoryPosition{Next: 12}},
			{port.AccessHistoryPosition{Next: 11, FailSeq: 11, Failures: 5}, port.AccessHistoryPosition{Next: 12}},
		}
		for i, st := range steps {
			if err := repo.SavePosition(ctx, st.save); err != nil {
				return err
			}
			if p, err := repo.Position(ctx); err != nil || p != st.want {
				return fmt.Errorf("step %d: position = %+v, %v; want %+v", i, p, err, st.want)
			}
		}
		return nil
	})
	// 無効化の片付け（位置も消す）。
	tx(t, s, func(ctx context.Context, tx port.Tx) error {
		repo := tx.AccessHistory()
		if err := repo.Add(ctx, newAccessEntry(r, u, base+8, "login", "", T0)); err != nil {
			return err
		}
		for {
			n, err := repo.Purge(ctx, 1)
			if err != nil {
				return err
			}
			if n == 0 {
				break
			}
			if n != 1 {
				return fmt.Errorf("purge = %d", n)
			}
		}
		if n, err := repo.Count(ctx); err != nil || n != 0 {
			return fmt.Errorf("count after purge = %d, %v", n, err)
		}
		if p, err := repo.Position(ctx); err != nil || p != (port.AccessHistoryPosition{}) {
			return fmt.Errorf("position after purge = %+v, %v", p, err)
		}
		return nil
	})
}
