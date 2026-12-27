package manage_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/imohiyoko/iam/authz/check"
	"github.com/imohiyoko/iam/authz/manage"
	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/shared/eventlog"
	"github.com/imohiyoko/iam/shared/port"
)

// 期限付きで持つ権限は、その期限を越えて人にも自分にも渡せない（ADR 0138）。
func TestValidityDoesNotOutliveGranter(t *testing.T) {
	e := newEnv(t, nil)
	e.grant(role.RealmOwner, "owner")
	e.grant(role.RealmSupport, "temp") // ユーザーを作る
	now := e.k.Clock.Now()
	at := func(d time.Duration) *time.Time { return new(now.Add(d)) }
	bind := func(by, to string, p port.Period) (port.RoleBinding, error) {
		var b port.RoleBinding
		err := e.run(func(ctx context.Context, tx port.Tx) error {
			var err error
			b, err = e.s.Bind(ctx, tx, e.realm(), actor(by), role.RealmOwner, target(to), check.Resource{}, nil, p)
			return err
		})
		return b, err
	}
	for _, p := range []port.Period{{Until: at(0)}, {Until: at(-time.Hour)}, {From: at(time.Hour), Until: at(time.Hour)}} {
		_, err := bind("owner", "temp", p)
		wantCode(t, err, "invalid_validity")
	}
	if _, err := bind("owner", "temp", port.Period{Until: at(24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	_, err := bind("temp", "friend", port.Period{})
	wantCode(t, err, "permission_denied")
	_, err = bind("temp", "friend", port.Period{Until: at(25 * time.Hour)})
	wantCode(t, err, "permission_denied")
	if _, err := bind("temp", "friend", port.Period{Until: at(24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	// Group に入れて渡すのも、ロールの中身を足して渡すのも同じ。
	err = e.run(func(ctx context.Context, tx port.Tx) error {
		g, err := e.s.CreateGroup(ctx, tx, e.realm(), actor("owner"), "owners")
		if err != nil {
			return err
		}
		if _, err := e.s.Bind(ctx, tx, e.realm(), actor("owner"), role.RealmOwner,
			manage.Target{Principal: check.Principal{Type: port.PrincipalGroup, ID: g.ID}, PublicID: g.PublicID}, check.Resource{}, nil, port.Period{}); err != nil {
			return err
		}
		if err := e.s.AddMember(ctx, tx, e.realm(), actor("temp"), g, target("friend"), port.Period{Until: at(time.Hour)}); err != nil {
			return err
		}
		return e.s.AddMember(ctx, tx, e.realm(), actor("temp"), g, target("pal"), port.Period{})
	})
	wantCode(t, err, "permission_denied")
	err = e.run(func(ctx context.Context, tx port.Tx) error {
		r, err := e.s.CreateRole(ctx, tx, e.realm(), actor("owner"), "ops", nil)
		if err != nil {
			return err
		}
		_, err = e.s.UpdateRole(ctx, tx, e.realm(), actor("temp"), r, "ops", []string{role.PermUsersCreate})
		return err
	})
	wantCode(t, err, "permission_denied")
}

// 期限付きの realm:owner だけが残る形で、最後の owner を外せない。
func TestLimitedOwnerIsNotTheLastOwner(t *testing.T) {
	e := newEnv(t, nil)
	e.grant(role.RealmOwner, "owner")
	e.grant(role.RealmSupport, "temp")
	err := e.run(func(ctx context.Context, tx port.Tx) error {
		until := e.k.Clock.Now().Add(time.Hour)
		tmp, err := e.s.Bind(ctx, tx, e.realm(), actor("owner"), role.RealmOwner, target("temp"), check.Resource{}, nil, port.Period{Until: &until})
		if err != nil {
			return err
		}
		bs, err := tx.RoleBindings().ListByPrincipal(ctx, e.k.RealmID, port.PrincipalUser, "owner")
		if err != nil {
			return err
		}
		if err := e.s.Unbind(ctx, tx, e.realm(), actor("owner"), bs[0], "pub_owner"); err == nil {
			t.Error("removed the last standing owner")
		} else {
			wantCode(t, err, "last_owner")
		}
		return e.s.Unbind(ctx, tx, e.realm(), actor("owner"), tmp, "pub_temp")
	})
	if err != nil {
		t.Fatal(err)
	}
}

// 期限の来た行は後始末で消え、1回だけ監査ログに残る。後始末の前でも付け直せて、古い予約は新しい行を消さない。
func TestExpiry(t *testing.T) {
	e := newEnv(t, nil)
	e.grant(role.RealmOwner, "owner")
	e.grant(role.RealmSupport, "bob")
	sched := &eventlog.Scheduler{Storage: e.k.Storage, Clock: e.k.Clock, Handlers: map[string]eventlog.Handler{
		eventlog.EventBindingExpired: e.s.ExpireBindingDue, eventlog.EventMemberExpired: e.s.ExpireMemberDue}}
	var g port.Group
	add := func(d time.Duration) {
		t.Helper()
		if err := e.run(func(ctx context.Context, tx port.Tx) error {
			p := port.Period{Until: new(e.k.Clock.Now().Add(d))}
			if g.ID == "" {
				var err error
				if g, err = e.s.CreateGroup(ctx, tx, e.realm(), actor("owner"), "team"); err != nil {
					return err
				}
			}
			if _, err := e.s.Bind(ctx, tx, e.realm(), actor("owner"), role.RealmAdmin, target("bob"), check.Resource{}, nil, p); err != nil {
				return err
			}
			return e.s.AddMember(ctx, tx, e.realm(), actor("owner"), g, target("bob"), p)
		}); err != nil {
			t.Fatal(err)
		}
	}
	// want は後始末を1回動かした後の、出た件数と、残る付与・所属の数。
	want := func(fired, bindings, groups int) {
		t.Helper()
		n, err := sched.Fire(context.Background())
		if err != nil || n != fired {
			t.Fatalf("Fire = %d, %v, want %d", n, err, fired)
		}
		e.k.Tx(t, func(ctx context.Context, tx port.Tx) error {
			bs, err1 := tx.RoleBindings().ListByPrincipal(ctx, e.k.RealmID, port.PrincipalUser, "bob")
			gs, err2 := tx.Groups().ListByMember(ctx, e.k.RealmID, port.PrincipalUser, "bob")
			if len(bs) != bindings+1 || len(gs) != groups { // +1 は期限の無い realm:support
				t.Errorf("bindings = %+v, groups = %+v", bs, gs)
			}
			return errors.Join(err1, err2)
		})
	}
	add(time.Hour)
	want(0, 1, 1)
	e.k.Clock.Advance(time.Hour)
	want(2, 0, 0)
	want(0, 0, 0)

	add(time.Hour)
	e.k.Clock.Advance(time.Hour)
	add(time.Hour) // 期限の来た行を片付けて付け直す
	want(0, 1, 1)  // 古い予約は何も消さない
	e.k.Clock.Advance(time.Hour)
	want(2, 0, 0)
}
