package session_test

import (
	"context"
	"testing"

	"github.com/imohiyoko/iam/authn/session"
	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/port"
)

// interleaved は、最初の View が内容を読み終えた後か、その次の Tx の直前に、ほかの要求の処理を 1 回だけ挟む Storage。
type interleaved struct {
	port.Storage
	afterView, beforeTx func()
}

func once(f *func()) {
	if g := *f; g != nil {
		*f = nil
		g()
	}
}

func (s *interleaved) View(ctx context.Context, fn func(context.Context, port.Tx) error) error {
	err := s.Storage.View(ctx, fn)
	once(&s.afterView)
	return err
}

func (s *interleaved) Tx(ctx context.Context, fn func(context.Context, port.Tx) error) error {
	once(&s.beforeTx)
	return s.Storage.Tx(ctx, fn)
}

// 検証が読んでから結果をキャッシュするまでの間に失効や停止が確定したら、その検証の結果はキャッシュに残さず、次の要求で断る（ADR 0166）。
func TestChangeDuringValidateIsNotCached(t *testing.T) {
	changes := map[string]func(*testing.T, *session.Manager, port.Storage, port.Session){
		"revoke": func(t *testing.T, m *session.Manager, _ port.Storage, s port.Session) {
			if err := m.Revoke(context.Background(), s.RealmID, s.ID, "", session.ReasonLogout, audit.Actor{Type: "system"}, ""); err != nil {
				t.Error(err)
			}
		},
		// 停止はセッションを失効させず、キャッシュを消して判定し直させる。
		"suspend": func(t *testing.T, m *session.Manager, st port.Storage, s port.Session) {
			ctx := context.Background()
			if err := st.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
				return tx.Suspensions().Create(ctx, port.Suspension{ID: "sus_race", RealmID: s.RealmID, TargetType: port.SuspensionTargetUser, TargetID: s.PrincipalID,
					Category: "security_risk", StartsAt: s.AuthenticatedAt, CreatedAt: s.AuthenticatedAt})
			}); err != nil {
				t.Error(err)
			}
			m.Forget(ctx, s.RealmID, s.PrincipalID)
		},
	}
	for name, change := range changes {
		for _, at := range []string{"after the snapshot", "while waiting to write"} {
			t.Run(name+" "+at, func(t *testing.T) {
				k, m, u := setup(t)
				ctx := context.Background()
				is := issue(t, k, m, u, "")
				other := &session.Manager{Storage: k.Storage, Cache: k.Cache, Crypter: k.Crypter, Clock: k.Clock, Config: cfg}
				ran := false
				hook := func() { ran = true; change(t, other, k.Storage, is.Session) }
				st := &interleaved{Storage: k.Storage}
				if at == "after the snapshot" {
					st.afterView = hook
				} else {
					st.beforeTx = hook
				}
				m.Storage = st
				if _, err := m.Validate(ctx, k.RealmID, is.Token); err != nil {
					t.Fatalf("validated before the change: %v", err)
				}
				if !ran {
					t.Fatal("the change did not run")
				}
				if _, err := m.Validate(ctx, k.RealmID, is.Token); err == nil {
					t.Fatal("the session is still valid from the cache")
				}
			})
		}
	}
}
