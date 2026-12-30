package session_test

import (
	"context"
	"testing"

	"github.com/imohiyoko/iam/authn/session"
	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/port"
)

// touchHook は、Validate が判定の後に最後の利用の時刻を書く直前に before を 1 回だけ実行する Storage。
type touchHook struct {
	port.Storage
	before func()
}

func (h *touchHook) Tx(ctx context.Context, fn func(context.Context, port.Tx) error) error {
	if b := h.before; b != nil {
		h.before = nil
		b()
	}
	return h.Storage.Tx(ctx, fn)
}

// 判定の後、書き込みの順番を待つ間に失効したセッションは、次の要求から使えない（古い判定をキャッシュに残さない。ADR 0166）。
func TestRevokeWhileValidateWaitsToTouch(t *testing.T) {
	k, m, u := setup(t)
	ctx := context.Background()
	is := issue(t, k, m, u, "")
	revoker := &session.Manager{Storage: k.Storage, Cache: k.Cache, Crypter: k.Crypter, Clock: k.Clock, Config: cfg}
	hook := &touchHook{Storage: k.Storage, before: func() {
		if err := revoker.Revoke(ctx, k.RealmID, is.Session.ID, "", session.ReasonLogout, audit.Actor{Type: "system"}, ""); err != nil {
			t.Error(err)
		}
	}}
	m.Storage = hook
	if _, err := m.Validate(ctx, k.RealmID, is.Token); err != nil {
		t.Fatalf("validated before the revocation: %v", err)
	}
	if hook.before != nil {
		t.Fatal("Validate did not write the last use")
	}
	if _, err := m.Validate(ctx, k.RealmID, is.Token); err == nil {
		t.Fatal("a revoked session is still valid from the cache")
	}
}
