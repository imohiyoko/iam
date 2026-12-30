package session_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/imohiyoko/iam/authn/session"
	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/port"
)

// hookedStorage は Tx の始まる直前に before を呼ぶ Storage（書き込みの順番を待つ間に、ほかの Tx が確定した状況を作る）。
type hookedStorage struct {
	port.Storage
	before func()
}

func (s *hookedStorage) Tx(ctx context.Context, fn func(context.Context, port.Tx) error) error {
	s.before()
	return s.Storage.Tx(ctx, fn)
}

// 書き込みの順番を待つ間に失効したセッションは、その検証から断る（判定は順番が来てから行う。ADR 0166）。
func TestValidateSeesRevocationWhileQueued(t *testing.T) {
	k, m, u := setup(t)
	ctx := context.Background()
	is := issue(t, k, m, u, "")
	other := &session.Manager{Storage: k.Storage, Cache: k.Cache, Crypter: k.Crypter, Clock: k.Clock, Config: cfg}
	m.Storage = &hookedStorage{k.Storage, func() {
		if err := other.Revoke(ctx, k.RealmID, is.Session.ID, "", session.ReasonLogout, audit.Actor{Type: "system"}, ""); err != nil {
			t.Error(err)
		}
	}}
	if _, err := m.Validate(ctx, k.RealmID, is.Token); !errors.Is(err, session.ErrInvalid) {
		t.Fatalf("err = %v, want ErrInvalid", err)
	}
}

// 無いセッションと違う秘密のトークンは、書き込みの順番を使わずに断る。
func TestValidateRejectsUnknownTokensWithoutTx(t *testing.T) {
	k, m, u := setup(t)
	is := issue(t, k, m, u, "")
	m.Storage = &hookedStorage{k.Storage, func() { t.Error("Validate started a write transaction") }}
	secret := strings.Repeat("A", 43)
	for _, token := range []string{is.Session.ID + "." + secret, is.Session.ID + "x." + secret} {
		if _, err := m.Validate(context.Background(), k.RealmID, token); !errors.Is(err, session.ErrInvalid) {
			t.Errorf("err = %v, want ErrInvalid", err)
		}
	}
}
