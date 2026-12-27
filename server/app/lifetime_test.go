package app

import (
	"testing"
	"time"

	"github.com/imohiyoko/iam/authn/method/passkey/passkeytest"
	"github.com/imohiyoko/iam/server/config"
)

// 認証の強さ（AAL）と細かい段階ごとの寿命の上限（ADR 0134）を HTTP で確かめる。

func TestLifetimeClassesByPasskey(t *testing.T) {
	l := newLoginEnvWith(t, func(c *config.Config) {
		c.Server.PublicURL = passkeyOrigin
		c.Passkey.Origins = []string{passkeyOrigin}
		c.Security.Session.ByAAL = map[string]config.LifetimeLimits{
			"aal1": {IdleTimeout: config.Duration(time.Hour)},
			"aal2": {IdleTimeout: config.Duration(24 * time.Hour)},
		}
		c.Security.Session.LifetimeClasses = []config.LifetimeClass{
			{Name: "synced_passkey", AAL: 2, Passkey: config.LifetimePasskey{},
				LifetimeLimits: config.LifetimeLimits{IdleTimeout: config.Duration(3 * time.Hour)}},
			{Name: "device_bound_passkey", AAL: 2, Passkey: config.LifetimePasskey{DeviceBound: true}},
			// プロバイダーは AAGUID で分ける。大文字で書いても同じ（設定の読み込みで小文字にそろえる）。
			{Name: "vendor_passkey", AAL: 2, Passkey: config.LifetimePasskey{AAGUIDs: []string{"4A6C1A2B-0000-4000-8000-00000000000A"}},
				LifetimeLimits: config.LifetimeLimits{IdleTimeout: config.Duration(30 * time.Minute)}},
		}
	}, nil)
	advance := func(d time.Duration) { l.e.deps.Clock.(interface{ Advance(time.Duration) }).Advance(d) }

	_, cookie := l.login(t, "pat@example.com") // メールのコード（AAL1）
	bound := passkeytest.New(passkeyOrigin)
	synced := passkeytest.New(passkeyOrigin)
	synced.Flags |= passkeytest.FlagBE
	branded := passkeytest.New(passkeyOrigin)
	branded.AAGUID = []byte{0x4a, 0x6c, 0x1a, 0x2b, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, 0x0a}
	for _, a := range []*passkeytest.Authenticator{bound, synced, branded} {
		if status, res := l.registerPasskey(t, cookie, a, ""); status != 200 {
			t.Fatalf("register: %d %v", status, res)
		}
	}
	login := func(a *passkeytest.Authenticator) string {
		t.Helper()
		status, res, c := l.passkeyLogin(t, a)
		if status != 200 || c == "" {
			t.Fatalf("passkey login: %d %v", status, res)
		}
		return c
	}
	cb, cs, cv := login(bound), login(synced), login(branded)

	// 40 分：AAGUID の段階（30 分）だけ切れる。
	advance(40 * time.Minute)
	if status, _ := l.me(t, cv); status != 401 {
		t.Fatalf("vendor passkey after 40m: %d", status)
	}
	// さらに 40 分（最後の利用から 80 分）：メールのコードの AAL1（1 時間）も切れる。同期型と端末固定は残る。
	advance(40 * time.Minute)
	if status, _ := l.me(t, cookie); status != 401 {
		t.Fatalf("AAL1 session after 80m: %d", status)
	}
	if status, _ := l.me(t, cs); status != 200 {
		t.Fatalf("synced passkey after 40m idle: %d", status)
	}
	// 同期型（3 時間）は切れ、端末固定（同じ AAL2 の段階で項目を書いていない → AAL2 の 24 時間）は残る。
	advance(4 * time.Hour)
	if status, _ := l.me(t, cs); status != 401 {
		t.Fatalf("synced passkey after 4h: %d", status)
	}
	if status, _ := l.me(t, cb); status != 200 {
		t.Fatalf("device-bound passkey after 4h: %d", status)
	}
}
