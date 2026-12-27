package app

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"github.com/imohiyoko/iam/authn/org"
	"github.com/imohiyoko/iam/server/config"
	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/feature"
	"github.com/imohiyoko/iam/shared/port"
)

// require_sso を自動でオンにする（ADR 0153）：最初の connection を置いた Org では、SSO でのログインが通り、
// active なメンバー全員が SSO でログインできると確かめられたときにだけオンにする。Org が自分でオフにしたら戻さない。
// 段取りの印の無い（この変更より前に connection を置いた）Org は変えない。
func TestOrgSSOAutoRequire(t *testing.T) {
	l := newLoginEnvWith(t, func(c *config.Config) {
		c.Realm.VerifiedVia = []string{"code", "oauth_provider", "sso", "admin", "invitation"}
		c.Server.PublicURL = "https://iam.example"
		var names []string
		for _, f := range feature.Registered() {
			if f.DefaultEnabled {
				names = append(names, f.Name)
			}
		}
		names = append(names, feature.OrgManagedUsers, feature.OrgLoginPolicy)
		c.Features = &names
	}, feature.Registered())
	dns := &fakeDNS{txt: map[string][]string{}}
	l.a.orgs.Resolver = dns
	idp := newOrgIdP(t)
	l.a.oauth.HTTP = idp.srv.Client()

	tx := func(f func(ctx context.Context, tx port.Tx) error) {
		t.Helper()
		if err := l.a.deps.Storage.Tx(context.Background(), f); err != nil {
			t.Fatal(err)
		}
	}
	settingsOf := func(orgID string) org.Settings {
		t.Helper()
		var st org.Settings
		tx(func(ctx context.Context, tx port.Tx) error {
			o, err := tx.Orgs().GetByPublicID(ctx, l.a.realm.ID, orgID)
			if err == nil {
				st, err = org.SettingsOf(o)
			}
			return err
		})
		return st
	}
	required := func(orgID string) bool {
		st := settingsOf(orgID)
		return st.LoginPolicy != nil && st.LoginPolicy.RequireSSO
	}
	addConnection := func(owner, orgID string) string {
		t.Helper()
		code, out := l.mePost(t, owner, "/v1/me/orgs/"+orgID+"/connections", map[string]any{"issuer": "https://idp.acme.example",
			"authorization_endpoint": "https://idp.acme.example/authorize", "token_endpoint": idp.srv.URL + "/token",
			"client_id": "acme-client", "client_secret": "acme-secret"})
		if code != 201 {
			t.Fatalf("add connection: %d %v", code, out)
		}
		return out["id"].(string)
	}
	sso := func(conn, sub, email string) {
		t.Helper()
		if w := l.ssoLogin(t, idp, conn, sub, email); w.Code != 200 {
			t.Fatalf("sso %s: %d %s", email, w.Code, w.Body)
		}
	}

	_, boss := l.login(t, "boss@acme.example")
	acme := l.sharedOrg(t, boss, "Acme")
	l.verifiedDomain(t, dns, boss, acme, "acme.example")
	conn := addConnection(boss, acme)
	if st := settingsOf(acme); st.RequireSSOAuto != "pending" || required(acme) {
		t.Fatalf("after the first connection: %+v", st)
	}

	// オーナー（個人ユーザー）は SSO でログインできないので、SSO が通ってもオンにしない（締め出さない）。
	sso(conn, "u-sam", "sam@acme.example")
	if required(acme) || settingsOf(acme).RequireSSOAuto != "pending" {
		t.Fatalf("require_sso turned on while the owner cannot use sso: %+v", settingsOf(acme))
	}
	// オーナーは設定を変えても段取りを消さない（require_sso に触れていない）。
	if code, out := l.putSettings(t, boss, acme, map[string]any{"idle_timeout_seconds": 10 * 60}); code != 200 || settingsOf(acme).RequireSSOAuto != "pending" {
		t.Fatalf("other settings: %d %v %+v", code, out, settingsOf(acme))
	}

	// オーナーを SSO でログインできる管理ユーザー（sam）に替え、個人ユーザーのオーナーが抜けたあとなら、次の SSO でオンにする。
	var samID string
	tx(func(ctx context.Context, tx port.Tx) error {
		o, err := tx.Orgs().GetByPublicID(ctx, l.a.realm.ID, acme)
		if err != nil {
			return err
		}
		ms, err := tx.Memberships().ListByOrg(ctx, l.a.realm.ID, o.ID, "", 10)
		if err != nil {
			return err
		}
		for _, m := range ms {
			u, err := tx.Users().Get(ctx, l.a.realm.ID, m.UserID)
			if err != nil {
				return err
			}
			if u.ManagedOrgID == o.ID {
				m.Role, samID = port.OrgOwner, u.ID
			} else {
				m.Status = port.MembershipEnded
			}
			if err := tx.Memberships().Update(ctx, m); err != nil {
				return err
			}
		}
		return nil
	})
	if samID == "" {
		t.Fatal("sam is not a managed member")
	}
	sso(conn, "u-sam", "sam@acme.example")
	if st := settingsOf(acme); !required(acme) || st.RequireSSOAuto != "done" || st.IdleTimeout == nil {
		t.Fatalf("require_sso not turned on: %+v", st)
	}
	if !slices.ContainsFunc(l.auditTypes(t), func(e audit.Event) bool { return e.Type == org.EventRequireSSOAutoEnabled }) {
		t.Fatal("no audit event for the automatic require_sso")
	}

	// Org が自分でオフにしたら、SSO のログインがあっても戻さない。
	w := l.ssoLogin(t, idp, conn, "u-sam", "sam@acme.example")
	sam := sessionOf(w)
	if code, out := l.putSettings(t, sam, acme, map[string]any{}); code != 200 {
		t.Fatalf("turn off: %d %v", code, out)
	}
	sso(conn, "u-sam", "sam@acme.example")
	if required(acme) || settingsOf(acme).RequireSSOAuto != "done" {
		t.Fatalf("require_sso came back: %+v", settingsOf(acme))
	}

	// connection を消して置き直しても、段取りは始め直さない。
	if code, out := l.mePost(t, sam, "/v1/me/orgs/"+acme+"/connections/"+conn+":delete", nil); code != 204 {
		t.Fatalf("remove connection: %d %v", code, out)
	}
	conn = addConnection(sam, acme)
	sso(conn, "u-lee", "lee@acme.example")
	if st := settingsOf(acme); st.RequireSSOAuto != "done" || required(acme) {
		t.Fatalf("re-added connection restarted: %+v", st)
	}

	// 印の無い Org（この変更より前に connection を置いたもの）は、全員が SSO でもオンにしない。
	_, bob := l.login(t, "bob@beta.example")
	beta := l.sharedOrg(t, bob, "Beta")
	l.verifiedDomain(t, dns, bob, beta, "beta.example")
	betaConn := addConnection(bob, beta)
	tx(func(ctx context.Context, tx port.Tx) error {
		o, err := tx.Orgs().GetByPublicID(ctx, l.a.realm.ID, beta)
		if err != nil {
			return err
		}
		if err := tx.Orgs().SetSettings(ctx, l.a.realm.ID, o.ID, nil, l.a.deps.Clock.Now()); err != nil {
			return err
		}
		ms, err := tx.Memberships().ListByOrg(ctx, l.a.realm.ID, o.ID, "", 10)
		for _, m := range ms {
			m.Status = port.MembershipEnded
			if err := tx.Memberships().Update(ctx, m); err != nil {
				return err
			}
		}
		return err
	})
	sso(betaConn, "u-kim", "kim@beta.example")
	sso(betaConn, "u-kim", "kim@beta.example")
	if st := settingsOf(beta); required(beta) || st.RequireSSOAuto != "" {
		t.Fatalf("an org without the mark changed: %+v", st)
	}
	// その Org が最後の connection を消して置き直しても、最初の connection として扱わない。
	w = l.ssoLogin(t, idp, betaConn, "u-kim", "kim@beta.example")
	kim := sessionOf(w)
	var who map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &who)
	kimID, _ := who["user_id"].(string)
	if kim == "" || kimID == "" {
		t.Fatalf("kim login: %d %s", w.Code, w.Body)
	}
	tx(func(ctx context.Context, tx port.Tx) error { // kim を owner にする（設定と connection を触れるように）
		o, err := tx.Orgs().GetByPublicID(ctx, l.a.realm.ID, beta)
		if err != nil {
			return err
		}
		ms, err := tx.Memberships().ListByOrg(ctx, l.a.realm.ID, o.ID, "", 10)
		for _, m := range ms {
			if m.Status == port.MembershipActive {
				m.Role = port.OrgOwner
				if err := tx.Memberships().Update(ctx, m); err != nil {
					return err
				}
			}
		}
		return err
	})
	if code, out := l.mePost(t, kim, "/v1/me/orgs/"+beta+"/connections/"+betaConn+":delete", nil); code != 204 {
		t.Fatalf("remove beta connection: %d %v", code, out)
	}
	betaConn = addConnection(kim, beta)
	sso(betaConn, "u-kim2", "kim2@beta.example")
	tx(func(ctx context.Context, tx port.Tx) error { // SSO で入れない kim を抜き、全員が SSO でログインできる形にする
		o, err := tx.Orgs().GetByPublicID(ctx, l.a.realm.ID, beta)
		if err != nil {
			return err
		}
		ms, err := tx.Memberships().ListByOrg(ctx, l.a.realm.ID, o.ID, "", 10)
		for _, m := range ms {
			if u, err := tx.Users().Get(ctx, l.a.realm.ID, m.UserID); err == nil && u.PublicID == kimID {
				m.Status = port.MembershipEnded
				if err := tx.Memberships().Update(ctx, m); err != nil {
					return err
				}
			}
		}
		return err
	})
	sso(betaConn, "u-kim2", "kim2@beta.example")
	if st := settingsOf(beta); required(beta) || st.RequireSSOAuto != "done" {
		t.Fatalf("an org without the mark restarted on a re-added connection: %+v", st)
	}

	// pending の間に Org が require_sso: false を明示したら、それで決まり（自動ではオンにしない）。
	_, gil := l.login(t, "gil@gamma.example")
	gamma := l.sharedOrg(t, gil, "Gamma")
	l.verifiedDomain(t, dns, gil, gamma, "gamma.example")
	addConnection(gil, gamma)
	if code, out := l.putSettings(t, gil, gamma, map[string]any{"login_policy": map[string]any{"require_sso": false}}); code != 200 {
		t.Fatalf("explicit off: %d %v", code, out)
	}
	if st := settingsOf(gamma); required(gamma) || st.RequireSSOAuto != "done" {
		t.Fatalf("explicit off did not settle: %+v", st)
	}
}
