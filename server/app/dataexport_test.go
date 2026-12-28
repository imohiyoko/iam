package app

import (
	"context"
	"encoding/json"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/imohiyoko/iam/authn/session"
	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/server/config"
	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/eventlog"
	"github.com/imohiyoko/iam/shared/feature"
	"github.com/imohiyoko/iam/shared/port"
)

// 本人のデータの書き出し（ADR 0160）。

// notExported は、書き出しに入れない GET /v1/me/… と、その理由。
var notExported = map[string]string{
	"getMySecurityReview":                      "access_history・sessions・devices から作る要約",
	"getMyPersonalAccessTokenPolicy":           "realm の設定",
	"listMyVerifiableCredentialConfigurations": "realm の設定",
	"listMyBackchannelRequests":                "数分で消える承認待ち",
	"listOrgMembers":                           "Org の管理（ほかの人の情報）",
	"getMyOrgSettings":                         "Org の管理",
	"listOrgMemberSuspensions":                 "Org の管理（ほかの人の情報）",
	"listOrgInvitations":                       "Org の管理（ほかの人の情報）",
	"listOrgAuditEvents":                       "Org の管理（ほかの人の情報）",
	"listOrgDomains":                           "Org の管理",
	"listOrgConnections":                       "Org の管理",
	"listMyOrgRoles":                           "Org の管理",
	"listMyOrgRoleBindings":                    "Org の管理（本人の分は role_bindings）",
	"listMyOrgServiceAccounts":                 "Org の管理",
	"getMyOrgServiceAccount":                   "Org の管理",
	"listMyOrgServiceAccountCredentials":       "Org の管理",
	"listMyOrgServiceAccountSuspensions":       "Org の管理",
	"listMyOrgServiceAccountResources":         "Org の管理",
	"listMyOrgAccessReviews":                   "Org の管理（ほかの人の情報）",
	"getMyOrgAccessReview":                     "Org の管理（ほかの人の情報）",
	"listMyOrgAccessReviewItems":               "Org の管理（ほかの人の情報）",
	"listMyOrgGroups":                          "Org の管理（本人の分は groups）",
	"listMyOrgGroupMembers":                    "Org の管理（ほかの人の情報）",
}

// 本人の読める API を足したら、書き出しに入れるか、入れない理由を書くかを決める。
func TestDataExportCoversMyAPI(t *testing.T) {
	b, err := os.ReadFile("../../api/public.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Paths map[string]struct {
			Get struct {
				OperationID string `yaml:"operationId"`
			} `yaml:"get"`
		} `yaml:"paths"`
	}
	if err := yaml.Unmarshal(b, &spec); err != nil {
		t.Fatal(err)
	}
	var ops []string
	for path, p := range spec.Paths {
		if (path == "/v1/me" || strings.HasPrefix(path, "/v1/me/")) && p.Get.OperationID != "" {
			ops = append(ops, p.Get.OperationID)
		}
	}
	if len(ops) < 30 {
		t.Fatalf("read only %d operations: %v", len(ops), ops)
	}
	exported := map[string]bool{}
	for _, x := range exportSections {
		if x.op != "" {
			exported[x.op] = true
		}
	}
	for _, op := range ops {
		if _, skip := notExported[op]; skip == exported[op] {
			t.Errorf("%s: 書き出しの項目（exportSections）か、入れない理由（notExported）のどちらかに置く", op)
		}
	}
	for _, op := range slices.Concat(slices.Sorted(maps.Keys(exported)), slices.Sorted(maps.Keys(notExported))) {
		if !slices.Contains(ops, op) {
			t.Errorf("%s は api/public.yaml に無い", op)
		}
	}
}

func TestDataExport(t *testing.T) {
	l := newProtectEnv(t, []string{feature.DataExport, feature.Terms, feature.AccessHistory, feature.SessionBinding, feature.DeviceRecognition,
		feature.TakeoverResponse, feature.OfflineAccess, feature.PersonalAccessTokens, feature.CustomAttributes, feature.TokenExchange,
		feature.Impersonation}, func(c *config.Config) { c.Security.Login.RateLimit.PerAccount = 3 }, nil)
	advance := l.e.deps.Clock.(interface{ Advance(time.Duration) }).Advance
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	if code, out := l.admin(t, "/v1/admin/terms-versions", owner, termsInput("1", nil)); code != 201 {
		t.Fatalf("terms: %d %v", code, out)
	}
	l.login(t, "sam@example.com")
	_, cookie := l.login(t, "pat@example.com")
	pat := l.userID(t, "pat@example.com")
	org := l.sharedOrg(t, cookie, "Acme")

	if _, me := l.meGet(t, cookie, "/v1/me"); me["data_export"] != true {
		t.Errorf("me: %v", me)
	}
	w := l.do(t, l.a.PublicHandler(), "POST", "/v1/me/data-export", nil, "Cookie", sessionCookie+"="+cookie)
	if w.Code != 200 {
		t.Fatalf("export: %d %s", w.Code, w.Body)
	}
	if cd := w.Header().Get("Content-Disposition"); !strings.HasPrefix(cd, `attachment; filename="iam-data-`) {
		t.Errorf("Content-Disposition = %q", cd)
	}
	if cc := w.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q", cc)
	}
	body := w.Body.String()
	var out struct {
		Format   string                     `json:"format"`
		UserID   string                     `json:"user_id"`
		Sections map[string]json.RawMessage `json:"sections"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Format != "iam-data-export/1" || out.UserID != pat {
		t.Errorf("format %q, user_id %q", out.Format, out.UserID)
	}
	want := []string{"access_history", "activity", "attributes", "device_blocks", "devices", "groups", "impersonation_requests", "methods", "networks",
		"offline_access", "orgs", "personal_access_tokens", "profile", "role_bindings", "sessions", "terms"}
	if got := slices.Sorted(maps.Keys(out.Sections)); !slices.Equal(got, want) {
		t.Errorf("sections = %v, want %v", got, want)
	}
	for section, part := range map[string]string{"profile": "pat@example.com", "methods": "pat@example.com", "terms": "terms_of_service",
		"orgs": org, "activity": "session.created"} {
		if !strings.Contains(string(out.Sections[section]), part) {
			t.Errorf("%s has no %q: %s", section, part, out.Sections[section])
		}
	}
	// ほかの人の情報、セッションの秘密、監査ログの details は入らない。
	for _, s := range []string{"sam@example.com", "root@example.com", cookie, `"details"`} {
		if strings.Contains(body, s) {
			t.Errorf("the export contains %q", s)
		}
	}
	// 本人でない人（運営者）の操作は、記録に入らない。
	if strings.Contains(string(out.Sections["activity"]), "terms.version_created") {
		t.Errorf("activity has the operator's event: %s", out.Sections["activity"])
	}
	// 同じ中身の API と一致する（本人の API の応答をそのまま入れている）。
	_, terms := l.meGet(t, cookie, "/v1/me/terms")
	b, _ := json.Marshal(terms)
	var fromExport map[string]any
	_ = json.Unmarshal(out.Sections["terms"], &fromExport)
	if x, _ := json.Marshal(fromExport); string(x) != string(b) {
		t.Errorf("terms = %s, want %s", x, b)
	}
	var recorded int
	for _, ev := range l.auditTypes(t) {
		if ev.Type == "user.data_exported" {
			recorded++
			if ev.Actor.ID != pat || ev.Details["user_id"] != pat {
				t.Errorf("event = %+v", ev)
			}
		}
	}
	if recorded != 1 {
		t.Errorf("user.data_exported: %d events", recorded)
	}

	// 回数の上限（人ごと）。
	for range 2 {
		l.mePost(t, cookie, "/v1/me/data-export", nil)
	}
	if code, out := l.mePost(t, cookie, "/v1/me/data-export", nil); code != 429 || out["error"] != "rate_limited" {
		t.Errorf("4th export: %d %v", code, out)
	}
	// 直近の本人確認が要る。
	advance(16 * time.Minute)
	if code, out := l.mePost(t, cookie, "/v1/me/data-export", nil); code != 401 || out["error"] != "reauthentication_required" {
		t.Errorf("stale export: %d %v", code, out)
	}
	if code, _ := l.mePost(t, "", "/v1/me/data-export", nil); code != 401 {
		t.Errorf("anonymous export: %d", code)
	}
}

func TestDataExportOff(t *testing.T) {
	l := newProtectEnv(t, nil, nil, nil)
	_, cookie := l.login(t, "pat@example.com")
	if code, _ := l.mePost(t, cookie, "/v1/me/data-export", nil); code != 404 {
		t.Errorf("export while off: %d", code)
	}
	if _, me := l.meGet(t, cookie, "/v1/me"); me["data_export"] != nil {
		t.Errorf("me while off: %v", me)
	}
}

// アクセス履歴は続きまで読み、上限を超えず、切ったことと読めない行の数を示す。
func TestDataExportAccessHistory(t *testing.T) {
	l := newProtectEnv(t, []string{feature.DataExport, feature.AccessHistory}, nil, nil)
	l.login(t, "pat@example.com")
	pub := l.userID(t, "pat@example.com")
	ctx := context.Background()
	var userID string
	err := l.a.deps.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		u, err := tx.Users().GetByPublicID(ctx, l.a.realm.ID, pub)
		if err != nil {
			return err
		}
		userID = u.ID
		for range maxAccessHistoryPage + 4 { // ログインの1件と合わせて 205 件
			if _, err := eventlog.Record(ctx, tx, l.a.deps.Clock, audit.Event{Type: "session.created", Result: audit.ResultSuccess, RealmID: l.a.realm.ID,
				Actor: audit.Actor{Type: "user", ID: pub}, SessionID: "ses_x", IP: "192.0.2.1", Details: map[string]any{"sid": "ses_x"}}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for {
		n, err := l.a.accessHistory.Flush(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			break
		}
	}
	const total = maxAccessHistoryPage + 5
	s := publicServer{a: l.a}
	for _, c := range []struct {
		limit, want int
		truncated   bool
	}{{total + 1, total, false}, {total, total, false}, {total - 1, total - 1, true}, {3, 3, true}} {
		got, err := s.collectAccessHistory(ctx, userID, c.limit)
		if err != nil || len(got.Entries) != c.want || got.Truncated != c.truncated || got.Unreadable != 0 {
			t.Errorf("limit %d: %d entries, truncated %v, unreadable %d, %v", c.limit, len(got.Entries), got.Truncated, got.Unreadable, err)
		}
	}
	err = l.a.deps.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		return tx.AccessHistory().Add(ctx, port.AccessHistoryEntry{ID: "ahe_broken", RealmID: l.a.realm.ID, UserID: userID, Seq: 1_000_000, Kind: "login",
			Data: []byte("broken"), OccurredAt: l.a.deps.Clock.Now()})
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.collectAccessHistory(ctx, userID, total); err != nil || len(got.Entries) != total || got.Truncated || got.Unreadable != 1 {
		t.Errorf("with a broken row: %d entries, truncated %v, unreadable %d, %v", len(got.Entries), got.Truncated, got.Unreadable, err)
	}
}

// authOf は公開 ID が pub のユーザーのセッションの代わり（主体だけを持つ）。
func (l *loginEnv) authOf(t *testing.T, pub string) auth {
	t.Helper()
	var u port.User
	err := l.a.deps.Storage.Tx(t.Context(), func(ctx context.Context, tx port.Tx) (err error) {
		u, err = tx.Users().GetByPublicID(ctx, l.a.realm.ID, pub)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return auth{Validated: session.Validated{RealmID: u.RealmID, PrincipalType: port.PrincipalUser, PrincipalID: u.ID, PublicID: pub}}
}
