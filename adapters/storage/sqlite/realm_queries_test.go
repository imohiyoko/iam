package sqlite

import (
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// realmFreeTables は realm_id を持たない表と、その理由。
var realmFreeTables = map[string]string{
	"authn_realms":                  "realm そのもの",
	"authn_user_data_keys":          "ユーザーの ID で引く鍵（ユーザーは realm で絞って引き当てた後）",
	"authz_group_members":           "Group の ID で引く（Group は realm で絞って引き当てた後）",
	"authn_access_history_position": "写す処理がどこまで進んだか。入れた先で 1 つ",
	"shared_audit_checkpoint":       "監査ログのチェーンは入れた先で 1 本",
	"shared_audit_client_keys":      "監査ログの鍵。チェーンと同じ",
	"shared_installed_features":     "フィーチャーの台帳。入れた先で 1 つ",
	"shared_outbox":                 "外に送る順番待ち。中身は送る先ごとの処理が realm を読む",
}

// allRealmQueries は、realm で絞らずに読み書きする問い合わせと、その理由。API の要求から realm を決めずに呼ばないもの。
// 名前が Count・Purge で始まるもの（フィーチャーのデータの数と削除。入れた先の全体が対象）は、ここに書かなくてよい。
var allRealmQueries = map[string]string{
	"GetRealmByHost":                    "ホスト名から realm を決める",
	"ListRealmHosts":                    "起動のときに、ホスト名と realm の対応を読む",
	"LastAuditEvent":                    "監査ログのチェーンの末尾",
	"ScanAuditEvents":                   "監査ログのチェーンの検証",
	"TruncateAuditEvents":               "保持期間を過ぎた監査ログの削除",
	"TruncateAuditRefs":                 "同じく索引の削除",
	"MaxAccessHistorySeq":               "アクセスの記録を写す位置",
	"DeleteEndedSessions":               "終わったセッションの掃除",
	"DeleteExpiredServiceAccountTokens": "期限の切れたトークンの掃除",
	"DeleteFiredScheduledEvents":        "済んだ予約の掃除",
	"DueScheduledEvents":                "時刻の来た予約。処理は予約の realm で行う",
	"DueEventSubscriptions":             "送る時刻の来た Webhook。送る中身は購読の realm で絞る",
	"DuePushSSFStreams":                 "送る時刻の来た SSF のストリーム。同じく",
	"ListOrgDomainsToRecheck":           "DNS を確かめ直すドメイン。処理はドメインの realm で行う",
	"ReleaseManagedUsers":               "管理ユーザーのフィーチャーのデータの削除",
	"ListAppAccessByKind":               "アプリを使える人のフィーチャーのデータの削除",
	"ListTermsAcceptancesToPurge":       "規約のフィーチャーのデータの削除",
	"DeleteSSFStreamSubjects":           "realm で絞ったストリームの削除に続けて、その ID の分を消す",
	"DeleteSSFPollEvents":               "同じく",
}

var (
	sqlComment  = regexp.MustCompile(`--[^\n]*`)
	createTable = regexp.MustCompile(`(?s)CREATE TABLE (?:IF NOT EXISTS )?(\w+)\s*\((.*?)\n\)`)
	renameTable = regexp.MustCompile(`ALTER TABLE (\w+) RENAME TO (\w+)`)
	dropTable   = regexp.MustCompile(`DROP TABLE (?:IF EXISTS )?(\w+)`)
	addColumn   = regexp.MustCompile(`ALTER TABLE (\w+) ADD COLUMN (\w+)`)
	usedTable   = regexp.MustCompile(`(?:FROM|JOIN|UPDATE|INTO)\s+(\w+)`)
	realmColumn = regexp.MustCompile(`\brealm_id\b`)
	realmBound  = regexp.MustCompile(`\brealm_id\s*(?:=|IN)\s*\(?\s*(?:\?|@|sqlc\.(?:arg|narg|slice)\()`)
	union       = regexp.MustCompile(`\bUNION\b`)
	statement   = regexp.MustCompile(`(?m)^(?:CREATE TABLE|ALTER TABLE|DROP TABLE)`)
)

// realm に属する表の問い合わせは、必ず realm で絞る（design.md 12 章、13.5）。絞らないものは allRealmQueries に理由を書く。
// PostgreSQL の問い合わせはここから作る（cmd/pgport）ので、SQLite の側だけを確かめる。
func TestQueriesAreBoundToRealm(t *testing.T) {
	tables := map[string]string{}
	files, err := filepath.Glob("migrations/*.sql")
	if err != nil || len(files) == 0 {
		t.Fatalf("migrations: %v", err)
	}
	slices.Sort(files)
	for _, f := range files {
		up, _, _ := strings.Cut(read(t, f), "-- +goose Down")
		up = sqlComment.ReplaceAllString(up, "")
		// 文の順に当てる（作り直しは、新しい名前で作り、古いものを消してから名前を変える）。
		starts := statement.FindAllStringIndex(up, -1)
		for i, s := range starts {
			end := len(up)
			if i+1 < len(starts) {
				end = starts[i+1][0]
			}
			stmt := up[s[0]:end]
			if m := createTable.FindStringSubmatch(stmt); m != nil {
				tables[m[1]] = m[2]
			} else if m := renameTable.FindStringSubmatch(stmt); m != nil {
				tables[m[2]] = tables[m[1]]
				delete(tables, m[1])
			} else if m := dropTable.FindStringSubmatch(stmt); m != nil {
				delete(tables, m[1])
			} else if m := addColumn.FindStringSubmatch(stmt); m != nil {
				tables[m[1]] += "\n" + m[2]
			}
		}
	}
	inRealm := map[string]bool{}
	for name, body := range tables {
		inRealm[name] = realmColumn.MatchString(body)
		if _, ok := realmFreeTables[name]; ok == inRealm[name] {
			t.Errorf("table %s: realm_id = %v, listed in realmFreeTables = %v", name, inRealm[name], ok)
		}
	}
	for name := range realmFreeTables {
		if _, ok := tables[name]; !ok {
			t.Errorf("realmFreeTables lists %s, which does not exist", name)
		}
	}

	files, err = filepath.Glob("queries/*.sql")
	if err != nil || len(files) == 0 {
		t.Fatalf("queries: %v", err)
	}
	unused, checked := maps.Clone(allRealmQueries), 0
	for _, f := range files {
		for _, q := range strings.Split("\n"+read(t, f), "\n-- name: ")[1:] {
			head, body, _ := strings.Cut(q, "\n")
			name, _, _ := strings.Cut(head, " ")
			body = sqlComment.ReplaceAllString(body, "")
			// UNION の枝は別々に読むので、枝ごとに確かめる（片方だけが絞っていても通さない）。
			used, bound := false, true
			for i, part := range union.Split(body, -1) {
				if !slices.ContainsFunc(usedTable.FindAllStringSubmatch(part, -1), func(m []string) bool { return inRealm[m[1]] }) {
					continue
				}
				used = true
				if i == 0 && strings.HasPrefix(strings.TrimSpace(body), "INSERT") {
					bound = bound && realmColumn.MatchString(part) // 入れる列に realm_id がある
				} else {
					bound = bound && realmBound.MatchString(part)
				}
			}
			if !used {
				continue
			}
			checked++
			_, listed := allRealmQueries[name]
			delete(unused, name)
			switch {
			case bound && listed:
				t.Errorf("%s: %s is bound to a realm; remove it from allRealmQueries", f, name)
			case !bound && !listed && !strings.HasPrefix(name, "Count") && !strings.HasPrefix(name, "Purge"):
				t.Errorf("%s: %s reads or writes a table of a realm without realm_id = ?", f, name)
			}
		}
	}
	for name := range unused {
		t.Errorf("allRealmQueries lists %s, which does not exist", name)
	}
	if checked < 400 {
		t.Fatalf("only %d queries checked; the parser is broken", checked)
	}
}

func read(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name) // #nosec G304 -- リポジトリの中のファイル
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
