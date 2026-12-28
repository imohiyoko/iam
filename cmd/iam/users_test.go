package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/imohiyoko/iam/authn/userimport"
)

// `iam users import` が Keycloak の書き出しを読み、対応表を書き、もう一度流しても壊れない（ADR 0154）。
func TestUsersImport(t *testing.T) {
	dir := t.TempDir()
	path := func(n string) string { return filepath.Join(dir, n) }
	write := func(n, s string) string {
		t.Helper()
		if err := os.WriteFile(path(n), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return path(n)
	}
	iam := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := run(context.Background(), args, &out, &out)
		return out.String(), err
	}
	if out, err := iam("keys", "generate", "-out", path("keys.json")); err != nil {
		t.Fatal(out, err)
	}
	cfg := write("iam.yaml", fmt.Sprintf(`dev: true
storage: {driver: sqlite, path: %q, auto_migrate: "true"}
ephemeral: {driver: memory}
keystore: {driver: file, path: %q}
event_sink: {driver: stdout}
notifier: {driver: dev}
features: [password, user_import]
`, path("iam.db"), path("keys.json")))
	var users []string
	for i := range 101 { // 束の境目をまたぐ
		users = append(users, fmt.Sprintf(`{"id":"kc-%d","email":"u%d@example.com","emailVerified":true,"enabled":true,"credentials":[{"type":"password",
"secretData":"{\"value\":\"yqSq2SygY1sB4EcH9f2FG0JTMES+wqLsOT5YmiRBplI=\",\"salt\":\"MDEyMzQ1Njc4OWFiY2RlZg==\"}",
"credentialData":"{\"hashIterations\":27500,\"algorithm\":\"pbkdf2-sha256\"}"}]}`, i, i))
	}
	users = append(users, `{"id":"kc-x","email":"x@example.com","emailVerified":false,"enabled":true}`)
	good := write("realm-users-0.json", `{"realm":"shop","users":[`+strings.Join(users[:101], ",")+`]}`)
	bad := write("realm-users-1.json", `{"realm":"shop","users":[`+users[101]+`]}`)

	args := func(more ...string) []string {
		return append([]string{"users", "import", "-config", cfg, "-format", "keycloak"}, more...)
	}
	if out, err := iam(args("-dry-run", good, bad)...); err == nil || !strings.Contains(out, "101 of 102 users importable") {
		t.Fatalf("dry run: %v\n%s", err, out)
	}
	out, err := iam(args("-out", path("map.jsonl"), good)...)
	if err != nil || !strings.Contains(out, "101 of 101 users imported") {
		t.Fatalf("import: %v\n%s", err, out)
	}
	m, err := os.ReadFile(path("map.jsonl"))
	if err != nil || bytes.Count(m, []byte("\n")) != 101 || !bytes.Contains(m, []byte(`"position":101,"external_id":"kc-100","user_id":"`)) ||
		bytes.Contains(m, []byte("@example.com")) {
		t.Fatalf("map: %v\n%s", err, m)
	}
	// もう一度流すと、いる人には触れずに email_exists。
	out, err = iam(args(good, bad)...)
	if err == nil || !strings.Contains(out, "0 of 102 users imported") || !strings.Contains(out, "email_exists") ||
		!strings.Contains(out, "realm-users-1.json:1: email_not_verified") {
		t.Fatalf("again: %v\n%s", err, out)
	}
	// 途中で止まっても、流し直せば対応が揃う。
	if _, err = iam(args("-out", path("again.jsonl"), good)...); err == nil {
		t.Fatal("second import succeeded")
	}
	again, _ := os.ReadFile(path("again.jsonl"))
	if got := bytes.ReplaceAll(again, []byte(`,"error":"email_exists"`), nil); !bytes.Equal(got, m) {
		t.Fatalf("map after a rerun differs:\n%s", again)
	}
	// ファイルの後ろのフラグは、取り込む前に断る。
	late := write("late.json", `{"users":[{"id":"late","email":"late@example.com","emailVerified":true}]}`)
	if _, err := iam(args(late, "-dry-run")...); err == nil {
		t.Fatal("flag after the file accepted")
	}
	if out, err := iam(args(late)...); err != nil || !strings.Contains(out, "1 of 1 users imported") {
		t.Fatalf("late user was already imported: %v\n%s", err, out)
	}
	for _, a := range [][]string{{"users"}, args(), {"users", "import", "-config", cfg, "-format", "csv", good}, args("-out", path("map.jsonl"), good), args(path("none"))} {
		if _, err := iam(a...); err == nil {
			t.Errorf("%v succeeded", a)
		}
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

// 結果を書けなければそこで止まり、同じ人をもう一度取り込みに出さない。
func TestUsersImportResultWriteFails(t *testing.T) {
	name := filepath.Join(t.TempDir(), "users.jsonl")
	if err := os.WriteFile(name, []byte(strings.Repeat(`{"email":"a@example.com","email_verified":true}`+"\n", 250)), 0o600); err != nil {
		t.Fatal(err)
	}
	calls := 0
	im := &importer{stdout: io.Discard, out: json.NewEncoder(failingWriter{}), failed: map[string]int{}, notes: map[string]int{},
		load: func(_ context.Context, es []userimport.Entry) ([]userimport.Result, error) {
			calls++
			return make([]userimport.Result, len(es)), nil
		}}
	if err := im.file(context.Background(), userimport.FormatJSONL, name); err == nil || calls != 1 {
		t.Fatalf("calls = %d, %v", calls, err)
	}
}
