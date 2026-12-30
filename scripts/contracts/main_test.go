package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// 一覧がコードと合っていて、代表的な約束が漏れていないこと。
func TestCollect(t *testing.T) {
	got, err := collect("../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"claim id_token sub", "claim id_token org_id", "claim userinfo email", "claim access_token scope", "claim logout_token events",
		"event.details map<any>", "event-type login.succeeded", "event-type user.suspension_started", "event-type device.forgotten",
		"event-type entitlement.granted", "event-type method.sms.code_sent", "event-type app_access.denied", "event-type org.invitation.expired",
		"webhook.notification.notification_id string", "webhook.hook.response.allow bool", "introspection.cnf.jkt string",
		"config.oidc.code_ttl duration", "config.storage.driver string", "command iam operator create -email string", "feature org",
	} {
		if !slices.Contains(got, want) {
			t.Errorf("%q が無い", want)
		}
	}
	for _, l := range got {
		if strings.Contains(l, unresolved) {
			t.Errorf("値の分からない行: %q", l)
		}
	}
	b, err := os.ReadFile("../../" + file)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != header+strings.Join(got, "\n")+"\n" {
		t.Errorf("%s がコードと合っていない。go run ./scripts/contracts で作り直す", file)
	}
}

func TestBreaking(t *testing.T) {
	const doc = "# 記録\n\n## 未公開\n\n- 足した\n- **変更**：A を消した\n\n### 壊れる変更\n\n- B を変えた\n\n## v0.1.0\n\n- **変更**：古い\n"
	if got := breaking(doc); !reflect.DeepEqual(got, []string{"- **変更**：A を消した", "- B を変えた"}) {
		t.Fatalf("breaking = %q", got)
	}
	if got := removed("# x\na 1\nb 2\n", "# y\nb 2\nc 3\n"); !reflect.DeepEqual(got, []string{"a 1"}) {
		t.Fatalf("removed = %q", got)
	}
}

func TestShow(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	git := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("git", args...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	git("init", "-q")
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	git("add", ".")
	git("-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "commit", "-qm", "x")
	if s, err := show("HEAD", "a.txt"); err != nil || s != "a\n" {
		t.Fatalf("show = %q, %v", s, err)
	}
	if s, err := show("HEAD", "none.txt"); err != nil || s != "" {
		t.Fatalf("missing file = %q, %v", s, err)
	}
	if _, err := show("nope", "a.txt"); err == nil {
		t.Fatal("unknown base must fail")
	}
}
