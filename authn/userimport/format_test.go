package userimport_test

import (
	"reflect"
	"strings"
	"testing"

	"github.com/imohiyoko/iam/authn/userimport"
)

const (
	bcryptHash = "$2b$04$jj/rDQkWWWpn/YQuN0nqOui1MTYupS4DBHp3rt0hhKjG5uskwiXT6"
	keycloak   = `{"id":"r1","realm":"shop","roles":{"realm":[{"name":"users"}]},"users":[
{"id":"u1","username":"a","email":"a@example.com","emailVerified":true,"enabled":true,"credentials":[
 {"type":"otp","secretData":"{\"value\":\"x\"}","credentialData":"{}"},
 {"type":"password","secretData":"{\"value\":\"gAwJW5vx5itn2V9KHlEUjyUCrpDYgKyQf0gMaHGx1h4=\",\"salt\":\"MDEyMzQ1Njc4OWFiY2RlZg==\",\"additionalParameters\":{}}",
  "credentialData":"{\"hashIterations\":2,\"algorithm\":\"argon2\",\"additionalParameters\":{\"hashLength\":[\"32\"],\"memory\":[\"64\"],\"type\":[\"id\"],\"version\":[\"1.3\"],\"parallelism\":[\"1\"]}}"}]},
{"id":"u2","email":"b@example.com","emailVerified":false,"enabled":false,"credentials":[
 {"type":"password","secretData":"{\"value\":\"5bTW2oeyDJyGJPcmEr+mRDE11ghpozWrDGnSNhRXo2ZCu0KHRDiUMAVEGzLJC+oDhRoeIja9J1iLIv9ptDJMfQ==\",\"salt\":\"MDEyMzQ1Njc4OWFiY2RlZg==\"}",
  "credentialData":"{\"hashIterations\":210000,\"algorithm\":\"pbkdf2-sha512\"}"}]},
{"id":"s1","username":"service-account-x","serviceAccountClientId":"x","enabled":true},
{"id":"u3","email":"c@example.com","emailVerified":true,"enabled":true,"requiredActions":["UPDATE_PASSWORD"],"credentials":[
 {"type":"password","secretData":"{\"value\":\"AAAA\",\"salt\":\"AAAA\"}","credentialData":"{\"hashIterations\":5,\"algorithm\":\"argon2\"}"}]},
{"id":"u4","email":"d@example.com","emailVerified":true,"enabled":true,"credentials":[
 {"type":"password","secretData":"{\"value\":\"AAAA\",\"salt\":\"AAAA\"}","credentialData":"{\"hashIterations\":5,\"algorithm\":\"custom\"}"}]},
{"id":"u5","email":"e@example.com","emailVerified":true,"enabled":true}
],"clients":[{"users":[]}]}`
)

func parse(t *testing.T, format, in string) ([]userimport.Item, error) {
	t.Helper()
	var out []userimport.Item
	err := userimport.Parse(format, strings.NewReader(in), func(it userimport.Item) error { out = append(out, it); return nil })
	return out, err
}

func TestParseKeycloak(t *testing.T) {
	got, err := parse(t, userimport.FormatKeycloak, keycloak)
	if err != nil {
		t.Fatal(err)
	}
	want := []userimport.Item{
		{Position: 1, Entry: userimport.Entry{ExternalID: "u1", Email: "a@example.com", EmailVerified: true,
			PasswordHash: "$argon2id$v=19$m=64,t=2,p=1$MDEyMzQ1Njc4OWFiY2RlZg$gAwJW5vx5itn2V9KHlEUjyUCrpDYgKyQf0gMaHGx1h4"},
			Notes: []string{userimport.NoteSecondFactor}},
		{Position: 2, Entry: userimport.Entry{ExternalID: "u2", Email: "b@example.com", Disabled: true,
			PasswordHash: "$pbkdf2-sha512$i=210000$MDEyMzQ1Njc4OWFiY2RlZg$5bTW2oeyDJyGJPcmEr+mRDE11ghpozWrDGnSNhRXo2ZCu0KHRDiUMAVEGzLJC+oDhRoeIja9J1iLIv9ptDJMfQ"}},
		// 仮のパスワードは移さない。
		{Position: 4, Entry: userimport.Entry{ExternalID: "u3", Email: "c@example.com", EmailVerified: true}, Notes: []string{userimport.NoteTemporaryPassword}},
		// 知らない形式を、パスワードなしの人として取り込まない。
		{Position: 5, Entry: userimport.Entry{ExternalID: "u4", Email: "d@example.com", EmailVerified: true, PasswordHash: "unsupported"}},
		{Position: 6, Entry: userimport.Entry{ExternalID: "u5", Email: "e@example.com", EmailVerified: true}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %+v\nwant %+v", got, want)
	}
	for i, code := range []string{"", userimport.CodeUserDisabled, "", "password_hash_unsupported", ""} {
		if c := userimport.Check(got[i].Entry); c != code {
			t.Errorf("Check(%s) = %q, want %q", got[i].Entry.ExternalID, c, code)
		}
	}
}

func TestParseAuth0AndJSONL(t *testing.T) {
	got, err := parse(t, userimport.FormatAuth0, `{"_id":{"$oid":"60425dc43519d90068f82973"},"email_verified":true,"email":"a@example.com","passwordHash":"`+bcryptHash+`","tenant":"t","_tmp_is_unique":true}

{"_id":{"$oid":"2"},"email":"b@example.com","blocked":true}
`)
	want := []userimport.Item{
		{Position: 1, Entry: userimport.Entry{ExternalID: "auth0|60425dc43519d90068f82973", Email: "a@example.com", EmailVerified: true, PasswordHash: bcryptHash}},
		{Position: 3, Entry: userimport.Entry{ExternalID: "auth0|2", Email: "b@example.com", Disabled: true, PasswordHash: "unsupported"}},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("auth0 = %+v, %v", got, err)
	}
	got, err = parse(t, userimport.FormatJSONL, `{"external_id":"1","email":"a@example.com","email_verified":true,"disabled":true,"password_hash":"x"}`)
	if err != nil || len(got) != 1 || got[0].Entry != (userimport.Entry{ExternalID: "1", Email: "a@example.com", EmailVerified: true, Disabled: true, PasswordHash: "x"}) {
		t.Fatalf("jsonl = %+v, %v", got, err)
	}
}

func TestParseErrors(t *testing.T) {
	for name, c := range map[string][2]string{
		"unknown format":     {"csv", ""},
		"jsonl misspelled":   {userimport.FormatJSONL, `{"email":"a@example.com","emailVerified":true}`},
		"jsonl two values":   {userimport.FormatJSONL, `{"email":"a@example.com"} {"email":"secret"}`},
		"jsonl broken":       {userimport.FormatJSONL, `{"password_hash":"secret`},
		"auth0 broken":       {userimport.FormatAuth0, `{"passwordHash":["secret"]}`},
		"keycloak not JSON":  {userimport.FormatKeycloak, `secret`},
		"keycloak array":     {userimport.FormatKeycloak, `[]`},
		"keycloak no users":  {userimport.FormatKeycloak, `{"realm":"x"}`},
		"keycloak bad users": {userimport.FormatKeycloak, `{"users":{"id":"secret"}}`},
		"keycloak bad user":  {userimport.FormatKeycloak, `{"users":[{"email":["secret"]}]}`},
		"keycloak truncated": {userimport.FormatKeycloak, `{"users":[{"id":"secret"}`},
	} {
		// エラーにファイルの中身（ハッシュなど）を出さない。
		if _, err := parse(t, c[0], c[1]); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
