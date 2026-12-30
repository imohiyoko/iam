package passkey_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"testing"

	"github.com/imohiyoko/iam/authn/credential"
	"github.com/imohiyoko/iam/authn/method/passkey"
	"github.com/imohiyoko/iam/authn/method/passkey/passkeytest"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/port"
)

// WebAuthn の Relying Party が確かめること（Web Authentication Level 3 の 7.1 と 7.2）を、1 手順ずつ破った応答で確かめる。
// 公式の適合試験（FIDO Conformance Tools のサーバーの試験）と同じ観点（docs/webauthn-conformance.md）。署名の前に書き換えるので、
// 署名は正しく、その手順の確かめだけが応答を断る。

type edit func(a *passkeytest.Authenticator)

func clientData(key string, value any) edit {
	return func(a *passkeytest.Authenticator) {
		a.ClientData = func(m map[string]any) {
			if value == nil {
				delete(m, key)
				return
			}
			m[key] = value
		}
	}
}

func authData(f func([]byte) []byte) edit {
	return func(a *passkeytest.Authenticator) { a.AuthData = f }
}

func response(f func(m, response map[string]any)) edit {
	return func(a *passkeytest.Authenticator) {
		a.Response = func(m map[string]any) { f(m, m["response"].(map[string]any)) }
	}
}

func object(f func(map[string]any)) edit {
	return func(a *passkeytest.Authenticator) { a.Object = f }
}

func flags(b byte) edit { return func(a *passkeytest.Authenticator) { a.Flags = b } }

// flip は base64url の値の 1 ビットを変える（署名した後の改ざん）。
func flip(t *testing.T, v any, at int) string {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(v.(string))
	if err != nil {
		t.Fatal(err)
	}
	if at < 0 {
		at += len(b)
	}
	b[at] ^= 1
	return base64.RawURLEncoding.EncodeToString(b)
}

const (
	upuv = passkeytest.FlagUP | passkeytest.FlagUV
	// flagED は拡張のデータがある印（6.1）。
	flagED = 0x80
	// flagsAt は authenticator data の中のフラグの位置（rpIdHash の次）。
	flagsAt = 32
)

// otherChallenge は、発行していないチャレンジ。
var otherChallenge = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))

// ceremony は登録とログインの両方で断ること。
func ceremony(t *testing.T) map[string]edit {
	return map[string]edit{
		"type is missing":                clientData("type", nil),
		"challenge is missing":           clientData("challenge", nil),
		"challenge is empty":             clientData("challenge", ""),
		"challenge is not ours":          clientData("challenge", otherChallenge),
		"origin is missing":              clientData("origin", nil),
		"origin of another site":         clientData("origin", "https://evil.example.net"),
		"origin with http":               clientData("origin", "http://example.com"),
		"origin with another port":       clientData("origin", origin+":8443"),
		"origin of an unlisted sub":      clientData("origin", "https://sub.example.com"),
		"origin that only starts alike":  clientData("origin", origin+".evil.example.net"),
		"cross origin":                   clientData("crossOrigin", true),
		"top origin without cross":       clientData("topOrigin", "https://evil.example.net"),
		"token binding without status":   clientData("tokenBinding", map[string]any{"id": "x"}),
		"token binding unknown status":   clientData("tokenBinding", map[string]any{"status": "maybe"}),
		"RP ID hash of another RP":       authData(func(b []byte) []byte { h := sha256.Sum256([]byte("evil.example.net")); return append(h[:], b[32:]...) }),
		"no user presence":               flags(passkeytest.FlagUV),
		"backed up but not eligible":     flags(upuv | passkeytest.FlagBS),
		"extension flag without data":    authData(func(b []byte) []byte { b[flagsAt] |= flagED; return b }),
		"data left over":                 authData(func(b []byte) []byte { return append(b, 1, 2, 3) }),
		"authenticator data is short":    authData(func(b []byte) []byte { return b[:36] }),
		"id is missing":                  response(func(m, _ map[string]any) { delete(m, "id") }),
		"id is not base64url":            response(func(m, _ map[string]any) { m["id"] = "a+b/c=" }),
		"type is not public-key":         response(func(m, _ map[string]any) { m["type"] = "password" }),
		"credential type is missing":     response(func(m, _ map[string]any) { delete(m, "type") }),
		"response is missing":            response(func(m, _ map[string]any) { delete(m, "response") }),
		"clientDataJSON is missing":      response(func(_, r map[string]any) { delete(r, "clientDataJSON") }),
		"clientDataJSON is not JSON":     response(func(_, r map[string]any) { r["clientDataJSON"] = base64.RawURLEncoding.EncodeToString([]byte("nope")) }),
		"clientDataJSON is not a string": response(func(_, r map[string]any) { r["clientDataJSON"] = 1 }),
	}
}

func merge(ms ...map[string]edit) map[string]edit {
	out := map[string]edit{}
	for _, m := range ms {
		for k, v := range m {
			out[k] = v
		}
	}
	return out
}

func eddsaKey(t *testing.T) *passkeytest.Key {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &passkeytest.Key{COSE: map[int]any{1: 1, 3: -8, -1: 6, -2: []byte(pub)}, Sign: func(b []byte) ([]byte, error) { return ed25519.Sign(priv, b), nil }}
}

func es384Key(t *testing.T) *passkeytest.Key {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p, err := k.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return &passkeytest.Key{COSE: map[int]any{1: 2, 3: -35, -1: 2, -2: p[1:49], -3: p[49:]}, Sign: func(b []byte) ([]byte, error) {
		h := sha512.Sum384(b)
		return ecdsa.SignASN1(rand.Reader, k, h[:])
	}}
}

func rs256Key(t *testing.T) *passkeytest.Key {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return &passkeytest.Key{COSE: map[int]any{1: 3, 3: -257, -1: k.N.Bytes(), -2: big.NewInt(int64(k.E)).Bytes()}}
}

// TestRegistrationCeremony は登録（7.1）。
func TestRegistrationCeremony(t *testing.T) {
	e := setup(t)
	u := e.user(t, "reg@example.com")
	accept := map[string]edit{
		"ES256":                          func(*passkeytest.Authenticator) {},
		"EdDSA":                          func(a *passkeytest.Authenticator) { a.Key = eddsaKey(t) },
		"synced passkey":                 flags(upuv | passkeytest.FlagBE | passkeytest.FlagBS),
		"unknown members in client data": clientData("newField", map[string]any{"a": 1}), // 5.8.1：知らない項目は無視する
		"token binding supported":        clientData("tokenBinding", map[string]any{"status": "supported"}),
		"unknown transport":              response(func(_, r map[string]any) { r["transports"] = []string{"internal", "telepathy"} }),
		"unsolicited client extension":   response(func(m, _ map[string]any) { m["clientExtensionResults"] = map[string]any{"example": true} }),
		"credential ID of 1023 bytes":    func(a *passkeytest.Authenticator) { a.CredentialID = random(t, 1023) },
	}
	for name, f := range accept {
		t.Run("accept/"+name, func(t *testing.T) {
			a := passkeytest.New(origin)
			f(a)
			if _, err := e.register(t, u, a, ""); err != nil {
				t.Fatal(err)
			}
			a.ClientData, a.Response = nil, nil
			if _, err := e.login(t, a); err != nil {
				t.Fatalf("login with the registered passkey: %v", err)
			}
		})
	}

	// 本人確認は登録では求めるだけで、ログインでは要る。
	noUV := passkeytest.New(origin)
	noUV.Flags = passkeytest.FlagUP
	if _, err := e.register(t, u, noUV, ""); err != nil {
		t.Fatalf("no user verification: %v", err)
	}
	if _, err := e.login(t, noUV); !errors.Is(err, errs.AuthenticationFailed) {
		t.Fatalf("login without user verification = %v", err)
	}
	noUV.Flags = upuv
	if _, err := e.login(t, noUV); err != nil {
		t.Fatalf("login once user verification works: %v", err)
	}

	used := passkeytest.New(origin)
	other := e.user(t, "other@example.com")
	if _, err := e.register(t, other, used, ""); err != nil {
		t.Fatal(err)
	}
	reject := merge(ceremony(t), map[string]edit{
		"client data of a login":         clientData("type", "webauthn.get"),
		"no attested credential data":    authData(func(b []byte) []byte { b[flagsAt] &^= passkeytest.FlagAT; return b[:37] }),
		"credential flag without data":   authData(func(b []byte) []byte { return b[:37] }),
		"credential ID longer than data": authData(func(b []byte) []byte { b[53], b[54] = 0x03, 0xff; return b }),
		"credential ID of 1024 bytes":    func(a *passkeytest.Authenticator) { a.CredentialID = random(t, 1024) },
		"ES384 key (not offered)":        func(a *passkeytest.Authenticator) { a.Key = es384Key(t) },
		"RS256 key (not offered)":        func(a *passkeytest.Authenticator) { a.Key = rs256Key(t) },
		"key off the curve": func(a *passkeytest.Authenticator) {
			a.Key = &passkeytest.Key{COSE: map[int]any{1: 2, 3: -7, -1: 1, -2: bytes.Repeat([]byte{1}, 32), -3: bytes.Repeat([]byte{2}, 32)}}
		},
		"key without alg": func(a *passkeytest.Authenticator) {
			a.Key = &passkeytest.Key{COSE: map[int]any{1: 1, -1: 6, -2: random(t, 32)}}
		},
		"none with a statement":        object(func(m map[string]any) { m["attStmt"] = map[string]any{"sig": []byte{1}} }),
		"unknown attestation format":   object(func(m map[string]any) { m["fmt"] = "made-up" }),
		"attestation format missing":   object(func(m map[string]any) { delete(m, "fmt") }),
		"attestation without authData": object(func(m map[string]any) { delete(m, "authData") }),
		"packed without a signature":   object(func(m map[string]any) { m["fmt"], m["attStmt"] = "packed", map[string]any{"alg": -7} }),
		"packed with a bad signature": object(func(m map[string]any) {
			m["fmt"], m["attStmt"] = "packed", map[string]any{"alg": -7, "sig": random(t, 70)}
		}),
		"attestation object is missing":  response(func(_, r map[string]any) { delete(r, "attestationObject") }),
		"attestation object is not CBOR": response(func(_, r map[string]any) { r["attestationObject"] = "AAAA" }),
		"id is not the credential": response(func(m, _ map[string]any) {
			id := base64.RawURLEncoding.EncodeToString(random(t, 16))
			m["id"], m["rawId"] = id, id
		}),
	})
	for name, f := range reject {
		t.Run("reject/"+name, func(t *testing.T) {
			a := passkeytest.New(origin)
			f(a)
			if c, err := e.register(t, u, a, ""); !errors.Is(err, errs.AuthenticationFailed) {
				t.Fatalf("registered = %+v, %v; want authentication_failed", c, err)
			}
		})
	}
	// ほかの人が登録した credential は、鍵を持っていても登録しない。
	if _, err := e.register(t, u, used, ""); !errors.Is(err, passkey.ErrPasskeyExists) {
		t.Fatalf("credential of another user = %v", err)
	}
	// 登録の options（5.4）。
	ch, err := e.svc.EnrollBegin(t.Context(), e.k.RealmID, other.ID, passkey.Name, nil, enrollRecent)
	if err != nil {
		t.Fatal(err)
	}
	var o struct {
		PublicKey struct {
			RP               struct{ ID, Name string }
			User             struct{ ID, Name, DisplayName string }
			Challenge        string
			PubKeyCredParams []struct {
				Type string
				Alg  int
			}
			ExcludeCredentials []struct{ ID, Type string }
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(ch.Payload, &o); err != nil {
		t.Fatal(err)
	}
	pk := o.PublicKey
	id := base64.RawURLEncoding.EncodeToString(used.CredentialID)
	if pk.RP.ID != "example.com" || pk.RP.Name == "" || pk.User.ID == "" || pk.User.Name == "" || !longEnough(pk.Challenge) ||
		len(pk.PubKeyCredParams) != 2 || pk.PubKeyCredParams[0].Alg != -7 || pk.PubKeyCredParams[1].Alg != -8 ||
		len(pk.ExcludeCredentials) != 1 || pk.ExcludeCredentials[0].ID != id || pk.ExcludeCredentials[0].Type != "public-key" {
		t.Fatalf("creation options = %s", ch.Payload)
	}
}

// TestAssertionCeremony はログイン（7.2）。
func TestAssertionCeremony(t *testing.T) {
	e := setup(t)
	u := e.user(t, "auth@example.com")
	a := passkeytest.New(origin)
	if _, err := e.register(t, u, a, ""); err != nil {
		t.Fatal(err)
	}
	ed := passkeytest.New(origin)
	ed.Key = eddsaKey(t)
	if _, err := e.register(t, u, ed, ""); err != nil {
		t.Fatal(err)
	}
	reject := merge(ceremony(t), map[string]edit{
		"client data of a registration": clientData("type", "webauthn.create"),
		"no user verification":          flags(passkeytest.FlagUP),
		"became backup eligible":        flags(upuv | passkeytest.FlagBE),
		"signed by another key":         func(a *passkeytest.Authenticator) { a.Key = eddsaKey(t) },
		"signature is changed":          response(func(_, r map[string]any) { r["signature"] = flip(t, r["signature"], -1) }),
		"signature is empty":            response(func(_, r map[string]any) { r["signature"] = "" }),
		"signature is missing":          response(func(_, r map[string]any) { delete(r, "signature") }),
		"authenticator data is changed": response(func(_, r map[string]any) { r["authenticatorData"] = flip(t, r["authenticatorData"], -1) }),
		"authenticator data is missing": response(func(_, r map[string]any) { delete(r, "authenticatorData") }),
		"client data is changed after signing": response(func(_, r map[string]any) {
			b, _ := base64.RawURLEncoding.DecodeString(r["clientDataJSON"].(string))
			r["clientDataJSON"] = base64.RawURLEncoding.EncodeToString(append(b, ' '))
		}),
		"user handle is missing":    response(func(_, r map[string]any) { delete(r, "userHandle") }),
		"id of an unknown passkey":  func(a *passkeytest.Authenticator) { a.CredentialID = random(t, 16) },
		"id of another own passkey": func(a *passkeytest.Authenticator) { a.CredentialID = ed.CredentialID },
	})
	for name, f := range reject {
		t.Run("reject/"+name, func(t *testing.T) {
			b := *a
			f(&b)
			if _, err := e.login(t, &b); !errors.Is(err, errs.AuthenticationFailed) {
				t.Fatalf("login = %v, want authentication_failed", err)
			}
		})
	}
	accept := map[string]edit{
		"ES256":                          func(*passkeytest.Authenticator) {},
		"unknown members in client data": clientData("newField", "x"),
		"unsolicited client extension":   response(func(m, _ map[string]any) { m["clientExtensionResults"] = map[string]any{"example": true} }),
	}
	for name, f := range accept {
		t.Run("accept/"+name, func(t *testing.T) {
			b := *a
			f(&b)
			if _, err := e.login(t, &b); err != nil {
				t.Fatal(err)
			}
			a.SignCount = b.SignCount
		})
	}
	// 回数を数えない認証器（いつも 0）は通し、数える認証器で増えていなければ断る。
	zero := func(b []byte) []byte { copy(b[33:37], []byte{0, 0, 0, 0}); return b }
	ed.AuthData = zero
	for range 2 {
		if _, err := e.login(t, ed); err != nil {
			t.Fatalf("authenticator without a counter: %v", err)
		}
	}
	same := *a
	same.SignCount-- // Get が 1 つ進めるので、保存した回数と同じになる
	if _, err := e.login(t, &same); !errors.Is(err, errs.AuthenticationFailed) {
		t.Fatalf("the same sign count = %v", err)
	}
	// ログインの options（5.5）。
	ch, err := e.m.Begin(t.Context(), e.methodEnv(u.ID), portRequest)
	if err != nil {
		t.Fatal(err)
	}
	var o struct {
		PublicKey struct {
			Challenge, RPID  string
			AllowCredentials []struct{ ID string }
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(ch.Payload, &o); err != nil {
		t.Fatal(err)
	}
	if o.PublicKey.RPID != "example.com" || !longEnough(o.PublicKey.Challenge) || len(o.PublicKey.AllowCredentials) != 2 {
		t.Fatalf("request options = %s", ch.Payload)
	}
}

// longEnough はチャレンジが 16 バイト以上か（13.4.3）。
func longEnough(challenge string) bool {
	b, err := base64.RawURLEncoding.DecodeString(challenge)
	return err == nil && len(b) >= 16
}

func random(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

var (
	enrollRecent = credential.EnrollOptions{RecentAuth: true}
	portRequest  = port.MethodRequest{}
)
