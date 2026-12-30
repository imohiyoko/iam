// Package passkeytest は、テストで使う擬似の認証器（WebAuthn の authenticator）を提供する。
//
// ES256 の鍵を作り、attestation は既定で "none"（Attestation を設定すれば packed）。ブラウザの navigator.credentials の応答と同じ JSON を返す。
package passkeytest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"

	"github.com/fxamacker/cbor/v2"
)

// 認証器のデータのフラグ（WebAuthn §6.1）。
const (
	FlagUP = 0x01
	FlagUV = 0x04
	FlagBE = 0x08
	FlagBS = 0x10
	FlagAT = 0x40
)

// Authenticator は1つの credential を持つ擬似の認証器。
type Authenticator struct {
	Origin string
	// Flags は応答に付けるフラグ（既定は UP と UV）。AT は登録のときに足す。
	Flags        byte
	SignCount    uint32
	CredentialID []byte
	UserHandle   []byte
	// AAGUID は認証器のモデルの ID（16 バイト。nil なら 0）。
	AAGUID []byte
	// Attestation は登録の応答に付ける attestation（nil なら none）。
	Attestation *Packed
	// Key は credential の鍵（nil なら New が作った ES256 の鍵）。
	Key *Key
	// ClientData・AuthData は、署名する前の clientDataJSON の中身と authenticator data を書き換える（nil なら何もしない）。
	ClientData func(map[string]any)
	AuthData   func([]byte) []byte
	// Object は attestation object の中身（fmt・attStmt・authData）を書き換える（nil なら何もしない）。
	Object func(map[string]any)
	// Response は、署名した後の応答（credential の JSON）を書き換える（nil なら何もしない）。
	Response func(map[string]any)
	key      *ecdsa.PrivateKey
}

// Key は credential の鍵。COSE は公開鍵（COSE_Key のラベル → 値）、Sign はデータへの署名。
type Key struct {
	COSE map[int]any
	Sign func(data []byte) ([]byte, error)
}

func (a *Authenticator) credentialKey() Key {
	if a.Key != nil {
		return *a.Key
	}
	return Key{COSE: map[int]any{1: 2, 3: -7, -1: 1, -2: pad32(a.key.X.Bytes()), -3: pad32(a.key.Y.Bytes())},
		Sign: func(data []byte) ([]byte, error) {
			digest := sha256.Sum256(data)
			return ecdsa.SignASN1(rand.Reader, a.key, digest[:])
		}}
}

func (a *Authenticator) response(m map[string]any) ([]byte, error) {
	if a.Response != nil {
		a.Response(m)
	}
	return json.Marshal(m)
}

// New は origin の画面から使う認証器を作る。
func New(origin string) *Authenticator {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	return &Authenticator{Origin: origin, Flags: FlagUP | FlagUV, CredentialID: id, key: key}
}

var b64 = base64.RawURLEncoding

type creationOptions struct {
	PublicKey struct {
		Challenge string `json:"challenge"`
		RP        struct {
			ID string `json:"id"`
		} `json:"rp"`
		User struct {
			ID string `json:"id"`
		} `json:"user"`
	} `json:"publicKey"`
}

type requestOptions struct {
	PublicKey struct {
		Challenge string `json:"challenge"`
		RPID      string `json:"rpId"`
	} `json:"publicKey"`
}

// Create は登録の options（{"publicKey": …}）に応え、navigator.credentials.create の応答の JSON を返す。
func (a *Authenticator) Create(options []byte) ([]byte, error) {
	var o creationOptions
	if err := json.Unmarshal(options, &o); err != nil {
		return nil, err
	}
	if o.PublicKey.Challenge == "" || o.PublicKey.RP.ID == "" {
		return nil, errors.New("passkeytest: challenge and rp.id are required")
	}
	handle, err := b64.DecodeString(o.PublicKey.User.ID)
	if err != nil {
		return nil, err
	}
	a.UserHandle = handle
	clientData, err := a.clientData("webauthn.create", o.PublicKey.Challenge)
	if err != nil {
		return nil, err
	}
	cose, err := cbor.Marshal(a.credentialKey().COSE)
	if err != nil {
		return nil, err
	}
	auth := a.authData(o.PublicKey.RP.ID, a.Flags|FlagAT)
	aaguid := make([]byte, 16)
	copy(aaguid, a.AAGUID)
	auth = append(auth, aaguid...)
	auth = binary.BigEndian.AppendUint16(auth, uint16(len(a.CredentialID))) // #nosec G115 -- 16 バイト
	auth = append(auth, a.CredentialID...)
	auth = append(auth, cose...)
	if a.AuthData != nil {
		auth = a.AuthData(auth)
	}
	format, stmt := "none", map[string]any{}
	if a.Attestation != nil {
		h := sha256.Sum256(clientData)
		format, stmt = "packed", a.Attestation.statement(auth, h[:])
	}
	object := map[string]any{"fmt": format, "attStmt": stmt, "authData": auth}
	if a.Object != nil {
		a.Object(object)
	}
	att, err := cbor.Marshal(object)
	if err != nil {
		return nil, err
	}
	return a.response(map[string]any{
		"id": b64.EncodeToString(a.CredentialID), "rawId": b64.EncodeToString(a.CredentialID), "type": "public-key",
		"authenticatorAttachment": "platform", "clientExtensionResults": map[string]any{},
		"response": map[string]any{
			"clientDataJSON": b64.EncodeToString(clientData), "attestationObject": b64.EncodeToString(att),
			"transports": []string{"internal", "hybrid"},
		},
	})
}

// Get はログインの options（{"publicKey": …}）に応え、navigator.credentials.get の応答の JSON を返す。
// 署名の回数を1つ進める。
func (a *Authenticator) Get(options []byte) ([]byte, error) {
	var o requestOptions
	if err := json.Unmarshal(options, &o); err != nil {
		return nil, err
	}
	if o.PublicKey.Challenge == "" || o.PublicKey.RPID == "" {
		return nil, errors.New("passkeytest: challenge and rpId are required")
	}
	clientData, err := a.clientData("webauthn.get", o.PublicKey.Challenge)
	if err != nil {
		return nil, err
	}
	a.SignCount++
	auth := a.authData(o.PublicKey.RPID, a.Flags)
	if a.AuthData != nil {
		auth = a.AuthData(auth)
	}
	h := sha256.Sum256(clientData)
	sig, err := a.credentialKey().Sign(append(append([]byte{}, auth...), h[:]...))
	if err != nil {
		return nil, err
	}
	return a.response(map[string]any{
		"id": b64.EncodeToString(a.CredentialID), "rawId": b64.EncodeToString(a.CredentialID), "type": "public-key",
		"authenticatorAttachment": "platform", "clientExtensionResults": map[string]any{},
		"response": map[string]any{
			"clientDataJSON": b64.EncodeToString(clientData), "authenticatorData": b64.EncodeToString(auth),
			"signature": b64.EncodeToString(sig), "userHandle": b64.EncodeToString(a.UserHandle),
		},
	})
}

func (a *Authenticator) clientData(typ, challenge string) ([]byte, error) {
	m := map[string]any{"type": typ, "challenge": challenge, "origin": a.Origin, "crossOrigin": false}
	if a.ClientData != nil {
		a.ClientData(m)
	}
	return json.Marshal(m)
}

func (a *Authenticator) authData(rpID string, flags byte) []byte {
	h := sha256.Sum256([]byte(rpID))
	out := append(h[:], flags)
	return binary.BigEndian.AppendUint32(out, a.SignCount)
}

func pad32(b []byte) []byte {
	out := make([]byte, 32)
	copy(out[32-len(b):], b)
	return out
}
