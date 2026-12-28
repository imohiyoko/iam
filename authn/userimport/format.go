package userimport

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

// 書き出したファイルの形式。
const (
	FormatJSONL    = "jsonl"    // 1 行に Entry の JSON を 1 つ
	FormatKeycloak = "keycloak" // Keycloak の realm の書き出し（kc.sh export。users を含む JSON）
	FormatAuth0    = "auth0"    // Auth0 のパスワードのハッシュの書き出し（1 行に JSON を 1 つ）
)

// Formats は Parse の形式。
var Formats = []string{FormatJSONL, FormatKeycloak, FormatAuth0}

// 読み取りの注意。取り込みは止めないが、前の基盤と同じにはならないもの。
const (
	NoteSecondFactor      = "second_factor_not_imported"
	NoteTemporaryPassword = "temporary_password_not_imported"
	NoteAdditionalHash    = "additional_password_not_imported"
)

// Item は読み取った 1 人。Position はファイルの中の位置（行か、users の番号。1 から）。
type Item struct {
	Position int
	Entry    Entry
	Notes    []string
}

// unsupportedHash は、読み取れないハッシュの代わりに置く値。空にするとパスワードなしで取り込んでしまうので、取り込みで
// password_hash_unsupported になる値にする。
const unsupportedHash = "unsupported"

// Parse は r を format で読み、1 人ずつ fn に渡す。形の壊れたファイルは誤りにする（エラーに中身は含めない）。
func Parse(format string, r io.Reader, fn func(Item) error) error {
	switch format {
	case FormatJSONL:
		return parseJSONL(r, fn)
	case FormatKeycloak:
		return parseKeycloak(r, fn)
	case FormatAuth0:
		return parseAuth0(r, fn)
	}
	return fmt.Errorf("userimport: unknown format %q (want one of %s)", format, strings.Join(Formats, ", "))
}

// errJSON は JSON の誤り。元のエラーは値（ハッシュなど）を含みうるので、位置だけを出す。
func errJSON(at string, n int) error { return fmt.Errorf("userimport: invalid JSON at %s %d", at, n) }

func parseJSONL(r io.Reader, fn func(Item) error) error {
	return eachLine(r, func(n int, line []byte) error {
		var e Entry
		d := json.NewDecoder(bytes.NewReader(line))
		// 綴りの違う項目（emailVerified など）を黙って捨てない。
		d.DisallowUnknownFields()
		if d.Decode(&e) != nil || d.More() {
			return errJSON("line", n)
		}
		return fn(Item{Position: n, Entry: e})
	})
}

func parseAuth0(r io.Reader, fn func(Item) error) error {
	return eachLine(r, func(n int, line []byte) error {
		var u struct {
			ID struct {
				OID string `json:"$oid"`
			} `json:"_id"`
			Email         string `json:"email"`
			EmailVerified bool   `json:"email_verified"`
			Blocked       bool   `json:"blocked"` // 書き出しには無い。運営者が足したもの（operations.md 10 章）
			PasswordHash  string `json:"passwordHash"`
		}
		if json.Unmarshal(line, &u) != nil {
			return errJSON("line", n)
		}
		e := Entry{Email: u.Email, EmailVerified: u.EmailVerified, Disabled: u.Blocked, PasswordHash: u.PasswordHash}
		if u.ID.OID != "" {
			e.ExternalID = "auth0|" + u.ID.OID // Auth0 の user_id（トークンの sub）の形
		}
		if e.PasswordHash == "" {
			e.PasswordHash = unsupportedHash // この書き出しはパスワードのある人だけを含む
		}
		return fn(Item{Position: n, Entry: e})
	})
}

func eachLine(r io.Reader, fn func(n int, line []byte) error) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, 1<<20)
	for n := 1; sc.Scan(); n++ {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		if err := fn(n, line); err != nil {
			return err
		}
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("userimport: read: %w", err)
	}
	return nil
}

// keycloakUser は Keycloak の UserRepresentation のうち読むもの。
type keycloakUser struct {
	ID              string               `json:"id"`
	Email           string               `json:"email"`
	EmailVerified   bool                 `json:"emailVerified"`
	Enabled         *bool                `json:"enabled"`
	ServiceAccount  string               `json:"serviceAccountClientId"`
	RequiredActions []string             `json:"requiredActions"`
	Credentials     []keycloakCredential `json:"credentials"`
}

type keycloakCredential struct {
	Type           string `json:"type"`
	Temporary      bool   `json:"temporary"`
	SecretData     string `json:"secretData"`
	CredentialData string `json:"credentialData"`
}

// parseKeycloak は users の配列を 1 人ずつ読む（大きな realm でも全体をメモリに載せない）。
func parseKeycloak(r io.Reader, fn func(Item) error) error {
	d := json.NewDecoder(r)
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return errors.New("userimport: not a Keycloak export (want a JSON object with users)")
	}
	found := false
	for d.More() {
		k, err := d.Token()
		if err != nil {
			return errors.New("userimport: invalid JSON in the Keycloak export")
		}
		if k != "users" {
			var skip json.RawMessage
			if d.Decode(&skip) != nil {
				return errors.New("userimport: invalid JSON in the Keycloak export")
			}
			continue
		}
		found = true
		if t, err := d.Token(); err != nil || t != json.Delim('[') {
			return errors.New("userimport: users in the Keycloak export is not an array")
		}
		for n := 1; d.More(); n++ {
			var u keycloakUser
			if d.Decode(&u) != nil {
				return errJSON("user", n)
			}
			if u.ServiceAccount != "" {
				continue // 連携先のサービスアカウント（人ではない）
			}
			it := u.item()
			it.Position = n
			if err := fn(it); err != nil {
				return err
			}
		}
		if _, err := d.Token(); err != nil {
			return errors.New("userimport: invalid JSON in the Keycloak export")
		}
	}
	if _, err := d.Token(); err != nil {
		return errors.New("userimport: invalid JSON in the Keycloak export")
	}
	if !found {
		return errors.New("userimport: the Keycloak export has no users (export with --users)")
	}
	return nil
}

func (u keycloakUser) item() Item {
	it := Item{Entry: Entry{ExternalID: u.ID, Email: u.Email, EmailVerified: u.EmailVerified, Disabled: u.Enabled != nil && !*u.Enabled}}
	note := func(n string) {
		if !slices.Contains(it.Notes, n) {
			it.Notes = append(it.Notes, n)
		}
	}
	for _, c := range u.Credentials {
		switch {
		case c.Type == "password" && (c.Temporary || slices.Contains(u.RequiredActions, "UPDATE_PASSWORD")):
			// 次のログインで変えさせるパスワード（運営者が決めた仮のもの）を、ずっと使えるものにしない。
			note(NoteTemporaryPassword)
		case c.Type == "password" && it.Entry.PasswordHash != "":
			note(NoteAdditionalHash)
		case c.Type == "password":
			it.Entry.PasswordHash = c.phc()
		case c.Type == "otp" || c.Type == "webauthn" || c.Type == "webauthn-passwordless":
			note(NoteSecondFactor)
		}
	}
	return it
}

// phc は Keycloak のパスワードの認証情報を PHC 文字列にする。読めなければ unsupportedHash。
func (c keycloakCredential) phc() string {
	var secret struct {
		Value string `json:"value"`
		Salt  string `json:"salt"`
	}
	var data struct {
		Iterations int                 `json:"hashIterations"`
		Algorithm  string              `json:"algorithm"`
		Params     map[string][]string `json:"additionalParameters"`
	}
	if json.Unmarshal([]byte(c.SecretData), &secret) != nil || json.Unmarshal([]byte(c.CredentialData), &data) != nil {
		return unsupportedHash
	}
	salt, value := strings.TrimRight(secret.Salt, "="), strings.TrimRight(secret.Value, "=")
	switch data.Algorithm {
	case "pbkdf2", "pbkdf2-sha256", "pbkdf2-sha512":
		return fmt.Sprintf("$%s$i=%d$%s$%s", data.Algorithm, data.Iterations, salt, value)
	case "argon2":
		first := func(k string) string {
			if v := data.Params[k]; len(v) > 0 {
				return v[0]
			}
			return ""
		}
		if first("version") != "1.3" { // 0x13 = 19
			return unsupportedHash
		}
		return fmt.Sprintf("$argon2%s$v=19$m=%s,t=%d,p=%s$%s$%s", first("type"), first("memory"), data.Iterations, first("parallelism"), salt, value)
	}
	return unsupportedHash
}
