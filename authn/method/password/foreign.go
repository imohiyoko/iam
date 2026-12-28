package password

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha1" // #nosec G505 -- 取り込んだ PBKDF2-HMAC-SHA1 の照合だけに使う（新しいハッシュは argon2id）
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"hash"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/scrypt"

	"github.com/imohiyoko/iam/shared/errs"
)

// 他の認証基盤から移したハッシュの照合（ADR 0154）。新しく作るのは argon2id だけで、ここの形式は取り込んだものを確かめる
// ためだけに読む。照合に成功すれば argon2id に作り直す。

// CodeHashUnsupported は ErrHashUnsupported のコード。
const CodeHashUnsupported = "password_hash_unsupported"

// ErrHashUnsupported は、取り込めないハッシュ（知らない形式、範囲の外のパラメータ）。値はエラーに含めない。
var ErrHashUnsupported = errs.WithCode(errs.KindInvalid, CodeHashUnsupported, "password hash format or parameters are not supported")

// 取り込むハッシュのパラメータの範囲。上限はログイン1回の計算を抑えるため（ハッシュは外から来る値なので、1件で CPU や
// メモリを使い切らせない）。
const (
	maxBcryptCost       = 14
	bcryptMaxInput      = 72 // bcrypt が見る入力の長さ（バイト）
	minPBKDF2Iterations = 1000
	maxPBKDF2Iterations = 2_000_000
	minScryptLogN       = 10
	maxScryptLogN       = 20
	maxScryptMemory     = 256 << 20 // 128 * N * r（バイト）
	maxScryptWork       = 1 << 22   // N * r * p
	maxImportArgon2KiB  = 256 << 10
	minForeignSalt      = 8
	maxForeignSalt      = 128
	minForeignKey       = 16
	maxForeignKey       = 128
	maxEncodedHash      = 1024
)

var bcryptPattern = regexp.MustCompile(`^\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}$`)

// foreignHash は読み取った他の形式のハッシュ。
type foreignHash struct {
	algorithm string
	verify    func(password string) (bool, error)
}

// CheckImport は、取り込むハッシュの形式とパラメータを確かめ、方式の名前を返す。取り込めなければ ErrHashUnsupported。
// ハッシュの計算はしない。
func CheckImport(encoded string) (string, error) {
	if strings.HasPrefix(encoded, "$argon2id$") {
		p, salt, key, err := decode(encoded)
		if err != nil || !importableArgon2(encoded, p, salt, key) {
			return "", ErrHashUnsupported
		}
		return "argon2id", nil
	}
	f, err := parseForeign(encoded)
	if err != nil {
		return "", ErrHashUnsupported
	}
	return f.algorithm, nil
}

// importableArgon2 は、外から来た argon2 のパラメータが範囲の内で、読み飛ばした部分（keyid など）が無いかを返す。
func importableArgon2(encoded string, p Params, salt, key []byte) bool {
	parts := strings.Split(encoded, "$")
	return len(encoded) <= maxEncodedHash && len(salt) <= maxForeignSalt && len(key) >= minForeignKey && p.Memory <= maxImportArgon2KiB &&
		parts[3] == fmt.Sprintf("m=%d,t=%d,p=%d", p.Memory, p.Time, p.Threads)
}

// verifyInput は入力 raw（正規化の前）を照合する。iam が作ったハッシュは NFKC にした入力から作るが、取り込んだハッシュは前の
// 基盤が受け取ったままの入力から作られているので、正規化で変わる入力は元のままでも確かめる。どちらで合っても rehash の先は
// 正規化した入力。正規化で変わる入力の計算は、本人の有無やハッシュの出どころに関わらず 2 回になる。
func verifyInput(raw, encoded string, p Params) (ok, rehash bool, err error) {
	n := Normalize(raw)
	ok, rehash, err = verifyEncoded(n, encoded, p)
	if err != nil || ok || n == raw {
		return ok, rehash, err
	}
	ok, _, err = verifyEncoded(raw, encoded, p)
	return ok, ok && !bcryptTruncates(raw, encoded), err
}

// bcryptTruncates は、bcrypt が password の途中までしか見ていないか。73 バイト目からの打ち間違いは照合で分からないので、
// その入力で argon2id に作り直すと、打ち間違えたものが正しいパスワードになってしまう。
func bcryptTruncates(password, encoded string) bool {
	return len(password) > bcryptMaxInput && strings.HasPrefix(encoded, "$2")
}

// verifyEncoded は argon2id か、取り込んだ他の形式のハッシュを照合する。他の形式なら、bcrypt が見ない
// 部分のある入力を除いて、rehash は真。
func verifyEncoded(password, encoded string, p Params) (ok, rehash bool, err error) {
	if strings.HasPrefix(encoded, "$argon2id$") {
		return Verify(password, encoded, p)
	}
	f, err := parseForeign(encoded)
	if err != nil {
		return false, false, err
	}
	ok, err = f.verify(password)
	return ok, !bcryptTruncates(password, encoded), err
}

func parseForeign(encoded string) (foreignHash, error) {
	if len(encoded) > maxEncodedHash {
		return foreignHash{}, errFormat
	}
	if bcryptPattern.MatchString(encoded) {
		return parseBcrypt(encoded)
	}
	parts := strings.Split(encoded, "$")
	if len(parts) < 2 || parts[0] != "" {
		return foreignHash{}, errFormat
	}
	switch parts[1] {
	case "argon2i":
		return parseArgon2i(encoded)
	case "pbkdf2", "pbkdf2-sha1":
		return parsePBKDF2("pbkdf2-sha1", sha1.New, parts)
	case "pbkdf2-sha256":
		return parsePBKDF2(parts[1], sha256.New, parts)
	case "pbkdf2-sha512":
		return parsePBKDF2(parts[1], sha512.New, parts)
	case "scrypt":
		return parseScrypt(parts)
	}
	return foreignHash{}, errFormat
}

// parseBcrypt は $2a$・$2b$・$2y$ を読む（$2x$ は符号の誤りのある実装のものなので受けない）。bcrypt は先頭の 72 バイトだけを
// 使うので、それより長い入力は、前の基盤と同じく先頭が合えば通る。
func parseBcrypt(encoded string) (foreignHash, error) {
	cost, err := bcrypt.Cost([]byte(encoded))
	if err != nil || cost > maxBcryptCost {
		return foreignHash{}, errFormat
	}
	return foreignHash{algorithm: "bcrypt", verify: func(pw string) (bool, error) {
		return bcrypt.CompareHashAndPassword([]byte(encoded), []byte(pw)) == nil, nil
	}}, nil
}

func parseArgon2i(encoded string) (foreignHash, error) {
	p, salt, key, err := decode(strings.Replace(encoded, "$argon2i$", "$argon2id$", 1))
	if err != nil || !importableArgon2(encoded, p, salt, key) {
		return foreignHash{}, errFormat
	}
	return foreignHash{algorithm: "argon2i", verify: func(pw string) (bool, error) {
		k := argon2.Key([]byte(pw), salt, p.Time, p.Memory, p.Threads, uint32(len(key))) // #nosec G115 -- 長さは decode で上限を確かめた
		return subtle.ConstantTimeCompare(k, key) == 1, nil
	}}, nil
}

// parsePBKDF2 は $pbkdf2-<hash>$i=<回数>[,l=<長さ>]$<salt>$<key> と、passlib の $pbkdf2-<hash>$<回数>$<salt>$<key> を読む。
func parsePBKDF2(name string, h func() hash.Hash, parts []string) (foreignHash, error) {
	salt, key, err := saltAndKey(parts)
	if err != nil {
		return foreignHash{}, err
	}
	spec := parts[2]
	if !strings.Contains(spec, "=") {
		spec = "i=" + spec
	}
	spec = strings.TrimSuffix(spec, fmt.Sprintf(",l=%d", len(key)))
	v, err := numbers(spec, "i")
	if err != nil || v[0] < minPBKDF2Iterations || v[0] > maxPBKDF2Iterations {
		return foreignHash{}, errFormat
	}
	// PBKDF2 の出力はハッシュの長さごとに独立に計算されるので、先頭のひと続きだけを確かめる。長さはどのハッシュでも 128 ビット
	// 以上で、総当たりの重さは変わらない（攻撃する側も先頭だけを計算すればよい）。Keycloak の 512 ビットの出力でも計算が 1 回分で済む。
	if n := hmac.New(h, nil).Size(); len(key) > n {
		key = key[:n]
	}
	return foreignHash{algorithm: name, verify: func(pw string) (bool, error) {
		k, err := pbkdf2.Key(h, pw, salt, v[0], len(key))
		return err == nil && subtle.ConstantTimeCompare(k, key) == 1, err
	}}, nil
}

// parseScrypt は $scrypt$ln=<log2 N>,r=<r>,p=<p>$<salt>$<key> を読む。
func parseScrypt(parts []string) (foreignHash, error) {
	salt, key, err := saltAndKey(parts)
	if err != nil {
		return foreignHash{}, err
	}
	v, err := numbers(parts[2], "ln", "r", "p")
	if err != nil || v[0] < minScryptLogN || v[0] > maxScryptLogN || v[1] < 1 || v[1] > 64 || v[2] < 1 || v[2] > 64 {
		return foreignHash{}, errFormat
	}
	n, r, p := 1<<v[0], v[1], v[2]
	if 128*n*r > maxScryptMemory || n*r*p > maxScryptWork {
		return foreignHash{}, errFormat
	}
	return foreignHash{algorithm: "scrypt", verify: func(pw string) (bool, error) {
		k, err := scrypt.Key([]byte(pw), salt, n, r, p, len(key))
		return err == nil && subtle.ConstantTimeCompare(k, key) == 1, err
	}}, nil
}

// numbers は "a=1,b=2" の値を keys の順に読む。順番・過不足・10 進の数でないものは誤り。
func numbers(s string, keys ...string) ([]int, error) {
	fs := strings.Split(s, ",")
	if len(fs) != len(keys) {
		return nil, errFormat
	}
	out := make([]int, len(keys))
	for i, f := range fs {
		v, ok := strings.CutPrefix(f, keys[i]+"=") // #nosec G602 -- 長さは上で確かめた
		n, err := strconv.ParseUint(v, 10, 31)
		if !ok || err != nil {
			return nil, errFormat
		}
		out[i] = int(n) // #nosec G115 -- 31 ビットに収まる
	}
	return out, nil
}

func saltAndKey(parts []string) (salt, key []byte, err error) {
	if len(parts) != 5 {
		return nil, nil, errFormat
	}
	if salt, err = decodeB64(parts[3]); err != nil || len(salt) < minForeignSalt || len(salt) > maxForeignSalt {
		return nil, nil, errFormat
	}
	if key, err = decodeB64(parts[4]); err != nil || len(key) < minForeignKey || len(key) > maxForeignKey {
		return nil, nil, errFormat
	}
	return salt, key, nil
}

// decodeB64 は base64 を読む。末尾の = はあってもなくてもよく、passlib の書き方（+ の代わりに .）も受ける。
func decodeB64(s string) ([]byte, error) {
	return base64.RawStdEncoding.DecodeString(strings.ReplaceAll(strings.TrimRight(s, "="), ".", "+"))
}
