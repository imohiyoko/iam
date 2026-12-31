package admin

import (
	"errors"
	"fmt"
	"net/http"
)

var (
	// ErrReplace は、作った後には変えられない項目が違うこと。作り直すかは呼び出し側が決める。
	ErrReplace = errors.New("iam: 作り直さないと変えられない項目があります")
	// ErrAmbiguous は、Ensure の条件に合うものが 2 つ以上あること。
	ErrAmbiguous = errors.New("iam: 条件に合うものが 2 つ以上あります")
	// ErrDeleting は、合うものの削除が予約されていること。続けて使うなら、先に予約を取り消す。
	ErrDeleting = errors.New("iam: 削除が予約されています")
)

// APIError は管理 API が返した失敗。
type APIError struct {
	Method, Path string
	Status       int
	// Code は API のエラーのコード（`role_exists` など）。iam 以外（途中のプロキシなど）が返した応答では空になる。
	Code      string
	Message   string
	RequestID string

	retryAfter string
}

func (e *APIError) Error() string {
	s := fmt.Sprintf("iam: %s %s: HTTP %d", e.Method, e.Path, e.Status)
	if e.Code != "" {
		s += " " + e.Code
	}
	if e.Message != "" {
		s += ": " + e.Message
	}
	if e.RequestID != "" {
		s += "（要求 " + e.RequestID + "）"
	}
	return s
}

// IsNotFound は、対象が無いことを表すエラーか。
//
// ステータスが 404 でも、フィーチャーが止まっている（`org_disabled` など）、BaseURL が違う、途中のプロキシが返した、というときは
// false。これらを「消えた」とみなすと、IaC の道具が今あるものをもう一度作ろうとするため。
func IsNotFound(err error) bool {
	e, ok := errors.AsType[*APIError](err)
	return ok && e.Status == http.StatusNotFound && e.Code == codeNotFound
}

// HasCode は、API のエラーのコードが code か。
func HasCode(err error, code string) bool {
	e, ok := errors.AsType[*APIError](err)
	return ok && code != "" && e.Code == code
}

const codeNotFound = "not_found"

// missing は、取得の口が無い・別の形で「無い」と分かるときに、API の 404 と同じエラーを作る。
func missing(path string) error {
	return &APIError{Method: http.MethodGet, Path: path, Status: http.StatusNotFound, Code: codeNotFound}
}

func unsupported(what, op string) error {
	return fmt.Errorf("iam: %s の%sは管理 API にありません: %w", what, op, errors.ErrUnsupported)
}

// transportError は、応答を受け取れなかったこと。
type transportError struct{ err error }

func (e *transportError) Error() string { return e.err.Error() }
func (e *transportError) Unwrap() error { return e.err }
