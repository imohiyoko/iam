// Package scim は SCIM 2.0（RFC 7643・7644）のサーバーの、形式の部分（リソース、フィルター、PATCH、誤り）を扱う（ADR 0137）。
//
// Org の人事システムや ID 管理のサービスが、従業員の入社・異動・退職を知らせる。ユーザーと Membership の操作は authn/org、
// Group の操作は authz/manage が行い、HTTP は server/app がつなぐ。
package scim

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/imohiyoko/iam/shared/feature"
)

// Feature はフィーチャー scim の宣言（既定オフ）。扱うのは Org 管理ユーザーで、呼び出し元は Org のサービスアカウント。
var Feature = feature.Feature{Name: feature.SCIM, DataVersion: 1, Requires: []string{feature.Org, feature.OrgManagedUsers, feature.ServiceAccounts}}

// スキーマとメッセージの URN。
const (
	SchemaUser       = "urn:ietf:params:scim:schemas:core:2.0:User"
	SchemaGroup      = "urn:ietf:params:scim:schemas:core:2.0:Group"
	schemaConfig     = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"
	schemaType       = "urn:ietf:params:scim:schemas:core:2.0:ResourceType"
	schemaSchema     = "urn:ietf:params:scim:schemas:core:2.0:Schema"
	messageList      = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	messagePatch     = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	messageError     = "urn:ietf:params:scim:api:messages:2.0:Error"
	ContentType      = "application/scim+json"
	MaxPage          = 100  // 一覧の1ページの最大の件数
	MaxMembers       = 1000 // 1つの要求で書ける所属の数
	maxOperations    = 1000
	maxExternalID    = 255
	typeUniqueness   = "uniqueness"
	typeMutability   = "mutability"
	typeInvalidValue = "invalidValue"
)

// Error は SCIM の誤りの応答（RFC 7644 3.12）。
type Error struct {
	Status int
	// Type は scimType（空なら付けない）。
	Type   string
	Detail string
}

func (e *Error) Error() string { return fmt.Sprintf("scim: %d %s: %s", e.Status, e.Type, e.Detail) }

// MarshalJSON は status を文字列にする（RFC 7644 3.12）。
func (e *Error) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Schemas []string `json:"schemas"`
		Status  string   `json:"status"`
		Type    string   `json:"scimType,omitempty"`
		Detail  string   `json:"detail,omitempty"`
	}{[]string{messageError}, fmt.Sprint(e.Status), e.Type, e.Detail})
}

func badRequest(typ, detail string) *Error { return &Error{Status: 400, Type: typ, Detail: detail} }

// Conflict は一意でない値の誤り。
func Conflict(detail string) *Error {
	return &Error{Status: 409, Type: typeUniqueness, Detail: detail}
}

// InvalidValue は値の誤り。
func InvalidValue(detail string) *Error { return badRequest(typeInvalidValue, detail) }

// Immutable は変えられない属性を変えようとした誤り。
func Immutable(attr string) *Error {
	return badRequest(typeMutability, attr+" cannot be changed")
}

// Meta はリソースの meta。
type Meta struct {
	ResourceType string     `json:"resourceType"`
	Created      *time.Time `json:"created,omitempty"`
	LastModified *time.Time `json:"lastModified,omitempty"`
	Location     string     `json:"location"`
}

// Email は User の emails の1つ。
type Email struct {
	Value   string `json:"value"`
	Type    string `json:"type"`
	Primary bool   `json:"primary"`
}

// User は返す User。氏名などの属性は保存しないので、返さない。
type User struct {
	Schemas    []string `json:"schemas"`
	ID         string   `json:"id"`
	ExternalID string   `json:"externalId,omitempty"`
	UserName   string   `json:"userName"`
	Emails     []Email  `json:"emails"`
	Active     bool     `json:"active"`
	Meta       Meta     `json:"meta"`
}

// Member は Group の所属の1つ。
type Member struct {
	Value string `json:"value"`
	Ref   string `json:"$ref,omitempty"`
	Type  string `json:"type,omitempty"`
}

// Group は返す Group。Members が nil なら members を付けない。
type Group struct {
	Schemas     []string  `json:"schemas"`
	ID          string    `json:"id"`
	ExternalID  string    `json:"externalId,omitempty"`
	DisplayName string    `json:"displayName"`
	Members     *[]Member `json:"members,omitempty"`
	Meta        Meta      `json:"meta"`
}

// List は一覧の応答。
type List struct {
	Schemas      []string `json:"schemas"`
	TotalResults int      `json:"totalResults"`
	StartIndex   int      `json:"startIndex"`
	ItemsPerPage int      `json:"itemsPerPage"`
	Resources    []any    `json:"Resources"`
}

// NewList は一覧の応答を作る。
func NewList(total, start int, rs []any) List {
	if rs == nil {
		rs = []any{}
	}
	return List{Schemas: []string{messageList}, TotalResults: total, StartIndex: start, ItemsPerPage: len(rs), Resources: rs}
}

// UserInput は User の作成・変更の指定。nil は指定なし（変更なら今のまま）。
type UserInput struct {
	UserName   *string
	ExternalID *string // 空文字なら外す
	Active     *bool
}

// GroupInput は Group の作成・変更の指定。nil は指定なし。Members は変更の後の所属の全体（ユーザーの公開 ID、重複なし）。
type GroupInput struct {
	DisplayName *string
	ExternalID  *string
	Members     *[]string
}

// boolean は真偽値。文字列の "True"・"False" も受ける（Microsoft Entra ID が送る）。
type boolean bool

func (b *boolean) UnmarshalJSON(raw []byte) error {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return err
	}
	switch x := v.(type) {
	case bool:
		*b = boolean(x)
		return nil
	case string:
		if strings.EqualFold(x, "true") || strings.EqualFold(x, "false") {
			*b = boolean(strings.EqualFold(x, "true"))
			return nil
		}
	}
	return errors.New("not a boolean")
}

func decode(raw []byte, v any) error {
	if !utf8.Valid(raw) || json.Unmarshal(raw, v) != nil {
		return badRequest("invalidSyntax", "malformed JSON or a value of the wrong type")
	}
	return nil
}

func checkExternalID(s *string) error {
	if s != nil && (len(*s) > maxExternalID || strings.ContainsFunc(*s, unicode.IsControl)) {
		return InvalidValue("externalId must be at most 255 bytes without control characters")
	}
	return nil
}

func hasSchema(schemas []string, want string) error {
	if !slices.ContainsFunc(schemas, func(s string) bool { return strings.EqualFold(s, want) }) {
		return badRequest("invalidSyntax", "schemas must contain "+want)
	}
	return nil
}

// ParseUser は POST と PUT の本文の User を読む。知らない属性（氏名や、社員の拡張の属性）は無視する。
func ParseUser(raw []byte) (UserInput, error) {
	var in struct {
		Schemas    []string `json:"schemas"`
		UserName   *string  `json:"userName"`
		ExternalID *string  `json:"externalId"`
		Active     *boolean `json:"active"`
	}
	if err := decode(raw, &in); err != nil {
		return UserInput{}, err
	}
	if err := hasSchema(in.Schemas, SchemaUser); err != nil {
		return UserInput{}, err
	}
	if in.UserName == nil || *in.UserName == "" {
		return UserInput{}, InvalidValue("userName is required")
	}
	return UserInput{UserName: in.UserName, ExternalID: in.ExternalID, Active: (*bool)(in.Active)}, checkExternalID(in.ExternalID)
}

// ParseGroup は POST と PUT の本文の Group を読む。
func ParseGroup(raw []byte) (GroupInput, error) {
	var in struct {
		Schemas     []string  `json:"schemas"`
		DisplayName *string   `json:"displayName"`
		ExternalID  *string   `json:"externalId"`
		Members     *[]Member `json:"members"`
	}
	if err := decode(raw, &in); err != nil {
		return GroupInput{}, err
	}
	if err := hasSchema(in.Schemas, SchemaGroup); err != nil {
		return GroupInput{}, err
	}
	if in.DisplayName == nil || *in.DisplayName == "" {
		return GroupInput{}, InvalidValue("displayName is required")
	}
	out := GroupInput{DisplayName: in.DisplayName, ExternalID: in.ExternalID}
	if in.Members != nil {
		ids, err := memberIDs(*in.Members)
		if err != nil {
			return GroupInput{}, err
		}
		out.Members = &ids
	}
	return out, checkExternalID(in.ExternalID)
}

func memberIDs(ms []Member) ([]string, error) {
	if len(ms) > MaxMembers {
		return nil, &Error{Status: 413, Detail: fmt.Sprintf("at most %d members per request", MaxMembers)}
	}
	seen := map[string]bool{}
	out := []string{}
	for _, m := range ms {
		if m.Value == "" || (m.Type != "" && !strings.EqualFold(m.Type, "User")) {
			return nil, InvalidValue("members must be users, given by value")
		}
		if !seen[m.Value] {
			seen[m.Value] = true
			out = append(out, m.Value)
		}
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// PATCH（RFC 7644 3.5.2）

type operation struct {
	Op    string          `json:"op"`
	Path  string          `json:"path"`
	Value json.RawMessage `json:"value"`
}

func parseOperations(raw []byte) ([]operation, error) {
	var in struct {
		Schemas    []string    `json:"schemas"`
		Operations []operation `json:"Operations"`
	}
	if err := decode(raw, &in); err != nil {
		return nil, err
	}
	if err := hasSchema(in.Schemas, messagePatch); err != nil {
		return nil, err
	}
	if len(in.Operations) == 0 || len(in.Operations) > maxOperations {
		return nil, badRequest("invalidSyntax", fmt.Sprintf("Operations must have 1 to %d items", maxOperations))
	}
	for i := range in.Operations {
		o := &in.Operations[i]
		o.Op = strings.ToLower(o.Op) // Entra ID は "Replace" のように送る
		switch o.Op {
		case "add", "replace":
			if len(o.Value) == 0 {
				return nil, InvalidValue("value is required")
			}
		case "remove":
			if o.Path == "" {
				return nil, badRequest("noTarget", "path is required to remove")
			}
		default:
			return nil, badRequest("invalidSyntax", "op must be add, replace or remove")
		}
	}
	return in.Operations, nil
}

// attribute は属性の名前を小文字にし、schema の URN の接頭辞を除く。属性の名前は大文字と小文字を区別しない（RFC 7643 2.1）。
func attribute(name, schema string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	return strings.TrimPrefix(name, strings.ToLower(schema)+":")
}

// each は操作を、1つの属性への操作に分けて fn に渡す（path の無い操作の value は、属性の名前と値の object）。
func each(raw []byte, schema string, fn func(op, attr string, value json.RawMessage) error) error {
	ops, err := parseOperations(raw)
	if err != nil {
		return err
	}
	for _, o := range ops {
		if o.Path != "" {
			// 角括弧の中の値は大文字と小文字を区別するので、属性の名前だけを整える。
			head, rest, _ := strings.Cut(o.Path, "[")
			attr := attribute(head, schema)
			if rest != "" {
				attr += "[" + rest
			}
			if err := fn(o.Op, attr, o.Value); err != nil {
				return err
			}
			continue
		}
		var vs map[string]json.RawMessage
		if err := decode(o.Value, &vs); err != nil {
			return err
		}
		for _, k := range slices.Sorted(maps.Keys(vs)) {
			if err := fn(o.Op, attribute(k, schema), vs[k]); err != nil {
				return err
			}
		}
	}
	return nil
}

func text(op, attr string, value json.RawMessage) (*string, error) {
	if op == "remove" {
		return new(string), nil
	}
	var s *string
	if json.Unmarshal(value, &s) != nil {
		return nil, InvalidValue(attr + " must be a string")
	}
	if s == nil {
		return new(string), nil
	}
	return s, nil
}

// PatchUser は PATCH の本文から User の変更を読む。知らない属性への操作は無視する。
func PatchUser(raw []byte) (UserInput, error) {
	var out UserInput
	err := each(raw, SchemaUser, func(op, attr string, value json.RawMessage) error {
		var err error
		switch attr {
		case "active":
			var b *boolean
			if op == "remove" || json.Unmarshal(value, &b) != nil || b == nil {
				return InvalidValue("active must be a boolean")
			}
			out.Active = (*bool)(b)
		case "externalid":
			if out.ExternalID, err = text(op, "externalId", value); err != nil {
				return err
			}
			return checkExternalID(out.ExternalID)
		case "username":
			if out.UserName, err = text(op, "userName", value); err != nil {
				return err
			}
			if *out.UserName == "" {
				return InvalidValue("userName is required")
			}
		}
		return nil
	})
	return out, err
}

// PatchGroup は PATCH の本文から Group の変更を読む。current は今の所属（ユーザーの公開 ID）で、操作を順に当てた後の全体を Members に返す。
func PatchGroup(raw []byte, current []string) (GroupInput, error) {
	var out GroupInput
	members := map[string]bool{}
	for _, m := range current {
		members[m] = true
	}
	touched, written := false, 0
	err := each(raw, SchemaGroup, func(op, attr string, value json.RawMessage) error {
		var err error
		switch {
		case attr == "displayname":
			if out.DisplayName, err = text(op, "displayName", value); err != nil {
				return err
			}
			if *out.DisplayName == "" {
				return InvalidValue("displayName is required")
			}
		case attr == "externalid":
			if out.ExternalID, err = text(op, "externalId", value); err != nil {
				return err
			}
			return checkExternalID(out.ExternalID)
		case attr == "members":
			touched = true
			var ids []string
			if len(value) > 0 {
				ms, err := memberValues(value)
				if err != nil {
					return err
				}
				if ids, err = memberIDs(ms); err != nil {
					return err
				}
			}
			if written += len(ids); written > MaxMembers {
				return &Error{Status: 413, Detail: fmt.Sprintf("at most %d members per request", MaxMembers)}
			}
			// 値の無い remove はすべて外す。値があれば、それだけを外す（Entra ID の形）。
			if op == "replace" || (op == "remove" && len(value) == 0) {
				clear(members)
			}
			for _, id := range ids {
				if op == "remove" {
					delete(members, id)
				} else {
					members[id] = true
				}
			}
		case strings.HasPrefix(attr, "members["):
			inner, ok := strings.CutSuffix(strings.TrimPrefix(attr, "members["), "]")
			f, err := ParseFilter(inner, "")
			if !ok || err != nil || f.Attr != "value" {
				return badRequest("invalidPath", `the members path must be members[value eq "<id>"]`)
			}
			if op != "remove" {
				return badRequest("invalidPath", "a filtered members path can only be removed")
			}
			touched = true
			delete(members, f.Value)
		}
		return nil
	})
	if err != nil {
		return GroupInput{}, err
	}
	if touched {
		ids := slices.Sorted(maps.Keys(members))
		if ids == nil {
			ids = []string{}
		}
		out.Members = &ids
	}
	return out, nil
}

// memberValues は members の値（配列か、1つの object）を読む。
func memberValues(raw json.RawMessage) ([]Member, error) {
	var ms []Member
	if json.Unmarshal(raw, &ms) == nil {
		return ms, nil
	}
	var m Member
	if json.Unmarshal(raw, &m) != nil {
		return nil, InvalidValue("members must be a list of {value}")
	}
	return []Member{m}, nil
}

// ---------------------------------------------------------------------------
// フィルター（RFC 7644 3.4.2.2）

// Filter は1つの属性の等値の条件。Attr は小文字。
type Filter struct{ Attr, Value string }

// ParseFilter は `属性 eq "値"` を読む。ほかの演算子と、条件の組み合わせは受けない（invalidFilter）。
func ParseFilter(s, schema string) (Filter, error) {
	bad := badRequest("invalidFilter", `only <attribute> eq "<value>" is supported`)
	attr, rest, ok := strings.Cut(strings.TrimSpace(s), " ")
	if !ok {
		return Filter{}, bad
	}
	op, val, ok := strings.Cut(strings.TrimSpace(rest), " ")
	if !ok || !strings.EqualFold(op, "eq") {
		return Filter{}, bad
	}
	var v *string
	if json.Unmarshal([]byte(val), &v) != nil || v == nil {
		return Filter{}, bad
	}
	return Filter{Attr: attribute(attr, schema), Value: *v}, nil
}
