package scim

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func patch(ops string) []byte {
	return []byte(`{"schemas":["` + messagePatch + `"],"Operations":[` + ops + `]}`)
}

func kind(err error) string {
	if e, ok := errors.AsType[*Error](err); ok {
		return e.Type
	}
	return fmt.Sprint(err)
}

func TestPatchUser(t *testing.T) {
	yes, no := true, false
	s := func(x string) *string { return &x }
	for name, c := range map[string]struct {
		ops  string
		want UserInput
	}{
		"path":              {`{"op":"replace","path":"active","value":false}`, UserInput{Active: &no}},
		"no path":           {`{"op":"add","value":{"active":true,"externalId":"E1"}}`, UserInput{Active: &yes, ExternalID: s("E1")}},
		"Entra":             {`{"op":"Replace","path":"active","value":"False"}`, UserInput{Active: &no}},
		"URN and case":      {`{"op":"replace","path":"` + SchemaUser + `:ACTIVE","value":true}`, UserInput{Active: &yes}},
		"URN without path":  {`{"op":"replace","value":{"` + SchemaUser + `:active":false}}`, UserInput{Active: &no}},
		"last one wins":     {`{"op":"replace","path":"active","value":true},{"op":"replace","path":"active","value":false}`, UserInput{Active: &no}},
		"unknown":           {`{"op":"replace","path":"name.familyName","value":"Doe"},{"op":"add","path":"emails[type eq \"work\"].value","value":"x"}`, UserInput{}},
		"remove externalId": {`{"op":"remove","path":"externalId"}`, UserInput{ExternalID: s("")}},
		"userName":          {`{"op":"replace","path":"userName","value":"a@b.example"}`, UserInput{UserName: s("a@b.example")}},
	} {
		if got, err := PatchUser(patch(c.ops)); err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	for name, c := range map[string]struct{ body, want string }{
		"not JSON":       {`{`, "invalidSyntax"},
		"no schema":      {`{"Operations":[{"op":"add","path":"active","value":true}]}`, "invalidSyntax"},
		"no operations":  {string(patch("")), "invalidSyntax"},
		"unknown op":     {string(patch(`{"op":"move","path":"active"}`)), "invalidSyntax"},
		"no target":      {string(patch(`{"op":"remove"}`)), "noTarget"},
		"no value":       {string(patch(`{"op":"replace","path":"active"}`)), "invalidValue"},
		"null active":    {string(patch(`{"op":"replace","path":"active","value":null}`)), "invalidValue"},
		"bad active":     {string(patch(`{"op":"replace","path":"active","value":"no"}`)), "invalidValue"},
		"remove active":  {string(patch(`{"op":"remove","path":"active"}`)), "invalidValue"},
		"empty userName": {string(patch(`{"op":"remove","path":"userName"}`)), "invalidValue"},
		"long id":        {string(patch(`{"op":"add","path":"externalId","value":"` + strings.Repeat("x", 256) + `"}`)), "invalidValue"},
		"control in id":  {string(patch(`{"op":"add","path":"externalId","value":"a\nb"}`)), "invalidValue"},
	} {
		if _, err := PatchUser([]byte(c.body)); kind(err) != c.want {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestPatchGroup(t *testing.T) {
	current := []string{"a", "b"}
	for name, c := range map[string]struct {
		ops  string
		want []string // nil なら所属に触れない
	}{
		"add":              {`{"op":"add","path":"members","value":[{"value":"c"},{"value":"a"}]}`, []string{"a", "b", "c"}},
		"add one object":   {`{"op":"add","path":"members","value":{"value":"c"}}`, []string{"a", "b", "c"}},
		"add without path": {`{"op":"add","value":{"members":[{"value":"c"}]}}`, []string{"a", "b", "c"}},
		"replace":          {`{"op":"replace","path":"members","value":[{"value":"c"}]}`, []string{"c"}},
		"replace by none":  {`{"op":"replace","path":"members","value":[]}`, []string{}},
		"remove by filter": {`{"op":"remove","path":"members[value eq \"a\"]"}`, []string{"b"}},
		"remove by value":  {`{"op":"remove","path":"members","value":[{"value":"b"},{"value":"z"}]}`, []string{"a"}},
		"remove none":      {`{"op":"remove","path":"members","value":[]}`, []string{"a", "b"}},
		"remove all":       {`{"op":"remove","path":"members"}`, []string{}},
		"in order":         {`{"op":"remove","path":"members"},{"op":"add","path":"members","value":[{"value":"c"}]}`, []string{"c"}},
		"other attributes": {`{"op":"replace","path":"displayName","value":"X"}`, nil},
	} {
		got, err := PatchGroup(patch(c.ops), current)
		if err != nil || (got.Members == nil) != (c.want == nil) || (c.want != nil && !slices.Equal(*got.Members, c.want)) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	many, _ := json.Marshal(slices.Repeat([]Member{{Value: "x"}}, MaxMembers+1))
	for name, c := range map[string]struct{ ops, want string }{
		"other filter":      {`{"op":"remove","path":"members[display eq \"a\"]"}`, "invalidPath"},
		"broken filter":     {`{"op":"remove","path":"members[value eq \"a\""}`, "invalidPath"},
		"add with a filter": {`{"op":"add","path":"members[value eq \"a\"]","value":[]}`, "invalidPath"},
		"nested group":      {`{"op":"add","path":"members","value":[{"value":"g","type":"Group"}]}`, "invalidValue"},
		"no value":          {`{"op":"add","path":"members","value":[{"display":"x"}]}`, "invalidValue"},
		"not members":       {`{"op":"add","path":"members","value":"x"}`, "invalidValue"},
		"too many":          {`{"op":"add","path":"members","value":` + string(many) + `}`, ""},
		"empty name":        {`{"op":"remove","path":"displayName"}`, "invalidValue"},
	} {
		if _, err := PatchGroup(patch(c.ops), current); err == nil || kind(err) != c.want {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestParseFilter(t *testing.T) {
	for in, want := range map[string]Filter{
		`userName eq "a@b.example"`:                   {"username", "a@b.example"},
		`  externalId   EQ   "x \"y\" z" `:            {"externalid", `x "y" z`},
		SchemaUser + `:userName eq "a"`:               {"username", "a"},
		`emails.value eq "a@b.example"`:               {"emails.value", "a@b.example"},
		`displayName eq "Sales and eq \u3042 (East)"`: {"displayname", "Sales and eq あ (East)"},
	} {
		if got, err := ParseFilter(in, SchemaUser); err != nil || got != want {
			t.Errorf("%s: %+v, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "userName", `userName pr`, `userName co "a"`, `active eq true`, `userName eq a`, `userName eq null`,
		`userName eq "a" and active eq true`, `not (userName eq "a")`, `userName eq "a`} {
		if _, err := ParseFilter(in, SchemaUser); kind(err) != "invalidFilter" {
			t.Errorf("%q: %v", in, err)
		}
	}
}

func TestErrorJSON(t *testing.T) {
	b, err := json.Marshal(Conflict("taken"))
	if err != nil || string(b) != `{"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"status":"409","scimType":"uniqueness","detail":"taken"}` {
		t.Fatalf("%s, %v", b, err)
	}
}

// 外から届く本文とフィルターで落ちず、誤りは必ず SCIM の誤りになる。
func FuzzParse(f *testing.F) {
	f.Add(patch(`{"op":"remove","path":"members[value eq \"a\"]"}`), `userName eq "a"`)
	f.Add(patch(`{"op":"Replace","value":{"active":"False","members":[{"value":"a"}]}}`), `active eq true`)
	f.Add([]byte(`{"schemas":["`+SchemaUser+`"],"userName":"a","active":true}`), ``)
	f.Fuzz(func(t *testing.T, body []byte, filter string) {
		check := func(err error) {
			if err != nil {
				if _, ok := errors.AsType[*Error](err); !ok {
					t.Fatalf("not a SCIM error: %v", err)
				}
			}
		}
		_, err := ParseUser(body)
		check(err)
		_, err = ParseGroup(body)
		check(err)
		_, err = PatchUser(body)
		check(err)
		g, err := PatchGroup(body, []string{"a"})
		check(err)
		if err == nil && g.Members != nil && len(*g.Members) > MaxMembers+1 {
			t.Fatalf("%d members", len(*g.Members))
		}
		_, err = ParseFilter(filter, SchemaUser)
		check(err)
	})
}
