package scim

// 発見用のリソース（RFC 7643 5〜7、RFC 7644 4）。

// ServiceProviderConfig は対応している機能。
func ServiceProviderConfig(location string) map[string]any {
	no := map[string]any{"supported": false}
	return map[string]any{
		"schemas":        []string{schemaConfig},
		"patch":          map[string]any{"supported": true},
		"bulk":           map[string]any{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
		"filter":         map[string]any{"supported": true, "maxResults": MaxPage},
		"changePassword": no, "sort": no, "etag": no,
		"authenticationSchemes": []map[string]any{{"type": "oauthbearertoken", "name": "OAuth Bearer Token",
			"description": "An API key or an access token of a service account of the org", "primary": true}},
		"meta": Meta{ResourceType: "ServiceProviderConfig", Location: location},
	}
}

// ResourceTypes は扱うリソースの種類。base は SCIM の URL（末尾の / なし）。
func ResourceTypes(base string) []any {
	t := func(name, path, schema string) any {
		return map[string]any{"schemas": []string{schemaType}, "id": name, "name": name, "endpoint": path, "schema": schema,
			"meta": Meta{ResourceType: "ResourceType", Location: base + "/ResourceTypes/" + name}}
	}
	return []any{t("User", "/Users", SchemaUser), t("Group", "/Groups", SchemaGroup)}
}

// Schemas は User と Group の、扱う属性だけの定義。
func Schemas(base string) []any {
	attr := func(name, typ, mutability, uniqueness string, required bool) map[string]any {
		return map[string]any{"name": name, "type": typ, "multiValued": false, "required": required, "caseExact": false,
			"mutability": mutability, "returned": "default", "uniqueness": uniqueness}
	}
	multi := func(name, mutability string, sub ...map[string]any) map[string]any {
		a := attr(name, "complex", mutability, "none", false)
		a["multiValued"], a["subAttributes"] = true, sub
		return a
	}
	s := func(id, name string, attrs ...map[string]any) any {
		return map[string]any{"schemas": []string{schemaSchema}, "id": id, "name": name, "attributes": attrs,
			"meta": Meta{ResourceType: "Schema", Location: base + "/Schemas/" + id}}
	}
	displayName := attr("displayName", "string", "readWrite", "server", true)
	displayName["caseExact"] = true
	return []any{
		s(SchemaUser, "User", attr("userName", "string", "immutable", "server", true), attr("active", "boolean", "readWrite", "none", false),
			multi("emails", "readOnly", attr("value", "string", "readOnly", "none", false), attr("type", "string", "readOnly", "none", false),
				attr("primary", "boolean", "readOnly", "none", false))),
		s(SchemaGroup, "Group", displayName,
			multi("members", "readWrite", attr("value", "string", "immutable", "none", false), attr("$ref", "reference", "readOnly", "none", false),
				attr("type", "string", "immutable", "none", false))),
	}
}
