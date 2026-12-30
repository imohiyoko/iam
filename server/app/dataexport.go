package app

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/imohiyoko/iam/account/export"
	"github.com/imohiyoko/iam/authn/accesshistory"
	"github.com/imohiyoko/iam/authn/sessionbinding"
	"github.com/imohiyoko/iam/authz/manage"
	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/server/publicapi"
	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/eventlog"
	"github.com/imohiyoko/iam/shared/port"
	"github.com/imohiyoko/iam/shared/ratelimit"
)

// 本人のデータの書き出し（フィーチャー data_export。ADR 0160）。
//
// 本人の API（GET /v1/me/…）で読めるものは、同じハンドラの 200 の応答をそのまま入れる。何を見せてよいか（ほかの人・運営者の
// 情報を外す、秘密を返さない）の判断を2か所に持たないため。API の無いもの（付与、所属する Group、端末の準拠状態、普段の接続元、
// 自分の操作の記録）だけをここで組み立てる。

const (
	maxExportHistory = 10_000 // アクセス履歴の件数の上限
	maxExportEvents  = 5_000  // 操作の記録の件数の上限
)

// exportSection は書き出しの項目。
type exportSection struct {
	name string
	// op は同じ中身を返す本人の API の operationId（無ければ空）。GET /v1/me/… が項目か、入れない理由のどちらかを持つことを
	// テストで確かめる。
	op string
	// read は中身を返す。フィーチャーが動いていなければ nil（項目を出さない）。
	read func(s publicServer, ctx context.Context, au auth) (any, error)
}

// alwaysOn は 404 を返さない API の、section の型引数。
type alwaysOn struct{}

// section は本人の API の応答から、200 の中身を取り出す。Off（404）ならフィーチャーが動いていない。ほかの応答は、項目を黙って
// 落とさずに誤りにする。
func section[OK, Off any](v any, err error) (any, error) {
	if err != nil {
		return nil, err
	}
	switch v := v.(type) {
	case OK:
		return v, nil
	case Off:
		return nil, nil
	}
	return nil, fmt.Errorf("data export: unexpected response %T", v)
}

var exportSections = []exportSection{
	{"profile", "getMe", func(s publicServer, ctx context.Context, _ auth) (any, error) {
		v, err := s.GetMe(ctx, publicapi.GetMeRequestObject{})
		return section[publicapi.GetMe200JSONResponse, alwaysOn](v, err)
	}},
	{"attributes", "getMyAttributes", func(s publicServer, ctx context.Context, _ auth) (any, error) {
		v, err := s.GetMyAttributes(ctx, publicapi.GetMyAttributesRequestObject{})
		return section[publicapi.GetMyAttributes200JSONResponse, publicapi.GetMyAttributes404JSONResponse](v, err)
	}},
	{"methods", "listMyMethods", func(s publicServer, ctx context.Context, _ auth) (any, error) {
		v, err := s.ListMyMethods(ctx, publicapi.ListMyMethodsRequestObject{})
		return section[publicapi.ListMyMethods200JSONResponse, alwaysOn](v, err)
	}},
	{"sessions", "listMySessions", func(s publicServer, ctx context.Context, _ auth) (any, error) {
		v, err := s.ListMySessions(ctx, publicapi.ListMySessionsRequestObject{})
		return section[publicapi.ListMySessions200JSONResponse, alwaysOn](v, err)
	}},
	{"devices", "listMyDevices", func(s publicServer, ctx context.Context, _ auth) (any, error) {
		v, err := s.ListMyDevices(ctx, publicapi.ListMyDevicesRequestObject{})
		return section[publicapi.ListMyDevices200JSONResponse, publicapi.ListMyDevices404JSONResponse](v, err)
	}},
	{"device_blocks", "listMyDeviceBlocks", func(s publicServer, ctx context.Context, _ auth) (any, error) {
		v, err := s.ListMyDeviceBlocks(ctx, publicapi.ListMyDeviceBlocksRequestObject{})
		return section[publicapi.ListMyDeviceBlocks200JSONResponse, publicapi.ListMyDeviceBlocks404JSONResponse](v, err)
	}},
	{"device_postures", "", publicServer.exportDevicePostures},
	{"networks", "", publicServer.exportNetworks},
	{"orgs", "listMyOrgs", func(s publicServer, ctx context.Context, _ auth) (any, error) {
		v, err := s.ListMyOrgs(ctx, publicapi.ListMyOrgsRequestObject{})
		return section[publicapi.ListMyOrgs200JSONResponse, publicapi.ListMyOrgs404JSONResponse](v, err)
	}},
	{"groups", "listMyGroupsInOrg", publicServer.exportGroups},
	{"role_bindings", "", publicServer.exportRoleBindings},
	{"terms", "getMyTerms", func(s publicServer, ctx context.Context, _ auth) (any, error) {
		v, err := s.GetMyTerms(ctx, publicapi.GetMyTermsRequestObject{})
		return section[publicapi.GetMyTerms200JSONResponse, publicapi.GetMyTerms404JSONResponse](v, err)
	}},
	{"offline_access", "listMyOfflineAccess", func(s publicServer, ctx context.Context, _ auth) (any, error) {
		v, err := s.ListMyOfflineAccess(ctx, publicapi.ListMyOfflineAccessRequestObject{})
		return section[publicapi.ListMyOfflineAccess200JSONResponse, publicapi.ListMyOfflineAccess404JSONResponse](v, err)
	}},
	{"personal_access_tokens", "listMyPersonalAccessTokens", func(s publicServer, ctx context.Context, _ auth) (any, error) {
		v, err := s.ListMyPersonalAccessTokens(ctx, publicapi.ListMyPersonalAccessTokensRequestObject{})
		return section[publicapi.ListMyPersonalAccessTokens200JSONResponse, publicapi.ListMyPersonalAccessTokens404JSONResponse](v, err)
	}},
	{"verifiable_credentials", "listMyVerifiableCredentials", func(s publicServer, ctx context.Context, _ auth) (any, error) {
		v, err := s.ListMyVerifiableCredentials(ctx, publicapi.ListMyVerifiableCredentialsRequestObject{})
		return section[publicapi.ListMyVerifiableCredentials200JSONResponse, publicapi.ListMyVerifiableCredentials404JSONResponse](v, err)
	}},
	{"impersonation_requests", "listMyImpersonationRequests", func(s publicServer, ctx context.Context, _ auth) (any, error) {
		v, err := s.ListMyImpersonationRequests(ctx, publicapi.ListMyImpersonationRequestsRequestObject{})
		return section[publicapi.ListMyImpersonationRequests200JSONResponse, publicapi.ListMyImpersonationRequests404JSONResponse](v, err)
	}},
	{"access_history", "listMyAccessHistory", publicServer.exportAccessHistory},
	{"activity", "", publicServer.exportActivity},
}

// exportAccessHistory はアクセス履歴を新しい順に、上限まで続きも読んで返す。復号できない行は、本人の API と同じく飛ばすが、数を残す
// （1行のために書き出しの全部を断らず、欠けていることは分かるように）。
func (s publicServer) exportAccessHistory(ctx context.Context, au auth) (any, error) {
	if s.a.accessHistory == nil {
		return nil, nil
	}
	return s.collectAccessHistory(ctx, au.PrincipalID, maxExportHistory)
}

type exportHistory struct {
	Entries    []publicapi.AccessHistoryEntry `json:"entries"`
	Truncated  bool                           `json:"truncated"`
	Unreadable int                            `json:"unreadable,omitempty"`
}

func (s publicServer) collectAccessHistory(ctx context.Context, userID string, limit int) (exportHistory, error) {
	out := exportHistory{Entries: []publicapi.AccessHistoryEntry{}}
	q := accesshistory.Query{Unreadable: &out.Unreadable}
	for {
		q.Limit = min(maxAccessHistoryPage, limit-len(out.Entries))
		page, err := s.accessHistoryPage(ctx, userID, q)
		if err != nil {
			return exportHistory{}, err
		}
		out.Entries = append(out.Entries, page.Entries...)
		if page.NextCursor == nil {
			return out, nil
		}
		if len(out.Entries) >= limit {
			out.Truncated = true
			return out, nil
		}
		q.After = *page.NextCursor
	}
}

type exportEvent struct {
	ID        string    `json:"id"`
	Time      time.Time `json:"time"`
	Type      string    `json:"type"`
	Result    string    `json:"result"`
	Network   string    `json:"network,omitempty"`
	Browser   string    `json:"browser,omitempty"`
	SID       string    `json:"sid,omitempty"`
	SessionID string    `json:"session_id,omitempty"`
}

// exportActivity は監査ログのうち、本人が操作したものを新しい順に返す。
//
// details は出さない（操作の相手のほかの人や、内部の判定が入る）。本人を対象にした運営者の操作も入れない。停止の理由と行為者は、
// 本人に見せるかを別に決めている（ADR 0022）。
func (s publicServer) exportActivity(ctx context.Context, au auth) (any, error) {
	out := struct {
		Events    []exportEvent `json:"events"`
		Truncated bool          `json:"truncated"`
	}{Events: []exportEvent{}}
	self := au.Actor()
	q := port.AuditQuery{RealmID: s.a.realm.ID, Limit: eventlog.MaxPage, Filter: audit.Filter{ActorType: self.Type, ActorID: self.ID}}
	for {
		var entries []eventlog.Entry
		var next int64
		err := s.a.deps.Storage.View(ctx, func(ctx context.Context, tx port.Tx) (err error) {
			entries, next, err = eventlog.Query(ctx, tx, q)
			return err
		})
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			// IP と User-Agent は、記録のときに切り詰めた値（ADR 0063）。
			out.Events = append(out.Events, exportEvent{ID: e.Event.ID, Time: e.Event.Time, Type: e.Event.Type, Result: string(e.Event.Result),
				Network: e.Event.IP, Browser: e.Event.UserAgent, SID: e.Event.SID, SessionID: e.Event.SessionID})
		}
		if next == 0 {
			return out, nil
		}
		if len(out.Events) >= maxExportEvents {
			out.Truncated = true
			return out, nil
		}
		q.BeforeSeq = next
	}
}

type exportGroup struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	OrgID      string     `json:"org_id"`
	Direct     bool       `json:"direct"`
	ValidFrom  *time.Time `json:"valid_from,omitempty"`
	ValidUntil *time.Time `json:"valid_until,omitempty"`
}

// orgPublicIDs は Org の内部 ID を公開 ID にする（同じ Org は1回だけ読む）。
func (s publicServer) orgPublicIDs(ctx context.Context, tx port.Tx) func(id string) (string, error) {
	seen := map[string]string{"": ""}
	return func(id string) (string, error) {
		if v, ok := seen[id]; ok {
			return v, nil
		}
		o, err := tx.Orgs().Get(ctx, s.a.realm.ID, id)
		if err != nil {
			return "", err
		}
		seen[id] = o.PublicID
		return o.PublicID, nil
	}
}

// exportGroups は本人が所属する Org の Group を返す。直接の所属は有効期間の外のものも、フィーチャー nested_groups が動いていれば、
// 今効いている所属を通して含まれる Group も（direct が偽）入れる。realm 全体の Group は運営者の管理のためのもので、
// 本人にはどの API でも見せていないので入れない。
func (s publicServer) exportGroups(ctx context.Context, au auth) (any, error) {
	if s.a.orgs == nil {
		return nil, nil
	}
	out := []exportGroup{}
	err := s.a.deps.Storage.View(ctx, func(ctx context.Context, tx port.Tx) error {
		org := s.orgPublicIDs(ctx, tx)
		gs, err := tx.Groups().ListByMember(ctx, s.a.realm.ID, port.PrincipalUser, au.PrincipalID)
		if err != nil {
			return err
		}
		seen, orgs := map[string]bool{}, map[string]bool{}
		for _, g := range gs {
			if g.OrgID == "" {
				continue
			}
			o, err := org(g.OrgID)
			if err != nil {
				return err
			}
			out = append(out, exportGroup{ID: g.PublicID, Name: g.Name, OrgID: o, Direct: true, ValidFrom: g.Valid.From, ValidUntil: g.Valid.Until})
			seen[g.PublicID], orgs[g.OrgID] = true, true
		}
		if !s.a.authz.NestedGroups {
			return nil
		}
		for _, id := range slices.Sorted(maps.Keys(orgs)) {
			ms, err := s.a.myGroups(ctx, tx, s.a.realm.ID, au.PrincipalID, id)
			if err != nil {
				return err
			}
			o, err := org(id)
			if err != nil {
				return err
			}
			for _, m := range ms {
				if !seen[m.Id] {
					seen[m.Id] = true
					out = append(out, exportGroup{ID: m.Id, Name: m.Name, OrgID: o})
				}
			}
		}
		return nil
	})
	return map[string]any{"groups": out}, err
}

type exportBinding struct {
	ID           string     `json:"id"`
	Role         string     `json:"role"`
	OrgID        string     `json:"org_id,omitempty"`
	ResourceType string     `json:"resource_type,omitempty"`
	ResourceID   string     `json:"resource_id,omitempty"`
	ValidFrom    *time.Time `json:"valid_from,omitempty"`
	ValidUntil   *time.Time `json:"valid_until,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
}

// exportRoleBindings は本人への直接の付与を返す（Group を通した付与と、付与の条件は入れない）。
func (s publicServer) exportRoleBindings(ctx context.Context, au auth) (any, error) {
	out := []exportBinding{}
	err := s.a.deps.Storage.View(ctx, func(ctx context.Context, tx port.Tx) error {
		org := s.orgPublicIDs(ctx, tx)
		bs, err := tx.RoleBindings().ListByPrincipal(ctx, s.a.realm.ID, port.PrincipalUser, au.PrincipalID)
		if err != nil {
			return err
		}
		for _, b := range bs {
			name, err := manage.DisplayRole(ctx, tx, b.RealmID, b.Role)
			if err != nil && !errors.Is(err, errs.NotFound) { // 消えたロールの付与は名前を空にする
				return err
			}
			o, err := org(b.OrgID)
			if err != nil {
				return err
			}
			out = append(out, exportBinding{ID: b.PublicID, Role: name, OrgID: o, ResourceType: b.ResourceType, ResourceID: b.ResourceID,
				ValidFrom: b.Valid.From, ValidUntil: b.Valid.Until, CreatedAt: b.CreatedAt})
		}
		return nil
	})
	return map[string]any{"role_bindings": out}, err
}

type exportPosture struct {
	DeviceID string    `json:"device_id"`
	Status   string    `json:"status"`
	EventAt  time.Time `json:"event_at"`
}

// exportDevicePostures は SSF で受けた端末の準拠状態を返す（知らせた送信側は入れない）。
func (s publicServer) exportDevicePostures(ctx context.Context, au auth) (any, error) {
	if s.a.ssfRx == nil {
		return nil, nil
	}
	out := []exportPosture{}
	err := s.a.deps.Storage.View(ctx, func(ctx context.Context, tx port.Tx) error {
		ps, err := tx.DevicePostures().ListByUser(ctx, s.a.realm.ID, au.PrincipalID)
		for _, p := range ps {
			out = append(out, exportPosture{DeviceID: p.DeviceID, Status: p.Status, EventAt: p.EventAt})
		}
		return err
	})
	return map[string]any{"device_postures": out}, err
}

// exportNetworks は普段使う接続元の一覧（フィーチャー session_binding。ADR 0128）を返す。
func (s publicServer) exportNetworks(ctx context.Context, au auth) (any, error) {
	if s.a.binding == nil || !s.a.binding.ProfilesEnabled() {
		return nil, nil
	}
	var out any
	err := s.a.deps.Storage.View(ctx, func(ctx context.Context, tx port.Tx) error {
		p, err := s.a.binding.LoadProfile(ctx, tx, s.a.realm.ID, au.PrincipalID)
		out = map[string]any{"networks": append([]sessionbinding.Network{}, p.Networks...)}
		return err
	})
	return out, err
}

func (s publicServer) ExportMyData(ctx context.Context, _ publicapi.ExportMyDataRequestObject) (publicapi.ExportMyDataResponseObject, error) {
	au, ok := authFrom(ctx)
	if !ok || au.PrincipalType != port.PrincipalUser {
		return publicapi.ExportMyData401JSONResponse{UnauthenticatedJSONResponse: unauthenticated()}, nil
	}
	if s.a.exportLimit == nil {
		return publicapi.ExportMyData404JSONResponse{NotFoundJSONResponse: notFound()}, nil
	}
	if !s.recent(ctx, au, role.ActionMeDataExport) {
		return publicapi.ExportMyData401JSONResponse{UnauthenticatedJSONResponse: reauthRequired()}, nil
	}
	if err := s.a.exportLimit.Allow(ctx, "data_export:"+s.a.realm.ID+":"+au.PrincipalID); err != nil {
		if ex, ok := errors.AsType[*ratelimit.ExceededError](err); ok {
			return publicapi.ExportMyData429JSONResponse{RateLimitedJSONResponse: rateLimited(ex)}, nil
		}
		return nil, err
	}
	sections, names := map[string]any{}, []string{}
	for _, x := range exportSections {
		v, err := x.read(s, ctx, au)
		if err != nil {
			return nil, fmt.Errorf("data export: %s: %w", x.name, err)
		}
		if v != nil {
			sections[x.name] = v
			names = append(names, x.name)
		}
	}
	slices.Sort(names)
	// 記録できなければ渡さない（書き出しが監査ログに必ず残るように）。
	err := s.a.deps.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		_, err := eventlog.Record(ctx, tx, s.a.deps.Clock, audit.Event{Type: export.EventExported, Result: audit.ResultSuccess, RealmID: s.a.realm.ID,
			Actor: au.Actor(), RequestID: requestID(ctx), Details: map[string]any{"user_id": au.PublicID, "sections": names}})
		return err
	})
	if err != nil {
		return nil, err
	}
	now := s.a.deps.Clock.Now()
	return publicapi.ExportMyData200JSONResponse{
		Headers: publicapi.ExportMyData200ResponseHeaders{ContentDisposition: `attachment; filename="` + export.Filename(now) + `"`},
		Body:    publicapi.DataExport{Format: export.Format, GeneratedAt: now, UserId: au.PublicID, Sections: sections},
	}, nil
}
