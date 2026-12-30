package app

import (
	"context"
	"errors"
	"time"

	"github.com/imohiyoko/iam/authn/accesshistory"
	"github.com/imohiyoko/iam/server/config"
	"github.com/imohiyoko/iam/server/publicapi"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/feature"
	"github.com/imohiyoko/iam/shared/port"
)

// 本人に見せるアクセス履歴（フィーチャー access_history。ADR 0132）。履歴は監査ログから authn/accesshistory が作り、
// ここは本人の API と組み立てだけを持つ。

const (
	defaultAccessHistoryPage = 50
	maxAccessHistoryPage     = 200
	maxAccessHistoryParamLen = 100
)

// newAccessHistory は履歴のサービスを作る。フィーチャーが動いていなければ nil。
func newAccessHistory(cfg config.Config, d Deps, plan feature.Plan, a *App) *accesshistory.Service {
	if !plan.IsActive(feature.AccessHistory) {
		return nil
	}
	ah := cfg.Security.AccessHistory
	svc := &accesshistory.Service{Storage: d.Storage, Cache: d.Ephemeral, GeoIP: d.GeoIP, Crypter: a.pii, Clock: d.Clock, Log: d.Logger,
		Config: accesshistory.Config{Retention: ah.Retention.D(), Interval: ah.Interval.D(), Batch: ah.Batch}}
	if a.clientSealer != nil {
		// 場所は全文の IP で引き、残すのは切り詰めた値と結果だけ（ADR 0132）。
		svc.ClientIP = a.clientSealer.Open
	}
	return svc
}

// accessHistoryCleaner はフィーチャー access_history の片付け。履歴を消す。
var accessHistoryCleaner = cleaner{
	Count: func(ctx context.Context, tx port.Tx) (int, error) { return tx.AccessHistory().Count(ctx) },
	Purge: func(ctx context.Context, tx port.Tx, _ time.Time, limit int) (int, error) {
		return tx.AccessHistory().Purge(ctx, limit)
	},
}

func accessHistoryQuery(p publicapi.ListMyAccessHistoryParams) (accesshistory.Query, string) {
	q := accesshistory.Query{Limit: defaultAccessHistoryPage}
	if p.Limit != nil {
		if *p.Limit < 1 || *p.Limit > maxAccessHistoryPage {
			return q, "invalid_request"
		}
		q.Limit = *p.Limit
	}
	q.After = deref(p.After)
	q.Since, q.Until = deref(p.Since), deref(p.Until)
	if !q.Since.IsZero() && !q.Until.IsZero() && !q.Since.Before(q.Until) {
		return q, "invalid_request"
	}
	if p.Kind != nil {
		if !accesshistory.ValidKind(string(*p.Kind)) {
			return q, "invalid_request"
		}
		q.Kind = string(*p.Kind)
	}
	if p.ClientId != nil {
		if len(*p.ClientId) > maxAccessHistoryParamLen {
			return q, "invalid_request"
		}
		q.ClientID = *p.ClientId
	}
	q.ProxyOnly, q.UnusualOnly = deref(p.Proxy), deref(p.Unusual)
	return q, ""
}

func (s publicServer) ListMyAccessHistory(ctx context.Context, req publicapi.ListMyAccessHistoryRequestObject) (publicapi.ListMyAccessHistoryResponseObject, error) {
	au, ok := authFrom(ctx)
	if !ok {
		return publicapi.ListMyAccessHistory401JSONResponse{UnauthenticatedJSONResponse: unauthenticated()}, nil
	}
	if s.a.accessHistory == nil {
		return publicapi.ListMyAccessHistory404JSONResponse{NotFoundJSONResponse: notFound()}, nil
	}
	q, code := accessHistoryQuery(req.Params)
	if code != "" {
		return publicapi.ListMyAccessHistory400JSONResponse{BadRequestJSONResponse: publicapi.BadRequestJSONResponse{Error: code}}, nil
	}
	out, err := s.accessHistoryPage(ctx, au.PrincipalID, q)
	if errors.Is(err, accesshistory.ErrInvalidCursor) {
		return publicapi.ListMyAccessHistory400JSONResponse{BadRequestJSONResponse: publicapi.BadRequestJSONResponse{Error: "invalid_cursor"}}, nil
	}
	if err != nil {
		return nil, err
	}
	return out, nil
}

// accessHistoryPage は本人の履歴の1ページ。書き出し（ADR 0160）も使う。
func (s publicServer) accessHistoryPage(ctx context.Context, userID string, q accesshistory.Query) (publicapi.ListMyAccessHistory200JSONResponse, error) {
	var entries []accesshistory.Entry
	var next string
	names := map[string]string{}
	err := s.a.deps.Storage.View(ctx, func(ctx context.Context, tx port.Tx) error {
		var err error
		if entries, next, err = s.a.accessHistory.List(ctx, tx, s.a.realm.ID, userID, q); err != nil {
			return err
		}
		for _, e := range entries {
			if e.ClientID == "" {
				continue
			}
			if _, done := names[e.ClientID]; done {
				continue
			}
			c, err := tx.Clients().GetByPublicID(ctx, s.a.realm.ID, e.ClientID)
			switch {
			case errors.Is(err, errs.NotFound):
				names[e.ClientID] = "" // 消した連携先は ID だけを返す
			case err != nil:
				return err
			default:
				names[e.ClientID] = c.Name
			}
		}
		return nil
	})
	if err != nil {
		return publicapi.ListMyAccessHistory200JSONResponse{}, err
	}
	out := publicapi.ListMyAccessHistory200JSONResponse{Entries: make([]publicapi.AccessHistoryEntry, 0, len(entries))}
	for _, e := range entries {
		out.Entries = append(out.Entries, accessHistoryView(e, names[e.ClientID]))
	}
	if next != "" {
		out.NextCursor = new(next)
	}
	return out, nil
}

// accessHistoryView は本人に返す形にする。本人以外の操作の行為者（運営者）は返さない。
func accessHistoryView(e accesshistory.Entry, clientName string) publicapi.AccessHistoryEntry {
	v := publicapi.AccessHistoryEntry{Id: e.ID, Kind: publicapi.AccessHistoryEntryKind(e.Kind), OccurredAt: e.OccurredAt, Proxy: e.Proxy,
		Unusual: e.Unusual}
	str := func(s string) *string {
		if s == "" {
			return nil
		}
		return new(s)
	}
	v.Sid, v.SessionId, v.DeviceId, v.ClientId, v.ClientName = str(e.SID), str(e.SessionID), str(e.DeviceID), str(e.ClientID), str(clientName)
	v.Network, v.Browser, v.Country, v.Region, v.AsnOrg, v.Signal = str(e.Network), str(e.Browser), str(e.Country), str(e.Region),
		str(e.ASNOrg), str(e.Signal)
	if e.ASN != 0 {
		v.Asn = new(int64(e.ASN))
	}
	if e.Inherited {
		v.LocationInherited = new(true)
	}
	if len(e.Methods) > 0 {
		v.AuthMethods = new(e.Methods)
	}
	v.RiskType, v.Source, v.AnswerFor = str(e.RiskType), str(e.Source), str(e.AnswerFor)
	if e.RiskLevel != "" {
		v.RiskLevel = new(publicapi.AccessHistoryEntryRiskLevel(e.RiskLevel))
	}
	if e.Answer != "" {
		v.Answer = new(publicapi.AccessHistoryEntryAnswer(e.Answer))
	}
	return v
}
