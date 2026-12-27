package app

import (
	"context"
	"errors"

	"github.com/imohiyoko/iam/authn/accesshistory"
	"github.com/imohiyoko/iam/authn/session"
	"github.com/imohiyoko/iam/authn/ssf"
	"github.com/imohiyoko/iam/authn/takeover"
	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/server/publicapi"
	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/eventlog"
	"github.com/imohiyoko/iam/shared/port"
)

// ほかのサービスから受けた兆候（SSF の risk-level-change）への本人の答え（ADR 0150）。答えは監査ログに残し、SSF の送信側が
// 標準の risk-level-change（「自分だ」は LOW、「自分ではない」は HIGH）にして送ってきたサービスに知らせる。

// riskAnswer は答えの結果。
type riskAnswer int

const (
	riskAnswered riskAnswer = iota
	riskNotFound
	riskReauth
	riskOlderCredential
)

// answerRisk は本人の兆候の行 entryID に答える。confirm なら直近の認証と前からの認証手段を確かめ、点数を 0 にする。
func (s publicServer) answerRisk(ctx context.Context, au auth, entryID string, confirm bool) (riskAnswer, error) {
	if s.a.accessHistory == nil {
		return riskNotFound, nil
	}
	rc := s.a.cfg.Security.RiskConfirmation
	if confirm && !s.recent(ctx, au, role.ActionMeSessions) {
		return riskReauth, nil
	}
	var after func()
	out := riskAnswered
	err := s.a.deps.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		after, out = nil, riskAnswered
		now := s.a.deps.Clock.Now()
		e, err := s.a.accessHistory.Pending(ctx, tx, s.a.realm.ID, au.PrincipalID, entryID, now.Add(-rc.Window.D()))
		if err != nil {
			return err
		}
		caller, err := tx.Sessions().Get(ctx, s.a.realm.ID, au.SessionID)
		if err != nil {
			return err
		}
		u, err := tx.Users().Get(ctx, s.a.realm.ID, au.PrincipalID)
		if err != nil {
			return err
		}
		typ := ssf.AuditRiskDenied
		if confirm {
			// 乗っ取った人が足した認証手段で点数を下げられないように、前から本人のものだった認証手段でのログインに限る。
			// 始めたばかりの人は、アカウントを作ったときの認証手段（新規登録で確かめたメールなど）で答えられる。
			cutoff := now.Add(-rc.CredentialAge.D())
			if u.CreatedAt.After(cutoff) {
				cutoff = u.CreatedAt
			}
			if e.OccurredAt.Before(cutoff) {
				cutoff = e.OccurredAt
			}
			ok, err := takeover.CredentialsPredate(ctx, tx, caller, cutoff)
			if err != nil {
				return err
			}
			if !ok {
				out = riskOlderCredential
				return nil
			}
			ids, err := s.a.sessions.SetUserRisk(ctx, tx, s.a.realm.ID, u.ID, session.RiskChanges{e.RiskType: new(0)}, au.Actor(), requestID(ctx))
			if err != nil && errs.KindOf(err) != errs.KindInvalid { // 種類を止めてあっても答えは残す
				return err
			}
			after = func() { s.a.sessions.ForgetIDs(ctx, s.a.realm.ID, ids) }
			typ = ssf.AuditRiskConfirmed
		}
		c := s.a.clientOf(ctx)
		_, err = eventlog.Record(ctx, tx, s.a.deps.Clock, audit.Event{Type: typ, Result: audit.ResultSuccess, RealmID: s.a.realm.ID,
			Actor: au.Actor(), SessionID: caller.ID, IP: c.IP, UserAgent: c.UserAgent, RequestID: c.RequestID,
			Details: map[string]any{"user_id": u.PublicID, "entry_id": e.ID, "risk_type": e.RiskType, "risk_level": e.RiskLevel, "sid": caller.SID}})
		return err
	})
	switch {
	case errors.Is(err, errs.NotFound):
		return riskNotFound, nil
	case err != nil:
		return 0, err
	}
	if after != nil {
		after()
	}
	return out, nil
}

func (s publicServer) ConfirmMyRisk(ctx context.Context, req publicapi.ConfirmMyRiskRequestObject) (publicapi.ConfirmMyRiskResponseObject, error) {
	au, ok := authFrom(ctx)
	if !ok {
		return publicapi.ConfirmMyRisk401JSONResponse{UnauthenticatedJSONResponse: unauthenticated()}, nil
	}
	r, err := s.answerRisk(ctx, au, req.Id, true)
	if errors.Is(err, accesshistory.ErrAnswered) || errors.Is(err, accesshistory.ErrSuperseded) {
		return publicapi.ConfirmMyRisk409JSONResponse{ConflictJSONResponse: publicapi.ConflictJSONResponse{Error: errCode(err)}}, nil
	}
	if err != nil {
		return nil, err
	}
	switch r {
	case riskNotFound:
		return publicapi.ConfirmMyRisk404JSONResponse{NotFoundJSONResponse: notFound()}, nil
	case riskReauth:
		return publicapi.ConfirmMyRisk401JSONResponse{UnauthenticatedJSONResponse: reauthRequired()}, nil
	case riskOlderCredential:
		return publicapi.ConfirmMyRisk403JSONResponse{DeniedJSONResponse: publicapi.DeniedJSONResponse{Error: takeover.CodeOlderCredentialRequired}}, nil
	}
	return publicapi.ConfirmMyRisk204Response{}, nil
}

func (s publicServer) DenyMyRisk(ctx context.Context, req publicapi.DenyMyRiskRequestObject) (publicapi.DenyMyRiskResponseObject, error) {
	au, ok := authFrom(ctx)
	if !ok {
		return publicapi.DenyMyRisk401JSONResponse{UnauthenticatedJSONResponse: unauthenticated()}, nil
	}
	r, err := s.answerRisk(ctx, au, req.Id, false)
	if errors.Is(err, accesshistory.ErrAnswered) || errors.Is(err, accesshistory.ErrSuperseded) {
		return publicapi.DenyMyRisk409JSONResponse{ConflictJSONResponse: publicapi.ConflictJSONResponse{Error: errCode(err)}}, nil
	}
	if err != nil {
		return nil, err
	}
	if r == riskNotFound {
		return publicapi.DenyMyRisk404JSONResponse{NotFoundJSONResponse: notFound()}, nil
	}
	return publicapi.DenyMyRisk204Response{}, nil
}
