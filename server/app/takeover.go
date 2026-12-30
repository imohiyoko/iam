package app

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/imohiyoko/iam/authn/takeover"
	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/server/adminapi"
	"github.com/imohiyoko/iam/server/config"
	"github.com/imohiyoko/iam/server/publicapi"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/port"
)

// 本人が乗っ取りに気づいて止める（フィーチャー takeover_response。ADR 0133）：「自分ではない」の報告と、端末の締め出し。

// takeoverService は締め出しの仕組みを組み立てる。loginProtection から呼ぶ（a.devices の後）。
func (a *App) takeoverService(cfg config.Config, d Deps) *takeover.Service {
	return &takeover.Service{Storage: d.Storage, Cache: d.Ephemeral, Clock: d.Clock, Sessions: a.sessions, Accounts: a.accounts,
		Notify: a.notify, Lookup: a.devices.Lookup, BlockTTL: cfg.Security.Takeover.BlockTTL.D(), ReleaseTTL: cfg.Security.EmailFlow.TTL.D(),
		PerUser: a.accountLimiter(), Log: d.Logger}
}

// takeoverClient は監査ログに残す接続元。
func (a *App) takeoverClient(ctx context.Context) takeover.Client {
	c := a.clientOf(ctx)
	return takeover.Client{IP: c.IP, UserAgent: c.UserAgent, RequestID: c.RequestID}
}

func deviceBlockOut(b port.DeviceBlock) publicapi.DeviceBlock {
	out := publicapi.DeviceBlock{Id: b.PublicID, CreatedAt: b.CreatedAt, ExpiresAt: b.ExpiresAt}
	if b.DeviceID != "" {
		out.DeviceId = &b.DeviceID
	}
	return out
}

func (s publicServer) ReportMySession(ctx context.Context, req publicapi.ReportMySessionRequestObject) (publicapi.ReportMySessionResponseObject, error) {
	au, ok := authFrom(ctx)
	if !ok {
		return publicapi.ReportMySession401JSONResponse{UnauthenticatedJSONResponse: unauthenticated()}, nil
	}
	if s.a.takeover == nil {
		return publicapi.ReportMySession404JSONResponse{NotFoundJSONResponse: notFound()}, nil
	}
	code, err := s.mayEnd(ctx, au, req.Id, false)
	switch {
	case errors.Is(err, errs.NotFound):
		return publicapi.ReportMySession404JSONResponse{NotFoundJSONResponse: notFound()}, nil
	case err != nil:
		return nil, err
	case code == codeReauthRequired:
		return publicapi.ReportMySession401JSONResponse{UnauthenticatedJSONResponse: reauthRequired()}, nil
	case code != "":
		return publicapi.ReportMySession403JSONResponse{DeniedJSONResponse: publicapi.DeniedJSONResponse{Error: code}}, nil
	}
	block := req.Body == nil || req.Body.BlockDevice == nil || *req.Body.BlockDevice
	var rep takeover.Reported
	err = s.a.deps.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		target, err := tx.Sessions().Get(ctx, s.a.realm.ID, req.Id)
		if err != nil {
			return err
		}
		if target.PrincipalType != port.PrincipalUser || target.PrincipalID != au.PrincipalID {
			return errs.NotFound
		}
		caller, err := tx.Sessions().Get(ctx, s.a.realm.ID, au.SessionID)
		if err != nil {
			return err
		}
		rep, err = s.a.takeover.Report(ctx, tx, caller, target, block, au.Actor(), s.a.takeoverClient(ctx))
		return err
	})
	switch {
	case errors.Is(err, errs.NotFound):
		return publicapi.ReportMySession404JSONResponse{NotFoundJSONResponse: notFound()}, nil
	case errors.Is(err, errs.Invalid):
		return publicapi.ReportMySession400JSONResponse{BadRequestJSONResponse: publicapi.BadRequestJSONResponse{Error: "own_session"}}, nil
	case errCode(err) == takeover.CodeOlderCredentialRequired:
		return publicapi.ReportMySession403JSONResponse{DeniedJSONResponse: publicapi.DeniedJSONResponse{Error: takeover.CodeOlderCredentialRequired}}, nil
	case err != nil:
		return nil, err
	}
	s.a.sessions.ForgetIDs(ctx, s.a.realm.ID, rep.Revoked)
	out := publicapi.ReportMySession200JSONResponse{Revoked: len(rep.Revoked), Since: &rep.Since}
	if rep.Block != nil {
		b := deviceBlockOut(*rep.Block)
		out.Block = &b
	}
	return out, nil
}

func (s publicServer) ListMyDeviceBlocks(ctx context.Context, _ publicapi.ListMyDeviceBlocksRequestObject) (publicapi.ListMyDeviceBlocksResponseObject, error) {
	au, ok := authFrom(ctx)
	if !ok {
		return publicapi.ListMyDeviceBlocks401JSONResponse{UnauthenticatedJSONResponse: unauthenticated()}, nil
	}
	if s.a.takeover == nil {
		return publicapi.ListMyDeviceBlocks404JSONResponse{NotFoundJSONResponse: notFound()}, nil
	}
	var bs []port.DeviceBlock
	err := s.a.deps.Storage.View(ctx, func(ctx context.Context, tx port.Tx) error {
		var err error
		bs, err = s.a.takeover.Active(ctx, tx, s.a.realm.ID, au.PrincipalID)
		return err
	})
	if err != nil {
		return nil, err
	}
	out := publicapi.ListMyDeviceBlocks200JSONResponse{Blocks: make([]publicapi.DeviceBlock, 0, len(bs))}
	for _, b := range bs {
		out.Blocks = append(out.Blocks, deviceBlockOut(b))
	}
	return out, nil
}

func (s publicServer) RemoveMyDeviceBlock(ctx context.Context, req publicapi.RemoveMyDeviceBlockRequestObject) (publicapi.RemoveMyDeviceBlockResponseObject, error) {
	au, ok := authFrom(ctx)
	if !ok {
		return publicapi.RemoveMyDeviceBlock401JSONResponse{UnauthenticatedJSONResponse: unauthenticated()}, nil
	}
	if s.a.takeover == nil {
		return publicapi.RemoveMyDeviceBlock404JSONResponse{NotFoundJSONResponse: notFound()}, nil
	}
	if !s.recent(ctx, au, role.ActionMeSessions) {
		return publicapi.RemoveMyDeviceBlock401JSONResponse{UnauthenticatedJSONResponse: reauthRequired()}, nil
	}
	err := s.a.deps.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		caller, err := tx.Sessions().Get(ctx, s.a.realm.ID, au.SessionID)
		if err != nil {
			return err
		}
		return s.a.takeover.Unblock(ctx, tx, caller, req.Id, au.Actor(), s.a.takeoverClient(ctx))
	})
	switch {
	case errors.Is(err, errs.NotFound):
		return publicapi.RemoveMyDeviceBlock404JSONResponse{NotFoundJSONResponse: notFound()}, nil
	case errCode(err) == takeover.CodeOlderCredentialRequired:
		return publicapi.RemoveMyDeviceBlock403JSONResponse{DeniedJSONResponse: publicapi.DeniedJSONResponse{Error: takeover.CodeOlderCredentialRequired}}, nil
	case err != nil:
		return nil, err
	}
	return publicapi.RemoveMyDeviceBlock204Response{}, nil
}

func (s publicServer) RequestDeviceBlockRelease(ctx context.Context, req publicapi.RequestDeviceBlockReleaseRequestObject) (publicapi.RequestDeviceBlockReleaseResponseObject, error) {
	if s.a.takeover == nil {
		return publicapi.RequestDeviceBlockRelease404JSONResponse{NotFoundJSONResponse: notFound()}, nil
	}
	if req.Body == nil {
		return publicapi.RequestDeviceBlockRelease400JSONResponse{BadRequestJSONResponse: publicapi.BadRequestJSONResponse{Error: "invalid_request"}}, nil
	}
	if err := s.a.takeover.RequestRelease(ctx, s.a.realm.ID, req.Body.Email, cookie(ctx, s.a.cookie(deviceCookie))); err != nil {
		return nil, err
	}
	return publicapi.RequestDeviceBlockRelease202Response{}, nil
}

func (s publicServer) CompleteDeviceBlockRelease(ctx context.Context, req publicapi.CompleteDeviceBlockReleaseRequestObject) (publicapi.CompleteDeviceBlockReleaseResponseObject, error) {
	if s.a.takeover == nil {
		return publicapi.CompleteDeviceBlockRelease404JSONResponse{NotFoundJSONResponse: notFound()}, nil
	}
	if req.Body == nil {
		return publicapi.CompleteDeviceBlockRelease400JSONResponse{BadRequestJSONResponse: publicapi.BadRequestJSONResponse{Error: "invalid_request"}}, nil
	}
	err := s.a.takeover.CompleteRelease(ctx, s.a.realm.ID, req.Body.Token, s.a.takeoverClient(ctx))
	if errors.Is(err, takeover.ErrInvalidToken) {
		return publicapi.CompleteDeviceBlockRelease400JSONResponse{BadRequestJSONResponse: publicapi.BadRequestJSONResponse{Error: "invalid_token"}}, nil
	}
	if err != nil {
		return nil, err
	}
	return publicapi.CompleteDeviceBlockRelease204Response{}, nil
}

// ---------------------------------------------------------------------------
// 運営者

func (s adminServer) ListUserDeviceBlocks(ctx context.Context, req adminapi.ListUserDeviceBlocksRequestObject) (adminapi.ListUserDeviceBlocksResponseObject, error) {
	_, d, err := s.a.authorize(ctx, role.PermUsersRead)
	o, ok, err := outcomeOf(d, err)
	if ok && s.a.takeover == nil {
		o, ok = failed(http.StatusNotFound, "not_found"), false
	}
	if ok {
		var bs []port.DeviceBlock
		err = s.a.deps.Storage.View(ctx, func(ctx context.Context, tx port.Tx) error {
			u, err := tx.Users().GetByPublicID(ctx, s.a.realm.ID, req.Id)
			if err != nil {
				return err
			}
			bs, err = s.a.takeover.Active(ctx, tx, s.a.realm.ID, u.ID)
			return err
		})
		if o, ok, err = outcomeOf(nil, err); ok {
			out := adminapi.ListUserDeviceBlocks200JSONResponse{Blocks: make([]adminapi.DeviceBlock, 0, len(bs))}
			for _, b := range bs {
				v := adminapi.DeviceBlock{Id: b.PublicID, CreatedAt: b.CreatedAt, ExpiresAt: b.ExpiresAt}
				if b.DeviceID != "" {
					v.DeviceId = &b.DeviceID
				}
				out.Blocks = append(out.Blocks, v)
			}
			return out, nil
		}
	}
	if err != nil {
		return nil, err
	}
	switch o.status {
	case http.StatusUnauthorized:
		return adminapi.ListUserDeviceBlocks401JSONResponse{ErrorJSONResponse: adminapi.ErrorJSONResponse(o.body)}, nil
	case http.StatusForbidden:
		return adminapi.ListUserDeviceBlocks403JSONResponse(o.body), nil
	default:
		return adminapi.ListUserDeviceBlocks404JSONResponse(o.body), nil
	}
}

func (s adminServer) RemoveUserDeviceBlock(ctx context.Context, req adminapi.RemoveUserDeviceBlockRequestObject) (adminapi.RemoveUserDeviceBlockResponseObject, error) {
	p, d, err := s.a.authorize(ctx, role.PermCredentialsRevoke)
	o, ok, err := outcomeOf(d, err)
	if ok && s.a.takeover == nil {
		o, ok = failed(http.StatusNotFound, "not_found"), false
	}
	if ok {
		err = s.a.deps.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
			u, err := tx.Users().GetByPublicID(ctx, s.a.realm.ID, req.Id)
			if err != nil {
				return err
			}
			if err := s.a.outranks(ctx, tx, p, u.ID); err != nil {
				return err
			}
			c := s.a.clientOf(ctx)
			return s.a.takeover.RemoveByOperator(ctx, tx, s.a.realm.ID, u.ID, req.BlockId, p.Actor,
				takeover.Client{IP: c.IP, UserAgent: c.UserAgent, RequestID: c.RequestID})
		})
		if errors.Is(err, errOutranked) {
			o, err = failed(http.StatusForbidden, errs.CodePermissionDenied), nil
		} else if o, ok, err = outcomeOf(nil, err); ok {
			return adminapi.RemoveUserDeviceBlock204Response{}, nil
		}
	}
	if err != nil {
		return nil, err
	}
	switch o.status {
	case http.StatusUnauthorized:
		return adminapi.RemoveUserDeviceBlock401JSONResponse{ErrorJSONResponse: adminapi.ErrorJSONResponse(o.body)}, nil
	case http.StatusForbidden:
		return adminapi.RemoveUserDeviceBlock403JSONResponse(o.body), nil
	default:
		return adminapi.RemoveUserDeviceBlock404JSONResponse(o.body), nil
	}
}

// deviceBlockCleaner はフィーチャー takeover_response の片付け。締め出しを消す。
var deviceBlockCleaner = cleaner{
	Count: func(ctx context.Context, tx port.Tx) (int, error) { return tx.DeviceBlocks().Count(ctx) },
	Purge: func(ctx context.Context, tx port.Tx, _ time.Time, limit int) (int, error) {
		return tx.DeviceBlocks().Purge(ctx, limit)
	},
}
