package app

import (
	"context"
	"errors"
	"net/http"

	"github.com/imohiyoko/iam/authn/account"
	"github.com/imohiyoko/iam/authn/lockrelease"
	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/server/adminapi"
	"github.com/imohiyoko/iam/server/publicapi"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/port"
	"github.com/imohiyoko/iam/shared/ratelimit"
)

// 本人によるロック（停止）の解除（ADR 0130）。きっかけが起きると解除のリンクをメールで送り、本人がリンクを踏むと解除する。

func (s publicServer) RequestLockRelease(ctx context.Context, req publicapi.RequestLockReleaseRequestObject) (publicapi.RequestLockReleaseResponseObject, error) {
	if req.Body == nil {
		return publicapi.RequestLockRelease400JSONResponse{BadRequestJSONResponse: publicapi.BadRequestJSONResponse{Error: "invalid_request"}}, nil
	}
	if err := s.a.lockRelease.Request(ctx, s.a.realm.ID, req.Body.Email); err != nil {
		return nil, err
	}
	return publicapi.RequestLockRelease202Response{}, nil
}

func (s publicServer) CompleteLockRelease(ctx context.Context, req publicapi.CompleteLockReleaseRequestObject) (publicapi.CompleteLockReleaseResponseObject, error) {
	if req.Body == nil {
		return publicapi.CompleteLockRelease400JSONResponse{BadRequestJSONResponse: publicapi.BadRequestJSONResponse{Error: "invalid_request"}}, nil
	}
	u, lifted, err := s.a.lockRelease.Complete(ctx, s.a.realm.ID, req.Body.Token, requestID(ctx))
	if errors.Is(err, lockrelease.ErrInvalidToken) {
		return publicapi.CompleteLockRelease400JSONResponse{BadRequestJSONResponse: publicapi.BadRequestJSONResponse{Error: "invalid_token"}}, nil
	}
	if err != nil {
		return nil, err
	}
	s.a.lockReleased(ctx, u, lifted)
	return publicapi.CompleteLockRelease200JSONResponse{Released: len(lifted)}, nil
}

// lockReleased は本人が停止を解除した後に、セッションの検証結果と（範囲を限った停止なら）認可のキャッシュを消す。
func (a *App) lockReleased(ctx context.Context, u port.User, lifted []port.Suspension) {
	if len(lifted) == 0 {
		return
	}
	a.sessions.Forget(ctx, a.realm.ID, u.ID)
	for _, sp := range lifted {
		if !sp.Scope.Global() {
			a.authz.Invalidate(a.realm.ID)
			return
		}
	}
}

// lockReleaseTrigger は IAM の中で起きたきっかけ（passkey の登録など）を、呼び出し側のトランザクションで知らせる。
// リンクを送れなくても、きっかけになった操作は失敗させない（回数の上限だけは記録して飛ばす）。
func (a *App) lockReleaseTrigger(ctx context.Context, tx port.Tx, u port.User, trigger string) error {
	_, err := a.lockRelease.Trigger(ctx, tx, a.realm.ID, u, trigger)
	if errors.As(err, new(*ratelimit.ExceededError)) {
		a.deps.Logger.WarnContext(ctx, "lock release link not sent: rate limited", "trigger", trigger)
		return nil
	}
	return err
}

func (s adminServer) TriggerLockRelease(ctx context.Context, req adminapi.TriggerLockReleaseRequestObject) (adminapi.TriggerLockReleaseResponseObject, error) {
	p, d, err := s.a.authorize(ctx, role.PermUsersUpdate)
	switch {
	case err != nil:
		return nil, err
	case d != nil && d.Status == http.StatusUnauthorized:
		return adminapi.TriggerLockRelease401JSONResponse(d.Body), nil
	case d != nil:
		return adminapi.TriggerLockRelease403JSONResponse(d.Body), nil
	case req.Body == nil || !account.ValidTrigger(req.Body.Trigger):
		return adminapi.TriggerLockRelease400JSONResponse{ErrorJSONResponse: adminapi.ErrorJSONResponse(adminError("invalid_request", ""))}, nil
	}
	var sent bool
	err = s.a.deps.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		u, err := tx.Users().GetByPublicID(ctx, s.a.realm.ID, req.Id)
		if err != nil {
			return err
		}
		if err := s.a.outranks(ctx, tx, p, u.ID); err != nil {
			return err
		}
		sent, err = s.a.lockRelease.Trigger(ctx, tx, s.a.realm.ID, u, req.Body.Trigger)
		return err
	})
	if errors.As(err, new(*ratelimit.ExceededError)) {
		return adminapi.TriggerLockRelease429JSONResponse(adminError(codeRateLimited, "")), nil
	}
	switch {
	case errors.Is(err, errs.NotFound):
		return adminapi.TriggerLockRelease404JSONResponse(adminError("not_found", "")), nil
	case errors.Is(err, errOutranked):
		return adminapi.TriggerLockRelease403JSONResponse(adminError(errs.CodePermissionDenied, "")), nil
	case err != nil:
		return nil, err
	}
	return adminapi.TriggerLockRelease200JSONResponse{Sent: sent}, nil
}
