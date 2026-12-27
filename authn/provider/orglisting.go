package provider

import (
	"context"
	"errors"

	"github.com/imohiyoko/iam/authn/org"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/port"
)

// EnterableOrgs は、連携先 cl に出したアクセストークン token の本人が、今入れる Org（active な Membership があり、停止中・有効期間の外・
// 削除の予定でないもの）を、所属した順に返す（ADR 0143）。自前の API に向けたトークン（RFC 8707）でもよい。
//
// 使えないトークン、ほかの連携先のトークン、Token Exchange のトークン（委任・なりすまし）は、区別せず ErrInvalidToken。
// ログインポリシーは見ない（Org を選んで認可をやり直すときに確かめる。ADR 0142）。
func (t *Tokens) EnterableOrgs(ctx context.Context, tx port.Tx, cl port.Client, token string) ([]port.Org, error) {
	a, err := t.Validate(ctx, tx, cl.RealmID, token)
	if err != nil {
		return nil, err
	}
	if a.Grant.ClientID != cl.ID || a.Grant.Exchange != "" {
		return nil, ErrInvalidToken
	}
	js, err := t.Orgs.ListForUser(ctx, tx, cl.RealmID, a.Grant.UserID)
	if err != nil {
		return nil, err
	}
	now := t.Clock.Now()
	out := make([]port.Org, 0, len(js))
	for _, j := range js {
		_, err := org.Check(ctx, tx, j.Org, j.Membership, now)
		if _, ok := errors.AsType[errs.Denial](err); ok || errors.Is(err, org.ErrNoAvailableOrg) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, j.Org)
	}
	return out, nil
}
