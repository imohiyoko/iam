package storagetest

import (
	"context"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/imohiyoko/iam/shared/id"
	"github.com/imohiyoko/iam/shared/port"
)

// なりすましの依頼（authn_impersonation_requests。ADR 0135）の契約。

func newImpersonationRequest(realmID, requesterID, userID, clientID string, at time.Time) port.ImpersonationRequest {
	return port.ImpersonationRequest{ID: id.New(id.ImpersonationRequest), PublicID: id.NewExternal(id.ImpersonationRequest), RealmID: realmID,
		RequesterID: requesterID, UserID: userID, ClientID: clientID, Reason: "問い合わせ #1", Approval: port.ImpersonationApprovalUser,
		Window: 30 * time.Minute, CreatedAt: at, PendingUntil: at.Add(24 * time.Hour)}
}

func requestIDs(rs []port.ImpersonationRequest) []string {
	out := []string{}
	for _, r := range rs {
		out = append(out, r.ID)
	}
	return out
}

func testImpersonationRequests(t *testing.T, h Harness) {
	s, _ := open(t, h)
	r, r2 := id.New(id.Realm), id.New(id.Realm)
	op, op2, u, u2 := id.New(id.User), id.New(id.User), id.New(id.User), id.New(id.User)
	a := newImpersonationRequest(r, op, u, "cli_a", T0)
	b := newImpersonationRequest(r, op2, u, "cli_a", T0.Add(time.Minute))
	b.Approval, b.Reference = port.ImpersonationApprovalOperators, "warrant-7"
	hold := T0.Add(48 * time.Hour)
	b.NotifyHoldUntil = &hold
	c := newImpersonationRequest(r, op, u2, "cli_b", T0.Add(time.Minute))
	d := newImpersonationRequest(r2, op, u, "cli_a", T0.Add(2*time.Minute))
	tx(t, s, func(ctx context.Context, tx port.Tx) error {
		repo := tx.ImpersonationRequests()
		for _, x := range []port.ImpersonationRequest{a, b, c, d} {
			if err := repo.Create(ctx, x); err != nil {
				return err
			}
		}
		if err := conflict("same id", repo.Create(ctx, a)); err != nil {
			return err
		}
		dup := newImpersonationRequest(r, op, u, "cli_a", T0)
		dup.PublicID = a.PublicID
		if err := conflict("same public id", repo.Create(ctx, dup)); err != nil {
			return err
		}
		if got, err := repo.Get(ctx, r, b.ID); err != nil || !reflect.DeepEqual(got, b) {
			return fmt.Errorf("get = %+v, %v", got, err)
		}
		if got, err := repo.GetByPublicID(ctx, r, a.PublicID); err != nil || !reflect.DeepEqual(got, a) {
			return fmt.Errorf("get by public id = %+v, %v", got, err)
		}
		if err := notFound("other realm", second(repo.Get(ctx, r2, a.ID))); err != nil {
			return err
		}
		if err := notFound("other realm public", second(repo.GetByPublicID(ctx, r2, a.PublicID))); err != nil {
			return err
		}
		// 承認・拒否・取り消しの列だけを置き換える。
		at, end := T0.Add(time.Hour), T0.Add(90*time.Minute)
		upd := b
		upd.Approvals = []port.ImpersonationApproval{{UserID: op, At: at}}
		upd.ApprovedAt, upd.EndsAt, upd.ConsentedAt, upd.DeniedAt, upd.RevokedAt, upd.RevokedBy = &at, &end, &at, &at, &end, "user:usr_x"
		upd.Reason = "書き換えない"
		if err := repo.Update(ctx, upd); err != nil {
			return err
		}
		want := upd
		want.Reason = b.Reason
		if got, err := repo.Get(ctx, r, b.ID); err != nil || !reflect.DeepEqual(got, want) {
			return fmt.Errorf("after update = %+v, %v", got, err)
		}
		missing := newImpersonationRequest(r, op, u, "cli_a", T0)
		if err := notFound("update missing", repo.Update(ctx, missing)); err != nil {
			return err
		}
		// 一覧は作成時刻の降順（同時刻は ID の降順）。
		got, err := repo.ListByUser(ctx, r, u, 10)
		if err != nil || !reflect.DeepEqual(requestIDs(got), []string{b.ID, a.ID}) {
			return fmt.Errorf("list by user = %v, %v", requestIDs(got), err)
		}
		if got, err := repo.ListByUser(ctx, r, u, 1); err != nil || !reflect.DeepEqual(requestIDs(got), []string{b.ID}) {
			return fmt.Errorf("list by user limit = %v, %v", requestIDs(got), err)
		}
		// Latest は同じ組の最新だけ。
		later := newImpersonationRequest(r, op, u, "cli_a", T0.Add(time.Hour))
		if err := repo.Create(ctx, later); err != nil {
			return err
		}
		if got, err := repo.Latest(ctx, r, op, u, "cli_a"); err != nil || got.ID != later.ID {
			return fmt.Errorf("latest = %+v, %v", got.ID, err)
		}
		if err := notFound("latest other client", second(repo.Latest(ctx, r, op, u, "cli_z"))); err != nil {
			return err
		}
		byOp, err := repo.ListByRequester(ctx, r, op, 10)
		if err != nil {
			return err
		}
		wantOp := []string{later.ID, c.ID, a.ID}
		if !reflect.DeepEqual(requestIDs(byOp), wantOp) {
			return fmt.Errorf("list by requester = %v, want %v", requestIDs(byOp), wantOp)
		}
		// ユーザーの消去：本人としても依頼者としても消える。別の realm は残る。
		if n, err := repo.DeleteByUser(ctx, r, op); err != nil || n != 3 {
			return fmt.Errorf("delete by requester = %d, %v", n, err)
		}
		if n, err := repo.DeleteByUser(ctx, r, u); err != nil || n != 1 {
			return fmt.Errorf("delete by user = %d, %v", n, err)
		}
		if got, err := repo.ListByUser(ctx, r2, u, 10); err != nil || len(got) != 1 {
			return fmt.Errorf("other realm after delete = %v, %v", requestIDs(got), err)
		}
		if n, err := repo.Count(ctx); err != nil || n != 1 {
			return fmt.Errorf("count = %d, %v", n, err)
		}
		if n, err := repo.Purge(ctx, 10); err != nil || n != 1 {
			return fmt.Errorf("purge = %d, %v", n, err)
		}
		if n, err := repo.Count(ctx); err != nil || n != 0 {
			return fmt.Errorf("count after purge = %d, %v", n, err)
		}
		return nil
	})
	// ユーザーの消去（UserRepo.Erase）と連携先の削除（ClientRepo.Delete）でも消える。
	tx(t, s, func(ctx context.Context, tx port.Tx) error {
		operator, target := newUser(r), newUser(r)
		cl := port.Client{ID: id.New(id.Client), PublicID: id.NewExternal(id.Client), RealmID: r, Name: "Support", TrustLevel: port.TrustFirstParty,
			RedirectURIs: []string{"https://support.example.com/cb"}, PostLogoutRedirectURIs: []string{}, AuthMethod: port.ClientAuthSecret,
			IDTokenAlg: port.AlgES256, CreatedAt: T0, UpdatedAt: T0}
		for _, x := range []port.User{operator, target} {
			if err := tx.Users().Create(ctx, x); err != nil {
				return err
			}
		}
		if err := tx.Clients().Create(ctx, cl); err != nil {
			return err
		}
		viaErase := newImpersonationRequest(r, operator.ID, target.ID, "cli_other", T0)
		viaClient := newImpersonationRequest(r, op, u, cl.ID, T0)
		kept := newImpersonationRequest(r, op, u, "cli_other", T0)
		for _, x := range []port.ImpersonationRequest{viaErase, viaClient, kept} {
			if err := tx.ImpersonationRequests().Create(ctx, x); err != nil {
				return err
			}
		}
		if err := tx.Users().Erase(ctx, r, operator.ID, T0.Add(time.Hour)); err != nil {
			return err
		}
		if err := notFound("request after requester erase", second(tx.ImpersonationRequests().Get(ctx, r, viaErase.ID))); err != nil {
			return err
		}
		if err := tx.Clients().Delete(ctx, r, cl.ID); err != nil {
			return err
		}
		if err := notFound("request after client delete", second(tx.ImpersonationRequests().Get(ctx, r, viaClient.ID))); err != nil {
			return err
		}
		return second(tx.ImpersonationRequests().Get(ctx, r, kept.ID))
	})
}
