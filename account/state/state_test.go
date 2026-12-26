package state

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/imohiyoko/iam/shared/port"
)

// fakeTx は停止の一覧だけを返す Tx（ほかの Repository は使わない）。
type fakeTx struct {
	port.Tx
	ss []port.Suspension
}

func (t fakeTx) Suspensions() port.SuspensionRepo { return fakeSuspensions{ss: t.ss} }

type fakeSuspensions struct {
	port.SuspensionRepo
	ss []port.Suspension
}

func (r fakeSuspensions) ListByTarget(context.Context, string, port.SuspensionTarget, string) ([]port.Suspension, error) {
	return r.ss, nil
}

var t0 = time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)

func suspension(category string, scope port.SuspensionScope, start time.Time, lifted *time.Time) port.Suspension {
	return port.Suspension{TargetType: port.SuspensionTargetUser, TargetID: "u", Category: category, StartsAt: start, LiftedAt: lifted, Scope: scope}
}

func TestScopedSuspensions(t *testing.T) {
	ctx := context.Background()
	later := t0.Add(time.Hour)
	lifted := t0.Add(30 * time.Minute)
	tx := fakeTx{ss: []port.Suspension{
		suspension(CategorySecurityRisk, port.SuspensionScope{Clients: []string{"cli_pay"}}, t0, nil),
		suspension(CategoryTOSViolation, port.SuspensionScope{Namespaces: []string{"payment"}}, t0, nil),
		suspension(CategoryBilling, port.SuspensionScope{Namespaces: []string{"billing"}}, t0, &lifted),
		suspension(CategoryCustomerRequest, port.SuspensionScope{Clients: []string{"cli_pay"}, Namespaces: []string{"shop"}}, later, nil),
	}}
	u := port.User{ID: "u", Status: port.UserActive}
	now := t0.Add(45 * time.Minute)

	// 範囲を限った停止はログインとセッションを止めない。
	if _, err := Check(ctx, tx, u, now, now); err != nil {
		t.Fatalf("Check with scoped suspensions: %v", err)
	}
	// 連携先の範囲：その連携先だけ止め、予約の開始を次の時刻として返す。
	_, err := CheckClient(ctx, tx, "r", "u", "cli_pay", now, now)
	if ue, ok := errors.AsType[*UnavailableError](err); !ok || !reflect.DeepEqual(ue.Codes, []string{"suspended.security_risk"}) {
		t.Fatalf("CheckClient(cli_pay) = %v", err)
	}
	next, err := CheckClient(ctx, tx, "r", "u", "cli_docs", now, now)
	if err != nil || next != nil {
		t.Fatalf("CheckClient(cli_docs) = %v, %v", next, err)
	}
	// 名前空間の範囲：解除したもの・予約は含めない。
	ns, err := LockedNamespaces(ctx, tx, "r", "u", now)
	if err != nil || !reflect.DeepEqual(ns, []string{"payment"}) {
		t.Fatalf("LockedNamespaces = %v, %v", ns, err)
	}
	ns, _ = LockedNamespaces(ctx, tx, "r", "u", later)
	if !reflect.DeepEqual(ns, []string{"payment", "shop"}) {
		t.Fatalf("LockedNamespaces(later) = %v", ns)
	}

	// 全体の停止は今までどおり。
	tx.ss = append(tx.ss, suspension(CategoryTOSViolation, port.SuspensionScope{}, t0, nil))
	if _, err := Check(ctx, tx, u, now, now); !errors.As(err, new(*UnavailableError)) {
		t.Fatalf("Check with a global suspension: %v", err)
	}
}
