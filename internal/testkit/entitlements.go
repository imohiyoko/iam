package testkit

import (
	entmem "github.com/imohiyoko/iam/adapters/entitlements/memory"
	"github.com/imohiyoko/iam/entitlements"
	"github.com/imohiyoko/iam/shared/clock"
)

// NewEntitlements は entitlements のテスト用に、インメモリの Store と T0 から始まる偽の時計で組んだ Service を返す
// （ADR 0131）。IAM の Storage とは状態を共有しない。
func NewEntitlements() (*entitlements.Service, *clock.Fake) {
	clk := clock.NewFake(T0)
	return &entitlements.Service{Store: entmem.New(), Clock: clk}, clk
}
