package app

import (
	"context"
	"testing"

	entmemory "github.com/imohiyoko/iam/adapters/entitlements/memory"
	"github.com/imohiyoko/iam/entitlements"
	"github.com/imohiyoko/iam/shared/feature"
)

// フィーチャー entitlements は、entitlements の Storage が無ければ起動しない（ADR 0131）。
func TestEntitlementsRequiresStore(t *testing.T) {
	e := newEnv(t)
	e.cfg.Features = &[]string{feature.Org, feature.Entitlements}
	binary := []feature.Feature{{Name: feature.Org, DataVersion: 1}, entitlements.Feature}
	if _, err := New(context.Background(), e.cfg, e.deps, binary); err == nil {
		t.Fatal("want error without an entitlements storage")
	}
	e.deps.Entitlements = entmemory.New()
	a, err := New(context.Background(), e.cfg, e.deps, binary)
	if err != nil {
		t.Fatal(err)
	}
	if a.entitlements == nil {
		t.Fatal("entitlements service is not assembled")
	}
}

// 既定ではオフで、Storage が無くても起動する。
func TestEntitlementsOffByDefault(t *testing.T) {
	e := newEnv(t)
	a, err := New(context.Background(), e.cfg, e.deps, []feature.Feature{{Name: feature.Org, DataVersion: 1}, entitlements.Feature})
	if err != nil {
		t.Fatal(err)
	}
	if a.entitlements != nil {
		t.Fatal("entitlements should be off by default")
	}
}
