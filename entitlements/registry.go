package entitlements

import (
	"context"
	"fmt"
	"io"
	"sort"
	"sync"

	"github.com/imohiyoko/iam/shared/feature"
	"github.com/imohiyoko/iam/shared/plugin"
)

// Feature はフィーチャー entitlements（既定オフ。ADR 0131）。データは entitlements の Storage（entitlements_ の表）にあり、
// IAM の Storage には無い。
var Feature = feature.Feature{Name: feature.Entitlements, DataVersion: 1, Requires: []string{feature.Org}}

// ClosableStore は閉じられる Store。アダプタが返す。
type ClosableStore interface {
	Store
	io.Closer
}

// StoreFactory は設定から Store を作る。アダプタは init で RegisterStore を呼ぶ（IAM の Storage のアダプタと同じ自己登録）。
// IAM の port.Storage とは別のポートなので、shared/plugin ではなくここに置く。
type StoreFactory func(context.Context, plugin.Config) (ClosableStore, error)

var (
	storeMu        sync.Mutex
	storeFactories = map[string]StoreFactory{}
)

// RegisterStore は Store のアダプタを登録する。
func RegisterStore(name string, f StoreFactory) {
	storeMu.Lock()
	defer storeMu.Unlock()
	if _, dup := storeFactories[name]; dup {
		panic(fmt.Sprintf("entitlements: duplicate store adapter %q", name))
	}
	storeFactories[name] = f
}

// LookupStore は登録した Store のアダプタを返す。
func LookupStore(name string) (StoreFactory, error) {
	storeMu.Lock()
	defer storeMu.Unlock()
	f, ok := storeFactories[name]
	if !ok {
		return nil, fmt.Errorf("entitlements: store adapter %q is not included in this binary", name)
	}
	return f, nil
}

// StoreAdapters は登録した Store のアダプタの名前を返す。
func StoreAdapters() []string {
	storeMu.Lock()
	defer storeMu.Unlock()
	out := make([]string, 0, len(storeFactories))
	for n := range storeFactories {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}
