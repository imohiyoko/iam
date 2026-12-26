package memory

import (
	"context"
	"errors"

	"github.com/imohiyoko/iam/entitlements"
	"github.com/imohiyoko/iam/shared/plugin"
)

func init() {
	entitlements.RegisterStore("memory", func(_ context.Context, cfg plugin.Config) (entitlements.ClosableStore, error) {
		// 永続化しないため、再起動で消える。本番では使わない（IAM の Storage の memory と同じ）。
		if !cfg.Dev {
			return nil, errors.New("entitlements storage memory: only available in development mode")
		}
		if err := cfg.CheckOptions(); err != nil {
			return nil, err
		}
		return New(), nil
	})
}

// Close は何もしない（ClosableStore のため）。
func (st *Store) Close() error { return nil }
