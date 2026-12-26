package entstore

import (
	"context"
	"errors"

	"github.com/imohiyoko/iam/entitlements"
	"github.com/imohiyoko/iam/shared/plugin"
)

func init() {
	entitlements.RegisterStore("sqlite", func(ctx context.Context, cfg plugin.Config) (entitlements.ClosableStore, error) {
		if err := cfg.CheckOptions("path", "auto_migrate"); err != nil {
			return nil, err
		}
		path := cfg.Option("path", "")
		if path == "" {
			return nil, errors.New("entitlements storage sqlite: path is required")
		}
		return Open(ctx, path, Options{AutoMigrate: cfg.Option("auto_migrate", "true") == "true"})
	})
}
