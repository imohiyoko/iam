package entstore

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/imohiyoko/iam/entitlements"
	"github.com/imohiyoko/iam/shared/plugin"
)

func init() {
	entitlements.RegisterStore("postgres", func(ctx context.Context, cfg plugin.Config) (entitlements.ClosableStore, error) {
		if err := cfg.CheckOptions("dsn", "auto_migrate", "max_open_conns"); err != nil {
			return nil, err
		}
		dsn := cfg.Option("dsn", "")
		if dsn == "" {
			return nil, errors.New("entitlements storage postgres: dsn is required")
		}
		maxOpen, err := strconv.Atoi(cfg.Option("max_open_conns", "10"))
		if err != nil || maxOpen < 0 {
			return nil, fmt.Errorf("entitlements storage postgres: max_open_conns must be a non-negative integer: %q", cfg.Option("max_open_conns", ""))
		}
		return Open(ctx, dsn, Options{AutoMigrate: cfg.Option("auto_migrate", "true") == "true", MaxOpenConns: maxOpen})
	})
}
