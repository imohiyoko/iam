package main

import (
	"errors"

	"github.com/zalando/go-keyring"

	"github.com/imohiyoko/iam/cli"
)

// osKeyring は OS の保管庫（macOS のキーチェーン、Windows の資格情報マネージャー、Linux の Secret Service）。
type osKeyring struct{}

const service = "iam-cli"

func (osKeyring) Get(key string) (string, error) {
	v, err := keyring.Get(service, key)
	if errors.Is(err, keyring.ErrNotFound) {
		return "", cli.ErrNoSecret
	}
	return v, err
}

func (osKeyring) Set(key, value string) error { return keyring.Set(service, key, value) }

func (osKeyring) Delete(key string) error {
	if err := keyring.Delete(service, key); err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return err
	}
	return nil
}
