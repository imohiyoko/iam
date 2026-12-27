package app

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"github.com/imohiyoko/imohiyoko-go/bff"

	"github.com/imohiyoko/iam/shared/port"
)

// consoleStore は運営者の画面のセッションを EphemeralStore に置く（複数のインスタンスで共有するとき。ADR 0145）。
// 中身は bff が封をしてから渡すので、ここでは読めない。Back-Channel Logout で消せるよう、sid と sub ごとに Key の一覧も置く。
type consoleStore struct{ e port.EphemeralStore }

const (
	consoleSessionKey = "console:s:"
	consoleSIDKey     = "console:sid:"
	consoleSubKey     = "console:sub:"
	consoleIndexTTL   = 24 * time.Hour // 画面のセッションの長さ（12 時間）より長く
)

func (s *consoleStore) Put(ctx context.Context, r bff.Record) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	ttl := time.Until(r.Expires)
	if ttl <= 0 {
		return s.e.Delete(ctx, consoleSessionKey+r.Key)
	}
	if err := s.e.Set(ctx, consoleSessionKey+r.Key, b, ttl); err != nil {
		return err
	}
	if r.SID != "" {
		if err := s.index(ctx, consoleSIDKey+r.SID, r.Key); err != nil {
			return err
		}
	}
	return s.index(ctx, consoleSubKey+r.Subject, r.Key)
}

// index は一覧 key に Key を足す（同時に足すと片方が落ちうるが、落ちても管理 API はトークンの系列を毎回確かめる）。
func (s *consoleStore) index(ctx context.Context, key, k string) error {
	keys, err := s.keys(ctx, key)
	if err != nil {
		return err
	}
	if slices.Contains(keys, k) {
		return nil
	}
	b, err := json.Marshal(append(keys, k))
	if err != nil {
		return err
	}
	return s.e.Set(ctx, key, b, consoleIndexTTL)
}

func (s *consoleStore) keys(ctx context.Context, key string) ([]string, error) {
	b, ok, err := s.e.Get(ctx, key)
	if err != nil || !ok {
		return nil, err
	}
	var keys []string
	_ = json.Unmarshal(b, &keys)
	return keys, nil
}

func (s *consoleStore) Get(ctx context.Context, key string) (bff.Record, error) {
	b, ok, err := s.e.Get(ctx, consoleSessionKey+key)
	if err != nil {
		return bff.Record{}, err
	}
	var r bff.Record
	if !ok || json.Unmarshal(b, &r) != nil || !time.Now().Before(r.Expires) {
		return bff.Record{}, bff.ErrNotFound
	}
	return r, nil
}

func (s *consoleStore) Delete(ctx context.Context, key string) error {
	return s.e.Delete(ctx, consoleSessionKey+key)
}

func (s *consoleStore) DeleteBy(ctx context.Context, subject, sid string) error {
	key := consoleSubKey + subject
	if sid != "" {
		key = consoleSIDKey + sid
	}
	keys, err := s.keys(ctx, key)
	if err != nil {
		return err
	}
	for _, k := range keys {
		if err := s.Delete(ctx, k); err != nil {
			return err
		}
	}
	return s.e.Delete(ctx, key)
}
