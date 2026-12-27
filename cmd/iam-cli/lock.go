package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

var errLocked = errors.New("locked")

// lock は path のファイルをロックする。ほかの iam-cli が使っていれば空くまで待つ。プロセスが落ちれば OS が外す。
func lock(ctx context.Context, path string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304 -- 設定の置き場所の中の決まった名前
	if err != nil {
		return nil, err
	}
	for told := false; ; {
		err := tryLock(f)
		if err == nil {
			return func() { _ = f.Close() }, nil // 閉じればロックも外れる
		}
		if !errors.Is(err, errLocked) {
			_ = f.Close()
			return nil, err
		}
		if !told {
			fmt.Fprintln(os.Stderr, "ほかの iam-cli が終わるのを待っています")
			told = true
		}
		select {
		case <-ctx.Done():
			_ = f.Close()
			return nil, errCanceled
		case <-time.After(50 * time.Millisecond):
		}
	}
}
