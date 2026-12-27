package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"
)

// prompt は標準入力から読む。求めの表示は標準エラーに出す（標準出力はトークンだけにする）。
type prompt struct {
	stdin bool // -password-stdin。端末でなくても1行ずつ読む
	in    *bufio.Reader
}

func newPrompt() *prompt { return &prompt{in: bufio.NewReader(os.Stdin)} }

func (p *prompt) UseStdin() { p.stdin = true }

var errCanceled = errors.New("中断しました")

func (p *prompt) Secret(ctx context.Context, label string) (string, error) {
	if p.stdin {
		return wait(ctx, p.line)
	}
	fd := int(os.Stdin.Fd()) // #nosec G115 -- ファイル記述子は int に収まる
	if !term.IsTerminal(fd) {
		return "", errors.New("端末がないのでパスワードを聞けません。標準入力から渡すなら -password-stdin を付けてください")
	}
	st, err := term.GetState(fd)
	if err != nil {
		return "", err
	}
	fmt.Fprint(os.Stderr, label)
	defer fmt.Fprintln(os.Stderr)
	s, err := wait(ctx, func() (string, error) {
		b, err := term.ReadPassword(fd)
		return string(b), err
	})
	if errors.Is(err, errCanceled) {
		_ = term.Restore(fd, st) // 表示しない設定のまま端末を返さない
	}
	return s, err
}

func (p *prompt) Line(ctx context.Context, label string) (string, error) {
	if !p.stdin {
		if !term.IsTerminal(int(os.Stdin.Fd())) { // #nosec G115 -- 上と同じ
			return "", errors.New("端末がないのでワンタイムコードを聞けません。標準入力から渡すなら -password-stdin を付けてください")
		}
		fmt.Fprint(os.Stderr, label)
	}
	return wait(ctx, p.line)
}

func (p *prompt) line() (string, error) {
	s, err := p.in.ReadString('\n')
	if err != nil && (!errors.Is(err, io.EOF) || s == "") {
		return "", fmt.Errorf("標準入力を読めません: %w", err)
	}
	return strings.TrimRight(s, "\r\n"), nil
}

// wait は入力を待つ間も中断（Ctrl-C）に応える。
func wait(ctx context.Context, read func() (string, error)) (string, error) {
	type result struct {
		s   string
		err error
	}
	ch := make(chan result, 1)
	go func() { s, err := read(); ch <- result{s, err} }()
	select {
	case r := <-ch:
		return r.s, r.err
	case <-ctx.Done():
		return "", errCanceled
	}
}
