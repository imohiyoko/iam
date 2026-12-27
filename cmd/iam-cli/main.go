// Command iam-cli は、利用者が端末から iam にログインし、API を呼ぶためのトークンを受け取る CLI（ADR 0150）。
// 中身は cli にあり、ここは OS に依るもの（保管庫、端末の入力、ブラウザ、ロック）を渡す。サーバーの iam とは別のバイナリ。
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"syscall"

	"github.com/imohiyoko/iam/cli"
)

// version はビルド時に -ldflags "-X main.version=…" で埋め込む。
var version = "dev"

func main() {
	if err := run(); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "iam-cli:", err)
		os.Exit(1)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	dir := os.Getenv("IAM_CLI_DIR")
	if dir == "" {
		base, err := os.UserConfigDir()
		if err != nil {
			return err
		}
		dir = filepath.Join(base, "iam-cli")
	}
	args := os.Args[1:]
	a := &cli.App{Version: version, Dir: dir, Keyring: osKeyring{}, OpenBrowser: openBrowser, Lock: lock, Stdout: os.Stdout, Stderr: os.Stderr,
		Prompt: newPrompt(slices.Contains(args, "-password-stdin") || slices.Contains(args, "--password-stdin"))}
	return a.Run(ctx, args)
}

// openBrowser は url（iam-cli が組み立てた https か localhost の URL）を既定のブラウザで開く。シェルは通さない。
func openBrowser(url string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url) // #nosec G204 -- 引数は1つの URL で、シェルを通さない
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url) // #nosec G204 -- 上と同じ
	default:
		cmd = exec.Command("xdg-open", url) // #nosec G204 -- 上と同じ
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
