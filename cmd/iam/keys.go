package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/imohiyoko/iam/adapters/keystore/keyfile"
	"github.com/imohiyoko/iam/adapters/keystore/wrapped"
	"github.com/imohiyoko/iam/server/config"
	"github.com/imohiyoko/iam/shared/clock"
	"github.com/imohiyoko/iam/shared/plugin"
)

// keysCmd は KeyStore の鍵の組を作り、KMS で包む・戻す（ADR 0154）。
func keysCmd(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	const use = "usage: iam keys generate -out keys.json [-config iam.yaml]\n" +
		"       iam keys wrap -config iam.yaml -in keys.json -out keys.wrapped.json\n" +
		"       iam keys unwrap -config iam.yaml -out keys.json"
	if len(args) == 0 {
		return errors.New(use)
	}
	switch args[0] {
	case "generate":
		return keysGenerate(ctx, args[1:], stdout, stderr)
	case "wrap":
		return keysWrap(ctx, args[1:], stdout, stderr)
	case "unwrap":
		return keysUnwrap(ctx, args[1:], stdout, stderr)
	}
	return errors.New(use)
}

// openKeyring は設定の keystore の KMS を開く。包んだファイルはまだ無くてよい。
func openKeyring(ctx context.Context, cfg config.Config) (*wrapped.Keyring, error) {
	return wrapped.Open(ctx, cfg.KeyStore.Driver, plugin.Config{Clock: clock.System{}, Options: cfg.KeyStore.Options, Dev: cfg.Dev})
}

func keysGenerate(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("keys generate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "keys.json", "書き出す先（既にあれば上書きしない）")
	cfgPath := fs.String("config", "", "設定ファイル。付ければ、その keystore の KMS で包んで書く（平文はディスクに置かない）")
	if err := fs.Parse(args); err != nil {
		return err
	}
	k, err := keyfile.Generate()
	if err != nil {
		return err
	}
	how := ""
	if *cfgPath == "" {
		if err := keyfile.Write(*out, k); err != nil {
			return err
		}
	} else {
		cfg, err := config.Load(*cfgPath)
		if err != nil {
			return err
		}
		if err := seal(ctx, cfg, k, *out); err != nil {
			return err
		}
		how = fmt.Sprintf(" wrapped by %s", cfg.KeyStore.Driver)
	}
	fmt.Fprintf(stdout, "wrote %s%s (master key %s, index key %s). Back it up: data cannot be recovered without it.\n",
		*out, how, k.CurrentMasterKey, k.CurrentIndexKey)
	if how != "" {
		fmt.Fprintln(stdout, "Losing the KMS key also loses the data: keep an offline copy made with `iam keys unwrap`.")
	}
	return nil
}

func keysWrap(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("keys wrap", flag.ContinueOnError)
	fs.SetOutput(stderr)
	in := fs.String("in", "keys.json", "包む鍵の組（平文）")
	out := fs.String("out", "keys.wrapped.json", "書き出す先（既にあれば上書きしない）")
	cfg, err := loadConfig(fs, args)
	if err != nil {
		return err
	}
	k, err := keyfile.Read(*in)
	if err != nil {
		return err
	}
	if err := seal(ctx, cfg, k, *out); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "wrote %s wrapped by %s, and verified that it unwraps. %s is still in plaintext: move it to offline storage and delete it here.\n",
		*out, cfg.KeyStore.Driver, *in)
	return nil
}

func seal(ctx context.Context, cfg config.Config, k keyfile.Keys, out string) error {
	kr, err := openKeyring(ctx, cfg)
	if err != nil {
		return err
	}
	b, err := kr.Seal(ctx, k)
	if err != nil {
		return err
	}
	return keyfile.WriteFile(out, b)
}

func keysUnwrap(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("keys unwrap", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "keys.json", "平文を書き出す先（既にあれば上書きしない）")
	cfg, err := loadConfig(fs, args)
	if err != nil {
		return err
	}
	kr, err := openKeyring(ctx, cfg)
	if err != nil {
		return err
	}
	k, err := kr.Load(ctx)
	if err != nil {
		return err
	}
	if err := keyfile.Write(*out, k); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "wrote %s in plaintext. Anyone who reads it and the database can decrypt personal data: delete it when you are done.\n", *out)
	return nil
}
