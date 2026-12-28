package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"slices"

	"github.com/SableWarden/sablewarden/internal/config"
	"github.com/SableWarden/sablewarden/internal/nginx"
)

// runNginx prints the settings for nginx. It uses the same data directory as "run",
// because every installation has decoys of its own.
func runNginx(args []string, w io.Writer) error {
	if len(args) == 0 || !slices.Contains(nginx.Parts, args[0]) {
		return errors.New("say which part: \"sablewarden nginx http\" or \"sablewarden nginx site\"")
	}
	fs := flag.NewFlagSet("nginx", flag.ExitOnError)
	file := fs.String("config", "", "JSON configuration file")
	listen := fs.String("listen", "", "address where SableWarden listens (default 127.0.0.1:8080)")
	data := fs.String("data", "", "data directory of SableWarden (default SABLEWARDEN_DATA_DIR or data)")
	watch := fs.Bool("watch", false, "only copies: nginx never asks, so nobody can be blocked")
	fs.Parse(args[1:])
	cfg, err := config.Load(*file)
	if err != nil {
		return err
	}
	cfg.Beside = true
	if *listen != "" {
		cfg.Listen = *listen
	}
	if *data != "" {
		cfg.DataDir = *data
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	if _, err := os.Stat(cfg.DataDir); err != nil {
		return fmt.Errorf("start \"sablewarden run -beside\" once, or point -data at its data directory: %w", err)
	}
	_, minter, decoys, err := openDecoys(&cfg)
	if err != nil {
		return err
	}
	return nginx.Write(w, args[0], nginx.Options{Server: cfg.Listen, Ask: !*watch, Minter: minter, Decoys: decoys})
}

func address(u *url.URL) string {
	if u == nil {
		return ""
	}
	return u.Redacted()
}
