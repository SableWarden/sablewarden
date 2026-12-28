package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"

	"github.com/SableWarden/sablewarden/internal/canary"
	"github.com/SableWarden/sablewarden/internal/config"
	"github.com/SableWarden/sablewarden/internal/decoy"
	"github.com/SableWarden/sablewarden/internal/scout"
)

func scoutOptions(site *url.URL, keys *scout.Keys, m *canary.Minter, d *decoy.Set) scout.Options {
	return scout.Options{
		Site: site, Keys: keys,
		IsDecoy: func(s string) bool { _, ok := m.Find(s); return ok },
		Covered: func(p string) bool { return d.Match(p) != "" },
	}
}

func runScout(args []string) error {
	fs := flag.NewFlagSet("scout", flag.ExitOnError)
	file := fs.String("config", "", "JSON configuration file")
	data := fs.String("data", "", "data directory, the same as for \"sablewarden run\"")
	site := fs.String("site", "", "public address of your site, for example https://example.com")
	asJSON := fs.Bool("json", false, "print the report as JSON")
	failOn := fs.String("fail-on", "", "exit with an error when something at least this serious is found: low, medium or high")
	fs.Parse(args)
	switch *failOn {
	case "", "low", "medium", "high":
	default:
		return fmt.Errorf("-fail-on %q must be low, medium or high", *failOn)
	}
	cfg, err := config.Load(*file)
	if err != nil {
		return err
	}
	if *data != "" {
		cfg.DataDir = *data
	}
	if *site != "" {
		cfg.Site = *site
	}
	if cfg.Upstream == "" {
		cfg.Upstream = "http://127.0.0.1" // not used here, only validated
	}
	cfg.AI = config.AI{} // not used here
	if err := cfg.Validate(); err != nil {
		return err
	}
	if cfg.SiteURL == nil {
		return errors.New("which site? Use -site https://example.com or set SABLEWARDEN_SITE")
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return err
	}
	if cfg.PanelPath == "" {
		var err error
		if cfg.PanelPath, err = decoy.PanelPath(cfg.DataDir); err != nil {
			return err
		}
	}
	secret, err := canary.LoadSecret(cfg.DataDir)
	if err != nil {
		return err
	}
	minter, err := canary.New(secret)
	if err != nil {
		return err
	}
	decoys, err := decoy.New(minter, cfg.PanelPath, cfg.DisabledDecoys)
	if err != nil {
		return err
	}
	if err := decoys.Open(filepath.Join(cfg.DataDir, "decoys.json")); err != nil {
		return err
	}
	keys := scout.NewKeys(secret)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, scout.Timeout)
	defer cancel()
	fmt.Fprintln(os.Stderr, "Checking", cfg.SiteURL)
	r, err := scout.Check(ctx, scoutOptions(cfg.SiteURL, keys, minter, decoys), cfg.DataDir)
	if errors.Is(err, scout.ErrNotProven) {
		return fmt.Errorf(`%w.

If SableWarden stands in front of it, start "sablewarden run" with SABLEWARDEN_SITE=%s
and use the same data directory here. Otherwise publish a file at
  %s%s
with this text:
  %s`, err, cfg.SiteURL, cfg.SiteURL, scout.FilePath, keys.FileToken(cfg.SiteURL.Host))
	}
	if err != nil {
		return err
	}
	if *asJSON {
		e := json.NewEncoder(os.Stdout)
		e.SetIndent("", "  ")
		if err := e.Encode(r); err != nil {
			return err
		}
	} else {
		printScout(os.Stdout, r, cfg.Alerts.Language)
	}
	if *failOn != "" && r.Worst(*failOn) {
		return fmt.Errorf("found something at level %s or above", *failOn)
	}
	return nil
}

func printScout(w io.Writer, r *scout.Report, lang string) {
	say := func(en, pl string) string {
		if lang == "pl" {
			return pl
		}
		return en
	}
	levels := map[string]string{"high": say("HIGH", "WYSOKIE"), "medium": say("MEDIUM", "ŚREDNIE"), "low": say("LOW", "NISKIE")}
	if len(r.Findings) == 0 {
		fmt.Fprintln(w, say("No mistakes found. The Scout checks only a fixed list, so this does not prove that the site is safe.",
			"Nie znaleziono błędów. Zwiadowca sprawdza tylko stałą listę, więc to nie dowód, że strona jest bezpieczna."))
	}
	for _, f := range r.Findings {
		t := scout.Describe(f.ID, lang)
		where := f.Where
		if f.Detail != "" {
			where += ": " + f.Detail
		}
		if f.New {
			where += say(" (new)", " (nowe)")
		}
		fmt.Fprintf(w, "%s  %s\n  %s\n", levels[f.Severity], t.Title, where)
		if f.Hidden {
			fmt.Fprintln(w, "  "+say("Visitors get a decoy here, but the real file is still in your application.", "Goście widzą tu przynętę, ale prawdziwy plik nadal jest w Twojej aplikacji."))
		}
		if f.Unchecked {
			fmt.Fprintln(w, "  "+say("Found earlier, could not be checked this time.", "Znalezione wcześniej, tym razem nie udało się sprawdzić."))
		}
		fmt.Fprintf(w, "  %s\n\n", t.Fix)
	}
	for _, f := range r.Fixed {
		fmt.Fprintf(w, "%s: %s (%s)\n", say("Repaired", "Naprawione"), scout.Describe(f.ID, lang).Title, f.Where)
	}
	if len(r.Unchecked) > 0 {
		fmt.Fprintf(w, "%s: %s\n", say("No usable answer, not checked", "Brak odpowiedzi, nie sprawdzono"), strings.Join(r.Unchecked, ", "))
	}
}
