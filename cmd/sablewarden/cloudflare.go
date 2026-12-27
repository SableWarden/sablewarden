package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/SableWarden/sablewarden/internal/cloudflare"
	"github.com/SableWarden/sablewarden/internal/config"
)

// cloudflareClient returns nil when no token is set.
func cloudflareClient(cfg config.Config) *cloudflare.Client {
	if cfg.Cloudflare.Token == "" {
		return nil
	}
	o := cloudflare.Options{Token: cfg.Cloudflare.Token, Zone: cfg.Cloudflare.Zone, Rate: cfg.Blocking.Rate, File: filepath.Join(cfg.DataDir, "cloudflare.json")}
	if cfg.SiteURL != nil {
		o.Host = cfg.SiteURL.Hostname()
	}
	return cloudflare.New(o)
}

func runCloudflare(args []string) error {
	fs := flag.NewFlagSet("cloudflare", flag.ExitOnError)
	file := fs.String("config", "", "JSON configuration file")
	fs.Parse(args)
	cfg, err := config.Load(*file)
	if err != nil {
		return err
	}
	if cfg.Upstream == "" {
		cfg.Upstream = "http://127.0.0.1" // not used here, only validated
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	what := fs.Arg(0)
	if what == "rules" { // for people who add them by hand
		for _, r := range cloudflare.Rules(cfg.Blocking.Rate) {
			fmt.Printf("%s\nAction: %s\n", r.Description, r.Action)
			if l := r.RateLimit; l != nil {
				fmt.Printf("Requests: %d in %d seconds for each IP, then %d seconds\n", l.Requests, l.Period, l.Timeout)
			}
			fmt.Printf("Expression:\n%s\n\n", r.Expression)
		}
		return nil
	}
	c := cloudflareClient(cfg)
	if c == nil {
		return fmt.Errorf("set SABLEWARDEN_CLOUDFLARE_TOKEN and SABLEWARDEN_SITE first. Create a token with the permissions Zone Read, Zone WAF Edit and Zone Settings Edit here:\n%s", cloudflare.TokenPage)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*cloudflare.Timeout)
	defer cancel()
	switch what {
	case "", "show":
	case "add":
		s, err := c.Status(ctx)
		if err != nil {
			return err
		}
		if s, err = c.Add(ctx, s.Digest); err != nil {
			for _, r := range s.Rules {
				if r.Detail != "" {
					fmt.Fprintf(os.Stderr, "%s\n  refused: %s\n", r.Description, r.Detail)
				}
			}
			return err
		}
	case "remove":
		if err := c.Remove(ctx); err != nil {
			return err
		}
	case "attack-on", "attack-off":
		if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
			return err
		}
		if err := c.Attack(ctx, what == "attack-on"); err != nil {
			return err
		}
	default:
		return errors.New("choose show, rules, add, remove, attack-on or attack-off")
	}
	s, err := c.Status(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("%s, %s\n", s.Zone, s.Plan)
	for _, r := range s.Rules {
		fmt.Printf("  %-10s  %s\n", r.State, r.Description)
	}
	fmt.Printf("  Mode for heavy attacks: %v\n", s.Attack)
	if s.Pending {
		fmt.Println("This domain is not active at Cloudflare yet, or it is paused.")
	}
	if s.Direct {
		fmt.Println("The name of the site leads past Cloudflare, so the rules do nothing yet. Turn on the orange cloud (Proxied) in the DNS settings.")
	}
	return nil
}
