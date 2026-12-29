// Command sablewarden is a watching reverse proxy with decoys for small self hosted sites.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/SableWarden/sablewarden/internal/ai"
	"github.com/SableWarden/sablewarden/internal/alert"
	"github.com/SableWarden/sablewarden/internal/bench"
	"github.com/SableWarden/sablewarden/internal/block"
	"github.com/SableWarden/sablewarden/internal/canary"
	"github.com/SableWarden/sablewarden/internal/config"
	"github.com/SableWarden/sablewarden/internal/decoy"
	"github.com/SableWarden/sablewarden/internal/demo"
	"github.com/SableWarden/sablewarden/internal/detect"
	"github.com/SableWarden/sablewarden/internal/eventlog"
	"github.com/SableWarden/sablewarden/internal/export"
	"github.com/SableWarden/sablewarden/internal/junkmail"
	"github.com/SableWarden/sablewarden/internal/panel"
	"github.com/SableWarden/sablewarden/internal/plan"
	"github.com/SableWarden/sablewarden/internal/proxy"
	incident "github.com/SableWarden/sablewarden/internal/report"
	"github.com/SableWarden/sablewarden/internal/scout"
)

const version = "0.12.0"

const usage = `SableWarden watches a site for AI attack agents and scanners. It only watches,
unless you turn on automatic blocking.

  sablewarden run -upstream http://127.0.0.1:3000   protect a site
  sablewarden run -upstream URL -block                the same, with automatic blocking
  sablewarden check /var/log/nginx/access.log*        attacked now? Read the logs, install nothing
  sablewarden check -list FILE LOGS                   also look for addresses that somebody published
  sablewarden run -beside                             nginx keeps the traffic and sends copies
  sablewarden run -beside -shadow URL                 move proven attackers to a false copy
  sablewarden nginx http | site                       the settings for nginx
  sablewarden run -upstream URL -slow                 slow down suspicious visitors
  sablewarden run -upstream URL -office               planted passwords open a false back office
  sablewarden run -upstream URL -trail                lead agents from robots.txt to the decoy panel
  sablewarden run -upstream URL -trap                 the whole trap: -block, -gaps and -office together
  sablewarden run -upstream URL -gaps                 decoys at /admin and the like, if your site has nothing there
  sablewarden password                               show the panel password
  sablewarden report                                summarise what was seen
  sablewarden report -client 203.0.113.7            write one incident down for a CERT
  sablewarden export -format stix                   findings for other tools: stix, ecs or csv
  sablewarden scout -site https://example.com        check your own site for common mistakes
  sablewarden demo                                  see it work, no setup needed
  sablewarden bench                                 measure what is noticed and what is not
  sablewarden cloudflare [show|rules|add|remove|attack-on|attack-off]  protection in your Cloudflare account
  sablewarden mail < addresses.txt                  find throwaway addresses among your accounts
  sablewarden test-alert                            send a test message to your channels
  sablewarden test-ai                                send a made up incident to your AI model
  sablewarden version
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch cmd, args := os.Args[1], os.Args[2:]; cmd {
	case "run":
		err = run(args)
	case "check":
		err = check(args, os.Stdin, os.Stdout)
	case "nginx":
		err = runNginx(args, os.Stdout)
	case "report":
		err = report(args)
	case "export":
		err = runExport(args)
	case "bench":
		err = runBench(args)
	case "cloudflare":
		err = runCloudflare(args)
	case "mail":
		err = checkMail(args, os.Stdin, os.Stdout)
	case "password":
		err = password(args)
	case "scout":
		err = runScout(args)
	case "demo":
		err = runDemo()
	case "test-alert":
		err = testAlert(args)
	case "test-ai":
		err = testAI(args)
	case "version":
		fmt.Println(version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		err = fmt.Errorf("unknown command %q", cmd)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "sablewarden:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	file := fs.String("config", "", "JSON configuration file")
	listen := fs.String("listen", "", "address to listen on (default :8080)")
	upstream := fs.String("upstream", "", "URL of the application to protect")
	data := fs.String("data", "", "directory for the key and the event log (default data)")
	blocking := fs.Bool("block", false, "block strong evidence of an attack for a limited time")
	slow := fs.Bool("slow", false, "slow down suspicious visitors who ask too fast")
	trail := fs.Bool("trail", false, "name the decoy panel in robots.txt")
	gaps := fs.Bool("gaps", false, "answer programs with a decoy at names such as /admin when the application has nothing there")
	trap := fs.Bool("trap", false, "the whole trap: -block, -gaps and -office together")
	beside := fs.Bool("beside", false, "nginx carries the traffic and sends copies, see \"sablewarden nginx\"")
	shadow := fs.String("shadow", "", "URL of a copy of the application with false data, for proven attackers")
	backOffice := fs.Bool("office", false, "let planted credentials open a false back office that costs an AI agent time and tokens")
	fs.Parse(args)
	cfg, err := config.Load(*file)
	if err != nil {
		return err
	}
	cfg.Office = cfg.Office || *backOffice
	cfg.Beside = cfg.Beside || *beside
	cfg.Trail = cfg.Trail || *trail
	cfg.Gaps = cfg.Gaps || *gaps
	cfg.Trap = cfg.Trap || *trap
	cfg.Slow = cfg.Slow || *slow
	cfg.Blocking.Enabled = cfg.Blocking.Enabled || *blocking
	for v, dst := range map[*string]*string{listen: &cfg.Listen, upstream: &cfg.Upstream, shadow: &cfg.Shadow, data: &cfg.DataDir} {
		if *v != "" {
			*dst = *v
		}
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return err
	}
	secret, minter, decoys, err := openDecoys(&cfg)
	if err != nil {
		return err
	}
	events, err := eventlog.Open(filepath.Join(cfg.DataDir, "events.jsonl"), 10<<20)
	if err != nil {
		return err
	}
	defer events.Close()
	var siem *eventlog.Log
	if cfg.ECSLog {
		if siem, err = eventlog.Open(filepath.Join(cfg.DataDir, "events.ecs.jsonl"), 10<<20); err != nil {
			return err
		}
		defer siem.Close()
	}
	audit, err := eventlog.Open(filepath.Join(cfg.DataDir, "audit.jsonl"), 10<<20)
	if err != nil {
		return err
	}
	defer audit.Close()
	record := func(a block.Action) {
		if err := audit.Write(a); err != nil {
			log.Error("audit entry not stored", "error", err)
		}
		log.Info("action", "action", a.Action, "target", a.Target, "by", a.By, "reason", a.Reason)
	}
	blocks, err := block.Open(block.Options{
		File: filepath.Join(cfg.DataDir, "blocks.json"), Auto: cfg.Blocking.Enabled, For: cfg.BlockFor,
		Max: cfg.Blocking.MaxActive, Renew: cfg.ShadowURL != nil || cfg.Office, Trusted: cfg.Trusted, Log: log, Known: block.SearchEngine,
		Audit: record,
	})
	if err != nil {
		return err
	}
	defer blocks.Flush(5 * time.Second)
	pass, err := panel.LoadPassword(cfg.DataDir)
	if err != nil {
		return err
	}
	ui := panel.New(blocks, pass, cfg.Alerts.Language, ai.New(cfg.AI, cfg.Alerts.Language, log), record, cfg.DataDir)
	ui.Version = version
	look := func(context.Context, []string) (*plan.Look, error) { return nil, plan.ErrReach }
	if cfg.UpstreamURL != nil {
		look = plan.New(cfg.UpstreamURL, cfg.SiteURL).Look
	}
	ui.Plan(decoys, look)
	ui.Cloudflare(cloudflareClient(cfg), cfg.Trusted, log)
	keys := scout.NewKeys(secret)
	if cfg.SiteURL != nil {
		ui.LetScout(cfg.SiteURL, keys.FileToken(cfg.SiteURL.Host), func(ctx context.Context) (*scout.Report, error) {
			return scout.Check(ctx, scoutOptions(cfg.SiteURL, keys, minter, decoys), cfg.DataDir)
		}, log)
	}
	if _, err := eventlog.Read(filepath.Join(cfg.DataDir, "events.jsonl"), ui.Record); err != nil {
		log.Warn("earlier findings are not shown in the panel", "error", err)
	}
	notifier := alert.New(cfg.Alerts, log)
	engine := detect.New(50000, blocks.Enforce, func(e detect.Event) {
		if err := events.Write(e); err != nil {
			log.Error("event not stored", "error", err)
		}
		if siem != nil {
			if err := siem.Write(export.ECS(e, version)); err != nil {
				log.Error("event not stored for the SIEM", "error", err)
			}
		}
		log.Info("finding", "level", e.Level, "score", e.Score, "client", e.Client, "detail", e.Detail, "action", e.Action)
		ui.Record(e)
		notifier.Notify(e)
	})
	engine.Limit(cfg.Blocking.Rate)
	ln, err := proxy.Listen(cfg.Listen)
	if err != nil {
		return err
	}
	handler := proxy.New(&cfg, minter, decoys, engine, blocks, log)
	if cfg.SiteURL != nil {
		handler.LetScout(keys, cfg.SiteURL.Host)
	}
	if cfg.JunkMail.Mode != "off" {
		junk, err := junkmail.New(cfg.JunkMail.File, cfg.JunkMail.Allow)
		if err != nil {
			return err
		}
		handler.Refuse(junk)
	}
	srv := proxy.Server(handler)
	log.Info("sablewarden is running", "blocking", cfg.Blocking.Enabled, "slow", cfg.Slow, "office", cfg.Office, "gaps", cfg.Gaps, "ai", cfg.AI.Provider, "listen", ln.Addr().String(), "upstream", address(cfg.UpstreamURL), "beside", cfg.Beside, "shadow", address(cfg.ShadowURL), "alerts", strings.Join(notifier.Channels(), ","), "fake_panel", cfg.PanelPath)

	var panelServer *http.Server
	if cfg.Panel != "off" {
		// The panel is optional: a busy port must not take the protected site down.
		if pl, err := proxy.Listen(cfg.Panel); err != nil {
			log.Error("panel is not available", "error", err)
		} else {
			panelServer = &http.Server{Handler: ui, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10}
			go panelServer.Serve(pl)
			log.Info("panel is ready, run \"sablewarden password\" to sign in", "address", pl.Addr().String())
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	failed := make(chan error, 2)
	if cfg.Beside {
		statuses, err := net.ListenPacket("udp", ln.Addr().String())
		if err != nil {
			return err
		}
		defer statuses.Close()
		go handler.Statuses(statuses)
		if cfg.UpstreamURL != nil {
			host := cfg.UpstreamURL.Host
			if cfg.SiteURL != nil {
				host = cfg.SiteURL.Host
			}
			go handler.Learn(ctx, host)
		}
	}
	go func() { failed <- srv.Serve(ln) }()
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	log.Info("stopping")
	end, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if panelServer != nil {
		panelServer.Close()
	}
	if err := srv.Shutdown(end); err != nil {
		// Requests may still be running, so the notifier has to stay open.
		srv.Close()
		if errors.Is(err, context.DeadlineExceeded) {
			log.Warn("some connections were still open and were cut")
			return nil
		}
		return err
	}
	notifier.Close(end)
	return nil
}

// openDecoys loads what makes the decoys of this installation different from all others.
func openDecoys(cfg *config.Config) (secret []byte, m *canary.Minter, d *decoy.Set, err error) {
	if cfg.PanelPath == "" { // before the secret, see decoy.PanelPath
		if cfg.PanelPath, err = decoy.PanelPath(cfg.DataDir); err != nil {
			return nil, nil, nil, err
		}
	}
	if secret, err = canary.LoadSecret(cfg.DataDir); err != nil {
		return nil, nil, nil, err
	}
	if m, err = canary.New(secret); err != nil {
		return nil, nil, nil, err
	}
	if d, err = decoy.New(m, cfg.PanelPath, cfg.DisabledDecoys); err != nil {
		return nil, nil, nil, err
	}
	return secret, m, d, d.Open(filepath.Join(cfg.DataDir, "decoys.json"))
}

func report(args []string) error {
	fs := flag.NewFlagSet("report", flag.ExitOnError)
	data := fs.String("data", "", "data directory (default SABLEWARDEN_DATA_DIR or data)")
	client := fs.String("client", "", "write an incident report about this address")
	lang := fs.String("language", "en", "language of the incident report: en or pl")
	fs.Parse(args)
	dir := dataDir(*data)
	if *client != "" {
		if *lang != "en" && *lang != "pl" {
			return errors.New("-language must be en or pl")
		}
		if a, err := netip.ParseAddr(*client); err == nil {
			*client = detect.Key(a).String()
		}
		return incident.Write(os.Stdout, dir, *client, *lang, version, time.Now())
	}
	worst := map[string]detect.Event{}
	bad, err := eventlog.Read(filepath.Join(dir, "events.jsonl"), func(e detect.Event) {
		if old, ok := worst[e.Client]; !ok || e.Score >= old.Score {
			worst[e.Client] = e
		}
	})
	if err != nil {
		return err
	}
	printTable(os.Stdout, worst, nil)
	if bad > 0 {
		fmt.Printf("\n%d damaged lines were skipped.\n", bad)
	}
	return nil
}

func runExport(args []string) error {
	fs := flag.NewFlagSet("export", flag.ExitOnError)
	data := fs.String("data", "", "data directory (default SABLEWARDEN_DATA_DIR or data)")
	format := fs.String("format", "", strings.Join(export.Formats, ", "))
	since := fs.Duration("since", 0, "only findings of this last time, for example 24h (default everything)")
	fs.Parse(args)
	if !slices.Contains(export.Formats, *format) {
		return fmt.Errorf("-format must be one of: %s", strings.Join(export.Formats, ", "))
	}
	dir := dataDir(*data)
	var events []detect.Event
	bad, err := eventlog.Read(filepath.Join(dir, "events.jsonl"), func(e detect.Event) {
		if *since <= 0 || time.Since(e.Time) <= *since {
			events = append(events, e)
		}
	})
	if err != nil {
		return err
	}
	if bad > 0 {
		fmt.Fprintf(os.Stderr, "%d damaged lines were skipped.\n", bad)
	}
	secret, err := canary.LoadSecret(dir)
	if err != nil {
		return err
	}
	return export.Write(os.Stdout, *format, events, secret, version)
}

func runBench(args []string) error {
	fs := flag.NewFlagSet("bench", flag.ExitOnError)
	format := fs.String("format", "text", "text, markdown or json")
	fs.Parse(args)
	res, err := bench.Run()
	if err != nil {
		return err
	}
	return res.Write(os.Stdout, *format)
}

func dataDir(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}
	if v := os.Getenv("SABLEWARDEN_DATA_DIR"); v != "" {
		return v
	}
	return "data"
}

func password(args []string) error {
	fs := flag.NewFlagSet("password", flag.ExitOnError)
	data := fs.String("data", "", "data directory (default SABLEWARDEN_DATA_DIR or data)")
	fs.Parse(args)
	b, err := os.ReadFile(filepath.Join(dataDir(*data), "panel.password"))
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("no password yet: start \"sablewarden run\" once, or point -data at its data directory")
	}
	if err != nil {
		return err
	}
	fmt.Println(strings.TrimSpace(string(b)))
	return nil
}

func printTable(w io.Writer, events map[string]detect.Event, names map[string]string) {
	list := make([]detect.Event, 0, len(events))
	for _, e := range events {
		list = append(list, e)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Score != list[j].Score {
			return list[i].Score > list[j].Score
		}
		return list[i].Client < list[j].Client
	})
	t := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(t, "LEVEL\tSCORE\tADDRESS\tLINKED TO\tLAST SEEN (UTC)\tACTION\tSIGNALS")
	for _, e := range list {
		linked := e.LinkedTo
		if linked == "" {
			linked = "none"
		}
		action := e.Action
		if action == "" {
			action = "none"
		}
		who := e.Client
		if n := names[e.Client]; n != "" {
			who += " (" + n + ")"
		}
		fmt.Fprintf(t, "%s\t%d\t%s\t%s\t%s\t%s\t%s\n", e.Level, e.Score, who, linked, e.Time.UTC().Format("2006-01-02 15:04"), action, strings.Join(e.Signals, ", "))
	}
	t.Flush()
	if len(list) == 0 {
		fmt.Fprintln(w, "Nothing suspicious so far.")
	}
}

func runDemo() error {
	res, err := demo.Run()
	if err != nil {
		return err
	}
	last := res.Last
	fmt.Print("Three simulated visitors used a local test site through SableWarden with blocking on.\n\n")
	printTable(os.Stdout, last, map[string]string{demo.Scanner: "scanner", demo.AgentOne: "agent, first address", demo.AgentTwo: "agent, second address"})
	if _, flagged := last[demo.User]; !flagged {
		fmt.Printf("\nThe ordinary user (%s) raised no signal.\n", demo.User)
	}
	fmt.Printf("\nThe next request of each visitor was answered with:\n  user %d, scanner %d, agent %d and %d\n", res.After[demo.User], res.After[demo.Scanner], res.After[demo.AgentOne], res.After[demo.AgentTwo])
	if e := last[demo.AgentTwo]; e.Level != "" {
		fmt.Printf("\nThe alert you would get:\n\n%s\n", alert.Text(e, "en"))
	}
	return nil
}

func testAlert(args []string) error {
	fs := flag.NewFlagSet("test-alert", flag.ExitOnError)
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
	n := alert.New(cfg.Alerts, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if len(n.Channels()) == 0 {
		return errors.New("no alert channel is configured")
	}
	n.Notify(detect.Event{Time: time.Now(), Client: "192.0.2.1", Level: "high", Score: 100, Signal: detect.SigCanary,
		Signals: []string{detect.SigCanary}, Method: http.MethodGet, Path: "/sablewarden-test-alert", UserAgent: "sablewarden test, not an attack"})
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	n.Close(ctx)
	fmt.Println("Tried:", strings.Join(n.Channels(), ", ")+". A failed delivery is reported above, no error means it was accepted.")
	return nil
}

func testAI(args []string) error {
	fs := flag.NewFlagSet("test-ai", flag.ExitOnError)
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
	a := ai.New(cfg.AI, cfg.Alerts.Language, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if a == nil {
		return errors.New("no AI is configured, set SABLEWARDEN_AI_PROVIDER")
	}
	text, _ := ai.Describe([]detect.Event{{Time: time.Now(), Client: "192.0.2.1", Level: "low", Score: 40, Signal: detect.SigDecoy,
		Signals: []string{detect.SigDecoy}, Detail: "opened the decoy /.env", Method: http.MethodGet, Path: "/.env", UserAgent: "curl/8.5.0"}}, nil, false, false, false)
	fmt.Printf("Sending a made up incident to %s, model %s.\n\n", a.Host(), a.Model())
	ctx, cancel := context.WithTimeout(context.Background(), ai.Timeout)
	defer cancel()
	answer, err := a.Explain(ctx, text)
	if err != nil {
		return err
	}
	fmt.Print(answer.Text())
	return nil
}
