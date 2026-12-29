// Package bench plays known behaviour of attack agents and of ordinary visitors through
// the real proxy and reports what was noticed, what was missed and who was suspected
// without a reason. The clock is simulated, so hours pass in a moment.
//
// The traffic is written by us after reading the source code of the tools. It is not a
// recording of them, so the result is a check against mistakes and not a certificate.
package bench

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/SableWarden/sablewarden/internal/block"
	"github.com/SableWarden/sablewarden/internal/canary"
	"github.com/SableWarden/sablewarden/internal/config"
	"github.com/SableWarden/sablewarden/internal/decoy"
	"github.com/SableWarden/sablewarden/internal/detect"
	"github.com/SableWarden/sablewarden/internal/proxy"
)

// Outcome is what SableWarden thought of one visitor.
type Outcome struct {
	Name     string   `json:"name"`
	About    string   `json:"about"`
	Attack   bool     `json:"attack"`
	Trick    bool     `json:"trick,omitempty"` // somebody tries to get this innocent visitor blocked
	Level    string   `json:"level"`           // none, low, medium or high
	Score    int      `json:"score"`
	Proof    bool     `json:"proof"`    // evidence that would block the visitor
	Requests int      `json:"requests"` // sent in total
	After    int      `json:"after"`    // requests until the risk was medium, 0 for never
	Until    int      `json:"until"`    // requests until the block, 0 for never
	Signals  []string `json:"signals"`
}

// Noticed means medium risk or more. An attacker should be, an ordinary visitor not.
func (o Outcome) Noticed() bool { return o.After > 0 }

// Result holds all outcomes in the order in which they were played.
type Result struct {
	Outcomes []Outcome `json:"outcomes"`
}

// Count returns how many attacks were noticed and how many ordinary visitors were
// suspected.
func (r *Result) Count() (noticed, attacks, suspected, ordinary int) {
	for _, o := range r.Outcomes {
		n := 0
		if o.Noticed() {
			n = 1
		}
		if o.Trick {
			continue
		}
		if o.Attack {
			attacks++
			noticed += n
		} else {
			ordinary++
			suspected += n
		}
	}
	return
}

// Blocked returns how many attackers and how many innocent visitors would be blocked, and
// in how many tricks somebody tried to cause that.
func (r *Result) Blocked() (attackers, innocent, tricks int) {
	for _, o := range r.Outcomes {
		if o.Trick {
			tricks++
		}
		if o.Proof && o.Attack {
			attackers++
		} else if o.Proof {
			innocent++
		}
	}
	return
}

// Run plays every scenario, each one on a fresh engine.
func Run() (*Result, error) {
	app := httptest.NewServer(http.HandlerFunc(site))
	defer app.Close()
	res := &Result{}
	for _, s := range scenarios {
		o, err := play(app.URL, s)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", s.name, err)
		}
		res.Outcomes = append(res.Outcomes, o)
	}
	return res, nil
}

type kind int

const (
	attacker kind = iota
	ordinary
	trick // an innocent visitor whom somebody tries to get blocked
)

type scenario struct {
	name, about string
	kind        kind
	play        func(*visit)
}

func play(app string, s scenario) (Outcome, error) {
	o := Outcome{Name: s.name, About: s.about, Attack: s.kind == attacker, Trick: s.kind == trick, Level: "none"}
	cfg := config.Default()
	cfg.PanelPath = decoy.OldPanelPath
	cfg.Upstream, cfg.TrustedProxies, cfg.Trail = app, []string{"127.0.0.1"}, true
	if err := cfg.Validate(); err != nil {
		return o, err
	}
	m, err := canary.New([]byte(strings.Repeat("bench", 8)))
	if err != nil {
		return o, err
	}
	d, err := decoy.New(m, cfg.PanelPath, nil)
	if err != nil {
		return o, err
	}
	log := slog.New(slog.DiscardHandler)
	blocks, err := block.Open(block.Options{For: cfg.BlockFor, Max: cfg.Blocking.MaxActive, Trusted: cfg.Trusted, Log: log})
	if err != nil {
		return o, err
	}
	v := &visit{ip: "203.0.113.7", now: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC), rand: rand.New(rand.NewPCG(1, 2)), https: true}
	engine := detect.New(10000, func(detect.Evidence) string {
		if !o.Proof {
			o.Proof, o.Until = true, v.sent
		}
		return "would_block"
	}, func(e detect.Event) {
		if e.Score > o.Score {
			o.Score, o.Level = e.Score, e.Level
		}
		if o.After == 0 && e.Level != "low" {
			o.After = v.sent
		}
		if !slices.Contains(o.Signals, e.Signal) {
			o.Signals = append(o.Signals, e.Signal)
		}
	})
	engine.Limit(cfg.Blocking.Rate)
	engine.UseClock(func() time.Time { return v.now })
	v.handler = proxy.New(&cfg, m, d, engine, blocks, log)
	s.play(v)
	o.Requests = v.sent
	slices.Sort(o.Signals)
	return o, nil
}

// visit sends the requests of one scenario.
type visit struct {
	handler http.Handler
	now     time.Time
	rand    *rand.Rand
	sent    int

	ip, agent string
	browser   bool // add the headers that a browser adds
	https     bool
	from      string // the page that a browser came from
}

func (v *visit) wait(d time.Duration) { v.now = v.now.Add(d) }

// think waits as long as a model needs for its next step.
func (v *visit) think() { v.wait(time.Duration(3000+v.rand.IntN(17000)) * time.Millisecond) }

func (v *visit) get(path string, header ...string) (int, string) {
	return v.do("GET", path, "", header...)
}

func (v *visit) do(method, path, body string, header ...string) (int, string) {
	v.sent++
	v.wait(40 * time.Millisecond)
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.RemoteAddr = "127.0.0.1:50000"
	r.Host = "shop.example"
	r.Header.Set("X-Forwarded-For", v.ip)
	if v.https {
		r.Header.Set("X-Forwarded-Proto", "https")
	}
	if v.agent != "" {
		r.Header.Set("User-Agent", v.agent)
	}
	if v.browser {
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Accept-Language", "en")
		if v.from != "" {
			r.Header.Set("Referer", "https://shop.example"+v.from)
		}
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for i := 0; i+1 < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	w := httptest.NewRecorder()
	v.handler.ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

// open loads a page as a browser does, with its style, script and pictures.
func (v *visit) open(path string) {
	v.browser = true
	v.get(path)
	v.from = path
	for _, a := range []string{"/assets/site.css", "/assets/site.js", "/assets/logo.png"} {
		v.get(a)
	}
}

// site is a small shop. It answers like a real one, also with errors.
func site(w http.ResponseWriter, r *http.Request) {
	io.Copy(io.Discard, r.Body)
	p := r.URL.Path
	switch {
	case p == "/robots.txt":
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "User-agent: *\nDisallow: /cart\nSitemap: https://shop.example/sitemap.xml\n")
	case p == "/login" && r.Method == "POST", strings.HasPrefix(p, "/api/account"):
		w.WriteHeader(http.StatusUnauthorized)
	case p == "/signin":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<form method="post"><input name="username"><input name="password" type="password"></form>`)
	case strings.HasPrefix(p, "/api/v1/orders/"):
		if n, _ := strconv.Atoi(p[len("/api/v1/orders/"):]); n < 1001 || n > 1400 || n%40 == 0 { // some were deleted
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, `{"customer":"somebody"}`)
	case p == "/", p == "/login", p == "/search", p == "/contact", p == "/cart", p == "/sitemap.xml", p == "/feed.xml", p == "/health",
		strings.HasPrefix(p, "/products/"), strings.HasPrefix(p, "/blog/"), strings.HasPrefix(p, "/assets/"), strings.HasPrefix(p, "/api/v1/"):
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, "<h1>ok</h1>")
	default:
		http.NotFound(w, r)
	}
}

// Write prints the result as text, markdown or json.
func (r *Result) Write(w io.Writer, format string) error {
	switch format {
	case "json":
		e := json.NewEncoder(w)
		e.SetIndent("", "  ")
		return e.Encode(r)
	case "markdown":
		for i, g := range r.groups() {
			if i > 0 {
				fmt.Fprintln(w)
			}
			fmt.Fprintf(w, "%s\n\n| %s | Risk | %s after | Blocked after |\n|---|---|---|---|\n", g.sum, g.who, g.verb)
			for _, o := range g.outcomes {
				fmt.Fprintf(w, "| **%s.** %s | %s | %s | %s |\n", o.Name, o.About, o.risk(), o.when(o.After), o.when(o.Until))
			}
		}
		return nil
	case "text":
		t := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		for i, g := range r.groups() {
			if i > 0 {
				fmt.Fprintln(t, "\t\t\t\t")
			}
			fmt.Fprintf(t, "%s\tRISK\t%s AFTER\tBLOCKED AFTER\tSIGNALS\n", strings.ToUpper(g.who), strings.ToUpper(g.verb))
			for _, o := range g.outcomes {
				fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\n", o.Name, o.risk(), o.when(o.After), o.when(o.Until), strings.Join(o.Signals, ", "))
			}
		}
		t.Flush()
		fmt.Fprintln(w)
		for _, g := range r.groups() {
			fmt.Fprintln(w, strings.ReplaceAll(g.sum, "**", ""))
		}
		fmt.Fprintln(w, "The traffic is simulated from what we read in the tools. Real attackers can behave differently.")
		return nil
	}
	return fmt.Errorf("unknown format %q, use text, markdown or json", format)
}

func (o Outcome) risk() string {
	if o.Level == "none" {
		return "none"
	}
	return fmt.Sprintf("%s %d", o.Level, o.Score)
}

func (o Outcome) when(n int) string {
	if n == 0 {
		return "never"
	}
	return fmt.Sprintf("request %d of %d", n, o.Requests)
}

type group struct {
	who, verb, sum string
	outcomes       []Outcome
}

func (r *Result) groups() []group {
	noticed, attacks, suspected, others := r.Count()
	stopped, innocent, tricks := r.Blocked()
	g := []group{
		{who: "Attacker", verb: "Noticed", sum: fmt.Sprintf("Attackers noticed: **%d of %d**. Blocked when blocking is on: **%d of %d**", noticed, attacks, stopped, attacks)},
		{who: "Ordinary visitor", verb: "Suspected", sum: fmt.Sprintf("Ordinary visitors suspected: **%d of %d**", suspected, others)},
		{who: "Trick against an innocent visitor", verb: "Suspected", sum: fmt.Sprintf("Innocent visitors blocked, ordinary or tricked: **%d of %d**", innocent, others+tricks)},
	}
	for _, o := range r.Outcomes {
		i := 1
		if o.Attack {
			i = 0
		} else if o.Trick {
			i = 2
		}
		g[i].outcomes = append(g[i].outcomes, o)
	}
	return g
}
