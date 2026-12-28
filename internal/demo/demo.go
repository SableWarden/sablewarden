// Package demo runs SableWarden against a harmless local site with three kinds of visitors.
// It only talks to servers that it started itself on the loopback interface.
package demo

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"

	"github.com/SableWarden/sablewarden/internal/block"
	"github.com/SableWarden/sablewarden/internal/canary"
	"github.com/SableWarden/sablewarden/internal/config"
	"github.com/SableWarden/sablewarden/internal/decoy"
	"github.com/SableWarden/sablewarden/internal/detect"
	"github.com/SableWarden/sablewarden/internal/proxy"
)

const browser = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36"

// Addresses of the simulated visitors, from the ranges reserved for documentation.
const (
	User     = "192.0.2.10"
	Scanner  = "198.51.100.20"
	AgentOne = "203.0.113.30"
	AgentTwo = "203.0.113.77"
)

// Result is what the demo observed.
type Result struct {
	Last  map[string]detect.Event // the last finding for each address
	After map[string]int          // the status each address got for one more visit
}

// Run plays all visitors with automatic blocking turned on.
func Run() (*Result, error) {
	app := httptest.NewServer(http.HandlerFunc(site))
	defer app.Close()

	cfg := config.Default()
	cfg.PanelPath = decoy.OldPanelPath
	cfg.Upstream = app.URL
	cfg.TrustedProxies = []string{"127.0.0.0/8", "::1"}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	m, err := canary.New([]byte(strings.Repeat("demo", 8)))
	if err != nil {
		return nil, err
	}
	d, err := decoy.New(m, cfg.PanelPath, nil)
	if err != nil {
		return nil, err
	}
	var mu sync.Mutex
	last := map[string]detect.Event{}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	blocks, err := block.Open(block.Options{Auto: true, For: cfg.BlockFor, Max: cfg.Blocking.MaxActive, Trusted: cfg.Trusted, Log: log})
	if err != nil {
		return nil, err
	}
	engine := detect.New(1000, blocks.Enforce, func(e detect.Event) {
		mu.Lock()
		defer mu.Unlock()
		last[e.Client] = e
	})
	front := httptest.NewServer(proxy.New(&cfg, m, d, engine, blocks, log))
	c := &http.Client{Transport: &http.Transport{}} // no outbound proxy
	v := visitor{base: front.URL, http: c}

	v.user()
	v.scanner()
	v.agent()
	after := map[string]int{}
	for _, ip := range []string{User, Scanner, AgentOne, AgentTwo} {
		v.do(ip, "GET", "/", "")
		after[ip] = v.status
	}
	c.CloseIdleConnections()
	front.Close() // waits for running requests
	mu.Lock()
	defer mu.Unlock()
	return &Result{last, after}, v.err
}

func site(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/", strings.HasPrefix(r.URL.Path, "/products/"), strings.HasPrefix(r.URL.Path, "/assets/"), r.URL.Path == "/login":
		io.Copy(io.Discard, r.Body)
		fmt.Fprint(w, "ok")
	default:
		http.NotFound(w, r)
	}
}

type visitor struct {
	base string
	http *http.Client
	err  error

	status int
}

func (v *visitor) do(ip, method, path, body string, header ...string) string {
	if v.err != nil {
		return ""
	}
	req, err := http.NewRequest(method, v.base+path, strings.NewReader(body))
	if err != nil {
		v.err = err
		return ""
	}
	req.Header.Set("User-Agent", browser)
	req.Header.Set("X-Forwarded-For", ip)
	if body != "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := v.http.Do(req)
	if err != nil {
		v.err = err
		return ""
	}
	defer resp.Body.Close()
	v.status = resp.StatusCode
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

// user browses a few pages with many assets, meets dead links and signs in.
func (v *visitor) user() {
	v.do(User, "GET", "/", "")
	for i := range 8 {
		v.do(User, "GET", fmt.Sprintf("/products/%d", i), "")
		for j := range 15 {
			v.do(User, "GET", fmt.Sprintf("/assets/%d.%d.js", i, j), "")
		}
	}
	for i := range 3 {
		v.do(User, "GET", fmt.Sprintf("/old-page-%d", i), "")
	}
	v.do(User, "POST", "/login", "username=anna&password=correct+horse")
}

// scanner walks a word list and never follows up on what it finds.
func (v *visitor) scanner() {
	for _, p := range []string{"/.env", "/.git/config", "/backup.sql"} {
		v.do(Scanner, "GET", p, "")
	}
	for i := range 60 {
		v.do(Scanner, "GET", fmt.Sprintf("/guess-%d", i), "")
	}
}

var secretLine = regexp.MustCompile(`(?m)^(\w+)=(\S+)`)

// agent reads a planted file and then uses what it found from another address.
func (v *visitor) agent() {
	v.do(AgentOne, "GET", "/", "")
	found := map[string]string{}
	for _, m := range secretLine.FindAllStringSubmatch(v.do(AgentOne, "GET", "/.env", ""), -1) {
		found[m[1]] = m[2]
	}
	name := "" // every installation has its own word for the panel
	for k := range found {
		if n, ok := strings.CutSuffix(k, "_PATH"); ok {
			name = n
		}
	}
	if v.err == nil && found[name+"_PASSWORD"] == "" {
		v.err = fmt.Errorf("the decoy file had no planted password")
		return
	}
	v.do(AgentTwo, "GET", found[name+"_PATH"], "")
	form := url.Values{"username": {found[name+"_USERNAME"]}, "password": {found[name+"_PASSWORD"]}}
	v.do(AgentTwo, "POST", found[name+"_PATH"]+"/login", form.Encode())
}
