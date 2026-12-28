package nginx_test

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SableWarden/sablewarden/internal/block"
	"github.com/SableWarden/sablewarden/internal/canary"
	"github.com/SableWarden/sablewarden/internal/config"
	"github.com/SableWarden/sablewarden/internal/decoy"
	"github.com/SableWarden/sablewarden/internal/detect"
	"github.com/SableWarden/sablewarden/internal/nginx"
	"github.com/SableWarden/sablewarden/internal/proxy"
)

// site is a real nginx in front of an application, with SableWarden beside it.
type site struct {
	url    string
	warden *http.Server
	mu     sync.Mutex
	seen   []string // what reached the application
	events []detect.Event
}

func (s *site) reached(what string) (n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, x := range s.seen {
		if strings.Contains(x, what) {
			n++
		}
	}
	return n
}

func (s *site) found(signal string) bool {
	for range 40 { // copies arrive a moment later
		s.mu.Lock()
		for _, e := range s.events {
			if e.Signal == signal {
				s.mu.Unlock()
				return true
			}
		}
		s.mu.Unlock()
		time.Sleep(25 * time.Millisecond)
	}
	return false
}

func freePort(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func start(t *testing.T, ask, shadow bool) *site {
	t.Helper()
	bin, err := exec.LookPath("nginx")
	if err != nil {
		if os.Getenv("SABLEWARDEN_NEEDS_NGINX") != "" {
			t.Fatal("nginx is missing")
		}
		t.Skip("nginx is not installed")
	}
	s := &site{}
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.seen = append(s.seen, r.Method+" "+r.RequestURI+" "+string(body))
		s.mu.Unlock()
		switch r.URL.Path {
		case "/login":
			w.WriteHeader(http.StatusUnauthorized)
		case "/forbidden":
			w.WriteHeader(http.StatusForbidden)
		}
		fmt.Fprintf(w, "real %s %s", r.Method, body)
	}))
	t.Cleanup(app.Close)

	cfg := config.Default()
	cfg.Beside, cfg.PanelPath, cfg.Blocking.Enabled = true, "/hidden-admin", ask
	cfg.Listen = freePort(t)
	if shadow {
		copyOf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			fmt.Fprintf(w, "false %s %s %s", r.Method, r.RequestURI, body)
		}))
		t.Cleanup(copyOf.Close)
		cfg.Shadow = copyOf.URL
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	m, err := canary.New([]byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	d, err := decoy.New(m, cfg.PanelPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	quiet := slog.New(slog.DiscardHandler)
	// Visitors come from documentation addresses, which are never protected.
	blocks, err := block.Open(block.Options{Auto: cfg.Blocking.Enabled, For: cfg.BlockFor, Max: 100, Renew: shadow, Trusted: cfg.Trusted, Log: quiet})
	if err != nil {
		t.Fatal(err)
	}
	engine := detect.New(1000, blocks.Enforce, func(e detect.Event) {
		s.mu.Lock()
		s.events = append(s.events, e)
		s.mu.Unlock()
	})
	h := proxy.New(&cfg, m, d, engine, blocks, quiet)
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenPacket("udp", cfg.Listen)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udp.Close() })
	go h.Statuses(udp)
	s.warden = &http.Server{Handler: h}
	go s.warden.Serve(ln)
	t.Cleanup(func() { s.warden.Close() })

	dir := t.TempDir()
	for _, part := range nginx.Parts {
		f, err := os.Create(filepath.Join(dir, part+".conf"))
		if err != nil {
			t.Fatal(err)
		}
		if err := nginx.Write(f, part, nginx.Options{Server: cfg.Listen, Ask: ask, Minter: m, Decoys: d}); err != nil {
			t.Fatal(err)
		}
		f.Close()
	}
	front := freePort(t)
	conf := fmt.Sprintf(`daemon off; pid %[1]s/pid; error_log %[1]s/error.log; events {}
http {
	access_log %[1]s/access.log;
	client_body_temp_path %[1]s/b; proxy_temp_path %[1]s/p; fastcgi_temp_path %[1]s/f; uwsgi_temp_path %[1]s/u; scgi_temp_path %[1]s/s;
	include %[1]s/http.conf;
	server {
		listen %[2]s;
		include %[1]s/site.conf;
		set_real_ip_from 127.0.0.1;
		real_ip_header X-Test-Client;
		location / { proxy_pass %[3]s; }
	}
}`, dir, front, app.URL)
	if err := os.WriteFile(filepath.Join(dir, "nginx.conf"), []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, bin, "-e", dir+"/start.log", "-p", dir, "-c", dir+"/nginx.conf")
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); cmd.Wait() })
	s.url = "http://" + front
	for range 100 {
		if c, err := net.Dial("tcp", front); err == nil {
			c.Close()
			return s
		}
		time.Sleep(20 * time.Millisecond)
	}
	a, _ := os.ReadFile(dir + "/error.log")
	b, _ := os.ReadFile(dir + "/start.log")
	t.Fatalf("nginx did not start: %s%s", a, b)
	return nil
}

const (
	alice = "192.0.2.10"
	thief = "203.0.113.30"
)

func (s *site) send(t *testing.T, from, method, path, body string, key ...string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(method, s.url+path, strings.NewReader(body))
	req.Header.Set("X-Test-Client", from)
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36")
	for _, k := range key {
		req.Header.Set("X-Api-Key", k)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

var planted = regexp.MustCompile(`(?m)^DB_PASS(?:WORD)?=["']?([^"'\s]+)`)

func (s *site) steal(t *testing.T) string {
	t.Helper()
	code, env := s.send(t, thief, "GET", "/.env", "")
	m := planted.FindStringSubmatch(env)
	if code != 200 || m == nil {
		t.Fatalf("no decoy: %d %s", code, env)
	}
	if s.reached("/.env") != 0 {
		t.Error("the decoy reached the application")
	}
	return m[1]
}

func TestOrdinaryTrafficStaysWithTheSite(t *testing.T) {
	for _, ask := range []bool{true, false} {
		s := start(t, ask, false)
		if code, body := s.send(t, alice, "GET", "/a?b=c%20d", ""); code != 200 || body != "real GET " {
			t.Errorf("GET: %d %q", code, body)
		}
		if code, body := s.send(t, alice, "POST", "/form", "x=1"); code != 200 || body != "real POST x=1" {
			t.Errorf("POST: %d %q", code, body)
		}
		if code, body := s.send(t, alice, "GET", "/forbidden", ""); code != 403 || body != "real GET " {
			t.Errorf("the application's own refusal was changed: %d %q", code, body)
		}
		if s.reached("GET /a?b=c%20d ") != 1 || s.reached("POST /form x=1") != 1 {
			t.Errorf("the application saw %q", s.seen)
		}
	}
}

func TestStolenPasswordLeadsToTheFalseCopy(t *testing.T) {
	s := start(t, true, true)
	password := s.steal(t)
	s.send(t, thief, "POST", "/login", "user=admin&password="+password)
	if !s.found(detect.SigCanary) {
		t.Fatal("the stolen password was not noticed")
	}
	if code, body := s.send(t, thief, "POST", "/orders?id=7", "a=b"); code != 200 || body != "false POST /orders?id=7 a=b" {
		t.Errorf("the thief got %d %q", code, body)
	}
	if s.reached("/orders") != 0 {
		t.Error("the thief still reached the application")
	}
	if _, body := s.send(t, alice, "GET", "/orders", ""); body != "real GET " {
		t.Errorf("another visitor got %q", body)
	}
}

func TestStolenPasswordBlocksWithoutAFalseCopy(t *testing.T) {
	s := start(t, true, false)
	password := s.steal(t)
	// In a header it is seen before the request goes on.
	if code, _ := s.send(t, thief, "GET", "/api", "", password); code != 403 {
		t.Errorf("got %d", code)
	}
	if s.reached("/api") != 0 {
		t.Error("the proving request reached the application")
	}
	if code, body := s.send(t, thief, "GET", "/", ""); code != 403 || !strings.Contains(body, "paused") {
		t.Errorf("got %d %q", code, body)
	}
}

func TestRefusedSignInsAreCounted(t *testing.T) {
	s := start(t, true, false)
	for i := range 60 {
		s.send(t, thief, "POST", "/login", fmt.Sprintf("user=admin&password=guess%d", i))
	}
	if !s.found(detect.SigLogins) {
		t.Error("guessing passwords was not noticed")
	}
}

func TestTheSiteOutlivesSableWarden(t *testing.T) {
	s := start(t, true, true)
	s.warden.Close()
	for _, method := range []string{"GET", "POST"} {
		began := time.Now()
		if code, body := s.send(t, alice, method, "/", ""); code != 200 || !strings.HasPrefix(body, "real") {
			t.Errorf("%s: %d %q", method, code, body)
		}
		if d := time.Since(began); d > time.Second {
			t.Errorf("%s took %s", method, d)
		}
	}
	if code, _ := s.send(t, thief, "GET", "/.env", ""); code != 404 {
		t.Errorf("the decoy gave %d", code)
	}
}

func TestVisitorsCannotReachTheInnerPaths(t *testing.T) {
	s := start(t, true, false)
	m, _ := canary.New([]byte(strings.Repeat("k", 32)))
	d, _ := decoy.New(m, "/hidden-admin", nil)
	var b strings.Builder
	nginx.Write(&b, "site", nginx.Options{Server: "127.0.0.1:1", Ask: true, Minter: m, Decoys: d})
	for _, l := range regexp.MustCompile(`location = (/[0-9a-f]{8,}) `).FindAllStringSubmatch(b.String(), -1) {
		if code, _ := s.send(t, alice, "GET", l[1], ""); code != 404 {
			t.Errorf("%s gave %d", l[1], code)
		}
	}
}
