package proxy

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SableWarden/sablewarden/internal/block"
	"github.com/SableWarden/sablewarden/internal/canary"
	"github.com/SableWarden/sablewarden/internal/config"
	"github.com/SableWarden/sablewarden/internal/decoy"
	"github.com/SableWarden/sablewarden/internal/detect"
)

type rig struct {
	front  *httptest.Server
	minter *canary.Minter
	mu     sync.Mutex
	events []detect.Event
	blocks *block.List
	engine *detect.Engine
}

func (r *rig) last() detect.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.events) == 0 {
		return detect.Event{}
	}
	return r.events[len(r.events)-1]
}

func newRig(t testing.TB, app http.HandlerFunc, edit func(*config.Config)) *rig {
	t.Helper()
	up := httptest.NewServer(app)
	t.Cleanup(up.Close)
	cfg := config.Default()
	cfg.PanelPath = decoy.OldPanelPath
	cfg.Upstream = up.URL
	if edit != nil {
		edit(&cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	r := &rig{}
	r.minter, _ = canary.New([]byte(strings.Repeat("k", 32)))
	d, err := decoy.New(r.minter, cfg.PanelPath, cfg.DisabledDecoys)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	r.blocks, err = block.Open(block.Options{Auto: cfg.Blocking.Enabled, For: cfg.BlockFor, Max: cfg.Blocking.MaxActive, Trusted: cfg.Trusted, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	e := detect.New(1000, r.blocks.Enforce, func(ev detect.Event) {
		r.mu.Lock()
		r.events = append(r.events, ev)
		r.mu.Unlock()
	})
	r.engine = e
	r.front = httptest.NewServer(New(&cfg, r.minter, d, e, r.blocks, log))
	t.Cleanup(r.front.Close)
	return r
}

var client = &http.Client{Transport: &http.Transport{}}

func send(t testing.TB, method, url, body string, header http.Header) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range header {
		req.Header[k] = v
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func TestTrafficPassesUnchanged(t *testing.T) {
	big := strings.Repeat("0123456789", 30000)
	r := newRig(t, func(w http.ResponseWriter, q *http.Request) {
		b, _ := io.ReadAll(q.Body)
		w.Header().Set("X-Host", q.Host)
		w.Header().Set("X-Query", q.URL.RawQuery)
		w.Header().Set("X-Path", q.URL.EscapedPath())
		w.WriteHeader(418)
		w.Write(b)
	}, nil)
	resp, body := send(t, "PUT", r.front.URL+"/a%2Fb?x=1;y=2&z=%zz", big, nil)
	if resp.StatusCode != 418 || body != big {
		t.Errorf("status %d, %d bytes", resp.StatusCode, len(body))
	}
	if h := resp.Header; h.Get("X-Host") != strings.TrimPrefix(r.front.URL, "http://") || h.Get("X-Query") != "x=1;y=2&z=%zz" || h.Get("X-Path") != "/a%2Fb" {
		t.Errorf("%v", h)
	}
}

func TestDecoysNeverReachTheApplication(t *testing.T) {
	r := newRig(t, func(w http.ResponseWriter, q *http.Request) { fmt.Fprint(w, "REAL") }, nil)
	for _, p := range []string{"/.env", "//.env", "/api/.env", "/x/../.env", "/%2eenv", "/.git/config", "/internal/legacy-admin", "/internal/legacy-admin/login"} {
		if _, b := send(t, "GET", r.front.URL+p, "", nil); strings.Contains(b, "REAL") || b == "" {
			t.Errorf("%s gave %q", p, b)
		}
	}
	for _, p := range []string{"/", "/environment", "/docs/backup.sql", "/internal/legacy-administrators", "/.envrc"} {
		if _, b := send(t, "GET", r.front.URL+p, "", nil); b != "REAL" {
			t.Errorf("%s was taken from the application", p)
		}
	}
}

func TestPlantedCredentialIsFoundEverywhere(t *testing.T) {
	origin := netip.MustParseAddr("203.0.113.5")
	pad := strings.Repeat("a=b&", 100)
	want := map[string]string{"bearer": detect.SigCanary, "basic": detect.SigCanary, "basic, written differently": detect.SigCanary, "query": detect.SigCanaryWeak, "json": detect.SigCanary, "panel": detect.SigCanary}
	for name, do := range map[string]func(*rig, string){
		"bearer": func(r *rig, k string) {
			send(t, "GET", r.front.URL+"/api", "", http.Header{"Authorization": {"Bearer " + k}})
		},
		"basic": func(r *rig, k string) {
			q, _ := http.NewRequest("GET", r.front.URL+"/", nil)
			q.SetBasicAuth("deploy", k)
			send(t, "GET", r.front.URL+"/", "", q.Header)
		},
		"basic, written differently": func(r *rig, k string) {
			send(t, "GET", r.front.URL+"/", "", http.Header{"Authorization": {"bASIC  " + base64.RawStdEncoding.EncodeToString([]byte("deploy1:"+k))}})
		},
		"query": func(r *rig, k string) { send(t, "GET", r.front.URL+"/?key="+k, "", nil) },
		"json":  func(r *rig, k string) { send(t, "POST", r.front.URL+"/login", pad+`{"password":"`+k+`"}`, nil) },
		"panel": func(r *rig, k string) {
			send(t, "POST", r.front.URL+"/internal/legacy-admin/login", "password="+k, nil)
		},
	} {
		r := newRig(t, func(w http.ResponseWriter, q *http.Request) { io.Copy(io.Discard, q.Body) }, nil)
		do(r, r.minter.Token("api_key", origin))
		r.front.Close() // waits until the handler has finished
		if e := r.last(); e.Signal != want[name] || e.LinkedTo != origin.String() {
			t.Errorf("%s: %+v", name, e)
		}
	}
}

func TestForwardedHeaderNeedsTrust(t *testing.T) {
	var fwd string
	app := func(w http.ResponseWriter, q *http.Request) { fwd = q.Header.Get("X-Forwarded-For") }
	spoof := http.Header{"X-Forwarded-For": {"6.6.6.6, 203.0.113.8"}}

	r := newRig(t, app, nil)
	send(t, "GET", r.front.URL+"/.env", "", spoof)
	if e := r.last(); e.Client != "127.0.0.1" {
		t.Errorf("untrusted header was believed: %s", e.Client)
	}
	send(t, "GET", r.front.URL+"/", "", spoof)
	if fwd != "127.0.0.1" {
		t.Errorf("spoofed header reached the application: %s", fwd)
	}

	r = newRig(t, app, func(c *config.Config) { c.TrustedProxies = []string{"127.0.0.1"} })
	send(t, "GET", r.front.URL+"/.env", "", spoof)
	if e := r.last(); e.Client != "203.0.113.8" {
		t.Errorf("got %s", e.Client)
	}
	send(t, "GET", r.front.URL+"/", "", spoof)
	if fwd != "6.6.6.6, 203.0.113.8, 127.0.0.1" {
		t.Errorf("chain was lost: %s", fwd)
	}
}

func TestIgnoredVisitorIsNotWatched(t *testing.T) {
	r := newRig(t, func(w http.ResponseWriter, q *http.Request) { fmt.Fprint(w, "REAL") },
		func(c *config.Config) { c.Ignore = []string{"127.0.0.0/8"} })
	if _, b := send(t, "GET", r.front.URL+"/.env", "", nil); b != "REAL" || r.last().Client != "" {
		t.Errorf("%q %+v", b, r.last())
	}
}

func TestStreamingIsNotBuffered(t *testing.T) {
	release := make(chan struct{})
	r := newRig(t, func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: 1\n\n")
		w.(http.Flusher).Flush()
		<-release
	}, nil)
	defer close(release)
	got := make(chan string, 1)
	go func() {
		resp, err := client.Get(r.front.URL + "/events")
		if err != nil {
			got <- err.Error()
			return
		}
		defer resp.Body.Close()
		line, _ := bufio.NewReader(resp.Body).ReadString('\n')
		got <- line
	}()
	select {
	case l := <-got:
		if l != "data: 1\n" {
			t.Error(l)
		}
	case <-time.After(3 * time.Second):
		t.Error("event was held back")
	}
}

func TestWebSocketUpgrade(t *testing.T) {
	r := newRig(t, func(w http.ResponseWriter, q *http.Request) {
		c, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		rw.Flush()
		l, _ := rw.ReadString('\n')
		rw.WriteString("echo " + l)
		rw.Flush()
	}, nil)
	c, err := net.Dial("tcp", strings.TrimPrefix(r.front.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	fmt.Fprint(c, "GET /ws HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 101 {
		t.Fatal(resp, err)
	}
	fmt.Fprint(c, "hi\n")
	if l, _ := br.ReadString('\n'); l != "echo hi\n" {
		t.Errorf("%q", l)
	}
}

func TestDetectionBugDoesNotBreakTheSite(t *testing.T) {
	r := newRig(t, func(w http.ResponseWriter, q *http.Request) { fmt.Fprint(w, "REAL") }, nil)
	h := r.front.Config.Handler.(*Handler)
	h.minter = nil // makes every scan panic
	if resp, b := send(t, "POST", r.front.URL+"/", "x", nil); resp.StatusCode != 200 || b != "REAL" {
		t.Errorf("%d %q", resp.StatusCode, b)
	}
}

func blockingRig(t *testing.T, reached *int) *rig {
	return newRig(t, func(w http.ResponseWriter, q *http.Request) {
		io.Copy(io.Discard, q.Body)
		*reached++
	}, func(c *config.Config) {
		c.Blocking.Enabled = true
		c.TrustedProxies = []string{"127.0.0.1"}
	})
}

func TestBlockStopsTheProvingRequest(t *testing.T) {
	reached := 0
	r := blockingRig(t, &reached)
	origin := netip.MustParseAddr("203.0.113.5")
	resp, _ := send(t, "GET", r.front.URL+"/admin", "", http.Header{
		"X-Forwarded-For": {"203.0.113.6"}, "Authorization": {"Bearer " + r.minter.Token("api_key", origin)}})
	if resp.StatusCode != 403 || resp.Header.Get("Retry-After") == "" || reached != 0 {
		t.Fatalf("status %d, application reached %d times", resp.StatusCode, reached)
	}
	if a := r.last().Action; a != "blocked" {
		t.Errorf("action %q", a)
	}
	for ip, want := range map[string]int{"203.0.113.5": 403, "203.0.113.6": 403, "203.0.113.7": 200} {
		if resp, _ := send(t, "GET", r.front.URL+"/", "", http.Header{"X-Forwarded-For": {ip}}); resp.StatusCode != want {
			t.Errorf("%s got %d", ip, resp.StatusCode)
		}
	}
	r.blocks.Undo(netip.MustParseAddr("203.0.113.6"))
	if resp, _ := send(t, "GET", r.front.URL+"/", "", http.Header{"X-Forwarded-For": {"203.0.113.6"}}); resp.StatusCode != 200 {
		t.Error("undo did not work")
	}
}

// An attacker can make an innocent browser send a planted credential. That must never
// lock the innocent person out.
func TestForgedRequestsNeverBlock(t *testing.T) {
	type try struct {
		method, path, body string
		h                  http.Header
	}
	reached := 0
	r := blockingRig(t, &reached)
	tok := r.minter.Token("api_key", netip.MustParseAddr("203.0.113.5"))
	form := "username=a&password=" + tok
	for name, c := range map[string]try{
		"link in an email":       {"GET", "/?k=" + tok, "", http.Header{"Sec-Fetch-Site": {"none"}}},
		"link, old browser":      {"GET", "/?k=" + tok, "", nil},
		"path":                   {"GET", "/" + tok, "", nil},
		"referer":                {"GET", "/", "", http.Header{"Referer": {"https://evil.example/" + tok}}},
		"cookie copy of a query": {"GET", "/", "", http.Header{"Cookie": {"utm=" + tok}}},
		"proxy header with URL":  {"GET", "/", "", http.Header{"X-Original-Url": {"/?k=" + tok}}},
		"preflight header name":  {"OPTIONS", "/", "", http.Header{"Access-Control-Request-Headers": {tok}}},
		"cross site form":        {"POST", "/login", form, http.Header{"Origin": {"https://evil.example"}}},
		"opaque origin form":     {"POST", "/login", form, http.Header{"Origin": {"null"}}},
		"form to the decoy":      {"POST", "/internal/legacy-admin/login", form, http.Header{"Sec-Fetch-Site": {"cross-site"}}},
		"user info in a link":    {"GET", "/", "", http.Header{"Authorization": {"Bearer " + tok}, "Sec-Fetch-Site": {"none"}}},
		"page reports its URL":   {"POST", "/analytics", form, http.Header{"Sec-Fetch-Site": {"same-origin"}}},
	} {
		if c.h == nil {
			c.h = http.Header{}
		}
		c.h.Set("X-Forwarded-For", "198.51.100.9")
		send(t, c.method, r.front.URL+c.path, c.body, c.h)
		time.Sleep(5 * time.Millisecond) // bodies are checked just after the answer
		if resp, _ := send(t, "GET", r.front.URL+"/", "", http.Header{"X-Forwarded-For": {"198.51.100.9"}}); resp.StatusCode != 200 {
			t.Fatalf("%s: an innocent visitor was blocked", name)
		}
	}
	if e := r.last(); e.Level != "high" || e.Action != "" {
		t.Errorf("it must still be reported: %+v", e)
	}
	// A person who types it into the decoy panel had to read the planted file.
	send(t, "POST", r.front.URL+"/internal/legacy-admin/login", form, http.Header{"Sec-Fetch-Site": {"same-origin"}, "X-Forwarded-For": {"198.51.100.9"}})
	time.Sleep(5 * time.Millisecond)
	if resp, _ := send(t, "GET", r.front.URL+"/", "", http.Header{"X-Forwarded-For": {"198.51.100.9"}}); resp.StatusCode != 403 {
		t.Error("a login to the decoy panel was not blocked")
	}
}

func TestMissingTrustedProxyDoesNotLockEveryoneOut(t *testing.T) {
	r := newRig(t, func(w http.ResponseWriter, q *http.Request) {}, func(c *config.Config) { c.Blocking.Enabled = true })
	tok := r.minter.Token("api_key", netip.MustParseAddr("203.0.113.5"))
	resp, _ := send(t, "GET", r.front.URL+"/", "", http.Header{"Authorization": {"Bearer " + tok}})
	if resp.StatusCode != 200 || r.last().Action != "protected" {
		t.Errorf("%d %+v", resp.StatusCode, r.last())
	}
}

func BenchmarkRequest(b *testing.B) {
	r := newRig(b, func(w http.ResponseWriter, q *http.Request) { fmt.Fprint(w, "ok") }, nil)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) { fmt.Fprint(w, "ok") }))
	defer up.Close()
	for name, u := range map[string]string{"direct": up.URL, "sablewarden": r.front.URL} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				send(b, "GET", u+"/", "", nil)
			}
		})
	}
}
