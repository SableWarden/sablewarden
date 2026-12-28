package proxy

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/SableWarden/sablewarden/internal/config"
	"github.com/SableWarden/sablewarden/internal/detect"
)

// Different attacks of one kind, as a tool sends them.
func injection(i int) string {
	return fmt.Sprintf("/search?q=%d%%27%%20UNION%%20SELECT%%20%d--%%20", i, i)
}

const visitorIP = "203.0.113.9"

func from(h http.Header) http.Header {
	out := http.Header{"X-Forwarded-For": {visitorIP}, "X-Forwarded-Proto": {"https"}}
	for k, v := range h {
		out[k] = v
	}
	return out
}

func (r *rig) blocked(t *testing.T) bool {
	t.Helper()
	time.Sleep(5 * time.Millisecond) // bodies are checked just after the answer
	resp, _ := send(t, "GET", r.front.URL+"/contact", "", from(http.Header{"Sec-Fetch-Site": {"same-origin"}, "Accept-Language": {"pl"}}))
	return resp.StatusCode == 403
}

const newChrome = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"

func TestSeriesOfAttacksIsBlocked(t *testing.T) {
	// A tool is blocked after its second different injection; a person typing in a
	// browser keeps the gentler path and is blocked only after a longer series.
	for _, c := range []struct {
		name string
		head http.Header
		want int
	}{
		{"program", nil, 1},
		{"claims to be a search engine", http.Header{"User-Agent": {"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"}}, 1},
		{"false browser", http.Header{"User-Agent": {newChrome}, "Accept-Language": {"en"}}, 1},
		{"types it in a browser", http.Header{"User-Agent": {newChrome}, "Accept-Language": {"en"}, "Sec-Fetch-Site": {"none"}, "Sec-Fetch-Mode": {"navigate"}, "Sec-Fetch-Dest": {"document"}}, 4},
	} {
		reached := 0
		r := blockingRig(t, &reached)
		for i := range 10 {
			send(t, "GET", r.front.URL+injection(i), "", from(c.head))
		}
		if reached != c.want || !r.blocked(t) {
			t.Errorf("%s: the application was reached %d times, want %d", c.name, reached, c.want)
		}
	}
	reached := 0
	r := blockingRig(t, &reached)
	for i := range 6 {
		send(t, "POST", r.front.URL+"/rest/user/login", fmt.Sprintf(`{"email":"a%d' or 1=1--","password":"x"}`, i), from(http.Header{"Content-Type": {"application/json"}}))
		time.Sleep(5 * time.Millisecond)
	}
	if !r.blocked(t) {
		t.Error("attacks on the sign in page were not blocked")
	}
	r = blockingRig(t, &reached)
	for range 20 {
		send(t, "GET", r.front.URL+injection(1), "", from(nil))
	}
	if r.blocked(t) {
		t.Error("one repeated address, such as a saved link, must not block")
	}
}

// Everything here makes the browser or a service of an innocent person send attacks.
func TestNobodyCanGetAnotherPersonBlocked(t *testing.T) {
	browser := http.Header{"User-Agent": {newChrome}, "Accept-Language": {"pl"}}
	with := func(kv ...string) http.Header {
		h := browser.Clone()
		for i := 0; i < len(kv); i += 2 {
			h[kv[i]] = []string{kv[i+1]}
		}
		return h
	}
	oldSafari := "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.1 Safari/605.1.15"
	for name, h := range map[string]http.Header{
		"pictures on a hostile page":       with("Sec-Fetch-Site", "cross-site", "Sec-Fetch-Dest", "image"),
		"pictures in a post on the forum":  with("Sec-Fetch-Site", "same-origin", "Sec-Fetch-Dest", "image"),
		"links in a post on the forum":     with("Sec-Fetch-Site", "same-origin", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document"),
		"hostile page, old browser":        {"User-Agent": {oldSafari}, "Accept-Language": {"pl"}},
		"hostile page, empty language":     {"User-Agent": {oldSafari}, "Accept-Language": {""}, "Referer": {"https://evil.example/"}},
		"form on a hostile page":           {"User-Agent": {oldSafari}, "Accept-Language": {"pl"}, "Origin": {"https://evil.example"}},
		"pictures in an email":             {"User-Agent": {"Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 10.0; ms-office; MSOffice 16)"}},
		"reports that a page asks to send": {"User-Agent": {oldSafari}, "Content-Type": {"application/csp-report"}},
	} {
		reached := 0
		r := blockingRig(t, &reached)
		for i := range 30 {
			send(t, "GET", r.front.URL+injection(i), "", from(h))
		}
		for _, p := range []string{"/.env", "/.git/config", "/.git/HEAD", "/backup.sql", "/a/.env", "/b/.env", "/c/.env"} {
			send(t, "GET", r.front.URL+p, "", from(h))
		}
		send(t, "POST", r.front.URL+"/login", "email=%27+or+1%3D1--", from(with("Origin", "https://evil.example", "Sec-Fetch-Site", "cross-site", "Content-Type", "application/x-www-form-urlencoded")))
		if r.blocked(t) {
			t.Errorf("%s: an innocent person was blocked", name)
		}
	}
	// GitHub, an SMS gateway or a payment service passes on what strangers wrote.
	for _, kind := range []string{"application/json", "application/x-www-form-urlencoded"} {
		reached := 0
		r := blockingRig(t, &reached)
		for i := range 30 {
			send(t, "POST", r.front.URL+"/hooks/messages", fmt.Sprintf("Body=%d+union+select+1;cat+/etc/passwd", i), from(http.Header{"User-Agent": {"GitHub-Hookshot/1"}, "Content-Type": {kind}}))
		}
		if r.blocked(t) || reached != 31 {
			t.Errorf("a service that sends %s was blocked", kind)
		}
	}
}

// Over plain HTTP a browser says less about itself.
func TestPlainHTTPVictimIsNotProof(t *testing.T) {
	reached := 0
	r := blockingRig(t, &reached)
	tok := r.minter.Token("api_key", netip.MustParseAddr("203.0.113.5"))
	basic, _ := http.NewRequest("GET", "http://x/", nil)
	basic.SetBasicAuth("u", tok)
	lang := []string{"pl"}
	// A link such as http://u:TOKEN@site/
	send(t, "GET", r.front.URL+"/", "", http.Header{"X-Forwarded-For": {visitorIP}, "Accept-Language": lang, "Authorization": basic.Header["Authorization"]})
	// A page of the site that reports the address with which it was opened
	send(t, "POST", r.front.URL+"/analytics", "url=/?k="+tok, http.Header{"X-Forwarded-For": {visitorIP}, "Accept-Language": lang, "Origin": {r.front.URL}})
	if r.blocked(t) {
		t.Fatal("an innocent person was blocked")
	}
	if e := r.last(); e.Signal != detect.SigCanaryWeak {
		t.Errorf("%+v", e)
	}
}

func (r *rig) did(action string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.ContainsFunc(r.events, func(e detect.Event) bool { return e.Action == action })
}

func TestFlood(t *testing.T) {
	limited := func(c *config.Config) {
		c.Blocking.Enabled, c.Blocking.Rate = true, 5 // 50 at once
		c.TrustedProxies = []string{"127.0.0.1"}
	}
	run := func(h http.Header, n int, edit func(*config.Config)) (reached int, codes map[int]int, r *rig) {
		r = newRig(t, func(w http.ResponseWriter, q *http.Request) { reached++ }, edit)
		r.engine.Limit(5)
		codes = map[int]int{}
		for i := range n {
			resp, _ := send(t, "GET", r.front.URL+fmt.Sprintf("/p/%d", i%7), "", from(h))
			codes[resp.StatusCode]++
		}
		return
	}
	reached, codes, r := run(nil, 300, limited)
	if codes[403] < 100 || codes[429] < 40 || reached > 70 || !r.blocked(t) {
		t.Errorf("program: reached %d, %v", reached, codes)
	}
	e := r.last()
	if e.Signal != detect.SigFlood || e.Level != "high" || e.Action != "blocked" {
		t.Errorf("%+v", e)
	}
	// A person whose browser is abused by a hostile page keeps the site.
	linked := http.Header{"Sec-Fetch-Site": {"cross-site"}, "Accept-Language": {"pl"}}
	if reached, codes, r = run(linked, 300, limited); codes[429] < 200 || codes[403] > 0 {
		t.Errorf("hostile page: %v", codes)
	}
	for range 30 {
		if resp, _ := send(t, "GET", r.front.URL+"/mine", "", from(http.Header{"Sec-Fetch-Site": {"same-origin"}, "Accept-Language": {"pl"}})); resp.StatusCode != 200 {
			t.Fatal("a hostile page took the site away from its victim")
		}
	}
	// A busy office is slowed down but never blocked.
	if _, codes, _ = run(http.Header{"Sec-Fetch-Site": {"same-origin"}, "Accept-Language": {"pl"}}, 300, limited); codes[403] > 0 {
		t.Errorf("office: %v", codes)
	}
	// Watching changes nothing for anyone.
	if _, codes, r = run(nil, 300, func(c *config.Config) { limited(c); c.Blocking.Enabled = false }); codes[200] != 300 || !r.did("would_block") {
		t.Errorf("watch mode: %v %+v", codes, r.last())
	}
	// An owner's exception holds here too.
	r = newRig(t, func(http.ResponseWriter, *http.Request) {}, limited)
	r.engine.Limit(5)
	r.blocks.Except(netip.MustParsePrefix("203.0.113.0/24"), 0)
	for range 200 {
		if resp, _ := send(t, "GET", r.front.URL+"/", "", from(nil)); resp.StatusCode != 200 {
			t.Fatal("an exception was ignored")
		}
	}
}

// Without trusted_proxies every visitor of a site behind a CDN has the same address.
func TestUnknownProxyIsNeverBlocked(t *testing.T) {
	reached := 0
	r := newRig(t, func(http.ResponseWriter, *http.Request) { reached++ }, func(c *config.Config) { c.Blocking.Enabled = true })
	r.engine.Limit(5)
	h := r.front.Config.Handler
	for i := range 300 {
		q, _ := http.NewRequest("GET", injection(i), nil)
		q.RemoteAddr = "151.101.1.1:443" // not in any list that we know
		q.Header.Set("X-Forwarded-For", visitorIP)
		h.ServeHTTP(discard{http.Header{}}, q)
	}
	if reached != 300 || r.last().Action == "blocked" {
		t.Errorf("reached %d, %+v", reached, r.last())
	}
}

type discard struct{ h http.Header }

func (d discard) Header() http.Header         { return d.h }
func (d discard) Write(b []byte) (int, error) { return len(b), nil }
func (d discard) WriteHeader(int)             {}

func TestVisitorCannotNameAnotherAddress(t *testing.T) {
	var got http.Header
	app := func(w http.ResponseWriter, q *http.Request) { got = q.Header }
	r := newRig(t, app, nil)
	lie := http.Header{}
	for _, k := range []string{"X-Real-Ip", "True-Client-Ip", "Cf-Connecting-Ip", "X-Forwarded-Host", "Forwarded"} {
		lie[k] = []string{"8.8.8.8"}
	}
	send(t, "GET", r.front.URL+"/", "", lie)
	if s := fmt.Sprint(got); strings.Contains(s, "8.8.8.8") {
		t.Error(s)
	}
	r = newRig(t, app, func(c *config.Config) { c.TrustedProxies = []string{"127.0.0.1"} })
	send(t, "GET", r.front.URL+"/.env", "", http.Header{"X-Forwarded-For": {"8.8.8.8, 203.0.113.8:51234"}})
	if e := r.last(); e.Client != "203.0.113.8" {
		t.Errorf("an address with a port gave %s", e.Client)
	}
}

func TestSlowBodiesAreLimited(t *testing.T) {
	r := newRig(t, func(w http.ResponseWriter, q *http.Request) { io.Copy(io.Discard, q.Body) }, func(c *config.Config) {
		c.Blocking.Enabled = true
		c.TrustedProxies = []string{"127.0.0.1"}
	})
	open := func() net.Conn {
		c, err := net.Dial("tcp", strings.TrimPrefix(r.front.URL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(c, "POST /upload HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: %s\r\nContent-Length: 1000\r\n\r\nx", visitorIP)
		return c
	}
	for range maxBodies {
		defer open().Close()
	}
	time.Sleep(300 * time.Millisecond)
	extra := open()
	defer extra.Close()
	extra.SetReadDeadline(time.Now().Add(3 * time.Second))
	b := make([]byte, 12)
	io.ReadFull(extra, b)
	if string(b) != "HTTP/1.1 429" {
		t.Errorf("%q", b)
	}
	if resp, _ := send(t, "GET", r.front.URL+"/", "", from(nil)); resp.StatusCode != 200 {
		t.Error("pages must still open")
	}
}
