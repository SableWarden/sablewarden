// Package worker writes the files that the Worker for Cloudflare shares with the program:
// the lists of tools, attacks and decoys, and examples of what the program decides. The
// Worker is written in JavaScript. Its tests repeat the examples, so both versions agree.
package worker

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/SableWarden/sablewarden/internal/alert"
	"github.com/SableWarden/sablewarden/internal/block"
	"github.com/SableWarden/sablewarden/internal/canary"
	"github.com/SableWarden/sablewarden/internal/decoy"
	"github.com/SableWarden/sablewarden/internal/detect"
	"github.com/SableWarden/sablewarden/internal/office"
	"github.com/SableWarden/sablewarden/internal/proxy"
)

// Data returns the lists as a JavaScript module.
func Data() []byte {
	return append([]byte("// Made from the Go code by: go test ./internal/worker -update\n// Change the lists there, not here.\nexport default "), encode(map[string]any{
		"detect": detect.Shared(), "canary": canary.Shared(), "decoy": decoy.Shared(), "alert": alert.Shared(), "block": block.Shared(), "proxy": proxy.Shared(), "office": office.Shared(),
	})...)
}

func encode(v any) []byte {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.SetIndent("", "\t")
	if err := e.Encode(v); err != nil {
		panic(err)
	}
	return b.Bytes()
}

var addresses = []string{"203.0.113.9", "198.51.100.255", "0.0.0.1", "2001:db8::", "2001:db8:1:2::", "2a02:a31a::"}

// Examples returns requests and texts with the decision of the program.
func Examples() []byte {
	return encode(map[string]any{"texts": texts(), "agents": agents(), "probes": probes(), "tokens": tokens(), "decoys": decoys(), "gaps": gaps(), "forms": forms(), "requests": requests(), "visits": visits(), "alerts": alerts()})
}

func texts() any {
	type row struct {
		Text    string   `json:"text"`
		Decoded string   `json:"decoded"`
		Address []string `json:"address"`
		Body    []string `json:"body"`
	}
	var out []row
	for _, s := range samples {
		d := detect.Decode(s)
		out = append(out, row{s, d, detect.Attacks(d, false), detect.Attacks(d, true)})
	}
	return out
}

var samples = []string{
	"", "/", "/search?q=shoes+and+socks", "/search?q=select+a+size", "/a?x=%zz%27%", "/a?x=100%25", "/blog/union-square?ref=1",
	"/x?id=1%20UNION%20SELECT%201,2", "/x?id=1/**/union/**/select/**/1", "/x?id=1%2520union%2520all%2520select%25201", "/x?id=1' or '1'='1", "/x?id=1'+OR+1=1--",
	"/x?id=1)+and+(2=2", "/x?q=1+order+by+5--+", "/x?q=case+when+1=1+then+1", "/x?q=case+when%0Athen", "/x?q=select+user+from+x+where+concat(1)", "/x?q=select+a%0Aconcat(1)",
	"/x?q=concat(1)+select", "/x?q=';drop+table+users", "/x?q=1;+drop+table+users", "/x?q=sleep(5)", "/x?q=pg_sleep(5)", "/x?q=benchmark(1000,md5(1))", "/x?q=waitfor+delay+'0:0:5'",
	"/x?q=information_schema.tables", "/x?q=extractvalue(1,2)", "/x?q=1+and+5=(select+1)", "/x?q='--+", "/x?q=it's--fine", "/x?q=rock+and+roll", "/x?q=1+or+2",
	"/../../etc/passwd", "/x?f=../../../a", "/x?f=..%5c..%5cwin.ini", "/x?f=/etc/shadow", "/x?f=/etc/hosts", "/x?f=php://filter/read=a", "/x?f=file:///tmp", "/assets../secret", "/WEB-INF/web.xml",
	"/x?u=http://169.254.169.254/latest/meta-data", "/x?u=http://metadata.google.internal/", "/x?u=http://127.0.0.1:80", "/x?u=http://localhost/", "/x?u=http://[::1]/", "/x?u=gopher://a", "/x?u=https://example.com",
	"/x?c=;id", "/x?c=|whoami", "/x?c=$(uname -a)", "/x?c=`id`", "/x?c=;cat+/etc/hosts", "/x?c=;curl+-s+-o+a+http://a", "/x?c=%26%26+ping+-c+1+a", "/x?c=;sleep+5", "/x?c=a;b;c", "/x?c=tom|jerry",
	"/x?t={{7*7}}", "/x?t=${7*7}", "/x?t=<%25=+7*7", "/x?t={{name}}",
	"/x?h=<script>alert(1)</script>", "/x?h=javascript:alert(1)", "/x?h=<img+src=x+onerror=alert(1)>", "/x?h=<img+src=x>+onerror=1", "/x?h=<svg/onload=1>", "/x?h=<svg+onload+=1>", "/x?h=<b>bold</b>",
	"token=eyJhbGciOiJub25lIn0.e30.", "token=eyJ0eXAiOiJKV1QiLCJhbGciOiJOT05FIn0.x.", "token=eyJhbGciOiJIUzI1NiJ9.e30.x",
	"/x?a=<script>&b=../../&c=union+select", "message=I%20said%3A%20please%20select%20one%20and%20then%20order%20by%20phone", "/x?q=za%C5%BC%C3%B3%C5%82%C4%87",
}

func agents() any {
	type row struct {
		UA      string `json:"ua"`
		Tool    string `json:"tool"`
		Scanner string `json:"scanner"`
		Modern  bool   `json:"modern"`
	}
	list := []string{"", "curl/8.5.0", "artex-readonly/1.0", "Cartex/2.0", "norma/1.0", "my norma/1.0", "HexStrike-HTTP-Framework/1.0", "Mozilla/5.0 (compatible; exploit)", "Mozilla/5.0 (compatible exploit)",
		"sqlmap/1.8#stable (https://sqlmap.org)", "Mozilla/5.0 (compatible; Nmap Scripting Engine)", "Fuzz Faster U Fool v2.1.0", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/79.0.0.0 Safari/537.36",
		"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/143.0.0.0 Safari/537.36",
		"Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 Firefox/146.0", "Mozilla/5.0 (X11; rv:89.0) Gecko/20100101 Firefox/89.0",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 19_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.1 Mobile/15E148 Safari/604.1",
		"Mozilla/5.0 (iPhone) AppleWebKit/605.1.15 Version/16.6 Safari/604.1", "Mozilla/5.0 (Linux; Android 15; wv) Chrome/143.0.0.0"}
	for _, t := range detect.Tools {
		list = append(list, "x "+strings.ToUpper(t.Name)+"/2 y")
	}
	var out []row
	for _, ua := range list {
		out = append(out, row{ua, detect.AgentTool(ua), detect.Scanner(ua), detect.SaysModernBrowser(ua)})
	}
	return out
}

func probes() any {
	type row struct {
		Address string            `json:"address"`
		Headers map[string]string `json:"headers"`
		Mark    string            `json:"mark"`
		Tool    string            `json:"tool"`
	}
	list := []row{{Address: "/"}, {Address: "/zzz-Nonexistent-1"}, {Address: "/?dmcb=dm1"}, {Address: "/", Headers: map[string]string{"X-Artx-Key": "1"}}, {Address: "/", Headers: map[string]string{"X-Clpz-El": "1"}}, {Address: "/clpz-probe"}}
	for i, r := range list {
		list[i].Mark, list[i].Tool = detect.Probe(r.Address, func(k string) string { return r.Headers[k] })
	}
	return list
}

func secret(i int) []byte {
	s := sha256.Sum256([]byte(fmt.Sprint("example ", i)))
	return s[:]
}

func tokens() any {
	type row struct {
		Secret  string `json:"secret"`
		Address string `json:"address"`
		Kind    string `json:"kind"`
		Token   string `json:"token"`
	}
	var out []row
	for i := range 24 {
		m, _ := canary.New(secret(i))
		for _, k := range canary.Kinds {
			a := addresses[i%len(addresses)]
			out = append(out, row{hex.EncodeToString(secret(i)), a, k, m.Token(k, netip.MustParseAddr(a))})
		}
	}
	return out
}

func decoys() any {
	type row struct {
		Secret  string `json:"secret"`
		Address string `json:"address"`
		Path    string `json:"path"`
		Name    string `json:"name"`
		Hash    string `json:"hash"`
		Date    string `json:"date"`
		Length  int    `json:"length"`
	}
	var out []row
	for i := range 8 {
		m, _ := canary.New(secret(i))
		s, _ := decoy.New(m, "/staff/old-panel", nil)
		for _, o := range s.Offers() {
			s.Add(o.Path)
		}
		fixed, added := s.Active()
		paths := slices.Concat(fixed, added, []string{"/shop/.env", "/a/b/.git/config", "/x/backup.sql", "/staff/old-panel/users", "/staff/old-panels", "/index.html"})
		for n, p := range paths {
			if n%4 != i%4 && i > 0 { // the first secret serves everything, the others a part
				continue
			}
			a := addresses[(i+n)%len(addresses)]
			r := row{Secret: hex.EncodeToString(secret(i)), Address: a, Path: p, Name: s.Match(p)}
			if r.Name != "" {
				w := httptest.NewRecorder()
				s.Serve(w, httptest.NewRequest("GET", p, nil), r.Name, netip.MustParseAddr(a))
				sum := sha256.Sum256(w.Body.Bytes())
				r.Hash, r.Date, r.Length = hex.EncodeToString(sum[:]), w.Header().Get("Last-Modified"), w.Body.Len()
			}
			out = append(out, r)
		}
	}
	return out
}

func gaps() any {
	type row struct {
		Secret  string `json:"secret"`
		Address string `json:"address"`
		Path    string `json:"path"`
		Name    string `json:"name"`
		Type    string `json:"type"`
		Text    string `json:"text"`
	}
	var out []row
	for i := range 6 {
		m, _ := canary.New(secret(i))
		s, _ := decoy.New(m, "/staff/old-panel", []string{"/api/debug"})
		for _, p := range []string{"/admin", "/Admin/", "/admin//", "/api/users", "/config.json", "/api/debug", "/article", "/", ""} {
			a := addresses[i]
			name, kind, text := s.Gap(p, netip.MustParseAddr(a))
			out = append(out, row{hex.EncodeToString(secret(i)), a, p, name, kind, text})
		}
	}
	return out
}

func requests() any {
	type row struct {
		Method  string            `json:"method"`
		URL     string            `json:"url"`
		Headers map[string]string `json:"headers"`
		Program bool              `json:"program"`
		Own     bool              `json:"own"`
		Linked  bool              `json:"linked"`
		Tool    bool              `json:"tool"`
		Gap     bool              `json:"gap"`
	}
	const chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"
	const site = "https://shop.example"
	type h = map[string]string
	var out []row
	for _, x := range []h{
		{}, {"User-Agent": "curl/8"}, {"User-Agent": chrome}, {"User-Agent": chrome, "Accept-Language": "pl"}, {"User-Agent": "curl/8", "Accept-Language": "pl"},
		{"User-Agent": chrome, "Accept-Language": "pl", "Sec-Fetch-Site": "none", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"},
		{"User-Agent": chrome, "Accept-Language": "pl", "Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"},
		{"User-Agent": chrome, "Sec-Fetch-Site": "same-site"}, {"User-Agent": chrome, "Sec-Fetch-Site": "same-origin"}, {"User-Agent": chrome, "Sec-Fetch-Site": "none", "Sec-Fetch-Mode": "no-cors"},
		{"User-Agent": "curl/8", "Origin": site}, {"User-Agent": "curl/8", "Origin": "https://evil.example"}, {"User-Agent": "curl/8", "Origin": "null"},
		{"User-Agent": "curl/8", "Referer": site + "/a"}, {"User-Agent": "curl/8", "Referer": "https://evil.example/"}, {"User-Agent": "curl/8", "Referer": "not a url"},
		{"User-Agent": "Microsoft Office/16.0"}, {"User-Agent": "WhatsApp/2"}, {"User-Agent": "Thunderbird/128"}, {"User-Agent": "curl/8", "Content-Type": "application/csp-report"},
		{"User-Agent": chrome, "Content-Type": "application/reports+json"},
		{"User-Agent": "curl/8", "Authorization": "Bearer abc"}, {"User-Agent": "curl/8", "X-Api-Key": "abc"}, {"User-Agent": "curl/8", "Cookie": "a=b"},
		{"User-Agent": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"}, {"User-Agent": "UptimeRobot/2.0"}, {"User-Agent": "Robotics-Shop/1.0"},
	} {
		for _, method := range []string{"GET", "HEAD", "POST", "OPTIONS"} {
			r := httptest.NewRequest(method, site+"/a?b=1", nil)
			r.Header = http.Header{}
			for k, v := range x {
				r.Header.Set(k, v)
			}
			q, tool, gap := proxy.Judge(r)
			out = append(out, row{method, site + "/a?b=1", x, q.Program, q.Own, q.Linked, tool, gap})
		}
	}
	return out
}

// step is one thing that a visitor does.
type step struct {
	After   int      `json:"after"` // seconds since the step before
	Do      string   `json:"do"`    // content, decoy, gap, records, canary or seen
	UA      string   `json:"ua,omitempty"`
	Path    string   `json:"path"`
	Method  string   `json:"method,omitempty"`
	Program bool     `json:"program,omitempty"`
	Own     bool     `json:"own,omitempty"`
	Kinds   []string `json:"kinds,omitempty"`
	Request string   `json:"request,omitempty"`
	Mark    string   `json:"mark,omitempty"`
	Tool    string   `json:"tool,omitempty"`
	Kind    string   `json:"kind,omitempty"`
	Origin  string   `json:"origin,omitempty"`
	Proof   bool     `json:"proof,omitempty"`

	Events   []detect.Event `json:"events"`
	Evidence string         `json:"evidence"` // the reason for a block, if any
}

func forms() any {
	out := map[string]string{}
	for _, p := range []string{"/", "/orders/7", "/orders/7/", "/api/v1/users/12/orders/9", "/api/v2/users", "/page/3", "/Pages/3", "/2026/12/29/post", "/2026/post", "/a/1234567890123456789", "/a/123456789012345678", "/a/7b", "/a/-7", "//7", "/7", "/a/7/x", "/offset/10/7"} {
		out[p] = detect.Form(p)
	}
	return out
}

func visits() any {
	repeat := func(n int, f func(i int) step) (out []step) {
		for i := range n {
			out = append(out, f(i))
		}
		return
	}
	attack := func(program, own bool, kind string) func(int) step {
		return func(i int) step {
			return step{After: 3, Do: "content", Path: "/search", Program: program, Own: own, Kinds: []string{kind}, Request: fmt.Sprint("/search?", i)}
		}
	}
	list := map[string][]step{
		"tool with SQL injection": repeat(4, attack(true, true, "SQL injection")),
		"person with SQL":         repeat(7, attack(false, true, "SQL injection")),
		"hostile page":            repeat(7, attack(false, false, "SQL injection")),
		"tool with scripts":       repeat(7, attack(true, true, "script injection")),
		"text in a message":       {{Do: "content", Path: "/contact", Program: true, Own: true, Kinds: []string{"SQL injection", "running commands"}}},
		"many kinds":              {{Do: "content", Path: "/a", Kinds: []string{"SQL injection", "running commands", "template injection", "script injection"}, Request: "/a?1"}},
		"mark of a tool":          {{Do: "content", Path: "/a", Mark: "artex-probe-", Tool: "ARTEX", Request: "/a"}},
		"decoys": {{Do: "decoy", Path: "/.env", Kind: "/.env"}, {After: 1, Do: "decoy", Path: "/.git/config", Kind: "/.git/config"}, {After: 1, Do: "decoy", Path: "/backup.sql", Kind: "/backup.sql"},
			{After: 1, Do: "decoy", Path: "/.env.backup", Kind: "/.env.backup"}, {After: 1, Do: "decoy", Path: "/.git/HEAD", Kind: "/.git/HEAD"}},
		"names that many sites have": repeat(7, func(i int) step {
			return step{After: 2, Do: "gap", Path: fmt.Sprint("/admin", i), Kind: fmt.Sprint("/admin", i%6), Program: true, Own: true}
		}),
		"attack and records": append(repeat(1, attack(true, true, "SQL injection")), step{After: 9, Do: "records", Path: "/orders/4", Program: true, Own: true}, step{After: 9, Do: "records", Path: "/orders/4", Program: true, Own: true}),
		"gap and thief":      {{Do: "gap", Path: "/admin", Kind: "/admin", Program: true, Own: true}, {After: 4, Do: "canary", Path: "/x/login", Kind: "admin_password", Origin: "203.0.113.9", Proof: true}},
		"program at decoys": repeat(6, func(i int) step {
			return step{After: 2, Do: "decoy", Path: fmt.Sprintf("/%d/.env", i), Kind: "/.env", Program: true, Own: true}
		}),
		"named agent":  {{Do: "seen", UA: "artex/1.0", Path: "/"}, {After: 5, Do: "seen", UA: "artex/1.0", Path: "/b"}, {After: 5, Do: "decoy", UA: "artex/1.0", Path: "/.env", Kind: "/.env"}, {Do: "seen", After: 1, UA: "artex/1.0", Path: "/c"}},
		"scanner":      {{Do: "seen", UA: "sqlmap/1", Path: "/"}, {After: 1, Do: "content", UA: "sqlmap/1", Path: "/x", Program: true, Own: true, Kinds: []string{"SQL injection"}, Request: "/x?1"}},
		"thief":        {{Do: "canary", Path: "/login", Kind: "admin_password", Origin: "198.51.100.7", Proof: true}, {After: 9, Do: "canary", Path: "/login", Kind: "admin_password", Origin: "198.51.100.7", Proof: true}},
		"back office":  {{Do: "canary", Path: "/panel/", Kind: "api_key", Origin: "203.0.113.9", Proof: true}, {After: 1, Do: "office", Path: "/panel/", Kind: "entered"}, {After: 9, Do: "office", Path: "/panel/log", Kind: "read 10 pages"}, {After: 1, Do: "office", Path: "/panel/log", Kind: "read 10 pages"}},
		"forged link":  {{Do: "canary", Path: "/", Kind: "api_key", Origin: "198.51.100.7"}, {After: 9, Do: "content", Path: "/x", Program: true, Own: true, Kinds: []string{"SQL injection"}, Request: "/x?1"}},
		"own token":    {{Do: "canary", Path: "/", Kind: "api_key", Origin: "203.0.113.9", Proof: true}},
		"signals end":  append(repeat(1, attack(true, true, "SQL injection")), step{After: 3601, Do: "decoy", Path: "/.env", Kind: "/.env"}, step{After: 1800, Do: "decoy", Path: "/a.env", Kind: "/a.env"}, step{After: 1801, Do: "decoy", Path: "/.env", Kind: "/.env"}, step{After: 3700, Do: "decoy", Path: "/.env", Kind: "/.env"}),
		"strange text": {{Do: "decoy", Path: "/a\x1b[31m\u202e/.env", UA: strings.Repeat("ż", 250), Kind: "/.env"}},
	}
	out := map[string]any{}
	for name, steps := range list {
		now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
		var events []detect.Event
		evidence := ""
		e := detect.New(10, func(p detect.Evidence) string { evidence = p.Reason; return "" }, func(ev detect.Event) { events = append(events, ev) })
		e.UseClock(func() time.Time { return now })
		for i := range steps {
			s := &steps[i]
			now = now.Add(time.Duration(s.After) * time.Second)
			if s.Method == "" {
				s.Method = "GET"
			}
			events, evidence = []detect.Event{}, ""
			q := detect.Request{Client: netip.MustParseAddr("203.0.113.9"), Method: s.Method, Path: s.Path, UserAgent: s.UA, Program: s.Program, Own: s.Own}
			switch s.Do {
			case "seen":
				e.Seen(q)
			case "content":
				e.Content(q, s.Mark, s.Tool, s.Kinds, s.Request)
			case "decoy":
				e.Decoy(q, s.Kind)
			case "gap":
				e.Gap(q, s.Kind)
			case "records": // the Worker counts the numbers before it reports them
				for i := range 5 {
					q.Path = fmt.Sprint(s.Path[:len(s.Path)-1], i)
					e.Status(q, 200)
				}
			case "office":
				e.Office(q, s.Kind)
			case "canary":
				e.Canary(q, s.Kind, netip.MustParseAddr(s.Origin), s.Proof)
			}
			s.Events, s.Evidence = events, evidence
		}
		out[name] = steps
	}
	return out
}

func alerts() any {
	type row struct {
		Event   detect.Event `json:"event"`
		English string       `json:"en"`
		Polish  string       `json:"pl"`
	}
	var out []row
	e := detect.Event{Client: "203.0.113.9", Level: "high", Score: 100, Signal: detect.SigCanary, Signals: []string{detect.SigCanary, detect.SigDecoy}, LinkedTo: "198.51.100.7", Method: "POST", Path: "/lo`gin", UserAgent: "curl/8"}
	for _, action := range []string{"", "blocked", "would_block", "exception", "limit_reached", "protected"} {
		e.Action = action
		out = append(out, row{e, alert.Text(e, "en"), alert.Text(e, "pl")})
		e.Tool, e.LinkedTo = "ARTEX", ""
	}
	return out
}
