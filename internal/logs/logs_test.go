package logs

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"
)

const browser = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36"

var noon = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func entry(at time.Duration, ip, request string, status, size int, referer, ua string) string {
	return fmt.Sprintf("%s - - [%s] \"%s HTTP/1.1\" %d %d \"%s\" \"%s\"\n", ip, noon.Add(at).Format("02/Jan/2006:15:04:05 -0700"), request, status, size, referer, ua)
}

func run(t *testing.T, logs ...string) *Result {
	t.Helper()
	var in []io.Reader
	for _, l := range logs {
		in = append(in, strings.NewReader(l))
	}
	r, err := Check(nil, in...)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestFormats(t *testing.T) {
	for name, s := range map[string]string{
		"nginx":       `203.0.113.5 - bob smith [01/Dec/2026:12:00:00 +0000] "GET /a?q=\x22x\x22 HTTP/2.0" 200 12 "-" "curl/8"`,
		"apache host": `example.com:443 203.0.113.5 - - [01/Dec/2026:13:00:00 +0100] "GET /a?q=\"x\" HTTP/1.1" 200 12 "-" "curl/8" 0.1`,
		"caddy":       `{"level":"info","ts":1796126400.0,"request":{"remote_ip":"10.0.0.1","client_ip":"203.0.113.5","method":"GET","uri":"/a?q=\"x\"","headers":{"User-Agent":["curl/8"]}},"status":200,"size":12}`,
	} {
		l, ok := parse([]byte(s))
		if !ok || l.client.String() != "203.0.113.5" || !l.at.Equal(noon) || l.method != "GET" || l.uri != `/a?q="x"` || l.status != 200 || l.size != 12 || l.program != "curl/8" || l.referer != "" {
			t.Errorf("%s: %v %+v", name, ok, l)
		}
	}
	for _, s := range []string{"", "hello", `{"a":1}`, `x - - [nonsense] "GET / HTTP/1.1" 200 1`} {
		if _, ok := parse([]byte(s)); ok {
			t.Errorf("%q was read", s)
		}
	}
}

func TestAnAttackIsExplained(t *testing.T) {
	var b strings.Builder
	b.WriteString(entry(0, "192.0.2.10", "GET /", 200, 900, "-", browser))
	for i, p := range []string{"/.env", "/.git/config", "/backup.zip", "/.aws/credentials"} {
		status, size := 404, 10
		if p == "/.env" {
			status, size = 200, 321
		}
		b.WriteString(entry(time.Duration(i)*time.Second, "203.0.113.5", "GET "+p, status, size, "-", "python-requests/2"))
	}
	for i := range 6 {
		b.WriteString(entry(time.Minute, "203.0.113.5", fmt.Sprintf("GET /item?id=%d%%27%%20UNION%%20SELECT%%20password%%20FROM%%20users", i), 200, 900, "-", "python-requests/2"))
	}
	b.WriteString(entry(time.Hour, "192.0.2.10", "GET /about", 200, 700, "https://example.com/", browser))
	r := run(t, b.String())
	if len(r.Opened) != 1 || r.Opened[0].Path != "/.env" || r.Opened[0].Size != 321 {
		t.Errorf("opened: %+v", r.Opened)
	}
	if len(r.Visitors) != 1 || r.Visitors[0].Client.String() != "203.0.113.5" || r.Visitors[0].Level != "high" || r.Visitors[0].Secrets != 4 {
		t.Errorf("visitors: %+v", r.Visitors)
	}
	if b := r.Block(); len(b) != 1 || b[0].String() != "203.0.113.5/32" {
		t.Errorf("block: %v", b)
	}
}

func TestOnePageForEverythingIsNoLeak(t *testing.T) {
	r := run(t, entry(0, "192.0.2.10", "GET /", 200, 900, "-", browser)+
		entry(1, "203.0.113.5", "GET /.env", 200, 900, "-", "x")+
		entry(2, "203.0.113.5", "GET /a.sql", 200, 555, "-", "x")+
		entry(3, "203.0.113.5", "GET /b.sql", 200, 555, "-", "x")+
		entry(4, "203.0.113.5", "GET /c.sql", 200, 555, "-", "x"))
	if len(r.Opened) != 0 || r.Same != 4 {
		t.Errorf("%+v, same %d", r.Opened, r.Same)
	}
}

func TestARightPasswordAmongManyWrongOnes(t *testing.T) {
	var b strings.Builder
	for i := range 60 {
		status := 401
		if i == 58 {
			status = 302
		}
		b.WriteString(entry(time.Duration(i)*time.Second, "203.0.113.5", "POST /login", status, 5, "-", browser))
	}
	for i := range 3 { // somebody who mistyped a password
		b.WriteString(entry(2*time.Minute+time.Duration(i)*time.Second, "192.0.2.10", "POST /login", 401+i%2, 5, "-", browser))
	}
	r := run(t, b.String())
	if len(r.SignIns) != 1 || r.SignIns[0].Status != 302 || r.SignIns[0].Usual != 401 || r.SignIns[0].Tries != 60 {
		t.Errorf("%+v", r.SignIns)
	}
	if len(r.Visitors) != 1 {
		t.Errorf("%+v", r.Visitors)
	}
}

func TestLogsAreReadTogetherInOrder(t *testing.T) {
	old := entry(0, "192.0.2.1", "GET /", 200, 1, "-", browser)
	var z bytes.Buffer
	w := gzip.NewWriter(&z)
	io.WriteString(w, old)
	w.Close()
	r, err := Check(nil, strings.NewReader(entry(time.Hour, "192.0.2.2", "GET /", 200, 1, "-", browser)+"nonsense\n"+strings.Repeat("a", 3*maxLine)), &z)
	if err != nil {
		t.Fatal(err)
	}
	if r.Lines != 4 || r.Unknown != 2 || !r.First.Equal(noon) || !r.Last.Equal(noon.Add(time.Hour)) {
		t.Errorf("%+v", r)
	}
}

func TestProxiesAndSearchEnginesAreNotBlocked(t *testing.T) {
	attack := func(ip, ua string) (s string) {
		for i := range 12 {
			s += entry(time.Duration(i)*time.Second, ip, fmt.Sprintf("GET /?id=%d%%27%%20UNION%%20SELECT%%201", i), 200, 1, "-", ua)
		}
		return s
	}
	r := run(t, attack("104.16.0.1", "sqlmap/1"))
	if !r.Proxied || len(r.Visitors) != 1 || len(r.Block()) != 0 {
		t.Errorf("Cloudflare: %+v", r)
	}
	if r = run(t, attack("10.0.0.1", "sqlmap/1")); !r.Local || len(r.Block()) != 0 {
		t.Errorf("private: %+v", r)
	}
	if r = run(t, attack("203.0.113.5", "Mozilla/5.0 (compatible; Googlebot/2.1)")); len(r.Visitors) != 1 || len(r.Block()) != 0 {
		t.Errorf("search engine: %+v", r)
	}
}
