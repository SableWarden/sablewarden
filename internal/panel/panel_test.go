package panel

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SableWarden/sablewarden/internal/block"
	"github.com/SableWarden/sablewarden/internal/detect"
)

const pass = "correct-horse-battery"

func setup(t *testing.T) (*Panel, *block.List, *httptest.Server, *http.Client) {
	b, err := block.Open(block.Options{Auto: true, For: time.Hour, Max: 10, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	p := New(b, pass, "pl", nil, nil, "")
	s := httptest.NewServer(p)
	t.Cleanup(s.Close)
	jar, _ := cookiejar.New(nil)
	return p, b, s, &http.Client{Jar: jar, Transport: &http.Transport{}}
}

func post(t *testing.T, c *http.Client, u string, kv ...string) (int, string) {
	t.Helper()
	f := url.Values{}
	for i := 0; i < len(kv); i += 2 {
		f.Set(kv[i], kv[i+1])
	}
	resp, err := c.PostForm(u, f)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestNothingWorksWithoutSignIn(t *testing.T) {
	p, b, s, c := setup(t)
	p.Record(detect.Event{Client: "198.51.100.77", Level: "high"})
	b.Add(netip.MustParseAddr("198.51.100.1"), time.Hour)
	for _, path := range []string{"/block", "/undo", "/undo-all", "/except", "/unexcept"} {
		_, body := post(t, c, s.URL+path, "target", "198.51.100.1", "duration", "1h")
		if strings.Contains(body, "198.51.100") {
			t.Errorf("%s shows data", path)
		}
	}
	if bl, ex := b.Snapshot(); len(bl) != 1 || len(ex) != 0 {
		t.Error("state changed", bl, ex)
	}
	if code, _ := post(t, c, s.URL+"/login", "password", "wrong"); code != 401 {
		t.Error(code)
	}
}

func TestActions(t *testing.T) {
	p, b, s, c := setup(t)
	p.Record(detect.Event{Client: "198.51.100.77", Level: "high", Path: "/<script>alert(1)</script>", Signals: []string{detect.SigCanary}})
	code, body := post(t, c, s.URL+"/login", "password", pass)
	if code != 200 || !strings.Contains(body, "198.51.100.77") || !strings.Contains(body, "użycie podłożonych danych") {
		t.Fatal(code, body)
	}
	if strings.Contains(body, "<script") {
		t.Error("visitor text is not escaped")
	}
	a := netip.MustParseAddr("198.51.100.77")
	post(t, c, s.URL+"/block", "target", a.String(), "duration", "1h")
	if b.Check(a) == 0 {
		t.Error("not blocked")
	}
	post(t, c, s.URL+"/undo", "target", a.String())
	if b.Check(a) != 0 {
		t.Error("not undone")
	}
	if code, _ := post(t, c, s.URL+"/block", "target", "127.0.0.1", "duration", "1h"); code != 400 {
		t.Error("loopback accepted", code)
	}
	if code, _ := post(t, c, s.URL+"/except", "target", "nonsense"); code != 400 {
		t.Error(code)
	}

	req, _ := http.NewRequest("POST", s.URL+"/undo-all", nil)
	req.Header.Set("Origin", "https://evil.example")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Error("another site could use the panel", resp.StatusCode)
	}
	post(t, c, s.URL+"/logout")
	if _, body := post(t, c, s.URL+"/undo-all"); strings.Contains(body, "198.51.100.77") {
		t.Error("still signed in")
	}
}

func TestRecentIsBounded(t *testing.T) {
	p, _, _, _ := setup(t)
	for i := range 1000 {
		p.Record(detect.Event{Client: time.Duration(i).String(), Time: time.Unix(int64(i), 0)})
	}
	if len(p.recent) != maxRecent {
		t.Fatal(len(p.recent))
	}
}

func TestReportNeedsSignIn(t *testing.T) {
	p, _, s, c := setup(t)
	p.dir = t.TempDir()
	line := `{"time":"2026-12-01T09:00:00Z","client":"198.51.100.77","level":"high","score":100,"signal":"planted_credential_used"}` + "\n"
	if err := os.WriteFile(filepath.Join(p.dir, "events.jsonl"), []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	get := func(client string) (int, string, string) {
		resp, err := c.Get(s.URL + "/report?client=" + client)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b), resp.Header.Get("Content-Disposition")
	}
	if _, body, _ := get("198.51.100.77"); strings.Contains(body, "198.51.100.77") {
		t.Error("the report is open to everyone")
	}
	post(t, c, s.URL+"/login", "password", pass)
	if code, body, name := get("198.51.100.77"); code != 200 || !strings.Contains(body, "# Raport o incydencie") || !strings.HasPrefix(name, "attachment") {
		t.Error(code, name, body)
	}
	if code, _, _ := get("192.0.2.5"); code != 404 {
		t.Error(code)
	}
}

func TestGuessingThePasswordIsSlow(t *testing.T) {
	p, _, s, owner := setup(t)
	post(t, owner, s.URL+"/login", "password", pass)
	c := &http.Client{Transport: owner.Transport}
	for i := range maxWrong {
		if code, _ := post(t, c, s.URL+"/login", "password", "wrong"); code != 401 {
			t.Fatal(i, code)
		}
	}
	if code, body := post(t, c, s.URL+"/login", "password", pass); code != 429 || !strings.Contains(body, "Poczekaj") {
		t.Error("guessing goes on", code)
	}
	if resp, err := owner.Get(s.URL + "/"); err != nil || resp.StatusCode != 200 {
		t.Error("the owner was signed out", err)
	}
	p.mu.Lock()
	for i := range p.wrong {
		p.wrong[i] = p.wrong[i].Add(-time.Minute)
	}
	p.mu.Unlock()
	if code, _ := post(t, owner, s.URL+"/login", "password", pass); code != 200 {
		t.Error("still closed after a minute", code)
	}
}

func TestTheCookieIsSecureBehindHTTPS(t *testing.T) {
	p, _, _, _ := setup(t)
	for proto, want := range map[string]bool{"https": true, "HTTPS": true, "http": false, "": false} {
		r := httptest.NewRequest("POST", "/login", strings.NewReader("password="+pass))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("X-Forwarded-Proto", proto)
		w := httptest.NewRecorder()
		p.ServeHTTP(w, r)
		if c := w.Result().Cookies(); len(c) != 1 || c[0].Secure != want {
			t.Errorf("%q: %v", proto, c)
		}
	}
}
