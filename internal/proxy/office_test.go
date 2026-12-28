package proxy

import (
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/SableWarden/sablewarden/internal/config"
	"github.com/SableWarden/sablewarden/internal/decoy"
	"github.com/SableWarden/sablewarden/internal/detect"
)

func TestABlockedThiefStaysInTheOffice(t *testing.T) {
	r := newRig(t, func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("real")) }, func(c *config.Config) {
		c.Office, c.Blocking.Enabled, c.TrustedProxies = true, true, []string{"127.0.0.1"}
	})
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, Transport: client.Transport}
	do := func(method, path, body string) (int, string) {
		req, _ := http.NewRequest(method, r.front.URL+path, strings.NewReader(body))
		req.Header.Set("X-Forwarded-For", "203.0.113.9")
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b := make([]byte, 4096)
		n, _ := resp.Body.Read(b)
		return resp.StatusCode, string(b[:n])
	}
	if code, body := do("GET", "/", ""); code != 200 || body != "real" {
		t.Fatalf("%d %q", code, body)
	}
	p := decoy.OldPanelPath
	password := r.minter.Token("admin_password", netip.MustParseAddr("203.0.113.9"))
	code, body := do("POST", p+"/login", url.Values{"username": {"admin"}, "password": {password}}.Encode())
	if code != 200 || !strings.Contains(body, "Overview") {
		t.Fatalf("not let in: %d %q", code, body)
	}
	if code, _ := do("GET", "/", ""); code != 403 {
		t.Errorf("the site is still open: %d", code)
	}
	if code, _ := do("GET", p+"/customers?page=2", ""); code != 200 {
		t.Errorf("the office is closed: %d", code)
	}
	found := false
	r.mu.Lock()
	for _, e := range r.events {
		found = found || e.Signal == detect.SigOffice && e.Level == "high"
	}
	r.mu.Unlock()
	if !found {
		t.Error("nobody was told")
	}
}
