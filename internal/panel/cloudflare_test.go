package panel

import (
	"io"
	"log/slog"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/SableWarden/sablewarden/internal/block"
	"github.com/SableWarden/sablewarden/internal/cloudflare"
)

func TestCloudflare(t *testing.T) {
	p, _, s, c := setup(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	page := func() string {
		resp, err := c.Get(s.URL + "/cloudflare")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	f := &cloudflare.Fake{Token: "secret-token", Name: "example.com", Level: "medium", Sets: map[string][]cloudflare.Rule{}}
	api := httptest.NewServer(f)
	defer api.Close()
	var done []string
	p.audit = func(a block.Action) { done = append(done, a.Action+a.Reason) }
	client := cloudflare.New(cloudflare.Options{Token: "secret-token", Host: "example.com", Rate: 30, Base: api.URL, File: filepath.Join(t.TempDir(), "x")})
	p.Cloudflare(client, nil, log)
	for _, path := range []string{"add", "remove", "attack-on", "attack-off"} {
		post(t, c, s.URL+"/cloudflare/"+path)
	}
	if strings.Contains(page(), "example.com") || f.Writes != 0 || len(done) != 0 {
		t.Fatal("works without signing in")
	}
	post(t, c, s.URL+"/login", "password", pass)

	body := page()
	m := regexp.MustCompile(`name="digest" value="(\w+)"`).FindStringSubmatch(body)
	if m == nil || !strings.Contains(body, "Dodaj w Cloudflare") || !strings.Contains(body, "trusted_proxies") || !strings.Contains(body, "union select") {
		t.Fatal(body)
	}
	if code, body := post(t, c, s.URL+"/cloudflare/add", "digest", "old"); code != 502 || !strings.Contains(body, "zmieniły się") || f.Writes != 0 {
		t.Error(code, body)
	}
	post(t, c, s.URL+"/cloudflare/add", "digest", m[1])
	if body = page(); strings.Count(body, `class="state active"`) != 3 || strings.Contains(body, "Dodaj w Cloudflare") || strings.Contains(body, "secret-token") {
		t.Error(body)
	}
	post(t, c, s.URL+"/cloudflare/attack-on")
	if body = page(); f.Level != "under_attack" || !strings.Contains(body, "attack-off") {
		t.Error(f.Level)
	}
	post(t, c, s.URL+"/cloudflare/attack-off")
	post(t, c, s.URL+"/cloudflare/remove")
	if got := strings.Join(done, " "); f.Level != "medium" || got != "cloudflare_add cloudflare_attack_on cloudflare_attack_off cloudflare_remove" {
		t.Error(f.Level, got)
	}
	f.Token = "revoked"
	if body = page(); !strings.Contains(body, "odrzucił token") {
		t.Error(body)
	}
	p.Cloudflare(nil, cloudflare.Ranges(), log)
	if body = page(); !strings.Contains(body, "dash.cloudflare.com") || strings.Contains(body, "ZgotmplZ") {
		t.Error(body)
	}
}
