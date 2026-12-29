package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAI(t *testing.T) {
	key := filepath.Join(t.TempDir(), "key")
	os.WriteFile(key, []byte("abc\n"), 0o600)
	for name, c := range map[string]struct {
		ai AI
		ok bool
	}{
		"off":                   {AI{}, true},
		"anthropic":             {AI{Provider: "anthropic", KeyFile: key}, true},
		"anthropic without key": {AI{Provider: "anthropic"}, false},
		"local without key":     {AI{Provider: "openai", Model: "m", URL: "http://127.0.0.1:11434/v1"}, true},
		"docker service":        {AI{Provider: "openai", Model: "m", URL: "http://ollama:11434/v1"}, true},
		"remote without https":  {AI{Provider: "openai", Model: "m", URL: "http://api.example.com/v1", Key: "k"}, false},
		"password in the url":   {AI{Provider: "openai", Model: "m", URL: "https://u:p@example.com/v1"}, false},
		"no model":              {AI{Provider: "openai", URL: "https://example.com/v1"}, false},
		"unknown":               {AI{Provider: "magic"}, false},
	} {
		cfg := Default()
		cfg.Upstream = "http://127.0.0.1:1"
		c.ai.DailyLimit = 5
		cfg.AI = c.ai
		if err := cfg.Validate(); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
		if name == "anthropic" && (cfg.AI.Key != "abc" || cfg.AI.Model == "") {
			t.Errorf("%+v", cfg.AI)
		}
	}
}

func TestExampleFileIsValid(t *testing.T) {
	c, err := Load("../../config.example.json")
	if err == nil {
		err = c.Validate()
	}
	if err != nil {
		t.Fatal(err)
	}
}

func TestSite(t *testing.T) {
	for in, want := range map[string]string{
		"": "", "https://Example.com/": "https://example.com", "https://example.com:443": "https://example.com", "http://127.0.0.1:8080": "http://127.0.0.1:8080",
		"example.com": "error", "ftp://example.com": "error", "https://example.com/shop": "error", "https://a:b@example.com": "error", "https://example.com?x=1": "error",
	} {
		c := Default()
		c.Upstream, c.Site = "http://127.0.0.1:1", in
		got := ""
		if err := c.Validate(); err != nil {
			got = "error"
		} else if c.SiteURL != nil {
			got = c.SiteURL.String()
		}
		if got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

func TestCloudflare(t *testing.T) {
	c := Default()
	c.Upstream, c.TrustedProxies = "http://127.0.0.1:3000", []string{"127.0.0.1", " Cloudflare "}
	if err := c.Validate(); err != nil || len(c.Trusted) < 20 {
		t.Fatal(err, c.Trusted)
	}
	c.Ignore = nil
	c.Cloudflare.Token = "word"
	if c.Validate() == nil {
		t.Error("a token without a site was accepted")
	}
	c.Site = "https://example.com"
	if err := c.Validate(); err != nil {
		t.Error(err)
	}
	c.Cloudflare.Zone = "../accounts"
	if c.Validate() == nil {
		t.Error("a wrong zone was accepted")
	}
	c.Cloudflare.Zone, c.Cloudflare.Token = "", "two words"
	if c.Validate() == nil {
		t.Error("a broken token was accepted")
	}
}

func TestTrap(t *testing.T) {
	t.Setenv("SABLEWARDEN_TRAP", "true")
	for _, beside := range []bool{false, true} {
		c, err := Load("")
		if err != nil {
			t.Fatal(err)
		}
		c.Beside = beside
		if !beside {
			c.Upstream = "http://127.0.0.1:3000"
		}
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		if !c.Blocking.Enabled || !c.Office || c.Gaps == beside {
			t.Errorf("beside %v: blocking %v, office %v, gaps %v", beside, c.Blocking.Enabled, c.Office, c.Gaps)
		}
	}
}
