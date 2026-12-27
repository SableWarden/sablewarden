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
