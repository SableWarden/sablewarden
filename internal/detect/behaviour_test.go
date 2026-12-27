package detect

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

func TestToolsAreNamed(t *testing.T) {
	none := func(string) string { return "" }
	for ua, want := range map[string]string{
		"Mozilla/5.0 (Compatible Exploit)": "HexStrike", "xalgorix-origin-calibration/1": "Xalgorix", "Mozilla/5.0 (compatible; Decepticon/1.0)": "Decepticon",
		"norma/0.4": "ARTEX", "ptai-api-discovery/1.6.2 (x)": "pentest-ai", "RAPTOR Security Scanner (Authorized Testing)": "RAPTOR",
		"": "", chromeUA: "", "Velociraptor/0.7": "", "Claude-User (claude-code/2.1.98; +https://support.anthropic.com/)": "", "opencode/1.0": "",
	} {
		if got := AgentTool(ua); got != want {
			t.Errorf("%q gave %q, want %q", ua, got, want)
		}
	}
	if mark, tool := Probe("/numasec_404_check_ab12", none); mark == "" || tool != "numasec" {
		t.Errorf("got %q %q", mark, tool)
	}
	if _, tool := Probe("/", func(h string) string { return map[string]string{"X-Implant-Token": "1"}[h] }); tool != "CyberStrikeAI" {
		t.Errorf("header gave %q", tool)
	}
	if mark, _ := Probe("/products/nonexistent", none); mark != "" {
		t.Errorf("false alarm %q", mark)
	}
}

const chromeUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"

func TestClaimToBeABrowser(t *testing.T) {
	for ua, want := range map[string]bool{
		chromeUA: true,
		"Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 Firefox/146.0":                                                                       true,
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Safari/605.1.15":                        true,
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.6 Safari/605.1.15":                        false,
		"Mozilla/5.0 (Windows NT 6.1; rv:60.0) Gecko/20100101 Firefox/60.0":                                                                            false,
		"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)":                                                                     false,
		"Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Mobile Safari/537.36 (Googlebot/2.1; x)": false,
		"curl/8.5.0": false, "": false,
	} {
		if got := SaysModernBrowser(ua); got != want {
			t.Errorf("%q gave %v", ua, got)
		}
	}
}

func TestReadingTheAPIDescription(t *testing.T) {
	for name, c := range map[string]struct {
		paths []string
		want  bool
	}{
		"agent":         {[]string{"/robots.txt", "/swagger.json", "/graphql"}, true},
		"search engine": {[]string{"/robots.txt", "/sitemap.xml", "/.well-known/openid-configuration"}, false},
		"browser":       {[]string{"/logo.png", "/openapi.json", "/swagger.json", "/graphql"}, false},
		"same file":     {[]string{"/graphql", "/graphql", "/graphql", "/graphql"}, false},
	} {
		e, got, _ := setup(100)
		for _, p := range c.paths {
			e.Seen(req("192.0.2.9", p, "x"))
		}
		if len(*got) > 0 != c.want {
			t.Errorf("%s: %v", name, *got)
		}
	}
}

func TestPausesCountOnlyBesideAnotherFinding(t *testing.T) {
	for _, flagged := range []bool{false, true} {
		e, got, _ := setup(100)
		now := time.Now()
		e.UseClock(func() time.Time { return now })
		if flagged {
			e.Decoy(req("192.0.2.9", "/.env", "x"), "/.env")
		}
		for i := range 20 {
			now = now.Add(5 * time.Second)
			e.Seen(req("192.0.2.9", fmt.Sprintf("/p/%d", i), "x"))
		}
		found := slices.ContainsFunc(*got, func(ev Event) bool { return ev.Signal == SigThinking })
		if found != flagged {
			t.Errorf("flagged %v gave %v", flagged, *got)
		}
	}
}

func TestPasswordGuessingIsMedium(t *testing.T) {
	for path, want := range map[string]string{"/user/sign-in": "medium", "/api/events": "low"} {
		e, got, _ := setup(100)
		r := req("192.0.2.9", path, "x")
		r.Method = "POST"
		for range guessLogins {
			e.Status(r, 401)
		}
		if ev := last(*got); ev.Level != want || len(ev.Signals) != 1 {
			t.Errorf("%s gave %s %v", path, ev.Level, ev.Signals)
		}
	}
}
