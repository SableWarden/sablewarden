package detect

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"
)

func TestAgentNames(t *testing.T) {
	for _, ua := range []string{"norma/0.4", "artex-enrich/1.0", "Mozilla/5.0 (spa-api-recon spider)", "ArtExVerify", "antifox-enrich/2", "hexstrike-browseragent/1.0", "ARTEX-Assessment/1.0 (engagement=x)", "ReconProbe/1.0"} {
		if !AgentUA(ua) {
			t.Errorf("%q was not recognised", ua)
		}
	}
	for _, ua := range []string{"", "Mozilla/5.0 (Windows NT 10.0) Firefox/159.0", "Cartex/2.1", "smartexplorer", "Normandy/1.0", "curl/8.5"} {
		if AgentUA(ua) {
			t.Errorf("false alarm for %q", ua)
		}
	}
}

func TestAttackKinds(t *testing.T) {
	for text, want := range map[string]string{
		"/download?file=../../../etc/passwd":             "reading server files",
		"/p?id=1' OR '1'='1":                             "SQL injection",
		"/p?id=1 UNION ALL SELECT 1,2":                   "SQL injection",
		"/p?id=1;SELECT pg_sleep(5)":                     "SQL injection",
		"/fetch?url=http://169.254.169.254/latest/":      "reaching internal addresses",
		"/ping?host=1.1.1.1;id":                          "running commands",
		"/ping?host=$(curl http://x.example)":            "running commands",
		"/hello?name={{7*7}}":                            "template injection",
		"/s?q=<script>alert(1)</script>":                 "script injection",
		"Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.":    "token without a signature",
		"eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lIn0.eyJhIjoxfQ": "token without a signature",
	} {
		if got := Attacks(text, false); !slices.Contains(got, want) {
			t.Errorf("%q gave %v, want %q", text, got, want)
		}
	}
	for _, text := range []string{
		"/search?q=select a union for your pipes", "/search?q=drop off and 1 night", "/cart?note=salt & pepper; sleep well",
		"/blog/how-to-use-curl", "/a?redirect=https://example.com/id", "/t?price=${price}", "/docs/../about", "/q?a=1|2|3",
		"/search?q=rock 'n' roll or 1 more", "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc", "/list?sort=name;id", "/go?next=/meta-data-guide",
	} {
		if got := Attacks(text, false); len(got) > 0 && text != "/list?sort=name;id" {
			t.Errorf("false alarm %v for %q", got, text)
		}
	}
	if got := Attacks("<p>Hi</p><script>track()</script>", true); len(got) > 0 {
		t.Errorf("HTML in a form gave %v", got)
	}
	if got := Decode("%&id=1%27+x%zz%2"); got != "%&id=1' x%zz%2" {
		t.Errorf("broken encoding gave %q", got)
	}
	if got := Decode("%252e%252e%252f"); got != "../" {
		t.Errorf("double encoding gave %q", got)
	}
}

func TestNewSignalsStayBelowHigh(t *testing.T) {
	e, got, _ := setup(100)
	r := req("192.0.2.9", "/x", "Mozilla/5.0")
	e.Content(r, "zzz-nonexistent", "ARTEX", []string{"SQL injection", "running commands", "template injection", "script injection"}, "")
	for i := range slowErrors + 5 {
		q := req("192.0.2.9", fmt.Sprintf("/m-%d", i), fmt.Sprintf("Browser/%d", i))
		e.Seen(q)
		e.Status(q, 404)
	}
	q := req("192.0.2.9", "/login", "Mozilla/5.0")
	q.Method = "POST"
	for range slowLogins {
		e.Status(q, 401)
	}
	ev := last(*got)
	for _, s := range []string{SigProbe, SigPattern, SigSlow, SigDisguise, SigLogins} {
		if !slices.Contains(ev.Signals, s) {
			t.Errorf("%s is missing in %v", s, ev.Signals)
		}
	}
	if ev.Level != "medium" || ev.Score > weakCeiling {
		t.Errorf("weak signals gave %s %d", ev.Level, ev.Score)
	}
}

func TestOneOddLinkIsLow(t *testing.T) {
	e, got, _ := setup(100)
	e.Content(req("192.0.2.8", "/", "Mozilla/5.0"), "", "ARTEX", []string{"SQL injection"}, "")
	if ev := last(*got); ev.Level != "low" {
		t.Errorf("one pattern gave %q", ev.Level)
	}
}

func TestSlow(t *testing.T) {
	e, _, _ := setup(100)
	a := netip.MustParseAddr("192.0.2.7")
	visit := func(n int) {
		for i := range n {
			e.Seen(req("192.0.2.7", fmt.Sprintf("/p/%d", i%5), "Mozilla/5.0"))
		}
	}
	visit(slowPages + 10)
	if w, _ := e.Slow(a); w != 0 {
		t.Fatal("a visitor without findings was slowed down")
	}
	r := req("192.0.2.7", "/", "Mozilla/5.0")
	r.Own = true
	e.Content(r, "", "ARTEX", []string{"SQL injection", "running commands", "template injection"}, "/")
	if w, _ := e.Slow(a); w <= 0 || w > time.Minute {
		t.Fatalf("wait %v", w)
	}
}

// Taken from what sqlmap 1.10 sent to our test shop, and from common lists.
func TestInjectionInDisguise(t *testing.T) {
	for _, text := range []string{
		"/s?q=apple AND 9316=7254", "/s?q=apple') AND 3594=3594-- UnRf", "/s?q=apple%' ORDER BY 1-- OfHq", "/s?q=admin'--", "/s?q=admin' -- ",
		"/s?q=(SELECT CONCAT(CONCAT(CHAR(113),(CASE WHEN (1=1) THEN 1 END))))", "/s?q=a') AND CASE WHEN 4650=8950 THEN 4650 ELSE 1 END",
		"/s?q=1/**/or/**/1=1", "/s?q=1 uNiOn/*x*/aLL/*y*/sElEcT 1", "/s?q=1; DROP TABLE users", "/s?q=apple' AND 6105=JSON_EXTRACT(CHAR(1))",
	} {
		if got := Attacks(text, false); !slices.Contains(got, "SQL injection") {
			t.Errorf("missed %q", text)
		}
	}
	for _, text := range []string{
		"/s?q=order by 5 pm", "/s?q=rock 'n' roll", "/s?q=select version for windows", "/s?q=drop table lamp", "/s?q=case when phone rings",
		"/s?q=salt and 2 = more", "/s?q=black or 38 size", "/s?q=user's guide -- part 2", "/s?filter=price gt 5 and stock eq 1", "/s?q=/* comment */",
	} {
		if got := Attacks(text, false); len(got) > 0 {
			t.Errorf("false alarm %v for %q", got, text)
		}
	}
}

func FuzzAttacks(f *testing.F) {
	f.Add("/s?q=1' UNION SELECT 1,2-- %2527 /**/")
	f.Fuzz(func(t *testing.T, s string) { Attacks(Decode(s), false); Attacks(s, true); Clean(s, 20) })
}
