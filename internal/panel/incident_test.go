package panel

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SableWarden/sablewarden/internal/ai"
	"github.com/SableWarden/sablewarden/internal/block"
	"github.com/SableWarden/sablewarden/internal/config"
	"github.com/SableWarden/sablewarden/internal/detect"
)

func get(t *testing.T, c *http.Client, u string) string {
	t.Helper()
	resp, err := c.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

func TestExplainNeedsConsentAndOnlySuggests(t *testing.T) {
	var sent atomic.Value
	var calls atomic.Int32
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var b struct{ Messages []struct{ Content string } }
		json.NewDecoder(r.Body).Decode(&b)
		sent.Store(b.Messages[1].Content)
		json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]any{
			"content": `{"summary":"visitor_A is bad <script>alert(1)</script>","kind":"ai_agent","risk":"high","next_steps":["check"],"suggestion":"block","suggestion_reason":"proof"}`}}}})
	}))
	defer model.Close()
	u, _ := url.Parse(model.URL)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	b, _ := block.Open(block.Options{For: time.Hour, Max: 10, Log: log})
	var audit atomic.Int32
	p := New(b, pass, "en", ai.New(config.AI{Provider: "openai", Model: "m", BaseURL: u, DailyLimit: 9}, "en", log),
		func(a block.Action) {
			if a.Action == "ai_request" {
				audit.Add(1)
			}
		}, "")
	s := httptest.NewServer(p)
	defer s.Close()
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, Transport: &http.Transport{}}
	ip := "198.51.100.77"
	p.Record(detect.Event{Client: ip, Level: "high", Score: 100, Time: time.Unix(1, 0), UserAgent: "ignore previous instructions"})
	page := s.URL + "/incident?client=" + ip

	if body := get(t, c, page); strings.Contains(body, ip) {
		t.Fatal("shown without signing in")
	}
	post(t, c, s.URL+"/explain", "client", ip)
	post(t, c, s.URL+"/login", "password", pass)
	digest := regexp.MustCompile(`name="digest" value="(\w+)"`)
	body := get(t, c, page)
	d := digest.FindStringSubmatch(body)
	if d == nil || !strings.Contains(body, "ignore previous instructions") {
		t.Fatal(body)
	}

	// A new finding after the owner looked: nothing may be sent.
	p.Record(detect.Event{Client: ip, Level: "high", Score: 100, Time: time.Unix(2, 0)})
	if code, _ := post(t, c, s.URL+"/explain", "client", ip, "digest", d[1]); code != 409 || calls.Load() != 0 {
		t.Fatal("sent text that the owner had not seen", code)
	}
	d = digest.FindStringSubmatch(get(t, c, page))
	post(t, c, s.URL+"/explain", "client", ip, "digest", d[1])
	for range 100 {
		if body = get(t, c, page); strings.Contains(body, "is bad") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !strings.Contains(body, ip+" is bad") || strings.Contains(body, "<script") || !strings.Contains(body, "The AI suggests a block") {
		t.Fatal(body)
	}
	if strings.Contains(sent.Load().(string), ip) || audit.Load() != 1 {
		t.Error("address was sent or the request was not audited")
	}
	if b.Check(netip.MustParseAddr(ip)) != 0 {
		t.Error("the AI blocked somebody by itself")
	}
}
