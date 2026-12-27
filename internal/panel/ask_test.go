package panel

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SableWarden/sablewarden/internal/ai"
	"github.com/SableWarden/sablewarden/internal/block"
	"github.com/SableWarden/sablewarden/internal/config"
	"github.com/SableWarden/sablewarden/internal/detect"
	"github.com/SableWarden/sablewarden/internal/eventlog"
)

// withModel starts a panel whose model always gives the same answer.
func withModel(t *testing.T, answer string) (p *Panel, b *block.List, base string, c *http.Client, calls *atomic.Int32, sent *atomic.Value, dir string) {
	calls, sent, dir = new(atomic.Int32), new(atomic.Value), t.TempDir()
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var q struct{ Messages []struct{ Content string } }
		json.NewDecoder(r.Body).Decode(&q)
		sent.Store(q.Messages[1].Content)
		json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]any{"content": answer}}}})
	}))
	t.Cleanup(model.Close)
	u, _ := url.Parse(model.URL)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	b, _ = block.Open(block.Options{Auto: true, For: time.Hour, Max: 10, Log: log})
	p = New(b, pass, "en", ai.New(config.AI{Provider: "openai", Model: "m", BaseURL: u, DailyLimit: 9}, "en", log), func(block.Action) {}, dir)
	s := httptest.NewServer(p)
	t.Cleanup(s.Close)
	jar, _ := cookiejar.New(nil)
	return p, b, s.URL, &http.Client{Jar: jar, Transport: &http.Transport{}}, calls, sent, dir
}

func waitFor(t *testing.T, c *http.Client, u, want string) string {
	t.Helper()
	body := ""
	for range 200 {
		if body = get(t, c, u); strings.Contains(body, want) {
			return body
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%q did not appear:\n%s", want, body)
	return ""
}

var digest = regexp.MustCompile(`name="digest" value="(\w+)"`)

func TestAskShowsTheTextBeforeSendingIt(t *testing.T) {
	_, _, base, c, calls, sent, dir := withModel(t, `{"answer":"visitor_A did it.\n<script>x</script>","enough_data":false}`)
	for _, f := range []string{"events.jsonl", "audit.jsonl"} {
		l, err := eventlog.Open(filepath.Join(dir, f), 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		if f == "events.jsonl" {
			l.Write(detect.Event{Client: "198.51.100.77", Level: "high", Score: 100, Time: time.Now(), Signal: detect.SigCanary})
		}
		l.Close()
	}
	if _, body := post(t, c, base+"/ask/preview", "question", "who?"); strings.Contains(body, "who?") {
		t.Fatal("works without signing in")
	}
	post(t, c, base+"/login", "password", pass)
	if code, _ := post(t, c, base+"/ask/preview", "question", strings.Repeat("ż", 501)); code != 400 {
		t.Error("accepted a long question", code)
	}
	_, body := post(t, c, base+"/ask/preview", "question", "Who is 198.51.100.77?", "days", "1")
	d := digest.FindStringSubmatch(body)
	if d == nil || calls.Load() != 0 {
		t.Fatal("no preview or already sent", body)
	}
	// A newer preview replaces the first one, which can then no longer be sent.
	_, body = post(t, c, base+"/ask/preview", "question", "And who is 198.51.100.77 now?", "days", "1")
	if code, _ := post(t, c, base+"/ask", "digest", d[1]); code != 409 || calls.Load() != 0 {
		t.Fatal("sent a replaced text", code)
	}
	d = digest.FindStringSubmatch(body)
	post(t, c, base+"/ask", "digest", d[1])
	body = waitFor(t, c, base+"/ask", "198.51.100.77 did it.")
	if strings.Contains(body, "<script") || !strings.Contains(body, "do not hold enough data") {
		t.Error(body)
	}
	if s := sent.Load().(string); strings.Contains(s, "198.51") || !strings.Contains(s, "And who is visitor_A now?") {
		t.Error(s)
	}
	if code, _ := post(t, c, base+"/ask", "digest", d[1]); code != 409 || calls.Load() != 1 {
		t.Error("the same text was sent twice", code)
	}
}

func TestSuggestedExceptionNeedsAPersonAndNoStrongEvidence(t *testing.T) {
	p, b, base, c, _, _, _ := withModel(t, `{"summary":"harmless","kind":"innocent_visitor","risk":"low","next_steps":[],"suggestion":"except","suggestion_reason":"monitoring"}`)
	post(t, c, base+"/login", "password", pass)
	now := time.Now()
	p.Record(detect.Event{Client: "198.51.100.1", Level: "low", Time: now, Signal: detect.SigErrors})
	p.Record(detect.Event{Client: "198.51.100.2", Level: "high", Time: now, Signal: detect.SigCanary, LinkedTo: "198.51.100.3"})
	// This one received the credential that the attacker used.
	p.Record(detect.Event{Client: "198.51.100.3", Level: "low", Time: now, Signal: detect.SigDecoy})
	const button = "Do not block for 24 hours"
	for ip, offered := range map[string]bool{"198.51.100.1": true, "198.51.100.2": false, "198.51.100.3": false} {
		page := base + "/incident?client=" + ip
		post(t, c, base+"/explain", "client", ip, "digest", digest.FindStringSubmatch(get(t, c, page))[1])
		if body := waitFor(t, c, page, "harmless"); strings.Contains(body, button) != offered {
			t.Errorf("%s: offered %v", ip, !offered)
		}
	}
	if _, x := b.Snapshot(); len(x) != 0 {
		t.Fatal("the AI made an exception by itself")
	}
	if code, _ := post(t, c, base+"/except", "target", "198.51.100.1", "duration", "soon"); code != 400 {
		t.Error("a wrong duration became a lasting exception", code)
	}
	post(t, c, base+"/except", "target", "198.51.100.1", "duration", "24h")
	if _, x := b.Snapshot(); len(x) != 1 || x[0].Until.IsZero() {
		t.Error(x)
	}
}
