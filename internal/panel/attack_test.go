package panel

import (
	"encoding/json"
	"fmt"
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

const taker, user = "203.0.113.30", "198.51.100.7"

func recordAttack(p *Panel) {
	at := time.Now().Add(-10 * time.Minute)
	p.Record(detect.Event{Time: at, Client: taker, Level: "low", Score: 40, Signal: detect.SigDecoy, Path: "/.env"})
	p.Record(detect.Event{Time: at.Add(time.Minute), Client: user, Level: "high", Score: 100, Signal: detect.SigCanary, LinkedTo: taker, Path: "/<script>"})
}

func TestAttackIsShownAndBlocked(t *testing.T) {
	p, b, s, c := setup(t)
	recordAttack(p)
	other := "192.0.2.50"
	p.Record(detect.Event{Time: time.Now(), Client: other, Level: "low", Score: 40, Signal: detect.SigDecoy})
	page := s.URL + "/attack?client=" + user
	if body := get(t, c, page); strings.Contains(body, taker) {
		t.Fatal("shown without signing in")
	}
	post(t, c, s.URL+"/attack/block", "client", user, "target", taker)
	if b.Check(netip.MustParseAddr(taker)) != 0 {
		t.Fatal("blocked without signing in")
	}
	_, home := post(t, c, s.URL+"/login", "password", pass)
	if !strings.Contains(home, "Atak z wielu adresów") || !strings.Contains(home, `href="/attack?client=`+taker) {
		t.Fatal(home)
	}
	body := get(t, c, page)
	if strings.Contains(body, other) || strings.Contains(body, "<script") || !strings.Contains(body, "to samo podłożone hasło (dowód)") || strings.Count(body, `name="target"`) != 2 {
		t.Fatal(body)
	}
	if !strings.Contains(get(t, c, s.URL+"/incident?client="+taker), "pokaż cały atak") {
		t.Error("the incident does not lead to the attack")
	}
	// A wrong entry is reported and does not stop the others.
	if code, _ := post(t, c, s.URL+"/attack/block", "client", taker, "target", "x"); code != 400 {
		t.Error(code)
	}
	resp, err := c.PostForm(s.URL+"/attack/block", url.Values{"client": {taker}, "target": {"10.0.0.1", taker, user}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	for a, want := range map[string]bool{taker: true, user: true, other: false, "10.0.0.1": false} {
		if got := b.Check(netip.MustParseAddr(a)) != 0; got != want {
			t.Errorf("%s blocked: %v", a, got)
		}
	}
	if resp.StatusCode != 400 || strings.Contains(get(t, c, page), `name="target"`) {
		t.Error("wrong state after the block", resp.StatusCode)
	}
	if home := get(t, c, s.URL+"/"); strings.Contains(home, ">trwa<") || !strings.Contains(home, "<td>zablokowany</td>") {
		t.Error("a blocked attack is shown as going on")
	}
	if !strings.Contains(get(t, c, s.URL+"/attack?client="+other), "Tego ataku nie ma") {
		t.Error("an ordinary finding is called an attack")
	}
}

func TestNoiseKeepsTheLink(t *testing.T) {
	p, _, _, _ := setup(t)
	recordAttack(p)
	for i := range 3 * maxHistory {
		p.Record(detect.Event{Time: time.Now(), Client: user, Level: "low", Signal: detect.SigRate, Path: fmt.Sprint(i)})
	}
	if a := p.attacks(); len(p.recent[user]) != maxHistory || len(a) != 1 || len(a[0].Members) != 2 {
		t.Errorf("%+v", a)
	}
}

func TestForecastNeedsConsent(t *testing.T) {
	var sent atomic.Value
	var calls atomic.Int32
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var b struct{ Messages []struct{ Content string } }
		json.NewDecoder(r.Body).Decode(&b)
		sent.Store(b.Messages[1].Content)
		json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]any{
			"content": `{"summary":"visitor_A passed it to visitor_B <script>","next":"return_from_new_address","why":"it did so before","prepare":["wait"]}`}}}})
	}))
	defer model.Close()
	u, _ := url.Parse(model.URL)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	b, _ := block.Open(block.Options{For: time.Hour, Max: 10, Log: log})
	p := New(b, pass, "en", ai.New(config.AI{Provider: "openai", Model: "m", BaseURL: u, DailyLimit: 9}, "en", log), func(block.Action) {}, "")
	s := httptest.NewServer(p)
	defer s.Close()
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, Transport: &http.Transport{}}
	recordAttack(p)
	post(t, c, s.URL+"/login", "password", pass)
	page := s.URL + "/attack?client=" + taker
	digest := regexp.MustCompile(`name="digest" value="(\w+)"`)
	old := digest.FindStringSubmatch(get(t, c, page))[1]
	more := detect.Event{Time: time.Now(), Client: user, Level: "high", Score: 100, Signal: detect.SigDecoy}
	p.Record(more)
	if code, _ := post(t, c, s.URL+"/attack/ai", "subject", taker, "digest", old); code != 409 || calls.Load() != 0 {
		t.Fatal("sent text that the owner had not seen", code)
	}
	post(t, c, s.URL+"/attack/ai", "subject", taker, "digest", digest.FindStringSubmatch(get(t, c, page))[1])
	want := taker + " passed it to " + user
	var body string
	for range 100 {
		if body = get(t, c, page); strings.Contains(body, want) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !strings.Contains(body, want) || !strings.Contains(body, "return from new address") || strings.Contains(body, "<script") || strings.Contains(body, "newer findings") {
		t.Fatal(body)
	}
	if text := sent.Load().(string); strings.Contains(text, taker) || strings.Contains(text, user) {
		t.Error("an address was sent")
	}
	p.Record(more)
	if body = get(t, c, page); !strings.Contains(body, want) || !strings.Contains(body, "newer findings") {
		t.Error("an old forecast must stay and be marked")
	}
	if b.Check(netip.MustParseAddr(user)) != 0 {
		t.Error("the AI blocked somebody")
	}
}

func TestStoryOfAnAttack(t *testing.T) {
	p, _, s, c := setup(t)
	recordAttack(p)
	for i := range 3 * maxHistory { // later noise
		p.Record(detect.Event{Time: time.Now(), Client: user, Signal: detect.SigErrors, Path: fmt.Sprint("/", i)})
	}
	other := "192.0.2.50"
	p.Record(detect.Event{Time: time.Now(), Client: other, Level: "low", Signal: detect.SigDecoy, Path: "/.env"})
	picture := s.URL + "/story.png?client="
	if body := get(t, c, picture+taker); strings.Contains(body, "PNG") {
		t.Fatal("shown without signing in")
	}
	post(t, c, s.URL+"/login", "password", pass)
	if body := get(t, c, picture+taker); !strings.HasPrefix(body, "\x89PNG") {
		t.Fatal("no picture")
	}
	if body := get(t, c, s.URL+"/attack?client="+user); !strings.Contains(body, "Użył hasła, które podłożyliśmy") || !strings.Contains(body, "Otworzył /.env") {
		t.Error(body)
	}
	if strings.HasPrefix(get(t, c, picture+other), "\x89PNG") || strings.Contains(get(t, c, s.URL+"/attack?client="+other), "Jak to było") {
		t.Error("a story without proof")
	}
}
