package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SableWarden/sablewarden/internal/config"
	"github.com/SableWarden/sablewarden/internal/detect"
)

func ev(client, level string) detect.Event {
	return detect.Event{Client: client, Level: level, Score: 90, Signals: []string{detect.SigCanary}, Method: "GET", Path: "/@everyone`x`"}
}

func TestDelivery(t *testing.T) {
	var mu sync.Mutex
	var got []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]any
		json.NewDecoder(r.Body).Decode(&m)
		mu.Lock()
		got = append(got, m)
		mu.Unlock()
	}))
	defer srv.Close()
	n := New(config.Alerts{MinLevel: "high", Language: "pl", DiscordWebhook: srv.URL}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	n.Notify(ev("192.0.2.1", "medium"))
	n.Notify(ev("192.0.2.1", "high"))
	n.Notify(ev("192.0.2.1", "high"))
	n.Close(context.Background())
	if len(got) != 1 {
		t.Fatalf("%d messages", len(got))
	}
	if fmt.Sprint(got[0]["allowed_mentions"]) != "map[parse:[]]" {
		t.Error("an attacker could ping the whole server")
	}
	if s := got[0]["content"].(string); !strings.Contains(s, "wysoki poziom ryzyka") || !strings.Contains(s, "`GET /@everyone'x'`") {
		t.Error(s)
	}
}

func TestHourlyLimit(t *testing.T) {
	n := &Notifier{sent: map[string]time.Time{}, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	now, sent := time.Now(), 0
	for i := range 100 {
		if n.allow(ev(fmt.Sprint(i), "high"), now) {
			sent++
		}
	}
	if sent != hourlyLimit {
		t.Fatal(sent)
	}
	if !n.allow(ev("99", "high"), now.Add(time.Hour)) {
		t.Fatal("still muted after an hour")
	}
}

func TestErrorsDoNotLeakTheSecretURL(t *testing.T) {
	var out bytes.Buffer
	n := New(config.Alerts{MinLevel: "high", Webhook: "http://127.0.0.1:1/SECRET"}, slog.New(slog.NewTextHandler(&out, nil)))
	n.http.Transport = &http.Transport{}
	n.pauses = nil
	n.Notify(ev("192.0.2.1", "high"))
	n.Close(context.Background())
	if out.Len() == 0 || strings.Contains(out.String(), "SECRET") {
		t.Fatal(out.String())
	}
}

func TestOwnerIsToldThatAlertsStop(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = append(got, string(b))
	}))
	defer srv.Close()
	n := New(config.Alerts{MinLevel: "high", Language: "en", DiscordWebhook: srv.URL}, slog.New(slog.DiscardHandler))
	for i := range hourlyLimit + 10 {
		n.Notify(ev(fmt.Sprintf("192.0.2.%d", i), "high"))
	}
	n.Close(context.Background())
	if len(got) != hourlyLimit+1 || !strings.Contains(got[len(got)-1], "hide an attack") {
		t.Fatal(len(got), got[len(got)-1])
	}
}

// The service of the owner can be away for a moment, and then the alert must not be lost.
func TestAlertsAreTriedAgain(t *testing.T) {
	for name, c := range map[string]struct {
		answers []int // to the first requests, then 200
		events  int
		want    int // requests
	}{
		"away for a moment":        {[]int{503, 429}, 1, 3},
		"wrong address":            {[]int{404}, 1, 1},
		"away for longer":          {[]int{500, 500, 500}, 2, 4},
		"away, and the same again": {[]int{500}, 3, 2},
	} {
		var asked atomic.Int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if i := int(asked.Add(1)) - 1; i < len(c.answers) {
				w.WriteHeader(c.answers[i])
			}
		}))
		n := New(config.Alerts{MinLevel: "high", Language: "en", Webhook: srv.URL}, slog.New(slog.DiscardHandler))
		n.pauses = []time.Duration{time.Millisecond, time.Millisecond}
		for range c.events {
			n.Notify(ev("192.0.2.1", "high"))
		}
		n.Close(context.Background())
		srv.Close()
		if got := int(asked.Load()); got != c.want {
			t.Errorf("%s: %d requests, not %d", name, got, c.want)
		}
	}
}
