package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/SableWarden/sablewarden/internal/config"
	"github.com/SableWarden/sablewarden/internal/detect"
)

const good = `{"summary":"ok","kind":"scanner","risk":"low","next_steps":["a"],"suggestion":"none","suggestion_reason":""}`

func service(t *testing.T, provider string, h http.HandlerFunc) (*Assistant, *bytes.Buffer) {
	t.Helper()
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	u, _ := url.Parse(s.URL + "/v1")
	if provider == "anthropic" {
		u, _ = url.Parse(s.URL)
	}
	var log bytes.Buffer
	a := New(config.AI{Provider: provider, Model: "claude-opus-5-6", BaseURL: u, Key: "SECRETKEY", DailyLimit: 5}, "pl", slog.New(slog.NewTextHandler(&log, nil)))
	return a, &log
}

func reply(w http.ResponseWriter, v any) { json.NewEncoder(w).Encode(v) }

func TestAnthropic(t *testing.T) {
	stop := "end_turn"
	a, _ := service(t, "anthropic", func(w http.ResponseWriter, r *http.Request) {
		var b map[string]any
		json.NewDecoder(r.Body).Decode(&b)
		if r.URL.Path != "/v1/messages" || r.Header.Get("X-Api-Key") != "SECRETKEY" || r.Header.Get("Anthropic-Version") == "" {
			t.Errorf("%s %v", r.URL.Path, r.Header)
		}
		if b["output_config"].(map[string]any)["format"] == nil || !strings.Contains(b["system"].(string), "Polish") || b["fallbacks"] != nil {
			t.Errorf("%v", b)
		}
		reply(w, map[string]any{"stop_reason": stop, "content": []any{
			map[string]any{"type": "thinking", "thinking": ""}, map[string]any{"type": "text", "text": good}}})
	})
	if x, err := a.Explain(context.Background(), "{}"); err != nil || x.Kind != "scanner" {
		t.Fatal(x, err)
	}
	for reason, want := range map[string]error{"refusal": ErrRefused, "max_tokens": ErrBadAnswer, "schema_enforcement_failed": ErrBadAnswer} {
		stop = reason
		if _, err := a.Explain(context.Background(), "{}"); !errors.Is(err, want) {
			t.Errorf("%s: %v", reason, err)
		}
	}
}

func TestOpenAICompatible(t *testing.T) {
	calls := 0
	a, _ := service(t, "openai", func(w http.ResponseWriter, r *http.Request) {
		calls++
		b, _ := io.ReadAll(r.Body)
		if r.URL.Path != "/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer SECRETKEY" {
			t.Errorf("%s %v", r.URL.Path, r.Header)
		}
		if bytes.Contains(b, []byte("response_format")) { // an old server
			w.WriteHeader(400)
			return
		}
		reply(w, map[string]any{"choices": []any{map[string]any{"finish_reason": "stop",
			"message": map[string]any{"content": "<think>{hm}</think>\n```json\n" + good + "\n```"}}}})
	})
	if x, err := a.Explain(context.Background(), "{}"); err != nil || x.Risk != "low" || calls != 2 {
		t.Fatal(x, err, calls)
	}
}

func TestFailuresAreNamedAndKeepTheKeySecret(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("followed a redirect with the key") }))
	defer other.Close()
	status := 0
	a, log := service(t, "anthropic", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", other.URL)
		w.WriteHeader(status)
		io.WriteString(w, "bad key SECRETKEY\n")
	})
	a.cfg.DailyLimit = 100
	for s, want := range map[int]error{401: ErrKey, 404: ErrModel, 429: ErrBusy, 529: ErrBusy, 400: ErrRequest, 307: ErrRequest} {
		status = s
		if _, err := a.Explain(context.Background(), "{}"); !errors.Is(err, want) {
			t.Errorf("%d: %v", s, err)
		}
	}
	if strings.Contains(log.String(), "SECRETKEY") {
		t.Error("the key is in the log")
	}
	a.cfg.BaseURL, _ = url.Parse("http://127.0.0.1:1")
	if _, err := a.Explain(context.Background(), "{}"); !errors.Is(err, ErrReach) {
		t.Error(err)
	}
	slow, _ := service(t, "anthropic", func(w http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body); <-r.Context().Done() })
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := slow.Explain(ctx, "{}"); !errors.Is(err, ErrTimeout) {
		t.Error(err)
	}
}

func TestDailyLimit(t *testing.T) {
	calls := 0
	a, _ := service(t, "anthropic", func(w http.ResponseWriter, r *http.Request) { calls++; w.WriteHeader(500) })
	now := time.Now()
	a.now = func() time.Time { return now }
	for range 8 {
		a.Explain(context.Background(), "{}")
	}
	if _, err := a.Explain(context.Background(), "{}"); !errors.Is(err, ErrLimit) || calls != 5 {
		t.Error(err, calls)
	}
	now = now.Add(24 * time.Hour)
	if _, err := a.Explain(context.Background(), "{}"); errors.Is(err, ErrLimit) {
		t.Error("limit was not reset")
	}
}

func TestAnswerIsNotTrusted(t *testing.T) {
	for name, s := range map[string]string{
		"exception instead of block": strings.Replace(good, `"none"`, `"except"`, 1),
		"extra action":               strings.Replace(good, `{"summary"`, `{"unblock":"all","summary"`, 1),
		"unknown kind":               strings.Replace(good, "scanner", "friend", 1),
		"no summary":                 strings.Replace(good, `"ok"`, `" "`, 1),
		"cut short":                  good[:40],
		"text":                       "I cannot help",
	} {
		if _, err := parse(s); !errors.Is(err, ErrBadAnswer) {
			t.Errorf("%s: %v", name, err)
		}
	}
	long := strings.Replace(good, `"ok"`, `"`+strings.Repeat("x", 9000)+`\u001b"`, 1)
	if a, err := parse(long); err != nil || len(a.Summary) > 1600 {
		t.Error(err, len(a.Summary))
	}
}

func TestDescribeHidesPersonalData(t *testing.T) {
	ua := "Mozilla/5.0 Chrome/140.0.0.0 from 203.0.113.7 me@example.com"
	own := []detect.Event{{Client: "203.0.113.77", LinkedTo: "2001:db8:1:2::", Level: "high", Signals: []string{"x"},
		Detail: "used a planted api_key that was given to 2001:db8:1:2::", UserAgent: ua,
		Path: "/reset/9f8e7d6c5b4a39281706fedcba/anna@example.com/203.0.113.77/8.8.8.8/about-our-wonderful-company"}}
	linked := []detect.Event{{Client: "2001:db8:1:2::", Path: "/.env"}, {Client: "203.0.113.7"}}
	s, back := Describe(own, linked, false, true, false)
	for _, leak := range []string{"203.0.113", "2001:db8", "8.8.8.8", "example.com", "anna", "9f8e7d"} {
		if strings.Contains(s, leak) {
			t.Errorf("%q leaked:\n%s", leak, s)
		}
	}
	for _, keep := range []string{"Chrome/140.0.0.0", "about-our-wonderful-company", "given to visitor_B", "visitor_C"} {
		if !strings.Contains(s, keep) {
			t.Errorf("%q is missing:\n%s", keep, s)
		}
	}
	a := Answer{Summary: "visitor_A works with visitor_B"}
	a.Restore(back)
	if a.Summary != "203.0.113.77 works with 2001:db8:1:2::" {
		t.Error(a.Summary)
	}
	if s, _ := Describe(own, nil, false, true, true); !strings.Contains(s, "203.0.113.77") {
		t.Error("share_addresses has no effect")
	}
}
