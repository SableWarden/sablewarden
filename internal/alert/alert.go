// Package alert sends findings to Discord, Telegram or a webhook without slowing traffic.
package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SableWarden/sablewarden/internal/config"
	"github.com/SableWarden/sablewarden/internal/detect"
)

const (
	repeatAfter = time.Hour
	hourlyLimit = 20
)

type sender struct {
	name string
	url  string
	body func(text string, e detect.Event) any
}

// Notifier queues alerts and limits how many are sent.
type Notifier struct {
	cfg     config.Alerts
	senders []sender
	queue   chan detect.Event
	done    chan struct{}
	http    *http.Client
	log     *slog.Logger
	sent    map[string]time.Time
	recent  []time.Time
	muted   bool
	pauses  []time.Duration // before another try
}

// New starts the background worker.
func New(cfg config.Alerts, log *slog.Logger) *Notifier {
	n := &Notifier{cfg: cfg, queue: make(chan detect.Event, 256), done: make(chan struct{}),
		http: &http.Client{Timeout: 10 * time.Second}, log: log, sent: map[string]time.Time{}, pauses: []time.Duration{time.Second, 5 * time.Second}}
	if cfg.DiscordWebhook != "" {
		n.senders = append(n.senders, sender{"discord", cfg.DiscordWebhook, func(t string, _ detect.Event) any {
			return map[string]any{"content": t, "allowed_mentions": map[string]any{"parse": []string{}}}
		}})
	}
	if cfg.TelegramToken != "" {
		n.senders = append(n.senders, sender{"telegram", "https://api.telegram.org/bot" + cfg.TelegramToken + "/sendMessage", func(t string, _ detect.Event) any {
			return map[string]any{"chat_id": cfg.TelegramChat, "text": t, "link_preview_options": map[string]bool{"is_disabled": true}}
		}})
	}
	if cfg.Webhook != "" {
		n.senders = append(n.senders, sender{"webhook", cfg.Webhook, func(t string, e detect.Event) any {
			return map[string]any{"text": t, "event": e}
		}})
	}
	go n.run()
	return n
}

// Channels lists the configured channels.
func (n *Notifier) Channels() []string {
	var out []string
	for _, s := range n.senders {
		out = append(out, s.name)
	}
	return out
}

// Notify queues an event. It never blocks.
func (n *Notifier) Notify(e detect.Event) {
	if len(n.senders) == 0 || detect.Rank(e.Level) < detect.Rank(n.cfg.MinLevel) {
		return
	}
	select {
	case n.queue <- e:
	default:
		n.log.Warn("alert queue is full, alert dropped", "client", e.Client)
	}
}

// Close stops accepting alerts and waits for queued ones until ctx ends.
// Notify must not be called afterwards.
func (n *Notifier) Close(ctx context.Context) {
	close(n.queue)
	select {
	case <-n.done:
	case <-ctx.Done():
	}
}

func (n *Notifier) run() {
	defer close(n.done)
	for e := range n.queue {
		was := n.muted
		text := Text(e, n.cfg.Language)
		if !n.allow(e, time.Now()) {
			if was || !n.muted {
				continue
			}
			// Somebody may cause many alerts on purpose, to hide the one that matters.
			text = quiet[n.cfg.Language]
		}
		if !n.deliver(text, e) {
			// Nobody was told, so the next finding may try.
			delete(n.sent, e.Client+" "+e.Level)
			n.muted = false
		}
	}
}

// deliver sends one message to all channels at once, so a dead one does not hold up the
// others. It reports whether at least one of them took it.
func (n *Notifier) deliver(text string, e detect.Event) bool {
	var wg sync.WaitGroup
	var taken atomic.Bool
	for _, s := range n.senders {
		wg.Go(func() {
			err := n.post(s, text, e)
			for _, pause := range n.pauses {
				var f *failure
				if err == nil || errors.As(err, &f) && !f.passes() {
					break // a wrong address or token does not get better
				}
				if f != nil {
					pause = max(pause, f.after)
				}
				time.Sleep(pause)
				err = n.post(s, text, e)
			}
			if err != nil {
				n.log.Error("alert not delivered", "channel", s.name, "error", err)
				return
			}
			taken.Store(true)
		})
	}
	wg.Wait()
	return taken.Load()
}

// failure is an answer that says no.
type failure struct {
	status int
	after  time.Duration // how long the service asks to wait
}

func (f *failure) Error() string { return fmt.Sprintf("HTTP %d", f.status) }

// passes reports whether the same message can work a little later.
func (f *failure) passes() bool { return f.status == http.StatusTooManyRequests || f.status >= 500 }

const longestPause = 30 * time.Second

var quiet = map[string]string{
	"en": "SableWarden: many alerts in one hour, so further ones are not sent for now. This can be done on purpose to hide an attack. Look at the panel.",
	"pl": "SableWarden: dużo alertów w ciągu godziny, więc kolejne na razie nie będą wysyłane. Ktoś może to robić celowo, żeby ukryć atak. Zajrzyj do panelu.",
}

// allow drops repeats about the same visitor and caps the hourly total.
func (n *Notifier) allow(e detect.Event, now time.Time) bool {
	for k, t := range n.sent {
		if now.Sub(t) >= repeatAfter {
			delete(n.sent, k)
		}
	}
	key := e.Client + " " + e.Level
	if _, dup := n.sent[key]; dup {
		return false
	}
	for len(n.recent) > 0 && now.Sub(n.recent[0]) >= time.Hour {
		n.recent = n.recent[1:]
	}
	if len(n.recent) >= hourlyLimit {
		if !n.muted {
			n.log.Warn("hourly alert limit reached, further findings go only to the event log", "limit", hourlyLimit)
		}
		n.muted = true
		return false
	}
	n.muted = false
	n.sent[key] = now
	n.recent = append(n.recent, now)
	return true
}

func (n *Notifier) post(s sender, text string, e detect.Event) error {
	b, err := json.Marshal(s.body(text, e))
	if err != nil {
		return err
	}
	resp, err := n.http.Post(s.url, "application/json", bytes.NewReader(b))
	if err != nil {
		var ue *url.Error // its text holds the full URL, which contains the secret
		if errors.As(err, &ue) {
			return ue.Err
		}
		return errors.New("request failed")
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 300 {
		seconds, _ := strconv.ParseFloat(resp.Header.Get("Retry-After"), 64)
		return &failure{resp.StatusCode, time.Duration(min(max(seconds, 0), longestPause.Seconds()) * float64(time.Second))}
	}
	return nil
}

var polish = map[string]string{
	detect.SigDecoy:      "otwarcie przynęty",
	detect.SigCanary:     "użycie podłożonych danych logowania",
	detect.SigCanaryWeak: "podłożone dane w żądaniu, które mógł wywołać spreparowany link",
	detect.SigAgentUA:    "podpis znanego narzędzia ataku AI",
	detect.SigScannerUA:  "podpis skanera",
	detect.SigErrors:     "wiele nieistniejących stron",
	detect.SigBreadth:    "wiele różnych stron w minutę",
	detect.SigRate:       "tempo maszynowe",
	detect.SigProbe:      "ślad narzędzia ataku",
	detect.SigPattern:    "próba ataku",
	detect.SigSlow:       "powolne szukanie ukrytych stron",
	detect.SigLogins:     "wiele nieudanych logowań",
	detect.SigDisguise:   "ciągła zmiana przedstawianego programu",

	detect.SigFalseBrowser: "program udaje przeglądarkę",
	detect.SigAPISearch:    "czytanie opisów strony i jej API",
	detect.SigGap:          "pytanie o panel, którego strona nie ma",
	detect.SigThinking:     "praca krokami z przerwami na myślenie",
	detect.SigNumbers:      "zgadywanie numerów rekordów",
	detect.SigRecords:      "czytanie rekordów po numerach razem z atakiem",
	detect.SigSeries:       "seria różnych ataków wysłanych przez program",
	detect.SigInjection:    "powtórzone wstrzyknięcia wysłane przez program",
	detect.SigFlood:        "zalewanie strony żądaniami",
	detect.SigOffice:       "pobyt w fałszywym panelu",
}

// actions explains what was done, in English and Polish.
var actions = map[string][2]string{
	"":              {"Nothing was blocked. Check your application logs for this address.", "Nic nie zostało zablokowane. Sprawdź logi aplikacji dla tego adresu."},
	"blocked":       {"The address was blocked for a limited time. You can undo it in the panel.", "Adres został czasowo zablokowany. Możesz to cofnąć w panelu."},
	"would_block":   {"Nothing was blocked, because automatic blocking is off.", "Nic nie zostało zablokowane, bo automatyczna blokada jest wyłączona."},
	"exception":     {"Nothing was blocked, because you made an exception for this address.", "Nic nie zostało zablokowane, bo ten adres jest na liście wyjątków."},
	"limit_reached": {"NOT blocked: the limit of active blocks is reached. Check the panel.", "NIE zablokowano: osiągnięto limit aktywnych blokad. Sprawdź panel."},
	"protected":     {"NOT blocked: this is a private, proxy or Cloudflare address. Check trusted_proxies.", "NIE zablokowano: to adres prywatny, proxy lub Cloudflare. Sprawdź trusted_proxies."},
}

var polishLevel = map[string]string{"low": "niski", "medium": "średni", "high": "wysoki"}

// SignalName is the short name of a signal for people.
func SignalName(signal, lang string) string {
	if t := polish[signal]; lang == "pl" && t != "" {
		return t
	}
	return strings.ReplaceAll(signal, "_", " ")
}

// LevelName is the name of a risk level for people.
func LevelName(level, lang string) string {
	if t := polishLevel[level]; lang == "pl" && t != "" {
		return t
	}
	return level
}

// Text explains an event in plain language.
func Text(e detect.Event, lang string) string {
	quote := func(s string) string { return "`" + strings.ReplaceAll(s, "`", "'") + "`" }
	var names []string
	var b strings.Builder
	if lang == "pl" {
		for _, s := range e.Signals {
			names = append(names, SignalName(s, lang))
		}
		fmt.Fprintf(&b, "SableWarden: %s poziom ryzyka (%d/100)\nAdres: %s\nPowody: %s\n", polishLevel[e.Level], e.Score, e.Client, strings.Join(names, ", "))
		if e.Tool != "" {
			fmt.Fprintf(&b, "Narzędzie: %s (nazwę można podrobić)\n", e.Tool)
		}
		if e.LinkedTo != "" {
			fmt.Fprintf(&b, "Powiązany adres: %s (tam trafiły te fałszywe dane)\n", e.LinkedTo)
		}
		fmt.Fprintf(&b, "Żądanie: %s\nPrzeglądarka: %s\n%s", quote(e.Method+" "+e.Path), quote(e.UserAgent), actions[e.Action][1])
		return b.String()
	}
	for _, s := range e.Signals {
		names = append(names, strings.ReplaceAll(s, "_", " "))
	}
	fmt.Fprintf(&b, "SableWarden: %s risk (%d/100)\nAddress: %s\nReasons: %s\n", e.Level, e.Score, e.Client, strings.Join(names, ", "))
	if e.Tool != "" {
		fmt.Fprintf(&b, "Tool: %s (the name can be faked)\n", e.Tool)
	}
	if e.LinkedTo != "" {
		fmt.Fprintf(&b, "Linked address: %s (these fake credentials were given to it)\n", e.LinkedTo)
	}
	fmt.Fprintf(&b, "Request: %s\nUser agent: %s\n%s", quote(e.Method+" "+e.Path), quote(e.UserAgent), actions[e.Action][0])
	return b.String()
}

// Shared returns the texts that the Worker for Cloudflare needs too.
func Shared() any {
	return map[string]any{"signals": polish, "levels": polishLevel}
}
