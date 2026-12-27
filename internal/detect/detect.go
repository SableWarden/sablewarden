// Package detect turns requests into an explainable risk score per visitor.
//
// There is no model here: every point comes from a named signal.
package detect

import (
	"fmt"
	"net/netip"
	"path"
	"sort"
	"strings"
	"sync"
	"time"
)

// Signal names. They are part of the log format.
const (
	SigDecoy  = "decoy_touched"
	SigCanary = "planted_credential_used"
	// The same, but the request could have been caused by a forged link or a hostile page.
	SigCanaryWeak = "planted_credential_unconfirmed"
	SigAgentUA    = "ai_attack_tool_user_agent"
	SigScannerUA  = "scanner_user_agent"
	SigErrors     = "many_missing_paths"
	SigBreadth    = "many_distinct_paths"
	SigRate       = "machine_speed"
)

const (
	window       = time.Minute
	signalTTL    = time.Hour
	maxErrors    = 20
	maxPaths     = 40
	maxRequests  = 300
	maxDecoys    = 4
	maxOrigins   = 8
	weakCeiling  = 79 // without strong evidence a visitor never reaches "high"
	mediumPoints = 50
	highPoints   = 80
)

// Event is one new finding about a visitor.
type Event struct {
	Time      time.Time `json:"time"`
	Client    string    `json:"client"`
	Level     string    `json:"level"`
	Score     int       `json:"score"`
	Signal    string    `json:"signal"`
	Detail    string    `json:"detail"`
	Signals   []string  `json:"signals"`
	LinkedTo  string    `json:"linked_to,omitempty"`
	Method    string    `json:"method,omitempty"`
	Path      string    `json:"path,omitempty"`
	UserAgent string    `json:"user_agent,omitempty"`
	Action    string    `json:"action,omitempty"`
}

// Evidence is proof strong enough for an automatic block.
type Evidence struct {
	Client netip.Addr
	Origin netip.Addr // the address that first received the credential, if any
	Reason string
	Score  int
}

// Request holds what the engine needs to know. Query strings are left out on purpose.
type Request struct {
	Client                  netip.Addr
	Method, Path, UserAgent string
}

type client struct {
	windowStart time.Time
	requests    int
	paths       map[string]struct{}
	errors      map[string]struct{}
	seen        time.Time
	signals     map[string]*signal
}

type signal struct {
	at     time.Time
	points int
	items  map[string]struct{}
}

// Engine keeps bounded state for recent visitors.
type Engine struct {
	mu         sync.Mutex
	clients    map[netip.Addr]*client
	maxClients int
	now        func() time.Time
	enforce    func(Evidence) string
	emit       func(Event)
}

// New returns an engine that calls emit for each new finding. It calls enforce, which may
// be nil, each time strong evidence is seen, also when it is not new. The result of
// enforce becomes the action of the event.
func New(maxClients int, enforce func(Evidence) string, emit func(Event)) *Engine {
	return &Engine{clients: map[netip.Addr]*client{}, maxClients: maxClients, now: time.Now, enforce: enforce, emit: emit}
}

// Key maps an address to a visitor. One IPv6 customer usually has a whole /64.
func Key(a netip.Addr) netip.Addr {
	a = a.Unmap().WithZone("")
	if a.Is6() {
		p, _ := a.Prefix(64)
		return p.Addr()
	}
	return a
}

// Seen records an incoming request.
func (e *Engine) Seen(r Request) {
	e.update(r, func(c *client, now time.Time) []Event {
		c.requests++
		if !static(r.Path) && len(c.paths) < maxPaths {
			c.paths[r.Path] = struct{}{}
		}
		var out []Event
		ua := strings.ToLower(r.UserAgent)
		if AgentUA(ua) {
			out = c.add(out, now, SigAgentUA, 50, 0, "", "user agent of a known AI attack tool")
		} else if s := scannerUA(ua); s != "" {
			out = c.add(out, now, SigScannerUA, 20, 0, "", "user agent of the scanner "+s)
		}
		if len(c.paths) >= maxPaths {
			out = c.add(out, now, SigBreadth, 10, 0, "", fmt.Sprintf("%d or more different pages in a minute", maxPaths))
		}
		if c.requests >= maxRequests {
			out = c.add(out, now, SigRate, 10, 0, "", fmt.Sprintf("%d or more requests in a minute", maxRequests))
		}
		return out
	})
}

// Status records the answer of the protected application.
func (e *Engine) Status(r Request, status int) {
	if status != 403 && status != 404 && status != 405 || static(r.Path) {
		return
	}
	e.update(r, func(c *client, now time.Time) []Event {
		if len(c.errors) < maxErrors {
			c.errors[r.Path] = struct{}{}
		}
		if len(c.errors) < maxErrors {
			return nil
		}
		return c.add(nil, now, SigErrors, 15, 0, "", fmt.Sprintf("%d or more missing or forbidden pages in a minute", maxErrors))
	})
}

// Decoy records a visit to a fake resource.
func (e *Engine) Decoy(r Request, name string) {
	e.update(r, func(c *client, now time.Time) []Event {
		return c.add(nil, now, SigDecoy, 40, 5, name, "opened the decoy "+name)
	})
}

// Canary records the use of a planted credential that was given to origin. confirmed
// means that nobody could have made an innocent visitor's browser send it.
func (e *Engine) Canary(r Request, kind string, origin netip.Addr, confirmed bool) {
	origin = Key(origin)
	name := SigCanaryWeak
	if confirmed {
		name = SigCanary
	}
	e.updateFrom(r, origin, func(c *client, now time.Time) []Event {
		detail := "used a planted " + kind
		linked := ""
		if origin != Key(r.Client) {
			linked = origin.String()
			detail += " that was given to " + linked
		}
		out := c.add(nil, now, name, 100, 0, origin.String(), detail)
		for i := range out {
			out[i].LinkedTo = linked
		}
		return out
	})
}

func (e *Engine) update(r Request, fn func(*client, time.Time) []Event) {
	e.updateFrom(r, netip.Addr{}, fn)
}

func (e *Engine) updateFrom(r Request, origin netip.Addr, fn func(*client, time.Time) []Event) {
	key := Key(r.Client)
	now := e.now()
	e.mu.Lock()
	c := e.clients[key]
	if c == nil {
		if len(e.clients) >= e.maxClients {
			e.evict(now)
		}
		c = &client{signals: map[string]*signal{}}
		e.clients[key] = c
	}
	c.seen = now
	if now.Sub(c.windowStart) >= window {
		c.windowStart, c.requests = now, 0
		c.paths, c.errors = map[string]struct{}{}, map[string]struct{}{}
	}
	for k, s := range c.signals {
		if now.Sub(s.at) >= signalTTL {
			delete(c.signals, k)
		}
	}
	events := fn(c, now)
	proof, strong := c.evidence(now)
	e.mu.Unlock()
	action := ""
	if strong && e.enforce != nil {
		proof.Client, proof.Origin = key, origin
		action = e.enforce(proof)
	}
	for _, ev := range events {
		ev.Client, ev.Action = key.String(), action
		ev.Method, ev.Path, ev.UserAgent = Clean(r.Method, 16), Clean(r.Path, 200), Clean(r.UserAgent, 200)
		e.emit(ev)
	}
}

// evict removes idle visitors, then unremarkable ones, until a tenth of the space is free.
func (e *Engine) evict(now time.Time) {
	target := e.maxClients - e.maxClients/10 - 1
	for k, c := range e.clients {
		if now.Sub(c.seen) >= signalTTL {
			delete(e.clients, k)
		}
	}
	for _, keepFlagged := range []bool{true, false} {
		for k, c := range e.clients {
			if len(e.clients) <= target {
				return
			}
			if !keepFlagged || len(c.signals) == 0 {
				delete(e.clients, k)
			}
		}
	}
}

// add stores a signal and reports it only if it says something new.
func (c *client) add(out []Event, now time.Time, name string, points, extra int, item, detail string) []Event {
	s := c.signals[name]
	switch {
	case s == nil:
		s = &signal{points: points, items: map[string]struct{}{}}
		c.signals[name] = s
	default:
		s.at = now
		if _, known := s.items[item]; known {
			return out
		}
		limit := maxOrigins
		if name == SigDecoy {
			limit = maxDecoys
		}
		if len(s.items) >= limit {
			return out
		}
		s.points += extra
	}
	s.at = now
	s.items[item] = struct{}{}
	score, names := c.score()
	return append(out, Event{Time: now.UTC(), Level: Level(score), Score: score, Signal: name, Detail: detail, Signals: names})
}

// evidence reports whether this very request showed proof that justifies a block.
func (c *client) evidence(now time.Time) (Evidence, bool) {
	score, _ := c.score()
	if score < highPoints {
		return Evidence{}, false
	}
	for _, name := range []string{SigCanary, SigAgentUA} {
		if s := c.signals[name]; s != nil && s.at.Equal(now) {
			return Evidence{Reason: name, Score: score}, true
		}
	}
	return Evidence{}, false
}

func (c *client) score() (int, []string) {
	total, strong := 0, false
	var names []string
	for k, s := range c.signals {
		total += s.points
		strong = strong || k == SigCanary || k == SigCanaryWeak || k == SigAgentUA
		names = append(names, k)
	}
	sort.Strings(names)
	if !strong {
		total = min(total, weakCeiling)
	}
	return min(total, 100), names
}

// Level names a score.
func Level(score int) string {
	switch {
	case score >= highPoints:
		return "high"
	case score >= mediumPoints:
		return "medium"
	}
	return "low"
}

// Rank orders levels.
func Rank(level string) int {
	return map[string]int{"low": 1, "medium": 2, "high": 3}[level]
}

// AgentUA knows the published markers of ARTEX. Forks change them, so they only add to
// the behaviour.
func AgentUA(ua string) bool {
	ua = strings.ToLower(ua)
	return strings.Contains(ua, "artex") || strings.HasPrefix(ua, "norma/") || strings.Contains(ua, "spa-api-recon")
}

func scannerUA(ua string) string {
	for _, s := range []string{"nuclei", "sqlmap", "nikto", "wpscan", "gobuster", "feroxbuster", "ffuf", "dirbuster", "nmap scripting engine", "masscan", "zgrab"} {
		if strings.Contains(ua, s) {
			return s
		}
	}
	return ""
}

func static(p string) bool {
	switch strings.ToLower(path.Ext(p)) {
	case ".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".mp4", ".webm":
		return true
	}
	return false
}

// Clean makes visitor controlled text safe for logs, terminals and messages.
func Clean(s string, limit int) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n == limit {
			b.WriteString("...")
			break
		}
		if r < 0x20 || r == 0x7f || r >= 0x80 && r < 0xa0 || r >= 0x200b && r <= 0x200f || r >= 0x2028 && r <= 0x202e || r >= 0x2066 && r <= 0x2069 {
			r = '?'
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}
