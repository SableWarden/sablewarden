// Package detect turns requests into an explainable risk score per visitor.
//
// There is no model here: every point comes from a named signal.
package detect

import (
	"fmt"
	"hash/maphash"
	"net/netip"
	"path"
	"regexp"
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
	SigProbe      = "attack_tool_probe"
	SigPattern    = "attack_pattern"
	SigSlow       = "slow_search"
	SigLogins     = "many_failed_logins"
	SigDisguise   = "changing_user_agent"
	SigSeries     = "attack_series"
	SigInjection  = "injection_attempt"
	SigFlood      = "request_flood"
	SigOffice     = "false_back_office"
	SigGap        = "decoy_in_a_gap"
)

const (
	window       = time.Minute
	signalTTL    = time.Hour
	maxErrors    = 20
	maxPaths     = 40
	maxRequests  = 300
	maxPatterns  = 3
	slowErrors   = 60  // in an hour, so patient tools are noticed too
	slowLogins   = 20  // in an hour
	guessLogins  = 50  // in an hour, on a page for signing in
	slowAgents   = 5   // different user agents among missing pages in an hour
	slowPages    = 60  // pages in a minute that a suspicious visitor still gets
	seriesLength = 5   // different attack requests in an hour that only a program can send
	injectBlock  = 2   // different requests with an attack on the server, from a tool in an hour
	linkedPages  = 300 // the same as slowPages when a page elsewhere may be the cause
	burst        = 10  // seconds of full speed before the limit of requests is felt
	maxDecoys    = 4
	maxOrigins   = 8
	maxFindings  = 500 // of one network in an hour
	weakCeiling  = 79  // without strong evidence a visitor never reaches "high"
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
	Tool      string    `json:"tool,omitempty"` // the attack tool that the request names
}

// Evidence is proof strong enough for an automatic block.
type Evidence struct {
	Client  netip.Addr
	Address netip.Addr // the full address behind Client
	Origin  netip.Addr // the address that first received the credential, if any
	Reason  string
	Score   int
}

// Request holds what the engine needs to know. Query strings are left out on purpose.
type Request struct {
	Client                  netip.Addr
	Method, Path, UserAgent string

	Referred     bool // sent by following a link on this site
	FalseBrowser bool // claims to be a browser and lacks its headers
	Program      bool // a tool or a false browser, not a person typing in a form

	// Own means that no link, picture or page could have made an innocent person's
	// browser send this. Only such requests count towards a block for behaviour.
	Own    bool
	Size   int  // length of the address, because long ones cost more to check
	Linked bool // caused by another website
	Shared bool // the address seems to stand for many visitors, so it is never blocked
}

type client struct {
	windowStart time.Time
	requests    int
	pages       int // requests without pictures, scripts and other assets
	paths       set
	errors      set
	hour        hour
	reading     reading
	seen        time.Time
	signals     map[string]*signal
	own         bool // has a finding that nobody else could have caused
	refused     int  // own requests over the limit in this minute
	buckets     [2]bucket
}

// bucket fills up with time and is emptied by requests.
type bucket struct {
	left float64
	at   time.Time
}

// hour counts over a longer time than the window of a minute.
type hour struct {
	start          time.Time
	errors, agents set
	falsePages     set
	attacks        set // different attack requests, only those that count as own
	inject         set // different attacks on the server sent by a tool
	logins         int
	guesses        int // refused logins on a page for signing in
	walks          map[string]*walk
	armed          set // programs that sent an attack on the server, by the name they give
}

// set holds hashes, so a visitor cannot fill the memory with long addresses.
type set map[uint64]struct{}

var seed = maphash.MakeSeed()

// add counts s until there are limit different entries. It reports whether they are.
func (h set) add(s string, limit int) bool {
	if len(h) < limit {
		h[maphash.String(seed, s)] = struct{}{}
	}
	return len(h) >= limit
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
	rate       float64 // requests a second that one visitor may send, 0 for no limit

	quotaStart time.Time
	quota      map[netip.Prefix]int // findings of each network in this hour
}

// New returns an engine that calls emit for each new finding. It calls enforce, which may
// be nil, each time strong evidence is seen, also when it is not new. The result of
// enforce becomes the action of the event.
func New(maxClients int, enforce func(Evidence) string, emit func(Event)) *Engine {
	return &Engine{clients: map[netip.Addr]*client{}, maxClients: maxClients, now: time.Now, enforce: enforce, emit: emit, quota: map[netip.Prefix]int{}}
}

// Limit sets how many requests a second one visitor may send for longer than a moment.
// Call it before the first request.
func (e *Engine) Limit(rate int) { e.rate = float64(rate) }

// UseClock replaces the clock, so that a test can play hours of traffic in a moment. Call
// it before the first request.
func (e *Engine) UseClock(now func() time.Time) { e.now = now }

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
		if !Static(r.Path) {
			c.pages++
			c.paths.add(r.Path, maxPaths)
		}
		var out []Event
		ua := strings.ToLower(r.UserAgent)
		if tool := AgentTool(ua); tool != "" {
			out = c.add(out, now, SigAgentUA, 50, 0, "", "user agent of the AI attack tool "+tool)
		} else if s := scannerUA(ua); s != "" {
			out = c.add(out, now, SigScannerUA, 20, 0, "", "user agent of the scanner "+s)
		}
		if len(c.paths) >= maxPaths {
			out = c.add(out, now, SigBreadth, 10, 0, "", fmt.Sprintf("%d or more different pages in a minute", maxPaths))
		}
		if c.requests >= maxRequests {
			out = c.add(out, now, SigRate, 10, 0, "", fmt.Sprintf("%d or more requests in a minute", maxRequests))
		}
		return c.behave(out, now, r)
	})
}

// Status records the answer of the protected application.
func (e *Engine) Status(r Request, status int) {
	missing := (status == 403 || status == 404 || status == 405) && !Static(r.Path)
	refused := status == 401 && r.Method == "POST"
	numbers := ""
	if (r.Program || r.FalseBrowser) && !r.Referred && status != 401 && !Static(r.Path) {
		numbers = form(r.Path)
	}
	if !missing && !refused && numbers == "" {
		return
	}
	e.update(r, func(c *client, now time.Time) (out []Event) {
		if numbers != "" {
			out = c.guesses(out, now, r, numbers, missing)
		}
		if refused {
			return c.login(out, now, r)
		}
		if !missing {
			return out
		}
		if scannerUA(strings.ToLower(r.UserAgent)) != "" { // it even says that it is one
			out = c.series(out, now, r, r.Path)
		}
		if c.errors.add(r.Path, maxErrors) {
			out = c.add(out, now, SigErrors, 15, 0, "", fmt.Sprintf("%d or more missing or forbidden pages in a minute", maxErrors))
		}
		if c.hour.errors.add(r.Path, slowErrors) {
			out = c.add(out, now, SigSlow, 15, 0, "", fmt.Sprintf("%d or more missing or forbidden pages in an hour", slowErrors))
		}
		return c.disguise(out, now, r)
	})
}

// RefusedLogin records a wrong password that the application answered without status 401.
func (e *Engine) RefusedLogin(r Request) {
	e.update(r, func(c *client, now time.Time) []Event { return c.login(nil, now, r) })
}

func (c *client) login(out []Event, now time.Time, r Request) []Event {
	if c.hour.logins++; c.hour.logins >= slowLogins {
		out = c.add(out, now, SigLogins, 20, 0, "", fmt.Sprintf("%d or more refused logins in an hour", slowLogins))
	}
	if SignIn(r.Path) {
		c.hour.guesses++
	}
	if c.hour.guesses >= guessLogins {
		out = c.add(out, now, SigLogins, 20, 30, "guessing", fmt.Sprintf("%d or more refused logins in an hour", guessLogins))
	}
	return out
}

// A program with an expired key is refused all day too, so only pages for people count.
var signIn = regexp.MustCompile(`log-?in|sign-?in|logon|session|password`)

// SignIn reports whether a path looks like a page for signing in.
func SignIn(path string) bool { return signIn.MatchString(strings.ToLower(path)) }

// disguise notices a visitor that searches for hidden pages under many names. People
// behind one address also use many browsers, but they rarely all ask for missing pages.
func (c *client) disguise(out []Event, now time.Time, r Request) []Event {
	if c.hour.agents.add(r.UserAgent, slowAgents) {
		out = c.add(out, now, SigDisguise, 20, 0, "", fmt.Sprintf("%d or more user agents asked for missing pages or decoys in an hour", slowAgents))
	}
	return out
}

// series counts different attack requests. Anyone can hide one in a link, but nobody can
// make another person send several of them as a program.
func (c *client) series(out []Event, now time.Time, r Request, request string) []Event {
	if r.Own && request != "" && c.hour.attacks.add(request, seriesLength) {
		out = c.add(out, now, SigSeries, 60, 0, "", fmt.Sprintf("%d or more different attack requests in an hour, and no link or page could have caused them", seriesLength))
	}
	return out
}

// Flood counts a request against the limit of the visitor and returns how long to wait
// when the limit is used up. Requests that another website caused have a limit of their
// own, so a hostile page cannot use up that of the person who opened it.
func (e *Engine) Flood(r Request) (wait time.Duration) {
	if e.rate <= 0 {
		return 0
	}
	cost, which := 1.0, 0
	if Static(r.Path) {
		cost = 0.2 // one page can need a hundred of them
	}
	cost += float64(r.Size / 4096)
	if r.Linked {
		which = 1
	}
	e.update(r, func(c *client, now time.Time) (out []Event) {
		b := &c.buckets[which]
		if b.at.IsZero() {
			b.left = e.rate * burst
		}
		b.left = min(e.rate*burst, b.left+e.rate*max(0, now.Sub(b.at).Seconds()))
		b.at = now
		if b.left >= cost {
			b.left -= cost
			return nil
		}
		wait = time.Duration((cost - b.left) / e.rate * float64(time.Second))
		if r.Linked {
			return c.add(out, now, SigRate, 10, 0, "linked", fmt.Sprintf("another website makes this browser send more than %g requests a second", e.rate))
		}
		out = c.add(out, now, SigRate, 40, 30, "limit", fmt.Sprintf("more than %g requests a second for longer than a moment", e.rate))
		if r.Own {
			if c.refused++; float64(c.refused) >= e.rate*burst {
				out = c.add(out, now, SigFlood, 80, 0, "", fmt.Sprintf("a program sent %g requests over the limit in a minute and did not stop", e.rate*burst))
			}
		}
		return out
	})
	return wait
}

// serverSide names attacks that work on the server and that no innocent request carries,
// so one of them in a tool's own direct request is proof by itself. Script injection is
// left out: it is usually reflected through a link an innocent browser can be led to open.
var serverSide = map[string]bool{
	"SQL injection":               true,
	"reading server files":        true,
	"running commands":            true,
	"reaching internal addresses": true,
	"template injection":          true,
	"token without a signature":   true,
}

// Content records marks of an attack tool and kinds of attack in a request. Anyone can
// put them into a link, so one alone proves nothing. request tells different requests
// apart and is not stored. It is empty when the text may be an honest message.
func (e *Engine) Content(r Request, probe, tool string, kinds []string, request string) {
	if probe == "" && len(kinds) == 0 {
		return
	}
	e.update(r, func(c *client, now time.Time) (out []Event) {
		if probe != "" {
			out = c.add(out, now, SigProbe, 40, 0, "", "sent the mark of the attack tool "+tool+": "+probe)
			for i := range out {
				out[i].Tool = tool
			}
		}
		for _, k := range kinds {
			extra := 15
			if request == "" { // the sender of a message is rarely the one who wrote it
				extra = 0
			}
			out = c.add(out, now, SigPattern, 20, extra, k, "tried an attack: "+k)
		}
		// A tool that sends a second different attack on the server is strong evidence,
		// well before a longer series. One attack, or the same one again (a saved link),
		// is not enough, and a person typing in a form is not a program, so a curious
		// visitor is never blocked for an odd search.
		if r.Program && request != "" {
			for _, k := range kinds {
				if serverSide[k] {
					c.hour.armed.add(r.UserAgent, slowAgents)
				}
				if serverSide[k] && c.hour.inject.add(request, injectBlock) {
					out = c.add(out, now, SigInjection, highPoints, 0, k, fmt.Sprintf("%d or more different attacks on the server in an hour, and only a program sends them like this", injectBlock))
					break
				}
			}
		}
		return c.series(out, now, r, request)
	})
}

// Slow returns how long a suspicious visitor who asks too fast should wait, or zero.
// first is true once in a minute. A hostile page could make an innocent person's browser
// open decoys, so the limit leaves enough room for a person. A credential that such a
// page could have sent does not count at all, and a visitor without a finding of their
// own gets even more room.
func (e *Engine) Slow(a netip.Addr) (wait time.Duration, first bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	c := e.clients[Key(a)]
	if c == nil || c.pages <= slowPages {
		return 0, false
	}
	total, now := 0, e.now()
	for k, s := range c.signals {
		if now.Sub(s.at) < signalTTL && k != SigCanaryWeak {
			total += s.points
		}
	}
	limit := linkedPages
	if c.own {
		limit = slowPages
	}
	if total < mediumPoints || c.pages <= limit {
		return 0, false
	}
	return c.windowStart.Add(window).Sub(now), c.pages == limit+1
}

// Decoy records a visit to a fake resource.
func (e *Engine) Decoy(r Request, name string) {
	e.update(r, func(c *client, now time.Time) []Event {
		out := c.disguise(c.add(nil, now, SigDecoy, 40, 5, name, "opened the decoy "+name), now, r)
		return c.series(out, now, r, r.Path)
	})
}

// Gap records a program that asked for a tempting address where the site has nothing, and
// got a decoy there. The names are easy to guess for honest programs too, so this is a
// hint and never a reason to block.
func (e *Engine) Gap(r Request, name string) {
	e.update(r, func(c *client, now time.Time) []Event {
		return c.add(nil, now, SigGap, 15, 5, name, "asked for "+name+", which the site does not have, and got a decoy")
	})
}

// Office records how long a visitor stays in the false back office. It adds no points,
// because the planted credential that opened it already gave all of them.
func (e *Engine) Office(r Request, detail string) {
	e.update(r, func(c *client, now time.Time) []Event {
		return c.add(nil, now, SigOffice, 0, 0, detail, detail)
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
		c.windowStart, c.requests, c.pages, c.refused = now, 0, 0, 0
		c.paths, c.errors = set{}, set{}
	}
	if now.Sub(c.hour.start) >= time.Hour {
		c.hour = hour{start: now, errors: set{}, agents: set{}, falsePages: set{}, attacks: set{}, inject: set{}, armed: set{}}
	}
	for k, s := range c.signals {
		if now.Sub(s.at) >= signalTTL {
			delete(c.signals, k)
		}
	}
	if len(c.signals) == 0 {
		c.own = false
	}
	events := fn(c, now)
	c.own = c.own || r.Own && len(events) > 0
	proof, strong := c.evidence(now)
	events = e.ration(events, key, now)
	e.mu.Unlock()
	action := ""
	if strong && r.Shared {
		action = "protected"
	} else if strong && e.enforce != nil {
		proof.Client, proof.Address, proof.Origin = key, r.Client.Unmap(), origin
		action = e.enforce(proof)
	}
	for _, ev := range events {
		ev.Client, ev.Action = key.String(), action
		if ev.Tool == "" {
			ev.Tool = AgentTool(r.UserAgent)
		}
		ev.Method, ev.Path, ev.UserAgent = Clean(r.Method, 16), Clean(r.Path, 200), Clean(r.UserAgent, 200)
		e.emit(ev)
	}
}

// ration limits the findings of one network, so nobody with many addresses can fill the
// log and push out what happened before.
func (e *Engine) ration(events []Event, client netip.Addr, now time.Time) []Event {
	if len(events) == 0 {
		return events
	}
	if now.Sub(e.quotaStart) >= time.Hour || len(e.quota) > 10000 {
		e.quotaStart, e.quota = now, map[netip.Prefix]int{}
	}
	network := Network(client)
	kept := events[:0]
	for _, ev := range events {
		n := e.quota[network]
		if n >= maxFindings && (ev.Level != "high" || n >= 2*maxFindings) {
			continue
		}
		if e.quota[network]++; n == maxFindings-1 {
			ev.Detail += ". Further findings about " + network.String() + " are left out for up to an hour, except some with high risk"
		}
		kept = append(kept, ev)
	}
	return kept
}

// Network is the wider range that one customer often controls.
func Network(a netip.Addr) netip.Prefix {
	bits := 24
	if a.Is6() {
		bits = 48
	}
	p, _ := a.Prefix(bits)
	return p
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
		switch name {
		case SigDecoy, SigGap:
			limit = maxDecoys
		case SigPattern:
			limit = maxPatterns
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
	for _, name := range []string{SigCanary, SigAgentUA, SigSeries, SigFlood, SigInjection, SigRecords} {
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
		strong = strong || k == SigCanary || k == SigCanaryWeak || k == SigAgentUA || k == SigSeries || k == SigFlood || k == SigInjection || k == SigRecords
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

// Static reports whether the path looks like a picture, script or another asset.
func Static(p string) bool {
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
