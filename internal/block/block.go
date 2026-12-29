// Package block keeps temporary blocks and exceptions.
//
// Every block ends by itself, can be undone, and counts towards a limit. When something
// is unclear, the visitor is let through.
package block

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SableWarden/sablewarden/internal/cloudflare"
	"github.com/SableWarden/sablewarden/internal/detect"
)

const (
	// UndoGrace is how long an address stays exempt after a person undid its block.
	UndoGrace = 24 * time.Hour
	// MaxManual is the longest block a person can set.
	MaxManual     = 7 * 24 * time.Hour
	maxExceptions = 1000
	personWaits   = 2 * time.Second // for the disk, then the panel goes on
	maxActions    = 1000            // of the audit log that wait for a slow disk
)

// Block is one blocked visitor.
type Block struct {
	Client  netip.Addr `json:"client"`
	Reason  string     `json:"reason"`
	By      string     `json:"by"` // "auto" or "panel"
	Since   time.Time  `json:"since"`
	Until   time.Time  `json:"until"`
	Stopped int64      `json:"-"` // requests kept away from the site since the last start
}

// Exception is a range that is never blocked. A zero Until means no end.
type Exception struct {
	Range netip.Prefix `json:"range"`
	Until time.Time    `json:"until,omitzero"`
}

// Action is one line of the audit log.
type Action struct {
	Time   time.Time  `json:"time"`
	Action string     `json:"action"`
	Target string     `json:"target"`
	By     string     `json:"by"`
	Reason string     `json:"reason,omitempty"`
	Until  *time.Time `json:"until,omitempty"`
}

// Options configures a List.
type Options struct {
	File    string // where the state is kept, empty for memory only
	Auto    bool   // automatic blocks are on
	For     time.Duration
	Max     int            // limit of active automatic blocks
	Renew   bool           // new evidence makes an automatic block longer
	Trusted []netip.Prefix // proxies that must never be blocked
	Audit   func(Action)
	Log     *slog.Logger

	// Known reports whether an address belongs to a search engine. It may be slow. A
	// block of such an address is lifted at once, because strangers can make search
	// engines send almost anything to a site.
	Known func(netip.Addr) bool
}

type entry struct {
	Block
	stopped atomic.Int64
}

// List is safe for concurrent use.
type List struct {
	opt        Options
	now        func() time.Time
	mu         sync.RWMutex
	blocks     map[netip.Addr]*entry
	exceptions []Exception

	// Visitors wait for mu, so nobody may hold it while the disk works. What has to be
	// written is noted here and done by write.
	changed bool
	actions []Action
	dropped int
	writing bool
	disk    sync.Mutex // one writer at a time, always taken before mu
}

type state struct {
	Blocks     []Block     `json:"blocks"`
	Exceptions []Exception `json:"exceptions"`
}

// Open loads the saved state. Automatic blocks are dropped when they are switched off.
func Open(opt Options) (*List, error) {
	l := &List{opt: opt, now: time.Now, blocks: map[netip.Addr]*entry{}}
	if opt.File == "" {
		return l, nil
	}
	b, err := os.ReadFile(opt.File)
	if errors.Is(err, fs.ErrNotExist) {
		return l, nil
	}
	if err != nil {
		return nil, err
	}
	var s state
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("%s is damaged, remove it to start without blocks and exceptions: %w", opt.File, err)
	}
	l.exceptions = s.Exceptions
	for _, x := range s.Blocks {
		if (x.By == "auto" && !opt.Auto) || l.protected(x.Client) {
			continue
		}
		l.blocks[x.Client] = &entry{Block: x}
	}
	l.purge(l.now())
	return l, nil
}

// Auto reports whether automatic blocks are on.
func (l *List) Auto() bool { return l.opt.Auto }

// Check returns how long the visitor stays blocked, or zero.
func (l *List) Check(client netip.Addr) time.Duration {
	l.mu.RLock()
	defer l.mu.RUnlock()
	e := l.blocks[client]
	if e == nil {
		return 0
	}
	left := e.Until.Sub(l.now())
	if left <= 0 {
		return 0
	}
	return left
}

// Stop counts one request that the block of the visitor keeps away from the site. It
// reports whether there is such a block. Call it once for each request.
func (l *List) Stop(client netip.Addr) bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	e := l.blocks[client]
	if e == nil || !e.Until.After(l.now()) {
		return false
	}
	e.stopped.Add(1)
	return true
}

// Reason returns why the visitor is blocked now, or an empty string.
func (l *List) Reason(client netip.Addr) string {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if e := l.blocks[client]; e != nil && e.Until.After(l.now()) {
		return e.Reason
	}
	return ""
}

// Enforce reacts to strong evidence and names what was done. When a planted credential
// proves that two addresses work together, both are blocked.
func (l *List) Enforce(p detect.Evidence) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.purge(now)
	result := l.auto(p.Client, p.Address, p.Reason, now)
	if p.Origin.IsValid() && p.Origin != p.Client {
		l.auto(p.Origin, p.Origin, p.Reason, now)
	}
	return result
}

func (l *List) auto(c, address netip.Addr, reason string, now time.Time) string {
	switch {
	case l.protected(c):
		return "protected"
	case l.excepted(c):
		return "exception"
	case !l.opt.Auto:
		return "would_block"
	case l.blocks[c] != nil:
		// An attacker in the false copy goes on, so the way back must not open meanwhile.
		if e := l.blocks[c]; l.opt.Renew && e.By == "auto" && e.Until.Sub(now) < l.opt.For*3/4 {
			e.Until = now.Add(l.opt.For).UTC()
			l.save()
		}
		return "blocked"
	}
	active, near := 0, 0
	var weakest *entry // the oldest block that rests on behaviour alone
	for _, e := range l.blocks {
		if e.By != "auto" {
			continue
		}
		active++
		if detect.Network(e.Client) == detect.Network(c) {
			near++
		}
		if e.Reason != detect.SigCanary && (weakest == nil || e.Since.Before(weakest.Since)) {
			weakest = e
		}
	}
	// One network must not use up all places and so protect the attackers after it.
	if near >= max(5, l.opt.Max/5) {
		l.opt.Log.Warn("many blocks in one network, visitor not blocked", "client", c.String(), "network", detect.Network(c).String())
		return "limit_reached"
	}
	if active >= l.opt.Max && reason == detect.SigCanary && weakest != nil {
		delete(l.blocks, weakest.Client)
		active--
	}
	if active >= l.opt.Max {
		l.opt.Log.Warn("limit of active blocks reached, visitor not blocked", "client", c.String(), "limit", l.opt.Max)
		return "limit_reached"
	}
	l.set(c, reason, "auto", now, l.opt.For)
	if l.opt.Known != nil {
		go func() {
			if l.opt.Known(address) {
				l.lift(c)
			}
		}()
	}
	return "blocked"
}

// lift ends an automatic block of a search engine.
func (l *List) lift(c netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if e := l.blocks[c]; e == nil || e.By != "auto" {
		return
	}
	delete(l.blocks, c)
	until := l.now().Add(UndoGrace).UTC()
	l.exceptions = append(l.exceptions, Exception{visitorRange(c), until})
	l.save()
	l.audit(Action{Action: "undo", Target: c.String(), By: "auto", Reason: "search_engine", Until: &until})
}

// Add blocks a visitor at the request of a person.
func (l *List) Add(c netip.Addr, d time.Duration) error {
	c = detect.Key(c)
	if d < time.Minute || d > MaxManual {
		return errors.New("a block must last from one minute to seven days")
	}
	defer l.Flush(personWaits)
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.purge(now)
	if l.protected(c) {
		return fmt.Errorf("%s is a private, proxy or Cloudflare address, blocking it could lock everyone out", c)
	}
	if l.excepted(c) {
		return fmt.Errorf("%s is covered by an exception, remove the exception first", c)
	}
	l.set(c, "manual", "panel", now, d)
	return nil
}

func (l *List) set(c netip.Addr, reason, by string, now time.Time, d time.Duration) {
	b := Block{Client: c, Reason: reason, By: by, Since: now.UTC(), Until: now.Add(d).UTC()}
	l.blocks[c] = &entry{Block: b}
	l.save()
	l.audit(Action{Action: "block", Target: c.String(), By: by, Reason: reason, Until: &b.Until})
}

// Undo removes a block and keeps the address exempt for a day, so that it does not
// return at once.
func (l *List) Undo(c netip.Addr) {
	defer l.Flush(personWaits)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.purge(l.now())
	if l.blocks[c] != nil {
		l.undo(c)
		l.save()
	}
}

// UndoAll removes every block.
func (l *List) UndoAll() {
	defer l.Flush(personWaits)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.purge(l.now())
	for c := range l.blocks {
		l.undo(c)
	}
	l.save()
}

func (l *List) undo(c netip.Addr) {
	delete(l.blocks, c)
	until := l.now().Add(UndoGrace).UTC()
	l.exceptions = append(l.exceptions, Exception{visitorRange(c), until})
	l.audit(Action{Action: "undo", Target: c.String(), By: "panel", Until: &until})
}

func visitorRange(c netip.Addr) netip.Prefix {
	if c.Is6() {
		return netip.PrefixFrom(c, 64)
	}
	return netip.PrefixFrom(c, 32)
}

// Except makes an exception and ends the blocks that it covers. Zero means no end.
func (l *List) Except(p netip.Prefix, d time.Duration) error {
	if d != 0 && (d < time.Minute || d > MaxManual) {
		return errors.New("an exception must last from one minute to seven days, or have no end")
	}
	p = p.Masked()
	if p.Addr().Is6() && p.Bits() > 64 { // visitors are known only by their /64
		p = netip.PrefixFrom(p.Addr(), 64).Masked()
	}
	defer l.Flush(personWaits)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.purge(l.now())
	kept := l.exceptions[:0:0]
	made := Exception{Range: p}
	if d != 0 {
		made.Until = l.now().Add(d).UTC()
	}
	for _, x := range l.exceptions {
		if x.Range != p {
			kept = append(kept, x)
		} else if d != 0 && (x.Until.IsZero() || x.Until.After(made.Until)) {
			made = x // never shorten what is already there
		}
	}
	if len(kept) >= maxExceptions {
		return errors.New("too many exceptions, remove some first")
	}
	l.exceptions = append(kept, made)
	for c := range l.blocks {
		if p.Contains(c) {
			delete(l.blocks, c)
		}
	}
	l.save()
	a := Action{Action: "except", Target: p.String(), By: "panel"}
	if !made.Until.IsZero() {
		a.Until = &made.Until
	}
	l.audit(a)
	return nil
}

// Unexcept removes an exception.
func (l *List) Unexcept(p netip.Prefix) {
	defer l.Flush(personWaits)
	l.mu.Lock()
	defer l.mu.Unlock()
	kept := l.exceptions[:0:0]
	for _, x := range l.exceptions {
		if x.Range != p {
			kept = append(kept, x)
		}
	}
	if len(kept) == len(l.exceptions) {
		return
	}
	l.exceptions = kept
	l.save()
	l.audit(Action{Action: "unexcept", Target: p.String(), By: "panel"})
}

// Snapshot returns the current blocks, newest first, and the exceptions.
func (l *List) Snapshot() ([]Block, []Exception) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.purge(l.now())
	s := l.snapshot()
	return s.Blocks, s.Exceptions
}

func (l *List) snapshot() state {
	s := state{Blocks: []Block{}, Exceptions: append([]Exception{}, l.exceptions...)}
	for _, e := range l.blocks {
		b := e.Block
		b.Stopped = e.stopped.Load()
		s.Blocks = append(s.Blocks, b)
	}
	sort.Slice(s.Blocks, func(i, j int) bool {
		if !s.Blocks[i].Since.Equal(s.Blocks[j].Since) {
			return s.Blocks[i].Since.After(s.Blocks[j].Since)
		}
		return s.Blocks[i].Client.Less(s.Blocks[j].Client)
	})
	return s
}

func (l *List) purge(now time.Time) {
	for c, e := range l.blocks {
		if !e.Until.After(now) {
			delete(l.blocks, c)
		}
	}
	kept := l.exceptions[:0:0]
	for _, x := range l.exceptions {
		if x.Until.IsZero() || x.Until.After(now) {
			kept = append(kept, x)
		}
	}
	l.exceptions = kept
}

func (l *List) excepted(c netip.Addr) bool {
	for _, x := range l.exceptions {
		if x.Range.Contains(c) {
			return true
		}
	}
	return false
}

// Exempt reports whether the owner or the rules say that this visitor must be let through.
func (l *List) Exempt(c netip.Addr) bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.protected(c) || l.excepted(c)
}

// protected lists addresses that usually stand for many people at once. Blocking one of
// them because of a missing trusted_proxies entry would lock out every visitor.
func (l *List) protected(c netip.Addr) bool {
	if !c.IsValid() || c.IsPrivate() || c.IsLoopback() || c.IsLinkLocalUnicast() || c.IsUnspecified() {
		return true
	}
	for _, ps := range [][]netip.Prefix{l.opt.Trusted, shared} {
		for _, p := range ps {
			// An IPv6 visitor is a whole /64, so compare ranges.
			if p.Overlaps(visitorRange(c)) {
				return true
			}
		}
	}
	return false
}

// Googlebot's IPv6 visitors are known only by their /64, from Google's own list.
var shared = append(cloudflare.Ranges(), netip.MustParsePrefix("2001:4860:4801::/48"))

func (l *List) audit(a Action) {
	if l.opt.Audit == nil {
		return
	}
	if len(l.actions) >= maxActions {
		l.dropped++
		return
	}
	a.Time = l.now().UTC()
	l.actions = append(l.actions, a)
	l.wake()
}

// save notes that the file is out of date.
func (l *List) save() {
	if l.opt.File != "" {
		l.changed = true
		l.wake()
	}
}

// wake starts a writer when there is none. The caller holds mu.
func (l *List) wake() {
	if l.writing {
		return
	}
	l.writing = true
	go func() {
		for l.write(true) {
		}
	}()
}

// Flush waits until everything up to now is on the disk, but no longer than limit. It
// reports whether that worked.
func (l *List) Flush(limit time.Duration) bool {
	done := make(chan struct{})
	go func() {
		l.write(false)
		close(done)
	}()
	select {
	case <-done:
		return true
	case <-time.After(limit):
		l.opt.Log.Warn("the disk is slow, blocks and exceptions are not stored yet")
		return false
	}
}

// write brings the disk up to date once. It reports false when there was nothing to do.
// The writer started by wake then ends, and the next change starts a new one.
func (l *List) write(woken bool) bool {
	l.disk.Lock()
	defer l.disk.Unlock()
	l.mu.Lock()
	if !l.changed && len(l.actions) == 0 {
		if woken {
			l.writing = false
		}
		l.mu.Unlock()
		return false
	}
	changed, actions, dropped := l.changed, l.actions, l.dropped
	l.changed, l.actions, l.dropped = false, nil, 0
	var s state
	if changed {
		s = l.snapshot()
	}
	l.mu.Unlock()

	if changed {
		if err := l.store(s); err != nil {
			l.opt.Log.Error("blocks not saved, they will be lost after a restart", "error", err)
		}
	}
	for _, a := range actions {
		l.opt.Audit(a)
	}
	if dropped > 0 {
		l.opt.Log.Error("the disk is too slow, so some actions are missing in the audit log", "missing", dropped)
	}
	return true
}

// store replaces the file in one step. After a failure protection goes on in memory.
func (l *List) store(s state) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := l.opt.File + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, l.opt.File)
}
