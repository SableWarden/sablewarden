// Package watch joins findings from many addresses into attacks and says what usually
// comes next. Every link comes from a fixed rule and can be explained.
package watch

import (
	"net/netip"
	"sort"
	"time"

	"github.com/SableWarden/sablewarden/internal/detect"
)

// Active is how long after its last finding an attack still counts as going on.
const Active = time.Hour

// together is the longest pause between two findings joined by behaviour alone.
const together = time.Hour

// Why an address belongs to an attack, from the strongest reason to the weakest.
const (
	ByCredential = "same_planted_credential" // proof
	ByTool       = "same_attack_tool"        // probable
	ByNetwork    = "same_network_and_program"
	Alone        = "only_address"
)

var strength = map[string]int{Alone: 0, ByNetwork: 1, ByTool: 2, ByCredential: 3}

// Stage is how far an attack got.
type Stage int

// The stages in the order in which automated attacks go through them.
const (
	Looking Stage = iota + 1 // scans the site
	Taking                   // opened files with planted secrets
	Using                    // used a planted secret
)

// Attack is a group of addresses that very probably belong together.
type Attack struct {
	Members     []Member       // in the order of their first finding
	Events      []detect.Event // oldest first
	Stage       Stage
	Level       string // the worst one
	First, Last time.Time
}

// Member is one address of an attack.
type Member struct {
	Client string
	Why    string
	Level  string // the worst one
	Score  int
	First  time.Time
	Last   time.Time
}

// Going reports whether the attack had a finding a short time ago.
func (a Attack) Going(now time.Time) bool { return now.Sub(a.Last) < Active }

// Has reports whether the address belongs to the attack.
func (a Attack) Has(client string) bool {
	for _, m := range a.Members {
		if m.Client == client {
			return true
		}
	}
	return false
}

// Group finds the attacks in the findings of each address, oldest first. An address
// alone is an attack only when its risk is high. The worst attack comes first.
func Group(recent map[string][]detect.Event) []Attack {
	g := groups{parent: map[string]string{}, why: map[string]string{}}
	similar := map[string][]detect.Event{}
	for client, events := range recent {
		for _, e := range events {
			// An unconfirmed credential is no link: a forged page can make an innocent
			// visitor send it, and that visitor must not be blocked with the attacker.
			if e.LinkedTo != "" && e.Signal == detect.SigCanary {
				g.join(client, e.LinkedTo, ByCredential)
			}
			if e.UserAgent == "" {
				continue
			}
			if detect.AgentUA(e.UserAgent) {
				similar[ByTool+" "+e.UserAgent] = append(similar[ByTool+" "+e.UserAgent], e)
			}
			if n := network(client); n != "" {
				similar[ByNetwork+" "+n+" "+e.UserAgent] = append(similar[ByNetwork+" "+n+" "+e.UserAgent], e)
			}
		}
	}
	for key, events := range similar {
		why := ByNetwork
		if key[:len(ByTool)] == ByTool {
			why = ByTool
		}
		oldestFirst(events)
		for i := 1; i < len(events); i++ {
			if a, b := events[i-1], events[i]; a.Client != b.Client && b.Time.Sub(a.Time) <= together {
				g.join(a.Client, b.Client, why)
			}
		}
	}
	found := map[string]*Attack{}
	for client, events := range recent {
		if len(events) == 0 {
			continue
		}
		root := g.find(client)
		a := found[root]
		if a == nil {
			a = &Attack{}
			found[root] = a
		}
		a.add(client, g.why[client], events)
	}
	var out []Attack
	for _, a := range found {
		if len(a.Members) < 2 && a.Level != "high" {
			continue
		}
		oldestFirst(a.Events)
		sort.Slice(a.Members, func(i, j int) bool {
			x, y := a.Members[i], a.Members[j]
			if !x.First.Equal(y.First) {
				return x.First.Before(y.First)
			}
			return x.Client < y.Client
		})
		out = append(out, *a)
	}
	// The worst first, so that harmless noise cannot push a real attack out of sight.
	sort.Slice(out, func(i, j int) bool {
		if x, y := detect.Rank(out[i].Level), detect.Rank(out[j].Level); x != y {
			return x > y
		}
		if !out[i].Last.Equal(out[j].Last) {
			return out[i].Last.After(out[j].Last)
		}
		return out[i].Members[0].Client < out[j].Members[0].Client
	})
	return out
}

func (a *Attack) add(client, why string, events []detect.Event) {
	if why == "" {
		why = Alone
	}
	m := Member{Client: client, Why: why, First: events[0].Time, Last: events[0].Time}
	for _, e := range events {
		if e.Score > m.Score || m.Level == "" {
			m.Level, m.Score = e.Level, e.Score
		}
		if e.Time.Before(m.First) {
			m.First = e.Time
		}
		if e.Time.After(m.Last) {
			m.Last = e.Time
		}
		a.Stage = max(a.Stage, stage(e))
	}
	if detect.Rank(m.Level) > detect.Rank(a.Level) {
		a.Level = m.Level
	}
	if len(a.Members) == 0 || m.First.Before(a.First) {
		a.First = m.First
	}
	if m.Last.After(a.Last) {
		a.Last = m.Last
	}
	a.Members = append(a.Members, m)
	a.Events = append(a.Events, events...)
}

func stage(e detect.Event) Stage {
	s := Looking
	for _, name := range append([]string{e.Signal}, e.Signals...) {
		switch name {
		case detect.SigCanary:
			return Using
		case detect.SigDecoy:
			s = Taking
		}
	}
	return s
}

func oldestFirst(events []detect.Event) {
	sort.SliceStable(events, func(i, j int) bool {
		if !events[i].Time.Equal(events[j].Time) {
			return events[i].Time.Before(events[j].Time)
		}
		return events[i].Client < events[j].Client
	})
}

// network is the part of an address that one provider usually gives to one customer.
func network(client string) string {
	a, err := netip.ParseAddr(client)
	if err != nil {
		return ""
	}
	bits := 24
	if a.Is6() {
		bits = 48
	}
	p, _ := a.Prefix(bits)
	return p.String()
}

// groups is a union of addresses that also remembers the best reason for each of them.
type groups struct{ parent, why map[string]string }

func (g groups) find(x string) string {
	for g.parent[x] != "" {
		if up := g.parent[g.parent[x]]; up != "" {
			g.parent[x] = up
		}
		x = g.parent[x]
	}
	return x
}

func (g groups) join(a, b, why string) {
	for _, x := range []string{a, b} {
		if strength[why] > strength[g.why[x]] {
			g.why[x] = why
		}
	}
	if a, b = g.find(a), g.find(b); a != b {
		g.parent[a] = b
	}
}
