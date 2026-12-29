package cloudflare

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
)

// Fake answers like the API of Cloudflare for one domain on the free plan. Tests and
// screenshots use it, because they must not depend on an account.
type Fake struct {
	mu     sync.Mutex
	Token  string
	Name   string
	Level  string
	Sets   map[string][]Rule // by phase
	Writes int
	Deny   string // part of a path that the token may not use
	Status string // of the domain, active when empty
	Paused bool
	last   int
}

// FakeZone is the id of its domain.
const FakeZone = "0123456789abcdef0123456789abcdef"

func (f *Fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	answer := func(status int, result any, problem string, code int) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		errs := []map[string]any{}
		if problem != "" {
			errs = append(errs, map[string]any{"code": code, "message": problem})
		}
		json.NewEncoder(w).Encode(map[string]any{"success": problem == "", "errors": errs, "messages": []any{}, "result": result})
	}
	if r.Header.Get("Authorization") != "Bearer "+f.Token || f.Deny != "" && strings.Contains(r.URL.Path, f.Deny) {
		answer(403, nil, "Authentication error", 10000)
		return
	}
	domain := map[string]any{"id": FakeZone, "name": f.Name, "status": cmp.Or(f.Status, "active"), "paused": f.Paused, "plan": map[string]any{"name": "Free Website"}}
	if r.Method != http.MethodGet {
		f.Writes++
	}
	if r.URL.Path == "/zones" {
		found := []any{}
		if r.URL.Query().Get("name") == f.Name {
			found = append(found, domain)
		}
		answer(200, found, "", 0)
		return
	}
	rest, ok := strings.CutPrefix(r.URL.Path, "/zones/"+FakeZone)
	if !ok {
		answer(404, nil, "not found", 7003)
		return
	}
	limit := map[string]int{custom: 5, limits: 1}
	show := func(phase string) map[string]any {
		return map[string]any{"id": "set-" + phase, "phase": phase, "kind": "zone", "rules": f.Sets[phase]}
	}
	add := func(phase string, rule Rule) bool {
		if len(f.Sets[phase]) >= limit[phase] {
			answer(403, nil, fmt.Sprintf("exceeded maximum number of rules in the phase %s: %d out of %d", phase, len(f.Sets[phase])+1, limit[phase]), 50001)
			return false
		}
		f.last++
		rule.ID = fmt.Sprintf("rule-%d", f.last)
		if rule.Enabled == nil {
			on := true
			rule.Enabled = &on
		}
		f.Sets[phase] = append(f.Sets[phase], rule)
		return true
	}
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	switch {
	case rest == "":
		answer(200, domain, "", 0)
	case rest == "/settings/security_level":
		if r.Method == http.MethodPatch {
			var in struct{ Value string }
			json.NewDecoder(r.Body).Decode(&in)
			f.Level = in.Value
		}
		answer(200, map[string]any{"id": "security_level", "value": f.Level}, "", 0)
	case r.Method == http.MethodGet && len(parts) == 4 && parts[1] == "phases":
		if _, ok := f.Sets[parts[2]]; !ok {
			answer(404, nil, "could not find entrypoint ruleset in the "+parts[2]+" phase", 10003)
			return
		}
		answer(200, show(parts[2]), "", 0)
	case r.Method == http.MethodPost && rest == "/rulesets":
		var in struct {
			Phase, Kind string
			Rules       []Rule
		}
		json.NewDecoder(r.Body).Decode(&in)
		if _, ok := f.Sets[in.Phase]; ok || in.Kind != "zone" {
			answer(400, nil, "a similar configuration already exists", 20217)
			return
		}
		for _, rule := range in.Rules {
			if !add(in.Phase, rule) {
				return
			}
		}
		answer(200, show(in.Phase), "", 0)
	case len(parts) >= 3 && parts[0] == "rulesets" && parts[2] == "rules":
		phase := strings.TrimPrefix(parts[1], "set-")
		var in Rule
		json.NewDecoder(r.Body).Decode(&in)
		if r.Method == http.MethodPost {
			if add(phase, in) {
				answer(200, show(phase), "", 0)
			}
			return
		}
		i := -1
		if len(parts) == 4 {
			i = slices.IndexFunc(f.Sets[phase], func(x Rule) bool { return x.ID == parts[3] })
		}
		if i < 0 {
			answer(404, nil, "rule not found", 10004)
			return
		}
		if r.Method == http.MethodDelete {
			f.Sets[phase] = slices.Delete(f.Sets[phase], i, i+1)
		} else {
			in.ID, in.Enabled = parts[3], f.Sets[phase][i].Enabled
			f.Sets[phase][i] = in
		}
		answer(200, show(phase), "", 0)
	default:
		answer(404, nil, "no route", 7000)
	}
}
