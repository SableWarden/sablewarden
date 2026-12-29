package cloudflare

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

// Timeout is enough for all requests of one page.
const Timeout = 20 * time.Second

const maxAnswer = 8 << 20

// TokenPage opens Cloudflare's form for a new token with the permissions filled in. The
// owner still has to compare them, choose the domain and press the button there.
const TokenPage = "https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=%5B%7B%22key%22%3A%22zone%22%2C%22type%22%3A%22read%22%7D%2C%7B%22key%22%3A%22zone_waf%22%2C%22type%22%3A%22edit%22%7D%2C%7B%22key%22%3A%22zone_settings%22%2C%22type%22%3A%22edit%22%7D%5D&accountId=*&zoneId=all&name=SableWarden"

// Errors shown to the owner. The panel translates them.
var (
	ErrToken   = errors.New("Cloudflare rejected the token, or the token lacks a permission")
	ErrZone    = errors.New("the token does not give access to the domain of this site")
	ErrReach   = errors.New("Cloudflare could not be reached")
	ErrRefused = errors.New("Cloudflare refused the change")
	ErrBusy    = errors.New("Cloudflare is busy or limits the number of requests, try again later")
	ErrChanged = errors.New("the rules have changed since you looked, check them again")
	ErrOther   = errors.New("Cloudflare gave an unexpected answer")
)

// Options configures a Client.
type Options struct {
	Token string
	Zone  string // id of the domain at Cloudflare, found by Host when empty
	Host  string // of the protected site
	Rate  int    // requests a second for one visitor, 0 for no limit
	File  string // keeps the security level to go back to

	Base string // of the API, only for tests
}

// Client talks to the API of Cloudflare.
type Client struct {
	opt   Options
	rules []Rule
	http  *http.Client

	mu   sync.Mutex // one change at a time
	zone *zone
}

type zone struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
	Paused bool   `json:"paused"`
	Plan   struct {
		Name string `json:"name"`
	} `json:"plan"`
}

// New returns a client. It sends nothing yet.
func New(o Options) *Client {
	if o.Base == "" {
		o.Base = "https://api.cloudflare.com/client/v4"
	}
	return &Client{opt: o, rules: Rules(o.Rate), http: &http.Client{
		// The token must never follow a redirect to another place.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// States of a rule.
const (
	Missing = "missing"
	Active  = "active"
	Differs = "different" // changed by hand, or from another version of SableWarden
	Off     = "turned_off"
)

// Status is what the owner sees before a decision.
type Status struct {
	Zone, Plan string
	Pending    bool // the domain is not active at Cloudflare, or paused
	Rules      []RuleStatus
	Attack     bool   // the mode for heavy attacks is on
	Level      string // empty when the token may not read it
	Direct     bool   // the name of the site leads past Cloudflare
	Digest     string // of the changes that Add would make, empty when there are none
}

// RuleStatus is one of our rules and what became of it.
type RuleStatus struct {
	Rule
	State  string
	Detail string // why Cloudflare refused it

	id, set string
}

// Present reports whether any of our rules is in the account.
func (s Status) Present() bool {
	return slices.ContainsFunc(s.Rules, func(r RuleStatus) bool { return r.State != Missing })
}

type ruleset struct {
	ID    string `json:"id"`
	Rules []Rule `json:"rules"`
}

// Status reads the account and changes nothing.
func (c *Client) Status(ctx context.Context) (Status, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, err := c.status(ctx)
	if err != nil {
		return s, err
	}
	var level struct{ Value string }
	if err := c.call(ctx, http.MethodGet, c.path("/settings/security_level"), nil, &level); err == nil {
		s.Level, s.Attack = level.Value, level.Value == underAttack
	} else if !errors.Is(err, ErrToken) {
		return s, err
	}
	s.Direct = c.direct(ctx)
	return s, nil
}

func (c *Client) status(ctx context.Context) (Status, error) {
	if err := c.find(ctx); err != nil {
		return Status{}, err
	}
	s := Status{Zone: c.zone.Name, Plan: c.zone.Plan.Name, Pending: c.zone.Status != "active" || c.zone.Paused}
	sets := map[string]ruleset{}
	for _, phase := range []string{custom, limits} {
		var set ruleset
		if err := c.call(ctx, http.MethodGet, c.path("/rulesets/phases/"+phase+"/entrypoint"), nil, &set); err != nil && !errors.Is(err, errMissing) {
			return s, err
		}
		sets[phase] = set
	}
	var open []any
	for _, want := range c.rules {
		r := RuleStatus{Rule: want, State: Missing, set: sets[want.Phase].ID}
		for _, have := range sets[want.Phase].Rules {
			if have.Ref != want.Ref {
				continue
			}
			r.id = have.ID
			switch {
			case have.Enabled != nil && !*have.Enabled:
				r.State = Off
			case same(have, want):
				r.State = Active
			default:
				r.State = Differs
			}
		}
		if r.State == Missing || r.State == Differs {
			open = append(open, r.State, want)
		}
		s.Rules = append(s.Rules, r)
	}
	if len(open) > 0 {
		b, _ := json.Marshal([]any{c.zone.ID, open})
		sum := sha256.Sum256(b)
		s.Digest = hex.EncodeToString(sum[:])
	}
	return s, nil
}

func same(have, want Rule) bool {
	if have.Action != want.Action || strings.TrimSpace(have.Expression) != want.Expression || (have.RateLimit == nil) != (want.RateLimit == nil) {
		return false
	}
	if want.RateLimit == nil {
		return true
	}
	a, b := *have.RateLimit, *want.RateLimit
	sorted := func(s []string) []string { return slices.Sorted(slices.Values(s)) }
	return a.Period == b.Period && a.Requests == b.Requests && a.Timeout == b.Timeout && slices.Equal(sorted(a.Characteristics), sorted(b.Characteristics))
}

// Add puts the missing rules into the account and brings changed ones back to our form.
// digest says what the owner has seen. Rules that the owner turned off stay off. A rule
// that Cloudflare refuses does not stop the others: its Detail says why.
func (c *Client) Add(ctx context.Context, digest string) (Status, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, err := c.status(ctx)
	if err != nil {
		return s, err
	}
	if digest != s.Digest {
		return s, ErrChanged
	}
	var refused error
	for i := range s.Rules {
		r := &s.Rules[i]
		var err error
		switch {
		case r.State == Differs:
			err = c.call(ctx, http.MethodPatch, c.path("/rulesets/"+r.set+"/rules/"+r.id), r.Rule, nil)
		case r.State == Missing && r.set != "":
			err = c.call(ctx, http.MethodPost, c.path("/rulesets/"+r.set+"/rules"), r.Rule, nil)
		case r.State == Missing:
			// Creating fails when somebody else was faster. Replacing would delete their rules.
			var set ruleset
			err = c.call(ctx, http.MethodPost, c.path("/rulesets"), map[string]any{
				"name": "default", "kind": "zone", "phase": r.Phase, "rules": []Rule{r.Rule}}, &set)
			for j := range s.Rules {
				if s.Rules[j].Phase == r.Phase {
					s.Rules[j].set = set.ID
				}
			}
		default:
			continue
		}
		var no *refusal
		switch {
		case errors.As(err, &no):
			r.Detail, refused = no.text, err
		case err != nil:
			return s, err
		default:
			r.State = Active
		}
	}
	return s, refused
}

// Remove takes all our rules out of the account and nothing else.
func (c *Client) Remove(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.find(ctx); err != nil {
		return err
	}
	for _, phase := range []string{custom, limits} {
		var set ruleset
		err := c.call(ctx, http.MethodGet, c.path("/rulesets/phases/"+phase+"/entrypoint"), nil, &set)
		if errors.Is(err, errMissing) {
			continue
		}
		if err != nil {
			return err
		}
		for _, r := range set.Rules {
			if !slices.Contains([]string{RefTools, RefText, RefFlood}, r.Ref) {
				continue
			}
			if err := c.call(ctx, http.MethodDelete, c.path("/rulesets/"+set.ID+"/rules/"+r.ID), nil, nil); err != nil && !errors.Is(err, errMissing) {
				return err
			}
		}
	}
	return nil
}

const underAttack = "under_attack"

// Attack turns the mode for heavy attacks on or off. Every visitor then passes a check in
// the browser first. Turning it off brings back the level from before.
func (c *Client) Attack(ctx context.Context, on bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.find(ctx); err != nil {
		return err
	}
	path := c.path("/settings/security_level")
	var level struct{ Value string }
	if err := c.call(ctx, http.MethodGet, path, nil, &level); err != nil {
		return err
	}
	if on == (level.Value == underAttack) {
		return nil
	}
	next := underAttack
	if on {
		b, _ := json.Marshal(map[string]string{"zone": c.zone.ID, "level": level.Value})
		if err := os.WriteFile(c.opt.File, b, 0o600); err != nil {
			return fmt.Errorf("the present level could not be saved, so nothing was changed: %w", err)
		}
	} else {
		var before struct{ Zone, Level string }
		next = "medium" // the default of Cloudflare
		b, err := os.ReadFile(c.opt.File)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if json.Unmarshal(b, &before) == nil && before.Zone == c.zone.ID && slices.Contains([]string{"off", "essentially_off", "low", "medium", "high"}, before.Level) {
			next = before.Level
		}
	}
	return c.call(ctx, http.MethodPatch, path, map[string]string{"value": next}, nil)
}

// find asks for the domain once. A site at shop.example.com usually belongs to the domain
// example.com, so parts are taken off the front until Cloudflare knows the name.
func (c *Client) find(ctx context.Context) error {
	if c.zone != nil && c.opt.Zone == "" && c.zone.Status == "active" && !c.zone.Paused {
		return nil
	}
	if c.opt.Zone != "" {
		var z zone
		if err := c.call(ctx, http.MethodGet, "/zones/"+c.opt.Zone, nil, &z); err != nil {
			if errors.Is(err, errMissing) {
				return ErrZone
			}
			return err
		}
		z.ID = c.opt.Zone
		c.zone = &z
		return nil
	}
	var found *zone // not the one from before, which may be out of date
	for name := c.opt.Host; strings.Contains(name, "."); _, name, _ = strings.Cut(name, ".") {
		var zones []zone
		if err := c.call(ctx, http.MethodGet, "/zones?name="+url.QueryEscape(name), nil, &zones); err != nil {
			return err
		}
		for _, z := range zones {
			if z.Name == name && id(z.ID) && (found == nil || found.Status != "active") {
				found = &z
			}
		}
		if found != nil {
			c.zone = found
			return nil
		}
	}
	return ErrZone
}

// id accepts only what Cloudflare uses as an identifier.
func id(s string) bool {
	_, err := hex.DecodeString(s)
	return err == nil && len(s) == 32
}

// ValidZone reports whether a zone id has the right form.
func ValidZone(s string) bool { return id(s) }

func (c *Client) path(rest string) string { return "/zones/" + c.zone.ID + rest }

// direct reports whether the name of the site leads to an address outside Cloudflare. Then
// the rules are of no use. When the name is not found, it says nothing.
func (c *Client) direct(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if c.opt.Host == "" {
		return false
	}
	found, err := net.DefaultResolver.LookupNetIP(ctx, "ip", c.opt.Host)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(found, func(a netip.Addr) bool {
		a = a.Unmap()
		return !Includes(a) && a.IsGlobalUnicast() && !a.IsPrivate()
	})
}

var errMissing = errors.New("not found at Cloudflare")

// refusal is an answer of Cloudflare that explains what is wrong with a change.
type refusal struct{ text string }

func (r *refusal) Error() string { return ErrRefused.Error() + ": " + r.text }
func (r *refusal) Unwrap() error { return ErrRefused }

func (c *Client) call(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.opt.Base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.opt.Token)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrReach, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if err != nil {
		return fmt.Errorf("%w: %w", ErrReach, err)
	}
	var answer struct {
		Success bool
		Errors  []struct {
			Code    int
			Message string
		}
		Result json.RawMessage
	}
	bad := json.Unmarshal(raw, &answer)
	var texts []string
	for _, e := range answer.Errors {
		if e.Code == 6003 || e.Code == 9109 || e.Code == 10000 { // malformed or unknown token, no permission
			return ErrToken
		}
		texts = append(texts, e.Message)
	}
	text := []rune(strings.Join(texts, " "))
	text = text[:min(len(text), 500)]
	switch code := resp.StatusCode; {
	case code == http.StatusForbidden && method != http.MethodGet && len(text) > 0: // such as a limit of the plan
		return &refusal{string(text)}
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		return ErrToken
	case code == http.StatusNotFound:
		return errMissing
	case code == http.StatusTooManyRequests || code >= 500:
		return fmt.Errorf("%w (status %d)", ErrBusy, code)
	case code >= 400 && method != http.MethodGet:
		return &refusal{string(text)}
	case code == http.StatusNoContent && method == http.MethodDelete:
		return nil
	case code != http.StatusOK || bad != nil || !answer.Success:
		return fmt.Errorf("%w (status %d) %s", ErrOther, code, string(text))
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(answer.Result, out); err != nil {
		return fmt.Errorf("%w: %w", ErrOther, err)
	}
	return nil
}
