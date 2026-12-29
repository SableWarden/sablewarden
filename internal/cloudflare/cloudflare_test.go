package cloudflare

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func setup(t *testing.T, f *Fake) (*Client, context.Context) {
	f.Token, f.Name = "good", "example.com"
	if f.Level == "" {
		f.Level = "low"
	}
	if f.Sets == nil {
		f.Sets = map[string][]Rule{}
	}
	s := httptest.NewServer(f)
	t.Cleanup(s.Close)
	c := New(Options{Token: "good", Host: "shop.example.com", Rate: 30, Base: s.URL, File: filepath.Join(t.TempDir(), "cloudflare.json")})
	return c, t.Context()
}

func states(s Status) string {
	var out []string
	for _, r := range s.Rules {
		out = append(out, r.State)
	}
	return strings.Join(out, " ")
}

func TestAddAndRemove(t *testing.T) {
	f := &Fake{}
	c, ctx := setup(t, f)
	s, err := c.Status(ctx)
	if err != nil || s.Zone != "example.com" || states(s) != "missing missing missing" || s.Digest == "" || f.Writes != 0 {
		t.Fatal(s, err, f.Writes)
	}
	if _, err := c.Add(ctx, "something else"); !errors.Is(err, ErrChanged) || f.Writes != 0 {
		t.Fatal("a change that nobody saw was made", err)
	}
	if s, err = c.Add(ctx, s.Digest); err != nil || states(s) != "active active active" {
		t.Fatal(states(s), err)
	}
	if s, err = c.Status(ctx); err != nil || states(s) != "active active active" || s.Digest != "" {
		t.Fatal(states(s), err)
	}
	if n := f.Writes; n != 3 {
		t.Error(n, "writes")
	}
	if _, err = c.Add(ctx, ""); err != nil || f.Writes != 3 {
		t.Error("a second press did something", err)
	}
	if err := c.Remove(ctx); err != nil || len(f.Sets[custom])+len(f.Sets[limits]) != 0 {
		t.Error(f.Sets, err)
	}
}

// The site is shop.example.com, so the first name that is asked for is not the domain.
func TestDomainBecomesActive(t *testing.T) {
	f := &Fake{Status: "pending"}
	c, ctx := setup(t, f)
	for _, step := range []struct {
		status  string
		paused  bool
		pending bool
	}{{"pending", false, true}, {"active", true, true}, {"active", false, false}} {
		f.Status, f.Paused = step.status, step.paused
		if s, err := c.Status(ctx); err != nil || s.Pending != step.pending || s.Zone != "example.com" {
			t.Errorf("%+v: pending %v, %v", step, s.Pending, err)
		}
	}
}

func TestForeignRulesStay(t *testing.T) {
	theirs := map[string][]Rule{
		custom: {{ID: "a", Ref: "a", Action: "skip", Expression: "true", Description: "SableWarden: a copy by hand"}, {ID: "b", Ref: "b", Action: "block", Expression: "ip.src eq 192.0.2.1"}},
		limits: {{ID: "c", Ref: "c", Action: "block", Expression: "true", RateLimit: &RateLimit{Period: 10}}},
	}
	f := &Fake{Sets: map[string][]Rule{custom: append([]Rule(nil), theirs[custom]...), limits: append([]Rule(nil), theirs[limits]...)}}
	c, ctx := setup(t, f)
	s, _ := c.Status(ctx)
	// The only limit of the free plan is taken. The other two rules are still added.
	s, err := c.Add(ctx, s.Digest)
	if !errors.Is(err, ErrRefused) || states(s) != "active active missing" || !strings.Contains(s.Rules[2].Detail, "exceeded") {
		t.Fatal(states(s), err)
	}
	if !reflect.DeepEqual(f.Sets[custom][:2], theirs[custom]) || !reflect.DeepEqual(f.Sets[limits], theirs[limits]) {
		t.Error("rules of the owner were changed", f.Sets)
	}
	if err := c.Remove(ctx); err != nil || !reflect.DeepEqual(f.Sets, theirs) {
		t.Error("rules of the owner were changed", f.Sets, err)
	}
}

func TestOwnerChangedOurRules(t *testing.T) {
	f := &Fake{}
	c, ctx := setup(t, f)
	s, _ := c.Status(ctx)
	c.Add(ctx, s.Digest)
	off := false
	f.Sets[custom][0].Enabled = &off
	f.Sets[custom][1].Action = "log"
	s, _ = c.Status(ctx)
	if states(s) != "turned_off different active" {
		t.Fatal(states(s))
	}
	if s, err := c.Add(ctx, s.Digest); err != nil || states(s) != "turned_off active active" || *f.Sets[custom][0].Enabled {
		t.Error(states(s), err)
	}
}

func TestHeavyAttack(t *testing.T) {
	f := &Fake{Level: "high"}
	c, ctx := setup(t, f)
	for range 2 { // a second press must not forget the level from before
		if err := c.Attack(ctx, true); err != nil || f.Level != "under_attack" {
			t.Fatal(f.Level, err)
		}
	}
	if s, _ := c.Status(ctx); !s.Attack {
		t.Error("not shown")
	}
	if err := c.Attack(ctx, false); err != nil || f.Level != "high" {
		t.Error(f.Level, err)
	}
	f.Level = "under_attack" // turned on by hand at Cloudflare
	c.opt.File = filepath.Join(t.TempDir(), "none")
	if err := c.Attack(ctx, false); err != nil || f.Level != "medium" {
		t.Error(f.Level, err)
	}
	c.opt.File = filepath.Join(t.TempDir(), "no", "folder")
	if err := c.Attack(ctx, true); err == nil || f.Level != "medium" {
		t.Error("turned on without a way back", f.Level)
	}
}

func TestProblems(t *testing.T) {
	f := &Fake{Deny: "settings"}
	c, ctx := setup(t, f)
	if s, err := c.Status(ctx); err != nil || s.Level != "" || len(s.Rules) != 3 {
		t.Error("rules need only their own permission", err)
	}
	f.Deny = "rulesets"
	if _, err := c.Status(ctx); !errors.Is(err, ErrToken) {
		t.Error(err)
	}
	f.Deny, f.Token = "", "other"
	if _, err := c.Status(ctx); !errors.Is(err, ErrToken) || strings.Contains(err.Error(), "good") {
		t.Error(err)
	}
	f.Token, f.Name = "good", "other.example"
	c.zone = nil
	if _, err := c.Status(ctx); !errors.Is(err, ErrZone) {
		t.Error(err)
	}
	leaked := false
	thief := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { leaked = r.Header.Get("Authorization") != "" }))
	defer thief.Close()
	moved := httptest.NewServer(http.RedirectHandler(thief.URL, http.StatusTemporaryRedirect))
	defer moved.Close()
	c.opt.Base = moved.URL
	if _, err := c.Status(ctx); !errors.Is(err, ErrOther) || leaked {
		t.Error("followed a redirect", err, leaked)
	}
	c.opt.Base = "http://127.0.0.1:1"
	if _, err := c.Status(ctx); !errors.Is(err, ErrReach) || strings.Contains(err.Error(), "good") {
		t.Error(err)
	}
}

func TestRulesFitTheFreePlan(t *testing.T) {
	count := map[string]int{}
	for _, r := range Rules(30) {
		count[r.Phase]++
		if len(r.Expression) > 4096 || strings.Contains(r.Expression, " matches ") {
			t.Error(r.Ref, "is not accepted on the free plan")
		}
	}
	if count[custom] > 5 || count[limits] > 1 {
		t.Error(count)
	}
	if len(Rules(0)) != 2 {
		t.Error("an owner without a limit got one")
	}
}
