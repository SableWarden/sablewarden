package decoy

import (
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/SableWarden/sablewarden/internal/canary"
)

func set(t *testing.T, disabled ...string) *Set {
	t.Helper()
	m, err := canary.New([]byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(m, "/fake-admin", disabled)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestCatalogLeadsBack(t *testing.T) {
	visitor := netip.MustParseAddr("203.0.113.9")
	s := set(t)
	for _, x := range catalog {
		if s.Match(x.Path) != "" {
			t.Errorf("%s is on before anyone chose it", x.Path)
		}
		if err := s.Add(x.Path); err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		name := s.Match(x.Path)
		s.Serve(w, httptest.NewRequest("GET", x.Path, nil), name, visitor)
		body := w.Body.String()
		hit, ok := s.minter.Find(body)
		if name != x.Path || !ok || hit.Origin != visitor || !strings.Contains(body, "/fake-admin") || strings.Contains(body, "{panel}") || strings.Contains(body, "_password}") || strings.Contains(body, "{api_key}") {
			t.Errorf("%s: %s", x.Path, body)
		}
	}
	if len(s.Offers()) != 0 {
		t.Error("everything is on, but something is offered")
	}
}

func TestChoiceIsKept(t *testing.T) {
	file := filepath.Join(t.TempDir(), "decoys.json")
	s := set(t)
	if err := s.Open(file); err != nil {
		t.Fatal(err)
	}
	if s.Add("/index.html") == nil {
		t.Error("a path outside the list was accepted")
	}
	s.Add("/dump.sql")
	s.Add("/.mcp.json")
	s.Remove("/dump.sql")
	s = set(t)
	s.Open(file)
	if _, added := s.Active(); !slices.Equal(added, []string{"/.mcp.json"}) || s.Match("/.mcp.json") == "" || s.Match("/dump.sql") != "" {
		t.Errorf("after a restart: %v", added)
	}
	s = set(t, "/.mcp.json") // the configuration wins
	s.Open(file)
	if s.Match("/.mcp.json") != "" || s.Add("/.mcp.json") == nil {
		t.Error("a disabled decoy is on")
	}
	if slices.ContainsFunc(s.Offers(), func(o Offer) bool { return o.Path == "/.mcp.json" }) {
		t.Error("a disabled decoy is offered")
	}
}

func TestMissed(t *testing.T) {
	s := set(t)
	s.Missed("/dump.sql")
	s.Missed("/dump.sql")
	s.Missed("/anything")
	for _, o := range s.Offers() {
		if want := map[string]int{"/dump.sql": 2}[o.Path]; o.Asked != want {
			t.Errorf("%s: %d", o.Path, o.Asked)
		}
	}
}
