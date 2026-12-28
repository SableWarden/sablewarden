package decoy

import (
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"regexp"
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

// place is a name that render should have filled in.
var place = regexp.MustCompile(`\{\w+\}`)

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
		if name != x.Path || !ok || hit.Origin != visitor || !strings.Contains(body, "/fake-admin") || place.MatchString(body) {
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

func TestDecoysDifferBetweenInstallations(t *testing.T) {
	visitor := netip.MustParseAddr("203.0.113.9")
	seen := map[string]map[string]bool{}
	for i := range 40 {
		m, err := canary.New([]byte(strings.Repeat(string(rune('A'+i)), 32)))
		if err != nil {
			t.Fatal(err)
		}
		s, _ := New(m, "/fake-admin", nil)
		for _, p := range []string{"/.env", "/.git/config", "/backup.sql", "/wp-config.php.bak", "/fake-admin"} {
			w := httptest.NewRecorder()
			s.Serve(w, httptest.NewRequest("GET", p, nil), s.Match(p), visitor)
			body := w.Body.String()
			hit, ok := m.Find(body)
			if place.MatchString(body) || p != "/fake-admin" && (!ok || hit.Origin != visitor) {
				t.Fatalf("%s: %s", p, body)
			}
			if seen[p] == nil {
				seen[p] = map[string]bool{}
			}
			// Without the credentials, so that only the names are compared.
			for _, k := range canary.Kinds {
				body = strings.ReplaceAll(body, m.Token(k, visitor), "")
			}
			if p != "/.env" && p != "/.git/config" { // these two hold other random text
				seen[p][body] = true
			} else {
				seen[p][strings.Join(names.FindAllString(body, -1), " ")] = true
			}
		}
	}
	for p, bodies := range seen {
		if len(bodies) < 10 {
			t.Errorf("%s has only %d forms in 40 installations", p, len(bodies))
		}
	}
}

// names are the keys of a settings file, or the address in a git configuration.
var names = regexp.MustCompile(`(?m)^\w+=|//\S+`)
