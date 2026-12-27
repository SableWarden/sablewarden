package plan

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/SableWarden/sablewarden/internal/decoy"
)

func look(t *testing.T, app http.HandlerFunc, paths ...string) (*Look, error) {
	t.Helper()
	s := httptest.NewServer(app)
	defer s.Close()
	u, _ := url.Parse(s.URL)
	site, _ := url.Parse("https://shop.example")
	return New(u, site).Look(context.Background(), paths)
}

func TestFree(t *testing.T) {
	paths := []string{"/dump.sql", "/.mcp.json"}
	for name, c := range map[string]struct {
		app  http.HandlerFunc
		used []string
	}{
		"plain 404": {func(w http.ResponseWriter, r *http.Request) {
			if r.Host != "shop.example" || r.Header.Get("X-Forwarded-Proto") != "https" {
				t.Error("the application was not asked as the site")
			}
			http.NotFound(w, r)
		}, nil},
		"one page for everything": {func(w http.ResponseWriter, r *http.Request) { fmt.Fprintf(w, "app, you asked for %s", r.URL.Path) }, nil},
		"redirect to the login": {func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.Path), 302)
		}, nil},
		"hidden files are refused": {func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(map[bool]int{true: 403, false: 404}[strings.HasPrefix(r.URL.Path, "/.")])
		}, nil},
		"a real file": {func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/dump.sql" {
				io.WriteString(w, "real")
				return
			}
			io.WriteString(w, "app")
		}, []string{"/dump.sql"}},
		"behind a login": {func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(map[bool]int{true: 401, false: 404}[r.URL.Path == "/dump.sql"])
		}, []string{"/dump.sql"}},
		"an error": {func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(map[bool]int{true: 200, false: 500}[r.URL.Path == "/"])
		}, paths},
	} {
		l, err := look(t, c.app, paths...)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		for _, p := range paths {
			if l.Free[p] == slices.Contains(c.used, p) {
				t.Errorf("%s: %s free=%v", name, p, l.Free[p])
			}
		}
	}
	if _, err := look(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(502) }); !errors.Is(err, ErrReach) {
		t.Errorf("a broken application gave %v", err)
	}
}

func TestTech(t *testing.T) {
	l, _ := look(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `<link href="/wp-content/themes/x.css">`)
	})
	if !slices.Equal(l.Tech, []string{"wordpress", "php"}) {
		t.Error(l.Tech)
	}
	l, _ = look(t, func(w http.ResponseWriter, r *http.Request) { w.Header().Set("X-Powered-By", "Express") })
	if !slices.Equal(l.Tech, []string{"node"}) {
		t.Error(l.Tech)
	}
}

func TestChoose(t *testing.T) {
	offers := []decoy.Offer{{Path: "/any"}, {Path: "/java", Fits: []string{"java"}}, {Path: "/php", Fits: []string{"php"}}, {Path: "/wanted", Fits: []string{"java"}, Asked: 3}, {Path: "/used"}, {Path: "/unknown"}}
	c := Choose(offers, &Look{Tech: []string{"php"}, Free: map[string]bool{"/any": true, "/java": true, "/php": true, "/wanted": true, "/used": false}})
	names := func(os []decoy.Offer) (out []string) {
		for _, o := range os {
			out = append(out, o.Path)
		}
		return
	}
	if !slices.Equal(names(c.Proposed), []string{"/wanted", "/php", "/any"}) || !slices.Equal(names(c.Others), []string{"/java"}) || !slices.Equal(names(c.Used), []string{"/used", "/unknown"}) {
		t.Errorf("%+v", c)
	}
}
