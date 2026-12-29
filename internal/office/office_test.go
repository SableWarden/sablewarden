package office

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/SableWarden/sablewarden/internal/canary"
)

var thief = netip.MustParseAddr("203.0.113.9")

type rig struct {
	*Office
	m       *canary.Minter
	at      time.Time
	reports []string
}

func newRig(t testing.TB) *rig {
	m, err := canary.New([]byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{m: m, at: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	r.Office = New(m, "/staff/panel", func(_ netip.Addr, _ *http.Request, d string) { r.reports = append(r.reports, d) })
	r.now = func() time.Time { return r.at }
	return r
}

// get asks as somebody who is already inside.
func (r *rig) get(t testing.TB, method, address string) *httptest.ResponseRecorder {
	t.Helper()
	q := httptest.NewRequest(method, "/staff/panel/"+address, nil)
	q.Header.Set("Authorization", "Bearer "+r.m.Token("api_key", thief))
	w := httptest.NewRecorder()
	if !r.Serve(w, q, thief, "") {
		t.Fatalf("%s was refused", address)
	}
	return w
}

func TestOnlyPlantedCredentialsOpenIt(t *testing.T) {
	r := newRig(t)
	try := func(method, body string, h http.Header) *httptest.ResponseRecorder {
		q := httptest.NewRequest(method, "/staff/panel/login", nil)
		for k, v := range h {
			q.Header[k] = v
		}
		w := httptest.NewRecorder()
		if !r.Serve(w, q, thief, body) {
			return nil
		}
		return w
	}
	for _, body := range []string{"", "username=admin&password=admin", "password=" + strings.Repeat("a", 30)} {
		if try("POST", body, nil) != nil || try("GET", body, nil) != nil {
			t.Errorf("%q opened it", body)
		}
	}
	if try("GET", "", http.Header{"Authorization": {"Bearer nothing"}}) != nil {
		t.Error("a wrong key opened it")
	}
	in := try("POST", "username=admin&password="+r.m.Token("db_password", thief), nil)
	if in == nil || in.Code != 302 || in.Header().Get("Location") != "/staff/panel/" {
		t.Fatalf("%+v", in)
	}
	if w := try("GET", "", http.Header{"Cookie": {strings.Split(in.Header().Get("Set-Cookie"), ";")[0]}}); w == nil || !strings.Contains(w.Body.String(), "Customers") {
		t.Error("the cookie does not work")
	}
}

var links = regexp.MustCompile(`href="(/staff/panel/[^"]*)"`)

// An attacker who follows links must not find a dead end or a contradiction.
func TestEveryLinkWorksAndNothingChanges(t *testing.T) {
	r := newRig(t)
	seen, todo, paths := map[string]string{}, []string{""}, map[string]bool{}
	for len(todo) > 0 && len(seen) < 1500 {
		a := todo[0]
		todo = todo[1:]
		if _, ok := seen[a]; ok {
			continue
		}
		w := r.get(t, "GET", a)
		if w.Code != 200 {
			t.Fatalf("%s gave %d", a, w.Code)
		}
		seen[a] = w.Body.String()
		for _, m := range links.FindAllStringSubmatch(seen[a], -1) {
			u, err := url.Parse(strings.ReplaceAll(m[1], "&amp;", "&"))
			if err != nil {
				t.Fatal(err)
			}
			paths[u.Path] = true
			todo = append(todo, strings.TrimPrefix(u.RequestURI(), "/staff/panel/"))
		}
	}
	if len(seen) < 1500 {
		t.Errorf("only %d pages", len(seen))
	}
	if len(paths) > 10 {
		t.Errorf("%d different paths look like a maze", len(paths))
	}
	for a, was := range seen {
		if r.get(t, "GET", a).Body.String() != was {
			t.Fatalf("%s changed", a)
		}
	}
}

func TestAnExportTakesTime(t *testing.T) {
	r := newRig(t)
	job := regexp.MustCompile(`exports\?job=\d+`).FindString(r.get(t, "POST", "exports").Body.String())
	r.at = r.at.Add(3 * time.Minute)
	if w := r.get(t, "GET", job); w.Code != 202 || !strings.Contains(w.Body.String(), `"done_percent":50`) {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	r.at = r.at.Add(4 * time.Minute)
	if w := r.get(t, "GET", job+"&page=180"); w.Code != 200 || strings.Count(w.Body.String(), "$2y$12$") != rowsOnPage {
		t.Errorf("%d %.200s", w.Code, w.Body)
	}
}

func TestStrangeInput(t *testing.T) {
	r := newRig(t)
	for _, a := range []string{"customers?id=1%27", "customers?id=1%22%20or%201=1", "customers?page=9223372036854775807", "orders?page=9223372036854775807", "tickets?page=9223372036854775807",
		"log?page=9223372036854775807", "exports?job=9223372036854775807", "exports?job=1", "api?resource=accounts&cursor=9223372036854775807", "api?resource=orders&cursor=9223372036854775807", "api?resource=x", "api?resource=tickets&cursor=-5", "customers?id=-1", "customers?id=99999999", "../x", "%00", "customers?id=%3Cscript%3E"} {
		if w := r.get(t, "GET", a); strings.Contains(w.Body.String(), "script>") || w.Body.Len() > 100000 {
			t.Errorf("%s: %d bytes", a, w.Body.Len())
		}
	}
	for _, a := range []string{"customers?id=1%27", "customers?id=1'", "orders?id=1%5C"} {
		if w := r.get(t, "GET", a); w.Code != 500 || !strings.Contains(w.Body.String(), "SQL syntax") {
			t.Errorf("%s gives no database error", a)
		}
	}
}

func TestPagesStayTheSameOnTheNextDay(t *testing.T) {
	r := newRig(t)
	pages := []string{"customers?id=5", "customers?page=3", "orders?id=77", "tickets?id=2050", "api?resource=accounts"}
	was := map[string]string{}
	for _, a := range pages {
		was[a] = r.get(t, "GET", a).Body.String()
	}
	r.at = r.at.Add(48 * time.Hour)
	for _, a := range pages {
		if r.get(t, "GET", a).Body.String() != was[a] {
			t.Errorf("%s changed", a)
		}
	}
}

func TestLimitsAndReports(t *testing.T) {
	r := newRig(t)
	for range 100 {
		r.get(t, "GET", "exports?job=1756000000&page=3")
	}
	if len(r.reports) != 3 || !strings.Contains(r.reports[2], "read 100 pages") {
		t.Errorf("%q", r.reports)
	}
	r.stays[thief].bytes = maxBytes
	q := httptest.NewRequest("GET", "/staff/panel/", nil)
	q.Header.Set("Authorization", r.m.Token("api_key", thief))
	if r.Serve(httptest.NewRecorder(), q, thief, "") {
		t.Error("the limit of a visitor does not hold")
	}
	r.at = r.at.Add(25 * time.Hour)
	if !r.Serve(httptest.NewRecorder(), q, thief, "") {
		t.Error("the next day did not begin")
	}
}
