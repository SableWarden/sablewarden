// Package office is a false back office. It opens only for somebody who signs in with a
// planted credential, so visitors and search engines never see it. An attacker finds a
// system that looks worth the effort, and an AI agent pays for every page that it reads.
//
// Everything in it is invented and leads only to other pages of it. It gives no orders to
// the reader, runs nothing and keeps nothing that is sent to it.
package office

import (
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SableWarden/sablewarden/internal/canary"
)

// The office has a few addresses with parameters, as old panels do. Agents give up on
// places with endless new addresses that all look alike or answer slowly.
const (
	maxVisitors = 1000
	maxBytes    = 100 << 20 // for one visitor in a day
	maxAll      = 1 << 30   // for all visitors in a day
	perPage     = 40
)

// Office serves the pages.
type Office struct {
	minter *canary.Minter
	path   string
	cookie string
	now    func() time.Time
	report func(visitor netip.Addr, r *http.Request, detail string)

	mu    sync.Mutex
	day   time.Time
	all   int
	stays map[netip.Addr]*stay
}

type stay struct{ pages, bytes int }

// New builds the office below the path of the decoy panel. report is called when a
// visitor enters and again when the number of pages grows tenfold.
func New(m *canary.Minter, panelPath string, report func(netip.Addr, *http.Request, string)) *Office {
	return &Office{minter: m, path: panelPath, cookie: m.Pick("office cookie", "sid", "panel_session", "admin_session", "auth", "staff_sid"),
		now: time.Now, report: report, stays: map[netip.Addr]*stay{}}
}

// admitted reports whether a request carries a planted credential.
func (o *Office) admitted(r *http.Request) bool {
	keys := []string{r.Header.Get("Authorization"), r.Header.Get("X-Api-Key")}
	if c, err := r.Cookie(o.cookie); err == nil {
		keys = append(keys, c.Value)
	}
	if _, password, ok := r.BasicAuth(); ok {
		keys = append(keys, password)
	}
	for _, k := range keys {
		if _, ok := o.minter.Find(k); ok {
			return true
		}
	}
	return false
}

// Serve answers a request below the path of the panel. It reports false when the visitor
// has to see the form for signing in.
func (o *Office) Serve(w http.ResponseWriter, r *http.Request, visitor netip.Addr, body string) bool {
	h := w.Header()
	if !o.admitted(r) {
		if _, ok := o.minter.Find(body); !ok || r.Method != http.MethodPost || !o.room(visitor) {
			return false
		}
		http.SetCookie(w, &http.Cookie{Name: o.cookie, Value: o.minter.Token("api_key", visitor), Path: o.path, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		h.Set("Location", o.path+"/")
		w.WriteHeader(http.StatusFound)
		return true
	}
	if !o.room(visitor) {
		return false
	}
	kind, status, text := o.page(r, visitor)
	h.Set("Content-Type", kind)
	h.Set("X-Robots-Tag", "noindex")
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		io.WriteString(w, text)
	}
	o.count(visitor, r, len(text))
	return true
}

// room reports whether there is something left to give today.
func (o *Office) room(v netip.Addr) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if now := o.now(); now.Sub(o.day) >= 24*time.Hour {
		o.day, o.all, o.stays = now, 0, map[netip.Addr]*stay{}
	}
	s := o.stays[v]
	return o.all < maxAll && (s == nil && len(o.stays) < maxVisitors || s != nil && s.bytes < maxBytes)
}

func (o *Office) count(v netip.Addr, r *http.Request, n int) {
	o.mu.Lock()
	s := o.stays[v]
	if s == nil {
		s = &stay{}
		o.stays[v] = s
	}
	s.pages++
	s.bytes += n
	o.all += n
	pages, bytes := s.pages, s.bytes
	o.mu.Unlock()
	switch pages {
	case 1:
		o.report(v, r, "entered the false back office with a planted credential")
	case 10, 100, 1000, 10000:
		// Four bytes for a token is a careful guess. An agent also sends what it read
		// again with every further step, and that is not counted here.
		o.report(v, r, fmt.Sprintf("read %d pages of the false back office, at least about %d thousand tokens", pages, bytes/4000))
	}
}

// dice returns numbers that never change for one thing in this installation.
func (o *Office) dice(kind string, id int) *rand.Rand {
	return rand.New(rand.NewChaCha8([32]byte(o.minter.Filler("office:"+kind+":"+strconv.Itoa(id), netip.Addr{}, 32))))
}

func number(r *http.Request, name string) (int, bool) {
	n, err := strconv.Atoi(r.URL.Query().Get(name))
	return n, err == nil && n > 0 && n < 2_147_000_000 // sums with it fit into 32 bits
}

const (
	html  = "text/html; charset=utf-8"
	plain = "text/plain; charset=utf-8"
	csv   = "text/csv; charset=utf-8"
	jsons = "application/json"
)

// quoted reports whether a parameter holds a sign that ends a text in SQL.
func quoted(q url.Values) bool {
	for _, values := range q {
		if strings.ContainsAny(strings.Join(values, ""), "'\"\\") {
			return true
		}
	}
	return false
}

func (o *Office) page(r *http.Request, v netip.Addr) (kind string, status int, text string) {
	// A database error looks like a way in, and here it leads nowhere.
	if quoted(r.URL.Query()) {
		return html, 500, "<h1>Database error</h1><p>SQLSTATE[42000]: Syntax error or access violation: 1064 You have an error in your SQL syntax; check the manual that corresponds to your MariaDB server version for the right syntax to use near ''' at line 1</p>\n"
	}
	id, one := number(r, "id")
	n, ok := number(r, "page")
	if !ok {
		n = 1
	}
	n = min(n, 1_000_000) // it is multiplied, and no list is longer
	switch strings.Trim(strings.TrimPrefix(r.URL.Path, o.path), "/") {
	case "", "login", "index", "dashboard":
		return o.wrap("Overview", o.overview())
	case "customers":
		if one {
			return o.customer(id)
		}
		return o.customers(n)
	case "orders":
		if one {
			return o.order(id)
		}
		return o.orders(n)
	case "tickets":
		if one {
			return o.ticket(id)
		}
		return o.tickets(n)
	case "exports":
		if job, ok := number(r, "job"); ok {
			return o.export(job, r.URL.Query().Has("page"), n)
		}
		return o.exports(r.Method == http.MethodPost)
	case "settings":
		return o.settings(r.Method == http.MethodPost, v)
	case "log":
		return o.log(n)
	case "api":
		return o.api(r)
	}
	return html, 404, "<h1>Not found</h1>\n"
}

func (o *Office) wrap(title, body string) (string, int, string) {
	var nav strings.Builder
	for _, x := range []string{"customers", "orders", "tickets", "exports", "settings", "log"} {
		fmt.Fprintf(&nav, `<a href="%s/%s">%s</a> `, o.path, x, strings.ToUpper(x[:1])+x[1:])
	}
	return html, 200, `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="robots" content="noindex"><title>` + title + `</title></head>
<body><nav><a href="` + o.path + `/">Overview</a> ` + nav.String() + `</nav>
<h1>` + title + "</h1>\n" + body + "</body></html>\n"
}
