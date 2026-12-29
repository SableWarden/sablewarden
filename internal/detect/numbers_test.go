package detect

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestForm(t *testing.T) {
	for path, want := range map[string]string{
		"/api/orders/1012": "/api/orders/{n}", "/api/v1/users/5/orders/9": "/api/v1/users/{n}/orders/{n}", "/users/7/": "/users/{n}/",
		"/": "", "/api/v1/orders": "", "/page/3": "", "/blog/Page/3": "", "/news/2026/12/29": "", "/a/1234567890123456789": "", "/a/12b": "",
		"/shop/4/page/2": "/shop/{n}/page/2",
	} {
		if got := form(path); got != want {
			t.Errorf("%s gave %q, not %q", path, got, want)
		}
	}
}

func TestGuessingNumbers(t *testing.T) {
	program := func(r *Request) { r.Program = true }
	for name, c := range map[string]struct {
		path    string
		tries   int
		missing int
		status  int
		who     func(*Request)
		want    bool
	}{
		"agent":                   {"/api/orders/%d", 10, 3, 404, program, true},
		"refused by the site":     {"/api/orders/%d", 10, 10, 403, program, true},
		"false browser":           {"/api/orders/%d", 10, 3, 404, func(r *Request) { r.FalseBrowser = true }, true},
		"too few":                 {"/api/orders/%d", 9, 9, 404, program, false},
		"knows its numbers":       {"/api/orders/%d", 200, 2, 404, program, false},
		"expired key":             {"/api/orders/%d", 200, 200, 401, program, false},
		"pages":                   {"/orders/page/%d", 200, 200, 404, program, false},
		"person":                  {"/api/orders/%d", 200, 200, 404, func(*Request) {}, false},
		"follows links":           {"/api/orders/%d", 200, 200, 404, func(r *Request) { r.Program, r.Referred = true, true }, false},
		"pictures":                {"/img/%d/a.png", 200, 200, 404, program, false},
		"another kind every time": {"/a%[1]d/%[1]d", 200, 200, 404, program, false},
	} {
		e, got, _ := setup(100)
		for i := range c.tries {
			r := req("192.0.2.9", fmt.Sprintf(c.path, i), "x")
			c.who(&r)
			status := 200
			if i < c.missing {
				status = c.status
			}
			e.Status(r, status)
			e.Status(r, status) // the same number again says nothing new
		}
		if found := slices.ContainsFunc(*got, func(ev Event) bool { return ev.Signal == SigNumbers }); found != c.want {
			t.Errorf("%s: found is %v, %v", name, found, *got)
		}
	}
}

func TestNumbersKeepLittleMemory(t *testing.T) {
	e, _, _ := setup(100)
	for i := range 5000 {
		r := req("192.0.2.9", fmt.Sprintf("/%s/%d", strings.Repeat("a", i%50), i), "x")
		r.Program = true
		e.Status(r, 404)
	}
	for _, c := range e.clients {
		if len(c.hour.walks) > numberForms {
			t.Errorf("%d kinds of address are kept", len(c.hour.walks))
		}
		for _, w := range c.hour.walks {
			if len(w.tried) > numberTries || len(w.missed) > numberMissed {
				t.Errorf("%d numbers and %d missing are kept", len(w.tried), len(w.missed))
			}
		}
	}
}
