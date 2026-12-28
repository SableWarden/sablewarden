package proxy

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/SableWarden/sablewarden/internal/config"
	"github.com/SableWarden/sablewarden/internal/detect"
)

// The rules follow the published decoy check of ARTEX: a guessed file is suspicious when
// it lacks the headers of the linked pages, or when two directories hold the same file.
func TestDecoysLookLikeTheApplication(t *testing.T) {
	n := 0
	r := newRig(t, func(w http.ResponseWriter, q *http.Request) {
		n++
		h := w.Header()
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Server", "nginx")
		h.Set("X-Powered-By", "Express")
		h.Set("X-Request-Id", fmt.Sprintf("0a1b2c3d-%04d", n))
		// As long as a real nonce: a decoy gets a random one of the same shape, and a short one can match by chance.
		h.Set("Content-Security-Policy", fmt.Sprintf("script-src 'nonce-0a1b2c3d4e5f6a7b%04d'", n))
		h.Set("Set-Cookie", "session=private")
		if n == 1 {
			h.Set("Via", "rare")
		}
		io.WriteString(w, "<html>")
	}, nil)
	var ids, nonces []string
	for i := range 6 {
		resp, _ := send(t, "GET", fmt.Sprintf("%s/page/%d", r.front.URL, i), "", nil)
		ids, nonces = append(ids, resp.Header.Get("X-Request-Id")), append(nonces, resp.Header.Get("Content-Security-Policy"))
	}
	resp, one := send(t, "GET", r.front.URL+"/.env", "", nil)
	h := resp.Header
	if h.Get("Server") != "nginx" || h.Get("X-Powered-By") != "Express" || h.Get("Last-Modified") == "" {
		t.Errorf("the decoy does not fit in: %v", h)
	}
	if h.Get("Set-Cookie") != "" || h.Get("Via") != "" {
		t.Errorf("the decoy copied too much: %v", h)
	}
	if id := h.Get("X-Request-Id"); len(id) != len(ids[0]) || slices.Contains(ids, id) {
		t.Errorf("request id %q", id)
	}
	if csp := h.Get("Content-Security-Policy"); !strings.HasPrefix(csp, "script-src 'nonce-") || slices.Contains(nonces, csp) {
		t.Errorf("policy %q", csp)
	}
	_, two := send(t, "GET", r.front.URL+"/app/.env", "", nil)
	_, again := send(t, "GET", r.front.URL+"/.env", "", nil)
	if one == two || one != again {
		t.Error("files must differ between directories and stay the same in one")
	}
}

func TestAttacksAreNamedButNotStored(t *testing.T) {
	var got string
	r := newRig(t, func(w http.ResponseWriter, q *http.Request) {
		b, _ := io.ReadAll(q.Body)
		got = q.URL.RawQuery + string(b)
	}, nil)
	send(t, "GET", r.front.URL+"/item?id=1%27%20OR%201%3D1", "", nil)
	if e := r.last(); e.Signal != detect.SigPattern || strings.Contains(fmt.Sprint(e), "1=1") {
		t.Errorf("%+v", e)
	}
	if got != "id=1%27%20OR%201%3D1" {
		t.Errorf("the application got %q", got)
	}
	send(t, "POST", r.front.URL+"/ping", "host=1.1.1.1%3Bid", http.Header{"Content-Type": {"application/x-www-form-urlencoded"}})
	if e := r.last(); !strings.Contains(e.Detail, "running commands") {
		t.Errorf("%+v", e)
	}
	send(t, "GET", r.front.URL+"/zzz-nonexistent", "", nil)
	if e := r.last(); e.Signal != detect.SigProbe {
		t.Errorf("%+v", e)
	}
}

func TestCredentialInCompressedBody(t *testing.T) {
	var got []byte
	r := newRig(t, func(w http.ResponseWriter, q *http.Request) { got, _ = io.ReadAll(q.Body) }, nil)
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	io.WriteString(z, `{"password":"`+r.minter.Token("admin_password", netip.MustParseAddr("198.51.100.4"))+`"}`)
	z.Close()
	sent := b.String()
	send(t, "POST", r.front.URL+"/login", sent, http.Header{"Content-Encoding": {"gzip"}, "Content-Type": {"application/json"}})
	if e := r.last(); e.LinkedTo != "198.51.100.4" {
		t.Errorf("%+v", e)
	}
	if string(got) != sent {
		t.Error("the body was changed")
	}
}

func TestSlowIsOptional(t *testing.T) {
	for _, on := range []bool{false, true} {
		r := newRig(t, func(w http.ResponseWriter, q *http.Request) {}, func(c *config.Config) {
			c.Slow = on
			c.TrustedProxies = []string{"127.0.0.1"}
		})
		from := func(ip, path string) *http.Response {
			resp, _ := send(t, "GET", r.front.URL+path, "", http.Header{"X-Forwarded-For": {ip}})
			return resp
		}
		for _, p := range []string{"/.env", "/.git/config", "/backup.sql"} {
			from("198.51.100.4", p)
		}
		var last *http.Response
		for i := range 70 {
			last = from("198.51.100.4", fmt.Sprintf("/p/%d", i%3))
			if other := from("198.51.100.5", "/p/1"); other.StatusCode != 200 {
				t.Fatal("an ordinary visitor was slowed down")
			}
		}
		if slowed := last.StatusCode == 429 && last.Header.Get("Retry-After") != ""; slowed != on {
			t.Errorf("slow=%v gave %d", on, last.StatusCode)
		}
	}
}
