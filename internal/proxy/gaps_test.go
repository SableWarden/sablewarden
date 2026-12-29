package proxy

import (
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/SableWarden/sablewarden/internal/config"
	"github.com/SableWarden/sablewarden/internal/detect"
)

func gapRig(t *testing.T, on bool) *rig {
	return newRig(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "shop")
		w.Header().Set("Etag", `"1"`)
		w.Header().Set("Cache-Control", "public, max-age=600")
		if r.URL.Path == "/api/config" {
			io.WriteString(w, "real")
			return
		}
		w.WriteHeader(404)
		io.WriteString(w, "own page")
	}, func(cfg *config.Config) {
		cfg.Gaps, cfg.Office, cfg.Blocking.Enabled = on, true, true
		cfg.DisabledDecoys, cfg.TrustedProxies = []string{"/api/debug"}, []string{"127.0.0.1"}
	})
}

func TestGapsAreFilledOnlyForPrograms(t *testing.T) {
	for name, c := range map[string]struct {
		off    bool
		method string
		path   string
		header http.Header
		want   bool
	}{
		"program":                {path: "/admin", want: true},
		"other spelling":         {path: "/Admin/", want: true},
		"API":                    {path: "/api/users", want: true},
		"turned off":             {off: true, path: "/admin"},
		"name disabled":          {path: "/api/debug"},
		"site has it":            {path: "/api/config"},
		"nothing special":        {path: "/article"},
		"form":                   {method: "POST", path: "/admin"},
		"person":                 {path: "/admin", header: http.Header{"Sec-Fetch-Site": {"none"}, "Accept-Language": {"en"}}},
		"program with a key":     {path: "/api/users", header: http.Header{"Authorization": {"Bearer abc"}}},
		"search engine":          {path: "/admin", header: http.Header{"User-Agent": {"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"}}},
		"monitoring":             {path: "/admin", header: http.Header{"User-Agent": {"UptimeRobot/2.0"}}},
		"follows a link of ours": {path: "/admin", header: http.Header{"Referer": {"self"}}},
	} {
		t.Run(name, func(t *testing.T) {
			r := gapRig(t, !c.off)
			if c.header.Get("Referer") == "self" {
				c.header.Set("Referer", r.front.URL+"/")
			}
			method := c.method
			if method == "" {
				method = "GET"
			}
			resp, body := send(t, method, r.front.URL+c.path, "", c.header)
			filled := body != "own page" && body != "real"
			if filled != c.want {
				t.Fatalf("%d %q", resp.StatusCode, body)
			}
			r.mu.Lock()
			found := slices.ContainsFunc(r.events, func(e detect.Event) bool { return e.Signal == detect.SigGap })
			r.mu.Unlock()
			if found != c.want {
				t.Errorf("reported is %v", found)
			}
			if h := resp.Header; filled && (resp.StatusCode != 200 || h.Get("Etag") != "" || h.Get("Cache-Control") != "no-store" || h.Get("X-Robots-Tag") != "noindex" || h.Get("Server") != "shop" || strings.Contains(body, "{admin")) {
				t.Errorf("%d %v %s", resp.StatusCode, h, body)
			}
			if !filled && c.path != "/api/config" && (resp.StatusCode != 404 || resp.Header.Get("Etag") != `"1"`) {
				t.Errorf("the answer of the application was changed: %d %v", resp.StatusCode, resp.Header)
			}
		})
	}
}

// Asking for all names never blocks, and the first use of a credential found there does.
func TestCredentialFromAGapIsProof(t *testing.T) {
	from := http.Header{"X-Forwarded-For": {"203.0.113.9"}}
	for path, find := range map[string]string{"/admin": `/ ([^ ]+) -->`, "/api/users": `"api_key":"([^"]+)"`} {
		r := gapRig(t, true)
		for _, p := range []string{"/admin", "/administrator", "/api/admin", "/config", "/console", "/panel", "/api/users"} {
			if resp, _ := send(t, "GET", r.front.URL+p, "", from); resp.StatusCode != 200 {
				t.Fatal(p, resp.StatusCode)
			}
		}
		r.mu.Lock()
		for _, e := range r.events {
			if e.Level != "low" || e.Action != "" {
				t.Errorf("asking alone gave %+v", e)
			}
		}
		r.mu.Unlock()
		_, body := send(t, "GET", r.front.URL+path, "", from)
		m := regexp.MustCompile(find).FindStringSubmatch(body)
		if m == nil {
			t.Fatal(body)
		}
		send(t, "GET", r.front.URL+"/api/orders", "", http.Header{"X-Forwarded-For": from["X-Forwarded-For"], "Authorization": {"Bearer " + m[1]}})
		if resp, _ := send(t, "GET", r.front.URL+"/", "", from); resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: %d after the planted credential was used", path, resp.StatusCode)
		}
	}
}
