package proxy

import (
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/SableWarden/sablewarden/internal/config"
	"github.com/SableWarden/sablewarden/internal/detect"
)

func TestTrail(t *testing.T) {
	const line = "User-agent: *\nDisallow: /internal/legacy-admin/\n"
	for name, c := range map[string]struct {
		on     bool
		status int
		header http.Header
		body   string
		want   string
		code   int
	}{
		"added":      {true, 200, http.Header{"Content-Type": {"text/plain"}, "Etag": {`"1"`}}, "User-agent: *\nDisallow: /cart\n", "User-agent: *\nDisallow: /cart\n\n" + line, 200},
		"missing":    {true, 404, http.Header{"Content-Type": {"text/html"}}, "<h1>no</h1>", line, 200},
		"off":        {false, 200, http.Header{"Content-Type": {"text/plain"}}, "a", "a", 200},
		"web page":   {true, 200, http.Header{"Content-Type": {"text/html"}}, "<p>", "<p>", 200},
		"compressed": {true, 200, http.Header{"Content-Type": {"text/plain"}, "Content-Encoding": {"br"}}, "\x01\x02", "\x01\x02", 200},
		"too long":   {true, 200, http.Header{"Content-Type": {"text/plain"}}, strings.Repeat("a", maxRobots+10), strings.Repeat("a", maxRobots+10), 200},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, func(w http.ResponseWriter, _ *http.Request) {
				for k, v := range c.header {
					w.Header()[k] = v
				}
				w.WriteHeader(c.status)
				io.WriteString(w, c.body)
			}, func(cfg *config.Config) { cfg.Trail = c.on })
			resp, body := send(t, "GET", r.front.URL+"/robots.txt", "", nil)
			if resp.StatusCode != c.code || body != c.want {
				t.Errorf("%d %.80q", resp.StatusCode, body)
			}
			if name == "added" && resp.Header.Get("Etag") != "" {
				t.Error("the old tag was kept")
			}
			if resp, body := send(t, "GET", r.front.URL+"/other", "", nil); resp.StatusCode != c.status || body != c.body {
				t.Error("another page was changed")
			}
		})
	}
}

func TestFalseBrowserNeedsATrustedProxyAndHTTPS(t *testing.T) {
	const ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"
	for name, c := range map[string]struct {
		trusted []string
		extra   http.Header
		want    bool
	}{
		"program":     {[]string{"127.0.0.1"}, http.Header{"X-Forwarded-Proto": {"https"}}, true},
		"browser":     {[]string{"127.0.0.1"}, http.Header{"X-Forwarded-Proto": {"https"}, "Sec-Fetch-Site": {"none"}}, false},
		"plain HTTP":  {[]string{"127.0.0.1"}, http.Header{"X-Forwarded-Proto": {"http"}}, false},
		"not trusted": {nil, http.Header{"X-Forwarded-Proto": {"https"}}, false},
	} {
		r := newRig(t, func(http.ResponseWriter, *http.Request) {}, func(cfg *config.Config) { cfg.TrustedProxies = c.trusted })
		c.extra.Set("User-Agent", ua)
		c.extra.Set("X-Forwarded-For", "203.0.113.4")
		for _, p := range []string{"/a", "/b", "/c", "/d", "/e", "/f"} {
			send(t, "GET", r.front.URL+p, "", c.extra)
		}
		r.mu.Lock()
		found := slices.ContainsFunc(r.events, func(e detect.Event) bool { return e.Signal == detect.SigFalseBrowser })
		r.mu.Unlock()
		if found != c.want {
			t.Errorf("%s: found is %v", name, found)
		}
	}
}
