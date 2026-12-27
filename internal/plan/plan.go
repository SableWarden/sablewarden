// Package plan finds decoys that fit the protected site.
//
// It reads the first page of the application behind SableWarden to see what it is built
// with, and makes sure that no real page would disappear behind a new decoy.
package plan

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/SableWarden/sablewarden/internal/decoy"
)

// Timeout is the limit for one look at the application.
const Timeout = 20 * time.Second

const (
	perRequest = 5 * time.Second
	maxBody    = 256 << 10
	parallel   = 4
	maxPicks   = 5 // a site full of secrets looks like a trap
)

// ErrReach is shown to the owner. The panel translates it.
var ErrReach = errors.New("the application did not answer, so nothing can be proposed safely")

// Look is what was seen.
type Look struct {
	Tech []string        // what the site seems to be built with
	Free map[string]bool // paths where the application has nothing
}

// Planner asks the application directly, not through the decoys.
type Planner struct {
	upstream *url.URL
	host     string
	https    bool
	http     *http.Client
}

// New builds a planner. site may be nil.
func New(upstream, site *url.URL) *Planner {
	p := &Planner{upstream: upstream, host: upstream.Host}
	if site != nil {
		p.host, p.https = site.Host, site.Scheme == "https"
	}
	p.http = &http.Client{Timeout: perRequest, Transport: &http.Transport{MaxIdleConnsPerHost: parallel, IdleConnTimeout: time.Minute},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return p
}

type page struct {
	status int
	header http.Header
	body   []byte
}

func (p *Planner) get(ctx context.Context, path string) (*page, error) {
	u := p.upstream.JoinPath(path)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Host = p.host
	req.Header.Set("User-Agent", "SableWarden-Planner (check by the site owner)")
	if p.https {
		req.Header.Set("X-Forwarded-Proto", "https")
	}
	resp, err := p.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return nil, err
	}
	return &page{resp.StatusCode, resp.Header, b}, nil
}

// Look checks the application and the given paths.
func (p *Planner) Look(ctx context.Context, paths []string) (*Look, error) {
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	home, err := p.get(ctx, "/")
	if err != nil || home.status >= 500 {
		return nil, ErrReach
	}
	// Many applications answer every path, and many servers refuse every hidden file.
	// Paths that cannot exist show how that looks here.
	plainPath, hiddenPath := "/"+strings.ToLower(rand.Text()), "/."+strings.ToLower(rand.Text())
	plain, err := p.get(ctx, plainPath)
	if err != nil {
		return nil, ErrReach
	}
	hidden, err := p.get(ctx, hiddenPath)
	if err != nil {
		return nil, ErrReach
	}
	l := &Look{Tech: tech(home), Free: map[string]bool{}}
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, parallel)
	for _, path := range paths {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			a, err := p.get(ctx, path)
			if err != nil {
				return // unknown counts as used
			}
			free := a.status == http.StatusNotFound || a.status == http.StatusGone || same(a, path, plain, plainPath) ||
				strings.HasPrefix(path, "/.") && same(a, path, hidden, hiddenPath)
			mu.Lock()
			l.Free[path] = free
			mu.Unlock()
		})
	}
	wg.Wait()
	return l, nil
}

// same reports whether both paths got the same answer, apart from the path itself.
func same(a *page, pathA string, b *page, pathB string) bool {
	if a.status != b.status || a.status >= 500 || a.status == http.StatusTooManyRequests {
		return false
	}
	clean := func(s []byte, path string) []byte {
		for _, x := range []string{path, url.QueryEscape(path), path[1:]} {
			s = bytes.ReplaceAll(s, []byte(x), nil)
		}
		return s
	}
	return bytes.Equal(clean(a.body, pathA), clean(b.body, pathB)) &&
		bytes.Equal(clean([]byte(a.header.Get("Location")), pathA), clean([]byte(b.header.Get("Location")), pathB))
}

var marks = []struct {
	tech                 string
	header, cookie, body *regexp.Regexp
}{
	{"wordpress", regexp.MustCompile(`wp-json|WordPress`), regexp.MustCompile(`^wordpress_|^wp-`), regexp.MustCompile(`/wp-(content|includes)/|content="WordPress`)},
	{"laravel", nil, regexp.MustCompile(`^laravel_session$|^XSRF-TOKEN$`), nil},
	{"php", regexp.MustCompile(`PHP/`), regexp.MustCompile(`^PHPSESSID$`), nil},
	{"node", regexp.MustCompile(`Express|Next\.js`), regexp.MustCompile(`^connect\.sid$`), regexp.MustCompile(`/_next/static/|/_nuxt/`)},
	{"python", regexp.MustCompile(`(?i)gunicorn|uvicorn|werkzeug|Python/`), regexp.MustCompile(`^csrftoken$`), regexp.MustCompile(`csrfmiddlewaretoken`)},
	{"java", regexp.MustCompile(`(?i)tomcat|jetty`), regexp.MustCompile(`^JSESSIONID$`), nil},
	{"dotnet", regexp.MustCompile(`ASP\.NET|Kestrel`), regexp.MustCompile(`^\.AspNetCore\.|^ASP\.NET_SessionId$`), nil},
}

func tech(p *page) (out []string) {
	var head strings.Builder
	for _, k := range []string{"Server", "X-Powered-By", "X-Generator", "Link"} {
		head.WriteString(strings.Join(p.header.Values(k), "\n") + "\n")
	}
	if p.header.Get("X-Aspnet-Version") != "" {
		head.WriteString("ASP.NET")
	}
	cookies := (&http.Response{Header: p.header}).Cookies()
	for _, m := range marks {
		if m.header != nil && m.header.MatchString(head.String()) || m.body != nil && m.body.Match(p.body) ||
			slices.ContainsFunc(cookies, func(c *http.Cookie) bool { return m.cookie.MatchString(c.Name) }) {
			out = append(out, m.tech)
		}
	}
	if (slices.Contains(out, "wordpress") || slices.Contains(out, "laravel")) && !slices.Contains(out, "php") {
		out = append(out, "php")
	}
	return out
}

// Choice sorts the offers for this site.
type Choice struct {
	Proposed []decoy.Offer // the best few
	Others   []decoy.Offer // possible, but not a clear fit
	Used     []decoy.Offer // the site has something there, so these stay off
}

// Choose needs no AI: paths that visitors already look for come first, then those that
// match the technology, then those that suit every site.
func Choose(offers []decoy.Offer, l *Look) (c Choice) {
	rank := func(o decoy.Offer) int {
		switch {
		case o.Asked > 0:
			return 0
		case slices.ContainsFunc(o.Fits, func(t string) bool { return slices.Contains(l.Tech, t) }):
			return 1
		case len(o.Fits) == 0:
			return 2
		}
		return 3
	}
	offers = slices.Clone(offers)
	slices.SortStableFunc(offers, func(a, b decoy.Offer) int {
		if d := rank(a) - rank(b); d != 0 {
			return d
		}
		return b.Asked - a.Asked
	})
	for _, o := range offers {
		switch {
		case !l.Free[o.Path]:
			c.Used = append(c.Used, o)
		case rank(o) < 3 && len(c.Proposed) < maxPicks:
			c.Proposed = append(c.Proposed, o)
		default:
			c.Others = append(c.Others, o)
		}
	}
	return c
}
