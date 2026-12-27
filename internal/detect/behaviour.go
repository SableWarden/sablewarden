package detect

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Tools can change every name that they send. These signals look at things that are harder
// to change: which headers a real browser adds by itself, what an agent has to read to
// find its way, and that it thinks between its steps.
const (
	SigFalseBrowser = "false_browser"
	SigAPISearch    = "api_description_search"
	SigThinking     = "pauses_to_think"
)

const (
	falsePages    = 5 // different pages in an hour
	apiFiles      = 3
	apiWindow     = 5 * time.Minute
	rhythmWindow  = 15 * time.Minute
	rhythmPaths   = 10
	rhythmPauses  = 5
	shortestPause = 2 * time.Second
	longestPause  = time.Minute
)

// guides are files that tell a program what a site offers. true marks a description of an
// API, which search engines do not ask for.
var guides = map[string]bool{
	"/robots.txt": false, "/sitemap.xml": false, "/.well-known/openid-configuration": false,
	"/openapi.json": true, "/openapi.yaml": true, "/openapi.yml": true, "/api/openapi.json": true, "/.well-known/openapi.json": true,
	"/swagger.json": true, "/swagger.yaml": true, "/api/swagger.json": true, "/swagger/v1/swagger.json": true, "/swagger-ui.html": true,
	"/api-docs": true, "/v2/api-docs": true, "/v3/api-docs": true, "/graphql": true, "/graphiql": true, "/api/graphql": true,
}

// reading follows how a visitor finds its way. Loading a picture or a script suggests a
// browser, so it ends the search for these signals until the window is over.
type reading struct {
	start    time.Time
	last     time.Time
	files    set
	api      bool
	apiStart time.Time
	paths    set
	pauses   int
	pages    int
	referred int
	assets   bool
}

// behave adds the signals of behaviour for one request.
func (c *client) behave(out []Event, now time.Time, r Request) []Event {
	if r.FalseBrowser && !Static(r.Path) && c.hour.falsePages.add(r.Path, falsePages) {
		out = c.add(out, now, SigFalseBrowser, 15, 0, "", "calls itself a browser but does not send what browsers send")
	}
	g := &c.reading
	if now.Sub(g.start) >= rhythmWindow {
		*g = reading{start: now, last: now, paths: set{}, files: set{}, apiStart: now}
	}
	if Static(r.Path) && !r.FalseBrowser { // agents download scripts too, to read them
		g.assets = true
	}
	if g.assets || Static(r.Path) {
		return out
	}
	if now.Sub(g.apiStart) >= apiWindow {
		g.files, g.api, g.apiStart = set{}, false, now
	}
	if api, ok := guides[strings.ToLower(strings.TrimSuffix(r.Path, "/"))]; ok {
		g.api = g.api || api
		if g.files.add(r.Path, apiFiles) && g.api {
			out = c.add(out, now, SigAPISearch, 15, 0, "", fmt.Sprintf("read %d or more files that describe the site and its API, and no pictures or scripts", apiFiles))
		}
	}
	if gap := now.Sub(g.last); gap >= shortestPause && gap <= longestPause {
		g.pauses = min(g.pauses+1, 1000)
	}
	g.last = now
	g.pages++
	if r.Referred {
		g.referred++
	}
	// Search engines have the same rhythm, so it counts only beside another finding.
	if many := g.paths.add(r.Path, rhythmPaths); many && g.pauses >= rhythmPauses && g.referred*10 < g.pages && len(c.signals) > 0 {
		out = c.add(out, now, SigThinking, 10, 0, "", "works in steps with short pauses and never follows a link like a browser")
	}
	return out
}

var version = regexp.MustCompile(`(chrome|firefox|version)/(\d{1,4})\.`)

// SaysModernBrowser reports whether a user agent claims to be a browser that always sends
// Sec-Fetch headers over HTTPS. Programs that admit to be something else are left out.
func SaysModernBrowser(ua string) bool {
	ua = strings.ToLower(ua)
	if !strings.HasPrefix(ua, "mozilla/5.0 (") {
		return false
	}
	for _, s := range []string{"bot", "compatible", "crawl", "spider", "preview", "headless", "monitor", "; wv)", "+http"} {
		if strings.Contains(ua, s) {
			return false
		}
	}
	m := version.FindStringSubmatch(ua)
	if m == nil {
		return false
	}
	n, _ := strconv.Atoi(m[2])
	switch m[1] {
	case "chrome":
		return n >= 80
	case "firefox":
		return n >= 90
	}
	return n >= 17 && strings.Contains(ua, "safari/")
}
