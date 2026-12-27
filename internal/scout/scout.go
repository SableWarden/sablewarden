package scout

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/SableWarden/sablewarden/internal/detect"
)

// Limits of one run. They are constants on purpose.
const (
	Timeout    = 5 * time.Minute
	perRequest = 10 * time.Second
	pause      = 100 * time.Millisecond
	maxBody    = 64 << 10
	maxScript  = 4 << 20
	maxScripts = 10
	maxFails   = 5 // unanswered requests in a row
)

// Errors shown to the owner. The panel translates them.
var (
	ErrNotProven   = errors.New("the site did not prove that it is yours, so nothing was checked")
	ErrReach       = errors.New("the site could not be reached from this server")
	ErrCertificate = errors.New("the certificate of the site is not valid, repair it first")
	ErrMoved       = errors.New("the site sends visitors to another address, set that one as the site")
	ErrBusy        = errors.New("the site answers with errors or limits requests, try again later")
)

// Finding is one mistake on the site. It never holds the content of a file.
type Finding struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Where    string `json:"where"`
	Detail   string `json:"detail,omitempty"`
	// Hidden means that visitors get a decoy instead, but the application has the real file.
	Hidden bool `json:"hidden_by_decoy,omitempty"`
	New    bool `json:"new,omitempty"`
	// Unchecked means that it was found before and could not be checked again.
	Unchecked bool `json:"unchecked,omitempty"`
}

func (f Finding) key() string { return f.ID + " " + f.Where }

// Report is the result of one run.
type Report struct {
	Site      string    `json:"site"`
	Time      time.Time `json:"time"`
	Requests  int       `json:"requests"`
	Findings  []Finding `json:"findings"`
	Fixed     []Finding `json:"fixed,omitempty"`
	Unchecked []string  `json:"unchecked,omitempty"` // paths without a usable answer
}

// Options configures a run.
type Options struct {
	Site    *url.URL
	Keys    *Keys
	IsDecoy func(content string) bool // recognises our own fake files
	Covered func(path string) bool    // paths answered by a decoy
	Client  *http.Transport           // for tests
}

type run struct {
	Options
	http     *http.Client
	now      time.Time
	pause    time.Duration
	auto     bool // SableWarden stands in front and lets the Scout see the real site
	requests int
	fails    int
	report   *Report
}

type answer struct {
	*http.Response
	body []byte
}

// Run checks the site. It asks for the proof first and stops when there is none.
func Run(ctx context.Context, o Options) (*Report, error) {
	r := &run{Options: o, now: time.Now(), pause: pause, report: &Report{Site: o.Site.String(), Findings: []Finding{}}}
	tr := o.Client
	if tr == nil {
		tr = &http.Transport{TLSHandshakeTimeout: perRequest}
	}
	tr.DisableCompression = true
	r.http = &http.Client{Transport: tr, Timeout: perRequest, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer tr.CloseIdleConnections()

	if err := r.prove(ctx); err != nil {
		return nil, err
	}
	home, err := r.home(ctx)
	if err != nil {
		return nil, err
	}
	r.headers(home)
	r.cookies(home)
	r.versions(home)
	r.cors(ctx)
	r.transport(ctx, home)
	r.scripts(ctx, home)
	for i, p := range probes {
		if ctx.Err() != nil || r.fails >= maxFails {
			for _, rest := range probes[i:] {
				r.report.Unchecked = append(r.report.Unchecked, rest.path)
			}
			break
		}
		r.probe(ctx, p)
	}
	if err := ctx.Err(); errors.Is(err, context.Canceled) {
		return nil, err
	}
	r.report.Time, r.report.Requests = r.now.UTC(), r.requests
	r.report.sort()
	return r.report, nil
}

// get asks for one path of the site and never follows a redirect.
func (r *run) get(ctx context.Context, path string, h http.Header) (*answer, error) {
	return r.read(ctx, path, h, maxBody)
}

func (r *run) read(ctx context.Context, path string, h http.Header, limit int64) (*answer, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(r.pause):
	}
	u := *r.Site
	u.Path = path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	for k, v := range h {
		req.Header[k] = v
	}
	req.Header.Set("User-Agent", "SableWarden-Scout (check by the site owner)")
	req.Header.Set(Header, r.Keys.Sign(r.Site.Host, path, time.Now()))
	r.requests++
	resp, err := r.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil && len(b) == 0 {
		return nil, err
	}
	return &answer{resp, b}, nil
}

func (r *run) prove(ctx context.Context) error {
	path := ProofPath
	a, err := r.get(ctx, path, nil)
	if err != nil {
		return reachError(err)
	}
	if a.StatusCode == http.StatusOK {
		sent := a.Request.Header.Get(Header)
		if strings.TrimSpace(string(a.body)) == r.Keys.Proof(r.Site.Host, sent) {
			r.auto = true
			return nil
		}
	}
	if a, err = r.get(ctx, FilePath, nil); err != nil {
		return reachError(err)
	}
	if a.StatusCode == http.StatusOK && slices.Contains(strings.Fields(string(a.body)), r.Keys.FileToken(r.Site.Host)) {
		return nil
	}
	return ErrNotProven
}

func reachError(err error) error {
	var c *tls.CertificateVerificationError
	var h x509.HostnameError
	if errors.As(err, &c) || errors.As(err, &h) {
		return ErrCertificate
	}
	if errors.Is(err, context.Canceled) {
		return err
	}
	return fmt.Errorf("%w (%s)", ErrReach, detect.Clean(err.Error(), 200))
}

// home reads the first page and follows redirects only inside the site.
func (r *run) home(ctx context.Context) (*answer, error) {
	path := "/"
	for range 5 {
		a, err := r.get(ctx, path, nil)
		if err != nil {
			return nil, reachError(err)
		}
		if a.StatusCode >= 500 || a.StatusCode == http.StatusTooManyRequests {
			return nil, ErrBusy
		}
		to, err := a.Location()
		if a.StatusCode < 300 || a.StatusCode > 399 || err != nil {
			return a, nil
		}
		if to.Scheme != r.Site.Scheme || !strings.EqualFold(to.Host, r.Site.Host) {
			return nil, fmt.Errorf("%w (%s://%s)", ErrMoved, to.Scheme, detect.Clean(to.Host, 100))
		}
		path = to.Path
	}
	return nil, ErrBusy
}

func (r *run) add(id, where, detail string) {
	r.report.Findings = append(r.report.Findings, Finding{ID: id, Severity: texts[id].severity, Where: detect.Clean(where, 100), Detail: detect.Clean(detail, 100)})
}

func (r *run) https() bool { return r.Site.Scheme == "https" }

func (r *run) headers(a *answer) {
	csp := strings.ToLower(strings.Join(a.Header.Values("Content-Security-Policy"), ";"))
	if r.https() && a.Header.Get("Strict-Transport-Security") == "" {
		r.add("no_hsts", "Strict-Transport-Security", "")
	}
	if csp == "" {
		r.add("no_csp", "Content-Security-Policy", "")
	}
	if !strings.EqualFold(a.Header.Get("X-Content-Type-Options"), "nosniff") {
		r.add("no_nosniff", "X-Content-Type-Options", "")
	}
	if a.Header.Get("X-Frame-Options") == "" && !strings.Contains(csp, "frame-ancestors") {
		r.add("no_frame_rule", "X-Frame-Options", "")
	}
}

func (r *run) cookies(a *answer) {
	for _, c := range a.Cookies() {
		if !session.MatchString(c.Name) || csrf.MatchString(c.Name) {
			continue
		}
		if r.https() && !c.Secure {
			r.add("cookie_not_secure", c.Name, "")
		}
		if !c.HttpOnly {
			r.add("cookie_readable", c.Name, "")
		}
	}
}

func (r *run) versions(a *answer) {
	seen := map[string]bool{}
	for _, k := range []string{"Server", "X-Powered-By", "X-Aspnet-Version"} {
		v := a.Header.Get(k)
		if hasDigit.MatchString(v) {
			r.add("version_shown", k, v)
		}
		if old := oldPHP(v, r.now); old != "" && !seen[old] {
			seen[old] = true
			r.add("old_software", "PHP", old)
		}
	}
	if m := generator.FindSubmatch(a.body); m != nil && hasDigit.Match(m[1]) {
		r.add("version_shown", "meta generator", string(m[1]))
	}
}

func (r *run) cors(ctx context.Context) {
	const stranger = "https://sablewarden-check.invalid"
	a, err := r.get(ctx, "/", http.Header{"Origin": {stranger}})
	if err == nil && a.Header.Get("Access-Control-Allow-Origin") == stranger && a.Header.Get("Access-Control-Allow-Credentials") == "true" {
		r.add("open_cors", "Access-Control-Allow-Origin", "")
	}
}

func (r *run) transport(ctx context.Context, home *answer) {
	if !r.https() {
		r.add("no_https", r.Site.Host, "")
		return
	}
	if t := home.TLS; t != nil && len(t.PeerCertificates) > 0 {
		c := t.PeerCertificates[0]
		left := c.NotAfter.Sub(r.now)
		if left < min(14*24*time.Hour, c.NotAfter.Sub(c.NotBefore)/6) {
			r.add("certificate_expires", r.Site.Hostname(), c.NotAfter.UTC().Format(time.DateOnly))
		}
	}
	tr := r.http.Transport.(*http.Transport)
	conf := &tls.Config{}
	if tr.TLSClientConfig != nil {
		conf = tr.TLSClientConfig.Clone()
	}
	conf.MinVersion, conf.MaxVersion, conf.NextProtos, conf.ServerName = tls.VersionTLS10, tls.VersionTLS11, nil, r.Site.Hostname()
	port := r.Site.Port()
	if port == "" {
		port = "443"
		r.plain(ctx)
	}
	dctx, cancel := context.WithTimeout(ctx, perRequest)
	defer cancel()
	r.requests++
	if c, err := (&tls.Dialer{Config: conf}).DialContext(dctx, "tcp", r.Site.Hostname()+":"+port); err == nil {
		c.Close()
		r.add("old_tls", r.Site.Hostname(), "")
	}
}

// plain checks the http address of an https site. This request is not signed, because
// it is not encrypted.
func (r *run) plain(ctx context.Context) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+r.Site.Host+"/", nil)
	if err != nil {
		return
	}
	r.requests++
	resp, err := r.http.Do(req)
	if err != nil {
		return // nobody listens there, which is fine
	}
	resp.Body.Close()
	if resp.StatusCode < 300 {
		r.add("no_https_redirect", "http://"+r.Site.Host, "")
	}
}

// probe reports a file only when two separate requests show it.
func (r *run) probe(ctx context.Context, p probe) {
	for range 2 {
		a, err := r.get(ctx, p.path, nil)
		if err != nil || a.StatusCode >= 500 || a.StatusCode == http.StatusTooManyRequests {
			r.fails++
			r.report.Unchecked = append(r.report.Unchecked, p.path)
			return
		}
		r.fails = 0
		if a.StatusCode != http.StatusOK || !p.match(a.body) || r.IsDecoy != nil && r.IsDecoy(string(a.body)) {
			return
		}
	}
	r.add(p.id, p.path, "")
	if r.auto && r.Covered != nil && r.Covered(p.path) {
		f := &r.report.Findings[len(r.report.Findings)-1]
		f.Hidden, f.Severity = true, "medium"
	}
}

func (r *Report) sort() {
	slices.SortStableFunc(r.Findings, func(a, b Finding) int { return detect.Rank(b.Severity) - detect.Rank(a.Severity) })
}

// Compare marks what is new and what was repaired since the last run.
func (r *Report) Compare(last *Report) {
	if last == nil || last.Site != r.Site {
		return
	}
	before, now := map[string]bool{}, map[string]bool{}
	for _, f := range last.Findings {
		before[f.key()] = true
	}
	for i, f := range r.Findings {
		now[f.key()] = true
		r.Findings[i].New = !before[f.key()]
	}
	for _, f := range last.Findings {
		f.New = false
		switch {
		case now[f.key()]:
		case slices.Contains(r.Unchecked, f.Where):
			f.Unchecked = true
			r.Findings = append(r.Findings, f)
		default:
			f.Unchecked = false
			r.Fixed = append(r.Fixed, f)
		}
	}
	r.sort()
}

// Worst reports whether a finding has at least this severity.
func (r *Report) Worst(level string) bool {
	return slices.ContainsFunc(r.Findings, func(f Finding) bool { return detect.Rank(f.Severity) >= detect.Rank(level) })
}

// Load reads the last report from dir. It returns nil when there is none.
func Load(dir string) (*Report, error) {
	b, err := os.ReadFile(filepath.Join(dir, "scout.json"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r := &Report{}
	return r, json.Unmarshal(b, r)
}

// Save replaces the last report in dir.
func (r *Report) Save(dir string) error {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	file := filepath.Join(dir, "scout.json")
	tmp := file + "." + strconv.Itoa(os.Getpid()) + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, file)
}

// Check runs the Scout, compares the result with the last one in dir and saves it.
func Check(ctx context.Context, o Options, dir string) (*Report, error) {
	r, err := Run(ctx, o)
	if err != nil {
		return nil, err
	}
	last, err := Load(dir)
	if err == nil { // a damaged file only costs the comparison
		r.Compare(last)
	}
	return r, r.Save(dir)
}
