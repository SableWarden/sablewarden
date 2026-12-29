// Package proxy forwards traffic to the protected application and watches it.
package proxy

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/base64"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SableWarden/sablewarden/internal/block"
	"github.com/SableWarden/sablewarden/internal/canary"
	"github.com/SableWarden/sablewarden/internal/config"
	"github.com/SableWarden/sablewarden/internal/decoy"
	"github.com/SableWarden/sablewarden/internal/detect"
	"github.com/SableWarden/sablewarden/internal/junkmail"
	"github.com/SableWarden/sablewarden/internal/office"
	"github.com/SableWarden/sablewarden/internal/scout"
)

const maxScan = 64 << 10

type ctxKey struct{}

// Handler is the reverse proxy.
type Handler struct {
	cfg      *config.Config
	minter   *canary.Minter
	decoys   *decoy.Set
	engine   *detect.Engine
	blocks   *block.List
	log      *slog.Logger
	rp       http.Handler
	shadow   http.Handler // the false copy for proven attackers, nil without one
	warnOnce sync.Once
	look     look

	junk     *junkmail.List     // nil when it is off
	bodies   map[netip.Addr]int // requests with a body that are open now
	bodiesMu sync.Mutex

	pending      pending // only beside the site
	gateOnce     sync.Once
	strangerOnce sync.Once

	scout     *scout.Keys // nil when no site is set
	scoutHost string
}

// New builds the handler. cfg must be validated.
func New(cfg *config.Config, m *canary.Minter, d *decoy.Set, e *detect.Engine, b *block.List, log *slog.Logger) *Handler {
	h := &Handler{cfg: cfg, minter: m, decoys: d, engine: e, blocks: b, log: log, bodies: map[netip.Addr]int{}}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil // the application is local: never send its traffic to an outbound proxy
	tr.DisableCompression = true
	tr.MaxIdleConnsPerHost = 100
	forward := func(to *url.URL) http.Handler {
		if to == nil {
			return http.NotFoundHandler()
		}
		return &httputil.ReverseProxy{
			Transport: tr,
			Rewrite:   func(p *httputil.ProxyRequest) { h.rewrite(p, to) },
			ModifyResponse: func(r *http.Response) error {
				if q, ok := r.Request.Context().Value(ctxKey{}).(detect.Request); ok {
					h.safely(func() { h.engine.Status(q, r.StatusCode) })
					if a, ok := r.Request.Context().Value(answerKey{}).(*answer); ok {
						h.safely(func() { a.note(r) })
					}
					if r.StatusCode == http.StatusNotFound {
						h.decoys.Missed(q.Path)
					}
					h.safely(func() { h.fillGap(r, q) })
					if !detect.Static(q.Path) {
						h.look.learn(r)
					}
					return h.trail(r)
				}
				return nil
			},
			ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
				if r.Context().Err() == nil {
					log.Error("application did not answer", "error", err)
				}
				w.WriteHeader(http.StatusBadGateway)
			},
		}
	}
	h.rp = forward(cfg.UpstreamURL)
	if cfg.Office {
		d.Furnish(office.New(m, d.PanelPath(), func(visitor netip.Addr, r *http.Request, detail string) {
			q := judge(r, h.falseBrowser(r))
			q.Client, q.Shared = visitor, h.unknownProxy(r)
			h.safely(func() { h.engine.Office(q, detail) })
		}).Serve)
	}
	if cfg.ShadowURL != nil {
		h.shadow = forward(cfg.ShadowURL)
	}
	return h
}

// JunkHeader tells the application about a throwaway address in a form.
const JunkHeader = "X-Sablewarden-Junk-Mail"

// Refuse looks for throwaway addresses with this list. Call it before serving.
func (h *Handler) Refuse(l *junkmail.List) { h.junk = l }

// junkMail checks a form that creates an account and reports whether it was refused. It
// has to read the form before the application does, so it looks at no other requests.
func (h *Handler) junkMail(w http.ResponseWriter, r *http.Request) bool {
	if h.junk == nil || r.Body == nil || r.ContentLength == 0 || r.Method != http.MethodPost && r.Method != http.MethodPut {
		return false
	}
	if paths := h.cfg.JunkMail.Paths; len(paths) > 0 && !slices.Contains(paths, r.URL.Path) || len(paths) == 0 && !junkmail.SignUp(r.URL.Path) {
		return false
	}
	start, err := io.ReadAll(io.LimitReader(r.Body, maxScan))
	rest := io.Reader(r.Body)
	if err != nil {
		rest = broken{err}
	}
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(start), rest), r.Body}
	domain := h.junk.Find(r.Header.Get("Content-Type"), string(start))
	if domain == "" {
		return false
	}
	h.log.Info("a throwaway email address was used for a new account", "domain", domain, "mode", h.cfg.JunkMail.Mode)
	if h.cfg.JunkMail.Mode != "refuse" {
		r.Header.Set(JunkHeader, domain)
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, "Please use a permanent email address. Throwaway mailboxes are not accepted here.", http.StatusUnprocessableEntity)
	return true
}

type broken struct{ err error }

func (b broken) Read([]byte) (int, error) { return 0, b.err }

// LetScout lets the owner's Scout see the real site behind the decoys. Call it before serving.
func (h *Handler) LetScout(k *scout.Keys, host string) { h.scout, h.scoutHost = k, host }

// scouted answers a request that carries a valid signature of the Scout. Such a request
// raises no findings. Anything else is treated like every other visitor.
func (h *Handler) scouted(w http.ResponseWriter, r *http.Request) bool {
	sig := r.Header.Get(scout.Header)
	if h.scout == nil || sig == "" || r.Method != http.MethodGet || !h.scout.Valid(sig, h.scoutHost, r.URL.Path, time.Now()) {
		return false
	}
	if r.URL.Path == scout.ProofPath {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, h.scout.Proof(h.scoutHost, sig))
		return true
	}
	r.Header.Del(scout.Header) // the application has no use for it
	h.rp.ServeHTTP(w, r)
	return true
}

func (h *Handler) rewrite(p *httputil.ProxyRequest, to *url.URL) {
	p.SetURL(to)
	p.Out.Host = p.In.Host
	if to.RawQuery == "" {
		p.Out.URL.RawQuery = p.In.URL.RawQuery // pass it on exactly as received
	}
	if !contains(h.cfg.Trusted, peer(p.In)) {
		// These name the visitor for many applications. Only a proxy may set them.
		for _, k := range []string{"X-Real-Ip", "True-Client-Ip", "Cf-Connecting-Ip", "X-Client-Ip", "X-Cluster-Client-Ip", "Fastly-Client-Ip"} {
			p.Out.Header.Del(k)
		}
		p.SetXForwarded()
		return
	}
	p.Out.Header["X-Forwarded-For"] = p.In.Header["X-Forwarded-For"]
	p.SetXForwarded()
	for _, k := range []string{"X-Forwarded-Proto", "X-Forwarded-Host"} {
		if v := p.In.Header.Get(k); v != "" {
			p.Out.Header.Set(k, v)
		}
	}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	r.Header.Del(JunkHeader) // only we may say this
	if h.cfg.Beside && h.beside(w, r) {
		return
	}
	if h.scouted(w, r) {
		return
	}
	visitor := h.visitor(r)
	if !visitor.IsValid() || contains(h.cfg.Ignored, visitor) {
		h.rp.ServeHTTP(w, r)
		return
	}
	stopped := h.blocks.Stop(detect.Key(visitor))
	if h.refused(w, r, visitor) {
		return
	}
	q := judge(r, h.falseBrowser(r))
	q.Client, q.Shared = visitor, h.unknownProxy(r)
	open := !q.Shared && !h.blocks.Exempt(detect.Key(visitor))
	var wait time.Duration
	h.safely(func() {
		h.engine.Seen(q)
		url, secrets := requestText(r)
		h.scan(q, url, false)
		h.scan(q, secrets, fromTool(r))
		h.inspect(q, r)
		if open {
			wait = h.engine.Flood(q)
		}
	})
	if !stopped {
		h.blocks.Stop(detect.Key(visitor))
	}
	if h.refused(w, r, visitor) { // this very request was the proof
		return
	}
	if wait > 0 && h.blocks.Auto() {
		tooMany(w, r, wait)
		return
	}
	if name := h.decoys.Match(r.URL.Path); name != "" {
		h.safely(func() { h.engine.Decoy(q, name) })
		h.look.wear(w.Header())
		body := h.decoys.Serve(w, r, name, detect.Key(visitor))
		h.safely(func() { h.scan(q, body, !crossSite(r)) })
		return
	}
	// After the decoys: they cost the application nothing and may bring the proof.
	if h.slowed(w, r, visitor) {
		return
	}
	var spy *spyBody
	if r.Body != nil && r.Body != http.NoBody && r.ContentLength != 0 {
		if open && h.blocks.Auto() {
			if !h.hold(detect.Key(visitor)) {
				tooMany(w, r, time.Second)
				return
			}
			defer h.release(detect.Key(visitor))
		}
		spy = &spyBody{ReadCloser: r.Body}
		r.Body = spy
	}
	if h.junkMail(w, r) {
		return
	}
	ctx := context.WithValue(r.Context(), ctxKey{}, q)
	said := &answer{}
	if spy != nil {
		ctx = context.WithValue(ctx, answerKey{}, said)
	}
	// Deferred because ReverseProxy panics when a client disconnects mid response.
	defer func() {
		if spy != nil {
			h.safely(func() {
				text := spy.text(r.Header.Get("Content-Encoding"))
				h.scan(q, text, fromTool(r))
				text = bodyText(r, text)
				if said.refusedLogin(q, text) {
					h.engine.RefusedLogin(q)
				}
				h.inspectBody(q, text)
			})
		}
	}()
	h.application(visitor).ServeHTTP(w, r.WithContext(ctx))
}

// safely keeps a bug in the detection from breaking the protected site.
func (h *Handler) safely(fn func()) {
	defer func() {
		if v := recover(); v != nil {
			h.log.Error("detection failed, traffic is not affected", "panic", v)
		}
	}()
	fn()
}

// refused answers a blocked visitor.
func (h *Handler) refused(w http.ResponseWriter, r *http.Request, visitor netip.Addr) bool {
	left := h.blocks.Check(detect.Key(visitor))
	if left <= 0 || h.diverted(visitor) || h.busy(r, visitor) {
		return false
	}
	w.Header().Set("Retry-After", strconv.Itoa(int(left/time.Second)+1))
	stop(w, r, http.StatusForbidden, pausedText)
	return true
}

// slowed answers a suspicious visitor who asks too fast with "try later". Tools that
// respect it, such as ARTEX with a noise profile, then pause for the whole site.
func (h *Handler) slowed(w http.ResponseWriter, r *http.Request, visitor netip.Addr) bool {
	if !h.cfg.Slow || h.blocks.Exempt(detect.Key(visitor)) {
		return false
	}
	wait, first := h.engine.Slow(visitor)
	if wait <= 0 {
		return false
	}
	if first {
		h.log.Info("a suspicious visitor is slowed down", "client", detect.Key(visitor).String())
	}
	tooMany(w, r, wait)
	return true
}

func tooMany(w http.ResponseWriter, r *http.Request, wait time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(int(wait/time.Second)+1))
	stop(w, r, http.StatusTooManyRequests, tooFastText)
}

// maxBodies is how many requests with a body one visitor may have open. Sending many
// bodies very slowly would otherwise keep the application busy at no cost.
const maxBodies = 100

func (h *Handler) hold(visitor netip.Addr) bool {
	h.bodiesMu.Lock()
	defer h.bodiesMu.Unlock()
	if h.bodies[visitor] >= maxBodies {
		return false
	}
	h.bodies[visitor]++
	return true
}

func (h *Handler) release(visitor netip.Addr) {
	h.bodiesMu.Lock()
	defer h.bodiesMu.Unlock()
	if h.bodies[visitor]--; h.bodies[visitor] <= 0 {
		delete(h.bodies, visitor)
	}
}

// inspect looks for the marks of attack tools and for common attacks outside the body.
func (h *Handler) inspect(q detect.Request, r *http.Request) {
	where := detect.Decode(r.URL.EscapedPath() + "?" + r.URL.RawQuery)
	probe, tool := detect.Probe(where, r.Header.Get)
	kinds := detect.Attacks(where, false)
	for _, v := range append(r.Header.Values("Authorization"), r.Header.Values("Cookie")...) {
		kinds = append(kinds, detect.Attacks(v, true)...)
	}
	h.engine.Content(q, probe, tool, kinds, where)
}

// bodyText undoes the encoding of ordinary forms.
func bodyText(r *http.Request, text string) string {
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		return detect.Decode(text)
	}
	return text
}

func (h *Handler) scan(q detect.Request, text string, confirmed bool) {
	if hit, ok := h.minter.Find(text); ok {
		h.engine.Canary(q, hit.Kind, hit.Origin, confirmed)
	}
}

// A stolen credential normally travels in one of these headers. A link or a hostile page
// cannot fill them in. Other headers can repeat a URL, and cookies can hold a copy of a
// query parameter, so a credential found there is reported but proves nothing.
var secretHeaders = map[string]bool{
	"Authorization": true, "X-Api-Key": true, "Api-Key": true, "X-Auth-Token": true, "X-Access-Token": true,
}

// requestText joins the places where a stolen credential can appear outside the body.
// The first part can be forged by a third party, the second one is for real secrets.
func requestText(r *http.Request) (forgeable, secrets string) {
	var a, b strings.Builder
	a.WriteString(r.Host + "\n" + r.URL.Path + "\n" + r.URL.RawQuery)
	for k, vs := range r.Header {
		dst := &a
		if secretHeaders[k] {
			dst = &b
		}
		for _, v := range vs {
			dst.WriteByte('\n')
			dst.WriteString(v)
		}
	}
	// Servers accept the word in any case, and many forgive missing signs at the end.
	if scheme, s, _ := strings.Cut(r.Header.Get("Authorization"), " "); strings.EqualFold(scheme, "Basic") {
		if raw, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(strings.TrimSpace(s), "=")); err == nil {
			dst := &a // a link such as http://name:password@site/ fills this in
			if program(r) {
				dst = &b
			}
			dst.WriteByte('\n')
			dst.Write(raw)
		}
	}
	return a.String(), b.String()
}

// judge describes a request. Client and Shared are left to the caller.
func judge(r *http.Request, falseBrowser bool) detect.Request {
	q := detect.Request{Method: r.Method, Path: r.URL.Path, UserAgent: r.UserAgent(), Referred: referred(r), FalseBrowser: falseBrowser, Linked: crossSite(r), Size: len(r.URL.RawQuery) + len(r.URL.Path)}
	q.Program = program(r) || q.FalseBrowser && reads(r)
	q.Own = q.Program || typed(r)
	return q
}

// crossSite reports whether another website may have caused the request.
func crossSite(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "cross-site", "same-site":
		return true
	}
	if o := r.Header.Get("Origin"); o != "" {
		u, err := url.Parse(o)
		return err != nil || !strings.EqualFold(u.Host, r.Host)
	}
	return false
}

// fromTool reports whether the request came from a program and not from a page in a
// browser. Pages may send on what stood in a link, so an innocent person who clicked a
// forged link must never count as proof. Browsers always send Sec-Fetch-Site over HTTPS,
// and Origin with every body also without it.
func fromTool(r *http.Request) bool {
	return r.Header.Get("Sec-Fetch-Site") == "" && len(r.Header.Values("Origin")) == 0
}

// Every browser sends Accept-Language and has done so since long before Sec-Fetch-Site.
// Mail and office programs do not always, and they load the pictures of a stranger.
func program(r *http.Request) bool {
	for _, k := range []string{"Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-Dest", "Origin", "Accept-Language"} {
		if len(r.Header.Values(k)) > 0 {
			return false
		}
	}
	return reads(r) && !foreignReferer(r) && !loadsPictures.MatchString(r.UserAgent())
}

var loadsPictures = regexp.MustCompile(`(?i)ms-?office|microsoft office|outlook|applemail|thunderbird|libreoffice|whatsapp`)

// reads leaves out what a browser sends in the background for a page.
func reads(r *http.Request) bool {
	return r.Method != http.MethodOptions && !strings.Contains(r.Header.Get("Content-Type"), "report")
}

func foreignReferer(r *http.Request) bool {
	return r.Referer() != "" && !referred(r)
}

// typed reports a page that a person opened from the address bar or a bookmark.
func typed(r *http.Request) bool {
	return r.Header.Get("Sec-Fetch-Site") == "none" && r.Header.Get("Sec-Fetch-Mode") == "navigate" && r.Header.Get("Sec-Fetch-Dest") == "document"
}

// unknownProxy reports that a proxy which nobody named in trusted_proxies seems to stand
// in front. All visitors share its address, so a block would close the site for everyone.
func (h *Handler) unknownProxy(r *http.Request) bool {
	return len(h.cfg.Trusted) == 0 && len(r.Header.Values("X-Forwarded-For")) > 0
}

// referred reports whether the visitor followed a link on this site.
func referred(r *http.Request) bool {
	u, err := url.Parse(r.Referer())
	return err == nil && u.Host != "" && strings.EqualFold(u.Host, r.Host)
}

// falseBrowser reports whether a program only claims to be a browser. Browsers add
// Sec-Fetch-Site to every request, but only over HTTPS, and the proxy in front knows that.
func (h *Handler) falseBrowser(r *http.Request) bool {
	return r.Header.Get("Sec-Fetch-Site") == "" && r.Header.Get("X-Forwarded-Proto") == "https" &&
		contains(h.cfg.Trusted, peer(r)) && detect.SaysModernBrowser(r.UserAgent())
}

// spyBody keeps a copy of the first bytes while the body streams to the application.
type spyBody struct {
	io.ReadCloser
	mu  sync.Mutex
	buf []byte
}

func (s *spyBody) Read(p []byte) (int, error) {
	n, err := s.ReadCloser.Read(p)
	s.mu.Lock()
	if room := maxScan - len(s.buf); room > 0 {
		s.buf = append(s.buf, p[:min(n, room)]...)
	}
	s.mu.Unlock()
	return n, err
}

// text returns the copy. A compressed body is unpacked, up to the same limit.
func (s *spyBody) text(encoding string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var z io.Reader
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "gzip", "x-gzip":
		g, err := gzip.NewReader(bytes.NewReader(s.buf))
		if err != nil {
			return string(s.buf)
		}
		z = g
	case "deflate":
		d, err := zlib.NewReader(bytes.NewReader(s.buf))
		if err != nil {
			return string(s.buf)
		}
		z = d
	default:
		return string(s.buf)
	}
	b, _ := io.ReadAll(io.LimitReader(z, maxScan)) // the copy may end in the middle
	return string(b)
}

func peer(r *http.Request) netip.Addr {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

// visitor finds the real client. X-Forwarded-For counts only from trusted proxies.
func (h *Handler) visitor(r *http.Request) netip.Addr {
	addr := peer(r)
	fwd := r.Header.Values("X-Forwarded-For")
	if !contains(h.cfg.Trusted, addr) {
		if len(fwd) > 0 && (len(h.cfg.Trusted) == 0 || addr.IsPrivate() || addr.IsLoopback()) {
			h.warnOnce.Do(func() {
				h.log.Warn("a proxy forwards visitors but is not in trusted_proxies, so all of them look like one address and nobody is blocked", "proxy", addr.String())
			})
		}
		return addr
	}
	hops := strings.Split(strings.Join(fwd, ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		hop := strings.TrimSpace(hops[i])
		a, err := netip.ParseAddr(hop)
		if err != nil { // some proxies add the port
			p, err := netip.ParseAddrPort(hop)
			if err != nil {
				break
			}
			a = p.Addr()
		}
		addr = a.Unmap()
		if !contains(h.cfg.Trusted, addr) {
			break
		}
	}
	return addr
}

func contains(ps []netip.Prefix, a netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Server wraps the handler with timeouts that still allow long downloads and streams.
func Server(h http.Handler) *http.Server {
	return &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10}
}

// Listen opens the TCP listener.
func Listen(addr string) (net.Listener, error) { return net.Listen("tcp", addr) }
