// Package proxy forwards traffic to the protected application and watches it.
package proxy

import (
	"context"
	"encoding/base64"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/SableWarden/sablewarden/internal/canary"
	"github.com/SableWarden/sablewarden/internal/config"
	"github.com/SableWarden/sablewarden/internal/decoy"
	"github.com/SableWarden/sablewarden/internal/detect"
)

const maxScan = 64 << 10

type ctxKey struct{}

// Handler is the reverse proxy.
type Handler struct {
	cfg      *config.Config
	minter   *canary.Minter
	decoys   *decoy.Set
	engine   *detect.Engine
	log      *slog.Logger
	rp       *httputil.ReverseProxy
	warnOnce sync.Once
}

// New builds the handler. cfg must be validated.
func New(cfg *config.Config, m *canary.Minter, d *decoy.Set, e *detect.Engine, log *slog.Logger) *Handler {
	h := &Handler{cfg: cfg, minter: m, decoys: d, engine: e, log: log}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil // the application is local: never send its traffic to an outbound proxy
	tr.DisableCompression = true
	tr.MaxIdleConnsPerHost = 100
	h.rp = &httputil.ReverseProxy{
		Transport: tr,
		Rewrite:   h.rewrite,
		ModifyResponse: func(r *http.Response) error {
			if q, ok := r.Request.Context().Value(ctxKey{}).(detect.Request); ok {
				h.safely(func() { h.engine.Status(q, r.StatusCode) })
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
	return h
}

func (h *Handler) rewrite(p *httputil.ProxyRequest) {
	p.SetURL(h.cfg.UpstreamURL)
	p.Out.Host = p.In.Host
	if h.cfg.UpstreamURL.RawQuery == "" {
		p.Out.URL.RawQuery = p.In.URL.RawQuery // pass it on exactly as received
	}
	if !contains(h.cfg.Trusted, peer(p.In)) {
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
	visitor := h.visitor(r)
	if !visitor.IsValid() || contains(h.cfg.Ignored, visitor) {
		h.rp.ServeHTTP(w, r)
		return
	}
	q := detect.Request{Client: visitor, Method: r.Method, Path: r.URL.Path, UserAgent: r.UserAgent()}
	h.safely(func() {
		h.engine.Seen(q)
		h.scan(q, requestText(r))
	})
	if name := h.decoys.Match(r.URL.Path); name != "" {
		h.safely(func() { h.engine.Decoy(q, name) })
		body := h.decoys.Serve(w, r, name, detect.Key(visitor))
		h.safely(func() { h.scan(q, body) })
		return
	}
	var spy *spyBody
	if r.Body != nil && r.Body != http.NoBody && r.ContentLength != 0 {
		spy = &spyBody{ReadCloser: r.Body}
		r.Body = spy
	}
	// Deferred because ReverseProxy panics when a client disconnects mid response.
	defer func() {
		if spy != nil {
			h.safely(func() { h.scan(q, spy.text()) })
		}
	}()
	h.rp.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, q)))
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

func (h *Handler) scan(q detect.Request, text string) {
	if hit, ok := h.minter.Find(text); ok {
		h.engine.Canary(q, hit.Kind, hit.Origin)
	}
}

// requestText joins the places where a stolen credential can appear outside the body.
func requestText(r *http.Request) string {
	var b strings.Builder
	b.WriteString(r.URL.Path)
	b.WriteByte('\n')
	b.WriteString(r.URL.RawQuery)
	for _, vs := range r.Header {
		for _, v := range vs {
			b.WriteByte('\n')
			b.WriteString(v)
		}
	}
	if s, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Basic "); ok {
		if raw, err := base64.StdEncoding.DecodeString(s); err == nil {
			b.WriteByte('\n')
			b.Write(raw)
		}
	}
	return b.String()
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

func (s *spyBody) text() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return string(s.buf)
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
		if len(fwd) > 0 && (addr.IsPrivate() || addr.IsLoopback()) {
			h.warnOnce.Do(func() {
				h.log.Warn("a local proxy forwards visitors but is not in trusted_proxies, so all of them look like one address", "proxy", addr.String())
			})
		}
		return addr
	}
	hops := strings.Split(strings.Join(fwd, ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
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
