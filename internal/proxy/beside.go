package proxy

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SableWarden/sablewarden/internal/detect"
	"github.com/SableWarden/sablewarden/internal/scout"
)

// Beside the site, SableWarden does not carry the traffic. The web server sends it only
// the decoys and proven attackers, asks before a request goes on, and passes copies of the
// rest. When SableWarden does not answer, the web server goes on without it.
//
// The web server sets these headers itself, so a visitor cannot fill them in.
const (
	BesideHeader = "X-Sablewarden-Beside" // one of the parts below
	IDHeader     = "X-Sablewarden-Id"     // joins the parts of one request
	URIHeader    = "X-Sablewarden-Uri"
	MethodHeader = "X-Sablewarden-Method"

	PartGate = "gate" // a question: may this request go on? Without the body
	PartBody = "body" // a copy of a request that passed the gate
	PartCopy = "copy" // a copy of a request that nobody asked about
	PartAway = "away" // a request that the gate refused
)

// proofs are reasons that only an attacker can cause. Everything else, such as a flood or
// a block set by hand, gets the page for blocked visitors and never the false copy.
var proofs = []string{detect.SigCanary, detect.SigInjection, detect.SigSeries, detect.SigRecords, detect.SigAgentUA}

// diverted reports whether the visitor is a proven attacker who gets the false copy.
func (h *Handler) diverted(visitor netip.Addr) bool {
	return h.shadow != nil && slices.Contains(proofs, h.blocks.Reason(detect.Key(visitor)))
}

// busy reports whether a proven attacker goes on in the false back office. The site stays
// closed for them, and the office stays open.
func (h *Handler) busy(r *http.Request, visitor netip.Addr) bool {
	return h.cfg.Office && h.decoys.Match(r.URL.Path) == h.decoys.PanelPath() && slices.Contains(proofs, h.blocks.Reason(detect.Key(visitor)))
}

// application returns where the requests of a visitor go.
func (h *Handler) application(visitor netip.Addr) http.Handler {
	if h.diverted(visitor) {
		return h.shadow
	}
	return h.rp
}

// beside handles the parts that a web server sends. It reports false for a decoy and for
// a visitor who was sent away, because those get a real answer.
func (h *Handler) beside(w http.ResponseWriter, r *http.Request) bool {
	part, id := r.Header.Get(BesideHeader), r.Header.Get(IDHeader)
	uri, method := r.Header.Get(URIHeader), r.Header.Get(MethodHeader)
	for _, k := range []string{BesideHeader, IDHeader, URIHeader, MethodHeader} {
		r.Header.Del(k)
	}
	if part != "" && !contains(h.cfg.Trusted, peer(r)) {
		// Somebody else in the network, or a web server that is not in the settings. The
		// second one must not lose its site, so the answer lets everything pass.
		h.strangerOnce.Do(func() {
			h.log.Warn("a program that is not in trusted_proxies speaks like the web server and is ignored", "address", peer(r).String())
		})
		w.WriteHeader(http.StatusNoContent)
		return true
	}
	visitor := h.visitor(r)
	switch part {
	case PartGate, PartCopy, PartBody:
		if u, err := url.ParseRequestURI(uri); err == nil {
			r.URL, r.RequestURI = u, uri
		} else {
			r.URL = &url.URL{Path: uri} // it is still worth a look
		}
		if method != "" {
			r.Method = method
		}
	case PartAway:
		if h.blocks.Check(detect.Key(visitor)) > 0 {
			return false
		}
		http.Error(w, "Forbidden", http.StatusForbidden) // the web server itself refused this one
		return true
	default:
		return false
	}
	if !visitor.IsValid() || contains(h.cfg.Ignored, visitor) || h.signed(r) {
		w.WriteHeader(http.StatusNoContent)
		return true
	}
	q := judge(r, h.falseBrowser(r))
	q.Client, q.Shared = visitor, h.unknownProxy(r)
	if part != PartBody {
		h.safely(func() { h.arrived(q, r) })
	}
	if part == PartGate {
		h.pending.request(h, id, q)
		status := http.StatusNoContent
		if h.blocks.Check(detect.Key(visitor)) > 0 {
			status = http.StatusForbidden
		}
		w.WriteHeader(status)
		return true
	}
	if part == PartCopy && h.blocks.Auto() {
		h.gateOnce.Do(func() {
			h.log.Warn("blocking is on, but the web server does not ask before it passes requests on. Run \"sablewarden nginx\" again with the same settings")
		})
	}
	spy := &spyBody{ReadCloser: r.Body}
	io.Copy(io.Discard, io.LimitReader(spy, maxScan))
	w.WriteHeader(http.StatusNoContent) // the web server waits for nothing else
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	login := false
	h.safely(func() {
		text := spy.text(r.Header.Get("Content-Encoding"))
		h.scan(q, text, fromTool(r))
		text = bodyText(r, text)
		login = asksLogin(q, text)
		h.inspectBody(q, text)
	})
	if part == PartCopy {
		h.pending.request(h, id, q)
	}
	if login {
		h.pending.login(h, id)
	}
	return true
}

// arrived judges everything about a request except its body.
func (h *Handler) arrived(q detect.Request, r *http.Request) {
	h.engine.Seen(q)
	address, secrets := requestText(r)
	h.scan(q, address, false)
	h.scan(q, secrets, fromTool(r))
	h.inspect(q, r)
	if !q.Shared && !h.blocks.Exempt(detect.Key(q.Client)) {
		h.engine.Flood(q)
	}
}

// inspectBody looks for attacks in a body.
func (h *Handler) inspectBody(q detect.Request, text string) {
	if detect.SignIn(q.Path) { // nobody writes prose here, so all rules apply
		h.engine.Content(q, "", "", detect.Attacks(text, false), "body "+text)
		return
	}
	// Services such as GitHub or an SMS gateway pass on what strangers write.
	h.engine.Content(q, "", "", detect.Attacks(text, true), "")
}

// signed reports whether the owner's Scout sent the request.
func (h *Handler) signed(r *http.Request) bool {
	sig := r.Header.Get(scout.Header)
	return h.scout != nil && sig != "" && r.Method == http.MethodGet && h.scout.Valid(sig, h.scoutHost, r.URL.Path, time.Now())
}

// pending joins the parts of one request, which can arrive in any order. Old entries go
// away by themselves, so requests without an answer cannot fill the memory.
type pending struct {
	mu       sync.Mutex
	now, old map[string]*exchange
	since    time.Time
	asked    int  // requests seen so far, up to silentAfter
	answered bool // at least one status came
}

// silentAfter is how many requests without any status show that the log is not connected.
const silentAfter = 100

type exchange struct {
	q        *detect.Request
	signIn   bool // the body holds a password
	counted  bool
	status   int
	location string
}

const (
	maxPending  = 10000
	pendingLife = 30 * time.Second
)

func (p *pending) update(h *Handler, id string, fn func(*exchange)) {
	if len(id) < 8 || len(id) > 64 {
		return
	}
	p.mu.Lock()
	if p.now == nil || len(p.now) >= maxPending || time.Since(p.since) > pendingLife {
		p.old, p.now, p.since = p.now, map[string]*exchange{}, time.Now()
	}
	x := p.now[id]
	if x == nil {
		if x = p.old[id]; x == nil {
			x = &exchange{}
		}
		p.now[id] = x
	}
	fn(x)
	var status, login bool
	if x.q != nil && x.status != 0 {
		status, x.counted = !x.counted, true
		if x.signIn {
			x.signIn = false
			login = (&answer{status: x.status, location: x.location}).refused(*x.q)
		}
	}
	done := *x
	p.mu.Unlock()
	h.safely(func() {
		if status {
			h.engine.Status(*done.q, done.status)
			if done.status == http.StatusNotFound {
				h.decoys.Missed(done.q.Path)
			}
		}
		if login {
			h.engine.RefusedLogin(*done.q)
		}
	})
}

func (p *pending) request(h *Handler, id string, q detect.Request) {
	silent := false
	p.update(h, id, func(x *exchange) {
		x.q = &q
		if p.asked < silentAfter {
			p.asked++
			silent = p.asked == silentAfter && !p.answered
		}
	})
	if silent {
		h.log.Warn("nginx does not report how the application answers, so guessed passwords and searches for missing pages stay unseen. A server block with an access_log line of its own needs this one too", "line", "access_log syslog:server="+h.cfg.Listen+",tag=sablewarden sablewarden;")
	}
}

func (p *pending) login(h *Handler, id string) {
	p.update(h, id, func(x *exchange) { x.signIn = true })
}

// Statuses reads the answers of the application, which the web server reports as syslog
// messages: the id of the request, the status and the target of a redirect. It returns
// when the connection is closed.
func (h *Handler) Statuses(c net.PacketConn) error {
	buf := make([]byte, 8<<10)
	for {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			return err
		}
		if a, ok := from.(*net.UDPAddr); ok && !contains(h.cfg.Trusted, a.AddrPort().Addr().Unmap()) {
			continue
		}
		_, line, _ := strings.Cut(string(buf[:n]), "sablewarden: ")
		id, rest, _ := strings.Cut(strings.TrimSpace(line), " ")
		code, location, _ := strings.Cut(rest, " ")
		status, err := strconv.Atoi(code)
		if err != nil || status < 100 || status > 599 {
			continue
		}
		if location == "-" {
			location = ""
		}
		h.pending.update(h, id, func(x *exchange) { x.status, x.location, h.pending.answered = status, location, true })
	}
}

// Learn keeps the look of the application's pages up to date for the decoys, until ctx
// ends. In front of the site this happens by itself.
func (h *Handler) Learn(ctx context.Context, host string) {
	c := &http.Client{Timeout: 5 * time.Second, Transport: h.rp.(*httputil.ReverseProxy).Transport}
	for {
		if req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.cfg.UpstreamURL.JoinPath("/").String(), nil); err == nil {
			req.Host = host
			req.Header.Set("User-Agent", "SableWarden (learns how pages of this site look)")
			req.Header.Set("Accept", "text/html")
			if resp, err := c.Do(req); err == nil {
				h.look.learn(resp)
				resp.Body.Close()
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(10 * time.Minute):
		}
	}
}
