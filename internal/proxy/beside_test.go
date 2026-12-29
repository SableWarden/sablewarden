package proxy

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/SableWarden/sablewarden/internal/config"
	"github.com/SableWarden/sablewarden/internal/decoy"
	"github.com/SableWarden/sablewarden/internal/detect"
)

func shadowRig(t *testing.T) *rig {
	shadow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "false") }))
	t.Cleanup(shadow.Close)
	return newRig(t, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "real") }, func(c *config.Config) {
		c.Shadow, c.TrustedProxies = shadow.URL, []string{"127.0.0.1"}
	})
}

func TestProvenAttackersGetTheFalseCopy(t *testing.T) {
	r := shadowRig(t)
	thief, other := http.Header{"X-Forwarded-For": {"203.0.113.9"}}, http.Header{"X-Forwarded-For": {"192.0.2.7"}}
	r.blocks.Enforce(detect.Evidence{Client: netip.MustParseAddr("203.0.113.9"), Address: netip.MustParseAddr("203.0.113.9"), Reason: detect.SigCanary})
	if resp, body := send(t, "GET", r.front.URL+"/", "", thief); resp.StatusCode != 200 || body != "false" {
		t.Errorf("the attacker got %d %q", resp.StatusCode, body)
	}
	if _, body := send(t, "GET", r.front.URL+"/", "", other); body != "real" {
		t.Errorf("another visitor got %q", body)
	}
}

func TestOthersNeverGetTheFalseCopy(t *testing.T) {
	r := shadowRig(t)
	flood, byHand := netip.MustParseAddr("203.0.113.9"), netip.MustParseAddr("203.0.113.10")
	r.blocks.Enforce(detect.Evidence{Client: flood, Address: flood, Reason: detect.SigFlood})
	if err := r.blocks.Add(byHand, time.Hour); err != nil {
		t.Fatal(err)
	}
	for _, a := range []netip.Addr{flood, byHand} {
		if resp, _ := send(t, "GET", r.front.URL+"/", "", http.Header{"X-Forwarded-For": {a.String()}}); resp.StatusCode != 403 && resp.StatusCode != 429 {
			t.Errorf("%s got %d", a, resp.StatusCode)
		}
	}
}

func TestInnerHeadersMeanNothingInFrontOfTheSite(t *testing.T) {
	r := newRig(t, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "real") }, nil)
	if _, body := send(t, "GET", r.front.URL+"/", "", http.Header{BesideHeader: {PartGate}}); body != "real" {
		t.Errorf("got %q", body)
	}
}

// Another container in the same network can reach the port, but it is not the web server.
func TestOnlyTheWebServerSpeaksForVisitors(t *testing.T) {
	for _, c := range []struct {
		trusted string
		heard   bool
	}{{"127.0.0.1", true}, {"192.0.2.1", false}} {
		r := newRig(t, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "real") }, func(cfg *config.Config) {
			cfg.Beside = true
		})
		h := r.front.Config.Handler.(*Handler)
		h.cfg.Trusted = []netip.Prefix{netip.MustParsePrefix(c.trusted + "/32")} // the settings always add this machine
		resp, body := send(t, "GET", r.front.URL+"/", "", http.Header{BesideHeader: {PartGate}, IDHeader: {"12345678"}, URIHeader: {"/.env"}, MethodHeader: {"GET"}, "X-Forwarded-For": {"203.0.113.9"}})
		if resp.StatusCode != 204 || body != "" {
			t.Errorf("%s: a web server would lose its site: %d %q", c.trusted, resp.StatusCode, body)
		}
		status := func() int {
			h.pending.mu.Lock()
			defer h.pending.mu.Unlock()
			if x := h.pending.now["12345678"]; x != nil {
				return x.status
			}
			return 0
		}
		h.pending.mu.Lock()
		noted := len(h.pending.now) > 0
		h.pending.mu.Unlock()
		if noted != c.heard {
			t.Errorf("%s: noted is %v", c.trusted, noted)
		}

		// The same for the messages about how the web server answered.
		udp, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go h.Statuses(udp)
		out, err := net.Dial("udp", udp.LocalAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprint(out, "<190>sablewarden: 12345678 404 -")
		for i := 0; i < 20 && status() == 0; i++ {
			time.Sleep(10 * time.Millisecond)
		}
		if (status() == 404) != c.heard {
			t.Errorf("%s: status %d", c.trusted, status())
		}
		out.Close()
		udp.Close()
	}
}

// The panel shows how many requests a block kept away, so each one counts once, however
// often it is looked at on its way.
func TestStoppedRequestsCountOnce(t *testing.T) {
	attacker := netip.MustParseAddr("203.0.113.9")
	from := func(more ...string) http.Header {
		h := http.Header{"X-Forwarded-For": {attacker.String()}}
		for i := 0; i < len(more); i += 2 {
			h.Set(more[i], more[i+1])
		}
		return h
	}
	for name, c := range map[string]struct {
		change func(*config.Config)
		path   string
		parts  []string
		want   int64
	}{
		"refused":               {nil, "/", []string{""}, 1},
		"false back office":     {func(c *config.Config) { c.Office, c.PanelPath = true, decoy.OldPanelPath }, decoy.OldPanelPath, []string{""}, 1},
		"asked by a web server": {func(c *config.Config) { c.Beside = true }, "/", []string{PartGate, PartAway}, 1},
		"only the question":     {func(c *config.Config) { c.Beside = true }, "/", []string{PartGate}, 0},
	} {
		r := newRig(t, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "real") }, func(cfg *config.Config) {
			cfg.TrustedProxies, cfg.Blocking.Enabled = []string{"127.0.0.1"}, true
			if c.change != nil {
				c.change(cfg)
			}
		})
		r.blocks.Enforce(detect.Evidence{Client: attacker, Address: attacker, Reason: detect.SigCanary})
		for _, part := range c.parts {
			h := from()
			if part != "" {
				h = from(BesideHeader, part, IDHeader, "12345678", URIHeader, c.path, MethodHeader, "GET")
			}
			if _, body := send(t, "GET", r.front.URL+c.path, "", h); body == "real" {
				t.Errorf("%s: the request reached the site", name)
			}
		}
		if blocks, _ := r.blocks.Snapshot(); len(blocks) != 1 || blocks[0].Stopped != c.want {
			t.Errorf("%s: got %+v, not %d", name, blocks, c.want)
		}
	}
}
