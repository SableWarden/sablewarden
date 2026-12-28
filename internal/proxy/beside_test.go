package proxy

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/SableWarden/sablewarden/internal/config"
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
