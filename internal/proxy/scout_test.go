package proxy

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/SableWarden/sablewarden/internal/config"
	"github.com/SableWarden/sablewarden/internal/scout"
)

// The Scout must see the real files behind the decoys, raise no findings and prove the
// site by itself. A stranger must learn nothing.
func TestScoutThroughTheProxy(t *testing.T) {
	leaked := false
	r := newRig(t, func(w http.ResponseWriter, q *http.Request) {
		leaked = leaked || q.Header.Get(scout.Header) != ""
		if q.URL.Path == "/.env" {
			io.WriteString(w, "REAL_KEY=1\n")
			return
		}
		if q.URL.Path != "/" {
			http.NotFound(w, q)
		}
	}, func(c *config.Config) { c.Blocking.Enabled = true })
	keys := scout.NewKeys([]byte(strings.Repeat("s", 32)))
	u, _ := url.Parse(r.front.URL)
	r.front.Config.Handler.(*Handler).LetScout(keys, u.Host)

	rep, err := scout.Run(t.Context(), scout.Options{Site: u, Keys: keys, Client: &http.Transport{},
		IsDecoy: func(s string) bool { _, ok := r.minter.Find(s); return ok }, Covered: func(p string) bool { return p == "/.env" }})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range rep.Findings {
		found = found || f.Where == "/.env" && f.Hidden
	}
	if !found {
		t.Errorf("the real file behind the decoy was missed: %+v", rep.Findings)
	}
	if e := r.last(); e.Client != "" {
		t.Errorf("the Scout raised a finding: %+v", e)
	}
	if leaked {
		t.Error("the application received the signature")
	}

	sig := keys.Sign(u.Host, "/.env", time.Now())
	for name, q := range map[string][3]string{
		"no signature":    {"GET", scout.ProofPath, ""},
		"wrong signature": {"GET", scout.ProofPath, "1.2"},
		"other path":      {"GET", scout.ProofPath, sig},
	} {
		if resp, _ := send(t, q[0], r.front.URL+q[1], "", http.Header{scout.Header: {q[2]}}); resp.StatusCode != 404 {
			t.Errorf("%s: got %d", name, resp.StatusCode)
		}
	}
	if _, body := send(t, "GET", r.front.URL+"/.env", "", http.Header{scout.Header: {"1.2"}}); strings.Contains(body, "REAL_KEY") {
		t.Error("a forged signature reached the real file")
	}
	if _, body := send(t, "POST", r.front.URL+"/.env", "", http.Header{scout.Header: {sig}}); strings.Contains(body, "REAL_KEY") {
		t.Error("a signature worked for another method")
	}
}
