package panel

import (
	"context"
	"io"
	"log/slog"
	"net/url"
	"strings"
	"testing"

	"github.com/SableWarden/sablewarden/internal/scout"
)

func TestScoutPage(t *testing.T) {
	p, _, base, c, _, _, dir := withModel(t, "{}")
	if body := get(t, c, base+"/scout"); !strings.Contains(body, `action="/login"`) {
		t.Fatal("open without a password")
	}
	c.PostForm(base+"/login", url.Values{"password": {pass}})
	if body := get(t, c, base+"/scout"); !strings.Contains(body, "Set the public address") {
		t.Fatal("no hint without a site")
	}
	c.PostForm(base+"/scout", nil) // must not crash

	u, _ := url.Parse("https://example.com")
	fail := scout.ErrNotProven
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	p.LetScout(u, "the-proof", func(context.Context) (*scout.Report, error) {
		if fail != nil {
			return nil, fail
		}
		r := &scout.Report{Site: u.String(), Findings: []scout.Finding{{ID: "version_shown", Severity: "low", Where: "Server", Detail: "<script>x"}}}
		return r, r.Save(dir)
	}, log)
	c.PostForm(base+"/scout", nil)
	body := waitFor(t, c, base+"/scout", "the-proof")
	if !strings.Contains(body, "https://example.com"+scout.FilePath) {
		t.Error("the address of the proof file is missing")
	}
	fail = nil
	c.PostForm(base+"/scout", nil)
	body = waitFor(t, c, base+"/scout", "Hide the version")
	if strings.Contains(body, "<script>") || !strings.Contains(body, "&lt;script&gt;x") || strings.Contains(body, "the-proof") {
		t.Error(body)
	}
}
