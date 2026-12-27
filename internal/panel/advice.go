package panel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"time"

	"github.com/SableWarden/sablewarden/internal/ai"
	"github.com/SableWarden/sablewarden/internal/block"
)

// consult is the last request of one page to the model. It is kept in memory only.
type consult struct {
	subject  string // the attack it is about, empty when the page has only one subject
	digest   string
	running  bool
	problem  string
	reply    *ai.Reply
	picks    *ai.DecoyPicks
	forecast *ai.Forecast
}

// consultView shows the exact text before it is sent.
type consultView struct {
	Action, Label, Host, Model, Text, Instructions, Digest string

	Running bool
	Problem string
	Reply   *ai.Reply
	Picks   *ai.DecoyPicks

	Subject  string
	Note     string // about the addresses in the text
	Forecast *ai.Forecast
	Stale    bool // the forecast is about an earlier text
	labels   *strings.Replacer
}

func (p *Panel) consultView(name, action, label, text, instructions string) *consultView {
	return p.consultAbout("", name, action, label, text, instructions)
}

func (p *Panel) consultAbout(subject, name, action, label, text, instructions string) *consultView {
	sum := sha256.Sum256([]byte(text))
	v := &consultView{Subject: subject, Action: action, Label: label, Host: p.ai.Host(), Model: p.ai.Model(), Text: text, Instructions: instructions, Digest: hex.EncodeToString(sum[:])}
	p.mu.Lock()
	defer p.mu.Unlock()
	if c := p.consults[name]; c != nil && c.subject == subject {
		// Advice about an older report would only confuse. Picks are checked again instead,
		// and a forecast is marked, because an attack that goes on changes all the time.
		if c.running || c.picks != nil || subject != "" || c.digest == v.Digest {
			v.Running, v.Problem, v.Reply, v.Picks = c.running, c.problem, c.reply, c.picks
			v.Forecast, v.Stale = c.forecast, c.digest != v.Digest
		}
	}
	return v
}

// consult sends exactly the text that the owner has just seen, or returns the problem.
func (p *Panel) consult(r *http.Request, name string, v *consultView, ask func(context.Context, *consult) error) string {
	if r.PostFormValue("digest") != v.Digest {
		return "the text has changed, check it again before sending"
	}
	p.mu.Lock()
	if p.running {
		p.mu.Unlock()
		return "the model is still working on another request"
	}
	c := &consult{subject: v.Subject, digest: v.Digest, running: true}
	p.running, p.consults[name] = true, c
	p.mu.Unlock()
	p.audit(block.Action{Time: time.Now().UTC(), Action: "ai_" + name, By: "panel", Reason: v.Host + " " + v.Model})
	got := &consult{}
	p.think(func(ctx context.Context) error { return ask(ctx, got) }, func(err error) {
		c.running = false
		if err != nil {
			c.problem = err.Error()
			return
		}
		c.reply, c.picks, c.forecast = got.reply, got.picks, got.forecast
	})
	return ""
}
