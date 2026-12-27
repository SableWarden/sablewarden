package panel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/SableWarden/sablewarden/internal/ai"
	"github.com/SableWarden/sablewarden/internal/block"
	"github.com/SableWarden/sablewarden/internal/detect"
)

// analysis is the state of one explanation. It is kept in memory only.
type analysis struct {
	until   time.Time // the last finding it covers
	running bool
	answer  *ai.Answer
	problem string
}

type incidentView struct {
	Client       string
	Last         detect.Event
	Events       []detect.Event
	Blocked      bool
	AIOn, Share  bool
	Host, Model  string
	Text, Digest string
	Instructions string
	Running      bool
	Stale        bool
	Answer       *ai.Answer
	Problem      string

	labels *strings.Replacer
}

// load collects an incident. The text it returns is what would be sent.
func (p *Panel) load(client string) (incidentView, bool) {
	blocked := false
	active, _ := p.blocks.Snapshot()
	for _, b := range active {
		blocked = blocked || b.Client.String() == client
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	own := p.recent[client]
	if len(own) == 0 {
		return incidentView{}, false
	}
	own = append([]detect.Event{}, own...)
	v := incidentView{Client: client, Last: latest(own), Events: own, Blocked: blocked, AIOn: p.ai != nil}
	if p.ai == nil {
		return v, true
	}
	names := map[string]bool{}
	for _, e := range own {
		names[e.LinkedTo] = true
	}
	var linked []detect.Event
	for other, h := range p.recent {
		if other == client {
			continue
		}
		related := names[other]
		for _, e := range h {
			related = related || e.LinkedTo == client
		}
		if related {
			linked = append(linked, h...)
		}
	}
	sort.Slice(linked, func(i, j int) bool {
		if !linked[i].Time.Equal(linked[j].Time) {
			return linked[i].Time.Before(linked[j].Time)
		}
		return linked[i].Client < linked[j].Client
	})
	if len(linked) > maxLinked {
		linked = linked[len(linked)-maxLinked:]
	}
	v.Host, v.Model, v.Share, v.Instructions = p.ai.Host(), p.ai.Model(), p.ai.ShareAddresses(), p.ai.Instructions()
	v.Text, v.labels = ai.Describe(own, linked, blocked, p.blocks.Auto(), v.Share)
	sum := sha256.Sum256([]byte(v.Text))
	v.Digest = hex.EncodeToString(sum[:])
	if a := p.analyses[client]; a != nil {
		v.Running, v.Answer, v.Problem, v.Stale = a.running, a.answer, a.problem, !a.until.Equal(v.Last.Time)
	}
	return v, true
}

func (p *Panel) incident(w http.ResponseWriter, r *http.Request) {
	if !p.signedIn(r) {
		p.render(w, http.StatusOK, view{})
		return
	}
	p.showIncident(w, http.StatusOK, r.URL.Query().Get("client"), "")
}

func (p *Panel) showIncident(w http.ResponseWriter, status int, client, problem string) {
	v, ok := p.load(client)
	if !ok {
		p.show(w, http.StatusNotFound, "This visitor is no longer in the list.")
		return
	}
	p.render(w, status, view{SignedIn: true, Error: problem, Incident: &v})
}

// explain sends exactly the text that the owner has just seen, or nothing.
func (p *Panel) explain(w http.ResponseWriter, r *http.Request) {
	if !p.signedIn(r) || p.ai == nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	client := r.PostFormValue("client")
	v, ok := p.load(client)
	if !ok {
		p.show(w, http.StatusNotFound, "This visitor is no longer in the list.")
		return
	}
	if r.PostFormValue("digest") != v.Digest {
		p.showIncident(w, http.StatusConflict, client, "the incident has changed, check the text again before sending")
		return
	}
	p.mu.Lock()
	if p.running {
		p.mu.Unlock()
		p.showIncident(w, http.StatusConflict, client, "another explanation is still running")
		return
	}
	p.running = true
	a := &analysis{until: v.Last.Time, running: true}
	p.analyses[client] = a
	p.mu.Unlock()
	p.audit(block.Action{Time: time.Now().UTC(), Action: "ai_request", Target: client, By: "panel", Reason: v.Host + " " + v.Model})

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), ai.Timeout)
		defer cancel()
		answer, err := p.askSafely(ctx, v.Text)
		p.mu.Lock()
		defer p.mu.Unlock()
		p.running, a.running = false, false
		if err != nil {
			a.problem = err.Error()
			return
		}
		answer.Restore(v.labels)
		a.answer = &answer
	}()
	http.Redirect(w, r, "/incident?client="+url.QueryEscape(client), http.StatusSeeOther)
}

// askSafely keeps a bug in the optional AI part from stopping the whole proxy.
func (p *Panel) askSafely(ctx context.Context, text string) (answer ai.Answer, err error) {
	defer func() {
		if recover() != nil {
			err = ai.ErrBadAnswer
		}
	}()
	return p.ai.Explain(ctx, text)
}
