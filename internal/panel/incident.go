package panel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/SableWarden/sablewarden/internal/ai"
	"github.com/SableWarden/sablewarden/internal/attck"
	"github.com/SableWarden/sablewarden/internal/block"
	"github.com/SableWarden/sablewarden/internal/detect"
	"github.com/SableWarden/sablewarden/internal/report"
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
	InAttack     bool
	Last         detect.Event
	Events       []detect.Event
	Tool         string
	Techniques   []attck.Technique
	Blocked      bool
	AIOn, Share  bool
	Host, Model  string
	Text, Digest string
	Instructions string
	Running      bool
	Stale        bool
	Answer       *ai.Answer
	Problem      string
	Excepted     bool // already never blocked
	Strong       bool // strong evidence: no exception may be suggested

	labels *strings.Replacer
}

// load collects an incident. The text it returns is what would be sent.
func (p *Panel) load(client string) (incidentView, bool) {
	blocked := false
	active, exceptions := p.blocks.Snapshot()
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
	var signals []string
	for _, e := range own {
		signals = append(signals, e.Signal)
		if e.Tool != "" {
			v.Tool = e.Tool
		}
	}
	v.Techniques = attck.All(signals)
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
	if a, err := netip.ParseAddr(client); err == nil {
		for _, x := range exceptions {
			v.Excepted = v.Excepted || x.Range.Contains(a)
		}
	}
	// An attacker could talk the model into an exception, so this is decided here.
	for _, e := range append(own[:len(own):len(own)], linked...) {
		for _, s := range append([]string{e.Signal}, e.Signals...) {
			v.Strong = v.Strong || s == detect.SigCanary || s == detect.SigAgentUA
		}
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
	for _, a := range p.attacks() {
		v.InAttack = v.InAttack || len(a.Members) > 1 && a.Has(client)
	}
	p.render(w, status, view{SignedIn: true, Error: problem, Incident: &v})
}

// report offers the incident as a file for people outside.
func (p *Panel) report(w http.ResponseWriter, r *http.Request) {
	if !p.signedIn(r) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	var b bytes.Buffer
	if err := report.Write(&b, p.dir, r.URL.Query().Get("client"), p.lang, p.Version, time.Now()); err != nil {
		p.show(w, http.StatusNotFound, "The report could not be written.")
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="sablewarden-incident-`+time.Now().UTC().Format("20060102-1504")+`.md"`)
	w.Write(b.Bytes())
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
		p.showIncident(w, http.StatusConflict, client, "the model is still working on another request")
		return
	}
	p.running = true
	a := &analysis{until: v.Last.Time, running: true}
	p.analyses[client] = a
	p.mu.Unlock()
	p.audit(block.Action{Time: time.Now().UTC(), Action: "ai_request", Target: client, By: "panel", Reason: v.Host + " " + v.Model})

	var answer ai.Answer
	p.think(func(ctx context.Context) (err error) {
		answer, err = p.ai.Explain(ctx, v.Text)
		return err
	}, func(err error) {
		a.running = false
		if err != nil {
			a.problem = err.Error()
			return
		}
		answer.Restore(v.labels)
		a.answer = &answer
	})
	http.Redirect(w, r, "/incident?client="+url.QueryEscape(client), http.StatusSeeOther)
}

// think asks the model in the background. done runs with p.mu held. A bug in this
// optional part must not stop the whole proxy.
func (p *Panel) think(ask func(context.Context) error, done func(error)) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), ai.Timeout)
		defer cancel()
		err := func() (err error) {
			defer func() {
				if recover() != nil {
					err = ai.ErrBadAnswer
				}
			}()
			return ask(ctx)
		}()
		p.mu.Lock()
		defer p.mu.Unlock()
		p.running = false
		done(err)
	}()
}
