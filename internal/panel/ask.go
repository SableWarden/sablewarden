package panel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/SableWarden/sablewarden/internal/ai"
	"github.com/SableWarden/sablewarden/internal/block"
	"github.com/SableWarden/sablewarden/internal/eventlog"
)

// draft is a prepared question. It is sent only after the owner has seen it.
type draft struct {
	question, text, digest string
	days                   int
	labels                 *strings.Replacer
}

// asked is the last question that was sent. It is kept in memory only.
type asked struct {
	question string
	running  bool
	reply    *ai.Reply
	problem  string
}

type askView struct {
	Host, Model, Instructions string
	Share                     bool
	Question, Text, Digest    string // the draft
	Days                      int
	Asked, Problem            string // the last question
	Running                   bool
	Reply                     *ai.Reply
}

func (p *Panel) askPage(w http.ResponseWriter, r *http.Request) {
	if !p.signedIn(r) {
		p.render(w, http.StatusOK, view{})
		return
	}
	p.showAsk(w, r, http.StatusOK, "")
}

func (p *Panel) showAsk(w http.ResponseWriter, r *http.Request, status int, problem string) {
	if p.ai == nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	v := askView{Host: p.ai.Host(), Model: p.ai.Model(), Share: p.ai.ShareAddresses(), Instructions: p.ai.AskInstructions(), Days: 7}
	p.mu.Lock()
	if d := p.draft; d != nil {
		v.Question, v.Text, v.Digest, v.Days = d.question, d.text, d.digest, d.days
	}
	if a := p.asked; a != nil {
		v.Asked, v.Problem, v.Running, v.Reply = a.question, a.problem, a.running, a.reply
	}
	p.mu.Unlock()
	p.render(w, status, view{SignedIn: true, Error: problem, Ask: &v})
}

// preview prepares the text. Nothing leaves the server here.
func (p *Panel) preview(w http.ResponseWriter, r *http.Request) {
	if !p.signedIn(r) || p.ai == nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	q := strings.TrimSpace(r.PostFormValue("question"))
	if n := utf8.RuneCountInString(q); n == 0 || n > 500 || !utf8.ValidString(q) {
		p.showAsk(w, r, http.StatusBadRequest, "write a question of at most 500 characters")
		return
	}
	days := map[string]int{"1": 1, "30": 30}[r.PostFormValue("days")]
	if days == 0 {
		days = 7
	}
	h := ai.NewHistory(q, days, time.Now())
	_, err := eventlog.Read(filepath.Join(p.dir, "events.jsonl"), h.Event)
	if err == nil {
		_, err = eventlog.Read(filepath.Join(p.dir, "audit.jsonl"), h.Action)
	}
	if err != nil {
		slog.Error("logs not read", "error", err)
		p.showAsk(w, r, http.StatusInternalServerError, "the logs could not be read, see the log")
		return
	}
	d := &draft{question: q, days: days}
	blocks, exceptions := p.blocks.Snapshot()
	d.text, d.labels = h.Text(blocks, exceptions, p.blocks.Auto(), p.ai.ShareAddresses())
	sum := sha256.Sum256([]byte(d.text))
	d.digest = hex.EncodeToString(sum[:])
	p.mu.Lock()
	p.draft = d
	p.mu.Unlock()
	http.Redirect(w, r, "/ask", http.StatusSeeOther)
}

// ask sends the prepared text, and only the one that the owner has seen.
func (p *Panel) ask(w http.ResponseWriter, r *http.Request) {
	if !p.signedIn(r) || p.ai == nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	digest := r.PostFormValue("digest")
	p.mu.Lock()
	d, problem := p.draft, ""
	switch {
	case d == nil || d.digest != digest:
		problem = "the prepared text is gone, prepare it again"
	case p.running:
		problem = "the model is still working on another request"
	}
	if problem != "" {
		p.mu.Unlock()
		p.showAsk(w, r, http.StatusConflict, problem)
		return
	}
	a := &asked{question: d.question, running: true}
	p.running, p.draft, p.asked = true, nil, a
	p.mu.Unlock()
	p.audit(block.Action{Time: time.Now().UTC(), Action: "ai_question", By: "panel", Reason: p.ai.Host() + " " + p.ai.Model()})

	var reply ai.Reply
	p.think(func(ctx context.Context) (err error) {
		reply, err = p.ai.Ask(ctx, d.text)
		return err
	}, func(err error) {
		a.running = false
		if err != nil {
			a.problem = err.Error()
			return
		}
		reply.Restore(d.labels)
		a.reply = &reply
	})
	http.Redirect(w, r, "/ask", http.StatusSeeOther)
}
