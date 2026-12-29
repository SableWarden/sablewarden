package panel

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"time"

	"github.com/SableWarden/sablewarden/internal/ai"
	"github.com/SableWarden/sablewarden/internal/detect"
	"github.com/SableWarden/sablewarden/internal/watch"
)

const (
	maxTogether = 50  // addresses shown, and blocked with one click
	maxTimeline = 100 // findings shown
)

// attackRow is one attack in the overview.
type attackRow struct {
	watch.Attack
	Going   bool
	Stopped bool // all its addresses are blocked at the moment
}

// ID is an address of the attack. An attack can grow, but this address stays in it.
func (a attackRow) ID() string { return a.Members[0].Client }

type attackView struct {
	attackRow
	Shown    []memberView
	Hidden   int      // addresses that do not fit
	Targets  []string // shown and not blocked yet
	Timeline []detect.Event
	Earlier  int // findings that do not fit
	Stages   []stageView
	Next     string
	Prepare  string
	Consult  *consultView
	Story    *storyView // nil when nobody used a planted credential
}

type memberView struct {
	watch.Member
	Blocked bool
}

type stageView struct {
	Name          string
	Reached, Last bool
}

// The forecast without AI. It follows the order in which automated attacks work.
var forecasts = map[watch.Stage][2]string{
	watch.Looking: {"It will probably look for files with secrets.", "Use Check my site to make sure that no real file is exposed."},
	watch.Taking:  {"It will probably try the passwords it found, maybe from another address.", "Those passwords are fake. Make sure that your real ones are not in a public file and that logins use a second factor."},
	watch.Using:   {"It will probably look for another way in, maybe from a new address.", "Block all its addresses and check the logs of your application for logins you do not recognise."},
}

func (p *Panel) attacks() []watch.Attack {
	p.mu.Lock()
	recent := make(map[string][]detect.Event, len(p.recent))
	for client, h := range p.recent {
		recent[client] = h // the findings themselves never change
	}
	p.mu.Unlock()
	return watch.Group(recent)
}

func (p *Panel) attackRows() (rows []attackRow) {
	blocks, _ := p.blocks.Snapshot()
	blocked := map[string]bool{}
	for _, b := range blocks {
		blocked[b.Client.String()] = true
	}
	for _, a := range p.attacks() {
		open := slices.ContainsFunc(a.Members, func(m watch.Member) bool { return !blocked[m.Client] })
		rows = append(rows, attackRow{a, a.Going(time.Now()), !open})
	}
	return rows
}

func (p *Panel) loadAttack(client string) (*attackView, bool) {
	for _, row := range p.attackRows() {
		if !row.Has(client) {
			continue
		}
		v := &attackView{attackRow: row, Next: forecasts[row.Stage][0], Prepare: forecasts[row.Stage][1], Story: p.tell(client)}
		blocked := map[string]bool{}
		active, _ := p.blocks.Snapshot()
		for _, b := range active {
			blocked[b.Client.String()] = true
		}
		for i, m := range row.Members {
			if i == maxTogether {
				v.Hidden = len(row.Members) - i
				break
			}
			v.Shown = append(v.Shown, memberView{m, blocked[m.Client]})
			if !blocked[m.Client] {
				v.Targets = append(v.Targets, m.Client)
			}
		}
		v.Earlier = max(0, len(row.Events)-maxTimeline)
		v.Timeline = row.Events[v.Earlier:]
		for i, name := range []string{"Looks around", "Takes fake secrets", "Uses fake secrets"} {
			s := watch.Stage(i + 1)
			v.Stages = append(v.Stages, stageView{name, s <= row.Stage, s == row.Stage})
		}
		if p.ai != nil {
			text, labels := ai.DescribeAttack(row.Attack, blocked, p.blocks.Auto(), p.ai.ShareAddresses())
			v.Consult = p.consultAbout(row.ID(), "attack", "/attack/ai", "Forecast by the AI", text, p.ai.AttackInstructions())
			v.Consult.labels = labels
			v.Consult.Note = "Addresses are replaced with labels."
			if p.ai.ShareAddresses() {
				v.Consult.Note = "Real addresses are included."
			}
		}
		return v, true
	}
	return nil, false
}

func (p *Panel) attackPage(w http.ResponseWriter, r *http.Request) {
	if !p.signedIn(r) {
		p.render(w, http.StatusOK, view{})
		return
	}
	p.showAttack(w, http.StatusOK, r.URL.Query().Get("client"), "")
}

func (p *Panel) showAttack(w http.ResponseWriter, status int, client, problem string) {
	v, ok := p.loadAttack(client)
	if !ok {
		p.show(w, http.StatusNotFound, "This attack is no longer in the list.")
		return
	}
	p.render(w, status, view{SignedIn: true, Error: problem, Attack: v})
}

// blockAttack blocks exactly the addresses that the owner has just seen, for one hour.
func (p *Panel) blockAttack(w http.ResponseWriter, r *http.Request) {
	if !p.signedIn(r) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	client := r.PostFormValue("client")
	var problem error
	for i, s := range r.PostForm["target"] {
		a, err := netip.ParseAddr(s)
		if err != nil || i >= maxTogether {
			err = errors.New("this is not an IP address")
		} else {
			err = p.blocks.Add(a, time.Hour)
		}
		if err != nil && problem == nil {
			problem = err // the other addresses are still blocked
		}
	}
	if problem != nil {
		p.showAttack(w, http.StatusBadRequest, client, problem.Error())
		return
	}
	http.Redirect(w, r, "/attack?client="+url.QueryEscape(client), http.StatusSeeOther)
}

// foresee sends the attack to the model.
func (p *Panel) foresee(w http.ResponseWriter, r *http.Request) {
	if !p.signedIn(r) || p.ai == nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	client := r.PostFormValue("subject")
	v, ok := p.loadAttack(client)
	if !ok {
		p.show(w, http.StatusNotFound, "This attack is no longer in the list.")
		return
	}
	if problem := p.consult(r, "attack", v.Consult, func(ctx context.Context, c *consult) error {
		f, err := p.ai.Foresee(ctx, v.Consult.Text)
		f.Restore(v.Consult.labels)
		c.forecast = &f
		return err
	}); problem != "" {
		p.showAttack(w, http.StatusConflict, client, problem)
		return
	}
	http.Redirect(w, r, "/attack?client="+url.QueryEscape(client), http.StatusSeeOther)
}
