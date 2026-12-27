package panel

import (
	"context"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/SableWarden/sablewarden/internal/ai"
	"github.com/SableWarden/sablewarden/internal/block"
	"github.com/SableWarden/sablewarden/internal/decoy"
	"github.com/SableWarden/sablewarden/internal/plan"
)

// planning holds the decoys and the last look at the application.
type planning struct {
	decoys *decoy.Set
	look   func(context.Context, []string) (*plan.Look, error)
	last   *plan.Look // guarded by Panel.mu
}

type decoysView struct {
	Fixed, Added []string
	Look         *plan.Look
	plan.Choice
	Picks   []pick // of the model, only those still possible
	Consult *consultView
	Running bool
}

type pick struct {
	decoy.Offer
	Why string
}

// Plan turns on the page that proposes decoys.
func (p *Panel) Plan(d *decoy.Set, look func(context.Context, []string) (*plan.Look, error)) {
	p.planning = &planning{decoys: d, look: look}
}

func (p *Panel) loadDecoys() *decoysView {
	v := &decoysView{}
	v.Fixed, v.Added = p.planning.decoys.Active()
	p.mu.Lock()
	v.Look = p.planning.last
	p.mu.Unlock()
	if v.Look == nil {
		return v
	}
	v.Choice = plan.Choose(p.planning.decoys.Offers(), v.Look)
	free := slices.Concat(v.Proposed, v.Others)
	if p.ai == nil || len(free) == 0 {
		return v
	}
	var list []ai.AvailableDecoy
	for _, o := range free {
		list = append(list, ai.AvailableDecoy{Path: o.Path, Looks: o.Looks, Fits: o.Fits, Requested: o.Asked > 0})
	}
	v.Consult = p.consultView("decoys", "/decoys/ai", "Let the AI choose", ai.DescribeDecoys(v.Look.Tech, slices.Concat(v.Fixed, v.Added), list), p.ai.DecoyInstructions())
	v.Running = v.Consult.Running
	if c := v.Consult.Picks; c != nil {
		for _, x := range c.Picks {
			if i := slices.IndexFunc(free, func(o decoy.Offer) bool { return o.Path == x.Path }); i >= 0 {
				v.Picks = append(v.Picks, pick{free[i], x.Why})
			}
		}
	}
	return v
}

func (p *Panel) showDecoys(w http.ResponseWriter, status int, problem string) {
	p.render(w, status, view{SignedIn: true, Error: problem, Decoys: p.loadDecoys()})
}

// decoyPage guards the pages about decoys.
func (p *Panel) decoyPage(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !p.signedIn(r) || p.planning == nil {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		fn(w, r)
	}
}

func (p *Panel) decoyRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /decoys", p.decoyPage(func(w http.ResponseWriter, r *http.Request) { p.showDecoys(w, http.StatusOK, "") }))
	mux.HandleFunc("POST /decoys/look", p.decoyPage(p.lookAtSite))
	mux.HandleFunc("POST /decoys/add", p.decoyPage(p.addDecoy))
	mux.HandleFunc("POST /decoys/remove", p.decoyPage(p.removeDecoy))
	mux.HandleFunc("POST /decoys/ai", p.decoyPage(p.pickDecoys))
}

func (p *Panel) lookAtSite(w http.ResponseWriter, r *http.Request) {
	var paths []string
	for _, o := range p.planning.decoys.Offers() {
		paths = append(paths, o.Path)
	}
	l, err := p.planning.look(r.Context(), paths)
	if err != nil {
		p.showDecoys(w, http.StatusBadGateway, err.Error())
		return
	}
	p.mu.Lock()
	p.planning.last = l
	p.mu.Unlock()
	http.Redirect(w, r, "/decoys", http.StatusSeeOther)
}

func (p *Panel) addDecoy(w http.ResponseWriter, r *http.Request) {
	path := r.PostFormValue("path")
	if !slices.ContainsFunc(p.planning.decoys.Offers(), func(o decoy.Offer) bool { return o.Path == path }) {
		p.showDecoys(w, http.StatusBadRequest, "this decoy is not in the list")
		return
	}
	// The site may have changed since the last look, so this one path is checked again.
	l, err := p.planning.look(r.Context(), []string{path})
	if err != nil {
		p.showDecoys(w, http.StatusBadGateway, err.Error())
		return
	}
	if !l.Free[path] {
		p.mu.Lock()
		if last := p.planning.last; last != nil {
			free := map[string]bool{}
			for k, ok := range last.Free {
				free[k] = ok && k != path
			}
			p.planning.last = &plan.Look{Tech: last.Tech, Free: free}
		}
		p.mu.Unlock()
		p.showDecoys(w, http.StatusConflict, "your site uses this path, so the decoy was not turned on")
		return
	}
	p.changeDecoy(w, r, "decoy_added", path, p.planning.decoys.Add)
}

func (p *Panel) removeDecoy(w http.ResponseWriter, r *http.Request) {
	path := r.PostFormValue("path")
	if _, added := p.planning.decoys.Active(); !slices.Contains(added, path) {
		http.Redirect(w, r, "/decoys", http.StatusSeeOther)
		return
	}
	p.mu.Lock()
	if last := p.planning.last; last != nil && !last.Free[path] {
		p.planning.last = nil // this path was not part of the last look
	}
	p.mu.Unlock()
	p.changeDecoy(w, r, "decoy_removed", path, p.planning.decoys.Remove)
}

func (p *Panel) changeDecoy(w http.ResponseWriter, r *http.Request, action, path string, change func(string) error) {
	if err := change(path); err != nil {
		slog.Error("decoys not changed", "error", err)
		p.showDecoys(w, http.StatusInternalServerError, "the choice could not be saved, see the log")
		return
	}
	p.audit(block.Action{Time: time.Now().UTC(), Action: action, By: "panel", Reason: path})
	http.Redirect(w, r, "/decoys", http.StatusSeeOther)
}

func (p *Panel) pickDecoys(w http.ResponseWriter, r *http.Request) {
	v := p.loadDecoys()
	if v.Consult == nil {
		http.Redirect(w, r, "/decoys", http.StatusSeeOther)
		return
	}
	var allowed []string
	for _, o := range slices.Concat(v.Proposed, v.Others) {
		allowed = append(allowed, o.Path)
	}
	if problem := p.consult(r, "decoys", v.Consult, func(ctx context.Context, c *consult) error {
		picks, err := p.ai.PickDecoys(ctx, v.Consult.Text, allowed)
		c.picks = &picks
		return err
	}); problem != "" {
		p.showDecoys(w, http.StatusConflict, problem)
		return
	}
	http.Redirect(w, r, "/decoys", http.StatusSeeOther)
}
