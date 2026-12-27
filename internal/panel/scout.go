package panel

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/SableWarden/sablewarden/internal/ai"
	"github.com/SableWarden/sablewarden/internal/scout"
)

type scouting struct {
	site    *url.URL
	proof   string
	check   func(context.Context) (*scout.Report, error)
	log     *slog.Logger
	running bool
	err     error // of the last run
}

type scoutView struct {
	Site, Problem, Detail string
	Proof, ProofURL       string
	Running               bool
	Report                *scout.Report
	Consult               *consultView
}

// LetScout turns on the check of the owner's site. The site comes only from the
// configuration, so the panel can never be used to scan anything else.
func (p *Panel) LetScout(site *url.URL, proof string, check func(context.Context) (*scout.Report, error), log *slog.Logger) {
	p.scout = &scouting{site: site, proof: proof, check: check, log: log}
}

func (p *Panel) scoutPage(w http.ResponseWriter, r *http.Request) {
	if !p.signedIn(r) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	p.showScout(w, http.StatusOK, "")
}

// explainScout sends the report to the model.
func (p *Panel) explainScout(w http.ResponseWriter, r *http.Request) {
	if !p.signedIn(r) || p.ai == nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	v := p.loadScout()
	if v.Consult == nil {
		http.Redirect(w, r, "/scout", http.StatusSeeOther)
		return
	}
	if problem := p.consult(r, "scout", v.Consult, func(ctx context.Context, c *consult) error {
		reply, err := p.ai.AdviseSite(ctx, v.Consult.Text)
		c.reply = &reply
		return err
	}); problem != "" {
		p.showScout(w, http.StatusConflict, problem)
		return
	}
	http.Redirect(w, r, "/scout", http.StatusSeeOther)
}

func (p *Panel) showScout(w http.ResponseWriter, status int, problem string) {
	p.render(w, status, view{SignedIn: true, Error: problem, Scout: p.loadScout()})
}

func (p *Panel) loadScout() *scoutView {
	v := &scoutView{}
	if s := p.scout; s != nil {
		p.mu.Lock()
		err := s.err
		v.Site, v.Running = s.site.String(), s.running
		p.mu.Unlock()
		if err != nil {
			v.Problem, v.Detail = problem(err)
		}
		if errors.Is(err, scout.ErrNotProven) {
			v.Proof, v.ProofURL = s.proof, v.Site+scout.FilePath
		}
		if !v.Running {
			last, err := scout.Load(p.dir)
			if err != nil {
				s.log.Error("scout report not read", "error", err)
				v.Problem = "the report could not be read or saved, see the log"
			} else if last != nil && last.Site == v.Site {
				v.Report = last
				v.Consult = p.scoutConsult(last, s.site.Host)
			}
		}
	}
	return v
}

func (p *Panel) scoutConsult(r *scout.Report, host string) *consultView {
	if p.ai == nil || len(r.Findings) == 0 {
		return nil
	}
	var list []ai.SiteFinding
	for _, f := range r.Findings {
		t := scout.Describe(f.ID, p.lang)
		list = append(list, ai.SiteFinding{Severity: f.Severity, Problem: t.Title, Where: f.Where, Detail: f.Detail, Fix: t.Fix, Hidden: f.Hidden})
	}
	return p.consultView("scout", "/scout/ai", "Explain with AI", ai.DescribeSite(list, r.Unchecked, host), p.ai.SiteInstructions())
}

// problem splits an error into a sentence that can be translated and its details.
func problem(err error) (text, detail string) {
	for _, known := range []error{scout.ErrNotProven, scout.ErrReach, scout.ErrCertificate, scout.ErrMoved, scout.ErrBusy} {
		if errors.Is(err, known) {
			return known.Error(), strings.TrimSpace(strings.TrimPrefix(err.Error(), known.Error()))
		}
	}
	return "the report could not be read or saved, see the log", ""
}

func (p *Panel) scoutRun(w http.ResponseWriter, r *http.Request) {
	if !p.signedIn(r) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if s := p.scout; s != nil {
		p.mu.Lock()
		start := !s.running
		s.running = true
		p.mu.Unlock()
		if start {
			go p.scoutNow(s)
		}
	}
	http.Redirect(w, r, "/scout", http.StatusSeeOther)
}

func (p *Panel) scoutNow(s *scouting) {
	ctx, cancel := context.WithTimeout(context.Background(), scout.Timeout)
	defer cancel()
	err := errors.New("the check stopped unexpectedly")
	defer func() {
		if v := recover(); v != nil {
			s.log.Error("scout failed, traffic is not affected", "panic", v)
		}
		p.mu.Lock()
		s.running, s.err = false, err
		p.mu.Unlock()
	}()
	var report *scout.Report
	if report, err = s.check(ctx); err != nil {
		s.log.Warn("scout did not finish", "error", err)
		return
	}
	s.log.Info("scout finished", "findings", len(report.Findings), "requests", report.Requests)
}
