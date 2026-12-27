package panel

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"

	"github.com/SableWarden/sablewarden/internal/block"
	"github.com/SableWarden/sablewarden/internal/cloudflare"
)

type edge struct {
	client  *cloudflare.Client // nil without a token
	trusted bool               // Cloudflare is in trusted_proxies
	log     *slog.Logger
}

type cloudflareView struct {
	On        bool
	TokenPage string
	Untrusted bool
	Detail    string // of the problem, in the words of Cloudflare
	Status    *cloudflare.Status
}

// Cloudflare turns on the page for the owner's account there. The client is nil when no
// token is set, and the page then explains how to get one.
func (p *Panel) Cloudflare(c *cloudflare.Client, trusted []netip.Prefix, log *slog.Logger) {
	first := cloudflare.Ranges()[0]
	p.edge = &edge{client: c, log: log, trusted: slices.ContainsFunc(trusted, func(t netip.Prefix) bool { return t.Overlaps(first) })}
}

func (p *Panel) cloudflareRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /cloudflare", func(w http.ResponseWriter, r *http.Request) {
		if !p.signedIn(r) || p.edge == nil {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		p.showCloudflare(w, r, http.StatusOK, nil)
	})
	mux.HandleFunc("POST /cloudflare/add", p.atCloudflare("cloudflare_add", func(ctx context.Context, r *http.Request) error {
		_, err := p.edge.client.Add(ctx, r.PostFormValue("digest"))
		return err
	}))
	mux.HandleFunc("POST /cloudflare/remove", p.atCloudflare("cloudflare_remove", func(ctx context.Context, _ *http.Request) error {
		return p.edge.client.Remove(ctx)
	}))
	mux.HandleFunc("POST /cloudflare/attack-on", p.atCloudflare("cloudflare_attack_on", func(ctx context.Context, _ *http.Request) error {
		return p.edge.client.Attack(ctx, true)
	}))
	mux.HandleFunc("POST /cloudflare/attack-off", p.atCloudflare("cloudflare_attack_off", func(ctx context.Context, _ *http.Request) error {
		return p.edge.client.Attack(ctx, false)
	}))
}

// atCloudflare runs one change that the owner asked for.
func (p *Panel) atCloudflare(name string, fn func(context.Context, *http.Request) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !p.signedIn(r) || p.edge == nil || p.edge.client == nil {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		// A closed browser must not stop a change in the middle.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), cloudflare.Timeout)
		defer cancel()
		err := fn(ctx, r)
		if p.audit != nil && !errors.Is(err, cloudflare.ErrChanged) {
			a := block.Action{Action: name, Target: "cloudflare", By: "panel"}
			if err != nil {
				a.Reason = err.Error()
			}
			p.audit(a)
		}
		if err != nil {
			p.showCloudflare(w, r, http.StatusBadGateway, err)
			return
		}
		http.Redirect(w, r, "/cloudflare", http.StatusSeeOther)
	}
}

func (p *Panel) showCloudflare(w http.ResponseWriter, r *http.Request, status int, failed error) {
	v := &cloudflareView{On: p.edge.client != nil, TokenPage: cloudflare.TokenPage, Untrusted: !p.edge.trusted}
	if v.On && !errors.Is(failed, cloudflare.ErrReach) {
		ctx, cancel := context.WithTimeout(r.Context(), cloudflare.Timeout)
		defer cancel()
		s, err := p.edge.client.Status(ctx)
		if err == nil {
			v.Status = &s
		} else if failed == nil {
			failed, status = err, http.StatusBadGateway
		}
	}
	text := ""
	if failed != nil {
		p.edge.log.Warn("cloudflare", "error", failed)
		text, v.Detail = "Cloudflare gave an unexpected answer", failed.Error()
		for _, known := range []error{cloudflare.ErrToken, cloudflare.ErrZone, cloudflare.ErrReach, cloudflare.ErrRefused, cloudflare.ErrBusy, cloudflare.ErrChanged, cloudflare.ErrOther} {
			if errors.Is(failed, known) {
				text = known.Error()
				if v.Detail == text {
					v.Detail = ""
				}
			}
		}
	}
	p.render(w, status, view{SignedIn: true, Error: text, Cloudflare: v})
}
