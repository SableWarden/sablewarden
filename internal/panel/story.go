package panel

import (
	"bytes"
	"net/http"

	"github.com/SableWarden/sablewarden/internal/story"
)

type storyView struct {
	*story.Story
	Client string
}

// tell returns the story of the attack that client belongs to, or nil without proof.
func (p *Panel) tell(client string) *storyView {
	for _, a := range p.attacks() {
		if a.Has(client) {
			if s := story.Tell(a.Events, p.lang); s != nil {
				return &storyView{s, a.Members[0].Client}
			}
		}
	}
	return nil
}

// card offers the story as a picture that names no address and no place of the site.
func (p *Panel) card(w http.ResponseWriter, r *http.Request) {
	if !p.signedIn(r) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	var b bytes.Buffer
	if s := p.tell(r.URL.Query().Get("client")); s == nil || s.Draw(&b) != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Content-Disposition", `attachment; filename="sablewarden-story.png"`)
	w.Write(b.Bytes())
}
