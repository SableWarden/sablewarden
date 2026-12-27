package proxy

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/SableWarden/sablewarden/internal/config"
	"github.com/SableWarden/sablewarden/internal/junkmail"
)

func TestJunkMail(t *testing.T) {
	big := strings.Repeat("x", 3*maxScan)
	for mode, want := range map[string]int{"off": 200, "mark": 200, "refuse": 422} {
		var body, mark string
		r := newRig(t, func(w http.ResponseWriter, q *http.Request) {
			b, _ := io.ReadAll(q.Body)
			body, mark = string(b), q.Header.Get(JunkHeader)
		}, func(c *config.Config) { c.JunkMail.Mode = mode })
		if mode != "off" {
			l, _ := junkmail.New("", nil)
			r.front.Config.Handler.(*Handler).Refuse(l)
		}
		post := func(path, text string) int {
			body, mark = "", ""
			resp, _ := send(t, "POST", r.front.URL+path, text, http.Header{"Content-Type": {"application/json"}, JunkHeader: {"a lie"}})
			return resp.StatusCode
		}
		junk := `{"email":"bob@mailinator.com","about":"` + big + `"}`
		if got := post("/api/users", junk); got != want || mode != "refuse" && body != junk || (mark == "mailinator.com") != (mode == "mark") {
			t.Errorf("%s: status %d, %d bytes, mark %q", mode, got, len(body), mark)
		}
		honest := `{"email":"anna@gmail.com","about":"` + big + `"}`
		if got := post("/api/users", honest); got != 200 || body != honest || mark != "" {
			t.Errorf("%s: an honest form gave %d, %d bytes, mark %q", mode, got, len(body), mark)
		}
		if got := post("/contact", junk); got != 200 || body != junk {
			t.Errorf("%s: another form was touched", mode)
		}
	}
}
