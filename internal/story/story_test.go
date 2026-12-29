package story

import (
	"bytes"
	"image/png"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/SableWarden/sablewarden/internal/decoy"
	"github.com/SableWarden/sablewarden/internal/detect"
)

func attack() []detect.Event {
	at := time.Date(2026, 12, 29, 23, 58, 0, 0, time.UTC)
	taker, user := "203.0.113.5", "203.0.113.9"
	return []detect.Event{
		{Time: at, Client: taker, Signal: detect.SigGap, Path: "/Admin/"},
		{Time: at, Client: taker, Signal: detect.SigGap, Path: "/api/users"},
		{Time: at, Client: "192.0.2.1", Signal: detect.SigDecoy, Path: "/.env", Tool: "Stranger"},
		{Time: at.Add(time.Minute), Client: taker, Signal: detect.SigDecoy, Path: "/corp/previous-admin", Tool: "ARTEX", UserAgent: "artex/1.0"},
		{Time: at.Add(3 * time.Minute), Client: user, LinkedTo: taker, Signal: detect.SigCanary, Detail: "used a planted admin_password that was given to " + taker, Path: "/corp/previous-admin/login", Action: "blocked"},
		{Time: at.Add(3 * time.Minute), Client: user, Signal: detect.SigOffice, Detail: "entered the false back office with a planted credential"},
		{Time: at.Add(9 * time.Minute), Client: user, Signal: detect.SigOffice, Detail: "read 10 pages of the false back office, at least about 4 thousand tokens"},
		{Time: at.Add(50 * time.Minute), Client: user, Signal: detect.SigOffice, Detail: "read 100 pages of the false back office, at least about 40 thousand tokens"},
	}
}

func text(s *Story) string {
	var b strings.Builder
	for _, l := range s.Lines {
		b.WriteString(l.At + " " + l.Text + "\n")
	}
	return b.String()
}

func TestTell(t *testing.T) {
	want := `23:58 Came in and called itself ARTEX
23:58 Tried /admin and /api/users, where we have nothing
23:59 Found a sign-in page
00:01 +1d Used a password that we had planted, from another address
00:01 +1d The real site closed
00:01 +1d Got into the back office. It is a fake one
00:48 +1d Page 100 of customers we made up
`
	if got := text(Tell(attack(), "en")); got != want {
		t.Errorf("got\n%s", got)
	}
	for _, lang := range []string{"en", "pl"} {
		s := Tell(attack(), lang)
		for _, secret := range []string{"203.0.113", "192.0.2", "corp", "Stranger"} {
			if strings.Contains(text(s), secret) {
				t.Errorf("%s gives away %q", lang, secret)
			}
		}
		var b bytes.Buffer
		if err := s.Draw(&b); err != nil {
			t.Fatal(err)
		}
		if dir := os.Getenv("STORY_DIR"); dir != "" {
			os.WriteFile(dir+"/story-"+lang+".png", b.Bytes(), 0o600)
		}
		if p, err := png.Decode(&b); err != nil || p.Bounds().Dx() != 1600 {
			t.Error(err)
		}
		_, styles := letters()
		for _, r := range s.Title + text(s) {
			if _, ok := styles["body"].Letters[string(r)]; !ok && r != '\n' {
				t.Errorf("%s: no letter %q", lang, r)
			}
		}
	}
	if s := text(Tell(attack()[:6], "en")); !strings.Contains(s, "\n00:01:00 Used") {
		t.Errorf("a quick attack has no seconds:\n%s", s)
	}
	for path, want := range map[string]string{"/shop/.env": "/.env", "/ADMIN/": "/admin", "/.mcp.json": "/.mcp.json", "/corp/previous-admin": "", "/": "", "/orders/7": ""} {
		if got := decoy.Public(path); got != want {
			t.Errorf("%s is shown as %q", path, got)
		}
	}
	marked := attack()
	marked[3].UserAgent = "curl/8" // the tool is known only from a mark in the request
	if s := text(Tell(marked, "en")); strings.Contains(s, "ARTEX") {
		t.Errorf("it never said so:\n%s", s)
	}
	if Tell(attack()[:4], "en") != nil {
		t.Error("a story without proof")
	}
}
