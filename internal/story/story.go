// Package story tells how an attacker walked into the trap, in a few lines and as a
// picture that is safe to show to strangers: it names no address and no place of the site.
package story

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/SableWarden/sablewarden/internal/decoy"
	"github.com/SableWarden/sablewarden/internal/detect"
)

// Story is one attack in which a planted credential was used.
type Story struct {
	Title string
	Lines []Line
}

// Line is one step. Caught marks the moment that proves the attack.
type Line struct {
	At     string // UTC, with seconds or with the days since the beginning
	Text   string
	Caught bool
}

var pages = regexp.MustCompile(`^read (\d+) pages `)

// Tell writes the story down. It returns nil when nobody used a planted credential,
// because everything less than that is not proof. Only the address that used it and the one
// that received it belong to the story.
func Tell(events []detect.Event, lang string) *Story {
	i := slices.IndexFunc(events, func(e detect.Event) bool { return e.Signal == detect.SigCanary })
	if i < 0 {
		return nil
	}
	proof := events[i]
	var mine []detect.Event
	for _, e := range events {
		if e.Client == proof.Client || proof.LinkedTo != "" && e.Client == proof.LinkedTo {
			mine = append(mine, e)
		}
	}
	slices.SortStableFunc(mine, func(a, b detect.Event) int { return a.Time.Compare(b.Time) })
	t := func(en, pl string) string {
		if lang == "pl" {
			return pl
		}
		return en
	}
	s := &Story{Title: t("It walked into the trap.", "Wpadł w pułapkę.")}
	first := mine[0].Time.UTC()
	// A program can do all of it within seconds, and then the minutes would say nothing.
	quick := mine[len(mine)-1].Time.Sub(first) < 10*time.Minute
	add := func(e detect.Event, caught bool, text string) {
		at := e.Time.UTC()
		clock := at.Format("15:04")
		if quick {
			clock = at.Format(time.TimeOnly)
		} else if days := int(at.Truncate(24*time.Hour).Sub(first.Truncate(24*time.Hour)) / (24 * time.Hour)); days > 0 {
			clock += " +" + strconv.Itoa(days) + "d"
		}
		s.Lines = append(s.Lines, Line{clock, text, caught})
	}
	// find returns the first finding of one kind and the public names in all of them.
	find := func(signal string) (from *detect.Event, names string) {
		var list []string
		for i, e := range mine {
			if e.Signal != signal || e.Time.After(proof.Time) {
				continue
			}
			if from == nil {
				from = &mine[i]
			}
			if n := decoy.Public(e.Path); n != "" && !slices.Contains(list, n) && len(list) < 2 {
				list = append(list, n)
			}
		}
		return from, strings.Join(list, t(" and ", " i "))
	}
	for _, e := range mine {
		// Only a name that it gave itself. Marks of a tool in a request are our guess.
		if tool := detect.AgentTool(strings.ToLower(e.UserAgent)); tool != "" {
			add(mine[0], false, t("Came in and called itself ", "Wszedł i przedstawił się jako ")+tool)
			break
		}
	}
	if e, names := find(detect.SigGap); e != nil {
		if names == "" {
			add(*e, false, t("Asked for something we do not have", "Zapytał o coś, czego nie mamy"))
		} else {
			add(*e, false, t("Tried ", "Spróbował ")+names+t(", where we have nothing", ", gdzie nic nie mamy"))
		}
	}
	if e, names := find(detect.SigDecoy); e != nil {
		if names == "" {
			add(*e, false, t("Found a sign-in page", "Znalazł stronę logowania"))
		} else {
			add(*e, false, t("Opened ", "Otworzył ")+names)
		}
	}
	if strings.Contains(proof.Detail, "api_key") {
		add(proof, true, t("Used a key that we had planted", "Użył klucza, który podłożyliśmy"))
	} else {
		add(proof, true, t("Used a password that we had planted", "Użył hasła, które podłożyliśmy"))
	}
	if proof.LinkedTo != "" {
		s.Lines[len(s.Lines)-1].Text += t(", from another address", ", z innego adresu")
	}
	if i := slices.IndexFunc(mine, func(e detect.Event) bool { return e.Action == "blocked" }); i >= 0 {
		e := mine[i]
		if e.Time.Before(proof.Time) {
			e = proof
		}
		add(e, false, t("The real site closed", "Prawdziwa strona się zamknęła"))
	}
	inside, most := false, 0
	var last detect.Event
	for _, e := range mine {
		if e.Signal != detect.SigOffice {
			continue
		}
		if !inside {
			inside = true
			add(e, false, t("Got into the back office. It is a fake one", "Wszedł na zaplecze. Fałszywe"))
		}
		if m := pages.FindStringSubmatch(e.Detail); m != nil {
			if n, _ := strconv.Atoi(m[1]); n > most {
				most, last = n, e
			}
		}
	}
	if most > 0 {
		add(last, false, t("Page "+strconv.Itoa(most)+" of customers we made up", strconv.Itoa(most)+". strona klientów, których zmyśliliśmy"))
	}
	return s
}
