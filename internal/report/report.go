// Package report writes an incident down for a person outside: a CERT, a hosting provider,
// an auditor. It is plain Markdown, in English or Polish, and says what is not known.
package report

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/SableWarden/sablewarden/internal/alert"
	"github.com/SableWarden/sablewarden/internal/attck"
	"github.com/SableWarden/sablewarden/internal/detect"
	"github.com/SableWarden/sablewarden/internal/eventlog"
	"github.com/SableWarden/sablewarden/internal/watch"
)

const maxRows = 200

// ErrNone means that the log holds nothing about the address.
var ErrNone = errors.New("there are no findings for this address")

// Write describes the attack that client belongs to, from the logs in dir.
func Write(w io.Writer, dir, client, lang, version string, now time.Time) error {
	all := map[string][]detect.Event{}
	log := filepath.Join(dir, "events.jsonl")
	bad, err := eventlog.Read(log, func(e detect.Event) { all[e.Client] = append(all[e.Client], e) })
	if err != nil {
		return err
	}
	if len(all[client]) == 0 {
		return ErrNone
	}
	members, events := []watch.Member{{Client: client, Why: watch.Alone}}, all[client]
	for _, a := range watch.Group(all) {
		if a.Has(client) {
			members, events = a.Members, a.Events
		}
	}
	slices.SortStableFunc(events, func(a, b detect.Event) int { return a.Time.Compare(b.Time) })

	t := func(en, pl string) string {
		if lang == "pl" {
			return pl
		}
		return en
	}
	var signals, tools []string
	worst, actions := events[0], map[string]bool{}
	for _, e := range events {
		if e.Score > worst.Score {
			worst = e
		}
		if !slices.Contains(signals, e.Signal) {
			signals = append(signals, e.Signal)
		}
		if e.Tool != "" && !slices.Contains(tools, e.Tool) {
			tools = append(tools, e.Tool)
		}
		if e.Action != "" {
			actions[e.Action] = true
		}
	}
	var b strings.Builder
	p := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	utc := func(x time.Time) string { return x.UTC().Format("2006-01-02 15:04:05") }

	p("# %s\n", t("Incident report", "Raport o incydencie"))
	p("%s SableWarden %s, %s UTC.\n", t("Written by", "Przygotował"), version, utc(now))
	p("> %s\n", t("TLP:AMBER. This report holds IP addresses, which can be personal data. Share it only with people who need it.",
		"TLP:AMBER. Raport zawiera adresy IP, które mogą być danymi osobowymi. Przekaż go tylko osobom, które go potrzebują."))

	p("## %s\n", t("Summary", "Podsumowanie"))
	p("| | |\n|---|---|")
	p("| %s | %s %d/100 |", t("Risk", "Poziom ryzyka"), alert.LevelName(worst.Level, lang), worst.Score)
	p("| %s | %s |", t("First finding (UTC)", "Pierwsze zdarzenie (UTC)"), utc(events[0].Time))
	p("| %s | %s |", t("Last finding (UTC)", "Ostatnie zdarzenie (UTC)"), utc(events[len(events)-1].Time))
	p("| %s | %d |", t("Addresses", "Adresy"), len(members))
	p("| %s | %d |", t("Findings", "Zdarzenia"), len(events))
	tool := t("none named itself", "żadne się nie przedstawiło")
	if len(tools) > 0 {
		tool = strings.Join(tools, ", ") + t(" (the name can be faked)", " (nazwę można podrobić)")
	}
	p("| %s | %s |\n", t("Attack tool", "Narzędzie ataku"), tool)
	switch {
	case slices.Contains(signals, detect.SigCanary):
		p("%s\n", t("The visitor used a fake credential that SableWarden had planted. An ordinary visitor cannot do this, so it is proof of an attack.",
			"Odwiedzający użył fałszywych danych logowania podłożonych przez SableWarden. Zwykła osoba nie może tego zrobić, więc to dowód ataku."))
	case slices.Contains(signals, detect.SigCanaryWeak):
		p("%s\n", t("A planted credential appeared in a request, but a forged link could have caused it. The visitor may be innocent.",
			"W żądaniu pojawiły się podłożone dane, ale mógł to spowodować spreparowany link. Odwiedzający może być niewinny."))
	default:
		p("%s\n", t("These are signs of an attack or of automated scanning, not proof.", "To oznaki ataku lub automatycznego skanowania, a nie dowód."))
	}

	p("## %s\n", t("Addresses", "Adresy"))
	p("| %s | %s | %s |\n|---|---|---|", t("Address", "Adres"), t("Findings", "Zdarzenia"), t("Why it belongs here", "Dlaczego tu należy"))
	for _, m := range members {
		p("| %s | %d | %s |", code(m.Client), len(all[m.Client]), why(m.Why, lang))
	}

	p("\n## %s\n", t("Techniques", "Techniki"))
	if list := attck.All(signals); len(list) > 0 {
		p("MITRE ATT&CK %s.\n", attck.Version)
		p("| ID | %s | %s |\n|---|---|---|", t("Technique", "Technika"), t("Tactic", "Taktyka"))
		for _, x := range list {
			p("| [%s](%s) | %s | %s |", x.ID, x.URL(), x.Name, x.Tactic)
		}
	} else {
		p("%s", t("None could be assigned.", "Nie udało się przypisać żadnej."))
	}

	p("\n## %s\n", t("Timeline", "Przebieg"))
	if n := len(events) - maxRows; n > 0 {
		p("%s %d.\n", t("Earlier findings left out:", "Pominięte wcześniejsze zdarzenia:"), n)
		events = events[n:]
	}
	p("| %s | %s | %s | %s | %s |\n|---|---|---|---|---|", t("Time (UTC)", "Czas (UTC)"), t("Address", "Adres"), t("Finding", "Zdarzenie"), t("Request", "Żądanie"), t("User agent", "Przeglądarka"))
	for _, e := range events {
		p("| %s | %s | %s | %s | %s |", utc(e.Time), code(e.Client), alert.SignalName(e.Signal, lang), code(e.Method+" "+e.Path), code(e.UserAgent))
	}

	p("\n## %s\n", t("Response", "Reakcja"))
	switch {
	case actions["blocked"]:
		p("%s", t("SableWarden blocked an address for a limited time.", "SableWarden czasowo zablokował adres."))
	default:
		p("%s", t("SableWarden blocked nobody automatically.", "SableWarden nikogo automatycznie nie zablokował."))
	}
	p("%s", t("Blocks made by hand are in `audit.jsonl`.", "Blokady ręczne są w pliku `audit.jsonl`."))

	p("\n## %s\n", t("What this report does not say", "Czego ten raport nie mówi"))
	p("* %s", t("Whether the attacker got into the application. Only requests and decoys are seen here. Check the logs of the application and of the server.",
		"Czy napastnik dostał się do aplikacji. Tutaj widać tylko żądania i przynęty. Sprawdź logi aplikacji i serwera."))
	p("* %s", t("Who is behind an address. It may be a proxy, a rented server or a stolen device.",
		"Kto stoi za adresem. Może to być proxy, wynajęty serwer albo przejęte urządzenie."))
	p("* %s", t("Query strings and the content of forms. SableWarden does not store them.", "Parametrów adresu i treści formularzy. SableWarden ich nie zapisuje."))
	if bad > 0 {
		p("* %s %d.", t("Damaged lines in the log that were skipped:", "Pominięte uszkodzone wiersze logu:"), bad)
	}

	p("\n## %s\n", t("To fill in before you send it", "Do uzupełnienia przed wysłaniem"))
	for _, q := range [][2]string{
		{"Name of the organisation and a person to contact", "Nazwa organizacji i osoba do kontaktu"},
		{"Address of the site and what it is used for", "Adres strony i do czego służy"},
		{"When and how you noticed the incident", "Kiedy i jak zauważono incydent"},
		{"What stopped working, and for how many people", "Co przestało działać i u ilu osób"},
		{"Whether personal data could have leaked", "Czy mogły wyciec dane osobowe"},
		{"What you have done so far", "Co już zrobiono"},
	} {
		p("* %s:", t(q[0], q[1]))
	}
	p("\n%s", t("In Poland report it at https://incydent.cert.pl. In other countries ask the national CERT. Some organisations have legal deadlines, sometimes only hours. Check which ones apply to you.",
		"W Polsce zgłoś incydent na https://incydent.cert.pl. W innych krajach zapytaj krajowy CERT. Niektóre organizacje mają ustawowe terminy, czasem liczone w godzinach. Sprawdź, które dotyczą ciebie."))

	p("\n## %s\n", t("Evidence", "Dowody"))
	p("%s\n", t("SHA-256 of the logs at the time of this report. Keep copies of the files.", "SHA-256 logów w chwili tworzenia raportu. Zachowaj kopie tych plików."))
	names := []string{"audit.jsonl", "events.jsonl"}
	for i := 1; i <= eventlog.Keep; i++ {
		names = append(names, fmt.Sprintf("audit.jsonl.%d", i), fmt.Sprintf("events.jsonl.%d", i))
	}
	slices.Sort(names)
	for _, n := range names {
		sum, err := digest(filepath.Join(dir, n))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		p("* `%s` `%s`", n, sum)
	}
	_, err = io.WriteString(w, b.String())
	return err
}

func digest(name string) (string, error) {
	f, err := os.Open(name)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// code makes text written by an attacker harmless inside a Markdown table.
func code(s string) string {
	s = strings.TrimSpace(strings.NewReplacer("`", "'", "|", `\|`, "\\", "/").Replace(detect.Clean(s, 300)))
	if s == "" {
		return "-"
	}
	return "`" + s + "`"
}

func why(reason, lang string) string {
	names := map[string][2]string{
		watch.ByCredential: {"used or received the same planted credential (proof)", "użył lub otrzymał te same podłożone dane (dowód)"},
		watch.ByTool:       {"same attack tool (probable)", "to samo narzędzie ataku (prawdopodobne)"},
		watch.ByNetwork:    {"same network and program (probable)", "ta sama sieć i program (prawdopodobne)"},
		watch.Alone:        {"only address", "jedyny adres"},
	}[reason]
	if lang == "pl" {
		return names[1]
	}
	return names[0]
}
