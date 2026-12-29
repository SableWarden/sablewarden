// Package panel is the small web page for the owner. It has its own listener, uses no
// JavaScript and never shows visitor controlled text unescaped.
package panel

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/SableWarden/sablewarden/internal/ai"
	"github.com/SableWarden/sablewarden/internal/block"
	"github.com/SableWarden/sablewarden/internal/detect"
	"github.com/SableWarden/sablewarden/internal/plan"
	"github.com/SableWarden/sablewarden/internal/scout"
)

const (
	cookieName  = "sablewarden_session"
	sessionLife = 12 * time.Hour
	maxSessions = 100
	maxRecent   = 200
	maxHistory  = 12 // findings kept per visitor
	maxLinked   = 24 // findings of linked visitors added to an incident
)

//go:embed page.html
var pageHTML string

//go:embed style.css icon.svg fonts/*.woff2
var static embed.FS

// Panel serves the page.
type Panel struct {
	blocks   *block.List
	ai       *ai.Assistant // nil when it is off
	audit    func(block.Action)
	dir      string // where the logs are
	password string
	lang     string
	tmpl     *template.Template
	mux      http.Handler

	// Version is written into reports.
	Version string

	mu       sync.Mutex
	recent   map[string][]detect.Event // oldest first, never empty
	analyses map[string]*analysis
	running  bool
	draft    *draft    // shown to the owner, not sent yet
	asked    *asked    // the last question sent
	scout    *scouting // nil when no site is set
	planning *planning
	edge     *edge // nil when the page is off
	consults map[string]*consult
	quarters map[int64]quarter
	sessions map[[32]byte]time.Time
	wrong    []time.Time // passwords in the last minute, from anywhere
}

// LoadPassword reads the panel password from dir, creating it on first use.
func LoadPassword(dir string) (string, error) {
	file := filepath.Join(dir, "panel.password")
	b, err := os.ReadFile(file)
	if errors.Is(err, fs.ErrNotExist) {
		p := rand.Text()
		return p, os.WriteFile(file, []byte(p+"\n"), 0o600)
	}
	if err != nil {
		return "", err
	}
	p := strings.TrimSpace(string(b))
	if len(p) < 16 {
		return "", fmt.Errorf("%s must hold at least 16 characters", file)
	}
	return p, nil
}

// New builds the panel. The assistant may be nil. Its questions read the logs in dir.
func New(b *block.List, password, lang string, assistant *ai.Assistant, audit func(block.Action), dir string) *Panel {
	p := &Panel{blocks: b, password: password, lang: lang, ai: assistant, audit: audit, dir: dir, recent: map[string][]detect.Event{}, analyses: map[string]*analysis{}, consults: map[string]*consult{}, quarters: map[int64]quarter{}, sessions: map[[32]byte]time.Time{}}
	p.tmpl = template.Must(template.New("page").Funcs(template.FuncMap{
		"t":        p.text,
		"describe": func(id string) scout.Text { return scout.Describe(id, lang) },
		"tech":     func(s string) string { return technologies[s] },
		"when":     func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04") },
	}).Parse(pageHTML))
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", p.home)
	mux.HandleFunc("GET /incident", p.incident)
	mux.HandleFunc("GET /report", p.report)
	mux.HandleFunc("POST /explain", p.explain)
	mux.HandleFunc("GET /attack", p.attackPage)
	mux.HandleFunc("GET /story.png", p.card)
	mux.HandleFunc("POST /attack/block", p.blockAttack)
	mux.HandleFunc("POST /attack/ai", p.foresee)
	mux.HandleFunc("GET /ask", p.askPage)
	mux.HandleFunc("POST /ask/preview", p.preview)
	mux.HandleFunc("POST /ask", p.ask)
	mux.HandleFunc("GET /scout", p.scoutPage)
	mux.HandleFunc("POST /scout", p.scoutRun)
	mux.HandleFunc("POST /scout/ai", p.explainScout)
	p.decoyRoutes(mux)
	p.cloudflareRoutes(mux)
	for path, kind := range map[string]string{"/style.css": "text/css; charset=utf-8", "/icon.svg": "image/svg+xml", "/fonts/{name}": "font/woff2"} {
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
			b, err := static.ReadFile(strings.TrimPrefix(r.URL.Path, "/"))
			if err != nil {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", kind)
			if kind == "font/woff2" {
				w.Header().Set("Cache-Control", "max-age=604800")
			}
			w.Write(b)
		})
	}
	mux.HandleFunc("POST /login", p.login)
	mux.HandleFunc("POST /logout", p.action(func(r *http.Request) error {
		if c, err := r.Cookie(cookieName); err == nil {
			p.mu.Lock()
			delete(p.sessions, sha256.Sum256([]byte(c.Value)))
			p.mu.Unlock()
		}
		return nil
	}))
	mux.HandleFunc("POST /block", p.action(func(r *http.Request) error {
		a, err := netip.ParseAddr(strings.TrimSpace(r.PostFormValue("target")))
		if err != nil {
			return errors.New("this is not an IP address")
		}
		d, err := time.ParseDuration(r.PostFormValue("duration"))
		if err != nil {
			return errors.New("this is not a duration")
		}
		return p.blocks.Add(a, d)
	}))
	mux.HandleFunc("POST /undo", p.action(func(r *http.Request) error {
		a, err := netip.ParseAddr(r.PostFormValue("target"))
		if err != nil {
			return errors.New("this is not an IP address")
		}
		p.blocks.Undo(a)
		return nil
	}))
	mux.HandleFunc("POST /undo-all", p.action(func(*http.Request) error {
		p.blocks.UndoAll()
		return nil
	}))
	mux.HandleFunc("POST /except", p.action(func(r *http.Request) error {
		x, err := parseRange(r.PostFormValue("target"))
		if err != nil {
			return err
		}
		var d time.Duration
		if s := r.PostFormValue("duration"); s != "" {
			if d, err = time.ParseDuration(s); err != nil || d <= 0 {
				return errors.New("this is not a duration")
			}
		}
		return p.blocks.Except(x, d)
	}))
	mux.HandleFunc("POST /unexcept", p.action(func(r *http.Request) error {
		x, err := parseRange(r.PostFormValue("target"))
		if err != nil {
			return err
		}
		p.blocks.Unexcept(x)
		return nil
	}))
	p.mux = http.NewCrossOriginProtection().Handler(mux)
	return p
}

func parseRange(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if x, err := netip.ParsePrefix(s); err == nil {
		return x.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, errors.New("this is not an IP address or range")
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// Record keeps the latest finding per visitor for the page.
func (p *Panel) Record(e detect.Event) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.note(e, time.Now())
	if _, known := p.recent[e.Client]; !known && len(p.recent) >= maxRecent {
		oldest := ""
		for k, v := range p.recent {
			if oldest == "" || latest(v).Time.Before(latest(p.recent[oldest]).Time) {
				oldest = k
			}
		}
		delete(p.recent, oldest)
		delete(p.analyses, oldest)
	}
	h := append(p.recent[e.Client], e)
	if len(h) > maxHistory {
		// The proof and the link between two addresses must not be pushed out by later noise.
		drop := slices.IndexFunc(h[:maxHistory], func(e detect.Event) bool { return e.LinkedTo == "" && e.Signal != detect.SigCanary })
		h = slices.Delete(slices.Clone(h), max(drop, 0), max(drop, 0)+1)
	}
	p.recent[e.Client] = h
}

func latest(h []detect.Event) detect.Event { return h[len(h)-1] }

func (p *Panel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	p.mux.ServeHTTP(w, r)
}

func (p *Panel) signedIn(r *http.Request) bool {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return time.Now().Before(p.sessions[sha256.Sum256([]byte(c.Value))])
}

const maxWrong = 20 // passwords in a minute

// guessing reports whether too many wrong passwords came in the last minute. It counts
// everybody together, because behind a tunnel all of them have one address. Whoever is
// signed in stays signed in.
func (p *Panel) guessing(failed bool) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	p.wrong = slices.DeleteFunc(p.wrong, func(t time.Time) bool { return now.Sub(t) >= time.Minute })
	if failed {
		p.wrong = append(p.wrong, now)
	}
	return len(p.wrong) >= maxWrong
}

func (p *Panel) login(w http.ResponseWriter, r *http.Request) {
	if p.guessing(false) {
		w.Header().Set("Retry-After", "60")
		p.render(w, http.StatusTooManyRequests, view{Error: p.text("too many wrong passwords, wait a minute")})
		return
	}
	got := sha256.Sum256([]byte(strings.TrimSpace(r.PostFormValue("password"))))
	want := sha256.Sum256([]byte(p.password))
	if subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
		p.guessing(true)
		p.render(w, http.StatusUnauthorized, view{Error: p.text("wrong password")})
		return
	}
	id := rand.Text()
	p.mu.Lock()
	now := time.Now()
	for k, end := range p.sessions {
		if !now.Before(end) || len(p.sessions) >= maxSessions {
			delete(p.sessions, k)
		}
	}
	p.sessions[sha256.Sum256([]byte(id))] = now.Add(sessionLife)
	p.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: id, Path: "/", MaxAge: int(sessionLife / time.Second), HttpOnly: true, SameSite: http.SameSiteStrictMode,
		Secure: r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")}) // the panel itself speaks plain HTTP
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (p *Panel) action(fn func(*http.Request) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !p.signedIn(r) {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		if err := fn(r); err != nil {
			p.show(w, http.StatusBadRequest, err.Error())
			return
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
	}
}

type view struct {
	Lang, Error string
	Page        string // the current entry of the menu
	Trace       *traceView
	SignedIn    bool
	Auto        bool
	Blocks      []block.Block
	Exceptions  []block.Exception
	Recent      []row
	Attacks     []attackRow
	Attack      *attackView
	Incident    *incidentView
	Ask         *askView
	Scout       *scoutView
	Decoys      *decoysView
	Cloudflare  *cloudflareView
	EdgeOn      bool
	PlanOn      bool
	AIOn        bool
}

type row struct {
	detect.Event
	Blocked bool
}

func (p *Panel) home(w http.ResponseWriter, r *http.Request) {
	if !p.signedIn(r) {
		p.render(w, http.StatusOK, view{})
		return
	}
	p.show(w, http.StatusOK, "")
}

func (p *Panel) show(w http.ResponseWriter, status int, problem string) {
	v := view{SignedIn: true, Error: problem, Auto: p.blocks.Auto()}
	v.Blocks, v.Exceptions = p.blocks.Snapshot()
	blocked := map[string]bool{}
	for _, b := range v.Blocks {
		blocked[b.Client.String()] = true
	}
	v.Attacks = p.attackRows()
	p.mu.Lock()
	trace := p.trace(time.Now())
	v.Trace = &trace
	for _, e := range p.recent {
		v.Recent = append(v.Recent, row{latest(e), blocked[latest(e).Client]})
	}
	p.mu.Unlock()
	sort.Slice(v.Recent, func(i, j int) bool { return v.Recent[i].Time.After(v.Recent[j].Time) })
	p.render(w, status, v)
}

func (p *Panel) render(w http.ResponseWriter, status int, v view) {
	switch {
	case v.Scout != nil:
		v.Page = "scout"
	case v.Decoys != nil:
		v.Page = "decoys"
	case v.Cloudflare != nil:
		v.Page = "cloudflare"
	case v.Ask != nil:
		v.Page = "ask"
	case v.Incident == nil && v.Attack == nil:
		v.Page = "home"
	}
	v.Lang, v.AIOn, v.PlanOn, v.EdgeOn = p.lang, p.ai != nil, p.planning != nil, p.edge != nil
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	p.tmpl.Execute(w, v)
}

func (p *Panel) text(s string) string {
	if p.lang == "pl" {
		if t, ok := polish[s]; ok {
			return t
		}
	}
	return strings.ReplaceAll(s, "_", " ")
}

var technologies = map[string]string{"wordpress": "WordPress", "laravel": "Laravel", "php": "PHP", "node": "Node.js", "python": "Python", "java": "Java", "dotnet": ".NET"}

var polish = map[string]string{
	"How it went": "Jak to było",

	"Download as a picture": "Pobierz jako obrazek",

	"The picture names no address and no place of your site, so you can show it to others. Times are UTC.": "Na obrazku nie ma adresów IP ani miejsc z Twojej strony, więc możesz go pokazać innym. Godziny są w UTC.",

	"What reaches Cloudflare first can be stopped there, before it costs your server anything.": "To, co najpierw trafia do Cloudflare, można zatrzymać już tam, zanim obciąży Twój serwer.",

	"Connect your account": "Połącz swoje konto",

	"Open this page at Cloudflare, sign in and check that the form shows three permissions:": "Otwórz tę stronę w Cloudflare, zaloguj się i sprawdź, czy formularz ma trzy uprawnienia:",

	"Create a token at Cloudflare": "Utwórz token w Cloudflare",

	"Add the ones that are missing. Under Zone Resources choose only the domain of this site.": "Brakujące dodaj. W Zone Resources wybierz tylko domenę tej strony.",

	"Copy the token, set it on your server and restart SableWarden:": "Skopiuj token, ustaw go na swoim serwerze i uruchom SableWarden ponownie:",

	"Nothing changes at Cloudflare until you press a button here.": "W Cloudflare nic się nie zmieni, dopóki nie naciśniesz tutaj przycisku.",

	"The name of your site leads past Cloudflare, so these rules do nothing yet. Turn on the orange cloud (Proxied) in the DNS settings there.": "Nazwa Twojej strony prowadzi obok Cloudflare, więc te reguły na razie nic nie dają. Włącz tam pomarańczową chmurę (Proxied) w ustawieniach DNS.",

	"This domain is not active at Cloudflare yet, or it is paused.": "Ta domena nie jest jeszcze aktywna w Cloudflare albo jest wstrzymana.",

	"SableWarden does not trust Cloudflare yet. If visitors come through Cloudflare, add the word cloudflare to trusted_proxies. Otherwise their real addresses stay hidden and nobody can be blocked.": "SableWarden nie ufa jeszcze Cloudflare. Jeśli goście przychodzą przez Cloudflare, dopisz słowo cloudflare do trusted_proxies. Inaczej ich prawdziwe adresy są niewidoczne i nikogo nie da się zablokować.",

	"Rules": "Reguły",

	"Add to Cloudflare": "Dodaj w Cloudflare",

	"Remove from Cloudflare": "Usuń z Cloudflare",

	"Your own rules at Cloudflare are never touched. These fit the free plan.": "Twoich własnych reguł w Cloudflare nigdy nie ruszamy. Te mieszczą się w darmowym planie.",

	"Attack tools": "Narzędzia ataku",

	"Visitors whose program names itself sqlmap, nikto or another known tool get a check that programs rarely pass.": "Gość, którego program przedstawia się jako sqlmap, nikto lub inne znane narzędzie, dostaje sprawdzenie, które programy rzadko przechodzą.",

	"Text of an attack": "Tekst ataku",

	"Addresses with SQL injection and similar text get the same check. A person passes it, for example after a search for such a phrase.": "Adresy z SQL injection i podobnym tekstem dostają to samo sprawdzenie. Człowiek je przejdzie, na przykład gdy szuka takiego zwrotu.",

	"Flood from one address": "Zalewanie z jednego adresu",

	"An address that sends too much is stopped for 10 seconds, again and again while it goes on.": "Adres, który wysyła za dużo, jest zatrzymywany na 10 sekund, i tak w kółko, dopóki nie przestanie.",

	"requests in 10 seconds": "żądań w 10 sekund",

	"Exact rule": "Dokładna reguła",

	"missing": "nie dodana",

	"added": "dodana",

	"different": "zmieniona, przycisk przywróci naszą wersję",

	"turned_off": "wyłączona przez Ciebie w Cloudflare",

	"Cloudflare refused this rule:": "Cloudflare odrzucił tę regułę:",

	"Heavy attack": "Silny atak",

	"When many addresses flood your site at once, this mode checks every visitor in the browser first. It takes people a few seconds.": "Gdy stronę zalewa wiele adresów naraz, ten tryb najpierw sprawdza każdego gościa w przeglądarce. Człowiekowi zajmuje to kilka sekund.",

	"It also stops mobile apps, payment messages and other programs that use your site. Turn it on only during an attack.": "Zatrzymuje też aplikacje mobilne, powiadomienia o płatnościach i inne programy, które korzystają ze strony. Włączaj go tylko podczas ataku.",

	"The mode for heavy attacks is on. Do not forget to turn it off.": "Tryb na silny atak jest włączony. Pamiętaj, żeby go wyłączyć.",

	"Turn on now": "Włącz teraz",

	"Turn off": "Wyłącz",

	"The token may not read this setting. Add the permission Zone Settings, Edit.": "Token nie może odczytać tego ustawienia. Dodaj uprawnienie Zone Settings, Edit.",

	"Cloudflare rejected the token, or the token lacks a permission": "Cloudflare odrzucił token albo brakuje mu uprawnienia.",

	"the token does not give access to the domain of this site": "Token nie daje dostępu do domeny tej strony.",

	"Cloudflare could not be reached": "Nie udało się połączyć z Cloudflare.",

	"Cloudflare refused the change": "Cloudflare odrzucił zmianę.",

	"Cloudflare is busy or limits the number of requests, try again later": "Cloudflare jest zajęty lub ogranicza liczbę zapytań. Spróbuj później.",

	"the rules have changed since you looked, check them again": "Reguły zmieniły się w międzyczasie. Sprawdź je ponownie.",

	"Cloudflare gave an unexpected answer": "Cloudflare odpowiedział w nieoczekiwany sposób.",

	"Decoys": "Przynęty",

	"Overview": "Przegląd",

	"Attacks": "Ataki",

	"Attack": "Atak",

	"Attack from one address": "Atak z jednego adresu",

	"Attack from several addresses": "Atak z wielu adresów",

	"No attack at the moment. Findings that belong together appear here.": "Brak ataków. Tutaj pojawią się zdarzenia, które do siebie należą.",

	"This attack is no longer in the list.": "Tego ataku nie ma już na liście.",

	"Part of an attack": "Część ataku",

	"show the whole attack": "pokaż cały atak",

	"Addresses": "Adresy",

	"How far it got": "Jak daleko zaszedł",

	"State": "Stan",

	"going on": "trwa",

	"quiet for over an hour": "cisza od ponad godziny",

	"from": "od",

	"to": "do",

	"Looks around": "Rozgląda się",

	"Takes fake secrets": "Zabiera fałszywe hasła",

	"Uses fake secrets": "Używa fałszywych haseł",

	"What may come next": "Co może być dalej",

	"It will probably look for files with secrets.": "Prawdopodobnie poszuka plików z hasłami.",

	"It will probably try the passwords it found, maybe from another address.": "Prawdopodobnie wypróbuje znalezione hasła, może z innego adresu.",

	"It will probably look for another way in, maybe from a new address.": "Prawdopodobnie poszuka innej drogi, może z nowego adresu.",

	"Use Check my site to make sure that no real file is exposed.": "Użyj opcji Sprawdź stronę, żeby upewnić się, że żaden prawdziwy plik nie jest widoczny.",

	"Those passwords are fake. Make sure that your real ones are not in a public file and that logins use a second factor.": "Te hasła są fałszywe. Upewnij się, że prawdziwych nie ma w publicznym pliku, a logowanie wymaga drugiego składnika.",

	"Block all its addresses and check the logs of your application for logins you do not recognise.": "Zablokuj wszystkie jego adresy i poszukaj w logach aplikacji logowań, których nie rozpoznajesz.",

	"This forecast follows fixed rules about how automated attacks work. It is not certain.": "Ta prognoza wynika ze stałych reguł o tym, jak działają automatyczne ataki. Nie jest pewna.",

	"Why it belongs here": "Dlaczego tu należy",

	"same_planted_credential": "to samo podłożone hasło (dowód)",

	"same_attack_tool": "to samo narzędzie ataku (prawdopodobne)",

	"same_network_and_program": "ta sama sieć i program (prawdopodobne)",

	"only_address": "jedyny adres",

	"First and last finding (UTC)": "Pierwsze i ostatnie zdarzenie (UTC)",

	"Block all for 1 hour": "Zablokuj wszystkie na 1 godzinę",

	"This blocks the addresses in this table that are not blocked yet. Other people may share an address.": "Blokuje adresy z tej tabeli, które nie są jeszcze zablokowane. Z jednego adresu mogą korzystać też inne osoby.",

	"More addresses:": "Więcej adresów:",

	"Course of the attack": "Przebieg ataku",

	"Earlier findings not shown:": "Wcześniejsze zdarzenia, których tu nie ma:",

	"Forecast by the AI": "Prognoza AI",

	"Probable next step": "Prawdopodobny następny krok",

	"How to prepare": "Jak się przygotować",

	"more_scanning": "dalsze skanowanie",

	"search_for_secrets": "szukanie plików z hasłami",

	"try_stolen_passwords": "próba użycia zabranych haseł",

	"return_from_new_address": "powrót z nowego adresu",

	"stop": "koniec ataku",

	"Menu": "Menu",

	"Skip to content": "Przejdź do treści",

	"Protecting your site": "Chronię stronę",

	"Watching your site": "Obserwuję stronę",

	"Findings in the last 24 hours": "Zdarzenia z ostatnich 24 godzin",

	"now": "teraz",

	"Active decoys": "Aktywne przynęty",

	"These paths are answered with fake files. An ordinary visitor never asks for them.": "Pod tymi ścieżkami są fałszywe pliki. Zwykły gość nigdy o nie nie pyta.",

	"Added by you": "Dodane przez Ciebie",

	"Find decoys for my site": "Znajdź przynęty dla mojej strony",

	"SableWarden looks at your application to see what it is built with and which paths are free. It only reads.": "SableWarden zagląda do Twojej aplikacji, żeby sprawdzić, czego używa i które ścieżki są wolne. Tylko czyta.",

	"Look at my site": "Sprawdź moją stronę",

	"Look again": "Sprawdź ponownie",

	"Your site seems to use": "Strona prawdopodobnie używa",

	"The technology of your site was not recognised.": "Nie rozpoznano technologii strony.",

	"Proposed for your site": "Propozycje dla Twojej strony",

	"Nothing more to propose.": "Nie ma więcej propozycji.",

	"visitors already asked for it": "goście już o nią pytali",

	"fits your site": "pasuje do Twojej strony",

	"suits every site": "pasuje do każdej strony",

	"Turn on": "Włącz",

	"Other possible decoys": "Inne możliwe przynęty",

	"Not offered, because your site answers there:": "Bez propozycji, bo Twoja strona tam odpowiada:",

	"Choice of the AI": "Wybór AI",

	"Let the AI choose": "Niech AI wybierze",

	"The AI can choose only from the fixed list. You turn on each decoy yourself.": "AI wybiera tylko ze stałej listy. Każdą przynętę włączasz samodzielnie.",

	"The AI can be wrong. The results above come from fixed rules, not from the AI.": "AI może się mylić. Wyniki powyżej pochodzą ze stałych reguł, nie od AI.",

	"settings of an AI coding tool": "ustawienia narzędzia AI do kodowania",

	"a description of an internal API": "opis wewnętrznego API",

	"Docker settings": "ustawienia Dockera",

	"a copy of the database": "kopia bazy danych",

	"a forgotten note with passwords": "zapomniana notatka z hasłami",

	"old WordPress settings": "stare ustawienia WordPressa",

	"a WordPress error log": "log błędów WordPressa",

	"old PHP settings": "stare ustawienia PHP",

	"a Laravel error log": "log błędów Laravela",

	"local settings with secrets": "lokalne ustawienia z sekretami",

	"settings of a Node.js application": "ustawienia aplikacji Node.js",

	"settings of a Python application": "ustawienia aplikacji w Pythonie",

	"settings of a Java application": "ustawienia aplikacji w Javie",

	"settings of a .NET application": "ustawienia aplikacji .NET",

	"this decoy is not in the list": "Tej przynęty nie ma na liście.",

	"your site uses this path, so the decoy was not turned on": "Twoja strona używa tej ścieżki, więc przynęta nie została włączona.",

	"the choice could not be saved, see the log": "Nie udało się zapisać wyboru. Szczegóły są w logu programu.",

	"the text has changed, check it again before sending": "Tekst się zmienił. Sprawdź go ponownie przed wysłaniem.",

	plan.ErrReach.Error(): "Aplikacja nie odpowiedziała, więc nie da się bezpiecznie nic zaproponować.",

	"Check my site": "Sprawdź stronę",

	"The Scout reads your own site like a visitor and looks for common mistakes. It attacks nothing.": "Zwiadowca czyta Twoją stronę jak zwykły gość i szuka częstych błędów. Niczego nie atakuje.",

	"Set the public address of your site first, for example SABLEWARDEN_SITE=https://example.com, and restart SableWarden.": "Najpierw ustaw publiczny adres strony, na przykład SABLEWARDEN_SITE=https://example.com, i uruchom SableWarden ponownie.",

	"Check now": "Sprawdź teraz",

	"The Scout is working. This page refreshes by itself.": "Zwiadowca pracuje. Strona odświeża się sama.",

	"SableWarden did not answer at this address. If it does not stand in front of this site, publish a file at": "SableWarden nie odpowiedział pod tym adresem. Jeśli nie stoi przed tą stroną, umieść plik pod adresem",

	"with this text:": "z tym tekstem:",

	"Result": "Wynik",

	"No mistakes found. The Scout checks only a fixed list, so this does not prove that the site is safe.": "Nie znaleziono błędów. Zwiadowca sprawdza tylko stałą listę, więc to nie dowód, że strona jest bezpieczna.",

	"new": "nowe",

	"What to do": "Co zrobić",

	"Visitors get a decoy here, but the real file is still in your application.": "Goście widzą tu przynętę, ale prawdziwy plik nadal jest w Twojej aplikacji.",

	"Found earlier, could not be checked this time.": "Znalezione wcześniej, tym razem nie udało się sprawdzić.",

	"Repaired since the last check": "Naprawione od ostatniego sprawdzenia",

	"No usable answer, not checked": "Brak odpowiedzi, nie sprawdzono",

	"the report could not be read or saved, see the log": "Nie udało się odczytać lub zapisać raportu. Szczegóły są w logu programu.",

	scout.ErrNotProven.Error(): "Strona nie potwierdziła, że należy do Ciebie, więc nic nie sprawdzono.",

	scout.ErrReach.Error(): "Nie udało się połączyć ze stroną z tego serwera.",

	scout.ErrCertificate.Error(): "Certyfikat strony jest nieprawidłowy. Najpierw go napraw.",

	scout.ErrMoved.Error(): "Strona odsyła gości pod inny adres. Ustaw go jako adres strony.",

	scout.ErrBusy.Error(): "Strona odpowiada błędami lub ogranicza liczbę żądań. Spróbuj później.",

	"wrong password": "Błędne hasło.",
	"too many wrong passwords, wait a minute": "Za dużo błędnych haseł. Poczekaj minutę.",
	"Password": "Hasło",
	"Sign in":  "Zaloguj",
	"Sign out": "Wyloguj",
	"Refresh":  "Odśwież",
	"Run this on your server to see the password:":    "Uruchom to na serwerze, aby zobaczyć hasło:",
	"Automatic blocking is on":                        "Automatyczna blokada jest włączona",
	"Watching only, nothing is blocked automatically": "Tylko obserwacja, nic nie jest blokowane automatycznie",
	"Active blocks":      "Aktywne blokady",
	"Nobody is blocked.": "Nikt nie jest zablokowany.",
	"Undo all":           "Cofnij wszystkie",
	"Undo":               "Cofnij",
	"An undone block stays off for 24 hours.": "Cofnięta blokada nie wróci przez 24 godziny.",
	"Address":                                "Adres",
	"Reason":                                 "Powód",
	"Ends (UTC)":                             "Koniec (UTC)",
	"Stopped requests":                       "Zatrzymane żądania",
	"Suspicious visitors":                    "Podejrzani goście",
	"Nothing suspicious so far.":             "Na razie nic podejrzanego.",
	"Risk":                                   "Ryzyko",
	"Reasons":                                "Powody",
	"Last request":                           "Ostatnie żądanie",
	"Last finding (UTC)":                     "Ostatni sygnał (UTC)",
	"Block for 1 hour":                       "Zablokuj na 1 godzinę",
	"Never block":                            "Nigdy nie blokuj",
	"blocked":                                "zablokowany",
	"Back":                                   "Wróć",
	"This visitor is no longer in the list.": "Tego gościa nie ma już na liście.",
	"What happened":                          "Co się stało",
	"Finding":                                "Zdarzenie",
	"Time (UTC)":                             "Czas (UTC)",
	"Request":                                "Żądanie",
	"User agent":                             "User agent",
	"AI explanation":                         "Wyjaśnienie AI",

	"AI is off. Everything else works without it. The README shows how to connect your own model.": "AI jest wyłączone. Wszystko inne działa bez niego. README pokazuje, jak podłączyć własny model.",

	"This text will be sent to":           "Ten tekst zostanie wysłany do",
	"model":                               "model",
	"Addresses are replaced with labels.": "Adresy są zastąpione etykietami.",
	"Real addresses are included.":        "Zawiera prawdziwe adresy.",
	"Fixed instructions for the model":    "Stałe instrukcje dla modelu",
	"Explain with AI":                     "Wyjaśnij z AI",
	"Explain again":                       "Wyjaśnij ponownie",

	"The model is working. This page refreshes by itself.": "Model pracuje. Strona odświeża się sama.",

	"There are newer findings than this explanation covers.": "Są nowsze zdarzenia niż te, które obejmuje to wyjaśnienie.",

	"The AI can be wrong, and an attacker can try to mislead it. The score comes from fixed rules, not from the AI.": "AI może się mylić, a atakujący może próbować je oszukać. Wynik punktowy pochodzi ze stałych reguł, nie od AI.",

	"What to do next":          "Co dalej",
	"Risk according to the AI": "Ryzyko według AI",
	"The AI suggests a block":  "AI proponuje blokadę",
	"ai_agent":                 "agent AI",
	"scanner":                  "skaner",
	"person":                   "człowiek",
	"innocent_visitor":         "niewinny gość",
	"unclear":                  "niejasne",

	"the incident has changed, check the text again before sending": "Incydent się zmienił. Sprawdź tekst ponownie przed wysłaniem.",

	"the model is still working on another request": "Model pracuje jeszcze nad innym zapytaniem.",

	"Ask AI": "Zapytaj AI",

	"Ask about the findings": "Zapytaj o zdarzenia",

	"Question": "Pytanie",

	"For example: what were the most serious attacks this week?": "Na przykład: jakie ataki były najpoważniejsze w tym tygodniu?",

	"Period": "Okres",

	"last 24 hours": "ostatnie 24 godziny",

	"last 7 days": "ostatnie 7 dni",

	"last 30 days": "ostatnie 30 dni",

	"Show what will be sent": "Pokaż, co zostanie wysłane",

	"Nothing is sent yet. You will see the exact text first.": "Nic jeszcze nie zostanie wysłane. Najpierw zobaczysz dokładny tekst.",

	"Check and send": "Sprawdź i wyślij",

	"Send to the AI": "Wyślij do AI",

	"Last answer": "Ostatnia odpowiedź",

	"The logs do not hold enough data for a sure answer.": "W logach nie ma dość danych na pewną odpowiedź.",

	"The answer uses only the text that was sent. The AI can be wrong, and an attacker can try to mislead it.": "Odpowiedź opiera się tylko na wysłanym tekście. AI może się mylić, a atakujący może próbować je oszukać.",

	"write a question of at most 500 characters": "Wpisz pytanie o długości do 500 znaków.",

	"the prepared text is gone, prepare it again": "Przygotowany tekst już nie istnieje. Przygotuj go ponownie.",

	"the logs could not be read, see the log": "Nie udało się odczytać logów. Szczegóły są w logu programu.",

	"The AI suggests an exception": "AI proponuje wyjątek",

	"Do not block for 24 hours": "Nie blokuj przez 24 godziny",

	"The AI suggested an exception. It is not offered, because there is strong evidence of an attack.": "AI zaproponowało wyjątek. Nie jest on dostępny, bo są mocne dowody ataku.",

	ai.ErrLimit.Error(): "Osiągnięto dzienny limit zapytań do AI.",

	ai.ErrKey.Error(): "Usługa AI odrzuciła klucz API.",

	ai.ErrModel.Error(): "Usługa AI nie zna tego modelu lub adresu.",

	ai.ErrBusy.Error(): "Usługa AI jest zajęta lub wyczerpał się Twój limit u dostawcy. Spróbuj później.",

	ai.ErrRequest.Error(): "Usługa AI nie przyjęła zapytania. Szczegóły są w logu.",

	ai.ErrReach.Error(): "Nie udało się połączyć z usługą AI.",

	ai.ErrTimeout.Error(): "Usługa AI odpowiadała zbyt długo.",

	ai.ErrRefused.Error(): "Model odmówił odpowiedzi.",

	ai.ErrBadAnswer.Error(): "Model dał nieprzydatną odpowiedź. Spróbuj ponownie.",

	"linked to":      "powiązany z",
	"Exceptions":     "Wyjątki",
	"No exceptions.": "Brak wyjątków.",
	"These addresses are watched but never blocked.": "Te adresy są obserwowane, ale nigdy blokowane.",
	"IP address or range":                            "Adres IP lub zakres",
	"Add":                                            "Dodaj",
	"Remove":                                         "Usuń",
	"until":                                          "do",
	"no end":                                         "bez końca",
	"low":                                            "niskie",
	"medium":                                         "średnie",
	"high":                                           "wysokie",
	"manual":                                         "ręcznie",
	"this is not an IP address":                      "To nie jest adres IP.",
	"this is not an IP address or range":             "To nie jest adres IP ani zakres.",
	detect.SigDecoy:                                  "otwarcie przynęty",
	detect.SigCanary:                                 "użycie podłożonych danych",
	detect.SigCanaryWeak:                             "podłożone dane, niepewne źródło",
	detect.SigAgentUA:                                "podpis narzędzia ataku AI",
	detect.SigScannerUA:                              "podpis skanera",
	detect.SigErrors:                                 "wiele nieistniejących stron",
	detect.SigBreadth:                                "wiele różnych stron",
	detect.SigRate:                                   "tempo maszynowe",
	detect.SigProbe:                                  "ślad narzędzia ataku",
	detect.SigPattern:                                "próba ataku",
	detect.SigSlow:                                   "powolne szukanie ukrytych stron",
	detect.SigLogins:                                 "wiele nieudanych logowań",
	detect.SigDisguise:                               "ciągła zmiana przedstawianego programu",
	detect.SigFalseBrowser:                           "program udaje przeglądarkę",
	detect.SigAPISearch:                              "czytanie opisów strony i API",
	detect.SigGap:                                    "pytanie o panel, którego strona nie ma",
	detect.SigThinking:                               "praca krokami z przerwami",
	detect.SigNumbers:                                "zgadywanie numerów rekordów",
	detect.SigRecords:                                "czytanie rekordów razem z atakiem",
	detect.SigSeries:                                 "seria różnych ataków",
	detect.SigInjection:                              "powtórzone wstrzyknięcia",
	detect.SigFlood:                                  "zalewanie strony żądaniami",
	detect.SigOffice:                                 "pobyt w fałszywym panelu",

	"Attack tool":           "Narzędzie ataku",
	"the name can be faked": "nazwę można podrobić",
	"Techniques":            "Techniki",
	"The same behaviour in the common language of security teams, MITRE ATT&CK.": "To samo zachowanie we wspólnym języku zespołów bezpieczeństwa, MITRE ATT&CK.",
	"Incident report": "Raport o incydencie",
	"Download report": "Pobierz raport",
	"For your national CERT, hosting provider or auditor.": "Dla krajowego CERT, firmy hostingowej lub audytora.",
	"The report could not be written.":                     "Nie udało się przygotować raportu.",
}
