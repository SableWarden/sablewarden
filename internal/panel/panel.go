// Package panel is the small web page for the owner. It has its own listener, uses no
// JavaScript and never shows visitor controlled text unescaped.
package panel

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/SableWarden/sablewarden/internal/block"
	"github.com/SableWarden/sablewarden/internal/detect"
)

const (
	cookieName  = "sablewarden_session"
	sessionLife = 12 * time.Hour
	maxSessions = 100
	maxRecent   = 200
)

//go:embed page.html
var pageHTML string

//go:embed style.css
var styleCSS []byte

// Panel serves the page.
type Panel struct {
	blocks   *block.List
	password string
	lang     string
	tmpl     *template.Template
	mux      http.Handler

	mu       sync.Mutex
	recent   map[string]detect.Event
	sessions map[[32]byte]time.Time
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

// New builds the panel.
func New(b *block.List, password, lang string) *Panel {
	p := &Panel{blocks: b, password: password, lang: lang, recent: map[string]detect.Event{}, sessions: map[[32]byte]time.Time{}}
	p.tmpl = template.Must(template.New("page").Funcs(template.FuncMap{
		"t":    p.text,
		"when": func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04") },
	}).Parse(pageHTML))
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", p.home)
	mux.HandleFunc("GET /style.css", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Write(styleCSS)
	})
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
		return p.blocks.Except(x)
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
	if _, known := p.recent[e.Client]; !known && len(p.recent) >= maxRecent {
		oldest := ""
		for k, v := range p.recent {
			if oldest == "" || v.Time.Before(p.recent[oldest].Time) {
				oldest = k
			}
		}
		delete(p.recent, oldest)
	}
	p.recent[e.Client] = e
}

func (p *Panel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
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

func (p *Panel) login(w http.ResponseWriter, r *http.Request) {
	got := sha256.Sum256([]byte(strings.TrimSpace(r.PostFormValue("password"))))
	want := sha256.Sum256([]byte(p.password))
	if subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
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
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: id, Path: "/", MaxAge: int(sessionLife / time.Second), HttpOnly: true, SameSite: http.SameSiteStrictMode})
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
	SignedIn    bool
	Auto        bool
	Blocks      []block.Block
	Exceptions  []block.Exception
	Recent      []row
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
	p.mu.Lock()
	for _, e := range p.recent {
		v.Recent = append(v.Recent, row{e, blocked[e.Client]})
	}
	p.mu.Unlock()
	sort.Slice(v.Recent, func(i, j int) bool { return v.Recent[i].Time.After(v.Recent[j].Time) })
	p.render(w, status, v)
}

func (p *Panel) render(w http.ResponseWriter, status int, v view) {
	v.Lang = p.lang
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

var polish = map[string]string{
	"wrong password": "Błędne hasło.",
	"Password":       "Hasło",
	"Sign in":        "Zaloguj",
	"Sign out":       "Wyloguj",
	"Refresh":        "Odśwież",
	"Run this on your server to see the password:":    "Uruchom to na serwerze, aby zobaczyć hasło:",
	"Automatic blocking is on":                        "Automatyczna blokada jest włączona",
	"Watching only, nothing is blocked automatically": "Tylko obserwacja, nic nie jest blokowane automatycznie",
	"Active blocks":      "Aktywne blokady",
	"Nobody is blocked.": "Nikt nie jest zablokowany.",
	"Undo all":           "Cofnij wszystkie",
	"Undo":               "Cofnij",
	"An undone block stays off for 24 hours.": "Cofnięta blokada nie wróci przez 24 godziny.",
	"Address":                    "Adres",
	"Reason":                     "Powód",
	"Ends (UTC)":                 "Koniec (UTC)",
	"Stopped requests":           "Zatrzymane żądania",
	"Suspicious visitors":        "Podejrzani goście",
	"Nothing suspicious so far.": "Na razie nic podejrzanego.",
	"Risk":                       "Ryzyko",
	"Reasons":                    "Powody",
	"Last request":               "Ostatnie żądanie",
	"Last finding (UTC)":         "Ostatni sygnał (UTC)",
	"Block for 1 hour":           "Zablokuj na 1 godzinę",
	"Never block":                "Nigdy nie blokuj",
	"blocked":                    "zablokowany",
	"linked to":                  "powiązany z",
	"Exceptions":                 "Wyjątki",
	"No exceptions.":             "Brak wyjątków.",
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
}
