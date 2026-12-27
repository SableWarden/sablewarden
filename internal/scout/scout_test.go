package scout

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

var keys = NewKeys([]byte(strings.Repeat("s", 32)))

// site starts a server that holds the proof file. Hits lists every request.
func site(t *testing.T, proof bool, app http.HandlerFunc) (Options, *[]string) {
	t.Helper()
	hits := &[]string{}
	var s *httptest.Server
	s = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*hits = append(*hits, r.Method+" "+r.URL.Path)
		if r.URL.Path == FilePath && proof {
			io.WriteString(w, keys.FileToken(r.Host)+"\n")
			return
		}
		app(w, r)
	}))
	t.Cleanup(s.Close)
	u, _ := url.Parse(s.URL)
	return Options{Site: u, Keys: keys, Client: &http.Transport{}}, hits
}

func ids(fs []Finding) (out []string) {
	for _, f := range fs {
		out = append(out, f.ID+" "+f.Where)
	}
	return
}

func TestNothingWithoutProof(t *testing.T) {
	// A site that answers everything, even with a proof for another host.
	o, hits := site(t, false, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, keys.FileToken("other.example"), keys.Proof("other.example", r.Header.Get(Header)))
	})
	if _, err := Run(context.Background(), o); !errors.Is(err, ErrNotProven) {
		t.Fatalf("got %v", err)
	}
	if want := []string{"GET " + ProofPath, "GET " + FilePath}; !slices.Equal(*hits, want) {
		t.Fatalf("requests without proof: %v", *hits)
	}
}

func TestFindings(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		"/.env":         "APP_KEY=topsecret\nDB_PASSWORD=x\n",
		"/.git/HEAD":    "ref: refs/heads/main\n",
		"/uploads/":     "<html><head><title>Index of /uploads/</title>",
		"/backup.sql":   "<html><body>INSERT INTO is a page</body></html>",
		"/.env.backup":  "DB_PASSWORD=decoy",
		"/dump.sql":     "",
		"/database.sql": "",
	}
	o, hits := site(t, true, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("X-Powered-By", "PHP/7.4.3")
			w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			http.SetCookie(w, &http.Cookie{Name: "PHPSESSID", Value: "secretvalue"})
			http.SetCookie(w, &http.Cookie{Name: "csrftoken", Value: "x"})
			io.WriteString(w, `<meta name="generator" content="WordPress 6.1">`)
			return
		}
		if b := files[r.URL.Path]; b != "" {
			io.WriteString(w, b)
			return
		}
		if r.URL.Path == "/dump.sql" {
			w.WriteHeader(503)
			return
		}
		http.NotFound(w, r)
	})
	o.IsDecoy = func(s string) bool { return strings.Contains(s, "decoy") }
	r, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	got := ids(r.Findings)
	for _, want := range []string{"secret_file /.env", "git /.git/HEAD", "directory_listing /uploads/", "old_software PHP", "open_cors Access-Control-Allow-Origin",
		"cookie_readable PHPSESSID", "version_shown X-Powered-By", "version_shown meta generator", "no_csp Content-Security-Policy", "no_https " + o.Site.Host} {
		if !slices.Contains(got, want) {
			t.Errorf("missing %q in %v", want, got)
		}
	}
	for _, never := range []string{"backup /backup.sql", "secret_file /.env.backup", "cookie_readable csrftoken"} {
		if slices.Contains(got, never) {
			t.Errorf("false alarm %q", never)
		}
	}
	if !slices.Equal(r.Unchecked, []string{"/dump.sql"}) {
		t.Errorf("unchecked %v", r.Unchecked)
	}
	if r.Findings[0].Severity != "high" || !r.Worst("high") {
		t.Error("worst finding is not first")
	}
	for _, h := range *hits {
		if !strings.HasPrefix(h, "GET ") {
			t.Errorf("not read only: %s", h)
		}
	}
	dir := t.TempDir()
	if err := r.Save(dir); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(dir + "/scout.json")
	for _, secret := range []string{"topsecret", "secretvalue"} {
		if strings.Contains(string(b), secret) {
			t.Errorf("the report holds %q", secret)
		}
	}
}

func TestSiteThatAnswersEverything(t *testing.T) {
	t.Parallel()
	o, _ := site(t, true, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "<!doctype html><html><head><title>Shop</title></head><body>Welcome, A=B</body></html>")
	})
	r, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range r.Findings {
		if strings.HasPrefix(f.Where, "/") {
			t.Errorf("false alarm %v", f)
		}
	}
}

func TestStaysOnTheSite(t *testing.T) {
	t.Parallel()
	stranger := 0
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { stranger++ }))
	defer other.Close()
	o, _ := site(t, true, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL+r.URL.Path, 302) })
	if _, err := Run(context.Background(), o); !errors.Is(err, ErrMoved) {
		t.Errorf("got %v", err)
	}
	o, _ = site(t, true, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.Redirect(w, r, other.URL+r.URL.Path, 302)
		}
	})
	if _, err := Run(context.Background(), o); err != nil {
		t.Error(err)
	}
	if stranger != 0 {
		t.Errorf("%d requests left the site", stranger)
	}
}

func TestStopsWhenTheSiteFails(t *testing.T) {
	t.Parallel()
	o, hits := site(t, true, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			w.WriteHeader(429)
		}
	})
	r, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if len(*hits) > 12 || len(r.Unchecked) != len(probes) {
		t.Errorf("%d requests, %d of %d unchecked", len(*hits), len(r.Unchecked), len(probes))
	}
}

func TestHTTPS(t *testing.T) {
	t.Parallel()
	for _, old := range []bool{false, true} {
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == FilePath {
				io.WriteString(w, keys.FileToken(r.Host))
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "x", HttpOnly: true})
		}))
		s.Config.ErrorLog = log.New(io.Discard, "", 0)
		s.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
		if old {
			s.TLS.MinVersion = tls.VersionTLS10
		}
		s.StartTLS()
		defer s.Close()
		u, _ := url.Parse(s.URL)
		if _, err := Run(context.Background(), Options{Site: u, Keys: keys, Client: &http.Transport{}}); !errors.Is(err, ErrCertificate) {
			t.Errorf("an unknown certificate gave %v", err)
		}
		r, err := Run(context.Background(), Options{Site: u, Keys: keys, Client: s.Client().Transport.(*http.Transport)})
		if err != nil {
			t.Fatal(err)
		}
		got := ids(r.Findings)
		if !slices.Contains(got, "cookie_not_secure session") || !slices.Contains(got, "no_hsts Strict-Transport-Security") {
			t.Errorf("missing findings in %v", got)
		}
		if slices.Contains(got, "old_tls 127.0.0.1") != old {
			t.Errorf("old TLS %v, got %v", old, got)
		}
	}
}

func TestSignature(t *testing.T) {
	now := time.Now()
	s := keys.Sign("a.example", "/x", now)
	if !keys.Valid(s, "a.example", "/x", now) {
		t.Fatal("own signature refused")
	}
	for name, bad := range map[string]bool{
		"path":  keys.Valid(s, "a.example", "/y", now),
		"host":  keys.Valid(s, "b.example", "/x", now),
		"late":  keys.Valid(s, "a.example", "/x", now.Add(6*time.Minute)),
		"key":   NewKeys([]byte("other")).Valid(s, "a.example", "/x", now),
		"empty": keys.Valid("", "a.example", "/x", now),
	} {
		if bad {
			t.Error("accepted with wrong", name)
		}
	}
}

func TestCompare(t *testing.T) {
	last := &Report{Site: "s", Findings: []Finding{{ID: "git", Where: "/a"}, {ID: "git", Where: "/b"}, {ID: "git", Where: "/c"}}}
	now := &Report{Site: "s", Findings: []Finding{{ID: "git", Where: "/a"}, {ID: "git", Where: "/new"}}, Unchecked: []string{"/c"}}
	now.Compare(last)
	if len(now.Findings) != 3 || now.Findings[0].New || !now.Findings[1].New || !now.Findings[2].Unchecked || len(now.Fixed) != 1 || now.Fixed[0].Where != "/b" {
		t.Errorf("%+v", now)
	}
}

func TestOldPHP(t *testing.T) {
	day := time.Date(2027, 1, 5, 0, 0, 0, 0, time.UTC)
	for v, old := range map[string]bool{"PHP/5.6.40": true, "PHP/8.1.2": true, "PHP/8.2.9": true, "PHP/8.3.1": false, "PHP/8.9.0": false, "PHP/10.0.0": false, "nginx/1.2": false} {
		if (oldPHP(v, day) != "") != old {
			t.Errorf("%s: want old=%v", v, old)
		}
	}
}

func TestEveryFindingHasText(t *testing.T) {
	for id, e := range texts {
		if e.en.Title == "" || e.en.Fix == "" || e.pl.Title == "" || e.pl.Fix == "" || e.severity == "" {
			t.Errorf("%s is incomplete", id)
		}
	}
	for _, p := range probes {
		if _, ok := texts[p.id]; !ok {
			t.Errorf("no text for %s", p.id)
		}
	}
}
