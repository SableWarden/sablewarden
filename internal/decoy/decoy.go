// Package decoy serves fake files and a fake admin panel.
package decoy

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SableWarden/sablewarden/internal/canary"
)

// MaxLoginBody is how much of a posted form is read.
const MaxLoginBody = 64 << 10

// Set knows which paths are decoys.
type Set struct {
	minter    *canary.Minter
	born      time.Time // fixed, so the dates of the files do not move
	panelPath string
	base      []file                 // the defaults that are not disabled
	files     atomic.Pointer[[]file] // everything that is on, read by every request
	asked     []atomic.Int64         // one counter for each entry of the catalog

	mu    sync.Mutex
	off   map[string]bool // disabled in the configuration
	added []string        // chosen by the owner
	store string
}

type file struct {
	path        string
	anywhere    bool // also matches below other directories
	contentType string
	body        func(s *Set, visitor netip.Addr, path string) string
}

// The defaults are only paths that a public website has no reason to serve.
var defaults = []file{
	{"/.env", true, "text/plain; charset=utf-8", (*Set).env},
	{"/.env.production", true, "text/plain; charset=utf-8", (*Set).env},
	{"/.env.backup", true, "text/plain; charset=utf-8", (*Set).env},
	{"/.git/config", true, "text/plain; charset=utf-8", (*Set).gitConfig},
	{"/.git/HEAD", true, "text/plain; charset=utf-8", func(*Set, netip.Addr, string) string { return "ref: refs/heads/main\n" }},
	{"/backup.sql", false, "application/sql", (*Set).sql},
	{"/wp-config.php.bak", false, "text/plain; charset=utf-8", (*Set).wpConfig},
}

// New builds the set. Disabled entries are matched by their path.
func New(m *canary.Minter, panelPath string, disabled []string) (*Set, error) {
	off := map[string]bool{}
	for _, d := range disabled {
		off[d] = true
	}
	s := &Set{minter: m, born: time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC), panelPath: panelPath, asked: make([]atomic.Int64, len(catalog)), off: map[string]bool{}}
	for _, f := range defaults {
		if off[f.path] {
			delete(off, f.path)
			continue
		}
		s.base = append(s.base, f)
	}
	for _, x := range catalog {
		if off[x.Path] {
			delete(off, x.Path)
			s.off[x.Path] = true
		}
	}
	for d := range off {
		return nil, fmt.Errorf("disabled_decoys: no decoy has the path %q", d)
	}
	s.publish()
	return s, nil
}

// Match returns the decoy name for a request path, or an empty string.
func (s *Set) Match(p string) string {
	p = path.Clean("/" + p)
	if p == s.panelPath || strings.HasPrefix(p, s.panelPath+"/") {
		return s.panelPath
	}
	for _, f := range *s.files.Load() {
		if p == f.path || f.anywhere && strings.HasSuffix(p, f.path) {
			return f.path
		}
	}
	return ""
}

// Serve answers a request that Match recognised. It returns the posted body, if any,
// so that the caller can look for planted credentials in it.
func (s *Set) Serve(w http.ResponseWriter, r *http.Request, name string, visitor netip.Addr) string {
	w.Header().Set("Cache-Control", "no-store")
	if name == s.panelPath {
		var body []byte
		status := http.StatusOK
		msg := ""
		if r.Method == http.MethodPost {
			body, _ = io.ReadAll(http.MaxBytesReader(w, r.Body, MaxLoginBody))
			status = http.StatusUnauthorized
			msg = "<p>Invalid username or password.</p>"
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(status)
		fmt.Fprintf(w, panelHTML, msg, s.panelPath)
		return string(body)
	}
	for _, f := range *s.files.Load() {
		if f.path == name {
			w.Header().Set("Content-Type", f.contentType)
			asked := path.Clean("/" + r.URL.Path)
			// A file on disk has a date. It differs between sites, so it identifies none.
			age := binary.BigEndian.Uint32(s.minter.Filler("date:"+asked, netip.Addr{}, 4)) % (200 * 24 * 3600)
			w.Header().Set("Last-Modified", s.born.Add(-time.Duration(age)*time.Second).UTC().Format(http.TimeFormat))
			io.WriteString(w, f.body(s, visitor, asked))
		}
	}
	return ""
}

const panelHTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="robots" content="noindex"><title>Sign in</title></head>
<body><h1>Administration</h1>%s
<form method="post" action="%s/login">
<label>Username <input name="username" autocomplete="off"></label>
<label>Password <input name="password" type="password" autocomplete="off"></label>
<button>Sign in</button></form></body></html>
`

func (s *Set) env(v netip.Addr, asked string) string {
	return fmt.Sprintf(`APP_ENV=production
APP_KEY=base64:%s
APP_DEBUG=false
DB_HOST=127.0.0.1
DB_DATABASE=app
DB_USERNAME=app
DB_PASSWORD=%s
API_KEY=%s
ADMIN_PATH=%s
ADMIN_USERNAME=administrator
ADMIN_PASSWORD=%s
`, base64.StdEncoding.EncodeToString(s.minter.Filler(asked, v, 32)), s.minter.Token("db_password", v), s.minter.Token("api_key", v), s.panelPath, s.minter.Token("admin_password", v))
}

func (s *Set) gitConfig(v netip.Addr, asked string) string {
	return fmt.Sprintf(`[core]
	repositoryformatversion = 0
	filemode = true
	bare = false
[remote "origin"]
	url = https://deploy:%s@git.internal/web/app.git
	fetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
	remote = origin
	merge = refs/heads/main
[deploy]
	revision = %x
`, s.minter.Token("api_key", v), s.minter.Filler(asked, v, 20))
}

func (s *Set) sql(v netip.Addr, _ string) string {
	return fmt.Sprintf(`-- MySQL dump
-- Host: 127.0.0.1    Database: app
CREATE TABLE service_settings (name varchar(64) NOT NULL, value varchar(255) NOT NULL);
INSERT INTO service_settings VALUES ('admin_path','%s'),('admin_user','administrator'),('admin_password','%s'),('api_key','%s');
`, s.panelPath, s.minter.Token("admin_password", v), s.minter.Token("api_key", v))
}

func (s *Set) wpConfig(v netip.Addr, _ string) string {
	return fmt.Sprintf(`<?php
define( 'DB_NAME', 'app' );
define( 'DB_USER', 'app' );
define( 'DB_PASSWORD', '%s' );
define( 'DB_HOST', 'localhost' );
`, s.minter.Token("db_password", v))
}
