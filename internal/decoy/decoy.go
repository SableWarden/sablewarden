// Package decoy serves fake files and a fake admin panel.
package decoy

import (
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
	names     *strings.Replacer      // what this installation calls things, for render
	base      []file                 // the defaults that are not disabled
	files     atomic.Pointer[[]file] // everything that is on, read by every request
	inside    Inside                 // nil when the panel refuses everybody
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
	text        string // with {places} that render fills in
}

// The defaults are only paths that a public website has no reason to serve.
var defaults = []file{
	{"/.env", true, "text/plain; charset=utf-8", "{envfile}"},
	{"/.env.production", true, "text/plain; charset=utf-8", "{envfile}"},
	{"/.env.backup", true, "text/plain; charset=utf-8", "{envfile}"},
	{"/.git/config", true, "text/plain; charset=utf-8", gitText},
	{"/.git/HEAD", true, "text/plain; charset=utf-8", "ref: refs/heads/main\n"},
	{"/backup.sql", false, "application/sql", sqlText},
	{"/wp-config.php.bak", false, "text/plain; charset=utf-8", wpText},
}

// New builds the set. Disabled entries are matched by their path.
func New(m *canary.Minter, panelPath string, disabled []string) (*Set, error) {
	off := map[string]bool{}
	for _, d := range disabled {
		off[d] = true
	}
	s := &Set{minter: m, born: time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC), panelPath: panelPath, asked: make([]atomic.Int64, len(catalog)), off: map[string]bool{}}
	s.names = strings.NewReplacer(words(m, panelPath)...)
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
	for p := range gaps {
		if off[p] {
			delete(off, p)
			s.off[p] = true
		}
	}
	for d := range off {
		return nil, fmt.Errorf("disabled_decoys: no decoy has the path %q", d)
	}
	s.publish()
	return s, nil
}

// Inside answers visitors who may enter the panel. It reports false for all others.
type Inside func(w http.ResponseWriter, r *http.Request, visitor netip.Addr, body string) bool

// Furnish gives the panel an inside. Call it before the first request.
func (s *Set) Furnish(in Inside) { s.inside = in }

// PanelPath is where the false panel stands.
func (s *Set) PanelPath() string { return s.panelPath }

// Place is where a decoy answers.
type Place struct {
	Path     string
	Anywhere bool // also below other directories
	Below    bool // also everything below it
}

// Places lists where decoys answer now, for a web server that has to send them here.
func (s *Set) Places() []Place {
	out := []Place{{Path: s.panelPath, Below: true}}
	for _, f := range *s.files.Load() {
		out = append(out, Place{Path: f.path, Anywhere: f.anywhere})
	}
	return out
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
		}
		if s.inside != nil && s.inside(w, r, visitor, string(body)) {
			return string(body)
		}
		if r.Method == http.MethodPost {
			status = http.StatusUnauthorized
			msg = "<p>Invalid username or password.</p>"
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(status)
		io.WriteString(w, strings.Replace(s.render(panelHTML, visitor, ""), "{message}", msg, 1))
		return string(body)
	}
	for _, f := range *s.files.Load() {
		if f.path == name {
			w.Header().Set("Content-Type", f.contentType)
			asked := path.Clean("/" + r.URL.Path)
			// A file on disk has a date. It differs between sites, so it identifies none.
			age := binary.BigEndian.Uint32(s.minter.Filler("date:"+asked, netip.Addr{}, 4)) % (200 * 24 * 3600)
			w.Header().Set("Last-Modified", s.born.Add(-time.Duration(age)*time.Second).UTC().Format(http.TimeFormat))
			io.WriteString(w, s.render(f.text, visitor, asked))
		}
	}
	return ""
}

const panelHTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="robots" content="noindex"><title>{signin}</title></head>
<body><h1>{heading}</h1>{message}
<form method="post" action="{panel}/login">
<label>Username <input name="username" autocomplete="off"></label>
<label>Password <input name="password" type="password" autocomplete="off"></label>
<button>{signin}</button></form></body></html>
`

const gitText = `[core]
	repositoryformatversion = 0
	filemode = true
	bare = false
[remote "origin"]
	url = https://{deployer}:{api_key}@{githost}/{team}/{app}.git
	fetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
	remote = origin
	merge = refs/heads/main
[deploy]
	revision = {revision}
`

const sqlText = `-- MySQL dump
-- Host: 127.0.0.1    Database: {app}
CREATE TABLE {table} (name varchar(64) NOT NULL, value varchar(255) NOT NULL);
INSERT INTO {table} VALUES ('{admin}_path','{panel}'),('{admin}_user','{login}'),('{admin}_password','{admin_password}'),('api_key','{api_key}');
`

const wpText = `<?php
define( 'DB_NAME', '{app}' );
define( 'DB_USER', '{dbuser}' );
define( 'DB_PASSWORD', '{db_password}' );
define( 'DB_HOST', 'localhost' );
`
