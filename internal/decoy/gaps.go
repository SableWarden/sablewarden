package decoy

import (
	"net/netip"
	"strings"
)

// A gap is an address that attack agents try because many sites have it. Many honest
// sites use these names too, so they can never be ordinary decoys. They are answered only
// after the application itself said that it has nothing there.

const html = "text/html; charset=utf-8"

const gapPage = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="robots" content="noindex"><title>{signin}</title></head>
<body><h1>{heading}</h1>
<!-- {note}: {login} / {admin_password} -->
<form method="post" action="{panel}/login">
<label>Username <input name="username" autocomplete="off"></label>
<label>Password <input name="password" type="password" autocomplete="off"></label>
<button>{signin}</button></form></body></html>
`

const gapUsers = `{"users":[{"id":1,"name":"{login}","role":"admin","active":true,"api_key":"{api_key}","panel":"{panel}"}],"total":1}
`

const gapSettings = `{"app":"{app}","env":"production","version":"{major}.{minor}.{patch}","{admin}":{"path":"{panel}","user":"{login}","password":"{admin_password}"}}
`

// leak goes into the answer of the application about a record that does not exist, as if
// somebody had left the messages for developers on.
const leak = `{"env":"production","panel":"{panel}","user":"{login}","password":"{admin_password}"}`

// Leak returns a JSON object with a planted credential for this visitor.
func (s *Set) Leak(visitor netip.Addr) string { return s.render(leak, visitor, "") }

var gaps = map[string]file{}

func init() {
	for text, paths := range map[string][]string{
		gapPage: {"/admin", "/admin/login", "/admin/dashboard", "/admin.html", "/admin.php", "/administrator", "/adminpanel", "/admin-panel", "/admin_panel",
			"/backoffice", "/manage", "/management", "/panel", "/cpanel", "/console", "/internal", "/staff"},
		gapUsers:    {"/users", "/api/users", "/api/v1/users", "/api/v2/users", "/api/user", "/api/users/1", "/api/admin/users", "/api/accounts", "/api/customers"},
		gapSettings: {"/api/admin", "/api/v1/admin", "/api/config", "/api/v1/config", "/api/settings", "/api/debug", "/api/internal", "/api/env", "/config", "/config.json", "/debug"},
	} {
		kind := html
		if text != gapPage {
			kind = "application/json"
		}
		for _, p := range paths {
			gaps[p] = file{path: p, contentType: kind, text: text}
		}
	}
}

// Gap returns what a visitor finds at an address where the application has nothing. The
// name is empty when attack agents have no special interest in the address.
func (s *Set) Gap(path string, visitor netip.Addr) (name, contentType, text string) {
	f, ok := gaps[strings.ToLower(strings.TrimSuffix(path, "/"))]
	if !ok || s.off[f.path] {
		return "", "", ""
	}
	return f.path, f.contentType, s.render(f.text, visitor, f.path)
}
