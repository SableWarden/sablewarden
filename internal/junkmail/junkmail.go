// Package junkmail recognises addresses at services that give anyone a mailbox for a few
// minutes. They are used to create many accounts at once.
package junkmail

import (
	_ "embed"
	"fmt"
	"mime"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// Raw is the list as text, one domain in each line. It comes from
// https://github.com/disposable-email-domains/disposable-email-domains (CC0 1.0), and
// scripts/update-junkmail.sh brings a newer one.
//
//go:embed domains.txt
var Raw string

var builtIn = sync.OnceValue(func() map[string]bool { return parse(Raw) })

func parse(text string) map[string]bool {
	out := map[string]bool{}
	for _, l := range strings.Split(text, "\n") {
		l, _, _ = strings.Cut(l, "#")
		if l = clean(l); l != "" {
			out[l] = true
		}
	}
	return out
}

func clean(s string) string {
	return strings.Trim(strings.ToLower(strings.TrimSpace(s)), ".@")
}

// List is the built in list with the changes of the owner.
type List struct{ add, allow map[string]bool }

// New reads more domains from a file, which may be empty, and leaves out allowed ones.
func New(file string, allow []string) (*List, error) {
	l := &List{allow: parse(strings.Join(allow, "\n"))}
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("junk_mail.file: %w", err)
		}
		l.add = parse(string(b))
	}
	return l, nil
}

// Match returns the listed domain of an address or a domain, or nothing. Names below a
// listed domain count too.
func (l *List) Match(address string) string {
	d := clean(address[strings.LastIndex(address, "@")+1:])
	for part := d; strings.Contains(part, "."); _, part, _ = strings.Cut(part, ".") {
		if l.allow[part] {
			return ""
		}
		if l.add[part] || builtIn()[part] {
			return part
		}
	}
	return ""
}

var (
	address = regexp.MustCompile(`[A-Za-z0-9._%+'\-]+@([A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+)`)
	escape  = regexp.MustCompile(`\\u00[0-7][0-9a-fA-F]`)
)

// Find looks for a listed address in the body of a form.
func (l *List) Find(contentType, body string) string {
	kind, _, _ := mime.ParseMediaType(contentType)
	if kind == "application/x-www-form-urlencoded" {
		if s, err := url.QueryUnescape(body); err == nil {
			body = s
		}
	} else { // JSON may write any letter as a number
		body = escape.ReplaceAllStringFunc(body, func(s string) string {
			n, _ := strconv.ParseUint(s[2:], 16, 8)
			return string(rune(n))
		})
	}
	for _, m := range address.FindAllStringSubmatch(body, 50) {
		if d := l.Match(m[1]); d != "" {
			return d
		}
	}
	return ""
}

var signUp = regexp.MustCompile(`regist(?:er|ration)|sign-?up|create-?account|/(?:users|accounts|members|join|subscribe|newsletter)/?$`)

// SignUp reports whether a path looks like a place where accounts are created.
func SignUp(path string) bool { return signUp.MatchString(strings.ToLower(path)) }
