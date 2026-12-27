package proxy

import (
	"crypto/rand"
	"net/http"
	"regexp"
	"strings"
	"sync"
)

// ARTEX compares the headers of a file that it guessed with those of the pages that the
// site links to, and ignores files that look foreign. So decoys carry the headers of the
// protected application.
//
// The list leaves out cookies and everything else that can belong to one visitor.
var lookHeaders = []string{
	"Server", "X-Powered-By", "Via", "Content-Security-Policy", "Strict-Transport-Security", "X-Frame-Options",
	"X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy", "X-Xss-Protection", "X-Request-Id", "X-Correlation-Id", "X-Trace-Id",
}

const lookBack = 8

// look remembers the headers of the latest pages of the application.
type look struct {
	mu    sync.Mutex
	pages [lookBack][]string // one value for each of lookHeaders, "" when missing
	next  int
}

func (l *look) learn(r *http.Response) {
	if r.StatusCode < 200 || r.StatusCode > 299 || !strings.HasPrefix(r.Header.Get("Content-Type"), "text/html") {
		return
	}
	page := make([]string, len(lookHeaders))
	for i, k := range lookHeaders {
		if v := r.Header.Get(k); len(v) <= 4096 {
			page[i] = v
		}
	}
	l.mu.Lock()
	l.pages[l.next%lookBack] = page
	l.next++
	l.mu.Unlock()
}

var (
	nonce    = regexp.MustCompile(`'nonce-[^']+'`)
	uniqueID = map[string]bool{"X-Request-Id": true, "X-Correlation-Id": true, "X-Trace-Id": true}
)

// wear gives an answer the headers that at least half of the latest pages carry.
func (l *look) wear(h http.Header) {
	l.mu.Lock()
	defer l.mu.Unlock()
	known := min(l.next, lookBack)
	for i, k := range lookHeaders {
		n, value := 0, ""
		for back := known; back > 0; back-- { // ends with the newest page
			if v := l.pages[(l.next-back)%lookBack][i]; v != "" {
				n, value = n+1, v
			}
		}
		if n == 0 || n*2 < known {
			continue
		}
		if uniqueID[k] {
			value = reshape(value)
		}
		h.Set(k, nonce.ReplaceAllStringFunc(value, func(s string) string { return "'nonce-" + reshape(s[len("'nonce-"):len(s)-1]) + "'" }))
	}
}

// reshape returns a random text that looks like s, so no value is sent twice.
func reshape(s string) string {
	b := []byte(s)
	noise := make([]byte, len(b))
	rand.Read(noise)
	for i, c := range b {
		switch {
		case c >= '0' && c <= '9':
			b[i] = '0' + noise[i]%10
		case c >= 'a' && c <= 'f':
			b[i] = 'a' + noise[i]%6
		case c >= 'g' && c <= 'z':
			b[i] = 'g' + noise[i]%20
		case c >= 'A' && c <= 'F':
			b[i] = 'A' + noise[i]%6
		case c >= 'G' && c <= 'Z':
			b[i] = 'G' + noise[i]%20
		}
	}
	return string(b)
}
