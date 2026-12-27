package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestStop(t *testing.T) {
	for _, c := range []struct{ accept, lang, kind, want string }{
		{"text/html,*/*", "pl-PL,pl;q=0.9,en;q=0.8", "text/html", "Dostęp jest wstrzymany</h1>"},
		{"text/html", "de, pl", "text/html", "Access is paused</h1>"},
		{"application/json", "", "text/plain", "Access is paused\n"},
		{"", `pl"><script>`, "text/plain", "Dostęp"},
	} {
		w, r := httptest.NewRecorder(), httptest.NewRequest("GET", "/?q=<script>", nil)
		r.Header = http.Header{"Accept": {c.accept}, "Accept-Language": {c.lang}}
		stop(w, r, 403, pausedText)
		body := w.Body.String()
		if w.Code != 403 || !strings.HasPrefix(w.Header().Get("Content-Type"), c.kind) || !strings.Contains(body, c.want) || strings.Contains(body, "<script") || w.Header().Get("Cache-Control") != "no-store" {
			t.Error(c, w.Code, w.Header(), body)
		}
	}
}
