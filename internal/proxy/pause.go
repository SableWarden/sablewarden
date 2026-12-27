package proxy

import (
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net/http"
	"strings"
)

// Texts for a visitor who is stopped, in English and Polish: heading, explanation, advice.
var (
	pausedText = [2][3]string{
		{"Access is paused", "Requests from your address looked like an attack, so this site is not answering it for a short time.", "Is this a mistake? It ends by itself. If it does not, contact the owner of this site."},
		{"Dostęp jest wstrzymany", "Żądania z Twojego adresu wyglądały jak atak, więc ta strona przez krótki czas na nie nie odpowiada.", "To pomyłka? Blokada minie sama. Jeśli nie minie, skontaktuj się z właścicielem tej strony."},
	}
	tooFastText = [2][3]string{
		{"Too many requests", "Your address asked this site for too much at once.", "Wait a minute and try again."},
		{"Za dużo żądań", "Z Twojego adresu przyszło za dużo żądań naraz.", "Odczekaj minutę i spróbuj ponownie."},
	}
)

const pauseStyle = `body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0a0a0a;color:#f4f4f2;font:18px/1.6 system-ui,sans-serif}main{max-width:32em;padding:32px}h1{margin:0 0 16px;font-size:32px;line-height:1.2}p{margin:0 0 12px}p+p{color:#a5a5a0}`

var pausePolicy = func() string {
	sum := sha256.Sum256([]byte(pauseStyle))
	return "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}()

// stop answers a visitor who is not let through. Browsers get a page and programs get
// plain text. Nothing that the visitor sent is repeated in the answer.
func stop(w http.ResponseWriter, r *http.Request, status int, texts [2][3]string) {
	lang, text := "en", texts[0]
	if first, _, _ := strings.Cut(r.Header.Get("Accept-Language"), ","); strings.HasPrefix(strings.ToLower(strings.TrimSpace(first)), "pl") {
		lang, text = "pl", texts[1]
	}
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Connection", "close") // or the server would wait for the rest of the body
	h.Set("Content-Language", lang)
	if !strings.Contains(r.Header.Get("Accept"), "text/html") {
		http.Error(w, strings.Join(text[:], "\n"), status)
		return
	}
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", pausePolicy)
	w.WriteHeader(status)
	io.WriteString(w, `<!doctype html><html lang="`+lang+`"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>`+text[0]+`</title><style>`+pauseStyle+`</style></head><body><main><h1>`+text[0]+`</h1><p>`+text[1]+`</p><p>`+text[2]+`</p></main></body></html>`)
}
