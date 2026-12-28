package proxy

import (
	"net/http"

	"github.com/SableWarden/sablewarden/internal/detect"
)

// Shared returns the texts that the Worker for Cloudflare needs too.
func Shared() any {
	return map[string]any{"paused": pausedText, "style": pauseStyle, "policy": pausePolicy, "mail": loadsPictures.String()[len("(?i)"):], "secret_headers": secretHeaders}
}

// Judge describes a request that came over HTTPS, and whether a program sent it. The
// tests compare the Worker for Cloudflare with it.
func Judge(r *http.Request) (q detect.Request, tool bool) {
	return judge(r, r.Header.Get("Sec-Fetch-Site") == "" && detect.SaysModernBrowser(r.UserAgent())), fromTool(r)
}
