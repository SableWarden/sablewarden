package proxy

import (
	"net/http"

	"github.com/SableWarden/sablewarden/internal/detect"
)

// Shared returns the texts that the Worker for Cloudflare needs too.
func Shared() any {
	return map[string]any{"paused": pausedText, "style": pauseStyle, "policy": pausePolicy, "mail": loadsPictures.String()[len("(?i)"):], "secret_headers": secretHeaders, "robots": saysRobot.String()[len("(?i)"):]}
}

// Judge describes a request that came over HTTPS, whether a program sent it and whether
// a decoy may answer it where the application has nothing. The
// tests compare the Worker for Cloudflare with it.
func Judge(r *http.Request) (q detect.Request, tool, gap bool) {
	q = judge(r, r.Header.Get("Sec-Fetch-Site") == "" && detect.SaysModernBrowser(r.UserAgent()))
	return q, fromTool(r), fillable(r, q)
}
