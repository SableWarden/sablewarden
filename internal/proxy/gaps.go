package proxy

import (
	"bytes"
	"io"
	"net/http"
	"regexp"
	"strconv"

	"github.com/SableWarden/sablewarden/internal/detect"
)

// Search engines, monitoring and preview services say what they are. They get the real answer.
var saysRobot = regexp.MustCompile(`(?i)bot\b|bot/|crawl|spider|slurp|monitor|uptime|pingdom|statuscake|site24x7|facebookexternalhit|preview`)

// fillGap puts a decoy where the application has nothing. Agents try names such as /admin
// on every site, and an ordinary "not found" tells them to go on. The decoy gives them a
// planted credential, and only using that proves an attack.
//
// People keep the page of the application, and so do programs that sign in or say that
// they are a robot. A request that the application answers is never touched.
func (h *Handler) fillGap(r *http.Response, q detect.Request) {
	if !h.cfg.Gaps || r.StatusCode != http.StatusNotFound || !fillable(r.Request, q) {
		return
	}
	name, kind, text := h.decoys.Gap(q.Path, detect.Key(q.Client))
	if name == "" {
		return
	}
	h.engine.Gap(q, name)
	r.Body.Close()
	r.StatusCode, r.Status = http.StatusOK, "200 OK"
	r.Body = io.NopCloser(bytes.NewReader([]byte(text)))
	r.ContentLength, r.TransferEncoding = int64(len(text)), nil
	for _, k := range []string{"Etag", "Last-Modified", "Content-Md5", "Digest", "Accept-Ranges", "Content-Encoding", "Content-Language", "Transfer-Encoding", "Expires", "Age"} {
		r.Header.Del(k)
	}
	r.Header.Set("Content-Length", strconv.Itoa(len(text)))
	r.Header.Set("Content-Type", kind)
	r.Header.Set("Cache-Control", "no-store") // a cache must not show it to people
	r.Header.Set("X-Robots-Tag", "noindex")
}

// fillable reports whether a decoy may answer this request when the application has nothing.
func fillable(r *http.Request, q detect.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead || !q.Program && !q.FalseBrowser || q.Referred || saysRobot.MatchString(q.UserAgent) {
		return false
	}
	for k := range secretHeaders {
		if r.Header.Get(k) != "" {
			return false
		}
	}
	return true
}
