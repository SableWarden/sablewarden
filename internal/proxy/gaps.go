package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"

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
		if form := h.engine.Guessing(q); form != "" && r.Request.Method == http.MethodGet && h.leak(r, q) {
			h.engine.Gap(q, form)
		}
		return
	}
	h.engine.Gap(q, name)
	r.Body.Close()
	r.StatusCode, r.Status = http.StatusOK, "200 OK"
	r.Body = io.NopCloser(bytes.NewReader([]byte(text)))
	r.ContentLength, r.TransferEncoding = int64(len(text)), nil
	for _, k := range ofTheOldPage {
		r.Header.Del(k)
	}
	r.Header.Set("Content-Length", strconv.Itoa(len(text)))
	r.Header.Set("Content-Type", kind)
	r.Header.Set("Cache-Control", "no-store") // a cache must not show it to people
	r.Header.Set("X-Robots-Tag", "noindex")
}

var ofTheOldPage = []string{"Etag", "Last-Modified", "Content-Md5", "Digest", "Accept-Ranges", "Content-Encoding", "Content-Language", "Transfer-Encoding", "Expires", "Age"}

const maxLeak = 64 << 10

// leak adds a planted credential to the words of the application about a missing record.
// An agent that reads records by number looks honest, so until it runs into a decoy there is
// nothing to prove. The status stays 404 and the text of the application stays too: an
// honest program that asked for a deleted record must never take an invented one for real.
func (h *Handler) leak(r *http.Response, q detect.Request) bool {
	kind := r.Header.Get("Content-Type")
	if r.Header.Get("Content-Encoding") != "" || !strings.Contains(kind, "json") && !strings.HasPrefix(kind, "text/html") {
		return false
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxLeak+1))
	if err != nil || len(body) > maxLeak {
		rest := io.Reader(r.Body)
		if err != nil {
			rest = broken{err}
		}
		r.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(body), rest), r.Body}
		return false
	}
	r.Body.Close()
	text, ok := withLeak(string(body), h.decoys.Leak(detect.Key(q.Client)), strings.Contains(kind, "json"))
	r.Body = io.NopCloser(strings.NewReader(text))
	if !ok {
		return false
	}
	r.ContentLength, r.TransferEncoding = int64(len(text)), nil
	for _, k := range []string{"Etag", "Last-Modified", "Content-Md5", "Digest", "Transfer-Encoding", "Expires", "Age"} {
		r.Header.Del(k)
	}
	r.Header.Set("Content-Length", strconv.Itoa(len(text)))
	r.Header.Set("Cache-Control", "no-store")
	return true
}

// withLeak puts the object into a JSON object or into a comment at the end of a page. It
// leaves alone what it does not understand.
func withLeak(body, object string, isJSON bool) (string, bool) {
	if !isJSON {
		return body + "\n<!-- debug: " + object + " -->\n", true
	}
	end := strings.TrimRight(body, " \t\r\n")
	start := strings.TrimLeft(end, " \t\r\n")
	if !strings.HasPrefix(start, "{") || strings.Contains(body, `"debug"`) || !json.Valid([]byte(body)) {
		return body, false
	}
	comma := ","
	if strings.TrimSpace(start[1:len(start)-1]) == "" {
		comma = ""
	}
	return end[:len(end)-1] + comma + `"debug":` + object + "}" + body[len(end):], true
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
