package proxy

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
)

const maxRobots = 500 << 10 // what search engines read at most

// trail adds the decoy panel to robots.txt. Attack agents read that file to find hidden
// places, while honest crawlers obey it and people never see it. So whoever goes there
// was looking for something that the owner asked to leave alone.
func (h *Handler) trail(r *http.Response) error {
	q := r.Request
	if !h.cfg.Trail || q.URL.Path != "/robots.txt" || q.Method != http.MethodGet || q.Header.Get("Range") != "" {
		return nil
	}
	line := fmt.Sprintf("User-agent: *\nDisallow: %s/\n", h.cfg.PanelPath)
	var body []byte
	switch {
	case r.StatusCode == http.StatusNotFound:
		r.StatusCode, r.Status = http.StatusOK, "200 OK"
		r.Header.Del("Content-Encoding")
		body = []byte(line)
	case r.StatusCode == http.StatusOK && r.Header.Get("Content-Encoding") == "" && strings.HasPrefix(r.Header.Get("Content-Type"), "text/plain"):
		b, err := io.ReadAll(io.LimitReader(r.Body, maxRobots+1))
		if err != nil {
			return err
		}
		if len(b) > maxRobots { // pass it on unchanged
			r.Body = struct {
				io.Reader
				io.Closer
			}{io.MultiReader(bytes.NewReader(b), r.Body), r.Body}
			return nil
		}
		body = append(bytes.TrimRight(b, "\r\n"), "\n\n"+line...)
	default:
		return nil
	}
	r.Body.Close()
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	r.Header.Set("Content-Length", strconv.Itoa(len(body)))
	r.Header.Set("Content-Type", "text/plain; charset=utf-8")
	for _, k := range []string{"Etag", "Last-Modified", "Content-Md5", "Digest", "Accept-Ranges"} {
		r.Header.Del(k)
	}
	return nil
}
