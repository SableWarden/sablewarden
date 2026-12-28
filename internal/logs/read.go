// Package logs looks for attacks in the access logs that a web server already has, so that
// an owner under attack needs to install nothing in front of the site.
package logs

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// line is one request.
type line struct {
	at               time.Time
	client           netip.Addr
	method, uri      string
	status, size     int
	referer, program string
}

// The combined format of nginx and Apache. The host in front and everything after the
// program are optional.
var combined = regexp.MustCompile(`^(?:\S+ )?([0-9a-fA-F:.]+) \S+ .*?\[(\d\d/\w{3}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4})\] "((?:[^"\\]|\\.)*)" (\d{3}) (\d+|-)(?: "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)")?`)

func parse(b []byte) (l line, ok bool) {
	if b = bytes.TrimSpace(b); len(b) > 0 && b[0] == '{' {
		return parseCaddy(b)
	}
	m := combined.FindSubmatch(b)
	if m == nil {
		return l, false
	}
	var err error
	if l.client, err = netip.ParseAddr(string(m[1])); err != nil {
		return l, false
	}
	if l.at, err = time.Parse("02/Jan/2006:15:04:05 -0700", string(m[2])); err != nil {
		return l, false
	}
	request := unescape(string(m[3]))
	l.method, l.uri, _ = strings.Cut(request, " ")
	if i := strings.LastIndex(l.uri, " HTTP/"); i >= 0 {
		l.uri = l.uri[:i]
	}
	l.status, _ = strconv.Atoi(string(m[4]))
	l.size, _ = strconv.Atoi(string(m[5]))
	l.referer, l.program = dash(unescape(string(m[6]))), dash(unescape(string(m[7])))
	return l, true
}

func dash(s string) string {
	if s == "-" {
		return ""
	}
	return s
}

var escaped = regexp.MustCompile(`\\x[0-9a-fA-F]{2}|\\["\\]`)

// unescape undoes what the server did to quotes and unprintable bytes.
func unescape(s string) string {
	return escaped.ReplaceAllStringFunc(s, func(x string) string {
		if len(x) == 2 {
			return x[1:]
		}
		n, _ := strconv.ParseUint(x[2:], 16, 8)
		return string([]byte{byte(n)})
	})
}

func parseCaddy(b []byte) (l line, ok bool) {
	var c struct {
		TS      any `json:"ts"`
		Request struct {
			Client  string              `json:"client_ip"`
			Remote  string              `json:"remote_ip"`
			Method  string              `json:"method"`
			URI     string              `json:"uri"`
			Headers map[string][]string `json:"headers"`
		} `json:"request"`
		Status int `json:"status"`
		Size   int `json:"size"`
	}
	if json.Unmarshal(b, &c) != nil || c.Status == 0 || c.Request.URI == "" {
		return l, false
	}
	switch t := c.TS.(type) {
	case float64:
		l.at = time.UnixMilli(int64(t * 1000)).UTC()
	case string:
		var err error
		if l.at, err = time.Parse(time.RFC3339, t); err != nil {
			return l, false
		}
	default:
		return l, false
	}
	who := c.Request.Client
	if who == "" {
		who = c.Request.Remote
	}
	var err error
	if l.client, err = netip.ParseAddr(who); err != nil {
		return l, false
	}
	first := func(k string) string {
		if v := c.Request.Headers[k]; len(v) > 0 {
			return v[0]
		}
		return ""
	}
	l.method, l.uri, l.status, l.size = c.Request.Method, c.Request.URI, c.Status, c.Size
	l.referer, l.program = first("Referer"), first("User-Agent")
	return l, true
}

const maxLine = 64 << 10

// source reads one log, also a compressed one.
type source struct {
	r       *bufio.Reader
	next    line
	lines   int
	unknown int
	err     error
}

func open(r io.Reader) (*source, error) {
	b := bufio.NewReaderSize(r, maxLine)
	if head, _ := b.Peek(2); bytes.Equal(head, []byte{0x1f, 0x8b}) {
		z, err := gzip.NewReader(b)
		if err != nil {
			return nil, err
		}
		b = bufio.NewReaderSize(z, maxLine)
	}
	return &source{r: b}, nil
}

// advance finds the next line that can be read. It reports false at the end.
func (s *source) advance() bool {
	for {
		b, err := s.r.ReadSlice('\n')
		long := err == bufio.ErrBufferFull
		for err == bufio.ErrBufferFull { // the rest of a line without end is of no use
			_, err = s.r.ReadSlice('\n')
		}
		if len(b) > 0 {
			s.lines++
			var ok bool
			if s.next, ok = parse(b); ok && !long {
				return true
			}
			s.unknown++
		}
		if err != nil {
			if err != io.EOF {
				s.err = err
			}
			return false
		}
	}
}
