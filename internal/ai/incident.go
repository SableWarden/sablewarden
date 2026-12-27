package ai

import (
	"encoding/json"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/SableWarden/sablewarden/internal/detect"
)

type incident struct {
	Visitor          string   `json:"visitor"`
	Risk             string   `json:"risk"`
	Score            int      `json:"score"`
	Signals          []string `json:"signals"`
	BlockedNow       bool     `json:"blocked_now"`
	AutomaticBlocks  bool     `json:"automatic_blocks_on"`
	Findings         []item   `json:"findings"`
	FindingsOfLinked []item   `json:"findings_of_linked_visitors,omitempty"`
}

type item struct {
	Time      string `json:"time"`
	Visitor   string `json:"visitor"`
	Signal    string `json:"signal"`
	Detail    string `json:"detail"`
	LinkedTo  string `json:"linked_to,omitempty"`
	Method    string `json:"method,omitempty"`
	Path      string `json:"path,omitempty"`
	UserAgent string `json:"user_agent,omitempty"`
	Action    string `json:"action,omitempty"`
}

// Describe writes the incident as the text that is shown to the owner and then sent.
// Unless share is set, addresses become labels. Emails and long tokens in paths are
// always removed. The second result turns labels in an answer back into addresses.
func Describe(own, linked []detect.Event, blocked, auto, share bool) (string, *strings.Replacer) {
	last := own[len(own)-1]
	r := &redactor{share: share, labels: map[string]string{}}
	out := incident{Visitor: r.label(last.Client), Risk: last.Level, Score: last.Score, Signals: last.Signals, BlockedNow: blocked, AutomaticBlocks: auto}
	out.Findings, out.FindingsOfLinked = r.items(own), r.items(linked)
	b, _ := json.MarshalIndent(out, "", "  ")
	return string(b), r.back()
}

func (r *redactor) items(es []detect.Event) (items []item) {
	for _, e := range es {
		i := item{Time: e.Time.UTC().Format(time.RFC3339), Visitor: r.label(e.Client), Signal: e.Signal,
			Method: e.Method, Action: e.Action}
		if e.LinkedTo != "" {
			i.LinkedTo = r.label(e.LinkedTo)
		}
		i.Detail, i.Path, i.UserAgent = r.text(e.Detail), r.path(e.Path), r.text(e.UserAgent)
		items = append(items, i)
	}
	return items
}

// back turns labels into addresses. Longer labels go first, because visitor_27 is also
// the start of visitor_270.
func (r *redactor) back() *strings.Replacer {
	clients := slices.Collect(maps.Keys(r.labels))
	slices.SortFunc(clients, func(a, b string) int { return len(r.labels[b]) - len(r.labels[a]) })
	var pairs []string
	for _, c := range clients {
		if r.labels[c] != other {
			pairs = append(pairs, r.labels[c], c)
		}
	}
	return strings.NewReplacer(pairs...)
}

const (
	other     = "visitor_other"
	maxLabels = 400
)

type redactor struct {
	share  bool
	labels map[string]string
}

func (r *redactor) label(client string) string {
	if r.share {
		return client
	}
	if l, ok := r.labels[client]; ok {
		return l
	}
	l, n := other, len(r.labels)
	switch {
	case strings.Contains(client, "/"):
		l = "network_" + strconv.Itoa(n+1)
	case n < 26:
		l = "visitor_" + string(rune('A'+n))
	case n < maxLabels:
		l = "visitor_" + strconv.Itoa(n+1)
	}
	r.labels[client] = l
	return l
}

var (
	// Version numbers such as Chrome/140.0.0.0 look like addresses, so a slash before
	// the number is excluded here and handled in path.
	ipv4   = regexp.MustCompile(`(^|[^\w./])(\d{1,3}(?:\.\d{1,3}){3})\b`)
	pathV4 = regexp.MustCompile(`(^|[^\w.])(\d{1,3}(?:\.\d{1,3}){3})\b`)
	ipv6   = regexp.MustCompile(`(^|[^\w:.])([0-9a-fA-F]{0,4}:[0-9a-fA-F:.]*:[0-9a-fA-F:.]*)`)
	email  = regexp.MustCompile(`[^\s/=&?;,()<>]+(?:@|%40)[^\s/=&?;,()<>]+`)
	token  = regexp.MustCompile(`[A-Za-z0-9_\-.~+%]{20,}`)
)

func (r *redactor) text(s string) string {
	return r.addresses(email.ReplaceAllString(s, "[email]"), ipv4)
}

func (r *redactor) path(s string) string {
	s = r.addresses(email.ReplaceAllString(s, "[email]"), pathV4)
	return token.ReplaceAllStringFunc(s, func(t string) string {
		if strings.ContainsAny(t, "0123456789") { // readable words stay
			return "[token]"
		}
		return t
	})
}

func (r *redactor) addresses(s string, v4 *regexp.Regexp) string {
	if r.share {
		return s
	}
	for _, re := range []*regexp.Regexp{v4, ipv6} {
		s = re.ReplaceAllStringFunc(s, func(m string) string {
			g := re.FindStringSubmatch(m)
			a, err := netip.ParseAddr(strings.TrimRight(g[2], ".:"))
			if err != nil {
				if a, err = netip.ParseAddr(g[2]); err != nil {
					return m
				}
			}
			if l, ok := r.labels[detect.Key(a).String()]; ok {
				return g[1] + l
			}
			return g[1] + "[address]"
		})
	}
	return s
}
