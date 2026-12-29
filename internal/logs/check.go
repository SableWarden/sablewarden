package logs

import (
	"cmp"
	"io"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/SableWarden/sablewarden/internal/cloudflare"
	"github.com/SableWarden/sablewarden/internal/detect"
)

// Visitor is an address that attacked or searched for secrets.
type Visitor struct {
	Client      netip.Addr
	Level       string // the highest one of the engine, or an empty string
	Score       int
	Signals     []string
	Tool        string
	Program     string // the last user agent
	Requests    int
	First, Last time.Time
	Secrets     int // different secret files that it asked for
	Robot       string
}

// Opened is a secret file that the site gave away.
type Opened struct {
	Path   string
	Size   int
	Client netip.Addr // the first one who got it
	At     time.Time
	Times  int
}

// SignIn is a visitor who guessed passwords and once got another answer than usual.
type SignIn struct {
	Client        netip.Addr
	Path          string
	Tries         int
	Usual, Status int
	At            time.Time
}

// Found is a visitor whose address is on the list.
type Found struct {
	Listed
	Client      netip.Addr
	Requests    int
	First, Last time.Time
	Attacked    bool // the logs also show it as an attacker
}

// Result is everything that the logs show.
type Result struct {
	Lines, Unknown int
	First, Last    time.Time
	Visitors       []Visitor // the worst first
	Opened         []Opened
	Same           int // answers to secret paths that look like one page for everything
	SignIns        []SignIn
	Found          []Found // visitors on the list, the busiest first
	Proxied        bool    // most addresses belong to Cloudflare, so visitors are hidden
	Local          bool    // most addresses are private, so a proxy hides the visitors
}

// secret are paths that no ordinary visitor opens. A site that answers them with their
// content has given away passwords, code or data.
var secret = regexp.MustCompile(`(?i)(?:^|/)(?:\.env(?:\.[\w.-]+)?|\.git/(?:config|head|index|logs/.*)|\.svn/(?:entries|wc\.db)|\.aws/(?:credentials|config)|\.ssh/.+|id_(?:rsa|ed25519|ecdsa)|\.htpasswd|\.npmrc|\.pypirc|\.netrc|\.dockercfg|\.docker/config\.json|\.kube/config|\.bash_history|wp-config\.php(?:[.~_-].*|bak|old)|wp-config\.(?:bak|old|txt|save)|(?:docker-)?compose(?:\.[\w-]+)?\.ya?ml|terraform\.tfstate(?:\.backup)?|heapdump|credentials(?:\.\w+)?|secrets?\.(?:json|ya?ml|txt|env)|phpinfo\.php|configuration\.php[.~_-].+|config\.php[.~_-].+)$|/actuator/(?:env|heapdump|configprops)$|\.(?:sql|sqlite3?|dump|bak)(?:\.(?:gz|zip|bz2|xz))?$|(?:^|/)(?:backup|dump|database|db|www|site|public_html)[\w.-]*\.(?:zip|tar|tgz|tar\.gz|rar|7z)$`)

var robots = regexp.MustCompile(`(?i)googlebot|bingbot|applebot|duckduckbot|yandexbot|baiduspider`)

const (
	maxVisitors = 200000
	maxSizes    = 100000
	guesses     = 20 // tries to sign in that are more than a forgotten password
	sameFor     = 3  // different secret paths with the same answer are one page for everything
)

type visitor struct {
	Visitor
	wanted  map[string]bool
	signIns map[string]*tries
}

type tries struct {
	n      map[int]int
	at     map[int]time.Time // the first one with this status
	status []int
}

// Check reads the logs together in the order of time. The list may be nil.
func Check(list *List, readers ...io.Reader) (*Result, error) {
	var sources []*source
	for _, r := range readers {
		s, err := open(r)
		if err != nil {
			return nil, err
		}
		sources = append(sources, s)
	}
	res := &Result{}
	all := map[netip.Addr]*visitor{}
	var now time.Time
	engine := detect.New(maxVisitors, nil, func(e detect.Event) {
		a, err := netip.ParseAddr(e.Client)
		if err != nil || all[a] == nil {
			return
		}
		v := all[a]
		if e.Score > v.Score {
			v.Score, v.Level = e.Score, e.Level
		}
		for _, s := range e.Signals {
			if !slices.Contains(v.Signals, s) {
				v.Signals = append(v.Signals, s)
			}
		}
		if e.Tool != "" {
			v.Tool = e.Tool
		}
	})
	engine.UseClock(func() time.Time { return now })

	opened := map[string]*Opened{}
	sizes := map[int]map[string]bool{} // secret paths by the size of their answer
	pages := map[int]bool{}            // sizes of the start page
	found := map[netip.Addr]*Found{}
	proxied, local := 0, 0
	edge := cloudflare.Ranges()
	active := sources[:0:0]
	for _, s := range sources {
		if s.advance() {
			active = append(active, s)
		}
	}
	for len(active) > 0 {
		i := 0
		for j := range active {
			if active[j].next.at.Before(active[i].next.at) {
				i = j
			}
		}
		l := active[i].next
		if !active[i].advance() {
			active = slices.Delete(active, i, i+1)
		}
		if l.at.After(now) { // servers write a line when the answer ends, so times can go back
			now = l.at
		}
		if res.First.IsZero() {
			res.First = l.at
		}
		res.Last = now
		if slices.ContainsFunc(edge, func(p netip.Prefix) bool { return p.Contains(l.client.Unmap()) }) {
			proxied++
		} else if l.client.IsPrivate() || l.client.IsLoopback() {
			local++
		}

		if list != nil {
			a := l.client.Unmap().WithZone("")
			f := found[a]
			if f == nil && len(found) < maxVisitors {
				if e, ok := list.find(a); ok {
					f = &Found{Listed: e, Client: a, First: l.at}
					found[a] = f
				}
			}
			if f != nil {
				f.Requests++
				f.Last = l.at
			}
		}

		address, query, _ := strings.Cut(l.uri, "?")
		clean, err := url.PathUnescape(address)
		if err != nil {
			clean = address
		}
		key := detect.Key(l.client)
		v := all[key]
		if v == nil {
			if len(all) >= maxVisitors {
				continue
			}
			v = &visitor{Visitor: Visitor{Client: key, First: l.at}}
			all[key] = v
		}
		v.Requests++
		v.Last, v.Program = l.at, l.program
		if v.Robot == "" {
			v.Robot = robots.FindString(l.program)
		}

		direct := l.referer == ""
		q := detect.Request{Client: l.client, Method: l.method, Path: clean, UserAgent: l.program,
			Referred: !direct, Own: direct, Program: direct && !strings.HasPrefix(l.program, "Mozilla/"), Size: len(l.uri)}
		engine.Seen(q)
		where := detect.Decode(address + "?" + query)
		probe, tool := detect.Probe(where, func(k string) string {
			if k == "User-Agent" {
				return l.program
			}
			return ""
		})
		engine.Content(q, probe, tool, detect.Attacks(where, false), where)
		engine.Status(q, l.status)

		if l.method == "POST" && detect.SignIn(clean) {
			v.try(clean, l)
		}
		good := (l.status == 200 || l.status == 206) && l.method != "HEAD" && l.size > 0
		if good && clean == "/" && len(pages) < maxSizes {
			pages[l.size] = true
		}
		if name := path.Clean("/" + clean); secret.MatchString(name) {
			if v.wanted == nil {
				v.wanted = map[string]bool{}
			}
			if len(v.wanted) < 1000 {
				v.wanted[name] = true
			}
			if !good {
				continue
			}
			o := opened[name]
			if o == nil {
				if len(opened) >= maxSizes {
					continue
				}
				o = &Opened{Path: name, Size: l.size, Client: key, At: l.at}
				opened[name] = o
				if sizes[l.size] == nil {
					sizes[l.size] = map[string]bool{}
				}
				sizes[l.size][name] = true
			}
			o.Times++
		}
	}
	for _, s := range sources {
		if s.err != nil {
			return nil, s.err
		}
		res.Lines += s.lines
		res.Unknown += s.unknown
	}
	read := res.Lines - res.Unknown
	res.Proxied, res.Local = proxied*2 > read, local*2 > read
	for _, o := range opened {
		if pages[o.Size] || len(sizes[o.Size]) >= sameFor {
			res.Same++
			continue
		}
		res.Opened = append(res.Opened, *o)
	}
	slices.SortFunc(res.Opened, func(a, b Opened) int { return cmp.Or(a.At.Compare(b.At), cmp.Compare(a.Path, b.Path)) })
	attackers := map[netip.Addr]bool{}
	for _, v := range all {
		v.Secrets = len(v.wanted)
		res.SignIns = append(res.SignIns, v.odd()...)
		if v.Secrets >= 3 || detect.Rank(v.Level) >= detect.Rank("medium") {
			res.Visitors = append(res.Visitors, v.Visitor)
			attackers[v.Client] = true
		}
	}
	for _, f := range found {
		f.Attacked = attackers[detect.Key(f.Client)]
		res.Found = append(res.Found, *f)
	}
	slices.SortFunc(res.Found, func(a, b Found) int {
		return cmp.Or(cmp.Compare(b.Requests, a.Requests), a.Client.Compare(b.Client))
	})
	slices.SortFunc(res.Visitors, func(a, b Visitor) int {
		return cmp.Or(cmp.Compare(b.Score, a.Score), cmp.Compare(b.Secrets, a.Secrets), a.Client.Compare(b.Client))
	})
	slices.SortFunc(res.SignIns, func(a, b SignIn) int { return cmp.Or(a.At.Compare(b.At), a.Client.Compare(b.Client)) })
	return res, nil
}

func (v *visitor) try(path string, l line) {
	if v.signIns == nil {
		v.signIns = map[string]*tries{}
	}
	t := v.signIns[path]
	if t == nil {
		if len(v.signIns) >= 20 {
			return
		}
		t = &tries{n: map[int]int{}, at: map[int]time.Time{}}
		v.signIns[path] = t
	}
	if t.n[l.status]++; t.n[l.status] == 1 {
		t.at[l.status] = l.at
		t.status = append(t.status, l.status)
	}
}

// odd finds rare answers among many tries. One of them can be a password that was right.
func (v *visitor) odd() (out []SignIn) {
	for path, t := range v.signIns {
		total, usual := 0, 0
		for _, s := range t.status {
			if total += t.n[s]; t.n[s] > t.n[usual] {
				usual = s
			}
		}
		if total < guesses {
			continue
		}
		for _, s := range t.status {
			if s >= 200 && s < 400 && s != usual && t.n[s]*10 <= total {
				out = append(out, SignIn{v.Client, path, total, usual, s, t.at[s]})
			}
		}
	}
	return out
}

// Block returns the addresses worth blocking now. Search engines are left out because
// their name is easy to borrow and a mistake is expensive, and so are proxies.
func (r *Result) Block() (out []netip.Prefix) {
	for _, v := range r.Visitors {
		a := v.Client
		if v.Robot != "" || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || slices.ContainsFunc(cloudflare.Ranges(), func(p netip.Prefix) bool { return p.Contains(a) }) {
			continue
		}
		bits := 32
		if a.Is6() {
			bits = 64
		}
		out = append(out, netip.PrefixFrom(a, bits))
	}
	return out
}
