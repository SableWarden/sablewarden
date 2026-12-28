package detect

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var scanners = []struct{ marker, name string }{
	{"nuclei", "nuclei"}, {"sqlmap", "sqlmap"}, {"nikto", "nikto"}, {"wpscan", "wpscan"}, {"gobuster", "gobuster"},
	{"feroxbuster", "feroxbuster"}, {"fuzz faster u fool", "ffuf"}, {"ffuf", "ffuf"}, {"dirbuster", "dirbuster"},
	{"nmap scripting engine", "nmap"}, {"masscan", "masscan"}, {"zgrab", "zgrab"}, {"dalfox", "dalfox"}, {"wfuzz", "wfuzz"},
	{"commix", "commix"}, {"projectdiscovery", "httpx"}, {"bbot", "bbot"},
}

// Scanner returns the ordinary scanner that a user agent names, or an empty string.
func Scanner(ua string) string { return scannerUA(strings.ToLower(ua)) }

func scannerUA(ua string) string {
	for _, s := range scanners {
		if strings.Contains(ua, s.marker) {
			return s.name
		}
	}
	return ""
}

type pattern struct {
	kind   string
	hints  []string // one of them must be there before the slower expression runs
	expr   *regexp.Regexp
	inBody bool
}

// The kinds of attack that ARTEX tries on web applications. Every expression runs on
// lower case text in linear time. Script injection is not looked for in bodies, because
// people paste HTML into forms every day.
var patterns = []pattern{
	{"reading server files", []string{"..", "/etc/", "/proc/", "php:", "file:", "web-inf"},
		regexp.MustCompile(`(?:\.\.[/\\]){2}|^/[a-z0-9_-]+\.\.[/\\]|/etc/(?:passwd|shadow)\b|/proc/self/|php://(?:filter|input)|\bfile:///|web-inf/web\.xml`), true},
	{"SQL injection", []string{"union", "sleep", "benchmark", "waitfor", "information_schema", "extractvalue", "updatexml", " or ", " and ", "'or"},
		regexp.MustCompile(`\bunion(?:\s|/\*.*?\*/)+(?:all\s+)?select\b|\b(?:pg_)?sleep\s*\(\s*\d|\bbenchmark\s*\(\s*\d|\bwaitfor\s+delay\b|\binformation_schema\.|\b(?:extractvalue|updatexml)\s*\(|['")]\s*(?:or|and)\s+['"(]*\d+['")]*\s*=\s*['"(]*\d`), true},
	{"SQL injection", []string{" and ", " or ", ")and", ")or", "order by", "case when", "select", "'", "drop table"}, // too common in prose for bodies
		regexp.MustCompile(`(?:^|[\s'")])(?:and|or)\s+(?:not\s+)?['"(]*\d+['")]*\s*=\s*['"(]*\d|\border\s+by\s+\d+\s*(?:--|#)|\bcase\s+when\b.+\bthen\b|\bselect\b.*\b(?:concat|char|chr|version|json_extract|load_file|user|database)\s*\(|\b(?:and|or)\s+\d+\s*=\s*\(?\s*(?:select\b|json_extract\()|['")]\s*(?:--(?:\s|-|$)|;\s*(?:select|drop|insert|update|delete)\b)|;\s*drop\s+table\b`), false},
	{"reaching internal addresses", []string{"169.254.", "metadata.google", "100.100.100.200", "meta-data", "gopher:", "://127.", "://localhost", "://[::1"},
		regexp.MustCompile(`169\.254\.(?:169\.254|170\.2)\b|metadata\.google\.internal|\b100\.100\.100\.200\b|/latest/meta-data|\bgopher://|=\s*https?://(?:127\.\d+\.\d+\.\d+|localhost|\[::1\])`), true},
	{"running commands", []string{";", "|", "`", "$(", "&&"},
		regexp.MustCompile("(?:[;|`]|&&|\\$\\()\\s*(?:id|whoami|uname(?:\\s+-a)?)\\s*(?:[;|&`)]|$)|(?:[;|`]|&&|\\$\\()\\s*(?:cat\\s+/|(?:curl|wget)\\s+(?:-\\S+\\s+)*https?:|nc\\s+-e|sleep\\s+\\d|ping\\s+-[cn]\\s)"), true},
	{"template injection", []string{"{{", "${", "<%="},
		regexp.MustCompile(`(?:\{\{|\$\{|<%=)\s*\d+\s*\*\s*'?\d+`), true},
	{"script injection", []string{"<script", "javascript:", "onerror", "onload"},
		regexp.MustCompile(`<script[\s>/]|\bjavascript:\s*alert|<(?:img|svg|body|iframe)[^>]*\son(?:error|load)\s*=`), false},
}

// A login token that says "none" about its own signature. Base64 keeps upper case.
var unsigned = regexp.MustCompile(`eyJ(?:hbGciOiJ|0eXAiOiJKV1QiLCJhbGciOiJ)(?:ub25l|Ob25l|OT05F)`)

var comment = regexp.MustCompile(`/\*.*?\*/`)

// Attacks names the kinds of attack in one part of a request. Bodies are checked with
// fewer rules.
func Attacks(text string, body bool) (kinds []string) {
	if strings.Contains(text, "eyJ") && unsigned.MatchString(text) {
		kinds = append(kinds, "token without a signature")
	}
	text = strings.ToLower(text)
	if strings.Contains(text, "/*") { // databases read a comment as a space
		text = comment.ReplaceAllString(text, " ")
	}
	for _, p := range patterns {
		if body && !p.inBody {
			continue
		}
		for _, h := range p.hints {
			if strings.Contains(text, h) {
				if !slices.Contains(kinds, p.kind) && p.expr.MatchString(text) {
					kinds = append(kinds, p.kind)
				}
				break
			}
		}
	}
	return kinds
}

// Decode undoes URL encoding, also when it was applied twice to hide something. Broken
// parts stay as they are, so one wrong character cannot hide the rest.
func Decode(s string) string {
	for range 2 {
		s = decode(s)
	}
	return s
}

func decode(s string) string {
	if !strings.ContainsAny(s, "%+") {
		return s
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '+' {
			c = ' '
		} else if c == '%' && i+2 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				c, i = byte(v), i+2
			}
		}
		b = append(b, c)
	}
	return string(b)
}
