package scout

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strings"
)

// inScripts is the place of findings about the frontend. File names change with every
// build, so they stand only in the detail.
const inScripts = "JavaScript"

var (
	scriptTag = regexp.MustCompile(`(?i)<(?:script|link)[^>]+(?:src|href)=["']([^"'?#]+\.m?js)(?:\?[^"']*)?["']`)
	mapLine   = regexp.MustCompile(`//[#@]\s*sourceMappingURL=([^\s'"]+\.map)\s*$`)
	jwt       = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.(eyJ[A-Za-z0-9_-]{10,})\.[A-Za-z0-9_-]{10,}`)
)

// Only formats that are always secret. Many services also have public keys that belong in
// a browser, for example pk_live_ of Stripe or the anon key of Supabase.
var secretKeys = []struct {
	name string
	expr *regexp.Regexp
}{
	{"Stripe secret key", regexp.MustCompile(`\b[sr]k_live_[0-9A-Za-z]{20,}`)},
	{"Anthropic API key", regexp.MustCompile(`\bsk-ant-[0-9A-Za-z_-]{20,}`)},
	{"OpenAI API key", regexp.MustCompile(`\bsk-(?:proj|svcacct)-[0-9A-Za-z_-]{20,}`)},
	{"AWS access key", regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	{"GitHub token", regexp.MustCompile(`\b(?:gh[pousr]_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{40,})`)},
	{"Slack token", regexp.MustCompile(`\bxox[abp]-[0-9A-Za-z-]{20,}`)},
	{"SendGrid API key", regexp.MustCompile(`\bSG\.[0-9A-Za-z_-]{16,}\.[0-9A-Za-z_-]{30,}`)},
	{"Supabase secret key", regexp.MustCompile(`\bsb_secret_[0-9A-Za-z_-]{20,}`)},
	{"private key", regexp.MustCompile(`-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----(?:\s|\\n|\\r)*[0-9A-Za-z+/]{40}`)},
}

// secretsIn names the kinds of secret in a text and never returns the secret itself.
func secretsIn(b []byte) (names []string) {
	for _, k := range secretKeys {
		if k.expr.Match(b) {
			names = append(names, k.name)
		}
	}
	for _, m := range jwt.FindAllSubmatch(b, 50) {
		raw, err := base64.RawURLEncoding.DecodeString(string(m[1]))
		var claims struct{ Role string }
		if err == nil && json.Unmarshal(raw, &claims) == nil && claims.Role == "service_role" {
			return append(names, "Supabase service_role key")
		}
	}
	return names
}

// scripts reads the first page and the scripts that it loads from the same site.
func (r *run) scripts(ctx context.Context, home *answer) {
	found := secretsIn(home.body)
	where := ""
	if len(found) > 0 {
		where = "/"
	}
	mapped, incomplete := "", false
	var seen []string
	for _, m := range scriptTag.FindAllSubmatch(home.body, -1) {
		u, err := home.Request.URL.Parse(string(m[1]))
		if err != nil || u.Scheme != r.Site.Scheme || !strings.EqualFold(u.Host, r.Site.Host) || slices.Contains(seen, u.Path) {
			continue
		}
		if len(seen) == maxScripts {
			break
		}
		seen = append(seen, u.Path)
		a, err := r.read(ctx, u.Path, nil, maxScript)
		if err != nil || a.StatusCode != http.StatusOK {
			incomplete = true
			continue
		}
		for _, name := range secretsIn(a.body) {
			if !slices.Contains(found, name) {
				found = append(found, name)
			}
			if where == "" {
				where = u.Path
			}
		}
		if l := mapLine.FindSubmatch(a.body); l != nil && mapped == "" {
			if to, err := u.Parse(string(l[1])); err == nil && to.Host == u.Host {
				a, err := r.get(ctx, to.Path, nil)
				if err == nil && a.StatusCode == http.StatusOK && strings.HasPrefix(strings.TrimSpace(string(a.body)), "{") && has(`"version"`)(a.body) {
					mapped = to.Path
				}
			}
		}
	}
	if len(found) > 0 {
		r.add("secret_in_script", inScripts, strings.Join(found, ", ")+" in "+where)
	}
	if mapped != "" {
		r.add("source_map", inScripts, mapped)
	}
	if incomplete {
		r.report.Unchecked = append(r.report.Unchecked, inScripts)
	}
}
