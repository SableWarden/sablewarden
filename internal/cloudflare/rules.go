// Package cloudflare adds a few rules to the owner's Cloudflare account, so that part of
// an attack ends before it reaches the server.
//
// It touches only rules that carry its own reference and one setting, the mode for heavy
// attacks. Nothing changes without a click or a command of the owner.
package cloudflare

import (
	"fmt"
	"strings"
)

// Rule is one rule in the form that Cloudflare's Rulesets API expects.
type Rule struct {
	ID          string     `json:"id,omitempty"`
	Ref         string     `json:"ref"`
	Description string     `json:"description"`
	Action      string     `json:"action"`
	Expression  string     `json:"expression"`
	Enabled     *bool      `json:"enabled,omitempty"`
	RateLimit   *RateLimit `json:"ratelimit,omitempty"`

	Phase string `json:"-"`
}

// RateLimit counts the requests of one address.
type RateLimit struct {
	Characteristics []string `json:"characteristics"`
	Period          int      `json:"period"`
	Requests        int      `json:"requests_per_period"`
	Timeout         int      `json:"mitigation_timeout"`
}

const (
	custom = "http_request_firewall_custom"
	limits = "http_ratelimit"
)

// References of our rules. Everything else in the account belongs to somebody else.
const (
	RefTools = "sablewarden_tools"
	RefText  = "sablewarden_attack_text"
	RefFlood = "sablewarden_flood"
)

// Names that programs send about themselves. Rules on the free plan know no regular
// expressions, so a short name may also match a part of another word. That is one reason
// why the answer is a check, which a person passes, and not a block.
var tools = []string{
	"sqlmap", "nikto", "nuclei", "projectdiscovery", "wpscan", "gobuster", "feroxbuster", "dirbuster", "fuzz faster u fool",
	"nmap scripting engine", "masscan", "zgrab", "dalfox", "wfuzz", "commix",
	"antifox", "scopeweaver", "hexstrike", "cyberstrikeai", "nyxstrike", "decepticon/", "xalgorix", "pentagi/", "neurosploit",
	"raptor security scanner", "pentest-ai", "blitzstrike", "pentesterflow", "pentestcopilot/", "pensar-apex",
}

// Text that belongs to an attack when it stands in the parameters of an address.
var texts = []string{
	"union select", "union all select", "information_schema", "' or '", "' or 1=1", "' and 1=1", "sleep(", "benchmark(", "waitfor delay",
	"extractvalue(", "updatexml(", "xp_cmdshell", "../../", "/etc/passwd", "<script", "${jndi:", "169.254.169.254",
}

func contains(field string, words []string) string {
	var parts []string
	for _, w := range words {
		parts = append(parts, field+` contains "`+strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(w)+`"`)
	}
	return "(" + strings.Join(parts, ") or (") + ")"
}

// Rules returns what we propose. The limit of requests is left out when rate is 0, which
// means that the owner wants none. They fit the free plan of Cloudflare: two of its five
// custom rules and its only limit.
func Rules(rate int) []Rule {
	out := []Rule{
		{Phase: custom, Ref: RefTools, Description: "SableWarden: check visitors that name an attack tool", Action: "managed_challenge",
			Expression: contains("lower(http.user_agent)", tools)},
		{Phase: custom, Ref: RefText, Description: "SableWarden: check requests with the text of an attack", Action: "managed_challenge",
			Expression: contains("lower(url_decode(http.request.uri.query))", texts)},
	}
	if rate > 0 {
		// Twice our own limit, because Cloudflare counts every picture as a full request.
		// Ten seconds is all that the free plan offers.
		n := rate * 20
		out = append(out, Rule{Phase: limits, Ref: RefFlood, Description: fmt.Sprintf("SableWarden: stop an address after %d requests in 10 seconds", n), Action: "block",
			Expression: `(starts_with(http.request.uri.path, "/"))`,
			RateLimit:  &RateLimit{Characteristics: []string{"cf.colo.id", "ip.src"}, Period: 10, Requests: n, Timeout: 10}})
	}
	return out
}
