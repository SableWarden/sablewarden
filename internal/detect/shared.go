package detect

import (
	"slices"
	"strings"
)

// Shared returns the lists that the Worker for Cloudflare needs too.
func Shared() any {
	type tool struct {
		Name    string   `json:"name"`
		Names   []string `json:"names"`
		Marks   []string `json:"marks"`
		Headers []string `json:"headers"`
	}
	var tools []tool
	for _, t := range Tools {
		tools = append(tools, tool{t.Name, t.names, t.marks, t.headers})
	}
	var named [][2]string
	for _, s := range scanners {
		named = append(named, [2]string{s.marker, s.name})
	}
	type rule struct {
		Kind   string      `json:"kind"`
		Hints  []string    `json:"hints"`
		Expr   string      `json:"expr"`
		InBody bool        `json:"body"`
		Pairs  [][3]string `json:"pairs,omitempty"`
	}
	var rules []rule
	for _, p := range patterns {
		r := rule{Kind: p.kind, Hints: p.hints, Expr: p.expr.String(), InBody: p.inBody}
		// The comment is already a space when the expression runs.
		r.Expr = strings.ReplaceAll(r.Expr, `(?:\s|/\*.*?\*/)+`, `\s+`)
		// The same for a long row of options, twenty are enough.
		r.Expr = strings.ReplaceAll(r.Expr, `(?:-\S+\s+)*`, `(?:-\S+\s+){0,20}`)
		// Go needs linear time for "a, anything, b", JavaScript does not. So the Worker
		// looks for a first, and only behind it for b, until the sign that ends the search.
		for _, x := range slowPairs {
			if strings.Contains(r.Expr, x.from) {
				r.Expr = strings.TrimSuffix(strings.ReplaceAll(r.Expr+"|", x.from+"|", ""), "|")
				r.Pairs = append(r.Pairs, x.pair)
			}
		}
		rules = append(rules, r)
	}
	var pages []string
	for p := range paging {
		pages = append(pages, p)
	}
	slices.Sort(pages)
	var server []string
	for k := range serverSide {
		server = append(server, k)
	}
	slices.Sort(server)
	return map[string]any{"paging": pages, "server_side": server, "tools": tools, "scanners": named, "rules": rules, "unsigned": unsigned.String(), "sign_in": signIn.String()}
}

var slowPairs = []struct {
	from string
	pair [3]string // a, the sign that ends the search, b
}{
	{`\bcase\s+when\b.+\bthen\b`, [3]string{`\bcase\s+when\b`, "\n", `\bthen\b`}},
	{`\bselect\b.*\b(?:concat|char|chr|version|json_extract|load_file|user|database)\s*\(`,
		[3]string{`\bselect\b`, "\n", `\b(?:concat|char|chr|version|json_extract|load_file|user|database)\s*\(`}},
	{`<(?:img|svg|body|iframe)[^>]*\son(?:error|load)\s*=`, [3]string{`<(?:img|svg|body|iframe)`, ">", `\son(?:error|load)\s*=`}},
}
