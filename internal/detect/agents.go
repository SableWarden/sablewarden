package detect

import (
	"regexp"
	"strings"
)

// Tool is an attack tool with the marks that it leaves when nobody hides them. The list
// comes from the source code of the tools and from public reports, see docs/agents.md and
// NOTICE. A mark can be faked or removed, so it never decides alone.
type Tool struct {
	Name    string
	names   []string // in the user agent, lower case, must not follow a letter
	marks   []string // in the address, lower case
	headers []string
}

// Tools lists the known tools. Programs that people also use for honest work, such as
// coding assistants that read pages, are left out on purpose.
var Tools = []Tool{
	{"ARTEX", []string{"artex", "antifox", "scopeweaver", "spa-api-recon", "reconprobe"},
		[]string{"zzz-nonexistent", "zzz_nonexistent", "notexist-xyz", "artex-probe-", "artex_write_probe", "artx_persist_ok", "artex_control_marker", "state=notvalidb64!!"},
		[]string{"X-Artx-Key", "X-Artex-Replay-Nonce"}},
	{"HexStrike", []string{"hexstrike-", "compatible exploit)"}, []string{"hexstrikexsstest123"}, nil},
	{"CyberStrikeAI", []string{"cyberstrikeai"}, []string{"osprobe_"}, []string{"X-Implant-Token"}},
	{"NyxStrike", []string{"nyxstrike", "security-http-framework/", "security-browseragent/"}, nil, nil},
	{"Decepticon", []string{"decepticon/1", "decepticon-"}, nil, nil},
	{"Xalgorix", []string{"xalgorix"}, nil, []string{"X-Xalgorix-Origin-Calibration"}},
	{"PentAGI", []string{"pentagi/"}, nil, nil},
	{"PentestCode", []string{"pentestcode"}, nil, nil},
	{"NeuroSploit", []string{"neurosploit"}, []string{"nrsplt_baseline_404"}, []string{"X-Neurosploit-Scan"}},
	{"RedAmon", []string{"redamon"}, nil, nil},
	{"RAPTOR", []string{"raptor security scanner"}, []string{"does-not-exist-raptor", "raptornosuchparam", "raptor-clzero-probe"}, nil},
	{"numasec", []string{"numasec"}, []string{"numasec_404_check_"}, nil},
	{"pentest-ai", []string{"pentest-ai", "ptai-"}, []string{"does-not-exist-ptai-canary", "ptai-ssrf-control"}, nil},
	{"Blitz Strike", []string{"blitzstrike"}, []string{"/bs-nonexistent-"}, nil},
	{"Agentic Bug Hunter", []string{"agentic-bug-hunter"}, nil, nil},
	{"PentesterFlow", []string{"pentesterflow"}, nil, nil},
	{"Pentest Copilot", []string{"pentestcopilot/"}, nil, nil},
	{"Pentest Harness", []string{"pentest-harness/"}, nil, nil},
	{"Cybermes", []string{"cybermes"}, nil, nil},
	{"Clearwing", []string{"clearwing/", "clearwing-asm"}, nil, nil},
	{"Vigilo", []string{"vigilo-greybox", "vigilo-preflight"}, nil, nil},
	{"ARIA-X", []string{"aria-x/"}, nil, nil},
	{"Apex", []string{"pensar-apex", "pensarbot/"}, nil, nil},
	{"KaliGPT", []string{"hackerx webrequestframework"}, nil, nil},
	{"LazyOwn", []string{"lazyown"}, nil, nil},
	{"AutoPT", []string{"autopt/"}, nil, nil},
	{"Darkmoon", nil, []string{"dmcb=dm1"}, nil},
	{"CLPZ", []string{"clpz-"}, []string{"clpz-probe", "clpzhost=", "clpzcloak=", "cachebust=clpztest"}, []string{"X-Clpz-R142", "X-Clpz-El"}},
}

// One expression finds any name, a second look tells which tool it belongs to.
var agentNames = func() *regexp.Regexp {
	var all []string
	for _, t := range Tools {
		for _, n := range t.names {
			all = append(all, regexp.QuoteMeta(n))
		}
	}
	// A letter in front means another word: "Cartex" is not ARTEX.
	return regexp.MustCompile(`(?:^|[^a-z])(` + strings.Join(all, "|") + `)`)
}()

// AgentTool returns the AI attack tool that a user agent names, or an empty string.
func AgentTool(ua string) string {
	ua = strings.ToLower(ua)
	if strings.HasPrefix(ua, "norma/") {
		return "ARTEX"
	}
	m := agentNames.FindStringSubmatch(ua)
	if m == nil {
		return ""
	}
	for _, t := range Tools {
		for _, n := range t.names {
			if n == m[1] {
				return t.Name
			}
		}
	}
	return ""
}

// AgentUA reports whether a user agent names a known AI attack tool.
func AgentUA(ua string) bool { return AgentTool(ua) != "" }

// Probe finds the mark of an attack tool in a decoded address or in the headers. get
// returns the value of a header.
func Probe(address string, get func(string) string) (mark, tool string) {
	address = strings.ToLower(address)
	for _, t := range Tools {
		for _, m := range t.marks {
			if strings.Contains(address, m) {
				return m, t.Name
			}
		}
		for _, h := range t.headers {
			if get(h) != "" {
				return h, t.Name
			}
		}
	}
	return "", ""
}
