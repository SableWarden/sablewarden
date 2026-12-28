// SableWarden for Netlify: refuses programs that name themselves as an attack tool.
// Put this file into netlify/edge-functions/. It runs only for such programs.
// Guide: https://github.com/SableWarden/sablewarden/blob/main/docs/hosting.md

const tools = [
	"sqlmap", "nikto", "nuclei", "projectdiscovery", "wpscan", "gobuster", "feroxbuster", "dirbuster",
	"fuzz faster u fool", "nmap scripting engine", "masscan", "zgrab", "dalfox", "wfuzz", "commix", "antifox",
	"scopeweaver", "hexstrike", "cyberstrikeai", "nyxstrike", "decepticon/", "xalgorix", "pentagi/",
	"neurosploit", "raptor security scanner", "pentest-ai", "blitzstrike", "pentesterflow", "pentestcopilot/",
	"pensar-apex",
];

// Netlify compares capital letters exactly, so every letter gets both forms.
const anyCase = (word) =>
	word.replace(/[^a-z0-9 ]/g, "\\$&").replace(/[a-z]/g, (c) => `[${c.toUpperCase()}${c}]`);

export default () => new Response("Refused.\n", { status: 403 });

export const config = {
	path: "/*",
	header: { "user-agent": tools.map(anyCase).join("|") },
	onError: "bypass",
};
