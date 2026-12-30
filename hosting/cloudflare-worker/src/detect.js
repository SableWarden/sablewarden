// What a request says about its sender. The same rules as internal/detect and
// internal/proxy in the Go program. The lists come from there, see data.js.
import data from "./data.js";

const shared = data.detect;
const ruleSet = shared.rules.map((r) => ({
	...r,
	expr: new RegExp(r.expr),
	pairs: (r.pairs ?? []).map(([a, end, b]) => [new RegExp(a), end, new RegExp(b)]),
}));
const unsigned = new RegExp(shared.unsigned);
const quote = (s) => s.replace(/[.*+?^${}()|[\]\\/-]/g, "\\$&");
const agentNames = new RegExp(`(?:^|[^a-z])(${shared.tools.flatMap((t) => t.names ?? []).map(quote).join("|")})`);

// Longer texts are cut, because the free plan of Cloudflare gives 10 ms to a request.
export const maxText = 16 << 10;

// decode undoes URL encoding, also when it was applied twice to hide something.
export function decode(s) {
	for (let i = 0; i < 2; i++) {
		if (/[%+]/.test(s)) s = s.replace(/\+|%[0-9a-f]{2}/gi, (x) => (x === "+" ? " " : String.fromCharCode(parseInt(x.slice(1), 16))));
	}
	if (/[\x80-\xff]/.test(s) && !/[^\x00-\xff]/.test(s)) return new TextDecoder().decode(Uint8Array.from(s, (c) => c.charCodeAt(0)));
	return s;
}

// withoutComments turns /* comments */ into spaces, as databases do.
function withoutComments(s) {
	let out = "";
	let at = 0;
	for (;;) {
		const start = s.indexOf("/*", at);
		const end = start < 0 ? -1 : s.indexOf("*/", start + 2);
		if (end < 0) return out + s.slice(at);
		out += s.slice(at, start) + " ";
		at = end + 2;
	}
}

// Expressions such as "a, anything, b" take very long in JavaScript when a stands there
// many times. Only the first a in each part matters, so the rest is not tried.
const pairFound = (s, [a, end, b]) => s.split(end).some((part) => {
	const m = a.exec(part);
	return m !== null && b.test(part.slice(m.index + m[0].length));
});

// attacks names the kinds of attack in a text. Bodies are checked with fewer rules.
export function attacks(s, body) {
	s = s.slice(0, maxText);
	const kinds = [];
	if (s.includes("eyJ") && unsigned.test(s)) kinds.push("token without a signature");
	s = withoutComments(s.toLowerCase());
	for (const r of ruleSet) {
		if ((body && !r.body) || kinds.includes(r.kind) || !r.hints.some((h) => s.includes(h))) continue;
		if (r.expr.test(s) || r.pairs.some((p) => pairFound(s, p))) kinds.push(r.kind);
	}
	return kinds;
}

export function agentTool(ua) {
	ua = ua.toLowerCase();
	if (ua.startsWith("norma/")) return "ARTEX";
	const m = agentNames.exec(ua);
	return m ? shared.tools.find((t) => t.names?.includes(m[1])).name : "";
}

export function scanner(ua) {
	ua = ua.toLowerCase();
	return shared.scanners.find(([mark]) => ua.includes(mark))?.[1] ?? "";
}

// probe finds the mark of an attack tool in a decoded address or in the headers.
export function probe(address, headers) {
	address = address.toLowerCase();
	for (const t of shared.tools) {
		const mark = t.marks?.find((m) => address.includes(m)) ?? t.headers?.find((h) => headers.get(h));
		if (mark) return { mark, tool: t.name };
	}
	return null;
}

export function saysModernBrowser(ua) {
	ua = ua.toLowerCase();
	if (!ua.startsWith("mozilla/5.0 (")) return false;
	if (["bot", "compatible", "crawl", "spider", "preview", "headless", "monitor", "; wv)", "+http"].some((s) => ua.includes(s))) return false;
	const m = /(chrome|firefox|version)\/(\d{1,4})\./.exec(ua);
	if (!m) return false;
	const n = Number(m[2]);
	return m[1] === "chrome" ? n >= 80 : m[1] === "firefox" ? n >= 90 : n >= 17 && ua.includes("safari/");
}

const asset = /\.(?:css|m?js|map|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|mp4|webm)$/i;
export const isStatic = (path) => asset.test(path);

const signInPath = new RegExp(shared.sign_in);
export const signIn = (path) => signInPath.test(path.toLowerCase());

const hostOf = (url) => {
	try {
		return new URL(url).host;
	} catch {
		return "";
	}
};
const loadsPictures = new RegExp(data.proxy.mail, "i");
const saysRobot = new RegExp(data.proxy.robots, "i");
const secretHeaders = Object.keys(data.proxy.secret_headers).map((k) => k.toLowerCase());

// judge tells apart requests that only a program can have sent, and those that a link, a
// picture or a hostile page could have caused. Only the first ones lead to a block.
export function judge(request, url) {
	const h = request.headers;
	const ua = h.get("User-Agent") ?? "";
	const site = h.get("Sec-Fetch-Site") ?? "";
	const referer = h.get("Referer") ?? "";
	const referred = referer !== "" && hostOf(referer) === url.host;
	const reads = request.method !== "OPTIONS" && !(h.get("Content-Type") ?? "").includes("report");
	const plain = !["Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-Dest", "Origin", "Accept-Language"].some((k) => h.has(k));
	const falseBrowser = site === "" && url.protocol === "https:" && saysModernBrowser(ua);
	const program = reads && ((plain && (referer === "" || referred) && !loadsPictures.test(ua)) || falseBrowser);
	const typed = site === "none" && h.get("Sec-Fetch-Mode") === "navigate" && h.get("Sec-Fetch-Dest") === "document";
	const origin = h.get("Origin") ?? "";
	return {
		referred,
		falseBrowser,
		program,
		own: program || typed,
		linked: site === "cross-site" || site === "same-site" || (origin !== "" && hostOf(origin) !== url.host),
		tool: site === "" && !h.has("Origin"),
		// A decoy may answer where the application has nothing. People, robots that say so and
		// programs that sign in or follow a link keep the answer of the application.
		gap: ["GET", "HEAD"].includes(request.method) && (program || falseBrowser) && !referred && !saysRobot.test(ua) && !secretHeaders.some((k) => h.get(k)),
	};
}

// places joins the parts of a request where a stolen credential can appear outside the
// body. The first part can be forged by a link, the second one is for real secrets.
export function places(request, url, program) {
	let forgeable = `${url.host}\n${url.pathname}\n${url.search.slice(1)}`;
	let secrets = "";
	for (const [k, v] of request.headers) {
		if (secretHeaders.includes(k)) secrets += "\n" + v;
		else forgeable += "\n" + v;
	}
	const login = request.headers.get("Authorization") ?? "";
	if (/^basic /i.test(login)) { // servers accept the word in any case
		try {
			const pair = atob(login.slice(6).trim());
			if (program) secrets += "\n" + pair;
			else forgeable += "\n" + pair;
		} catch {} // not base64, so there is nothing to read
	}
	return { forgeable, secrets };
}
