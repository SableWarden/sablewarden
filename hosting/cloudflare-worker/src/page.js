// The page with the last findings and blocks. It only reads. Its address holds a key that
// the owner chose, and with any other key the request goes on to the application, so a
// stranger cannot even learn that the page exists.
import data from "./data.js";

const { signals, levels } = data.alert;
const prefix = "/.sablewarden/";
const policy = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
// Without no-transform Cloudflare can add its statistics script, which would learn the address.
const headers = {
	"Cache-Control": "no-store, no-transform", "Content-Security-Policy": policy, "Content-Type": "text/html; charset=utf-8",
	"Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff", "X-Robots-Tag": "noindex",
};

const words = {
	en: {
		on: "Blocking is on.", off: "Blocking is off. Nobody is stopped.", blocks: "Active blocks", findings: "Last findings", none: "Nothing yet.",
		until: "until", linked: "linked address", utc: "Times are in UTC. Findings disappear after 7 days.",
		undo: "Blocked by mistake? Add the address to IGNORE and deploy again.", failed: "The findings are not available right now. Try again in a minute.",
		actions: { blocked: "blocked", would_block: "would be blocked", exception: "not blocked, an exception", limit_reached: "not blocked, too many blocks", protected: "not blocked, a protected address" },
	},
	pl: {
		on: "Blokowanie jest włączone.", off: "Blokowanie jest wyłączone. Nikt nie jest zatrzymywany.", blocks: "Aktywne blokady", findings: "Ostatnie zdarzenia", none: "Jeszcze nic.",
		until: "do", linked: "powiązany adres", utc: "Czas jest w UTC. Zdarzenia znikają po 7 dniach.",
		undo: "Blokada przez pomyłkę? Dopisz adres do IGNORE i wdróż ponownie.", failed: "Zdarzenia są teraz niedostępne. Spróbuj ponownie za minutę.",
		actions: { blocked: "zablokowany", would_block: "zostałby zablokowany", exception: "nie zablokowano, wyjątek", limit_reached: "nie zablokowano, za dużo blokad", protected: "nie zablokowano, adres chroniony" },
	},
};

const style = `:root{color-scheme:light dark}body{font:16px/1.5 system-ui,sans-serif;max-width:46rem;margin:auto;padding:1rem}
h1{font-size:1.4rem}h2{font-size:1.1rem;margin-top:2rem}ul{list-style:none;padding:0}li{border-left:4px solid #888;padding:.2rem .8rem;margin:.8rem 0;overflow-wrap:anywhere}
.high{border-color:#d33}.medium{border-color:#d80}small{opacity:.75}code{font-size:.9em}`;

const escape = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const time = (at) => new Date(at).toISOString().slice(0, 16).replace("T", " ");

// opens reports whether a request asks for the page with the right key. The comparison
// takes the same time for every wrong key.
export async function opens(request, url, key) {
	if (!key || !url.pathname.startsWith(prefix) || (request.method !== "GET" && request.method !== "HEAD")) return false;
	const hash = (s) => crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
	const [given, wanted] = await Promise.all([hash(url.pathname.slice(prefix.length)), hash(key)]);
	return crypto.subtle.timingSafeEqual(given, wanted);
}

// page shows what the memory holds, or says that it does not answer. It never passes the
// request on, because the application would then see the key.
export async function page(memory, { language, blocking }) {
	const w = words[language];
	const name = (signal) => (language === "pl" && signals[signal]) || String(signal).replaceAll("_", " ");
	let body;
	let status = 200;
	try {
		const { blocks, findings } = await memory();
		const block = (b) => `<li class="high"><b>${escape(b.client)}</b> ${w.until} ${time(b.until)}<br>${escape(name(b.reason))}</li>`;
		const finding = (e) => `<li class="${escape(e.level)}"><small>${time(e.time)}</small> <b>${escape(e.client)}</b> ${escape(language === "pl" ? levels[e.level] : e.level)} ${escape(e.score)}/100${e.action ? `, ${escape(w.actions[e.action] ?? e.action)}` : ""}
<br>${escape(language === "pl" ? name(e.signal) : e.detail)}${e.linked_to && language === "pl" ? ` (${w.linked}: ${escape(e.linked_to)})` : ""}<br><small><code>${escape(e.method)} ${escape(e.path)}</code> ${escape(e.user_agent)}</small></li>`;
		const list = (items, show) => (items.length ? `<ul>${items.map(show).join("")}</ul>` : `<p>${w.none}</p>`);
		body = `<p>${blocking ? w.on : w.off}</p><h2>${w.blocks}</h2>${list(blocks, block)}${blocks.length ? `<p>${w.undo}</p>` : ""}<h2>${w.findings}</h2>${list(findings, finding)}<p><small>${w.utc}</small></p>`;
	} catch (e) {
		console.error("the page with findings failed:", e.message);
		body = `<p>${w.failed}</p>`;
		status = 503;
	}
	return new Response(`<!doctype html><html lang="${language}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>SableWarden</title><style>${style}</style></head><body><h1>SableWarden</h1>${body}</body></html>`, { status, headers });
}
