// SableWarden for Cloudflare Workers. It stands in front of an application, shows decoys
// to attackers and recognises them. Ordinary requests pass unchanged, and when anything
// goes wrong here, the visitor is let through.
import { hasChannel } from "./alert.js";
import { Minter, toHex } from "./canary.js";
import { read } from "./config.js";
import { clean, Decoys, words } from "./decoy.js";
import * as detect from "./detect.js";
import { format, parse, touches, visitor } from "./ip.js";
import { Look } from "./look.js";
import { Office, told } from "./office.js";
import { opens, page } from "./page.js";
import { atLeast, serverSide } from "./record.js";
import { stop } from "./stop.js";
import { form, Walks, withLeak } from "./walk.js";

export { Site, Visitor } from "./state.js";

const minute = 60e3;
const maxBody = 64 << 10;
const maxReports = 20; // per visitor and minute, so nobody can use up the limits of the plan
const unusual = /[^\w./~-]/;

const offline = (e) => console.error("the list of blocks is not available:", e.message);
const site = (env) => env.SITE.get(env.SITE.idFromName("site"));

// Every copy of the Worker keeps this in memory.
class Guard {
	blocks = new Map(); // client to the end of its block
	fetched = 0;
	seen = new Map(); // client and user agent, to report a name only now and then
	reports = new Map();
	look = new Look();
	walks = new Walks();
	looked = false;

	static async open(env) {
		const g = new Guard();
		g.config = read(env);
		const { panel, kinds } = await site(env).setup();
		g.minter = await Minter.open(kinds);
		const path = g.config.panel || panel;
		g.decoys = new Decoys(g.minter, path, await words(g.minter, path), g.config.decoys, g.config.disabled);
		if (g.config.office) g.office = await Office.open(g.minter, path);
		// Nobody can guess this address, so nobody can place a false list there.
		g.listName = toHex(await g.minter.filler("list of blocks", null, 16));
		return g;
	}

	// refresh learns about blocks that other copies of the Worker made. A data centre asks
	// the storage at most once a minute.
	async refresh(env, host, now = false) {
		const cache = caches.default;
		const key = `https://${host}/.sablewarden/${this.listName}`;
		let answer = now ? undefined : await cache.match(key);
		if (!answer) {
			answer = Response.json(await site(env).active(), { headers: { "Cache-Control": "max-age=60" } });
			await cache.put(key, answer.clone());
		}
		for (const [k, until] of this.blocks) if (until <= Date.now()) this.blocks.delete(k);
		for (const b of await answer.json()) this.blocks.set(b.client, b.until);
	}

	// known reports whether the same credential was reported a moment ago, so that not every
	// page of the false back office costs a question to the memory.
	known(client, steps) {
		if (steps.some((s) => s.do !== "decoy" && s.do !== "canary") || !steps.some((s) => s.do === "canary")) return false;
		const key = `office ${client} ${steps.map((s) => s.origin ?? "").join(" ")}`;
		if (Date.now() - (this.seen.get(key) ?? 0) < minute) return true;
		if (this.seen.size > 5000) this.seen.clear();
		this.seen.set(key, Date.now());
		return false;
	}

	// report sends the steps of a visitor to their memory and returns the end of a block.
	async report(env, ctx, host, q, steps) {
		if (q.program && steps.some((s) => s.request && s.kinds?.some((k) => serverSide.includes(k)))) this.walks.arm(q.client, q.ua);
		const now = Date.now();
		if (this.seen.size > 5000) this.seen.clear();
		if (this.reports.size > 5000) this.reports.clear();
		if (steps.length === 1 && steps[0].do === "seen") {
			const key = `${q.client} ${detect.agentTool(q.ua)}`;
			if (now - (this.seen.get(key) ?? 0) < 10 * minute) return 0;
			this.seen.set(key, now);
		}
		let r = this.reports.get(q.client);
		if (!r || now - r.at >= minute) this.reports.set(q.client, (r = { at: now, n: 0 }));
		if (++r.n > maxReports && !steps.some((s) => s.do === "canary" || s.do === "office")) return 0;

		const { events, until } = await env.VISITORS.get(env.VISITORS.idFromName(q.client)).report(q, steps);
		for (const e of events) console.log(JSON.stringify(e));
		if (events.length > 0 && this.config.key) ctx.waitUntil(site(env).remember(events).catch((e) => console.error("the findings were not kept:", e.message)));
		const loud = events.filter((e) => atLeast(e.level, this.config.level));
		if (loud.length > 0 && hasChannel(env)) ctx.waitUntil(site(env).alert(loud));
		if (until && this.blocks.get(q.client) !== until) {
			this.blocks.set(q.client, until);
			await this.refresh(env, host, true).catch(offline); // a linked address may be blocked too
		}
		return until;
	}
}

let opening;
let failed = 0;

async function open(env) {
	if (Date.now() - failed < 30e3) return null; // do not make every visitor wait
	try {
		return await (opening ??= Guard.open(env));
	} catch (e) {
		opening = undefined;
		failed = Date.now();
		throw e;
	}
}

const pathOf = (url) => {
	try {
		return decodeURIComponent(url.pathname);
	} catch {
		return url.pathname;
	}
};

const text = async (request) => {
	let body = request.body;
	const encoding = (request.headers.get("Content-Encoding") ?? "").trim().toLowerCase();
	if (encoding === "gzip" || encoding === "deflate") body = body.pipeThrough(new DecompressionStream(encoding));
	const reader = body.getReader();
	const decoder = new TextDecoder();
	let out = "";
	let size = 0;
	try {
		while (size < maxBody) {
			const { done, value } = await reader.read();
			if (done) break;
			out += decoder.decode(value.subarray(0, maxBody - size), { stream: true });
			size += value.length;
		}
	} catch {} // damaged or interrupted, what came before still counts
	reader.cancel().catch(() => {});
	return out;
};

// inspect answers visitors that are blocked or that open a decoy. For everybody else it
// returns nothing, and the request goes on to the application.
async function inspect(request, env, ctx, app) {
	const url = new URL(request.url);
	const config = url.pathname.startsWith("/.sablewarden/") ? read(env) : {};
	if (await opens(request, url, config.key)) return page(() => site(env).overview(), config);
	const reads = request.method === "GET" || request.method === "HEAD";
	if (reads && detect.isStatic(url.pathname) && url.search === "" && !unusual.test(url.pathname)) return null;
	const address = parse(request.headers.get("CF-Connecting-IP") ?? "");
	if (!address) return null;
	const g = await open(env);
	if (!g || g.config.ignore.some((r) => touches(visitor(address), r))) return null;

	const client = format(visitor(address));
	const path = pathOf(url);
	const decoy = g.decoys.match(path);
	// The site is closed for a proven attacker, and the false back office stays open.
	const inside = g.office && decoy === g.decoys.panel;
	if (g.config.blocking) {
		if (Date.now() - g.fetched > 30e3) {
			const first = g.fetched === 0;
			g.fetched = Date.now();
			const work = g.refresh(env, url.host).catch(offline);
			if (first) await work;
			else ctx.waitUntil(work);
		}
		const until = g.blocks.get(client) ?? 0;
		if (until > Date.now() && !inside) return stop(request, until);
	}

	const { program, own, linked, tool } = detect.judge(request, url);
	const q = { client, address: format(address), method: request.method, path: path.slice(0, 2000), ua: (request.headers.get("User-Agent") ?? "").slice(0, 2000), program, own };
	const steps = [];
	const planted = async (s, proof) => {
		const hit = await g.minter.find(s);
		if (hit) steps.push({ do: "canary", kind: hit.kind, origin: hit.origin, proof });
	};
	if (detect.agentTool(q.ua) || detect.scanner(q.ua)) steps.push({ do: "seen" });
	const { forgeable, secrets } = detect.places(request, url, program);
	await planted(forgeable, false);
	await planted(secrets, tool);
	const where = detect.decode(`${url.pathname}?${url.search.slice(1)}`);
	const mark = detect.probe(where, request.headers);
	const kinds = detect.attacks(where, false);
	for (const h of ["Authorization", "Cookie"]) kinds.push(...detect.attacks(request.headers.get(h) ?? "", true));
	if (mark || kinds.length > 0) steps.push({ do: "content", ...mark, kinds, request: where });
	if (decoy) steps.push({ do: "decoy", kind: decoy });
	if (steps.length > 0 && !(inside && g.known(client, steps))) {
		const until = await g.report(env, ctx, url.host, q, steps);
		if (until && !inside) return stop(request, until); // this very request was the proof
	}

	if (decoy) {
		if (g.look.pages.length === 0 && !g.looked) {
			g.looked = true;
			// This copy of the Worker has not seen a page yet, so it looks at one.
			const page = await app(new Request(url.origin + "/", { headers: { Accept: "text/html" }, redirect: "manual", signal: AbortSignal.timeout(3000) })).catch(() => null);
			if (page) g.look.learn(page);
			await page?.body?.cancel();
		}
		const hit = request.body ? await g.minter.find(await text(request)) : null;
		const answer = (inside && (await enter(g, env, ctx, request, url, q, hit !== null, visitor(address)))) || (await g.decoys.serve(decoy, request.method, path, visitor(address)));
		g.look.wear(answer.headers);
		if (hit) await g.report(env, ctx, url.host, q, [{ do: "canary", kind: hit.kind, origin: hit.origin, proof: !linked }]);
		return answer;
	}

	if (request.body) {
		const copy = request.clone();
		ctx.waitUntil(inspectBody(g, env, ctx, url, q, copy, tool).catch((e) => console.error("the body was not checked:", e.message)));
	}
	return null;
}

// enter answers in the false back office. Without a planted credential, or when the limit
// of the day is reached, it returns nothing, and the visitor sees the form.
async function enter(g, env, ctx, request, url, q, signedIn, address) {
	try {
		if (!(await g.office.admitted(request))) {
			if (!signedIn || request.method !== "POST" || !(await site(env).stay(q.client, 0))) return null;
			return await g.office.welcome(address);
		}
		const { status, type, text } = await g.office.page(request.method, url, clean(q.path), address, Date.now());
		const read = await site(env).stay(q.client, text.length);
		if (!read) return null;
		const news = told(read);
		if (news) await g.report(env, ctx, url.host, q, [{ do: "office", kind: news }]);
		return new Response(request.method === "HEAD" ? null : text, { status, headers: { "Content-Type": type, "Cache-Control": "no-store", "X-Robots-Tag": "noindex" } });
	} catch (e) {
		console.error("the false back office is not available:", e.message);
		return null;
	}
}

const ofTheOldPage = ["Etag", "Last-Modified", "Content-Md5", "Digest", "Accept-Ranges", "Content-Encoding", "Content-Language", "Content-Length", "Expires", "Age"];

// after looks at the answer of the application. It counts records that a program reads by
// number, and puts a decoy where the application said that it has nothing. The same as
// internal/proxy/gaps.go in the Go program. Otherwise it returns nothing.
async function after(g, env, ctx, request, response) {
	const missing = g?.config.gaps && response.status === 404;
	const url = new URL(request.url);
	const path = pathOf(url);
	const shape = response.status !== 401 && !detect.isStatic(path) ? form(path) : "";
	if (!g || (!missing && !shape)) return null;
	const { program, own, gap, referred, falseBrowser } = detect.judge(request, url);
	const address = parse(request.headers.get("CF-Connecting-IP") ?? "");
	if ((!program && !falseBrowser) || referred || !address || g.config.ignore.some((r) => touches(visitor(address), r))) return null;
	const q = { client: format(visitor(address)), address: format(address), method: request.method, path: path.slice(0, 2000), ua: (request.headers.get("User-Agent") ?? "").slice(0, 2000), program, own };
	const tell = (step) => ctx.waitUntil(g.report(env, ctx, url.host, q, [step]).catch((e) => console.error("the finding was not kept:", e.message)));
	const { leak, proof } = shape ? g.walks.step(q.client, q.ua, path, shape) : {};
	if (proof) tell({ do: "records" });
	if (!missing || !gap) return null;
	const found = await g.decoys.gap(path, visitor(address));
	if (!found) {
		const changed = leak && request.method === "GET" && (await leaked(g, response, visitor(address)));
		if (changed) tell({ do: "gap", kind: shape });
		return changed || null;
	}
	tell({ do: "gap", kind: found.name });
	const headers = new Headers(response.headers);
	for (const k of ofTheOldPage) headers.delete(k);
	headers.set("Content-Type", found.type);
	headers.set("Cache-Control", "no-store"); // a cache must not show it to people
	headers.set("X-Robots-Tag", "noindex");
	response.body?.cancel().catch(() => {});
	return new Response(request.method === "HEAD" ? null : found.text, { status: 200, headers });
}

// whole reads an answer of the application. It returns nothing if the answer is too long,
// breaks off or is not UTF-8, because then a changed copy would damage it.
async function whole(stream) {
	const reader = stream.getReader();
	const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
	let out = "";
	let size = 0;
	try {
		for (;;) {
			const { done, value } = await reader.read();
			if (done) return out + decoder.decode();
			size += value.length;
			if (size > maxBody) return null;
			out += decoder.decode(value, { stream: true });
		}
	} catch {
		return null;
	} finally {
		reader.cancel().catch(() => {});
	}
}

// leaked adds a planted credential to the words of the application about a missing record.
// The status stays 404, so an honest program never takes an invented record for a real one.
async function leaked(g, response, address) {
	const type = response.headers.get("Content-Type") ?? "";
	const length = Number(response.headers.get("Content-Length") ?? 0);
	if ((!type.includes("json") && !type.startsWith("text/html")) || length > maxBody || !response.body) return null;
	const body = await whole(response.clone().body);
	const words = body === null ? null : withLeak(body, await g.decoys.leak(address), type.includes("json"));
	if (words === null) return null;
	const headers = new Headers(response.headers);
	for (const k of ofTheOldPage) if (k !== "Content-Language") headers.delete(k);
	headers.set("Cache-Control", "no-store");
	response.body.cancel().catch(() => {});
	return new Response(words, { status: response.status, headers });
}

// inspectBody works on a copy, while the application already has the request.
async function inspectBody(g, env, ctx, url, q, copy, tool) {
	let body = await text(copy);
	const steps = [];
	const hit = await g.minter.find(body);
	if (hit) steps.push({ do: "canary", kind: hit.kind, origin: hit.origin, proof: tool });
	if ((copy.headers.get("Content-Type") ?? "").startsWith("application/x-www-form-urlencoded")) body = detect.decode(body);
	// Nobody writes prose where people sign in, so all rules apply there. Elsewhere a text
	// about databases must not count, and other services pass on what strangers write.
	const signIn = detect.signIn(q.path);
	const kinds = detect.attacks(body, !signIn);
	if (kinds.length > 0) steps.push({ do: "content", kinds, request: signIn ? "body " + body : "" });
	if (steps.length > 0) await g.report(env, ctx, url.host, q, steps);
}

export default {
	async fetch(request, env, ctx) {
		const app = (r) => (env.APP ? env.APP.fetch(r) : fetch(r));
		let answer = null;
		try {
			answer = await inspect(request, env, ctx, app);
		} catch (e) {
			console.error("detection failed, traffic is not affected:", e.message);
		}
		if (answer) return answer;
		const response = await app(request);
		try {
			const g = await opening;
			g?.look.learn(response);
			return (await after(g, env, ctx, request, response)) ?? response;
		} catch {} // reported above
		return response;
	},
};
