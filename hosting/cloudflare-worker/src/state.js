// The memory of the Worker, in two kinds of Durable Objects: one for each suspicious
// visitor, and a single one for what the whole site shares.
import { DurableObject } from "cloudflare:workers";
import { choose, forget, send } from "./alert.js";
import { fromHex, prepare, toHex } from "./canary.js";
import { read } from "./config.js";
import data from "./data.js";
import { randomPanelPath } from "./decoy.js";
import { isLocal, isV4, network, parse, range, touches } from "./ip.js";
import { count } from "./office.js";
import { Record } from "./record.js";

const hour = 3600e3;
const day = 24 * hour;
const maxBlocks = 100;
const maxNear = 20; // blocks in one network
const maxFindings = 50; // of each kind
const certain = "planted_credential_used";

const never = data.block.never.map(range);

// Site holds the secret, the blocks and the limits of the alerts.
export class Site extends DurableObject {
	// setup returns what every copy of the Worker needs. The first call makes it.
	setup() {
		this.ready ??= this.load().catch((e) => {
			this.ready = undefined;
			throw e;
		});
		return this.ready;
	}

	async load() {
		let s = await this.ctx.storage.get("setup");
		if (!s) {
			const secret = crypto.getRandomValues(new Uint8Array(32));
			s = { secret: toHex(secret), panel: randomPanelPath(), kinds: await prepare(fromHex(toHex(secret))) };
			await this.ctx.storage.put("setup", s);
		}
		return { panel: s.panel, kinds: s.kinds };
	}

	// active returns the blocks that have not ended: address, end, reason and start.
	async active() {
		const now = Date.now();
		return ((await this.ctx.storage.get("blocks")) ?? []).filter((b) => b.until > now);
	}

	async block(client, until, reason) {
		let blocks = (await this.active()).filter((b) => b.client !== client);
		const net = network(parse(client));
		if (blocks.filter((b) => network(parse(b.client)) === net).length >= maxNear) return false;
		if (blocks.length >= maxBlocks) {
			// A proven thief is more important than a block for behaviour alone.
			const weakest = blocks.filter((b) => b.reason !== certain).sort((a, b) => a.since - b.since)[0];
			if (reason !== certain || !weakest) return false;
			blocks = blocks.filter((b) => b !== weakest);
		}
		blocks.push({ client, until, reason, since: Date.now() });
		await this.ctx.storage.put("blocks", blocks);
		return true;
	}

	// remember keeps the last findings for the page of the owner. Serious ones have a list
	// of their own, so that nobody can push them out with many small ones.
	async remember(events) {
		const kept = await this.kept();
		for (const e of events) (e.level === "high" ? kept.high : kept.other).push(e);
		await this.ctx.storage.put("findings", { high: kept.high.slice(-maxFindings), other: kept.other.slice(-maxFindings) });
	}

	async kept() {
		const { high, other } = (await this.ctx.storage.get("findings")) ?? { high: [], other: [] };
		const fresh = (e) => Date.now() - Date.parse(e.time) < 7 * day;
		return { high: high.filter(fresh), other: other.filter(fresh) };
	}

	// stay counts a page of the false back office and returns how much this visitor has read
	// today, or null when there is nothing left to give. Without bytes it only asks.
	async stay(client, bytes) {
		this.office ??= (await this.ctx.storage.get("office")) ?? {};
		const read = count(this.office, client, bytes, Date.now());
		// A restart may forget a few pages, that is cheaper than writing each one down.
		if (read && bytes > 0 && (read.pages === 1 || this.office.all % 10 === 0)) await this.ctx.storage.put("office", this.office);
		return read;
	}

	async overview() {
		const { high, other } = await this.kept();
		return { blocks: await this.active(), findings: [...high, ...other].sort((a, b) => (a.time < b.time ? 1 : -1)) };
	}

	async alert(events) {
		const { language } = read(this.env);
		const state = (await this.ctx.storage.get("alerts")) ?? { sent: {}, recent: [], muted: false };
		const messages = events.map((e) => [choose(state, e, language, Date.now()), e]).filter(([text]) => text);
		if (messages.length === 0) return;
		await this.ctx.storage.put("alerts", state);
		for (const [text, e] of messages) {
			if (await send(this.env, text, e)) continue;
			const latest = await this.ctx.storage.get("alerts"); // others may have written meanwhile
			forget(latest, e);
			await this.ctx.storage.put("alerts", latest);
		}
	}
}

// Visitor remembers what one address did in the last hour.
export class Visitor extends DurableObject {
	// report adds steps and returns the new findings and the end of a block, if there is one.
	async report(q, steps) {
		const s = await this.load();
		const events = [];
		for (const step of steps) {
			const r = new Record(s.record).apply(q, step, Date.now());
			s.record = r.state;
			if (r.evidence) {
				const action = await this.enforce(s, q.client, q.address, r.evidence);
				for (const e of r.events) e.action = action;
				if (step.origin && step.origin !== q.client) {
					// The credential proves that both addresses work together.
					await this.env.VISITORS.get(this.env.VISITORS.idFromName(step.origin)).linked(step.origin, r.evidence);
				}
			}
			events.push(...r.events);
		}
		await this.save(s);
		return { events, until: s.until > Date.now() ? s.until : 0 };
	}

	async linked(client, reason) {
		const s = await this.load();
		await this.enforce(s, client, client, reason);
		await this.save(s);
	}

	async enforce(s, client, address, reason) {
		const { blocking, blockFor, ignore } = read(this.env);
		const b = parse(client);
		const now = Date.now();
		if (isLocal(b) || never.some((r) => touches(b, r))) return "protected";
		if (s.exempt > now || ignore.some((r) => touches(b, r))) return "exception";
		if (!blocking) return "would_block";
		if (s.until > now) return "blocked";
		if (await searchEngine(address, this.env.DNS_URL)) {
			s.exempt = now + day;
			return "exception";
		}
		const until = Date.now() + blockFor;
		if (!(await this.env.SITE.get(this.env.SITE.idFromName("site")).block(client, until, reason))) return "limit_reached";
		s.until = until;
		return "blocked";
	}

	// Two requests of one visitor can overlap while DNS is asked, so they share one copy.
	async load() {
		this.state ??= (await this.ctx.storage.get("state")) ?? { record: undefined, until: 0, exempt: 0 };
		return this.state;
	}

	async save(s) {
		await this.ctx.storage.put("state", s);
		if ((await this.ctx.storage.getAlarm()) === null) await this.ctx.storage.setAlarm(Date.now() + hour);
	}

	// alarm forgets a visitor when nothing about them counts any more.
	async alarm() {
		const s = await this.load();
		const last = Math.max(s.until, s.exempt, s.record?.hour?.at + hour || 0, ...Object.values(s.record?.signals ?? {}).map((x) => x.at + hour));
		if (last > Date.now()) return this.ctx.storage.setAlarm(last);
		this.state = undefined;
		await this.ctx.storage.deleteAll();
	}
}

// searchEngine asks DNS for the name of an address and whether that name leads back to it.
// Anybody can name their own address as they like, but only the owner can do the second.
async function searchEngine(client, server = "https://cloudflare-dns.com/dns-query") {
	const ask = async (name, type) => {
		const r = await fetch(`${server}?name=${encodeURIComponent(name)}&type=${type}`, { headers: { Accept: "application/dns-json" }, signal: AbortSignal.timeout(2000) });
		return ((await r.json()).Answer ?? []).map((a) => String(a.data));
	};
	try {
		const b = parse(client);
		const reverse = isV4(b) ? [...b.subarray(12)].reverse().join(".") + ".in-addr.arpa" : [...toHex(b)].reverse().join(".") + ".ip6.arpa";
		for (const answer of (await ask(reverse, "PTR")).slice(0, 5)) {
			const name = answer.toLowerCase().replace(/\.$/, "");
			if (!data.block.engines.some((e) => name.endsWith(e))) continue;
			const back = await ask(name, isV4(b) ? "A" : "AAAA");
			if (back.some((x) => parse(x)?.every((v, i) => v === b[i]))) return true;
		}
	} catch {} // without an answer the block stays, it is short
	return false;
}
