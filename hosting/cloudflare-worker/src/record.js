// What one visitor did in the last hour, and how suspicious that is. The same points as
// internal/detect/detect.go in the Go program.
import data from "./data.js";
import { agentTool, scanner } from "./detect.js";

const hour = 3600e3;
const strongSignals = ["planted_credential_used", "planted_credential_unconfirmed", "ai_attack_tool_user_agent", "attack_series", "injection_attempt", "reads_records_after_attack"];
const proofs = ["planted_credential_used", "ai_attack_tool_user_agent", "attack_series", "injection_attempt", "reads_records_after_attack"];
export const serverSide = data.detect.server_side;
const rank = { low: 1, medium: 2, high: 3 };

export const atLeast = (level, wanted) => rank[level] >= (rank[wanted] ?? 3);
const levelOf = (score) => (score >= 80 ? "high" : score >= 50 ? "medium" : "low");

// clean makes text of a visitor safe for logs and messages.
export function clean(s, limit) {
	const all = [...s.slice(0, 4 * limit)];
	const safe = all.slice(0, limit).join("").replace(/[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2066-\u2069]/g, "?");
	return all.length > limit ? safe + "..." : safe;
}

// hash keeps the state small, however long the addresses are.
function hash(s) {
	let a = 0xdeadbeef;
	let b = 0x41c6ce57;
	for (let i = 0; i < s.length; i++) {
		const c = s.charCodeAt(i);
		a = Math.imul(a ^ c, 2654435761);
		b = Math.imul(b ^ c, 1597334677);
	}
	a = Math.imul(a ^ (a >>> 16), 2246822507) ^ Math.imul(b ^ (b >>> 13), 3266489909);
	b = Math.imul(b ^ (b >>> 16), 2246822507) ^ Math.imul(a ^ (a >>> 13), 3266489909);
	return 4294967296 * (2097151 & b) + (a >>> 0);
}

export class Record {
	constructor(state) {
		this.s = state ?? { signals: {}, hour: null };
	}

	// apply records one step of a visitor and returns new findings and the proof, if any.
	apply(q, step, now) {
		const s = this.s;
		if (!s.hour || now - s.hour.at >= hour) s.hour = { at: now, agents: [], attacks: [], inject: [] };
		for (const [k, x] of Object.entries(s.signals)) if (now - x.at >= hour) delete s.signals[k];
		this.now = now;
		this.fired = [];
		this.events = [];
		this[step.do](q, step);
		const { score } = this.score();
		const evidence = score >= 80 ? (proofs.find((p) => this.fired.includes(p)) ?? "") : "";
		const tool = agentTool(q.ua);
		const events = this.events.map((e) => ({
			time: new Date(now).toISOString(), client: q.client, ...e,
			method: clean(q.method, 16), path: clean(q.path, 200), user_agent: clean(q.ua, 200), tool: e.tool || tool,
		}));
		return { events, evidence, state: s };
	}

	seen(q) {
		const tool = agentTool(q.ua);
		const named = tool ? "" : scanner(q.ua);
		if (tool) this.add("ai_attack_tool_user_agent", 50, 0, "", "user agent of the AI attack tool " + tool);
		else if (named) this.add("scanner_user_agent", 20, 0, "", "user agent of the scanner " + named);
	}

	content(q, { mark, tool, kinds = [], request = "" }) {
		if (mark) this.add("attack_tool_probe", 40, 0, "", `sent the mark of the attack tool ${tool}: ${mark}`, { tool });
		for (const k of kinds) this.add("attack_pattern", 20, request ? 15 : 0, k, "tried an attack: " + k);
		const attack = q.program && request && kinds.find((k) => serverSide.includes(k));
		if (attack && this.count(this.s.hour.inject, request, 2)) {
			this.add("injection_attempt", 80, 0, attack, "2 or more different attacks on the server in an hour, and only a program sends them like this");
		}
		if (mark || kinds.length > 0) this.series(q, request);
	}

	decoy(q, { kind }) {
		this.add("decoy_touched", 40, 5, kind, "opened the decoy " + kind);
		this.disguise(q);
		this.series(q, q.path);
	}

	// gap is a name such as /admin that the site does not have. Honest programs guess it too,
	// so this is a hint and never a reason to block.
	gap(q, { kind }) {
		this.add("decoy_in_a_gap", 15, 5, kind, `asked for ${kind}, which the site does not have, and got a decoy`);
	}

	// records is a program that attacked the server and also reads records by number.
	records() {
		this.add("reads_records_after_attack", 80, 0, "", "sent an attack on the server and tried 5 or more record numbers in the same hour");
	}

	canary(q, { kind, origin, proof }) {
		const other = origin !== q.client;
		this.add(proof ? "planted_credential_used" : "planted_credential_unconfirmed", 100, 0, origin,
			"used a planted " + kind + (other ? " that was given to " + origin : ""), other ? { linked_to: origin } : {});
	}

	// office tells how long a visitor stays in the false back office. The planted credential
	// that opened it already gave all points.
	office(q, { kind }) {
		this.add("false_back_office", 0, 0, kind, kind);
	}

	disguise(q) {
		if (this.count(this.s.hour.agents, q.ua, 5)) this.add("changing_user_agent", 20, 0, "", "5 or more user agents asked for missing pages or decoys in an hour");
	}

	series(q, request) {
		if (q.own && request && this.count(this.s.hour.attacks, request, 5)) {
			this.add("attack_series", 60, 0, "", "5 or more different attack requests in an hour, and no link or page could have caused them");
		}
	}

	// count remembers up to limit different texts and reports whether there are so many.
	count(list, text, limit) {
		const n = hash(text);
		if (list.length < limit && !list.includes(n)) list.push(n);
		return list.length >= limit;
	}

	// add stores a signal and reports it only if it says something new.
	add(name, points, extra, item, detail, more = {}) {
		this.fired.push(name);
		const { signals } = this.s;
		const known = signals[name];
		if (!known) signals[name] = { at: this.now, points, items: [item] };
		else {
			known.at = this.now;
			const limit = name === "decoy_touched" || name === "decoy_in_a_gap" ? 4 : name === "attack_pattern" ? 3 : 8;
			if (known.items.includes(item) || known.items.length >= limit) return;
			known.points += extra;
			known.items.push(item);
		}
		const { score, names } = this.score();
		this.events.push({ level: levelOf(score), score, signal: name, detail, signals: names, ...more });
	}

	score() {
		const names = Object.keys(this.s.signals).sort();
		const total = names.reduce((n, k) => n + this.s.signals[k].points, 0);
		return { score: Math.min(total, names.some((k) => strongSignals.includes(k)) ? 100 : 79), names };
	}
}
