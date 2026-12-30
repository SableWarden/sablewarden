// The Worker has to decide the same as the Go program. The examples come from there.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";
import { text } from "../src/alert.js";
import { fromHex, Minter, prepare } from "../src/canary.js";
import data from "../src/data.js";
import { Decoys, words } from "../src/decoy.js";
import * as detect from "../src/detect.js";
import { format, parse } from "../src/ip.js";
import { Record } from "../src/record.js";
import { form, withLeak } from "../src/walk.js";

const examples = JSON.parse(readFileSync(new URL("examples.json", import.meta.url)));

const minters = new Map();
const minter = async (secret) => {
	if (!minters.has(secret)) minters.set(secret, await Minter.open(await prepare(fromHex(secret))));
	return minters.get(secret);
};

test("texts", () => {
	for (const x of examples.texts) {
		const text = detect.decode(x.text);
		assert.equal(text, x.decoded);
		assert.deepEqual(detect.attacks(text, false), x.address ?? [], x.text);
		assert.deepEqual(detect.attacks(text, true), x.body ?? [], "body " + x.text);
	}
});

test("user agents and marks of tools", () => {
	for (const x of examples.agents) {
		assert.equal(detect.agentTool(x.ua), x.tool, x.ua);
		assert.equal(detect.scanner(x.ua), x.scanner, x.ua);
		assert.equal(detect.saysModernBrowser(x.ua), x.modern, x.ua);
	}
	for (const x of examples.probes) {
		const found = detect.probe(x.address, new Headers(x.headers ?? {}));
		assert.deepEqual([found?.mark ?? "", found?.tool ?? ""], [x.mark, x.tool], JSON.stringify(x));
	}
});

test("numbers of records", () => {
	for (const [path, shape] of Object.entries(examples.forms)) assert.equal(form(path), shape, path);
	for (const [body, want] of [['{"error":"x"}\n', '{"error":"x","debug":{"a":1}}\n'], [" { } ", ' { "debug":{"a":1}} '], ['{"debug":1}', null], ["[1]", null], ["{broken}", null], ["", null]]) {
		assert.equal(withLeak(body, '{"a":1}', true), want, body);
	}
	assert.equal(withLeak("<p>no</p>", '{"a":1}', false), '<p>no</p>\n<!-- debug: {"a":1} -->\n');
});

test("who sent a request", () => {
	for (const x of examples.requests) {
		const request = { method: x.method, headers: new Headers(x.headers) };
		const { program, own, linked, tool, gap } = detect.judge(request, new URL(x.url));
		assert.deepEqual({ program, own, linked, tool, gap }, { program: x.program, own: x.own, linked: x.linked, tool: x.tool, gap: x.gap }, JSON.stringify(x));
	}
});

test("planted credentials", async () => {
	for (const x of examples.tokens) {
		const m = await minter(x.secret);
		const origin = parse(x.address);
		assert.equal(await m.token(x.kind, origin), x.token);
		for (const around of [x.token, `{"password":"${x.token}"}`, `p=%22${x.token}%22`, `line\\n${x.token}\\n`]) {
			assert.deepEqual(await m.find(around), { kind: x.kind, origin: format(origin) }, around);
		}
		const last = x.token.at(-1);
		assert.equal(await m.find(x.token.slice(0, -1) + (last === "a" ? "b" : "a")), null);
		assert.equal(await m.find(x.token + "a"), null);
	}
});

test("decoys", async () => {
	const sets = new Map();
	const catalog = data.decoy.catalog.map((x) => x.path);
	for (const x of examples.decoys) {
		if (!sets.has(x.secret)) {
			const m = await minter(x.secret);
			sets.set(x.secret, new Decoys(m, "/staff/old-panel", await words(m, "/staff/old-panel"), catalog));
		}
		const d = sets.get(x.secret);
		assert.equal(d.match(x.path), x.name, x.path);
		if (!x.name) continue;
		const answer = await d.serve(x.name, "GET", x.path, parse(x.address));
		const body = Buffer.from(await answer.arrayBuffer());
		assert.equal(body.length, x.length, x.path);
		assert.equal(createHash("sha256").update(body).digest("hex"), x.hash, x.path);
		assert.equal(answer.headers.get("Last-Modified") ?? "", x.date, x.path);
	}
});

test("decoys where the site has nothing", async () => {
	for (const x of examples.gaps) {
		const m = await minter(x.secret);
		const d = new Decoys(m, "/staff/old-panel", await words(m, "/staff/old-panel"), [], ["/api/debug"]);
		const got = await d.gap(x.path, parse(x.address));
		assert.deepEqual(got ?? { name: "", type: "", text: "" }, { name: x.name, type: x.type, text: x.text }, x.path);
	}
});

test("points and blocks", () => {
	for (const [name, steps] of Object.entries(examples.visits)) {
		let state;
		let now = Date.UTC(2026, 11, 1, 9);
		steps.forEach((step, i) => {
			now += step.after * 1000;
			const q = { client: "203.0.113.9", method: step.method, path: step.path, ua: step.ua ?? "", program: !!step.program, own: !!step.own };
			const r = new Record(state && JSON.parse(state));
			const got = r.apply(q, step, now);
			state = JSON.stringify(got.state);
			const key = (e) => JSON.stringify(Object.entries(e).filter(([, v]) => v !== "").sort().map(([k, v]) => [k, k === "time" ? Date.parse(v) : v]));
			assert.deepEqual(got.events.map(key), step.events.map(key), `${name}, step ${i}`);
			assert.equal(got.evidence, step.evidence, `${name}, step ${i}`);
			assert.ok(state.length < 6000, name);
		});
	}
});

test("messages", () => {
	// The last line says what the owner can do, and that differs without a panel.
	const start = (t) => t.split("\n").slice(0, -1);
	for (const x of examples.alerts) {
		assert.deepEqual(start(text(x.event, "en")), start(x.en));
		assert.deepEqual(start(text(x.event, "pl")), start(x.pl));
	}
});
