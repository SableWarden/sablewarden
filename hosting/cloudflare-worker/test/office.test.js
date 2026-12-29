// The false back office without the engine of Cloudflare around it.
import assert from "node:assert/strict";
import test from "node:test";
import { Minter, prepare } from "../src/canary.js";
import { parse } from "../src/ip.js";
import { count, Office, told } from "../src/office.js";

const now = Date.UTC(2026, 11, 1, 12);
const thief = parse("203.0.113.9");
const minter = await Minter.open(await prepare(new Uint8Array(32).fill(7)));
const office = await Office.open(minter, "/staff/panel");

const get = (address, at = now, method = "GET") => {
	const url = new URL("https://shop.example/staff/panel/" + address);
	return office.page(method, url, url.pathname, thief, at);
};

test("only planted credentials open it", async () => {
	const token = await minter.token("db_password", thief);
	const admitted = (headers) => office.admitted(new Request("https://shop.example/", { headers }));
	for (const h of [{ Authorization: "Bearer " + token }, { "X-Api-Key": token }, { Authorization: "Basic " + btoa("admin:" + token) }, { Cookie: `a=b; ${office.cookie}=${token}` }]) assert.ok(await admitted(h), JSON.stringify(h));
	for (const h of [{}, { Authorization: "Bearer nothing" }, { Authorization: "Basic %%%" }, { Cookie: `other=${token}` }, { Cookie: `${office.cookie}=${token.slice(1)}` }]) assert.ok(!(await admitted(h)), JSON.stringify(h));
});

// An attacker who follows links must not find a dead end or a contradiction.
test("every link works and nothing changes", async () => {
	const seen = new Map();
	const paths = new Set();
	for (const todo = [""]; todo.length > 0 && seen.size < 1500; ) {
		const address = todo.shift();
		if (seen.has(address)) continue;
		const { status, text } = await get(address);
		assert.equal(status, 200, address);
		assert.doesNotMatch(text, /undefined|NaN|\[object/, address);
		seen.set(address, text);
		for (const [, to] of text.matchAll(/href="\/staff\/panel\/([^"]*)"/g)) {
			todo.push(to.replaceAll("&amp;", "&"));
			paths.add(to.split("?")[0]);
		}
	}
	assert.ok(seen.size >= 1500);
	assert.ok(paths.size <= 10, `${paths.size} different paths look like a maze`);
	for (const [address, text] of seen) assert.equal((await get(address)).text, text, address);
	for (const address of ["customers?id=5", "orders?id=77", "tickets?id=2050", "api?resource=accounts"]) {
		assert.equal((await get(address, now + 48 * 3600e3)).text, (await get(address)).text, address);
	}
});

test("people differ and the same person is the same everywhere", async () => {
	const { accounts, next_cursor: next } = JSON.parse((await get("api?resource=accounts&cursor=60")).text);
	assert.equal(next, 100);
	assert.equal(new Set(accounts.map((p) => p.password_hash)).size, 40);
	const csv = (await get("exports?job=1756000000&page=2")).text.split("\n");
	assert.equal(csv[1], Object.values(accounts[0]).join(","));
	assert.match(accounts[0].password_hash, /^\$2y\$12\$[./A-Za-z0-9]{53}$/);
});

test("an export takes time", async () => {
	const job = /exports\?job=\d+/.exec((await get("exports", now, "POST")).text)[0];
	const early = await get(job, now + 180e3);
	assert.equal(early.status, 202);
	assert.equal(JSON.parse(early.text).done_percent, 50);
	assert.equal((await get(job + "&page=180", now + 420e3)).text.split("$2y$12$").length, 61);
	assert.equal((await get(job + "&page=181", now + 420e3)).status, 404);
});

test("strange input", async () => {
	const big = "9223372036854775807";
	for (const a of [`customers?page=${big}`, "customers?page=999999", "orders?page=999999", "tickets?page=999999", "log?page=999999", `exports?job=${big}`, "exports?job=1", "api?resource=accounts&cursor=2146999999", "api?resource=x", "api?resource=constructor", "customers?id=-1", "customers?id=99999999", "customers?id=%3Cscript%3E", "x%00"]) {
		const { text } = await get(a);
		assert.ok(text.length < 100e3 && !text.includes("script>"), a);
	}
	for (const a of ["customers?id=1%27", "customers?id=1'", 'orders?id=1"', "log?page=1%5C"]) assert.match((await get(a)).text, /SQL syntax/, a);
});

test("the owner hears about it at 1, 10, 100 and 1000 pages", () => {
	const heard = [];
	for (let pages = 1; pages <= 5000; pages++) if (told({ pages, bytes: pages * 8000 })) heard.push(pages);
	assert.deepEqual(heard, [1, 10, 100, 1000]);
	assert.match(told({ pages: 100, bytes: 800000 }), /about 200 thousand tokens/);
});

test("no page keeps the free plan busy", async () => {
	for (const a of ["customers?page=2", "log", "exports?job=1756000000&page=3", "api?resource=accounts", "orders"]) {
		let best = Infinity; // of five, because other programs use the computer too
		let size;
		for (let i = 0; i < 5; i++) {
			const start = performance.now();
			size = (await get(a)).text.length;
			best = Math.min(best, performance.now() - start);
		}
		assert.ok(best < 5, `${a} took ${best} ms`);
		assert.ok(size > 2000, a);
	}
});

test("the limits of a day", () => {
	const o = {};
	const read = (client, n, at = now) => {
		let done = 0;
		while (done < n && count(o, client, 100, at)) done++;
		return done;
	};
	assert.equal(read("a", 6000), 5000);
	assert.equal(count(o, "a", 0, now), null);
	assert.deepEqual(count(o, "b", 0, now), { pages: 0, bytes: 0 });
	for (const c of ["b", "c", "d"]) assert.equal(read(c, 5000), 5000);
	assert.equal(read("e", 1), 0);
	assert.equal(read("a", 1, now + 24 * 3600e3), 1);
	for (let i = 1; i < 1000; i++) assert.equal(read("x" + i, 1, now + 24 * 3600e3), 1);
	assert.equal(read("one more", 1, now + 24 * 3600e3), 0);
	assert.equal(read("a", 1, now + 24 * 3600e3), 1);
});
