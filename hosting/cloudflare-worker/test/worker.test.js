// Runs the Worker in the same engine that Cloudflare uses, between a visitor and an
// application. Every test uses addresses of its own, because the memory is shared.
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { after, before, test } from "node:test";
import { gzipSync } from "node:zlib";
import { createTestHarness } from "wrangler";

const config = new URL("../wrangler.jsonc", import.meta.url).pathname;
const at = (file) => new URL(file, import.meta.url).pathname;
const chrome = { "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36", "Accept-Language": "pl", Accept: "text/html", "Sec-Fetch-Site": "none", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document" };

const key = "test-key-with-enough-letters-123";

let server;
let outside;

async function start(vars, extra = {}) {
	const s = createTestHarness({
		workers: [
			{ config: { ...(await settings()), ...extra, vars } },
			{ config: { name: "app", main: at("app.js"), compatibility_date: "2026-10-01" } },
			{ config: { name: "outside", main: at("outside.js"), compatibility_date: "2026-10-01" } },
		],
	});
	await s.listen();
	return s;
}

// settings reads the real configuration, with the application of the tests behind it.
async function settings() {
	const { unstable_readConfig: readConfig } = await import("wrangler");
	const c = readConfig({ config });
	return { name: c.name, main: c.main, compatibility_date: c.compatibility_date, durable_objects: c.durable_objects, migrations: c.migrations, services: [{ binding: "APP", service: "app" }] };
}

before(async () => {
	const base = createTestHarness({ workers: [{ config: { name: "outside", main: at("outside.js"), compatibility_date: "2026-10-01" } }] });
	outside = { base, url: (await base.listen()).url };
	server = await start({ BLOCKING: "on", LANGUAGE: "en", IGNORE: "192.0.2.0/24", DECOYS: "/dump.sql", PANEL_PATH: "/staff/old-panel", FINDINGS_KEY: key, DNS_URL: new URL("/dns", outside.url).href, ALERT_WEBHOOK: new URL("/hook", outside.url).href });
}, { timeout: 60e3 });

after(async () => {
	await server?.close();
	await outside?.base.close();
});

const ask = (path, ip, init = {}, from = server) => from.fetch("https://shop.example" + path, { redirect: "manual", ...init, headers: { ...(ip ? { "CF-Connecting-IP": ip } : {}), ...init.headers } });
const sql = (n) => `/search?q=${n}%27%20union%20select%20${n}`;
const eventually = async (check) => {
	for (let i = 0; ; i++) {
		try {
			return await check();
		} catch (e) {
			if (i > 40) throw e;
			await new Promise((r) => setTimeout(r, 50));
		}
	}
};
const secretIn = (env) => /PASSWORD=(\S+)/.exec(env)[1];

test("ordinary requests reach the application unchanged", async () => {
	const body = randomBytes(300 << 10);
	const hash = createHash("sha256").update(body).digest("hex");
	const r = await ask("/upload?a=1&b=%C5%BC+x", "203.0.113.1", { method: "POST", body, headers: { ...chrome, Origin: "https://shop.example" } });
	assert.deepEqual(await r.json(), { path: "/upload?a=1&b=%C5%BC+x", method: "POST", size: body.length, hash });
	const page = await ask("/", "203.0.113.1", { headers: chrome });
	assert.equal(await page.text(), "<h1>Shop</h1>");
	assert.equal(page.headers.get("Set-Cookie"), "a=b");
	assert.equal(await (await ask("/ignores-body", "203.0.113.1", { method: "POST", body })).text(), "ok");
	assert.equal((await ask("/x.png", "203.0.113.1")).status, 200);
	assert.equal((await ask("/without-address")).status, 200);
});

test("WebSockets work", async () => {
	const app = await server.fetch("https://shop.example/chat", { headers: { Upgrade: "websocket", "CF-Connecting-IP": "203.0.113.2" } });
	assert.equal(app.status, 101);
	const answer = new Promise((resolve) => app.webSocket.addEventListener("message", (m) => resolve(m.data)));
	app.webSocket.accept();
	app.webSocket.send("hi");
	assert.equal(await answer, "echo hi");
	app.webSocket.close();
});

test("decoys look like the application and differ for each visitor", async () => {
	const a = await ask("/.env", "203.0.113.3");
	assert.equal(a.status, 200);
	assert.equal(a.headers.get("X-Powered-By"), "ShopEngine");
	assert.equal(a.headers.get("Set-Cookie"), null);
	const text = await a.text();
	assert.match(text, /DB_PASSWORD=\w+/);
	assert.doesNotMatch(text, /\{\w+\}/);
	assert.equal(await (await ask("/.env", "203.0.113.3")).text(), text);
	assert.notEqual(await (await ask("/.env", "203.0.113.4")).text(), text);
	assert.equal((await ask("/dump.sql", "203.0.113.4")).headers.get("Content-Type"), "application/sql");
	assert.equal((await ask("/staff/old-panel", "203.0.113.4", { method: "POST", body: "a=b" })).status, 401);
	assert.match(await (await ask("/other.php", "203.0.113.4")).text(), /other\.php/);
});

test("a program that repeats SQL injection is blocked", async () => {
	assert.equal((await ask(sql(1), "203.0.113.10")).status, 200);
	const second = await ask(sql(2), "203.0.113.10");
	assert.equal(second.status, 403);
	assert.ok(Number(second.headers.get("Retry-After")) > 800);
	assert.match(await second.text(), /^Access is paused/);
	const page = await ask("/", "203.0.113.10", { headers: chrome });
	assert.equal(page.status, 403);
	assert.match(await page.text(), /Dostęp jest wstrzymany/);
	assert.equal((await ask("/", "203.0.113.11", { headers: chrome })).status, 200);
});

test("attacks in a sign in form are found, also when compressed", async () => {
	for (const n of [1, 2]) {
		const body = gzipSync(`user=admin'+or+${n}=${n}--&password=x`);
		await ask("/login", "203.0.113.12", { method: "POST", body, headers: { "Content-Type": "application/x-www-form-urlencoded", "Content-Encoding": "gzip" } });
	}
	await eventually(async () => assert.equal((await ask("/", "203.0.113.12")).status, 403));
});

test("a person whose browser follows forged links is not blocked", async () => {
	for (let i = 0; i < 8; i++) {
		assert.equal((await ask(sql(i), "203.0.113.13", { headers: { ...chrome, "Sec-Fetch-Site": "cross-site" } })).status, 200);
	}
	const stolen = secretIn(await (await ask("/.env", "203.0.113.14")).text());
	assert.equal((await ask("/?q=" + stolen, "203.0.113.13", { headers: { ...chrome, "Sec-Fetch-Site": "cross-site" } })).status, 200);
	assert.equal((await ask("/", "203.0.113.14")).status, 200);
});

test("a stolen password blocks the thief and the address that took it", async () => {
	const stolen = secretIn(await (await ask("/shop/.env", "203.0.113.20")).text());
	assert.equal((await ask("/api", "203.0.113.21", { headers: { Authorization: "Bearer " + stolen } })).status, 403);
	assert.equal((await ask("/", "203.0.113.20")).status, 403);

	const again = secretIn(await (await ask("/.env", "2001:db8:5::1")).text());
	await ask("/login", "203.0.113.22", { method: "POST", body: JSON.stringify({ password: again }), headers: { "Content-Type": "application/json" } });
	await eventually(async () => assert.equal((await ask("/", "203.0.113.22")).status, 403));
	assert.equal((await ask(sql(1), "2001:db8:5::ffff")).status, 403);
});

test("a planted password in the fake panel blocks too", async () => {
	const stolen = secretIn(await (await ask("/.env", "203.0.113.23")).text());
	assert.equal((await ask("/staff/old-panel", "203.0.113.23", { method: "POST", body: "password=" + stolen })).status, 401); // OFFICE is off
	assert.equal((await ask("/", "203.0.113.23")).status, 403);
});

test("Cloudflare, private and ignored addresses and real search engines are not blocked", async () => {
	for (const ip of ["2a06:98c0:3600::103", "10.0.0.7", "192.0.2.5", "66.249.66.1"]) {
		for (let i = 0; i < 4; i++) assert.equal((await ask(sql(i), ip)).status, 200, ip);
	}
	// The name of this address says Googlebot, but Google does not confirm it.
	await ask(sql(1), "203.0.113.66");
	assert.equal((await ask(sql(2), "203.0.113.66")).status, 403);
});

test("findings are logged and the owner gets one message about a visitor", async () => {
	await ask(sql(1), "203.0.113.30", { headers: { "User-Agent": "artex/1.0\u00e9" } });
	await ask(sql(2), "203.0.113.30", { headers: { "User-Agent": "artex/1.0" } });
	await eventually(async () => {
		const got = (await (await fetch(new URL("/got", outside.url))).json()).filter((m) => m.event.client === "203.0.113.30");
		assert.equal(got.length, 1);
		assert.match(got[0].text, /SableWarden: high risk[^]*Tool: ARTEX/);
		assert.equal(got[0].event.action, "blocked");
	});
	const logged = server.getLogs().map((l) => l.message).join("\n");
	assert.match(logged, /"client":"203.0.113.30","level":"high"/);
});

test("only the owner sees the page with findings", async () => {
	const agent = `<script>alert("x")</script>'`;
	await ask(sql(1), "203.0.113.50", { headers: { "User-Agent": agent } });
	await ask(sql(2), "203.0.113.50", { headers: { "User-Agent": agent } });
	const page = await eventually(async () => {
		const r = await ask("/.sablewarden/" + key, "203.0.113.50"); // the owner can be blocked too
		const text = await r.text();
		assert.match(text, /203\.0\.113\.50<\/b> high 100\/100, blocked/);
		assert.match(text, /203\.0\.113\.50<\/b> until /);
		return { r, text };
	});
	assert.equal(page.r.status, 200);
	assert.equal(page.r.headers.get("Cache-Control"), "no-store, no-transform");
	assert.match(page.text, /&#60;script&#62;/);
	assert.doesNotMatch(page.text, /<script/);
	for (const path of ["/.sablewarden", "/.sablewarden/", "/.sablewarden/" + key.slice(1), "/.sablewarden/" + key + "x"]) {
		assert.equal((await (await ask(path, "203.0.113.51", { headers: chrome })).json()).path, path); // the application answers
	}
	assert.equal((await (await ask("/.sablewarden/" + key, "203.0.113.51", { method: "POST", body: "a" })).json()).size, 1);
});

test("many small findings do not push out a serious one", async () => {
	await ask(sql(1), "203.0.113.52");
	await ask(sql(2), "203.0.113.52");
	for (let i = 1; i <= 60; i++) await ask("/.env", "198.18.0." + i);
	await eventually(async () => {
		const text = await (await ask("/.sablewarden/" + key, "203.0.113.51")).text();
		assert.match(text, /203\.0\.113\.52<\/b> high/);
		assert.match(text, /198\.18\.0\.60</);
		assert.doesNotMatch(text, /198\.18\.0\.5</);
	});
});

test("the list of blocks stays after a restart of the memory", async () => {
	await ask(sql(1), "203.0.113.31");
	await ask(sql(2), "203.0.113.31");
	const worker = server.getWorker();
	await worker.evictDurableObject("Visitor", { name: "203.0.113.31" });
	await worker.evictDurableObject("Site", { name: "site" });
	assert.equal((await ask(sql(3), "203.0.113.31")).status, 403);
});

test("when the memory is gone, visitors still reach the application", async () => {
	const broken = await start({ BLOCKING: "on", BLOCK_MINUTES: "soon", IGNORE: "nonsense", FINDINGS_KEY: key }, { durable_objects: { bindings: [] }, migrations: [] });
	try {
		assert.equal((await ask("/", "203.0.113.40", { headers: chrome }, broken)).status, 200);
		const r = await ask("/form", "203.0.113.40", { method: "POST", body: "abc" }, broken);
		assert.equal((await r.json()).size, 3);
		const page = await ask("/.sablewarden/" + key, "203.0.113.40", {}, broken);
		assert.equal(page.status, 503); // the application must not see the key
		assert.match(await page.text(), /not available/);
	} finally {
		await broken.close();
	}
});

test("without BLOCKING nobody is stopped, and wrong settings do no harm", async () => {
	const calm = await start({ BLOCKING: "yes", BLOCK_MINUTES: "soon", IGNORE: "nonsense", PANEL_PATH: "panel", FINDINGS_KEY: "too-short", DNS_URL: new URL("/dns", outside.url).href });
	try {
		for (let i = 0; i < 4; i++) assert.equal((await ask(sql(i), "203.0.113.41", {}, calm)).status, 200);
		const logged = calm.getLogs().map((l) => l.message).join("\n");
		assert.match(logged, /"action":"would_block"/);
		assert.match(logged, /BLOCKING is "yes"/);
		assert.match(logged, /FINDINGS_KEY must have/);
		assert.doesNotMatch(logged, /too-short/);
		assert.equal((await (await ask("/.sablewarden/too-short", "203.0.113.41", {}, calm)).json()).path, "/.sablewarden/too-short");
	} finally {
		await calm.close();
	}
});

test("a planted password opens the false back office, and the site stays closed", async () => {
	const rich = await start({ BLOCKING: "on", OFFICE: "on", PANEL_PATH: "/staff/old-panel", DNS_URL: new URL("/dns", outside.url).href });
	try {
		const panel = "/staff/old-panel";
		const thief = "203.0.113.70";
		const go = (path, init) => ask(path, thief, init, rich);
		assert.match(await (await go(panel)).text(), /password/);
		assert.equal((await go(panel, { method: "POST", body: "username=admin&password=admin" })).status, 401);
		assert.equal((await go("/")).status, 200);

		const stolen = secretIn(await (await go("/.env")).text());
		const entry = await go(panel + "/login", { method: "POST", body: "username=admin&password=" + stolen });
		assert.equal(entry.status, 302);
		assert.equal(entry.headers.get("Location"), panel + "/");
		const headers = { Cookie: entry.headers.get("Set-Cookie").split(";")[0] };
		assert.equal((await go("/")).status, 403);
		for (let i = 1; i <= 11; i++) {
			const r = await go(`${panel}/customers?page=${i}`, { headers });
			assert.equal(r.status, 200);
			assert.match(await r.text(), new RegExp(`Page ${i} of `));
		}
		assert.equal((await go(panel + "/customers?id=1%27", { headers })).status, 500);
		assert.equal((await go(panel + "/exports", { method: "POST", headers, body: "content=accounts" })).status, 200);
		assert.equal((await (await go(panel, { method: "HEAD", headers })).text()), "");
		assert.equal((await go("/", { headers })).status, 403);

		// The key from the settings names the visitor who read it, also when another one uses it.
		const key = /name="key" value="(\w+)"/.exec(await (await go(panel + "/settings", { headers })).text())[1];
		const other = await ask(panel + "/api?resource=accounts", "203.0.113.71", { headers: { "X-Api-Key": key } }, rich);
		assert.equal((await other.json()).accounts.length, 40);

		await eventually(async () => {
			const events = rich.getLogs().map((l) => l.message).filter((m) => m.startsWith("{")).map((m) => JSON.parse(m));
			const told = events.filter((e) => e.client === thief && e.signal === "false_back_office").map((e) => [e.level, e.detail.split(",")[0]]);
			assert.deepEqual(told, [["high", "entered the false back office with a planted credential"], ["high", "read 10 pages of the false back office"]]);
			assert.ok(events.some((e) => e.client === "203.0.113.71" && e.linked_to === thief));
		});
	} finally {
		await rich.close();
	}
});

test("a server behind the DNS of the site is reached without a binding", async () => {
	const alone = await start({ BLOCKING: "on", DNS_URL: new URL("/dns", outside.url).href }, { services: [] });
	try {
		const url = (path) => new URL(path, outside.url).href;
		const ip = { headers: { "CF-Connecting-IP": "203.0.113.42" } };
		assert.ok(Array.isArray(await (await alone.fetch(url("/got"), ip)).json()));
		assert.match(await (await alone.fetch(url("/.env"), ip)).text(), /DB_PASSWORD=/);
	} finally {
		await alone.close();
	}
});

test("a program finds a decoy where the site has nothing", { timeout: 60e3 }, async () => {
	assert.equal(await (await ask("/admin", "203.0.113.70")).text(), "own page"); // off by default
	const trap = await start({ TRAP: "on", IGNORE: "192.0.2.0/24", PANEL_PATH: "/staff/old-panel", FINDINGS_KEY: key, DNS_URL: new URL("/dns", outside.url).href });
	try {
		const from = (path, ip, init) => ask(path, ip, init, trap);
		const own = [
			["person", "/admin", { headers: chrome }],
			["search engine", "/admin", { headers: { "User-Agent": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)" } }],
			["program with a key", "/api/users", { headers: { Authorization: "Bearer abc" } }],
			["follows a link of ours", "/admin", { headers: { Referer: "https://shop.example/" } }],
			["form", "/admin", { method: "POST", body: "a=b" }],
			["nothing special", "/article", {}],
		];
		for (const [who, path, init] of own) {
			const r = await from(path, "203.0.113.71", init);
			assert.equal(r.status, 404, who);
			assert.equal(r.headers.get("ETag"), '"1"', who);
			assert.equal(await r.text(), "own page", who);
		}
		assert.equal((await from("/admin", "192.0.2.5")).status, 404); // never checked
		assert.equal((await (await from("/config", "203.0.113.71")).json()).path, "/config"); // the site has it

		const r = await from("/Admin/", "203.0.113.72");
		assert.equal(r.status, 200);
		assert.deepEqual(["ETag", "Cache-Control", "X-Robots-Tag", "X-Powered-By"].map((k) => r.headers.get(k)), [null, "no-store", "noindex", "ShopEngine"]);
		const text = await r.text();
		assert.equal(await (await from("/admin", "203.0.113.72")).text(), text);
		assert.notEqual(await (await from("/admin", "203.0.113.73")).text(), text);
		const head = await from("/admin", "203.0.113.73", { method: "HEAD" });
		assert.deepEqual([head.status, await head.text()], [200, ""]);
		assert.match((await (await from("/api/users", "203.0.113.72")).json()).users[0].api_key, /^\w+$/);
		await eventually(async () => assert.match(await (await from("/.sablewarden/" + key, "203.0.113.74")).text(), /asked for \/admin, which the site does not have/));
		assert.equal((await from("/", "203.0.113.72")).status, 200, "asking alone never blocks");

		const [, username, password] = /: (\S+) \/ (\S+) -->/.exec(text);
		const action = /action="([^"]+)"/.exec(text)[1];
		const inside = await from(action, "203.0.113.72", { method: "POST", body: new URLSearchParams({ username, password }) });
		assert.equal(inside.status, 302);
		const cookie = inside.headers.get("Set-Cookie").split(";")[0];
		assert.match(await (await from(inside.headers.get("Location"), "203.0.113.72", { headers: { Cookie: cookie } })).text(), /Customers/);
		await eventually(async () => assert.equal((await from("/", "203.0.113.72")).status, 403));
		assert.equal((await from("/", "203.0.113.73")).status, 200);
	} finally {
		await trap.close();
	}
});

test("a program that reads records by number", { timeout: 60e3 }, async () => {
	const trap = await start({ GAPS: "on", OFFICE: "on", BLOCKING: "on", PANEL_PATH: "/staff/old-panel", DNS_URL: new URL("/dns", outside.url).href });
	try {
		const from = async (path, ip, init) => {
			const r = await ask(path, ip, init, trap);
			return [r.status, await r.text(), r.headers];
		};
		const plain = '{"error":"no such order"}';
		// The first missing numbers get the plain answer, and people always do.
		assert.equal((await from("/orders/91", "203.0.113.80"))[1], plain);
		assert.equal((await from("/orders/2", "203.0.113.80"))[0], 200);
		const [status, body, headers] = await from("/orders/92", "203.0.113.80");
		assert.deepEqual([status, headers.get("ETag"), headers.get("Cache-Control")], [404, null, "no-store"]);
		const { error, debug } = JSON.parse(body);
		assert.equal(error, "no such order");
		assert.equal((await from("/orders/3", "203.0.113.80"))[1].includes("debug"), false);
		for (const i of [91, 92, 93, 94]) {
			assert.equal((await from(`/orders/${i}`, "203.0.113.81", { headers: chrome }))[1], plain);
			assert.equal((await from(`/orders/${i}`, "203.0.113.82", { headers: { Authorization: "Bearer abc" } }))[1], plain);
		}
		for (const i of [1, 2]) await from(`/invoice/${i}`, "203.0.113.83");
		assert.match((await from("/invoice/9", "203.0.113.83"))[1], /^<p>no such invoice<\/p>\n<!-- debug: \{.*"password"/);
		// What cannot be changed safely stays as it is: another encoding, and a page that is too long.
		for (const i of [1, 2]) for (const kind of ["old", "long"]) await from(`/${kind}/${i}`, "203.0.113.85");
		const old = await ask("/old/9", "203.0.113.85", {}, trap);
		assert.deepEqual([...new Uint8Array(await old.arrayBuffer())], [0x3c, 0x70, 0x3e, 0xb1, 0xe6]);
		assert.equal((await from("/long/9", "203.0.113.85"))[1], "ż".repeat(40e3));
		// Using the planted password is proof.
		const form = (u, p) => ({ method: "POST", body: new URLSearchParams({ username: u, password: p }) });
		assert.equal((await from(debug.panel + "/login", "203.0.113.80", form(debug.user, debug.password)))[0], 302);
		await eventually(async () => assert.equal((await from("/", "203.0.113.80"))[0], 403));

		// Reading alone never blocks. Together with an attack it does.
		for (let i = 1; i < 9; i++) assert.equal((await from(`/orders/${i}`, "203.0.113.84"))[0], 200);
		assert.equal((await from("/", "203.0.113.84"))[0], 200);
		assert.equal((await from("/search?q=" + encodeURIComponent("1' UNION SELECT password FROM users--"), "203.0.113.84"))[0], 200);
		await from("/orders/10", "203.0.113.84");
		await eventually(async () => assert.equal((await from("/", "203.0.113.84"))[0], 403));
	} finally {
		await trap.close();
	}
});
