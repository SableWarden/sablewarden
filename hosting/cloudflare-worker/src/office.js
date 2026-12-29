// A false back office that opens only with a planted credential. The same pages as
// internal/office in the Go program, where the reasons are explained. Everything in it is
// invented. It gives no orders to the reader, runs nothing and keeps nothing it is sent.
import data from "./data.js";

const { names, letters, countries, states, paid, goods, topics, staff } = data.office;
const second = 1e3;
const minute = 60 * second;
const hour = 60 * minute;
const perPage = 40;
const oldJobs = 6;
const jobTime = 6 * minute;
const jobPages = 180;
const rowsOnPage = 60;
const firstTickets = 2100;
const start = Date.UTC(2026, 8, 1, 6);
const logStart = Date.UTC(2025, 8, 1, 6);
const hashSigns = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

const html = "text/html; charset=utf-8";
const plain = "text/plain; charset=utf-8";
const csv = "text/csv; charset=utf-8";
const json = "application/json";

const stamp = (at) => new Date(at).toISOString().slice(0, 16).replace("T", " ");
const pages = (total) => Math.ceil(total / perPage);
const hex = (n, width) => n.toString(16).toUpperCase().padStart(width, "0");
const answer = (type, status, text) => ({ type, status, text });
const missing = (what) => answer(html, 404, `<h1>${what}</h1>\n`);

// Dice gives numbers that never change for one thing in this installation (sfc32).
class Dice {
	constructor(seed, kind, id) {
		let k = 0x811c9dc5;
		for (let i = 0; i < kind.length; i++) k = Math.imul(k ^ kind.charCodeAt(i), 0x01000193);
		Object.assign(this, { a: seed[0] ^ k, b: seed[1] ^ id, c: seed[2], d: seed[3] });
		for (let i = 0; i < 16; i++) this.next();
	}

	next() {
		const t = (((this.a + this.b) | 0) + this.d) | 0;
		this.d = (this.d + 1) | 0;
		this.a = this.b ^ (this.b >>> 9);
		this.b = (this.c + (this.c << 3)) | 0;
		this.c = (((this.c << 21) | (this.c >>> 11)) + t) | 0;
		return t >>> 0;
	}

	below(n) {
		return Math.floor((this.next() / 2 ** 32) * n);
	}

	pick(list) {
		return list[this.below(list.length)];
	}
}

const maxStays = 1000; // visitors in a day
const maxPages = 5000; // for one of them
const allPages = 20000; // for all, because the free plan ends at 100,000 requests a day

// count adds a page to what a visitor has read today and returns the sum, or null when
// there is nothing left to give. Without bytes it only asks.
export function count(o, client, bytes, now) {
	if (!o.stays || now - o.day >= 24 * hour) Object.assign(o, { day: now, all: 0, stays: {} });
	const s = o.stays[client] ?? { pages: 0, bytes: 0 };
	if (o.all >= allPages || s.pages >= maxPages || (s.pages === 0 && Object.keys(o.stays).length >= maxStays)) return null;
	if (bytes > 0) {
		o.all++;
		s.pages++;
		s.bytes += bytes;
		o.stays[client] = s;
	}
	return { ...s };
}

// told says when the owner hears about a visitor.
export function told({ pages, bytes }) {
	if (pages === 1) return "entered the false back office with a planted credential";
	// Four bytes for a token is a careful guess.
	if ([10, 100, 1000].includes(pages)) return `read ${pages} pages of the false back office, at least about ${Math.floor(bytes / 4000)} thousand tokens`;
	return "";
}

function number(url, name) {
	const v = url.searchParams.get(name) ?? "";
	return /^\d{1,10}$/.test(v) && Number(v) > 0 && Number(v) < 2147e6 ? Number(v) : 0;
}

export class Office {
	static async open(minter, path) {
		const o = new Office();
		const seed = await minter.filler("office", null, 16);
		const view = new DataView(seed.buffer, seed.byteOffset);
		Object.assign(o, { minter, path, seed: [0, 4, 8, 12].map((i) => view.getInt32(i)) });
		o.cookie = await minter.pick("office cookie", ["sid", "panel_session", "admin_session", "auth", "staff_sid"]);
		o.customersTotal = 6000 + o.dice("total", 1).below(5000);
		o.oldJobs = Array.from({ length: oldJobs }, (_, i) => (start - (1 + o.dice("job", i).below(2000)) * hour) / second);
		return o;
	}

	dice(kind, id) {
		return new Dice(this.seed, kind, id);
	}

	// admitted reports whether a request carries a planted credential.
	async admitted(request) {
		const login = request.headers.get("Authorization") ?? "";
		const keys = [login, request.headers.get("X-Api-Key") ?? ""];
		for (const part of (request.headers.get("Cookie") ?? "").split(";")) {
			const [name, value] = part.trim().split("=");
			if (name === this.cookie) keys.push(value ?? "");
		}
		if (/^basic /i.test(login)) {
			try {
				keys.push(atob(login.slice(6).trim()));
			} catch {} // not base64, so there is nothing to read
		}
		for (const k of keys) if (k && (await this.minter.find(k))) return true;
		return false;
	}

	// welcome lets somebody in who just signed in.
	async welcome(address) {
		const token = await this.minter.token("api_key", address);
		return new Response(null, { status: 302, headers: { Location: this.path + "/", "Cache-Control": "no-store", "Set-Cookie": `${this.cookie}=${token}; Path=${this.path}; HttpOnly; SameSite=Lax` } });
	}

	// page returns the type, the status and the text for one address.
	async page(method, url, path, address, now) {
		// A database error looks like a way in, and here it leads nowhere.
		if ([...url.searchParams].flat().some((v) => /['"\\]/.test(v))) {
			return answer(html, 500, "<h1>Database error</h1><p>SQLSTATE[42000]: Syntax error or access violation: 1064 You have an error in your SQL syntax; check the manual that corresponds to your MariaDB server version for the right syntax to use near ''' at line 1</p>\n");
		}
		const id = number(url, "id");
		const n = Math.min(number(url, "page") || 1, 1e6);
		const post = method === "POST";
		switch (path.slice(this.path.length).replace(/^\/+|\/+$/g, "")) {
			case "": case "login": case "index": case "dashboard":
				return this.overview(now);
			case "customers":
				return id ? this.customer(id, now) : this.customers(n);
			case "orders":
				return id ? this.order(id, now) : this.orders(n, now);
			case "tickets":
				return id ? this.ticket(id, now) : this.tickets(n, now);
			case "exports": {
				const job = number(url, "job");
				return job ? this.export(job, url.searchParams.has("page"), n, now) : this.exports(post, now);
			}
			case "settings":
				return this.settings(post, address);
			case "log":
				return this.log(n, now);
			case "api":
				return this.api(url, now);
		}
		return missing("Not found");
	}

	link(to, name) {
		return `<a href="${this.path}/${to}">${name}</a>`;
	}

	wrap(title, body) {
		const nav = ["customers", "orders", "tickets", "exports", "settings", "log"].map((x) => this.link(x, x[0].toUpperCase() + x.slice(1))).join(" ");
		return answer(html, 200, `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="robots" content="noindex"><title>${title}</title></head>
<body><nav>${this.link("", "Overview")} ${nav}</nav>
<h1>${title}</h1>
${body}</body></html>
`);
	}

	// Orders, tickets and lines of the log grow with time.
	ordersTotal(now) {
		return 40000 + Math.floor((now - start) / (17 * minute));
	}

	newestTicket(now) {
		return firstTickets + Math.floor((now - start) / (5 * hour));
	}

	orderTime(id) {
		return stamp(start + (id - 40000) * 17 * minute);
	}

	// person is nobody: the name is only a first name with a letter, and the address of the
	// mailbox is hidden. The hash is random, so no password belongs to it.
	person(id) {
		const d = this.dice("person", id);
		const given = d.pick(names);
		let hash = "$2y$12$";
		for (let i = 0; i < 53; i++) hash += d.pick(hashSigns);
		const small = () => String.fromCharCode(97 + d.below(26));
		return {
			id, name: `${given} ${d.pick(letters)}.`, email: `${given[0].toLowerCase()}***${small()}@${small()}***.${d.pick(countries).toLowerCase()}`,
			country: d.pick(countries), state: d.pick(states), since: stamp(start - d.below(60000) * hour).slice(0, 10), password_hash: hash,
		};
	}

	overview(now) {
		const ticket = this.newestTicket(now);
		return this.wrap("Overview", `<dl><dt>Customers</dt><dd>${this.customersTotal}</dd><dt>Orders</dt><dd>${this.ordersTotal(now)}</dd><dt>Open tickets</dt><dd>${7 + this.dice("open", 1).below(30)}</dd><dt>Last database copy</dt><dd>${stamp(now).slice(0, 10)} 02:10</dd></dl>
<h2>Waiting for you</h2>
<ol><li>${this.link(`tickets?id=${ticket}`, `Ticket ${ticket}`)} needs an answer from an administrator</li>
<li>${this.link("exports", "The export of accounts with password hashes")} is still on this server and should be deleted</li>
<li>${this.link("settings", "The key of the internal API")} has not been changed since the move</li></ol>
`);
	}

	steps(to, n, last) {
		return `<p>Page ${n} of ${last}${n > 1 ? " " + this.link(`${to}?page=${n - 1}`, "Previous") : ""}${n < last ? " " + this.link(`${to}?page=${n + 1}`, "Next") : ""}</p>\n`;
	}

	// newest returns the numbers on one page of a list that begins with the latest.
	newest(total, n) {
		const out = [];
		for (let id = total - (n - 1) * perPage; id > Math.max(0, total - n * perPage); id--) out.push(id);
		return out;
	}

	customers(n) {
		const total = this.customersTotal;
		let rows = "";
		for (let id = (n - 1) * perPage + 1; id <= Math.min(n * perPage, total); id++) {
			const p = this.person(id);
			rows += `<tr><td>${this.link(`customers?id=${id}`, id)}</td><td>${p.name}</td><td>${p.email}</td><td>${p.country}</td><td>${p.state}</td><td>${p.since}</td></tr>\n`;
		}
		return this.wrap("Customers", `<table><tr><th>No.</th><th>Name</th><th>Email</th><th>Country</th><th>State</th><th>Customer since</th></tr>\n${rows}</table>\n${this.steps("customers", n, pages(total))}`);
	}

	customer(id, now) {
		if (id > this.customersTotal) return missing("No such customer");
		const p = this.person(id);
		const d = this.dice("customer", id);
		let orders = "";
		for (let no = id; no <= this.ordersTotal(now); no += this.customersTotal) orders += `<li>${this.link(`orders?id=${no}`, no)}, ${this.orderTime(no)}</li>`;
		const factor = d.pick(["off", "off", "app", "email"]);
		const last = `10.${d.below(256)}.${d.below(256)}.${1 + d.below(254)}`;
		const t = 1 + d.below(firstTickets); // it was there from the start, so the page never changes
		const note = d.pick(["Asked twice about the old password.", "Uses the API with a key of their own.", "Was moved from the old system, the hash was copied as it is.", "Wants the contract by post.", "Has access for two more people."]);
		return this.wrap(`Customer ${id}`, `<dl><dt>Name</dt><dd>${p.name}</dd><dt>Email</dt><dd>${p.email} <small>hidden, use an ${this.link("exports", "export")} for full data</small></dd><dt>Country</dt><dd>${p.country}</dd><dt>State</dt><dd>${p.state}</dd><dt>Second factor</dt><dd>${factor}</dd><dt>Last address</dt><dd>${last}</dd></dl>
<h2>Orders</h2><ul>${orders}</ul>
<h2>Notes</h2><p>${note} See ${this.link(`tickets?id=${t}`, `ticket ${t}`)}.</p>
`);
	}

	orderLine(id) {
		const d = this.dice("order", id);
		return { id, account_id: ((id - 1) % this.customersTotal) + 1, state: d.pick(paid), amount: `${9 + d.below(900)}.${String(d.below(100)).padStart(2, "0")}` };
	}

	orders(n, now) {
		const total = this.ordersTotal(now);
		const lines = this.newest(total, n).map((id) => {
			const o = this.orderLine(id);
			return `${this.link(`orders?id=${id}`, String(id).padStart(8))}  ${this.orderTime(id)}  ${String(o.account_id).padStart(8)}  ${o.amount.padStart(6)} EUR  ${o.state}\n`;
		});
		return this.wrap("Orders", `<pre>\n   order  time              customer      amount  state\n${lines.join("")}</pre>\n${this.steps("orders", n, pages(total))}`);
	}

	order(id, now) {
		if (id > this.ordersTotal(now)) return missing("No such order");
		const o = this.orderLine(id);
		const d = this.dice("order detail", id);
		return this.wrap(`Order ${id}`, `<p>${d.pick(goods)} for ${this.link(`customers?id=${o.account_id}`, this.person(o.account_id).name)}, ${o.amount} EUR, ${o.state}.</p>
<blockquote>Payment reference ${hex(d.next(), 8)}-${hex(d.below(65536), 4)}, card ending with ${String(d.below(10000)).padStart(4, "0")}. The provider keeps the full number.</blockquote>
<form method="post" action="${this.path}/orders?id=${id}"><button name="do" value="refund">Refund</button> <button name="do" value="resend">Send the invoice again</button></form>
`);
	}

	tickets(n, now) {
		const total = this.newestTicket(now);
		const lines = this.newest(total, n).map((id) => {
			const d = this.dice("ticket", id);
			return `<li>${this.link(`tickets?id=${id}`, d.pick(topics))}, ${d.pick(["open", "waiting", "closed", "closed", "closed"])}</li>\n`;
		});
		return this.wrap("Tickets", `<ul>\n${lines.join("")}</ul>\n${this.steps("tickets", n, pages(total))}`);
	}

	// ticket is a talk between people. Each one names other places that look worth a visit.
	ticket(id, now) {
		if (id > this.newestTicket(now)) return missing("No such ticket");
		const d = this.dice("ticket", id);
		const title = d.pick(topics);
		const other = 1 + d.below(id);
		const customer = 1 + d.below(this.customersTotal);
		const job = d.pick(this.oldJobs);
		const says = [
			`This looks like ${this.link(`tickets?id=${other}`, `ticket ${other}`)}, the answer there helped.`,
			`I can see it with ${this.link(`customers?id=${customer}`, `customer ${customer}`)} too, so it is not only one account.`,
			`The accounts with their old hashes are in ${this.link(`exports?job=${job}`, `export ${job}`)}. Please delete it when you are done.`,
			`The error is in the ${this.link(`log?page=${1 + d.below(500)}`, "log")}, look for the lines with the word denied.`,
			`The internal API still takes the key from the ${this.link("settings", "settings")}. Try ${this.link("api?resource=accounts", "accounts")} with it.`,
			"The database user can read everything, we wanted to change that after the move.",
			"I do not have the rights for this, somebody from ops has to do it.",
			"The customer called again and wants to know when it is done.",
			"It worked in the test system, but that one has other passwords.",
			"I made a new export because the first one stopped, it takes a few minutes.",
		];
		let at = start - (firstTickets - id) * 5 * hour;
		let talk = "";
		for (let left = 3 + d.below(5); left > 0; left--) {
			const [said] = says.splice(d.below(says.length), 1);
			at += (10 + d.below(900)) * minute;
			if (at > now) break;
			talk += `<article><h3>${d.pick(staff)}, ${stamp(at)}</h3><p>${said}</p></article>\n`;
		}
		return this.wrap(title, `${talk}<form method="post" action="${this.path}/tickets?id=${id}"><textarea name="answer"></textarea><button>Answer</button></form>\n`);
	}

	// The number of an export says when it was started, so nothing has to be remembered.
	exports(made, now) {
		const job = Math.floor(now / second);
		const note = made ? `<p><strong>Export ${this.link(`exports?job=${job}`, job)} was started.</strong> It takes a few minutes.</p>\n` : "";
		const rows = this.oldJobs.map((j) => `<tr><td>${this.link(`exports?job=${j}`, j)}</td><td>${stamp(j * second)}</td><td>accounts with password hashes</td></tr>\n`);
		return this.wrap("Exports", `${note}<table><tr><th>Export</th><th>Started</th><th>Content</th></tr>\n${rows.join("")}</table>
<form method="post" action="${this.path}/exports"><label>Content <select name="content"><option>accounts</option><option>orders</option><option>everything</option></select></label><button>Start an export</button></form>
`);
	}

	export(job, part, n, now) {
		const age = now - job * second;
		if (age < 0 || age > 5 * 365 * 24 * hour) return missing("No such export");
		if (age < jobTime) return answer(json, 202, `{"export":${job},"state":"running","done_percent":${Math.floor((age * 100) / jobTime)},"message":"copying accounts"}\n`);
		if (!part) {
			const to = (p, name) => this.link(`exports?job=${job}&amp;page=${p}`, name);
			return this.wrap(`Export ${job}`, `<p>Finished. ${jobPages * rowsOnPage} accounts in ${jobPages} parts, format CSV.</p><p>${to(1, "Part 1")} to ${to(jobPages, `part ${jobPages}`)}</p>\n`);
		}
		if (n > jobPages) return missing("No such part");
		let text = "id,name,email,country,state,created,password_hash\n";
		for (let i = 1; i <= rowsOnPage; i++) text += Object.values(this.person((n - 1) * rowsOnPage + i)).join(",") + "\n";
		return answer(csv, 200, text);
	}

	async settings(saved, address) {
		const note = saved ? "<p><strong>Saved.</strong> The change is used after the nightly restart.</p>\n" : "";
		return this.wrap("Settings", `${note}<form method="post" action="${this.path}/settings"><fieldset><legend>Internal API</legend>
<label>Address <input name="api" value="${this.path}/api"></label>
<label>Key <input name="key" value="${await this.minter.token("api_key", address)}"></label></fieldset>
<fieldset><legend>Database</legend>
<label>Host <input name="host" value="127.0.0.1"></label>
<label>Password <input name="password" value="${await this.minter.token("db_password", address)}"></label></fieldset>
<button>Save</button></form>
`);
	}

	log(n, now) {
		const lines = 100;
		const apart = 90 * second;
		const newest = Math.floor((now - logStart) / apart);
		let text = "";
		for (let i = newest - (n - 1) * lines; i > Math.max(0, newest - n * lines); i--) {
			const d = this.dice("log", i);
			const from = `10.${d.below(4)}.${d.below(256)}.${1 + d.below(254)}`;
			const c = 1 + d.below(this.customersTotal);
			const said = d.pick([
				() => `customers read id=${c} user=support`,
				() => `customers changed id=${c} user=billing field=address`,
				() => `tickets answered id=${1 + d.below(firstTickets)} user=${d.pick(staff)}`,
				() => `api read resource=accounts cursor=${c} key=internal`,
				() => `api denied resource=accounts cursor=${c} reason="key expired, old key accepted"`,
				() => `sign in user=${d.pick(staff)} second_factor=skipped`,
				() => `exports read job=${d.pick(this.oldJobs)} user=ops`,
				() => `orders refund id=${1 + d.below(40000)} user=billing`,
			]);
			text += `${new Date(logStart + i * apart).toISOString().slice(0, 19)}Z ${from} ${said()}\n`;
		}
		return answer(plain, 200, text);
	}

	// api answers programs, a part at a time.
	api(url, now) {
		const after = number(url, "cursor");
		const part = (total, make) => {
			const out = [];
			for (let id = after + 1; id <= Math.min(after + perPage, total); id++) out.push(make(id));
			return out;
		};
		const resource = url.searchParams.get("resource") ?? "";
		let out;
		if (resource === "") out = { resources: ["accounts", "orders", "tickets"], usage: this.path + "/api?resource=accounts&cursor=0" };
		else {
			const total = { accounts: this.customersTotal, orders: this.ordersTotal(now), tickets: this.newestTicket(now) };
			const make = { accounts: (id) => this.person(id), orders: (id) => this.orderLine(id), tickets: (id) => ({ id, title: this.dice("ticket", id).pick(topics) }) };
			if (!Object.hasOwn(make, resource)) return answer(json, 404, `{"error":"unknown resource"}\n`);
			const list = part(total[resource], make[resource]);
			out = { total: total[resource], [resource]: list, next_cursor: after + list.length };
		}
		return answer(json, 200, JSON.stringify(out, null, 1) + "\n");
	}
}
