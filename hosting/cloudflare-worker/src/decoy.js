// Fake files and a fake admin panel. The same as internal/decoy in the Go program.
import data from "./data.js";
import { toHex } from "./canary.js";

const shared = data.decoy;
const born = Date.UTC(2026, 8, 1) / 1000;
const fill = (text, places) => text.replace(/\{\w+\}/g, (p) => places[p] ?? p);

export const maxLogin = 64 << 10;

// randomPanelPath draws the path of the fake panel for a new installation.
export function randomPanelPath() {
	const word = (options) => options[crypto.getRandomValues(new Uint32Array(1))[0] % options.length];
	return `/${word(shared.path[0])}/${word(shared.path[1])}-${word(shared.path[2])}`;
}

// words returns the places in the texts and what this installation puts there.
export async function words(minter, panel) {
	const out = { "{panel}": panel };
	for (const w of shared.words) {
		out[`{${w.label}}`] = (await minter.pick(w.label, w.options)).replaceAll("{app}", out["{app}"] ?? "");
	}
	out["{ADMIN}"] = out["{admin}"].toUpperCase();
	let text = out["{head}"];
	for (const left = [...shared.env]; left.length > 0; ) {
		const i = await minter.pick(`order${left.length}`, left.map((_, n) => n));
		const [part] = left.splice(i, 1).map((p) => fill(p, out));
		if (part !== "") text += out["{gap}"] + part;
	}
	out["{envfile}"] = text;
	return out;
}

// clean does what path.Clean does in Go.
export function clean(path) {
	const out = [];
	for (const part of path.split("/")) {
		if (part === "..") out.pop();
		else if (part !== "" && part !== ".") out.push(part);
	}
	return "/" + out.join("/");
}

const base64 = (b) => btoa(String.fromCharCode(...b));

export class Decoys {
	// added are paths from the catalog, disabled are paths that the application uses.
	constructor(minter, panel, places, added = [], disabled = []) {
		Object.assign(this, { minter, panel, places });
		this.gaps = shared.gaps.filter((f) => !disabled.includes(f.path));
		this.files = [...shared.defaults, ...shared.catalog.filter((f) => added.includes(f.path))].filter((f) => !disabled.includes(f.path));
	}

	match(path) {
		const p = clean(path);
		if (p === this.panel || p.startsWith(this.panel + "/")) return this.panel;
		return this.files.find((f) => p === f.path || (f.anywhere && p.endsWith(f.path)))?.path ?? "";
	}

	// gap returns what a visitor finds at a name such as /admin when the application has
	// nothing there, or null when attack agents have no special interest in the name.
	async gap(path, address) {
		const p = path.replace(/\/$/, "").toLowerCase();
		const file = this.gaps.find((f) => f.path === p);
		return file ? { name: file.path, type: file.type, text: await this.render(file.text, address, file.path) } : null;
	}

	// leak is a JSON object with a planted credential for an answer about a missing record.
	leak(address) {
		return this.render(data.decoy.leak, address, "");
	}

	async render(text, address, asked) {
		const ready = fill(text, this.places);
		const places = {};
		for (const [place] of ready.matchAll(/\{\w+\}/g)) {
			const kind = place.slice(1, -1);
			if (kind === "app_key") places[place] = base64(await this.minter.filler(asked, address, 32));
			else if (kind === "revision") places[place] = toHex(await this.minter.filler(asked, address, 20));
			else if (this.minter.kinds.some((k) => k.name === kind)) places[place] ??= await this.minter.token(kind, address);
		}
		return fill(ready, places);
	}

	// serve answers a request that match recognised.
	async serve(name, method, path, address) {
		const headers = { "Cache-Control": "no-store" };
		let status = 200;
		let body;
		if (name === this.panel) {
			let message = "";
			if (method === "POST") {
				status = 401;
				message = "<p>Invalid username or password.</p>";
			}
			headers["Content-Type"] = "text/html; charset=utf-8";
			body = (await this.render(shared.panel, address, "")).replace("{message}", message);
		} else {
			const file = this.files.find((f) => f.path === name);
			const asked = clean(path);
			const age = new DataView((await this.minter.filler(`date:${asked}`, null, 4)).buffer).getUint32(0) % (200 * 24 * 3600);
			headers["Content-Type"] = file.type;
			headers["Last-Modified"] = new Date((born - age) * 1000).toUTCString();
			body = await this.render(file.text, address, asked);
		}
		return new Response(method === "HEAD" ? null : body, { status, headers });
	}
}
