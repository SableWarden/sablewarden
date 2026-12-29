// Programs that read records one number after another. The same rules as
// internal/detect/numbers.go in the Go program.
import data from "./data.js";

const hour = 3600e3;
const paging = data.detect.paging;
const leakAfter = 3; // different numbers before a missing one gives a planted credential
const armedAfter = 5; // different numbers after an attack
const maxForms = 8;
const number = (s) => /^\d{1,18}$/.test(s);

// form replaces the numbers of records in a path, so /orders/7 and /orders/8 are the same.
export function form(path) {
	const parts = path.split("/");
	let found = false;
	let before = "";
	for (let i = 0; i < parts.length; i++) {
		const p = parts[i];
		if (number(p)) {
			if (number(before)) return ""; // a date
			if (!paging.includes(before.toLowerCase())) {
				parts[i] = "{n}";
				found = true;
			}
		}
		before = p;
	}
	return found ? parts.join("/") : "";
}

// Walks counts in the memory of this copy of the Worker, so ordinary programs that read
// records cost nothing. A visitor that moves to another copy starts again.
export class Walks {
	all = new Map();

	of(client) {
		let w = this.all.get(client);
		if (!w || Date.now() - w.at >= hour) {
			if (this.all.size > 5000) this.all.clear();
			this.all.set(client, (w = { at: Date.now(), forms: new Map(), armed: new Set() }));
		}
		return w;
	}

	// arm remembers that this program sent an attack on the server.
	arm(client, ua) {
		const { armed } = this.of(client);
		if (armed.size < 5) armed.add(ua);
	}

	// step counts a number and says what the visitor has earned with it.
	step(client, ua, path, shape) {
		const w = this.of(client);
		let tried = w.forms.get(shape);
		if (!tried) {
			if (w.forms.size >= maxForms) return {};
			w.forms.set(shape, (tried = new Set()));
		}
		if (tried.size < armedAfter) tried.add(path);
		return { leak: tried.size >= leakAfter, proof: tried.size >= armedAfter && w.armed.has(ua) };
	}
}

// withLeak puts the object into a JSON object or into a comment at the end of a page. It
// returns nothing for what it does not understand.
export function withLeak(body, object, isJSON) {
	if (!isJSON) return `${body}\n<!-- debug: ${object} -->\n`;
	const end = body.trimEnd();
	const start = end.trimStart();
	if (!start.startsWith("{") || body.includes('"debug"')) return null;
	try {
		JSON.parse(body);
	} catch {
		return null;
	}
	return `${end.slice(0, -1)}${start.slice(1, -1).trim() === "" ? "" : ","}"debug":${object}}${body.slice(end.length)}`;
}
