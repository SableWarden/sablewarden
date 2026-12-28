// Fake credentials that remember which address received them. The same as
// internal/canary in the Go program, where the method is explained.
import data from "./data.js";
import { format, visitor } from "./ip.js";

const { kinds, keys, passwords, prefixes } = data.canary;
const text = new TextEncoder();
const bytes = (s) => (typeof s === "string" ? text.encode(s) : s);

export const toHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
export const fromHex = (s) => Uint8Array.from(s.match(/../g) ?? [], (x) => parseInt(x, 16));

const hmacKey = (raw) => crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
const sign = async (key, ...parts) => {
	const all = parts.map(bytes);
	const joined = new Uint8Array(all.reduce((n, p) => n + p.length, 0));
	let at = 0;
	for (const p of all) {
		joined.set(p, at);
		at += p.length;
	}
	return new Uint8Array(await crypto.subtle.sign("HMAC", key, joined));
};
const u32 = (b) => new DataView(b.buffer, b.byteOffset).getUint32(0);

async function shape(secret, kind, attempt) {
	const seed = await sign(secret, `shape:${kind}:${attempt}`);
	let at = 0;
	const pick = (n) => ((seed[at++] << 8) | seed[at++]) % n;
	let looks = passwords;
	let prefix = "";
	if (kind === "api_key") {
		looks = keys;
		prefix = prefixes[pick(prefixes.length)];
	}
	const look = looks[pick(looks.length)];
	const length = look.lengths[pick(look.lengths.length)];
	const set = [...look.set];
	for (let i = set.length - 1; i > 0; i--) {
		const j = u32(await sign(secret, `order:${kind}${String.fromCharCode(i)}`)) % (i + 1);
		[set[i], set[j]] = [set[j], set[i]];
	}
	return { prefix, digits: Math.ceil(128 / Math.log2(set.length)), length, set: set.join("") };
}

// prepare does the slow part once. The result is kept in the storage of the Worker.
export async function prepare(secretBytes) {
	const secret = await hmacKey(secretBytes);
	const out = [];
	for (const name of kinds) {
		for (let attempt = 0; ; attempt++) {
			const s = await shape(secret, name, attempt);
			if (out.some((k) => k.length === s.length)) continue;
			out.push({ name, ...s, enc: toHex(await sign(secret, `enc:${name}`)), mac: toHex(await sign(secret, `mac:${name}`)) });
			break;
		}
	}
	return out;
}

const zero = new Uint8Array(16);
const sixteen = new Uint8Array(16).fill(16);
const xor = (a, b) => a.map((x, i) => x ^ b[i]);

// Web Crypto has no plain AES. With an empty start value the first block of CBC is one.
const encrypt = async (key, block) => new Uint8Array(await crypto.subtle.encrypt({ name: "AES-CBC", iv: zero }, key, block)).slice(0, 16);

async function decrypt(key, block) {
	// CBC wants to see correct padding, so a second block is made that decrypts to it.
	const padding = await encrypt(key, xor(block, sixteen));
	const both = new Uint8Array(32);
	both.set(block);
	both.set(padding, 16);
	return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-CBC", iv: zero }, key, both));
}

const maxCandidates = 60; // more texts of the right length in one place are an attempt to keep us busy

export class Minter {
	static async open(prepared) {
		const m = new Minter();
		m.kinds = await Promise.all(prepared.map(async (k) => ({
			...k,
			aes: await crypto.subtle.importKey("raw", fromHex(k.enc), "AES-CBC", false, ["encrypt", "decrypt"]),
			key: await hmacKey(fromHex(k.mac)),
		})));
		return m;
	}

	async token(kind, address) {
		const k = this.kinds.find((x) => x.name === kind);
		return k.prefix + (await this.body(k, address));
	}

	async body(k, address) {
		const raw = await encrypt(k.aes, visitor(address));
		let n = BigInt("0x" + toHex(raw));
		const base = BigInt(k.set.length);
		let out = "";
		for (let i = 0; i < k.digits; i++) {
			out += k.set[Number(n % base)];
			n /= base;
		}
		for (let i = 0; out.length < k.length; i++) {
			for (const b of await sign(k.key, "fill:", raw, String.fromCharCode(i))) {
				if (out.length < k.length) out += k.set[b % k.set.length];
			}
		}
		return out;
	}

	// filler returns n bytes that look random but stay the same for one label and address.
	async filler(label, address, n) {
		return (await sign(this.kinds[0].key, `filler:${label}:${address ? format(address) : "invalid IP"}`)).slice(0, n);
	}

	async pick(label, options) {
		return options[u32(await sign(this.kinds[0].key, `pick:${label}`)) % options.length];
	}

	// find returns the first valid token in a text, or null.
	async find(s) {
		let left = maxCandidates;
		// Signs written as %22, \n or \u0022 do not belong to the token that follows them.
		for (const [run] of s.matchAll(/%[0-9a-f]{2}|\\u[0-9a-f]{4}|\\[^]|[0-9a-z]+/gi)) {
			if (run[0] === "%" || run[0] === "\\") continue;
			for (const k of this.kinds) {
				if (run.length !== k.length) continue;
				const raw = decode(k, run);
				if (!raw) continue;
				if (left-- <= 0) return null;
				const address = await decrypt(k.aes, raw);
				// Only a block that we encrypted gives an address with 64 fixed bits.
				if (visitor(address).every((x, i) => x === address[i]) && (await this.body(k, address)) === run) {
					return { kind: k.name, origin: format(address) };
				}
			}
		}
		return null;
	}
}

function decode(k, run) {
	let n = 0n;
	const base = BigInt(k.set.length);
	for (let i = k.digits - 1; i >= 0; i--) {
		const d = k.set.indexOf(run[i]);
		if (d < 0) return null;
		n = n * base + BigInt(d);
	}
	return n >> 128n ? null : fromHex(n.toString(16).padStart(32, "0"));
}

