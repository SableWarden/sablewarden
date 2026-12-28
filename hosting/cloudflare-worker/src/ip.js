// Addresses as 16 bytes. IPv4 is kept in its IPv6 form, like in the Go program.

export function parse(text) {
	const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
	let m = v4.exec(text);
	const out = new Uint8Array(16);
	if (m) {
		if (m.slice(1).some((n) => n > 255)) return null;
		out.set([255, 255, ...m.slice(1).map(Number)], 10);
		return out;
	}
	if (typeof text !== "string" || !text.includes(":")) return null;
	const tail = text.slice(text.lastIndexOf(":") + 1);
	if ((m = v4.exec(tail))) {
		const n = m.slice(1).map(Number);
		if (n.some((x) => x > 255)) return null;
		text = text.slice(0, -tail.length) + ((n[0] << 8) | n[1]).toString(16) + ":" + ((n[2] << 8) | n[3]).toString(16);
	}
	const halves = text.split("::");
	if (halves.length > 2) return null;
	const groups = halves.map((h) => (h === "" ? [] : h.split(":")));
	const known = groups.flat();
	if (known.some((g) => !/^[0-9a-f]{1,4}$/i.test(g))) return null;
	if (halves.length === 1 ? known.length !== 8 : known.length > 7) return null;
	const all = halves.length === 1 ? known : [...groups[0], ...Array(8 - known.length).fill("0"), ...groups[1]];
	all.forEach((g, i) => {
		const n = parseInt(g, 16);
		out[2 * i] = n >> 8;
		out[2 * i + 1] = n & 255;
	});
	return out;
}

export const isV4 = (b) => b.subarray(0, 10).every((x) => x === 0) && b[10] === 255 && b[11] === 255;

export function format(b) {
	if (isV4(b)) return b.subarray(12).join(".");
	const g = [];
	for (let i = 0; i < 16; i += 2) g.push((b[i] << 8) | b[i + 1]);
	let best = -1;
	let length = 1; // a single zero is not shortened
	for (let i = 0; i < 8; i++) {
		let n = 0;
		while (i + n < 8 && g[i + n] === 0) n++;
		if (n > length) [best, length] = [i, n];
	}
	const hex = (part) => part.map((x) => x.toString(16)).join(":");
	return best < 0 ? hex(g) : hex(g.slice(0, best)) + "::" + hex(g.slice(best + length));
}

// visitor returns the part that stands for one customer: an IPv4 address or an IPv6 /64.
export function visitor(b) {
	if (isV4(b)) return b;
	const out = new Uint8Array(16);
	out.set(b.subarray(0, 8));
	return out;
}

// range reads "203.0.113.0/24" or a single address.
export function range(text) {
	const [address, bits] = text.trim().split("/");
	const b = parse(address);
	if (!b) return null;
	const v4 = isV4(b);
	const n = bits === undefined ? (v4 ? 32 : 128) : /^\d+$/.test(bits) ? Number(bits) : -1;
	if (n < 0 || n > (v4 ? 32 : 128)) return null;
	return { bytes: b, bits: v4 ? n + 96 : n };
}

// touches reports whether a visitor and a range share an address.
export function touches(b, r) {
	const bits = Math.min(r.bits, isV4(b) ? 128 : 64);
	for (let i = 0; i < bits; i += 8) {
		const mask = bits - i >= 8 ? 255 : (255 << (8 - (bits - i))) & 255;
		if ((b[i / 8] & mask) !== (r.bytes[i / 8] & mask)) return false;
	}
	return isV4(b) === isV4(r.bytes) || r.bits === 0;
}

const local = ["0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "::/64", "fc00::/7", "fe80::/10"].map(range);

export const isLocal = (b) => local.some((r) => touches(b, r));

// network is the wider range that one customer often controls.
export function network(b) {
	const out = new Uint8Array(16);
	out.set(b.subarray(0, isV4(b) ? 15 : 6));
	return format(out);
}
