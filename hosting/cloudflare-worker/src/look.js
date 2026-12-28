// ARTEX compares the headers of a file that it guessed with those of ordinary pages, and
// ignores files that look foreign. So decoys carry the headers of the application. The
// same as internal/proxy/look.go in the Go program.

// Cookies and everything else that can belong to one visitor are left out.
const names = [
	"Server", "X-Powered-By", "Via", "Content-Security-Policy", "Strict-Transport-Security", "X-Frame-Options",
	"X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy", "X-Xss-Protection", "X-Request-Id", "X-Correlation-Id", "X-Trace-Id",
];
const unique = ["X-Request-Id", "X-Correlation-Id", "X-Trace-Id"];
const lookBack = 8;

export class Look {
	pages = [];

	learn(response) {
		if (!response.ok || !(response.headers.get("Content-Type") ?? "").startsWith("text/html")) return;
		this.pages.push(names.map((n) => response.headers.get(n)).map((v) => (v && v.length <= 4096 ? v : "")));
		if (this.pages.length > lookBack) this.pages.shift();
	}

	// wear gives an answer the headers that at least half of the latest pages carry.
	wear(headers) {
		names.forEach((name, i) => {
			const values = this.pages.map((p) => p[i]).filter(Boolean);
			if (values.length === 0 || values.length * 2 < this.pages.length) return;
			const v = values.at(-1);
			headers.set(name, unique.includes(name) ? reshape(v) : v.replace(/'nonce-([^']+)'/g, (_, n) => `'nonce-${reshape(n)}'`));
		});
	}
}

// reshape returns a random text that looks like s, so no value is sent twice.
function reshape(s) {
	const noise = crypto.getRandomValues(new Uint8Array(s.length));
	const kinds = ["0123456789", "abcdef", "ghijklmnopqrstuvwxyz", "ABCDEF", "GHIJKLMNOPQRSTUVWXYZ"];
	return Array.from(s, (c, i) => {
		const kind = kinds.find((k) => k.includes(c));
		return kind ? kind[noise[i] % kind.length] : c;
	}).join("");
}
