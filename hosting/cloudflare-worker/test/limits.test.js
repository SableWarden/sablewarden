// The free plan of Cloudflare gives 10 ms of work to a request, and attackers choose the text.
import assert from "node:assert/strict";
import test from "node:test";
import { attacks, maxText } from "../src/detect.js";

test("no text keeps the rules busy for long", () => {
	const parts = ["'", "' or ", "' or 1", "1 or 1 ", "order by 1 ", ";curl -a", "; wget -q ", "select ", "select concat ", "case when ", "<img ", "<img onload", "../", "{{ 1 *", "/*", "/*a*/", "= ", "';  ", "union ", "&& ", "eyJhbGciOiJ", " "];
	for (const a of parts) {
		for (const b of ["", ...parts]) {
			const s = (a + b).repeat(maxText).slice(0, maxText);
			let best = Infinity; // of three, because other programs use the computer too
			for (let i = 0; i < 3; i++) {
				const start = performance.now();
				attacks(s, false);
				best = Math.min(best, performance.now() - start);
			}
			assert.ok(best < 20, `${JSON.stringify(a + b)} took ${best} ms`);
		}
	}
});
