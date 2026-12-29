import assert from "node:assert/strict";
import { test } from "node:test";
import { places } from "../src/detect.js";

test("a password is found however the header writes the word Basic", () => {
	const url = new URL("https://shop.example/");
	for (const head of ["Basic ", "basic ", "bASIC  "]) {
		const request = new Request(url, { headers: { Authorization: head + btoa("deploy1:planted").replace(/=+$/, "") } });
		assert.match(places(request, url, true).secrets, /deploy1:planted/, head);
		assert.match(places(request, url, false).forgeable, /deploy1:planted/, head);
	}
	const broken = new Request(url, { headers: { Authorization: "Basic %%%" } });
	assert.equal(places(broken, url, true).secrets, "\nBasic %%%");
});
