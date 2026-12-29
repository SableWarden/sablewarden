import assert from "node:assert/strict";
import { createServer } from "node:http";
import { once } from "node:events";
import { test } from "node:test";
import { choose, forget, send } from "../src/alert.js";

const event = { client: "192.0.2.1", level: "high", score: 90, signals: ["decoy_touched"], method: "GET", path: "/.env", user_agent: "x" };

// Answers with the given statuses first and with 200 after them.
async function deliver(answers) {
	let asked = 0;
	const pauses = [];
	const server = createServer((_, res) => {
		const status = answers[asked++] ?? 200;
		res.writeHead(status, status === 429 ? { "Retry-After": "3" } : {}).end();
	}).listen(0, "127.0.0.1");
	await once(server, "listening");
	const log = console.error;
	console.error = () => {};
	try {
		const taken = await send({ ALERT_WEBHOOK: `http://127.0.0.1:${server.address().port}/` }, "text", event, async (ms) => pauses.push(ms));
		return { taken, asked, pauses };
	} finally {
		console.error = log;
		server.close();
	}
}

test("an alert is tried again when the service is away for a moment", async () => {
	assert.deepEqual(await deliver([]), { taken: true, asked: 1, pauses: [] });
	assert.deepEqual(await deliver([503, 429]), { taken: true, asked: 3, pauses: [1000, 5000] });
	assert.deepEqual(await deliver([429]), { taken: true, asked: 2, pauses: [3000] });
	assert.deepEqual(await deliver([404]), { taken: false, asked: 1, pauses: [] });
	assert.deepEqual(await deliver([500, 500, 500]), { taken: false, asked: 3, pauses: [1000, 5000] });
});

test("an alert that nobody took does not silence the next one", () => {
	const state = { sent: {}, recent: [], muted: false };
	assert.ok(choose(state, event, "en", 0));
	assert.equal(choose(state, event, "en", 1), "");
	forget(state, event);
	assert.ok(choose(state, event, "en", 2));
});
