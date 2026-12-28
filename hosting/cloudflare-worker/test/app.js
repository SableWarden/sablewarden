// A small application that repeats what it received, for the tests.
export default {
	async fetch(request) {
		const url = new URL(request.url);
		if (request.headers.get("Upgrade") === "websocket") {
			const [client, server] = Object.values(new WebSocketPair());
			server.accept();
			server.addEventListener("message", (m) => server.send("echo " + m.data));
			return new Response(null, { status: 101, webSocket: client });
		}
		if (url.pathname === "/") return new Response("<h1>Shop</h1>", { headers: { "Content-Type": "text/html", "X-Powered-By": "ShopEngine", "Set-Cookie": "a=b" } });
		if (url.pathname === "/ignores-body") return new Response("ok");
		const body = await request.arrayBuffer();
		const hash = [...new Uint8Array(await crypto.subtle.digest("SHA-256", body))].map((x) => x.toString(16).padStart(2, "0")).join("");
		return Response.json({ path: url.pathname + url.search, method: request.method, size: body.byteLength, hash });
	},
};
