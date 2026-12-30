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
		if (/^\/(?:admin|api\/users|article)\/?$/i.test(url.pathname)) return new Response("own page", { status: 404, headers: { "Content-Type": "text/html", ETag: '"1"', "Cache-Control": "public, max-age=600", "X-Powered-By": "ShopEngine" } });
		if (/^\/orders\/9\d*$/.test(url.pathname)) return Response.json({ error: "no such order" }, { status: 404, headers: { ETag: '"1"' } });
		if (/^\/invoice\/9\d*$/.test(url.pathname)) return new Response("<p>no such invoice</p>", { status: 404, headers: { "Content-Type": "text/html" } });
		if (/^\/old\/9\d*$/.test(url.pathname)) return new Response(Uint8Array.of(0x3c, 0x70, 0x3e, 0xb1, 0xe6), { status: 404, headers: { "Content-Type": "text/html; charset=iso-8859-2" } });
		if (/^\/long\/9\d*$/.test(url.pathname)) return new Response(new Response("ż".repeat(40e3)).body, { status: 404, headers: { "Content-Type": "text/html" } });
		if (url.pathname === "/ignores-body") return new Response("ok");
		const body = await request.arrayBuffer();
		const hash = [...new Uint8Array(await crypto.subtle.digest("SHA-256", body))].map((x) => x.toString(16).padStart(2, "0")).join("");
		return Response.json({ path: url.pathname + url.search, method: request.method, size: body.byteLength, hash });
	},
};
