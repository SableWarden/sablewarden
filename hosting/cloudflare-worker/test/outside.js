// Stands for DNS and for the webhook of the owner, and remembers the messages.
const names = { "66.249.66.1": "crawl-66-249-66-1.googlebot.com.", "203.0.113.66": "crawl-66-249-66-1.googlebot.com." };
const got = [];

export default {
	async fetch(request) {
		const url = new URL(request.url);
		if (url.pathname === "/hook") {
			got.push(await request.json());
			return new Response("ok");
		}
		if (url.pathname === "/got") return Response.json(got);
		const name = url.searchParams.get("name");
		const type = url.searchParams.get("type");
		const data = type === "PTR" ? names[name.replace(".in-addr.arpa", "").split(".").reverse().join(".")] : type === "A" && name === "crawl-66-249-66-1.googlebot.com" ? "66.249.66.1" : undefined;
		return Response.json(data ? { Status: 0, Answer: [{ name, type: 1, data }] } : { Status: 3 });
	},
};
