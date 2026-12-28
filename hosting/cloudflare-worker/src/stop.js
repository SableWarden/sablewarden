// The answer for a blocked visitor, in English and Polish.
import data from "./data.js";

const { paused, style, policy } = data.proxy;

export function stop(request, until) {
	const polish = (request.headers.get("Accept-Language") ?? "").trim().toLowerCase().startsWith("pl");
	const [heading, why, advice] = paused[polish ? 1 : 0];
	const lang = polish ? "pl" : "en";
	const headers = {
		"Cache-Control": "no-store", "Content-Language": lang, "Content-Type": "text/plain; charset=utf-8", "X-Content-Type-Options": "nosniff",
		"Retry-After": String(Math.floor((until - Date.now()) / 1000) + 1),
	};
	if (!(request.headers.get("Accept") ?? "").includes("text/html")) return new Response(`${heading}\n${why}\n${advice}\n`, { status: 403, headers });
	headers["Content-Type"] = "text/html; charset=utf-8";
	headers["Content-Security-Policy"] = policy;
	return new Response(`<!doctype html><html lang="${lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>${heading}</title><style>${style}</style></head><body><main><h1>${heading}</h1><p>${why}</p><p>${advice}</p></main></body></html>`, { status: 403, headers });
}
