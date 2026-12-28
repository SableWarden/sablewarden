// SableWarden for Netlify: refuses requests with the text of an attack in the parameters
// and stops an address after 600 requests in a minute.
// Put this file into netlify/edge-functions/. It runs for every page and every API call.
// Guide: https://github.com/SableWarden/sablewarden/blob/main/docs/hosting.md

const texts = [
	"union select", "union all select", "information_schema", "' or '", "' or 1=1", "' and 1=1", "sleep(",
	"benchmark(", "waitfor delay", "extractvalue(", "updatexml(", "xp_cmdshell", "../../", "/etc/passwd",
	"<script", "${jndi:", "169.254.169.254",
];

// Decodes sign by sign, so that one broken % cannot switch off the check.
const decode = (text) =>
	text.replace(/%([0-9a-f]{2})/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16))).toLowerCase();

export default (request) => {
	const at = request.url.indexOf("?");
	if (at < 0) return;
	const once = decode(request.url.slice(at + 1).replaceAll("+", " "));
	const twice = decode(once); // tools hide text by encoding it twice
	if (texts.some((t) => once.includes(t) || twice.includes(t))) {
		return new Response("This address contains text that looks like an attack, so it was refused.\n", { status: 403 });
	}
};

export const config = {
	path: "/*",
	excludedPath: [
		"/_next/static/*", "/_astro/*", "/assets/*", "/*.css", "/*.js", "/*.png", "/*.jpg", "/*.jpeg", "/*.webp",
		"/*.avif", "/*.gif", "/*.svg", "/*.ico", "/*.woff2",
	],
	rateLimit: { windowSize: 60, windowLimit: 600, aggregateBy: ["ip", "domain"] },
	onError: "bypass", // your site matters more than this check
};
