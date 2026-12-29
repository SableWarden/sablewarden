// Messages for the owner. The same texts and limits as internal/alert in the Go program.
import data from "./data.js";

const { signals, levels } = data.alert;
const hour = 3600e3;
const hourlyLimit = 20;

const quiet = {
	en: "SableWarden: many alerts in one hour, so further ones are not sent for now. This can be done on purpose to hide an attack. Look at the logs of the Worker.",
	pl: "SableWarden: dużo alertów w ciągu godziny, więc kolejne na razie nie będą wysyłane. Ktoś może to robić celowo, żeby ukryć atak. Zajrzyj do logów Workera.",
};

const actions = {
	"": ["Nothing was blocked. Check your application logs for this address.", "Nic nie zostało zablokowane. Sprawdź logi aplikacji dla tego adresu."],
	blocked: ["The address was blocked for a limited time. To undo it, add the address to IGNORE.", "Adres został czasowo zablokowany. Aby to cofnąć, dopisz adres do IGNORE."],
	would_block: ["Nothing was blocked, because BLOCKING is off.", "Nic nie zostało zablokowane, bo BLOCKING jest wyłączone."],
	exception: ["Nothing was blocked, because this address belongs to a search engine.", "Nic nie zostało zablokowane, bo ten adres należy do wyszukiwarki."],
	limit_reached: ["NOT blocked: the limit of active blocks is reached. Look at the logs of the Worker.", "NIE zablokowano: osiągnięto limit aktywnych blokad. Zajrzyj do logów Workera."],
	protected: ["NOT blocked: this is a private or Cloudflare address, so it can stand for many people.", "NIE zablokowano: to adres prywatny lub Cloudflare, więc może oznaczać wiele osób."],
};

const quote = (s) => "`" + s.replaceAll("`", "'") + "`";

export function text(e, language) {
	const request = quote(`${e.method} ${e.path}`);
	const agent = quote(e.user_agent);
	if (language === "pl") {
		return [
			`SableWarden: ${levels[e.level]} poziom ryzyka (${e.score}/100)`, `Adres: ${e.client}`,
			`Powody: ${e.signals.map((s) => signals[s] ?? s.replaceAll("_", " ")).join(", ")}`,
			...(e.tool ? [`Narzędzie: ${e.tool} (nazwę można podrobić)`] : []),
			...(e.linked_to ? [`Powiązany adres: ${e.linked_to} (tam trafiły te fałszywe dane)`] : []),
			`Żądanie: ${request}`, `Przeglądarka: ${agent}`, actions[e.action ?? ""][1],
		].join("\n");
	}
	return [
		`SableWarden: ${e.level} risk (${e.score}/100)`, `Address: ${e.client}`,
		`Reasons: ${e.signals.map((s) => s.replaceAll("_", " ")).join(", ")}`,
		...(e.tool ? [`Tool: ${e.tool} (the name can be faked)`] : []),
		...(e.linked_to ? [`Linked address: ${e.linked_to} (these fake credentials were given to it)`] : []),
		`Request: ${request}`, `User agent: ${agent}`, actions[e.action ?? ""][0],
	].join("\n");
}

// choose drops repeats about one visitor and limits the total of an hour. It returns the
// text to send, or an empty string.
export function choose(state, e, language, now) {
	for (const [k, at] of Object.entries(state.sent)) if (now - at >= hour) delete state.sent[k];
	const key = `${e.client} ${e.level}`;
	if (state.sent[key] !== undefined) return "";
	state.recent = state.recent.filter((at) => now - at < hour);
	if (state.recent.length >= hourlyLimit) {
		const first = !state.muted;
		state.muted = true;
		return first ? quiet[language] : ""; // many alerts can be meant to hide the one that matters
	}
	state.muted = false;
	state.sent[key] = now;
	state.recent.push(now);
	return text(e, language);
}

// forget lets the next finding try again after a message that nobody took.
export function forget(state, e) {
	delete state.sent[`${e.client} ${e.level}`];
	state.muted = false;
}

export const hasChannel = (env) => Boolean(env.ALERT_WEBHOOK || env.DISCORD_WEBHOOK || env.TELEGRAM_TOKEN);

// The platform gives work after an answer about 30 seconds, so all tries have to fit in.
const pauses = [1000, 5000]; // before another try
const longestPause = 15e3;

// post sends one message and tries again when the service is only away for a moment.
async function post(url, body, wait) {
	for (let i = 0; ; i++) {
		let pause = pauses[i];
		let problem;
		try {
			const r = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal: AbortSignal.timeout(5e3) });
			await r.body?.cancel();
			if (r.ok) return "";
			problem = `HTTP ${r.status}`;
			if (r.status !== 429 && r.status < 500) return problem; // a wrong address or token does not get better
			pause = Math.max(pause, Math.min(1000 * (Number(r.headers.get("Retry-After")) || 0), longestPause));
		} catch (e) {
			problem = e.name; // the message could hold the secret address
		}
		if (i >= pauses.length) return problem;
		await wait(pause);
	}
}

const sleep = (ms) => new Promise((done) => setTimeout(done, ms));

// send tells all channels and reports whether at least one of them took the message.
export async function send(env, message, event, wait = sleep) {
	const channels = [
		["discord", env.DISCORD_WEBHOOK, { content: message, allowed_mentions: { parse: [] } }],
		["telegram", env.TELEGRAM_TOKEN && `https://api.telegram.org/bot${env.TELEGRAM_TOKEN}/sendMessage`, { chat_id: env.TELEGRAM_CHAT, text: message, link_preview_options: { is_disabled: true } }],
		["webhook", env.ALERT_WEBHOOK, { text: message, event }],
	].filter(([, url]) => url);
	const taken = await Promise.all(channels.map(async ([name, url, body]) => {
		const problem = await post(url, body, wait);
		if (problem) console.error(`alert not delivered by ${name}: ${problem}`);
		return !problem;
	}));
	return taken.includes(true);
}
