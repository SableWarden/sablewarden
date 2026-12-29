// The settings from wrangler.jsonc and the secrets, checked once.
import data from "./data.js";
import { range } from "./ip.js";

const list = (text) => String(text ?? "").split(/[\s,]+/).filter(Boolean);

export function read(env) {
	const complain = (name, value, wanted) => console.error(`${name} is ${JSON.stringify(value)}, but it must be ${wanted}`);
	const oneOf = (name, options, normal) => {
		const v = env[name] || normal;
		if (options.includes(v)) return v;
		complain(name, v, options.join(" or "));
		return normal;
	};
	const paths = (name) => list(env[name]).filter((p) => p.startsWith("/") || complain(name, p, "a path that starts with /"));
	let minutes = Number(env.BLOCK_MINUTES || 15);
	if (!(minutes >= 1 && minutes <= 1440)) {
		complain("BLOCK_MINUTES", env.BLOCK_MINUTES, "between 1 and 1440");
		minutes = 15;
	}
	let panel = String(env.PANEL_PATH ?? "").replace(/\/+$/, "");
	if (panel !== "" && !panel.startsWith("/")) {
		complain("PANEL_PATH", panel, "a path that starts with /");
		panel = "";
	}
	let key = String(env.FINDINGS_KEY ?? "").trim();
	if (key !== "" && !/^[\w-]{24,200}$/.test(key)) {
		console.error("FINDINGS_KEY must have at least 24 letters and digits, so the page with findings is off"); // never write the key itself
		key = "";
	}
	const trap = oneOf("TRAP", ["on", "off"], "off") === "on"; // the three below together
	return {
		key,
		blocking: oneOf("BLOCKING", ["on", "off"], "off") === "on" || trap,
		blockFor: minutes * 60e3,
		panel,
		office: oneOf("OFFICE", ["on", "off"], "off") === "on" || trap,
		gaps: oneOf("GAPS", ["on", "off"], "off") === "on" || trap,
		decoys: paths("DECOYS").filter((p) => data.decoy.catalog.some((f) => f.path === p) || complain("DECOYS", p, "a path from the catalog")),
		disabled: paths("DISABLED_DECOYS"),
		ignore: list(env.IGNORE).map((r) => range(r) ?? complain("IGNORE", r, "a list of addresses and ranges")).filter(Boolean),
		level: oneOf("ALERT_LEVEL", ["low", "medium", "high"], "high"),
		language: oneOf("LANGUAGE", ["en", "pl"], "en"),
	};
}
