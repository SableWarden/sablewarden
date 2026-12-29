// Draws the letters of the card into glyphs.png and glyphs.json, because the standard
// library of Go cannot read fonts. Needed only when the texts, sizes or fonts change:
//
//	node internal/story/glyphs.mjs
//
// It needs Playwright. The fonts are those of the panel, under the SIL Open Font License.
import { createRequire } from "node:module";
import { readFileSync, writeFileSync } from "node:fs";

const { chromium } = createRequire(import.meta.url)("playwright");
const here = new URL(".", import.meta.url);
const font = (name) => "data:font/woff2;base64," + readFileSync(new URL("../panel/fonts/" + name + ".woff2", here)).toString("base64");
const faces = [["Hubot", "hubot-sans", ""], ["Hubot", "hubot-sans-ext", "U+0100-02BA"], ["Mono", "jetbrains-mono", ""]]
	.map(([family, file, range]) => `@font-face{font-family:${family};src:url(${font(file)});font-weight:200 900;font-stretch:75% 125%;${range && "unicode-range:" + range}}`).join("");
const mark = readFileSync(new URL("../panel/icon.svg", here), "utf8").replace(/<path fill="#0a0a0b"[^>]*>/, "").replace("92 92 328 328", "112 112 288 288").replace("<svg ", '<svg width="64" height="64" ');

const browser = await chromium.launch();
const page = await browser.newPage();
await page.setContent(`<style>${faces}</style>`);
const { png, sizes } = await page.evaluate(async (mark) => {
	const letters = String.fromCharCode(...Array.from({ length: 95 }, (_, i) => i + 32)) + "ąćęłńóśźżĄĆĘŁŃÓŚŹŻ…";
	const styles = [["title", "500 92px Hubot", letters], ["body", "400 40px Hubot", letters], ["time", "400 34px Mono", "0123456789:+d "]];
	for (const [, f] of styles) await document.fonts.load(f, letters);
	const c = document.createElement("canvas");
	c.width = 1400;
	c.height = 1400;
	const g = c.getContext("2d");
	g.fillStyle = "#000";
	g.fillRect(0, 0, c.width, c.height);
	g.fillStyle = "#fff";
	const logo = new Image();
	logo.src = "data:image/svg+xml," + encodeURIComponent(mark);
	await logo.decode();
	g.drawImage(logo, 0, 0, 64, 64);
	let x = 70, y = 0, row = 64;
	const sizes = {};
	for (const [name, f, chars] of styles) {
		g.font = f;
		const px = Number(/(\d+)px/.exec(f)[1]), up = Math.ceil(px * 1.05), h = up + Math.ceil(px * 0.35);
		sizes[name] = { up, high: h, letters: {} };
		for (const l of chars) {
			const m = g.measureText(l), left = Math.ceil(Math.max(0, m.actualBoundingBoxLeft)) + 1, w = left + Math.ceil(m.actualBoundingBoxRight) + 1;
			if (x + w > c.width) [x, y, row] = [0, y + row, 0];
			row = Math.max(row, h);
			g.fillText(l, x + left, y + up);
			sizes[name].letters[l] = [x, y, w, left, Math.round(m.width * 100) / 100];
			x += w;
		}
	}
	const cut = document.createElement("canvas");
	cut.width = c.width;
	cut.height = y + row;
	cut.getContext("2d").drawImage(c, 0, 0);
	return { png: cut.toDataURL().split(",")[1], sizes };
}, mark);
await browser.close();
writeFileSync(new URL("glyphs.png", here), Buffer.from(png, "base64"));
writeFileSync(new URL("glyphs.json", here), JSON.stringify(sizes));
