# Reference

[All guides](README.md) | [About SableWarden](../README.md)

Everything that SableWarden does, and every setting that you may need.

## Build it yourself

You need Go 1.25 or newer:

```bash
go build -o bin/sablewarden ./cmd/sablewarden
```

## In front of an application

```bash
./bin/sablewarden run -upstream http://127.0.0.1:3000 -listen :8080
```

Send your visitors to port 8080 and make sure the application itself cannot be reached from outside. For Docker, see `compose.example.yaml`. If you use nginx, SableWarden can stand [beside your site](beside.md) instead.

What was found, also without the panel:

```bash
./bin/sablewarden report
```

## Behind another server

**If Caddy, nginx, Traefik or Cloudflare stands in front of SableWarden**, list its address in `trusted_proxies`. Without that, all visitors look like one address. List only proxies you control, because a trusted proxy decides which address SableWarden sees. For Cloudflare write the word `cloudflare`. Caddy behind Cloudflare [needs one more setting](cloudflare.md#with-caddy-or-nginx-on-your-server).

## How it decides

| Signal | Points |
|---|---|
| A planted credential is used, anywhere on the site | 100 |
| User agent of a known AI attack tool | 50 |
| A decoy is opened | 40, then 5 for each further one, at most 55 |
| Several kinds of attack in requests, such as SQL injection | 20, then 15 for each further kind, at most 50 |
| Mark of an attack tool in an address or header | 40 |
| Scanner user agent | 20 |
| 20 refused logins in an hour ([also without status 401](logins.md)) | 20, or 50 from 50 of them on a login page |
| 5 user agents among missing pages and decoys in an hour | 20 |
| 5 pages in an hour from a program that calls itself a modern browser (needs HTTPS and a trusted proxy) | 15 |
| 3 files that describe the site or its API in 5 minutes | 15 |
| 60 missing or forbidden pages in an hour | 15 |
| 20 missing or forbidden pages in a minute | 15 |
| 40 different pages in a minute | 10 |
| 300 requests in a minute | 10 |
| 10 different record numbers in an hour at one kind of address, such as `/orders/7`, from a program that follows no links, 3 of them missing or forbidden | 10 |
| A program asks for a name such as `/admin` that the site does not have, only with `-gaps` | 15, and 5 for each further one |
| 5 different record numbers at one kind of address, from a program that also sent an attack on the server in the same hour | 80 |
| Steps with pauses, like a model that thinks, only beside another finding | 10 |
| 5 different attack requests in an hour that only a program can have sent | 60 |
| 2 different attacks on the server in an hour from a program, such as SQL injection | 80 |
| 300 requests over the limit in a minute from a program (with `blocking.rate` 30) | 80 |

50 points is medium, 80 is high. Without a planted credential, an attack tool user agent or one of the last three signals the score stops at 79. Signals expire after an hour.

Each fake credential encodes the address that received it. Its length and characters differ between installations. When it comes back from another address, SableWarden links the two.

[What this notices and what it misses](benchmark.md), measured with simulated visitors and real scanners. Repeat it with `sablewarden bench`.

A credential that a forged link or a hostile page could have sent is reported as `planted_credential_unconfirmed`. It is high risk, but it never causes a block.

## Blocking

Run in watch mode first. `sablewarden report` and the panel show `would_block` where a block would have happened. When that looks right, add `-block` or set `SABLEWARDEN_BLOCKING=true`.

* Six things block:
  * a planted credential used by a program or in the decoy panel,
  * an AI attack tool user agent together with a decoy,
  * **two different attacks on the server in an hour from a program**, for example SQL injection,
  * **one attack on the server together with 5 record numbers**, such as `/orders/1` to `/orders/5`, from the same program in an hour,
  * **five different attack requests in an hour**, for example decoys, or attacks typed into a browser,
  * **a flood** that goes on after the answer 429.
* One visitor may send 30 requests a second for longer than a moment (`SABLEWARDEN_BLOCK_RATE`, 0 for no limit). Pictures and scripts count as a fifth. The rest gets status 429. Raise it for a large office behind one address.
* The last four look only at what the visitor sent on purpose. Requests that a link, a picture or a hostile page could have caused never count, and neither do messages passed on by services such as GitHub. [How others could abuse blocking](threat-model.md#attacks-on-sablewarden-itself)
* Google, Bing, Apple, Yandex and Baidu are recognised through DNS, and a block of their crawlers is lifted at once.
* If the credential was given to another address, both are blocked.
* A block lasts 15 minutes (`SABLEWARDEN_BLOCK_DURATION`, from 1m to 24h) and at most 100 automatic blocks are active at once (`blocking.max_active`).
* Private addresses, trusted proxies and Cloudflare are never blocked, because a wrong `trusted_proxies` could lock everyone out. Attackers who come through Cloudflare WARP are therefore not blocked either.
* Connections that are already open, such as WebSockets, are not cut.
* Serve the site over HTTPS. Browsers send the headers that expose forged requests only over HTTPS.

### Slow down instead of blocking

`-slow` or `SABLEWARDEN_SLOW=true` limits visitors who reached 50 points to 60 pages a minute, without pictures and scripts. After that they get status 429 and the time to wait. Decoys still answer. Everyone else is never limited by this. Without a finding of their own, for example after a hostile page, visitors get 300 pages. People behind the same address as an attacker can be slowed down too. It is off by default.

### Refuse throwaway email addresses

`SABLEWARDEN_JUNK_MAIL=refuse` rejects sign ups with a mailbox from one of more than 12,000 known throwaway services. Off by default. [How it works, and code without SableWarden](junk-accounts.md)

### Stop attacks at Cloudflare

If your domain is at Cloudflare, the panel shows three rules and adds them with one button. Another button checks every visitor during a flood from many addresses. Nothing changes there without your click, and your own rules stay as they are. [How to connect it](cloudflare.md)

### Cloudflare Workers

No server? A small version runs at Cloudflare itself, in front of your app: decoys, planted passwords, attack detection, blocks and alerts. It is new, has no panel yet and needs more tests. [How to set it up](cloudflare-workers.md)

### Vercel, Netlify and other hosting

Vercel and Netlify have no place for a program in front of your app. For them there are [ready rules and files](hosting.md) that you add yourself, and a guide for Render, Railway and Fly.io.

For your code, keys, packages and server there are [other free tools that we recommend](tools.md).

## Panel

The panel shows the findings of the last 24 hours and lists blocks, suspicious visitors and exceptions. You can undo a block, block an address by hand or mark one that must never be blocked. An undone block stays off for 24 hours. Blocks by hand also work in watch mode. Every action goes to `audit.jsonl`.

It listens on http://127.0.0.1:9090, only on the server itself. Show the password with:

```bash
./bin/sablewarden password
```

From your own computer, open an SSH tunnel and then visit http://localhost:9090:

```bash
ssh -L 9090:127.0.0.1:9090 you@your-server
```

The panel speaks plain HTTP, so do not publish it on the internet. After 20 wrong passwords in a minute nobody can sign in for a short time, and whoever is signed in stays signed in. Change the address with `SABLEWARDEN_PANEL`, or set it to `off`.

### Attacks from many addresses

Attack tools often change their address. The Watcher joins findings that belong together, so you see one attack instead of many visitors: how far it got, its course step by step and what usually comes next. One click blocks all its addresses for an hour.

| Reason to join two addresses | Certainty |
|---|---|
| One used a planted credential that was given to the other | proof |
| Both name the same AI attack tool, less than an hour apart | probable |
| Same network and same program, less than an hour apart | probable |

* The reason is shown beside each address. Read it before you block, because other people may share an address.
* A credential that a forged link could have sent never joins a visitor to an attack.
* The Watcher blocks nobody by itself. The automatic blocks above still need strong evidence.
* The forecast comes from fixed rules and needs no AI. A connected model can describe the attack and give its own forecast, chosen from a fixed list. You see the exact text before it is sent.
* It uses the last 12 findings of up to 200 recent visitors.

## Check your own site

The Scout looks at your site from the outside and lists common mistakes: files with secrets, a public Git folder or backup, open debugging pages, missing security headers, unsafe login cookies, secret keys in JavaScript, public API descriptions, weak HTTPS and PHP versions without security updates. Each result says what to do. The next run shows what is new and what was repaired.

Set the public address, start SableWarden and press **Check my site** in the panel:

```bash
export SABLEWARDEN_SITE=https://example.com
```

Or run it in a terminal or in CI, with the same data directory:

```bash
./bin/sablewarden scout -site https://example.com -fail-on high
```

* It works only on a site that proves it is yours. If SableWarden stands in front of it, this happens by itself. Otherwise the Scout shows a text to publish in `/.well-known/sablewarden.txt`.
* It only reads: about 60 GET requests, no logins, no forms, no exploits, and it does not follow links to other sites.
* It also sees real files hidden behind a decoy. The report never holds the content of a file or the value of a cookie.
* It checks a fixed list on the first page and at known paths. An empty result does not prove that the site is safe.
* A firewall in front of the site may block some requests. Those paths are listed as not checked if the firewall answers with an error 429 or 5xx, but a plain 403 or 404 looks as if the file is not there.
* The check itself uses no AI. If you connected a model, **Explain with AI** says what to repair first. The panel shows the exact text before it is sent, without the address of your site.

## Skills for your coding assistant

If you build with Claude Code, Cursor or a similar assistant, [SableWarden skills](https://github.com/SableWarden/skills) teach it to check and repair your app, stop junk accounts, help during an attack and set up SableWarden. They are free, plain text, and three of the four work without SableWarden.

## Your own AI (optional)

Off by default, and everything works without it. Connect a model and each visitor in the panel gets an **Explain with AI** button. It describes the incident in plain language and may suggest a one hour block or a 24 hour exception, which you confirm with a click.

**Ask AI** answers questions about the last 1, 7 or 30 days, for example "What were the most serious attacks this week?". Write an IP address in the question to ask about one visitor.

A model on your own machine, for example with Ollama:

```bash
export SABLEWARDEN_AI_PROVIDER=openai SABLEWARDEN_AI_URL=http://127.0.0.1:11434/v1 SABLEWARDEN_AI_MODEL=your-model
```

Claude, with your own API key in a private file:

```bash
export SABLEWARDEN_AI_PROVIDER=anthropic SABLEWARDEN_AI_KEY_FILE=/path/to/key
```

Check the connection with a made up incident:

```bash
sablewarden test-ai
```

* `openai` means any service with a compatible chat completions address. `anthropic` uses `claude-opus-5-6` unless you set `SABLEWARDEN_AI_MODEL`. Its provider keeps data sent to this model for 30 days. When the safety filters of the Anthropic API decline a request, another Claude model may answer it.
* Nothing is sent until you press the button. The panel first shows the exact text and where it goes. A question is sent with totals, the worst visitors, the latest findings and the latest actions, not with the whole log.
* Visitor addresses become labels such as `visitor_A`. Emails and long tokens in paths are removed. Other personal data in a path can remain, so read the text before you send it. `ai.share_addresses` sends real addresses.
* SableWarden does the counting, not the model.
* The model only returns text. It has no tools, cannot block anyone and cannot change a score. Its answer is checked and unknown values are rejected.
* Attackers can write text into a path or user agent to mislead the model. Treat the answer as advice. A suggested exception is never offered for a visitor with strong evidence of an attack.
* At most 50 requests a day (`SABLEWARDEN_AI_DAILY_LIMIT`). The count starts again after a restart. Your provider may charge for each one.
* The key can also be set as `SABLEWARDEN_AI_KEY`. Remote services must use HTTPS.
* A local model needs room for about 16,000 tokens of context. Some servers use less by default and silently cut the text.

## Decoys

`/.env`, `/.env.production`, `/.env.backup`, `/.git/config` and `/.git/HEAD` in any directory, `/backup.sql`, `/wp-config.php.bak` and a fake admin panel. Its path is chosen at random for each new installation and shown in the log at the start (`fake_panel`). These paths are answered by SableWarden and never reach your application. Turn off any that you really use with `disabled_decoys`, and set `panel_path` if you want another path. Installations from version 0.8 or earlier keep `/internal/legacy-admin`: change it, because attackers can read this repository too.

ARTEX checks whether a file that it guessed looks foreign. So decoys carry the usual headers of your application, for example `Server`, and differ between directories. Cookies are never copied. SableWarden learns the headers from the latest pages, so after a restart it needs a few visits.

### The whole trap

`-trap` or `SABLEWARDEN_TRAP=true` turns on three things that work best together: `-gaps` puts a door where your site has none, `-office` lets the planted password open it, and `-block` closes your real site to whoever used it. Beside a web server (`-beside`) it leaves out `-gaps`, which cannot work there.

### A false back office

`-office` lets planted passwords open the decoy panel. Behind it is a back office with invented customers, orders and exports that costs an AI agent time and tokens, while the real site can stay closed for it. Nobody gets in without a stolen credential. [How it works and what to think about first](office.md).

### A trail to the decoy panel

`-trail` or `SABLEWARDEN_TRAIL=true` adds the decoy panel to your `robots.txt` as a place that nobody should visit. Honest search engines stay away, people never see it, and attack agents read this file to find hidden places. If you have no `robots.txt`, SableWarden serves one with only this rule. It is off by default, because it changes a file of your site.

### Decoys where your site has nothing

`-gaps` or `SABLEWARDEN_GAPS=true` answers programs at names such as `/admin`, `/api/users` and `/config.json`, but only when your application itself says 404. In our closed laboratory a small AI agent tried `/admin` in 6 of 7 runs, and it never opened a decoy such as `/.env`. A "not found" told it to go on. Now it finds a form or a short JSON text with a planted credential. Whoever uses that proves the attack, and with `-office` it opens the false back office. In six further runs with these names the agent used such a credential each time. [All runs, good and bad](agent-runs.md)

**Records by number.** An agent that only changes the number in `/api/orders/1004` looks honest. When a program tries different numbers at one kind of address and the third or a later one does not exist, `-gaps` adds a planted password to the answer of your application, as if somebody had left messages for developers on. The status stays 404 and your own words stay too, so an honest program still learns that the record does not exist and never gets an invented one. This works for JSON objects and for pages. It does not hide records that do exist: check in your application whose record it is.

* Asking alone gives 15 points and 5 for each further name, at most 30. It never blocks anybody.
* People in a browser still see your own page. So do programs that follow a link on your site, send a key or say that they are a robot, for example a search engine or a monitoring service. An attacker who says the same sees it too.
* A name that your application answers with anything but 404 is never touched. Some applications answer every address with the same page and status 200. This does nothing for them.
* It is off by default, because it changes answers of your site. A program of yours that relies on a 404 at one of these names would get the decoy. Turn off single names with `disabled_decoys`.
* It does not work with `-beside`. On [Cloudflare Workers](cloudflare-workers.md#decoys-where-your-site-has-nothing) it is called `GAPS`.

### Decoys that fit your site

Open **Decoys** in the panel and press **Look at my site**. SableWarden reads the first page of your application, guesses what it is built with and proposes up to five more decoys from a fixed list, for example old WordPress settings or the settings of an AI coding tool. Paths that visitors already asked for come first.

* You turn on each decoy with one click and can remove it at any time. The choice is kept in `decoys.json`.
* A path that your site answers is not offered, and it is checked once more when you click. If you later publish a real file at a path with a decoy, remove the decoy first. The Scout also reports such files if they are on its list.
* This works without AI. A connected model can choose from the same list, but it cannot add a path or turn anything on.

## Reports and other tools

When somebody uses a planted credential, the page of the attack tells it in a few lines under **How it went**. **Download as a picture** gives you the same as an image for your team or for social media. It holds no IP addresses and no places of your site, only decoy names that are the same for everybody, such as `/admin`.

**Download report** on the page of an incident gives you a document for your national CERT, hosting provider or auditor. Findings carry MITRE ATT&CK numbers and can be exported as STIX 2.1, ECS or CSV. [How to use them](integrations.md)

## Alerts

Set environment variables, then run `sablewarden test-alert`.

| Variable | Meaning |
|---|---|
| `SABLEWARDEN_DISCORD_WEBHOOK` | Discord webhook URL |
| `SABLEWARDEN_TELEGRAM_TOKEN`, `SABLEWARDEN_TELEGRAM_CHAT` | Telegram bot token and chat id |
| `SABLEWARDEN_WEBHOOK` | any URL that accepts JSON |
| `SABLEWARDEN_ALERT_LEVEL` | `low`, `medium` or `high` (default) |
| `SABLEWARDEN_ALERT_LANGUAGE` | `en` (default) or `pl`, also for the panel |

One alert per visitor and level per hour, and at most 20 per hour in total. Everything is still written to the log. All other settings are shown in `config.example.json` and can also be set as `SABLEWARDEN_LISTEN`, `SABLEWARDEN_UPSTREAM`, `SABLEWARDEN_SITE`, `SABLEWARDEN_DATA_DIR`, `SABLEWARDEN_TRUSTED_PROXIES` and `SABLEWARDEN_IGNORE`.

## Privacy

Everything stays on your server, apart from the alerts you turn on and the incidents you send to your AI. The log holds only suspicious requests: address, path, method and user agent, never bodies or query strings. For an attack pattern it holds only the kind of attack. The logs are limited to about 50 MB each by size, not by age. IP addresses are personal data under the GDPR, so mention this in your privacy policy.

## Known limits

* Tested with simulated visitors and [real scanners](benchmark.md#real-scanners), and in [a few runs with small AI agents](agent-runs.md), not against ARTEX or a strong model.
* An agent with a real browser that opens no decoy and sends no attack pattern is not noticed. More in the [threat model](threat-model.md).
* Attack patterns cover common forms only. They are reported, not stopped, and a harmless text can look like one.
* An attacker who changes the address and the program, and uses no planted credential, appears as separate visitors.
* Many people behind one address (an office, a mobile network) share one score.
* Planted credentials are searched only in the first 64 KB of a body, also after unpacking gzip and deflate. Other compression is not read.
* SableWarden is one more part that can fail between visitors and your site. Try it on a test site first.
* The Scout and the decoy proposals were tested on local test sites only.
* The exports were not tested with a real SIEM, MISP or OpenCTI.
* The AI connection was tested with simulated services only.
* No external security audit yet.
