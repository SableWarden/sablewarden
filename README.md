<img src="docs/logo.svg" alt="" width="96" height="96">

# SableWarden

**Open source defence for your site against AI attack agents such as ARTEX, and against ordinary scanners.** One small program on your own server. It notices the attack, blocks it, and sends the attacker into places that are not real.

[Guides](docs/README.md) | [Reference](docs/reference.md) | [How ARTEX works](docs/artex.md) | [Roadmap](ROADMAP.md) | [Help us shape it](#help-us-shape-it)

![A short film: an attacker looks for the admin door, and a false house stands up in front of it. Its back is plywood with the word decoy](docs/trap.webp)

## Were you attacked already?

Your server has written it down. This reads the logs of nginx, Apache or Caddy, installs nothing in front of your site and sends nothing anywhere:

```bash
mkdir -p bin && curl -fsSL https://github.com/SableWarden/sablewarden/releases/latest/download/sablewarden_linux_amd64.tar.gz | tar -xz -C bin ./sablewarden
```

```bash
sudo ./bin/sablewarden check /var/log/nginx/access.log*
```

![Output for a sample log: who attacked, when, and what they tried](docs/check.png)

It also says what to do next. Then follow [When you are attacked](docs/incident.md).

Files for ARM, macOS and Windows, with checksums, are on the [release page](https://github.com/SableWarden/sablewarden/releases/latest). Or [build it yourself](docs/reference.md#build-it-yourself).

## Set the trap

This is what the film shows. With the program from above, and your application on port 3000:

```bash
./bin/sablewarden run -upstream http://127.0.0.1:3000 -listen :8080 -trap
```

`-trap` turns on three things at once:

* `-gaps` puts a door where your site has none, such as `/admin`, with a planted password beside it.
* `-office` lets that password open [a false back office](docs/office.md) full of invented customers and orders.
* `-block` closes your real site to whoever used it, for a limited time.

Knock on the door yourself, and then open the same address in a browser:

```bash
curl http://127.0.0.1:8080/admin
```

The program gets the decoy, the browser gets your own page. SableWarden never blocks private addresses, so a try from the same machine does not close the site.

Use `-gaps -office` instead if you want to watch first and block nobody. [How `-gaps` decides, and where it does not work](docs/reference.md#decoys-where-your-site-has-nothing)

## What an attacker meets

| The attacker | SableWarden |
|---|---|
| looks for `/.env`, backups and admin panels | answers with decoys, different on every installation |
| takes a password from there | gave them a fake one that carries the address it was given to |
| uses that password, from any address | recognises it, links both addresses and tells you |
| tries SQL injection and other attacks | blocks the address, if you turned blocking on |
| comes back | can be sent to a copy of your application without real data, which you prepare |
| signs in to the fake admin panel | can be let into [a false back office](docs/office.md) that costs an AI agent time and tokens |

**Without `-block` it only watches.** You see what it would block and turn blocking on when you agree. SableWarden never attacks back.

## Protect a site

Look at it first. The demo brings its own test site:

```bash
./bin/sablewarden demo
```

| Your site | How | Guide |
|---|---|---|
| nginx on your server | Beside your site. If SableWarden stops, the site goes on | [Beside nginx](docs/beside.md) |
| Any application on your server, or Docker | In front of it: `sablewarden run -upstream http://127.0.0.1:3000 -listen :8080` | [In front of an application](docs/reference.md#in-front-of-an-application) |
| Cloudflare Workers | A smaller version at Cloudflare, with the same trap: `"TRAP": "on"`. It needs more tests | [Workers](docs/cloudflare-workers.md) |
| Vercel, Netlify, Render and others | Ready rules and files | [Other hosting](docs/hosting.md) |

If it stands in front, make sure that the application cannot be reached past it.

## What else is inside

![The panel with sample data](docs/panel.png)

* **[Panel](docs/reference.md#panel)** on your server, and [alerts](docs/reference.md#alerts) to Discord, Telegram or a webhook.
* **[One attack, many addresses](docs/reference.md#attacks-from-many-addresses).** Findings that belong together become one story: how far it got and what usually comes next.
* **[A check of your own site](docs/reference.md#check-your-own-site)** for files with secrets, open debugging pages and weak settings.
* **[Reports](docs/integrations.md)** for your CERT, hosting provider or SIEM, with MITRE ATT&CK numbers.
* **[Explain with AI](docs/reference.md#your-own-ai-optional)**, with your own model or key. Off by default, and nothing depends on it.
* **[Skills for Claude Code, Cursor and similar assistants](https://github.com/SableWarden/skills)** that check and repair your app.

It is one Go program without other packages. What it finds stays on your server, unless you turn on alerts or AI.

## What we know, and what we do not

**Tested:** simulated visitors, [real scanners](docs/benchmark.md) and one real site at Cloudflare. In our test beside nginx an answer took 1.4 ms instead of 0.8 ms.

**First runs with real AI agents.** In a closed laboratory, all six agents that met [decoys at names like `/admin`](docs/reference.md#decoys-where-your-site-has-nothing) used the planted password or key. With blocking on, the shop then closed to them, and most went on to "steal" invented data. Before that addition, one agent quietly read 12 orders of other people. [All runs, good and bad](docs/agent-runs.md)

![How one of these runs went, as the panel tells it: tried /admin, used a planted password, the real site closed, read invented customers](docs/story.png)

**Still open:** these were small tests of our own, with one small model. [We are looking for somebody to run a stronger one](https://github.com/SableWarden/sablewarden/issues/20).

**It misses** an agent that uses a real browser, opens no decoy and sends no attack that it knows. There was no external security audit. It does not replace updates, a second factor at login, a firewall or changing leaked passwords. [All known limits](docs/reference.md#known-limits) and the [threat model](docs/threat-model.md).

## Other projects

We are not the only ones, and some may fit you better. [Which one for what](docs/compare.md)

## Help us shape it

Attack agents are open source. Defence should be too, and it should be built by more than one person.

* **[Tasks that wait for somebody](https://github.com/SableWarden/sablewarden/issues?q=is%3Aissue%20state%3Aopen%20label%3A%22help%20wanted%22)**, small and large, and [how to contribute](CONTRIBUTING.md).
* **Tell us what `check` missed** in your logs, in an [issue](https://github.com/SableWarden/sablewarden/issues). Remove real addresses first.
* **Where this goes:** sites that warn each other, so that who attacks one is known to the others. [Roadmap](ROADMAP.md) and [why this direction](docs/direction.md).

Security problems: [SECURITY.md](SECURITY.md). Use SableWarden only in front of systems that you own or may protect.

Apache License 2.0. The panel includes the fonts Hubot Sans and JetBrains Mono under the SIL Open Font License, see `internal/panel/fonts`. Other sources are named in [NOTICE](NOTICE).
