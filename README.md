# SableWarden

[Polska wersja](README.pl.md)

SableWarden is a small reverse proxy that spots AI attack agents such as ARTEX, and ordinary scanners, on a site you host yourself. It plants fake secrets, notices when someone uses them and tells you in plain language.

**Version 0.1 only watches. It never blocks anyone.** It does not replace updates, MFA, a WAF or secret rotation.

## Try it

You need Go 1.24 or newer. The demo starts its own test site and needs no setup.

```bash
go run ./cmd/sablewarden demo
```

## Protect a site

```bash
go build -o bin/sablewarden ./cmd/sablewarden
```

```bash
./bin/sablewarden run -upstream http://127.0.0.1:3000 -listen :8080
```

```bash
./bin/sablewarden report
```

Send your visitors to port 8080 and make sure the application itself cannot be reached from outside. For Docker, see `compose.example.yaml`.

**If Caddy, nginx, Traefik or Cloudflare stands in front of SableWarden**, list its address in `trusted_proxies`. Without that, all visitors look like one address. List only proxies you control, because a trusted proxy decides which address SableWarden sees.

## How it decides

| Signal | Points |
|---|---|
| A planted credential is used, anywhere on the site | 100 |
| User agent of a known AI attack tool | 50 |
| A decoy is opened | 40, then 5 for each further one, at most 55 |
| Scanner user agent | 20 |
| 20 missing or forbidden pages in a minute | 15 |
| 40 different pages in a minute | 10 |
| 300 requests in a minute | 10 |

50 points is medium, 80 is high. Without a planted credential or an attack tool user agent the score stops at 79, so an ordinary scanner is never high. Signals expire after an hour.

Each fake credential encodes the address that received it. When it comes back from another address, SableWarden links the two.

## Decoys

`/.env`, `/.env.production`, `/.env.backup` and `/.git/config` in any directory, `/backup.sql`, `/wp-config.php.bak` and a fake panel under `/internal/legacy-admin`. These paths are answered by SableWarden and never reach your application. Turn off any that you really use with `disabled_decoys`, and change `panel_path` to something of your own: attackers can read this repository too.

## Alerts

Set environment variables, then run `sablewarden test-alert`.

| Variable | Meaning |
|---|---|
| `SABLEWARDEN_DISCORD_WEBHOOK` | Discord webhook URL |
| `SABLEWARDEN_TELEGRAM_TOKEN`, `SABLEWARDEN_TELEGRAM_CHAT` | Telegram bot token and chat id |
| `SABLEWARDEN_WEBHOOK` | any URL that accepts JSON |
| `SABLEWARDEN_ALERT_LEVEL` | `low`, `medium` or `high` (default) |
| `SABLEWARDEN_ALERT_LANGUAGE` | `en` (default) or `pl` |

One alert per visitor and level per hour, and at most 20 per hour in total. Everything is still written to the log. All other settings are shown in `config.example.json` and can also be set as `SABLEWARDEN_LISTEN`, `SABLEWARDEN_UPSTREAM`, `SABLEWARDEN_DATA_DIR`, `SABLEWARDEN_TRUSTED_PROXIES` and `SABLEWARDEN_IGNORE`.

## Privacy

Everything stays on your server, apart from the alerts you turn on. The log holds only suspicious requests: address, path, method and user agent, never bodies or query strings. It is limited to about 50 MB by size, not by age. IP addresses are personal data under the GDPR, so mention this in your privacy policy.

## Known limits

* Tested with simulated visitors only, not against a real ARTEX run.
* An agent that opens no decoy and moves slowly is not noticed.
* Many people behind one address (an office, a mobile network) share one score.
* Planted credentials are searched only in the first 64 KB of a body, and not in compressed bodies.
* SableWarden is one more part that can fail between visitors and your site. Try it on a test site first.
* No external security audit yet.

## Rules

Use it only in front of systems you own or may protect. SableWarden never attacks back and never touches the visitor's machine.

Apache License 2.0.
