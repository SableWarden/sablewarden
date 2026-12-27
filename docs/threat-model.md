# Threat model

[Polska wersja](pl/threat-model.md) | [All guides](README.md)

What SableWarden protects, from whom, and how it can fail itself. Written for people who decide whether to trust it.

## What it is for

It stands in front of a web application, notices attackers early and keeps evidence. It is not a WAF and does not repair the application.

| Attacker | Noticed | Stopped |
|---|---|---|
| Agent or scanner with a known name | Yes | Named AI agents that also open a decoy, if blocking is on |
| Agent that hides its name | Usually, by decoys or behaviour | Only after it uses a planted credential |
| Thief of a planted credential | Yes, also from another address | Yes, if blocking is on |
| Slow password guessing on the real login | Yes, from 20 refused logins in an hour | No, limit it in the application |
| One attack spread over very many addresses | Only with a shared credential or tool name | No |
| Person or agent with a real browser that touches nothing suspicious | No | No |
| Flood of traffic | No | No, use your hosting provider or a CDN |
| Attack on something other than the website, for example SSH or a stolen laptop | No | No |

## Attacks on SableWarden itself

| Danger | What limits it | What remains |
|---|---|---|
| Someone sends victims to a decoy to get them blocked | Credentials that could come from a forged link never block. Browser headers are checked. | Older browsers and plain HTTP give less information |
| A false address in `X-Forwarded-For` | Accepted only from `trusted_proxies` | A wrong setting makes every address worthless |
| Many false visitors fill the memory | Fixed limit of remembered visitors | Old visitors are forgotten during a flood |
| Many findings fill the disk | Logs change files at a fixed size | Old evidence is overwritten, so copy it early |
| Hostile text in logs, panel, alerts, reports or the AI | Cleaned, escaped and passed as data | A person can still believe a lie in a user agent |
| Someone opens the panel | Local address and password | Anyone with access to the server account |
| Someone reads the data folder | Files are readable only by their owner | The secret inside can create valid decoy passwords |
| SableWarden stops | Your service manager starts it again | The site is unreachable in the meantime |

## What an attacker learns from this repository

Everything except your secret: rules, limits and default decoys. That is why the planted passwords depend on a secret made on your server, and why you should change `panel_path` and add your own decoys. Slow and careful attackers gain most from reading the rules.

## Trust

* Only the Go standard library, no other packages in the program.
* No calls home and no account. The program contacts only your application, the alerts and the AI that you set up, and your own site when you run the Scout.
* No external audit yet. Report a problem as described in [SECURITY.md](../SECURITY.md).
