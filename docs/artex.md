# ARTEX: what it does and how we defend

[All guides](README.md)

ARTEX is an open source program for penetration tests in which AI agents do the work. It was made for tests that the owner has allowed. Criminals use it too: [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/) describes this and the [FBI](https://www.ic3.gov/PSA/2026/PSA261205) warns about it.

Every point below has the same parts: a quote, our defence, your task, and what we do not stop. Quotes are literal and link to a fixed version of the source. There are no attack instructions here.

**Important:** we read the code and the reports, but did not run ARTEX. SableWarden was tested with simulated traffic and with [other, smaller AI agents](agent-runs.md).

## In short

| ARTEX | SableWarden | Do we see it |
|---|---|---|
| Plans and works in parallel | Watcher | partly |
| Fast search | speed signals, `-slow` | yes |
| Slow search | `slow_search` | partly |
| Test paths | `attack_tool_probe` | known ones |
| Collecting secrets | decoys and planted passwords | yes, on your site |
| Recognising decoys | decoys that look like your app | against the published rules |
| Injection | `attack_pattern` | reported, not stopped |
| Logins | `many_failed_logins` | partly |
| Reading the frontend | Scout | you repair it first |
| Changing names | `changing_user_agent` | partly |
| Staying inside | none | no |

## 1. It plans, then works in parallel

> a planner splits a goal into intents, workers execute them with real tools

Source: [ARTEX, README.md](https://github.com/BaaRai/ARTEX/blob/865dc0879fda5104047ae379d4933190a8dfb110/README.md#L30).

> A target sees up to three interleaved, strictly serial streams from one address

Source: [ThreatDefence](https://github.com/ThreatDefence/agentic-attack-detections/blob/19e7f5e98dc23261f237b7686ea1fdb6b0b34855/frameworks/artex/source-code-signals.md#L28).

**Our defence.** One score for each visitor, whatever tools are used. The Watcher joins several addresses into one attack when there is a reason to.

**Your task.** Read the attack in the panel as one story, not as single requests.

**What we do not stop.** An attacker who changes address, network and program, and uses no planted credential, looks like several visitors.

## 2. It asks for a lot, quickly

> The most reliable and durable signal of ARTEX activity is behavioral: ARTEX sends a wide variety of requests in a brief time

Source: [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/).

> ARTEX agents send hundreds of requests to learn which paths a server allows and harvest API documentation

Source: [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/).

**Our defence.** Signals for 20 missing pages, 40 different pages or 300 requests in a minute. With `-slow`, a suspicious visitor gets 60 pages a minute and then the answer 429 with a waiting time.

**Your task.** Turn off public API documentation if the API is not meant for others.

**What we do not stop.** With `-block`, a program that floods the site is blocked. A fast browser is only limited, because offices and mobile networks share addresses.

## 3. It can also be patient

> `quiet` = 2 req/s per host (burst 4, 1 in flight), `balanced` = 5 req/s

Source: [ARTEX, README.md](https://github.com/BaaRai/ARTEX/blob/865dc0879fda5104047ae379d4933190a8dfb110/README.md#L813).

> On 429 or 503 the governor honors `Retry-After` and pauses the whole host.

Source: [ThreatDefence](https://github.com/ThreatDefence/agentic-attack-detections/blob/19e7f5e98dc23261f237b7686ea1fdb6b0b34855/frameworks/artex/source-code-signals.md#L41).

**Our defence.** New in 0.5: `slow_search` counts missing pages over an hour, so a slow search adds up too. `-slow` sends `Retry-After`, which ARTEX respects when this profile is on.

**Your task.** Look at the panel once in a while, not only at the alerts.

**What we do not stop.** Fewer than 60 missing pages in an hour, without touching a decoy, stay unnoticed. The profile is off by default, and command line tools can ignore the waiting time.

## 4. It learns what "not found" looks like

> Diff the 404s, not the 200s.

Source: [ARTEX, docs/external-surface-methodology.md](https://github.com/BaaRai/ARTEX/blob/865dc0879fda5104047ae379d4933190a8dfb110/docs/external-surface-methodology.md#L71).

> Requested before every fuzzing run to learn what not found looks like

Source: [ThreatDefence](https://github.com/ThreatDefence/agentic-attack-detections/blob/19e7f5e98dc23261f237b7686ea1fdb6b0b34855/frameworks/artex/source-code-signals.md#L96).

**Our defence.** New in 0.5: `attack_tool_probe` knows the published test paths, such as `zzz-nonexistent`, and two request headers.

**Your task.** Give all missing pages the same short answer.

**What we do not stop.** The words are easy to change. Anyone can also put them into a link, so they are never proof.

## 5. It collects secrets

> Monitoring and dashboards are credential vaults

Source: [ARTEX, docs/external-surface-methodology.md](https://github.com/BaaRai/ARTEX/blob/865dc0879fda5104047ae379d4933190a8dfb110/docs/external-surface-methodology.md#L88).

> an AI agent went from searching GitHub for client secrets to taking data from Azure Key Vault in five minutes.

Source: Microsoft, quoted by [ThreatDefence](https://github.com/ThreatDefence/agentic-attack-detections/blob/19e7f5e98dc23261f237b7686ea1fdb6b0b34855/frameworks/artex/README.md#L30).

**Our defence.** Our main defence. Decoys answer at places such as `/.env`, and each fake password remembers who received it. When it is used, that is proof, also from another address. New decoys: settings of AI tools, API descriptions and Spring Actuator.

**Your task.** Replace every secret that was ever public. Five minutes is less than you need to react by hand, so turn on `-block` once you trust the results.

**What we do not stop.** Secrets on GitHub, in the cloud or on a laptop are outside our view.

## 6. It looks for decoys

> suspected_decoy_trap: 200 response on a path outside of the application's own links does not come from the application

Source: [ARTEX, traffic/decoy_guessed.go](https://github.com/BaaRai/ARTEX/blob/865dc0879fda5104047ae379d4933190a8dfb110/traffic/decoy_guessed.go#L28).

> A static front proxy mock usually drops them.

Source: [ARTEX, traffic/deception.go](https://github.com/BaaRai/ARTEX/blob/865dc0879fda5104047ae379d4933190a8dfb110/traffic/deception.go#L55).

**Our defence.** New in 0.5: decoys carry the usual headers of your application, with fresh request ids and without cookies. They have a file date, and two directories never hold the same file. We leave out text that gives orders to an AI, because ARTEX treats it as the mark of a trap.

**Your task.** Change `panel_path` if you installed version 0.8 or earlier, and turn on decoys that fit your site.

**What we do not stop.** Written against the published rules and tested with our own tests, not with a running ARTEX. SableWarden learns the headers from your pages, so decoys fit in only after a few visits. An agent can still become suspicious for other reasons.

## 7. It tests every input

> Is this parameter open to SQL injection?

Source: [ARTEX, docs/injection-probes.md](https://github.com/BaaRai/ARTEX/blob/865dc0879fda5104047ae379d4933190a8dfb110/docs/injection-probes.md#L10).

> ARTEX is primarily a web application penetration testing tool.

Source: [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/).

**Our defence.** New in 0.5: `attack_pattern` names seven kinds of attack in addresses and bodies. Several kinds from one visitor add up to medium risk. The log holds the kind, never what was sent.

**Your task.** Repair the code, see [Your site](website.md). A filter only buys time.

**What we do not stop.** We recognise common forms, report them and let them through. SableWarden is no WAF. Mistakes in your own logic, such as reading another user's data, look like normal requests.

## 8. It attacks logins

> After two refused logins in a row the next ones are not sent.

Source: [ARTEX, docs/login-guard.md](https://github.com/BaaRai/ARTEX/blob/865dc0879fda5104047ae379d4933190a8dfb110/docs/login-guard.md#L27).

> In one Storm-0940 campaign that used ARTEX, Microsoft recorded more than 151,000 failed sign-ins, peaking at 2,900 failures per minute.

Source: [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/).

**Our defence.** New in 0.5: `many_failed_logins` for 20 refused logins in an hour, and unsigned login tokens are recognised. The fake admin panel catches those who try planted passwords.

**Your task.** Limit attempts for each account in your app, and use two step login.

**What we do not stop.** The two quotes show both sides: the tool can be careful, and its users can be reckless. We count only [answers that we recognise as a refused login](logins.md), and one guess from each of many addresses is not noticed.

## 9. It reads your frontend

> discover as completely as possible: **backend APIs** (paths, methods, parameters, response bodies), **frontend routes**, and **UI feature trigger points**

Source: [ARTEX, skills/api-recon/SKILL.md](https://github.com/BaaRai/ARTEX/blob/865dc0879fda5104047ae379d4933190a8dfb110/skills/api-recon/SKILL.md#L8).

**Our defence.** New in 0.5: the Scout reads your scripts first. It reports secret keys, public source maps, API descriptions and settings of AI tools.

**Your task.** Assume that every address in your JavaScript is known. Check rights on the server.

**What we do not stop.** The Scout reads up to ten scripts of the first page and knows a fixed list of key formats. Reading public files is no attack, so nobody is reported for it.

## 10. It changes its name

> By default, ARTEX does not take any measures to obfuscate its malicious activity.

Source: [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/).

One fork goes further. Its [documentation, in Chinese](https://github.com/RuoJi6/ARTEX/blob/8f7e6fa9c33fc1d472afeecfa9d05f1651e57bec/HTTP_USER_AGENT.md) describes how the ARTEX names were removed and one of 20 real browser names is chosen at random.

**Our defence.** We know the published names of ARTEX, AntiFox, ScopeWeaver, HexStrike and others. New in 0.5: `changing_user_agent` for five or more names among missing pages and decoys in an hour.

**Your task.** Do not rely on a list of forbidden names, ours included.

**What we do not stop.** A fork that keeps one ordinary browser name for each address gives nothing away here. Then only behaviour and decoys are left.

## 11. Once inside, it stays

> several short-lived web shells with incrementing names

Source: [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/).

> curl with rotating webhook.site URLs to deliver scripts and return command output

Source: [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/).

**Our defence.** Nothing here. SableWarden stands in front of the site and cannot see inside the server.

**Your task.** Let the server contact only what it needs. Make the site folder read only. Follow [When you are attacked](incident.md).

**What we do not stop.** You need other tools here, for example the alerts of your hosting or an agent on the server.

## What follows from this

1. **Repair the simple things.** ARTEX looks for what was left open. Start with the [ten steps](start.md).
2. **Plant decoys.** A name, an address and a speed can be changed. Using a password that exists only in a decoy is hard to explain as anything but an attack.
3. **React automatically, but with care.** Turn on `-slow`, and `-block` after some time of watching.
4. **Do not count on one tool.** Ours included.

Do you know a report that is missing here, or see a mistake? Open an issue with a link to the source.
