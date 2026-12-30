# Roadmap

Plans, not promises.

## v0.3: bring your own AI

Status: built, tested with simulated models only.

Off by default. The user connects a model with their own API key, or a local model through an OpenAI compatible address.

1. **Explain.** A button in the panel turns one incident into plain language: what happened, how serious it is, what to check next.
2. **Ask.** Questions about the findings, answered only from the event and audit logs.
3. **Suggest.** The AI proposes a block or an exception. A person confirms it with one click.

## v0.4: proactive blue agents

Status: built and tested on local sites only.

* **Scout** checks the owner's own site for exposed files, missing headers and old software. It works only on domains whose ownership was verified, reads only and exploits nothing.
* **Decoy planner** proposes decoys that fit the site.
* **Watcher** groups findings from many addresses into one attack and predicts the next step.

## v0.5: answers to ARTEX

Status: built, tested with simulated traffic only.

* [Analysis of ARTEX](docs/artex.md) with quotes and our defence for each point.
* Decoys that look like the protected application.
* New signals: attack patterns, marks of attack tools, slow searches, refused logins, changing names.
* Optional slowing down of suspicious visitors.
* The Scout finds secret keys in JavaScript.
* [Security guides for founders](docs/README.md).

## v0.6: behaviour, not names

Status: built, tested with simulated traffic only.

* [Ten more attack agents](docs/agents.md) analysed, 28 tools known by name or mark.
* New signals for agents that hide: false browsers, a search for the API description, pauses to think.
* An optional trail from `robots.txt` to the decoy panel.
* [Incident reports](docs/integrations.md) for a CERT, MITRE ATT&CK numbers, export as STIX, ECS and CSV.
* [A repeatable measurement](docs/benchmark.md) with the attackers that we miss, and a [threat model](docs/threat-model.md).

## v0.7: automatic blocking that is hard to abuse

Status: built, tested with real scanners on a closed test shop and with simulated traffic.

* Automatic blocks for a series of attacks, such as SQL injection, and for floods. Off by default, as before.
* Tests in which somebody tries to get an innocent visitor, a search engine or a whole office blocked.
* [Refusing throwaway email addresses](docs/junk-accounts.md) in sign up forms.
* Repaired: several ways to abuse version 0.6, listed in the [threat model](docs/threat-model.md).

## v0.8: protection at Cloudflare

Status: built, tested with a simulated account, not yet with a real one.

* [Three rules added with a button](docs/cloudflare.md) after the owner has seen them, and removed with another.
* A mode for floods from many addresses.
* The word `cloudflare` in `trusted_proxies`.
* A clear page in English or Polish for a visitor who is blocked.

## v0.9: other hosting

Status: built, tested with the providers' own programs, not yet with real accounts.

* [Three rules for the firewall of Vercel](docs/hosting.md#vercel) that the owner reads before they go live.
* [Two files for Netlify](docs/hosting.md#netlify).
* A guide for Render, Railway and Fly.io, not yet tried there.
* [Recommended tools](docs/tools.md): what to use beside SableWarden, and what for.

## SableWarden on Cloudflare Workers

Status: first version built, tested in the engine of Cloudflare and on one real site. It needs more tests.

* [A Worker in front of the app](docs/cloudflare-workers.md) with decoys, planted passwords, detection, blocks and alerts.
* Tests that compare its decisions with the main program.
* A page with the last findings and blocks, only for the owner.
* [A false back office](docs/cloudflare-workers.md#a-false-back-office) for whoever uses a planted password.
* Later: reports, password guessing and the search for hidden pages.

## Skills for coding assistants

Status: public, tested with two AI models on one small app.

* [Four skills](https://github.com/SableWarden/skills), in a repository of their own: secure an app, stop junk accounts, act during an attack, set up SableWarden.

## Next

[Why this direction](docs/direction.md)

* Runs of stronger agents. [So far](docs/agent-runs.md) one small model and Strix attacked our laboratory. [We are looking for somebody who wants to run a stronger one](https://github.com/SableWarden/sablewarden/issues/20).
* Sharing proven attackers between installations that choose it.

## Rules for every AI feature

* The model has no keys, no shell and no network of its own. It can only pick from a fixed list of actions.
* Limits live in code. The model cannot change them, make a permanent change or remove an exception.
* Logs contain text written by attackers. It is passed as data, and the answer is checked against a schema.
* Before anything leaves the server, the panel shows what will be sent. Addresses are replaced with labels by default.
* API keys come from the environment or a private file, and never appear in the panel, logs or alerts.
* A daily request limit protects the user's bill, because an attacker can create many incidents.
* Everything works without AI.

## v1.0

External security audit, stable configuration, signed releases.

## v0.10: beside the site

Status: built, tested with a real nginx and simulated visitors, not yet on a busy site and not with a real agent.

* `sablewarden check` explains an attack from existing access logs.
* [SableWarden beside nginx](docs/beside.md) instead of in front of the site.
* A false copy of the application for proven attackers.
* [A false back office](docs/office.md) behind the decoy panel.

## v0.11: Workers and a slow disk

Status: built, and the office on Workers was tried by a script on one real site at Cloudflare, not with a real agent.

* [The false back office on Cloudflare Workers](docs/cloudflare-workers.md#a-false-back-office).
* A slow disk no longer holds up visitors when blocks are stored.
* A limit for wrong passwords in the panel, and only trusted proxies can speak for visitors beside nginx.

## v0.12: what real agents taught us

Status: built, and tried with one small AI agent in our own laboratory. Not yet with a strong model or on a busy site.

* [Decoys where the site has nothing](docs/reference.md#decoys-where-your-site-has-nothing), at names such as `/admin`.
* A program that attacks and then reads records by number is blocked.
* [All runs with real agents](docs/agent-runs.md), good and bad.
* Alerts try again when the channel does not answer.

## v0.13: the trap in one word

Status: built, and tried with one small AI agent in our own laboratory. Not yet with a strong model or on a busy site.

* [`-trap`](docs/reference.md#the-whole-trap) turns on the decoys, the false back office and blocking together, also on Cloudflare Workers.
* The panel tells how an attack went, and makes a picture of it without addresses.
* A planted password beside a missing record. It has caught nobody yet.
* Decoys where the site has nothing, and the rule for records after an attack, on Cloudflare Workers.
