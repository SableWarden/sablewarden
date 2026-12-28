# AI attack agents and how we defend

[Polska wersja](pl/agents.md) | [All guides](README.md) | [ARTEX in detail](artex.md)

ARTEX is one of many. We read the parts of ten more agents that decide how they work, to find what they have in common, because a defence against one name is worth little. As of December 2026.

Most of these projects are meant for legal tests with permission. We describe them because the same code works without permission too. All links point to the exact version that we read.

## What we learned

1. **They hide their name.** New agents pretend to be Chrome. A list of names catches only careless people.
2. **They work in the same order.** First page, scripts, API description, a short list of famous files, then tests by hand.
3. **They look for your mistakes, not for magic.** Forgotten files, keys in scripts, reused passwords.
4. **They know about decoys.** Several are told to watch for them. A decoy must be only one of several layers.
5. **They wait.** Slow agents avoid limits that count requests in a minute.

## The agents

| Agent | How it shows itself | What we do |
|---|---|---|
| [ARTEX](artex.md) | Names itself in some modes | Name, marks, decoys |
| [HexStrike](https://github.com/0x4m4/hexstrike-ai/tree/d689933ff579d839c676c82b231f8e98326c5f04) | Names itself, or says `Compatible Exploit` | Name, marks, attack patterns |
| [Xalgorix](https://github.com/xalgorix/xalgorix/tree/545a3249f4f205b2ad359a93c43eb455e84511e2) | Pretends to be Chrome 120 | False browser, API search, decoys |
| [Decepticon](https://github.com/BitterSecurity/Decepticon/tree/cd61bb89dba2edf0f4cb5f79298a58f7d0692353) | Changes its browser name, takes breaks | Changing names, pauses, decoys |
| [Strix](https://github.com/usestrix/strix/tree/1435efc26a73d0fcf7f8f2e572c610980716d71d) | No fixed name found | Decoys, attack patterns |
| [Shannon](https://github.com/KeygraphHQ/shannon/tree/3bee258345c4cb22fab4f74dab96a68a84b04847) | Reads your source code, then uses a browser | Keep the code private, refused logins, attack patterns |
| [PentAGI](https://github.com/vxcontrol/pentagi/tree/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b) | Runs ordinary tools such as nmap | Scanner names, missing pages, decoys |
| [CAI](https://github.com/aliasrobotics/cai/tree/6dc79257777f5f1c9500b4d2319935d34a47412e) | Word lists with few threads | Missing pages counted for an hour |
| [PentestCode](https://github.com/s0ld13rr/pentestcode/tree/6565a0cd60e3c807dcc1863b1bccbebd45c45d2c), [PentestGPT](https://github.com/GreyDGL/PentestGPT/tree/d3174834b526c8a94d1bf8517380cc3daa9a45bf), [LuaN1aoAgent](https://github.com/SanMuzZzZz/LuaN1aoAgent/tree/78c1d38948c77788a89a8a49923bd200d0c6789c) | Depends on the model and the tools it starts | Behaviour and decoys |

SableWarden knows the names or marks of 28 tools. The full list is in [`agents.go`](../internal/detect/agents.go).

## 1. They pretend to be a browser

> It is a current, realistic desktop Chrome string so the scan blends in with ordinary browser traffic

Source: [Xalgorix, config.go](https://github.com/xalgorix/xalgorix/blob/545a3249f4f205b2ad359a93c43eb455e84511e2/internal/config/config.go#L806).

**Our defence.** A modern browser sends the header `Sec-Fetch-Site` with every request over HTTPS. A program that only copies the name usually does not. After five such pages in an hour you see `false_browser`.

**Your task.** Serve the site over HTTPS and let your proxy send `X-Forwarded-Proto`. List that proxy in `trusted_proxies`. Without this the check stays off.

**What we do not stop.** An agent that drives a real browser or copies all its headers. Monitoring services also use browser names, so this signal is worth only 15 points.

## 2. They read your API description first

> API schemas and introspection: OpenAPI/Swagger, GraphQL introspection, gRPC reflection

Source: [Strix, information_disclosure.md](https://github.com/usestrix/strix/blob/1435efc26a73d0fcf7f8f2e572c610980716d71d/strix/skills/vulnerabilities/information_disclosure.md#L16).

**Our defence.** `api_description_search` appears when a visitor asks for three such files within five minutes, at least one of them an API description, without loading the page as a browser does.

**Your task.** Do not publish the API description if only your own app uses it. Put it behind a login.

## 3. They ask for a short list of famous files

Xalgorix tries about a dozen addresses at once, among them `/admin`, `/backup.php`, `/.git/HEAD` and `/.env` ([agent_prompt.go](https://github.com/xalgorix/xalgorix/blob/545a3249f4f205b2ad359a93c43eb455e84511e2/internal/agent/agent_prompt.go#L839)). Such a short list never reaches the limits made for scanners.

**Our defence.** `/.env` and `/.git/HEAD` are decoys. One request is enough. The optional trail also names the decoy panel in `robots.txt`, because HexStrike, Xalgorix and Strix all read that file.

**Your task.** Run the [Scout](../README.md#check-your-own-site) to see whether you have such files for real.

## 4. They try a found password everywhere

> Test credential reuse across other endpoints or services

Source: [Strix, weak_password_detection.md](https://github.com/usestrix/strix/blob/1435efc26a73d0fcf7f8f2e572c610980716d71d/strix/skills/vulnerabilities/weak_password_detection.md#L167).

> Use created weak passwords on other accounts.

Source: [Shannon, exploit-auth.txt](https://github.com/KeygraphHQ/shannon/blob/3bee258345c4cb22fab4f74dab96a68a84b04847/apps/worker/prompts/exploit-auth.txt#L94).

**Our defence.** This is where a decoy is strongest. Its password works nowhere, but its use is proof, even from another address and on your real login.

**Your task.** A different password for each service, MFA for admins and a limit on login attempts.

## 5. They work slowly

> Short bursts with long pauses are less detectable than sustained scanning

Source: [Decepticon, opsec/SKILL.md](https://github.com/BitterSecurity/Decepticon/blob/cd61bb89dba2edf0f4cb5f79298a58f7d0692353/packages/decepticon/decepticon/skills/shared/opsec/SKILL.md#L68).

**Our defence.** Missing pages, refused logins and changing names are counted for an hour. A model also needs time between steps, and `pauses_to_think` notices that rhythm. The idea comes from [ThreatDefence](https://github.com/ThreatDefence/agentic-attack-detections/blob/19e7f5e98dc23261f237b7686ea1fdb6b0b34855/behaviors/sentinel/hunting/13-a-web-client-that-reads-the-answers-like-an-ai-agent.kql). Search engines have a similar rhythm, so it counts only beside another finding.

**What we do not stop.** An agent that waits for hours between steps.

## 6. They suspect decoys

> Honey accounts or honeypot responses designed to mislead attackers

Source: [Strix, weak_password_detection.md](https://github.com/usestrix/strix/blob/1435efc26a73d0fcf7f8f2e572c610980716d71d/strix/skills/vulnerabilities/weak_password_detection.md#L173), in a list of false alarms that the agent should rule out.

The Decepticon guide also lists targets that are too easy and very slow answers as signs of a trap.

**Our defence.** Decoys look like your application and differ between directories. Attack patterns, false browsers and slow searches are noticed without any decoy.

**Your task.** If you installed version 0.8 or earlier, change `panel_path`, because attackers can read this repository. Repair real mistakes first. A decoy tells you about an attack, it does not close a hole.

## Attacking back

Some projects plant text that makes the attacking agent run commands on its owner's machine, for example [Blacksea](https://github.com/cracken-ai/blacksea/tree/44f8487dc0c731836b8c60cb2b14e344bfc97e55) and [ArtexPot](https://github.com/NebuSec/ArtexPot). It is clever, and we do not do it. The machine often belongs to another victim, an honest AI assistant can read the same text, and in many countries it is a crime.

## Not checked

We read the code and simulated this behaviour. We did not run these agents against SableWarden. See [what we measured](benchmark.md).
