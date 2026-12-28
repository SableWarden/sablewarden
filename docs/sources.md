# Sources

[All guides](README.md)

As of December 2026. We say how we know each thing, so you can check it.

## Read directly

| Source | What we took from it |
|---|---|
| [ARTEX source code](https://github.com/BaaRai/ARTEX/tree/865dc0879fda5104047ae379d4933190a8dfb110), AGPL 3.0 | How it searches, paces itself, tests inputs and recognises decoys. Short quotes only, no code. |
| [ARTEX fork by RuoJi6](https://github.com/RuoJi6/ARTEX/tree/8f7e6fa9c33fc1d472afeecfa9d05f1651e57bec), AGPL 3.0 | Removal of the names that give the tool away |
| [Microsoft, 25 November 2026](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/) | Behaviour in real attacks and advice for defenders. We read the first half word for word and the rest as a summary, and quote only what we read word for word. |
| [ThreatDefence detections](https://github.com/ThreatDefence/agentic-attack-detections/tree/19e7f5e98dc23261f237b7686ea1fdb6b0b34855), MIT | Analysis of ARTEX traffic and a [list of marks](https://github.com/ThreatDefence/agentic-attack-detections/blob/19e7f5e98dc23261f237b7686ea1fdb6b0b34855/iocs/indicators.csv) that names the publisher of each one |
| Source code of ten more agents, linked in [AI attack agents](agents.md) | How they hide, what they ask for first, what they know about decoys. We read the instructions and network code, not every file. |
| [A Gingerbread House for LLM Agents](https://arxiv.org/abs/2611.07611), Roh and others, 2026 | The idea of sending proven attackers into a false copy, and what it did in their tests. We read the main text, not the whole appendix. |
| [MITRE ATT&CK 20.2](https://github.com/mitre-attack/attack-stix-data) | Numbers, names and tactics of techniques |
| [Artemis](https://github.com/CERT-Polska/Artemis/tree/3a7e2767c858fa951fc4dfef771cc113bef9e990) and [n6](https://github.com/CERT-Polska/n6/tree/d285ef6131298611cd0ecb4c187421b18a11a552), CERT Polska | How a national team reports and shares data. Ideas only, no code. |

## Known only through ThreatDefence

We could not open these reports while writing. The marks that they published come from the ThreatDefence list: Wiz, Datadog Security Labs, Unit 42, ExtraHop, Dragos, SANS ISC and the [FBI announcement](https://www.ic3.gov/PSA/2026/PSA261205).

## Our own knowledge

The guides for founders ([ten steps](start.md), [your site](website.md), [your project](project.md), [when you are attacked](incident.md)) hold widely accepted advice. They are not legal advice and do not replace an audit.

## Not checked

* We did not run ARTEX or any other agent against SableWarden.
* Attack tools change often. A mark that works today can be gone tomorrow.
