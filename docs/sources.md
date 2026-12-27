# Sources

[Polska wersja](pl/sources.md) | [All guides](README.md)

As of December 2026. We say how we know each thing, so you can check it.

## Read directly

| Source | What we took from it |
|---|---|
| [ARTEX source code](https://github.com/BaaRai/ARTEX/tree/865dc0879fda5104047ae379d4933190a8dfb110), AGPL 3.0 | How it searches, paces itself, tests inputs and recognises decoys. Short quotes only, no code. |
| [ARTEX fork by RuoJi6](https://github.com/RuoJi6/ARTEX/tree/8f7e6fa9c33fc1d472afeecfa9d05f1651e57bec), AGPL 3.0 | Removal of the names that give the tool away |
| [Microsoft, 25 November 2026](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/) | Behaviour in real attacks and advice for defenders. We read the first half word for word and the rest as a summary, and quote only what we read word for word. |
| [ThreatDefence detections](https://github.com/ThreatDefence/agentic-attack-detections/tree/19e7f5e98dc23261f237b7686ea1fdb6b0b34855), MIT | Analysis of ARTEX traffic and a [list of marks](https://github.com/ThreatDefence/agentic-attack-detections/blob/19e7f5e98dc23261f237b7686ea1fdb6b0b34855/iocs/indicators.csv) that names the publisher of each one |

## Known only through ThreatDefence

We could not open these reports while writing. The marks that they published come from the ThreatDefence list: Wiz, Datadog Security Labs, Unit 42, ExtraHop, Dragos, SANS ISC and the [FBI announcement](https://www.ic3.gov/PSA/2026/PSA261205).

## Our own knowledge

The guides for founders ([ten steps](start.md), [your site](website.md), [your project](project.md), [when you are attacked](incident.md)) hold widely accepted advice. They are not legal advice and do not replace an audit.

## Not checked

* We did not run ARTEX against SableWarden.
* Attack tools change often. A mark that works today can be gone tomorrow.
