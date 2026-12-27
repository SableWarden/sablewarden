# Źródła

[English version](../sources.md) | [Wszystkie poradniki](README.md)

Stan na grudzień 2026. Przy każdej rzeczy mówimy, skąd ją wiemy, żeby dało się to sprawdzić.

## Przeczytane bezpośrednio

| Źródło | Co z niego wzięliśmy |
|---|---|
| [Kod źródłowy ARTEX](https://github.com/BaaRai/ARTEX/tree/865dc0879fda5104047ae379d4933190a8dfb110), AGPL 3.0 | Jak szuka, dobiera tempo, testuje pola i rozpoznaje przynęty. Tylko krótkie cytaty, bez kodu. |
| [Odmiana ARTEX autorstwa RuoJi6](https://github.com/RuoJi6/ARTEX/tree/8f7e6fa9c33fc1d472afeecfa9d05f1651e57bec), AGPL 3.0 | Usunięcie nazw, które zdradzają narzędzie |
| [Microsoft, 25 listopada 2026](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/) | Zachowanie w prawdziwych atakach i rady dla obrońców. Pierwszą połowę przeczytaliśmy słowo w słowo, resztę w streszczeniu, a cytujemy tylko to, co przeczytaliśmy dosłownie. |
| [Reguły ThreatDefence](https://github.com/ThreatDefence/agentic-attack-detections/tree/19e7f5e98dc23261f237b7686ea1fdb6b0b34855), MIT | Analiza ruchu ARTEX i [lista śladów](https://github.com/ThreatDefence/agentic-attack-detections/blob/19e7f5e98dc23261f237b7686ea1fdb6b0b34855/iocs/indicators.csv), która przy każdym podaje, kto go opublikował |

## Znane tylko przez ThreatDefence

Podczas pisania nie mogliśmy otworzyć tych raportów. Opublikowane w nich ślady pochodzą z listy ThreatDefence: Wiz, Datadog Security Labs, Unit 42, ExtraHop, Dragos, SANS ISC i [komunikat FBI](https://www.ic3.gov/PSA/2026/PSA261205).

## Nasza wiedza

Poradniki dla founderów ([dziesięć kroków](start.md), [Twoja strona](website.md), [Twój projekt](project.md), [gdy ktoś Cię atakuje](incident.md)) zawierają powszechnie przyjęte zalecenia. Nie są poradą prawną i nie zastępują audytu.

## Czego nie sprawdziliśmy

* Nie uruchomiliśmy ARTEX przeciw SableWardenowi.
* Narzędzia ataku często się zmieniają. Ślad, który działa dziś, jutro może zniknąć.
