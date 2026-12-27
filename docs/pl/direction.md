# Dokąd zmierza SableWarden

[English version](../direction.md) | [Plan](../../ROADMAP.md#plan) | [Wszystkie poradniki](README.md)

**Cel: otwarty standard zauważania agentów ataku AI na stronach, dobry zarówno dla foundera z jednym serwerem, jak i dla krajowego CERT.**

## Dlaczego ten kierunek

Otwartych agentów do atakowania jest wiele, a otwartych narzędzi przeciw nim bardzo mało. Duża firma może kupić ochronę. Osoba z jedną aplikacją nie, a agentom jest wszystko jedno, jak mały jest cel.

Sprawdziliśmy, jak pracują profesjonaliści, i od każdego wzięliśmy jedną lekcję:

| Kto | Co robi dobrze | Co z tego bierzemy |
|---|---|---|
| [Artemis, CERT Polska](https://github.com/CERT-Polska/Artemis) | Sprawdza wiele stron i zamienia wyniki w wiadomości zrozumiałe dla właścicieli | Prosty język i raport gotowy do wysłania |
| [n6, CERT Polska](https://github.com/CERT-Polska/n6) | Na dużą skalę wymienia dane o zagrożeniach między organizacjami | Otwarte formaty zamiast własnego |
| [MITRE ATT&CK](https://attack.mitre.org) | Jeden słownik dla wszystkich zespołów bezpieczeństwa | Numery technik przy zdarzeniach |
| [ThreatDefence](https://github.com/ThreatDefence/agentic-attack-detections) | Publikuje reguły razem ze źródłem i słabymi stronami | Mówimy, skąd coś wiemy i czego nie widzimy |

Nie jesteśmy powiązani z żadną z tych organizacji.

## Nasze zasady

1. **Zachowanie przed nazwą.** Nazwę łatwo zmienić, sposobu pracy nie.
2. **Dowód przed działaniem.** Automatycznie blokuje tylko to, czego nie mogła wywołać niewinna osoba. Domysł pokazujemy jako domysł.
3. **Publikujemy porażki.** [Pomiar](benchmark.md) wymienia atakujących, których nie widzimy.
4. **Najpierw naprawa, potem przynęty.** Przynęta informuje o ataku, ale nie zamyka dziury.
5. **Nigdy nie atakujemy zwrotnie.** [Dlaczego](agents.md#atakowanie-zwrotne)
6. **Dane zostają u właściciela.** Nic nie jest wysyłane, dopóki właściciel tak nie zdecyduje.
7. **Działa bez AI i bez konta.**

## Następne kroki

| Krok | Po co |
|---|---|
| Uruchomienie prawdziwych agentów w zamkniętej sieci | Największa dziś luka: testujemy tylko na symulowanym ruchu i zwykłych skanerach |
| Dzielenie się potwierdzonymi atakującymi między instalacjami, które tego chcą | Jedna strona ostrzega inne |
| Zewnętrzny audyt bezpieczeństwa | Nikt nie powinien wierzyć nam na słowo |
| Podpisane wydania i lista składników | Potrzebują ich firmy i instytucje publiczne |

Kolejność i terminy są otwarte. Instytucje publiczne zwykle pytają o audyt, podpisane wydania i osobę odpowiedzialną za wsparcie. Tego jeszcze nie mamy i nie będziemy twierdzić inaczej.

## Za darmo i płatnie

SableWarden jest darmowy i otwarty na licencji Apache 2.0. Planujemy płatną wersję dla firm z tym, czego potrzebują tylko większe zespoły, na przykład wiele serwerów w jednym miejscu, logowanie firmowe, role i wsparcie. Jeszcze jej nie ma.

## Jak pomóc

* Uruchom agenta, którego wolno Ci użyć, przeciw własnej stronie testowej i napisz, czego nie zauważyliśmy.
* Zgłoś fałszywy alarm. Jest tak samo cenny jak przeoczony atak.
* Popraw tekst, który trudno zrozumieć.

[Jak współpracować](../../CONTRIBUTING.md#współpraca)
