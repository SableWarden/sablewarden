# ARTEX: co robi i jak się bronimy

[English version](../artex.md) | [Wszystkie poradniki](README.md)

ARTEX to otwarty program do testów penetracyjnych, w którym pracę wykonują agenci AI. Powstał do testów za zgodą właściciela. Używają go też przestępcy: opisuje to [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/), a ostrzega [FBI](https://www.ic3.gov/PSA/2026/PSA261205).

Każdy punkt poniżej ma ten sam układ: cytat, nasza obrona, Twoje zadanie i to, czego nie zatrzymamy. Cytaty są po angielsku, dosłowne, z linkiem do konkretnej wersji źródła i naszym tłumaczeniem. Nie ma tu instrukcji ataku.

**Ważne:** czytaliśmy kod i raporty, ale nie uruchamialiśmy ARTEX. SableWarden sprawdziliśmy tylko na symulowanym ruchu.

## W skrócie

| ARTEX | SableWarden | Czy to widzimy |
|---|---|---|
| Planuje i działa równolegle | Obserwator | częściowo |
| Szybkie szukanie | sygnały tempa, `-slow` | tak |
| Powolne szukanie | `slow_search` | częściowo |
| Ścieżki testowe | `attack_tool_probe` | znane |
| Zbieranie sekretów | przynęty i podłożone hasła | tak, na Twojej stronie |
| Rozpoznawanie przynęt | przynęty podobne do aplikacji | wobec opublikowanych reguł |
| Wstrzykiwanie poleceń | `attack_pattern` | zgłaszane, nie zatrzymywane |
| Logowanie | `many_failed_logins` | częściowo |
| Czytanie frontendu | Zwiadowca | naprawiasz to wcześniej |
| Zmiana nazw | `changing_user_agent` | częściowo |
| Pozostanie w środku | brak | nie |

## 1. Planuje, a potem działa równolegle

> a planner splits a goal into intents, workers execute them with real tools

Po polsku: planista dzieli cel na zadania, a wykonawcy realizują je prawdziwymi narzędziami. Źródło: [ARTEX, README.md](https://github.com/BaaRai/ARTEX/blob/865dc0879fda5104047ae379d4933190a8dfb110/README.md#L30).

> A target sees up to three interleaved, strictly serial streams from one address

Po polsku: Cel widzi do trzech przeplatających się strumieni żądań z jednego adresu, a w każdym jedno żądanie po drugim. Źródło: [ThreatDefence](https://github.com/ThreatDefence/agentic-attack-detections/blob/19e7f5e98dc23261f237b7686ea1fdb6b0b34855/frameworks/artex/source-code-signals.md#L28).

**Nasza obrona.** Jeden wynik na gościa, niezależnie od użytych narzędzi. Obserwator łączy kilka adresów w jeden atak, gdy jest do tego powód.

**Twoje zadanie.** Czytaj atak w panelu jako jedną historię, a nie pojedyncze żądania.

**Czego nie zatrzymamy.** Atakujący, który zmieni adres, sieć i program, a nie użyje podłożonych danych, wygląda jak kilku gości.

## 2. Pyta o dużo i szybko

> The most reliable and durable signal of ARTEX activity is behavioral: ARTEX sends a wide variety of requests in a brief time

Po polsku: Najpewniejszym i najtrwalszym śladem ARTEX jest zachowanie: w krótkim czasie wysyła bardzo różne żądania. Źródło: [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/).

> ARTEX agents send hundreds of requests to learn which paths a server allows and harvest API documentation

Po polsku: Agenci ARTEX wysyłają setki żądań, aby poznać dozwolone ścieżki i zebrać dokumentację API. Źródło: [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/).

**Nasza obrona.** Sygnały za 20 nieistniejących stron, 40 różnych stron lub 300 żądań w minutę. Z `-slow` podejrzany gość dostaje 60 stron na minutę, a potem odpowiedź 429 z czasem oczekiwania.

**Twoje zadanie.** Wyłącz publiczną dokumentację API, jeśli API nie jest dla innych.

**Czego nie zatrzymamy.** Z `-block` program, który zalewa stronę, zostaje zablokowany. Szybka przeglądarka jest tylko ograniczana, bo biura i sieci komórkowe dzielą adresy.

## 3. Potrafi też być cierpliwy

> `quiet` = 2 req/s per host (burst 4, 1 in flight), `balanced` = 5 req/s

Po polsku: tryb cichy to 2 żądania na sekundę, zrównoważony to 5. Źródło: [ARTEX, README.md](https://github.com/BaaRai/ARTEX/blob/865dc0879fda5104047ae379d4933190a8dfb110/README.md#L813).

> On 429 or 503 the governor honors `Retry-After` and pauses the whole host.

Po polsku: Po odpowiedzi 429 lub 503 respektuje Retry-After i wstrzymuje ruch do całego hosta. Źródło: [ThreatDefence](https://github.com/ThreatDefence/agentic-attack-detections/blob/19e7f5e98dc23261f237b7686ea1fdb6b0b34855/frameworks/artex/source-code-signals.md#L41).

**Nasza obrona.** Nowe w 0.5: `slow_search` liczy nieistniejące strony przez godzinę, więc powolne szukanie też się sumuje. `-slow` wysyła `Retry-After`, a ARTEX go respektuje, gdy ten profil jest włączony.

**Twoje zadanie.** Zaglądaj czasem do panelu, a nie tylko do alertów.

**Czego nie zatrzymamy.** Mniej niż 60 nieistniejących stron na godzinę, bez dotknięcia przynęty, pozostaje niezauważone. Profil jest domyślnie wyłączony, a narzędzia z wiersza poleceń mogą pominąć czas oczekiwania.

## 4. Uczy się, jak wygląda „nie znaleziono”

> Diff the 404s, not the 200s.

Po polsku: Porównuj odpowiedzi 404, a nie 200. Źródło: [ARTEX, docs/external-surface-methodology.md](https://github.com/BaaRai/ARTEX/blob/865dc0879fda5104047ae379d4933190a8dfb110/docs/external-surface-methodology.md#L71).

> Requested before every fuzzing run to learn what not found looks like

Po polsku: Wysyłane przed każdym zgadywaniem ścieżek, aby poznać wygląd strony „nie znaleziono”. Źródło: [ThreatDefence](https://github.com/ThreatDefence/agentic-attack-detections/blob/19e7f5e98dc23261f237b7686ea1fdb6b0b34855/frameworks/artex/source-code-signals.md#L96).

**Nasza obrona.** Nowe w 0.5: `attack_tool_probe` zna opublikowane ścieżki testowe, takie jak `zzz-nonexistent`, i dwa nagłówki żądań.

**Twoje zadanie.** Dawaj wszystkim nieistniejącym stronom tę samą krótką odpowiedź.

**Czego nie zatrzymamy.** Te słowa łatwo zmienić. Każdy może też wstawić je do linku, więc nigdy nie są dowodem.

## 5. Zbiera sekrety

> Monitoring and dashboards are credential vaults

Po polsku: Monitoring i panele to sejfy z hasłami. Źródło: [ARTEX, docs/external-surface-methodology.md](https://github.com/BaaRai/ARTEX/blob/865dc0879fda5104047ae379d4933190a8dfb110/docs/external-surface-methodology.md#L88).

> an AI agent went from searching GitHub for client secrets to taking data from Azure Key Vault in five minutes.

Po polsku: agent AI przeszedł od szukania sekretów na GitHubie do pobrania danych z Azure Key Vault w pięć minut. Źródło: Microsoft, cytat za [ThreatDefence](https://github.com/ThreatDefence/agentic-attack-detections/blob/19e7f5e98dc23261f237b7686ea1fdb6b0b34855/frameworks/artex/README.md#L30).

**Nasza obrona.** Nasza główna obrona. Przynęty odpowiadają w miejscach takich jak `/.env`, a każde fałszywe hasło pamięta, kto je dostał. Jego użycie to dowód, także z innego adresu. Nowe przynęty: ustawienia narzędzi AI, opisy API i Spring Actuator.

**Twoje zadanie.** Wymień każdy sekret, który był kiedykolwiek publiczny. Pięć minut to mniej, niż potrzeba na ręczną reakcję, więc włącz `-block`, gdy zaufasz wynikom.

**Czego nie zatrzymamy.** Sekretów na GitHubie, w chmurze i na laptopie nie widzimy.

## 6. Szuka przynęt

> suspected_decoy_trap: 200 response on a path outside of the application's own links does not come from the application

Po polsku: podejrzenie przynęty: odpowiedź 200 na ścieżce, do której aplikacja nie linkuje, nie pochodzi z aplikacji. Źródło: [ARTEX, traffic/decoy_guessed.go](https://github.com/BaaRai/ARTEX/blob/865dc0879fda5104047ae379d4933190a8dfb110/traffic/decoy_guessed.go#L28).

> A static front proxy mock usually drops them.

Po polsku: Statyczna atrapa w proxy zwykle ich nie ma. (mowa o nagłówkach aplikacji). Źródło: [ARTEX, traffic/deception.go](https://github.com/BaaRai/ARTEX/blob/865dc0879fda5104047ae379d4933190a8dfb110/traffic/deception.go#L55).

**Nasza obrona.** Nowe w 0.5: przynęty mają typowe nagłówki Twojej aplikacji, ze świeżymi identyfikatorami żądań i bez ciasteczek. Mają datę pliku, a dwa katalogi nigdy nie zawierają tego samego pliku. Nie wstawiamy poleceń dla AI, bo ARTEX traktuje je jako znak pułapki.

**Twoje zadanie.** Zmień `panel_path`, jeśli masz instalację z wersji 0.8 lub starszej, i włącz przynęty pasujące do Twojej strony.

**Czego nie zatrzymamy.** Napisane na podstawie opublikowanych reguł i sprawdzone naszymi testami, a nie na działającym ARTEX. SableWarden uczy się nagłówków z Twoich stron, więc przynęty pasują dopiero po kilku wizytach. Agent może nabrać podejrzeń z innych powodów.

## 7. Testuje każde pole

> Is this parameter open to SQL injection?

Po polsku: Czy ten parametr jest podatny na SQL injection?. Źródło: [ARTEX, docs/injection-probes.md](https://github.com/BaaRai/ARTEX/blob/865dc0879fda5104047ae379d4933190a8dfb110/docs/injection-probes.md#L10).

> ARTEX is primarily a web application penetration testing tool.

Po polsku: ARTEX to przede wszystkim narzędzie do testów penetracyjnych aplikacji webowych. Źródło: [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/).

**Nasza obrona.** Nowe w 0.5: `attack_pattern` nazywa siedem rodzajów ataku w adresach i treści żądań. Kilka rodzajów od jednego gościa daje średnie ryzyko. W logu jest rodzaj, nigdy wysłana treść.

**Twoje zadanie.** Napraw kod, zobacz [Twoja strona](website.md). Filtr daje tylko trochę czasu.

**Czego nie zatrzymamy.** Rozpoznajemy typowe postacie, zgłaszamy je i przepuszczamy. SableWarden nie jest WAF. Błędy w Twojej logice, takie jak odczyt cudzych danych, wyglądają jak zwykłe żądania.

## 8. Atakuje logowanie

> After two refused logins in a row the next ones are not sent.

Po polsku: Po dwóch odrzuconych logowaniach z rzędu kolejne nie są wysyłane. Źródło: [ARTEX, docs/login-guard.md](https://github.com/BaaRai/ARTEX/blob/865dc0879fda5104047ae379d4933190a8dfb110/docs/login-guard.md#L27).

> In one Storm-0940 campaign that used ARTEX, Microsoft recorded more than 151,000 failed sign-ins, peaking at 2,900 failures per minute.

Po polsku: W jednej kampanii grupy Storm-0940 z użyciem ARTEX Microsoft zapisał ponad 151 000 nieudanych logowań, w szczycie 2900 na minutę. Źródło: [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/).

**Nasza obrona.** Nowe w 0.5: `many_failed_logins` za 20 odrzuconych logowań w godzinę oraz rozpoznawanie niepodpisanych tokenów logowania. Fałszywy panel łapie tych, którzy próbują podłożonych haseł.

**Twoje zadanie.** Ogranicz próby na każde konto w aplikacji i używaj logowania dwuetapowego.

**Czego nie zatrzymamy.** Oba cytaty pokazują dwie strony: narzędzie potrafi być ostrożne, a jego użytkownicy nie. Liczymy tylko [odpowiedzi, które rozpoznajemy jako odrzucone logowanie](logins.md), a pojedynczych prób z wielu adresów nie zauważymy.

## 9. Czyta Twój frontend

> discover as completely as possible: **backend APIs** (paths, methods, parameters, response bodies), **frontend routes**, and **UI feature trigger points**

Po polsku: odkryj możliwie wszystko: API, ścieżki frontendu i miejsca, które uruchamiają funkcje. Źródło: [ARTEX, skills/api-recon/SKILL.md](https://github.com/BaaRai/ARTEX/blob/865dc0879fda5104047ae379d4933190a8dfb110/skills/api-recon/SKILL.md#L8).

**Nasza obrona.** Nowe w 0.5: Zwiadowca czyta Twoje skrypty jako pierwszy. Zgłasza tajne klucze, publiczne source mapy, opisy API i ustawienia narzędzi AI.

**Twoje zadanie.** Załóż, że każdy adres z Twojego JavaScriptu jest znany. Uprawnienia sprawdzaj na serwerze.

**Czego nie zatrzymamy.** Zwiadowca czyta do dziesięciu skryptów strony głównej i zna stałą listę formatów kluczy. Czytanie publicznych plików to nie atak, więc nikt nie jest za to zgłaszany.

## 10. Zmienia nazwę

> By default, ARTEX does not take any measures to obfuscate its malicious activity.

Po polsku: Domyślnie ARTEX nie robi nic, aby ukryć swoje działania. Źródło: [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/).

Jedna z odmian poszła dalej. Jej [dokumentacja po chińsku](https://github.com/RuoJi6/ARTEX/blob/8f7e6fa9c33fc1d472afeecfa9d05f1651e57bec/HTTP_USER_AGENT.md) opisuje usunięcie nazw ARTEX i losowanie jednego z 20 podpisów prawdziwych przeglądarek.

**Nasza obrona.** Znamy opublikowane nazwy ARTEX, AntiFox, ScopeWeaver, HexStrike i innych. Nowe w 0.5: `changing_user_agent` za pięć lub więcej nazw przy nieistniejących stronach i przynętach w ciągu godziny.

**Twoje zadanie.** Nie polegaj na liście zakazanych nazw, także naszej.

**Czego nie zatrzymamy.** Odmiana, która na każdym adresie używa jednej zwykłej nazwy przeglądarki, niczego tu nie zdradza. Wtedy zostają tylko zachowanie i przynęty.

## 11. Po wejściu zostaje

> several short-lived web shells with incrementing names

Po polsku: kilka krótko żyjących plików zdalnego dostępu z kolejnymi numerami w nazwach. Źródło: [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/).

> curl with rotating webhook.site URLs to deliver scripts and return command output

Po polsku: curl ze zmieniającymi się adresami webhook.site, aby dostarczać skrypty i odbierać wyniki poleceń. Źródło: [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/).

**Nasza obrona.** Tu nie pomagamy. SableWarden stoi przed stroną i nie widzi wnętrza serwera.

**Twoje zadanie.** Pozwól serwerowi łączyć się tylko z tym, czego potrzebuje. Ustaw katalog strony tylko do odczytu. Postępuj według [Gdy ktoś Cię atakuje](incident.md).

**Czego nie zatrzymamy.** Tu potrzebne są inne narzędzia, na przykład alerty hostingu lub agent na serwerze.

## Co z tego wynika

1. **Napraw proste rzeczy.** ARTEX szuka tego, co zostało otwarte. Zacznij od [dziesięciu kroków](start.md).
2. **Podłóż przynęty.** Nazwę, adres i tempo można zmienić. Użycie hasła, które istnieje tylko w przynęcie, trudno wytłumaczyć inaczej niż atakiem.
3. **Reaguj automatycznie, ale ostrożnie.** Włącz `-slow`, a po okresie obserwacji `-block`.
4. **Nie licz na jedno narzędzie.** Także na nasze.

Znasz raport, którego tu brakuje, albo widzisz błąd? Zgłoś issue z linkiem do źródła.
