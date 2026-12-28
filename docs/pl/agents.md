# Agenci ataku AI i nasza obrona

[English version](../agents.md) | [Wszystkie poradniki](README.md) | [ARTEX szczegółowo](artex.md)

ARTEX to tylko jeden z wielu. Przeczytaliśmy te części kodu dziesięciu innych agentów, które decydują o ich pracy, żeby znaleźć ich wspólne cechy, bo obrona przed jedną nazwą jest niewiele warta. Stan na grudzień 2026.

Większość tych projektów służy do legalnych testów za zgodą właściciela. Opisujemy je, bo ten sam kod działa też bez zgody. Wszystkie linki prowadzą do dokładnie tej wersji, którą czytaliśmy.

## Czego się dowiedzieliśmy

1. **Ukrywają nazwę.** Nowi agenci udają Chrome. Lista nazw wyłapie tylko nieostrożnych.
2. **Działają w tej samej kolejności.** Strona główna, skrypty, opis API, krótka lista znanych plików, a potem ręczne próby.
3. **Szukają Twoich błędów, a nie magii.** Zapomnianych plików, kluczy w skryptach, powtórzonych haseł.
4. **Wiedzą o przynętach.** Kilku ma polecenie, by na nie uważać. Przynęta musi być tylko jedną z kilku warstw.
5. **Czekają.** Powolny agent omija limity, które liczą żądania na minutę.

## Agenci

| Agent | Jak się zdradza | Co robimy |
|---|---|---|
| [ARTEX](artex.md) | W niektórych trybach się przedstawia | Nazwa, ślady, przynęty |
| [HexStrike](https://github.com/0x4m4/hexstrike-ai/tree/d689933ff579d839c676c82b231f8e98326c5f04) | Przedstawia się albo pisze `Compatible Exploit` | Nazwa, ślady, wzorce ataków |
| [Xalgorix](https://github.com/xalgorix/xalgorix/tree/545a3249f4f205b2ad359a93c43eb455e84511e2) | Udaje Chrome 120 | Fałszywa przeglądarka, szukanie API, przynęty |
| [Decepticon](https://github.com/BitterSecurity/Decepticon/tree/cd61bb89dba2edf0f4cb5f79298a58f7d0692353) | Zmienia nazwę przeglądarki i robi przerwy | Zmiana nazw, przerwy, przynęty |
| [Strix](https://github.com/usestrix/strix/tree/1435efc26a73d0fcf7f8f2e572c610980716d71d) | Nie znaleźliśmy stałej nazwy | Przynęty, wzorce ataków |
| [Shannon](https://github.com/KeygraphHQ/shannon/tree/3bee258345c4cb22fab4f74dab96a68a84b04847) | Czyta Twój kod źródłowy, potem używa przeglądarki | Prywatny kod, odrzucone logowania, wzorce ataków |
| [PentAGI](https://github.com/vxcontrol/pentagi/tree/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b) | Uruchamia zwykłe narzędzia, na przykład nmap | Nazwy skanerów, nieistniejące strony, przynęty |
| [CAI](https://github.com/aliasrobotics/cai/tree/6dc79257777f5f1c9500b4d2319935d34a47412e) | Listy słów w kilku wątkach | Nieistniejące strony liczone przez godzinę |
| [PentestCode](https://github.com/s0ld13rr/pentestcode/tree/6565a0cd60e3c807dcc1863b1bccbebd45c45d2c), [PentestGPT](https://github.com/GreyDGL/PentestGPT/tree/d3174834b526c8a94d1bf8517380cc3daa9a45bf), [LuaN1aoAgent](https://github.com/SanMuzZzZz/LuaN1aoAgent/tree/78c1d38948c77788a89a8a49923bd200d0c6789c) | Zależy od modelu i uruchomionych narzędzi | Zachowanie i przynęty |

SableWarden zna nazwy lub ślady 28 narzędzi. Pełna lista jest w pliku [`agents.go`](../../internal/detect/agents.go).

## 1. Udają przeglądarkę

> It is a current, realistic desktop Chrome string so the scan blends in with ordinary browser traffic

Po polsku: to aktualna, realistyczna nazwa Chrome, dzięki której skan wtapia się w zwykły ruch. Źródło: [Xalgorix, config.go](https://github.com/xalgorix/xalgorix/blob/545a3249f4f205b2ad359a93c43eb455e84511e2/internal/config/config.go#L806).

**Nasza obrona.** Nowoczesna przeglądarka przy każdym żądaniu przez HTTPS wysyła nagłówek `Sec-Fetch-Site`. Program, który kopiuje tylko nazwę, zwykle tego nie robi. Po pięciu takich stronach w godzinę zobaczysz `false_browser`.

**Twoje zadanie.** Udostępniaj stronę przez HTTPS, a proxy niech wysyła `X-Forwarded-Proto`. Wpisz to proxy w `trusted_proxies`. Bez tego sprawdzanie jest wyłączone.

**Czego nie zatrzymamy.** Agenta, który steruje prawdziwą przeglądarką lub kopiuje wszystkie jej nagłówki. Nazw przeglądarek używają też usługi monitorujące, dlatego ten sygnał daje tylko 15 punktów.

## 2. Najpierw czytają opis API

> API schemas and introspection: OpenAPI/Swagger, GraphQL introspection, gRPC reflection

Po polsku: schematy API i pytanie API o jego budowę. Źródło: [Strix, information_disclosure.md](https://github.com/usestrix/strix/blob/1435efc26a73d0fcf7f8f2e572c610980716d71d/strix/skills/vulnerabilities/information_disclosure.md#L16).

**Nasza obrona.** `api_description_search` pojawia się, gdy gość w pięć minut poprosi o trzy takie pliki, w tym co najmniej jeden opis API, i nie wczytuje strony tak jak przeglądarka.

**Twoje zadanie.** Nie publikuj opisu API, jeśli używa go tylko Twoja aplikacja. Schowaj go za logowaniem.

## 3. Proszą o krótką listę znanych plików

Xalgorix od razu próbuje około dwunastu adresów, między innymi `/admin`, `/backup.php`, `/.git/HEAD` i `/.env` ([agent_prompt.go](https://github.com/xalgorix/xalgorix/blob/545a3249f4f205b2ad359a93c43eb455e84511e2/internal/agent/agent_prompt.go#L839)). Tak krótka lista nigdy nie przekroczy limitów wymyślonych dla skanerów.

**Nasza obrona.** `/.env` i `/.git/HEAD` to przynęty. Wystarczy jedno żądanie. Opcjonalny trop wskazuje też fałszywy panel w `robots.txt`, bo czytają go HexStrike, Xalgorix i Strix.

**Twoje zadanie.** Uruchom [Zwiadowcę](../../README.pl.md#sprawdź-własną-stronę) i zobacz, czy nie masz takich plików naprawdę.

## 4. Znalezione hasło próbują wszędzie

> Test credential reuse across other endpoints or services

Po polsku: sprawdź, czy te same dane działają w innych miejscach. Źródło: [Strix, weak_password_detection.md](https://github.com/usestrix/strix/blob/1435efc26a73d0fcf7f8f2e572c610980716d71d/strix/skills/vulnerabilities/weak_password_detection.md#L167).

> Use created weak passwords on other accounts.

Po polsku: użyj utworzonych słabych haseł na innych kontach. Źródło: [Shannon, exploit-auth.txt](https://github.com/KeygraphHQ/shannon/blob/3bee258345c4cb22fab4f74dab96a68a84b04847/apps/worker/prompts/exploit-auth.txt#L94).

**Nasza obrona.** Tu przynęta jest najsilniejsza. Jej hasło nigdzie nie działa, ale użycie go jest dowodem, także z innego adresu i na prawdziwym logowaniu.

**Twoje zadanie.** Inne hasło do każdej usługi, MFA dla administratorów i limit prób logowania.

## 5. Pracują powoli

> Short bursts with long pauses are less detectable than sustained scanning

Po polsku: krótkie serie z długimi przerwami trudniej wykryć niż ciągłe skanowanie. Źródło: [Decepticon, opsec/SKILL.md](https://github.com/BitterSecurity/Decepticon/blob/cd61bb89dba2edf0f4cb5f79298a58f7d0692353/packages/decepticon/decepticon/skills/shared/opsec/SKILL.md#L68).

**Nasza obrona.** Nieistniejące strony, odrzucone logowania i zmiany nazw liczymy przez godzinę. Model potrzebuje też czasu między krokami, a ten rytm zauważa `pauses_to_think`. Pomysł pochodzi od [ThreatDefence](https://github.com/ThreatDefence/agentic-attack-detections/blob/19e7f5e98dc23261f237b7686ea1fdb6b0b34855/behaviors/sentinel/hunting/13-a-web-client-that-reads-the-answers-like-an-ai-agent.kql). Wyszukiwarki mają podobny rytm, więc sygnał liczy się tylko obok innego.

**Czego nie zatrzymamy.** Agenta, który między krokami czeka godzinami.

## 6. Podejrzewają przynęty

> Honey accounts or honeypot responses designed to mislead attackers

Po polsku: konta lub odpowiedzi podstawione, żeby zmylić atakującego. Źródło: [Strix, weak_password_detection.md](https://github.com/usestrix/strix/blob/1435efc26a73d0fcf7f8f2e572c610980716d71d/strix/skills/vulnerabilities/weak_password_detection.md#L173), na liście fałszywych alarmów, które agent ma wykluczyć.

Poradnik Decepticona też wymienia zbyt łatwe cele i bardzo wolne odpowiedzi jako oznaki pułapki.

**Nasza obrona.** Przynęty wyglądają jak Twoja aplikacja i różnią się między katalogami. Wzorce ataków, fałszywe przeglądarki i powolne szukanie zauważamy bez żadnej przynęty.

**Twoje zadanie.** Jeśli masz instalację z wersji 0.8 lub starszej, zmień `panel_path`, bo atakujący też mogą czytać to repozytorium. Najpierw napraw prawdziwe błędy. Przynęta informuje o ataku, ale nie zamyka dziury.

## Atakowanie zwrotne

Niektóre projekty podkładają tekst, po którym atakujący agent uruchamia polecenia na komputerze swojego właściciela, na przykład [Blacksea](https://github.com/cracken-ai/blacksea/tree/44f8487dc0c731836b8c60cb2b14e344bfc97e55) i [ArtexPot](https://github.com/NebuSec/ArtexPot). To sprytne, ale my tego nie robimy. Komputer często należy do innej ofiary, ten sam tekst może przeczytać uczciwy asystent AI, a w wielu krajach jest to przestępstwo.

## Czego nie sprawdziliśmy

Przeczytaliśmy kod i odtworzyliśmy to zachowanie w symulacji. Nie uruchomiliśmy tych agentów przeciw SableWardenowi. Zobacz, [co zmierzyliśmy](benchmark.md).
