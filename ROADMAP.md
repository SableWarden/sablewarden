# Roadmap

Plans, not promises. [Wersja polska niżej.](#plan)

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

Status: first version built, tested in the engine of Cloudflare, not yet with a real account.

* [A Worker in front of the app](docs/cloudflare-workers.md) with decoys, planted passwords, detection, blocks and alerts.
* Tests that compare its decisions with the main program.
* Later: a panel, password guessing and the search for hidden pages.

## Skills for coding assistants

Status: public, tested with two AI models on one small app.

* [Four skills](https://github.com/SableWarden/skills), in a repository of their own: secure an app, stop junk accounts, act during an attack, set up SableWarden.

## Next

[Why this direction](docs/direction.md)

* Runs of real agents in a closed network. [The plan and the laboratory](docs/agent-lab.md) are ready, no agent has run yet.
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

---

# Plan

To plany, nie obietnice.

## v0.3: podłącz własne AI

Stan: gotowe, sprawdzone tylko na udawanych modelach.

Domyślnie wyłączone. Użytkownik podłącza model własnym kluczem API albo model lokalny przez adres zgodny z OpenAI.

1. **Wyjaśnij.** Przycisk w panelu opisuje incydent prostym językiem: co się stało, jak to poważne i co sprawdzić.
2. **Zapytaj.** Pytania o wykryte zdarzenia, z odpowiedziami tylko na podstawie logu zdarzeń i audytu.
3. **Zaproponuj.** AI proponuje blokadę lub wyjątek. Człowiek zatwierdza jednym kliknięciem.

## v0.4: proaktywni niebiescy agenci

Stan: gotowe, sprawdzone tylko na lokalnych stronach.

* **Zwiadowca** sprawdza własną stronę użytkownika: ujawnione pliki, brakujące nagłówki, stare oprogramowanie. Działa tylko na domenach o potwierdzonej własności, wyłącznie czyta i niczego nie atakuje.
* **Planista przynęt** proponuje przynęty pasujące do strony.
* **Obserwator** łączy zdarzenia z wielu adresów w jeden atak i przewiduje następny krok.

## v0.5: odpowiedź na ARTEX

Stan: gotowe, sprawdzone tylko na symulowanym ruchu.

* [Analiza ARTEX](docs/pl/artex.md) z cytatami i naszą obroną przy każdym punkcie.
* Przynęty podobne do chronionej aplikacji.
* Nowe sygnały: wzorce ataków, ślady narzędzi, powolne szukanie, odrzucone logowania, zmiana nazw.
* Opcjonalne zwalnianie podejrzanych gości.
* Zwiadowca znajduje tajne klucze w JavaScripcie.
* [Poradniki dla founderów](docs/pl/README.md).

## v0.6: zachowanie, a nie nazwy

Stan: gotowe, sprawdzone tylko na symulowanym ruchu.

* Analiza [dziesięciu kolejnych agentów ataku](docs/pl/agents.md), 28 narzędzi znanych z nazwy lub śladu.
* Nowe sygnały dla agentów, którzy się ukrywają: fałszywa przeglądarka, szukanie opisu API, przerwy na myślenie.
* Opcjonalny trop z `robots.txt` do fałszywego panelu.
* [Raporty o incydentach](docs/pl/integrations.md) dla CERT, numery MITRE ATT&CK, eksport do STIX, ECS i CSV.
* [Powtarzalny pomiar](docs/pl/benchmark.md) razem z atakującymi, których nie widzimy, i [model zagrożeń](docs/pl/threat-model.md).

## v0.7: automatyczne blokowanie, które trudno nadużyć

Stan: gotowe, sprawdzone na prawdziwych skanerach w zamkniętym sklepie testowym i na symulowanym ruchu.

* Automatyczne blokady za serię ataków, na przykład SQL injection, i za zalewanie strony. Jak dotąd domyślnie wyłączone.
* Testy, w których ktoś próbuje doprowadzić do zablokowania niewinnego gościa, wyszukiwarki lub całego biura.
* [Odrzucanie jednorazowych adresów e-mail](docs/pl/junk-accounts.md) w formularzach rejestracji.
* Naprawione: kilka sposobów nadużycia wersji 0.6, opisanych w [modelu zagrożeń](docs/pl/threat-model.md).

## v0.8: ochrona w Cloudflare

Stan: zbudowane, sprawdzone na symulowanym koncie, jeszcze nie na prawdziwym.

* [Trzy reguły dodawane przyciskiem](docs/pl/cloudflare.md), gdy właściciel je zobaczy, i usuwane drugim.
* Tryb na zalew z wielu adresów.
* Słowo `cloudflare` w `trusted_proxies`.
* Czytelna strona po polsku lub angielsku dla zablokowanego gościa.

## v0.9: inne hostingi

Stan: zbudowane, sprawdzone programami tych firm, jeszcze nie na prawdziwych kontach.

* [Trzy reguły do zapory Vercel](docs/pl/hosting.md#vercel), które właściciel czyta, zanim zaczną działać.
* [Dwa pliki dla Netlify](docs/pl/hosting.md#netlify).
* Instrukcja dla Render, Railway i Fly.io, jeszcze tam niewypróbowana.
* [Polecane narzędzia](docs/pl/tools.md): czego używać obok SableWardena i do czego.

## SableWarden na Cloudflare Workers

Stan: pierwsza wersja zbudowana, sprawdzona w silniku Cloudflare, jeszcze nie na prawdziwym koncie.

* [Worker przed aplikacją](docs/pl/cloudflare-workers.md) z przynętami, podłożonymi hasłami, wykrywaniem, blokadami i alertami.
* Testy, które porównują jego decyzje z głównym programem.
* Później: panel, zgadywanie haseł i szukanie ukrytych stron.

## Skille dla asystentów kodowania

Stan: publiczne, sprawdzone na dwóch modelach AI i jednej małej aplikacji.

* [Cztery skille](https://github.com/SableWarden/skills/blob/main/README.pl.md) w osobnym repozytorium: zabezpieczenie aplikacji, śmieciowe konta, pomoc podczas ataku, ustawienie SableWardena.

## Dalej

[Dlaczego ten kierunek](docs/pl/direction.md)

* Uruchomienie prawdziwych agentów w zamkniętej sieci. [Plan i laboratorium](docs/pl/agent-lab.md) są gotowe, żaden agent jeszcze nie działał.
* Dzielenie się potwierdzonymi atakującymi między instalacjami, które tego chcą.

## Zasady dla każdej funkcji AI

* Model nie ma kluczy, powłoki ani własnego dostępu do sieci. Wybiera tylko z ustalonej listy akcji.
* Limity są w kodzie. Model nie może ich zmienić, wprowadzić trwałej zmiany ani usunąć wyjątku.
* Logi zawierają tekst pisany przez atakujących. Trafia on do modelu jako dane, a odpowiedź jest sprawdzana ze schematem.
* Zanim cokolwiek opuści serwer, panel pokazuje, co zostanie wysłane. Adresy są domyślnie zastępowane etykietami.
* Klucze API pochodzą ze środowiska lub prywatnego pliku i nie pojawiają się w panelu, logach ani alertach.
* Dzienny limit zapytań chroni rachunek użytkownika, bo atakujący może wywołać wiele incydentów.
* Wszystko działa także bez AI.

## v1.0

Zewnętrzny audyt bezpieczeństwa, stabilna konfiguracja, podpisane wydania.
