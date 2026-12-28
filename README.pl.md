<img src="docs/logo.svg" alt="" width="96" height="96">

# SableWarden

[English version](README.md) | [Poradniki dla founderów](docs/pl/README.md) | [Analiza ARTEX](docs/pl/artex.md) | [Inni agenci AI](docs/pl/agents.md) | [Kierunek](docs/pl/direction.md) | [Plan](ROADMAP.md#plan)

SableWarden to mały reverse proxy, który wykrywa agentów ataku AI, takich jak ARTEX, oraz zwykłe skanery na stronie, którą sam hostujesz. Podkłada fałszywe sekrety, zauważa ich użycie i informuje Cię prostym językiem.

**Domyślnie tylko obserwuje.** Czasowe automatyczne blokady i limit przeciw zalewaniu możesz włączyć, gdy zaufasz temu, co raportuje. Nie zastępuje aktualizacji, MFA, WAF ani rotacji sekretów.

![Panel z przykładowymi danymi](docs/panel.pl.png)

## Instalacja

Na serwerze z Linuksem:

```bash
mkdir -p bin && curl -fsSL https://github.com/SableWarden/sablewarden/releases/latest/download/sablewarden_linux_amd64.tar.gz | tar -xz -C bin ./sablewarden
```

Pliki dla ARM, macOS i Windows razem z sumami kontrolnymi są na [stronie wydania](https://github.com/SableWarden/sablewarden/releases/latest). Do samodzielnego zbudowania potrzebujesz Go 1.25 lub nowszego:

```bash
go build -o bin/sablewarden ./cmd/sablewarden
```

## Wypróbuj

Demo uruchamia własną stronę testową i nie wymaga konfiguracji.

```bash
./bin/sablewarden demo
```

## Ochrona strony

```bash
./bin/sablewarden run -upstream http://127.0.0.1:3000 -listen :8080
```

```bash
./bin/sablewarden report
```

Skieruj odwiedzających na port 8080 i upewnij się, że sama aplikacja nie jest dostępna z zewnątrz. Dla Dockera zobacz `compose.example.yaml`.

**Jeśli przed SableWardenem stoi Caddy, nginx, Traefik lub Cloudflare**, wpisz jego adres w `trusted_proxies`. Bez tego wszyscy odwiedzający wyglądają jak jeden adres. Wpisuj tylko proxy, które kontrolujesz, bo zaufane proxy decyduje, jaki adres widzi SableWarden. Dla Cloudflare wpisz słowo `cloudflare`. Caddy za Cloudflare [wymaga jeszcze jednego ustawienia](docs/pl/cloudflare.md#gdy-na-serwerze-jest-caddy-lub-nginx).

## Jak ocenia

| Sygnał | Punkty |
|---|---|
| Użycie podłożonych danych logowania w dowolnym miejscu strony | 100 |
| User agent znanego narzędzia ataku AI | 50 |
| Otwarcie przynęty | 40, potem 5 za każdą kolejną, najwyżej 55 |
| Kilka rodzajów ataku w żądaniach, na przykład SQL injection | 20, potem 15 za każdy kolejny rodzaj, najwyżej 50 |
| Ślad narzędzia ataku w adresie lub nagłówku | 40 |
| User agent skanera | 20 |
| 20 odrzuconych logowań w godzinę ([także bez statusu 401](docs/pl/logins.md)) | 20, a od 50 na stronie logowania 50 |
| 5 user agentów przy nieistniejących stronach i przynętach w godzinę | 20 |
| 5 stron w godzinę dla programu, który podaje się za nowoczesną przeglądarkę (wymaga HTTPS i zaufanego proxy) | 15 |
| 3 pliki opisujące stronę lub jej API w 5 minut | 15 |
| 60 nieistniejących lub zabronionych stron w godzinę | 15 |
| 20 nieistniejących lub zabronionych stron w minutę | 15 |
| 40 różnych stron w minutę | 10 |
| 300 żądań w minutę | 10 |
| Kroki z przerwami, jak u myślącego modelu, tylko obok innego sygnału | 10 |
| 5 różnych ataków w godzinę, które mógł wysłać tylko program | 60 |
| 2 różne ataki na serwer w godzinę od programu, na przykład SQL injection | 80 |
| 300 żądań ponad limit w minutę od programu (przy `blocking.rate` 30) | 80 |

50 punktów to poziom średni, 80 wysoki. Bez podłożonych danych, user agenta narzędzia ataku lub jednego z trzech ostatnich sygnałów wynik zatrzymuje się na 79. Sygnały wygasają po godzinie.

Każde fałszywe hasło zawiera zaszyfrowany adres, który je dostał. Długość i znaki haseł są inne w każdej instalacji. Gdy wróci z innego adresu, SableWarden połączy oba.

[Co to zauważa, a czego nie](docs/pl/benchmark.md), zmierzone na symulowanych gościach i prawdziwych skanerach. Powtórzysz to poleceniem `sablewarden bench`.

Podłożone dane, które mógł wysłać spreparowany link lub wroga strona, są zgłaszane jako `planted_credential_unconfirmed`. To wysokie ryzyko, ale nigdy nie powoduje blokady.

## Blokowanie

Zacznij od samej obserwacji. `sablewarden report` i panel pokazują `would_block` tam, gdzie doszłoby do blokady. Gdy wygląda to dobrze, dodaj `-block` albo ustaw `SABLEWARDEN_BLOCKING=true`.

* Blokuje pięć rzeczy:
  * podłożone dane użyte przez program lub w fałszywym panelu,
  * user agent narzędzia ataku AI razem z przynętą,
  * **dwa różne ataki na serwer w godzinę od programu**, na przykład SQL injection,
  * **pięć różnych ataków w godzinę**, na przykład wejść na przynęty albo ataków wpisanych w przeglądarce,
  * **zalewanie strony**, które trwa mimo odpowiedzi 429.
* Jeden gość może wysyłać 30 żądań na sekundę dłużej niż przez chwilę (`SABLEWARDEN_BLOCK_RATE`, 0 to brak limitu). Obrazki i skrypty liczą się jako jedna piąta. Reszta dostaje status 429. Podnieś limit dla dużego biura za jednym adresem.
* Trzy ostatnie reguły patrzą tylko na to, co gość wysłał celowo. Żądania, które mógł wywołać link, obrazek lub wroga strona, nigdy się nie liczą, podobnie jak wiadomości przekazywane przez usługi takie jak GitHub. [Jak ktoś mógłby nadużyć blokowania](docs/pl/threat-model.md#ataki-na-samego-sablewardena)
* Google, Bing, Apple, Yandex i Baidu rozpoznajemy przez DNS, a blokadę ich robotów zdejmujemy od razu.
* Jeśli dane trafiły wcześniej na inny adres, blokowane są oba.
* Blokada trwa 15 minut (`SABLEWARDEN_BLOCK_DURATION`, od 1m do 24h), a naraz działa najwyżej 100 automatycznych blokad (`blocking.max_active`).
* Adresy prywatne, zaufane proxy i Cloudflare nigdy nie są blokowane, bo błędne `trusted_proxies` mogłoby odciąć wszystkich. Atakujący przez Cloudflare WARP też nie zostaną więc zablokowani.
* Otwarte już połączenia, na przykład WebSocket, nie są zrywane.
* Udostępniaj stronę przez HTTPS. Tylko wtedy przeglądarki wysyłają nagłówki, które ujawniają spreparowane żądania.

### Zwalnianie zamiast blokady

`-slow` lub `SABLEWARDEN_SLOW=true` ogranicza gości, którzy mają co najmniej 50 punktów, do 60 stron na minutę, nie licząc obrazków i skryptów. Potem dostają status 429 i czas oczekiwania. Przynęty nadal odpowiadają. Pozostałych to nie ogranicza. Goście bez własnego wykrycia, na przykład po wejściu na wrogą stronę, dostają 300 stron. Zwolnione mogą być też osoby, które mają ten sam adres co atakujący. Domyślnie wyłączone.

### Odrzucanie jednorazowych adresów e-mail

`SABLEWARDEN_JUNK_MAIL=refuse` odrzuca rejestracje ze skrzynką z jednej z ponad 12 000 znanych usług tymczasowej poczty. Domyślnie wyłączone. [Jak to działa i kod bez SableWardena](docs/pl/junk-accounts.md)

### Zatrzymywanie ataków w Cloudflare

Jeśli Twoja domena jest w Cloudflare, panel pokazuje trzy reguły i dodaje je jednym przyciskiem. Drugi przycisk sprawdza każdego gościa podczas zalewu z wielu adresów. Bez Twojego kliknięcia nic się tam nie zmieni, a Twoje reguły zostają bez zmian. [Jak to połączyć](docs/pl/cloudflare.md)

### Cloudflare Workers

Nie masz serwera? Mała wersja działa w samym Cloudflare, przed Twoją aplikacją: przynęty, podłożone hasła, wykrywanie ataków, blokady i alerty. Jest nowa, nie ma jeszcze panelu i nie działała dotąd na prawdziwym koncie. [Jak ją uruchomić](docs/pl/cloudflare-workers.md)

### Vercel, Netlify i inne hostingi

Na Vercel i Netlify nie ma miejsca na program przed aplikacją. Są dla nich [gotowe reguły i pliki](docs/pl/hosting.md), które dodajesz samodzielnie, a także instrukcja dla Render, Railway i Fly.io.

Do kodu, kluczy, paczek i serwera są [inne darmowe narzędzia, które polecamy](docs/pl/tools.md).

## Panel

Panel pokazuje zdarzenia z ostatnich 24 godzin, blokady, podejrzanych gości i wyjątki. Możesz cofnąć blokadę, zablokować adres ręcznie lub oznaczyć taki, którego nigdy nie wolno blokować. Cofnięta blokada nie wraca przez 24 godziny. Ręczne blokady działają też w trybie obserwacji. Każda akcja trafia do `audit.jsonl`.

Panel działa pod http://127.0.0.1:9090, tylko na samym serwerze. Hasło pokaże:

```bash
./bin/sablewarden password
```

Ze swojego komputera otwórz tunel SSH, a potem wejdź na http://localhost:9090:

```bash
ssh -L 9090:127.0.0.1:9090 ty@twoj-serwer
```

Panel używa zwykłego HTTP, więc nie wystawiaj go do internetu. Adres zmienisz przez `SABLEWARDEN_PANEL`, a wartość `off` go wyłącza. Język panelu i alertów ustawia `SABLEWARDEN_ALERT_LANGUAGE`.

### Ataki z wielu adresów

Narzędzia do ataków często zmieniają adres. Obserwator łączy zdarzenia, które do siebie należą, więc widzisz jeden atak zamiast wielu gości: jak daleko zaszedł, jego przebieg krok po kroku i to, co zwykle dzieje się dalej. Jedno kliknięcie blokuje wszystkie jego adresy na godzinę.

| Powód połączenia dwóch adresów | Pewność |
|---|---|
| Jeden użył podłożonego hasła, które dostał drugi | dowód |
| Oba podają to samo narzędzie ataku AI, w odstępie poniżej godziny | prawdopodobne |
| Ta sama sieć i ten sam program, w odstępie poniżej godziny | prawdopodobne |

* Powód widać przy każdym adresie. Przeczytaj go przed blokadą, bo z jednego adresu mogą korzystać też inne osoby.
* Hasło, które mógł wysłać spreparowany link, nigdy nie dołącza gościa do ataku.
* Obserwator sam nikogo nie blokuje. Automatyczne blokady opisane wyżej nadal wymagają mocnych dowodów.
* Prognoza wynika ze stałych reguł i nie potrzebuje AI. Podłączony model może opisać atak i podać własną prognozę, wybraną ze stałej listy. Dokładny tekst widzisz przed wysłaniem.
* Korzysta z ostatnich 12 zdarzeń najwyżej 200 ostatnich gości.

## Sprawdź własną stronę

Zwiadowca ogląda Twoją stronę z zewnątrz i wypisuje częste błędy: pliki z sekretami, publiczny katalog Git lub kopię zapasową, otwarte strony diagnostyczne, brakujące nagłówki bezpieczeństwa, niebezpieczne ciasteczka logowania, tajne klucze w JavaScripcie, publiczne opisy API, słabe HTTPS i wersje PHP bez poprawek bezpieczeństwa. Przy każdym wyniku jest rada, co zrobić. Kolejne sprawdzenie pokazuje, co jest nowe, a co naprawione.

Ustaw publiczny adres, uruchom SableWarden i naciśnij **Sprawdź stronę** w panelu:

```bash
export SABLEWARDEN_SITE=https://example.com
```

Możesz też uruchomić go w terminalu lub w CI, z tym samym katalogiem danych:

```bash
./bin/sablewarden scout -site https://example.com -fail-on high
```

* Działa tylko na stronie, która potwierdzi, że jest Twoja. Jeśli stoi przed nią SableWarden, dzieje się to samo z siebie. W innym przypadku Zwiadowca pokaże tekst, który trzeba umieścić w `/.well-known/sablewarden.txt`.
* Tylko czyta: około 60 żądań GET, bez logowania, formularzy i exploitów. Nie przechodzi na inne strony.
* Widzi też prawdziwe pliki ukryte za przynętą. Raport nigdy nie zawiera treści plików ani wartości ciasteczek.
* Sprawdza stałą listę na stronie głównej i pod znanymi ścieżkami. Pusty wynik nie dowodzi, że strona jest bezpieczna.
* Zapora przed stroną może zablokować część żądań. Jeśli odpowie błędem 429 lub 5xx, te ścieżki trafią na listę niesprawdzonych, ale zwykłe 403 lub 404 wygląda tak, jakby pliku nie było.
* Samo sprawdzenie nie używa AI. Jeśli podłączysz model, **Wyjaśnij z AI** powie, co naprawić najpierw. Panel pokazuje dokładny tekst przed wysłaniem, bez adresu Twojej strony.

## Skille dla asystenta kodowania

Jeśli budujesz z Claude Code, Cursorem lub podobnym asystentem, [skille SableWarden](https://github.com/SableWarden/skills/blob/main/README.pl.md) nauczą go sprawdzać i naprawiać Twoją aplikację, zatrzymywać śmieciowe konta, pomagać podczas ataku i ustawiać SableWardena. Są darmowe, to zwykły tekst, a trzy z czterech działają bez SableWardena.

## Własne AI (opcjonalnie)

Domyślnie wyłączone, a wszystko działa także bez niego. Po podłączeniu modelu przy każdym gościu w panelu pojawia się przycisk **Wyjaśnij z AI**. Opisuje on incydent prostym językiem i może zaproponować godzinną blokadę albo wyjątek na 24 godziny, które zatwierdzasz kliknięciem.

**Zapytaj AI** odpowiada na pytania o ostatni dzień, 7 lub 30 dni, na przykład „Jakie ataki były najpoważniejsze w tym tygodniu?”. Aby zapytać o jednego gościa, wpisz w pytaniu jego adres IP.

Model na własnym komputerze, na przykład przez Ollama:

```bash
export SABLEWARDEN_AI_PROVIDER=openai SABLEWARDEN_AI_URL=http://127.0.0.1:11434/v1 SABLEWARDEN_AI_MODEL=twoj-model
```

Claude, z własnym kluczem API w prywatnym pliku:

```bash
export SABLEWARDEN_AI_PROVIDER=anthropic SABLEWARDEN_AI_KEY_FILE=/sciezka/do/klucza
```

Sprawdź połączenie na zmyślonym incydencie:

```bash
sablewarden test-ai
```

* `openai` oznacza dowolną usługę ze zgodnym adresem chat completions. `anthropic` używa `claude-opus-5-6`, chyba że ustawisz `SABLEWARDEN_AI_MODEL`. Dostawca przechowuje dane wysłane do tego modelu przez 30 dni. Gdy filtry bezpieczeństwa API Anthropic odrzucą zapytanie, może na nie odpowiedzieć inny model Claude.
* Nic nie jest wysyłane, dopóki nie naciśniesz przycisku. Panel najpierw pokazuje dokładny tekst i miejsce, do którego trafi. Z pytaniem wysyłane są sumy, najgroźniejsi goście, ostatnie zdarzenia i ostatnie akcje, a nie cały log.
* Adresy gości stają się etykietami, na przykład `visitor_A`. Adresy email i długie tokeny w ścieżkach są usuwane. Inne dane osobowe w ścieżce mogą zostać, więc przeczytaj tekst przed wysłaniem. `ai.share_addresses` wysyła prawdziwe adresy.
* Liczy SableWarden, a nie model.
* Model zwraca tylko tekst. Nie ma narzędzi, nie może nikogo zablokować ani zmienić wyniku. Jego odpowiedź jest sprawdzana, a nieznane wartości odrzucane.
* Atakujący może wpisać w ścieżkę lub user agenta tekst, który ma zmylić model. Traktuj odpowiedź jako poradę. Wyjątek nigdy nie jest proponowany dla gościa z mocnymi dowodami ataku.
* Najwyżej 50 zapytań dziennie (`SABLEWARDEN_AI_DAILY_LIMIT`). Licznik zeruje się po restarcie. Dostawca może naliczać opłatę za każde z nich.
* Klucz można też podać jako `SABLEWARDEN_AI_KEY`. Usługi zdalne muszą używać HTTPS.
* Model lokalny potrzebuje miejsca na około 16 000 tokenów kontekstu. Niektóre serwery mają domyślnie mniej i po cichu ucinają tekst.

## Przynęty

`/.env`, `/.env.production`, `/.env.backup`, `/.git/config` i `/.git/HEAD` w każdym katalogu, `/backup.sql`, `/wp-config.php.bak` oraz fałszywy panel administratora. Jego ścieżka jest losowana dla każdej nowej instalacji i widać ją w logu przy starcie (`fake_panel`). Na te ścieżki odpowiada SableWarden i nie trafiają one do aplikacji. Te, których naprawdę używasz, wyłącz w `disabled_decoys`, a inną ścieżkę panelu ustawisz w `panel_path`. Instalacje z wersji 0.8 lub starszej zachowują `/internal/legacy-admin`: zmień ją, bo atakujący też mogą czytać to repozytorium.

ARTEX sprawdza, czy zgadnięty plik nie wygląda obco. Dlatego przynęty mają typowe nagłówki Twojej aplikacji, na przykład `Server`, i różnią się między katalogami. Ciasteczka nigdy nie są kopiowane. SableWarden uczy się nagłówków z ostatnich stron, więc po restarcie potrzebuje kilku wizyt.

### Trop do fałszywego panelu

`-trail` lub `SABLEWARDEN_TRAIL=true` dopisuje fałszywy panel do Twojego `robots.txt` jako miejsce, do którego nikt nie powinien wchodzić. Uczciwe wyszukiwarki go omijają, ludzie go nie widzą, a agenci ataku czytają ten plik, żeby znaleźć ukryte miejsca. Jeśli nie masz `robots.txt`, SableWarden poda plik z samą tą regułą. Domyślnie wyłączone, bo zmienia plik Twojej strony.

### Przynęty pasujące do Twojej strony

Otwórz **Przynęty** w panelu i naciśnij **Sprawdź moją stronę**. SableWarden czyta stronę główną aplikacji, zgaduje, na czym jest zbudowana, i proponuje do pięciu kolejnych przynęt ze stałej listy, na przykład stare ustawienia WordPressa albo ustawienia narzędzia AI do kodowania. Najpierw pokazuje ścieżki, o które goście już pytali.

* Każdą przynętę włączasz jednym kliknięciem i możesz ją usunąć w każdej chwili. Wybór jest zapisany w `decoys.json`.
* Ścieżka, pod którą Twoja strona odpowiada, nie jest proponowana, a po kliknięciu jest sprawdzana jeszcze raz. Jeśli później opublikujesz prawdziwy plik pod ścieżką z przynętą, najpierw usuń przynętę. Zwiadowca też zgłosi takie pliki, jeśli są na jego liście.
* Działa to bez AI. Podłączony model może wybierać z tej samej listy, ale nie może dodać ścieżki ani niczego włączyć.

## Raporty i inne narzędzia

**Pobierz raport** na stronie incydentu daje dokument dla krajowego CERT, hostingu lub audytora. Zdarzenia mają numery MITRE ATT&CK i można je wyeksportować jako STIX 2.1, ECS lub CSV. [Jak z tego korzystać](docs/pl/integrations.md)

## Alerty

Ustaw zmienne środowiskowe, a potem uruchom `sablewarden test-alert`.

| Zmienna | Znaczenie |
|---|---|
| `SABLEWARDEN_DISCORD_WEBHOOK` | adres webhooka Discord |
| `SABLEWARDEN_TELEGRAM_TOKEN`, `SABLEWARDEN_TELEGRAM_CHAT` | token bota i id czatu Telegram |
| `SABLEWARDEN_WEBHOOK` | dowolny adres przyjmujący JSON |
| `SABLEWARDEN_ALERT_LEVEL` | `low`, `medium` lub `high` (domyślnie) |
| `SABLEWARDEN_ALERT_LANGUAGE` | `en` (domyślnie) lub `pl` |

Jeden alert na odwiedzającego i poziom na godzinę, łącznie najwyżej 20 na godzinę. Wszystko i tak trafia do logu. Pozostałe ustawienia pokazuje `config.example.json`, można je też podać jako `SABLEWARDEN_LISTEN`, `SABLEWARDEN_UPSTREAM`, `SABLEWARDEN_SITE`, `SABLEWARDEN_DATA_DIR`, `SABLEWARDEN_TRUSTED_PROXIES` i `SABLEWARDEN_IGNORE`.

## Prywatność

Wszystko zostaje na Twoim serwerze, poza alertami, które włączysz, i incydentami, które wyślesz do swojego AI. Log zawiera tylko podejrzane żądania: adres, ścieżkę, metodę i user agenta, nigdy treść ani parametry zapytania. Przy wzorcu ataku jest tylko jego rodzaj. Logi ogranicza rozmiar (około 50 MB każdy), a nie wiek wpisów. Adresy IP to dane osobowe według RODO, więc uwzględnij to w polityce prywatności.

## Znane ograniczenia

* Testy obejmują symulowanych odwiedzających i [prawdziwe skanery](docs/pl/benchmark.md#prawdziwe-skanery), ale nie prawdziwego agenta AI, takiego jak ARTEX.
* Agent z prawdziwą przeglądarką, który nie otworzy przynęty i nie wyśle wzorca ataku, nie zostanie zauważony. Więcej w [modelu zagrożeń](docs/pl/threat-model.md).
* Wzorce ataków obejmują tylko typowe postacie. Są zgłaszane, a nie zatrzymywane, i czasem pasuje do nich niewinny tekst.
* Atakujący, który zmieni adres i program, a nie użyje podłożonych danych, będzie widoczny jako osobni goście.
* Wiele osób za jednym adresem (biuro, sieć komórkowa) ma wspólny wynik.
* Podłożone dane są szukane tylko w pierwszych 64 KB treści także po rozpakowaniu gzip i deflate. Innej kompresji nie czytamy.
* SableWarden to kolejny element między odwiedzającymi a stroną, który może zawieść. Zacznij od strony testowej.
* Zwiadowca i propozycje przynęt były sprawdzane tylko na lokalnych stronach testowych.
* Eksportu nie sprawdzono z prawdziwym SIEM, MISP ani OpenCTI.
* Połączenie z AI sprawdzono tylko na symulowanych usługach.
* Nie było jeszcze zewnętrznego audytu bezpieczeństwa.

## Pomoc i kontakt

Pytania i pomysły: [issues](https://github.com/SableWarden/sablewarden/issues). Luki bezpieczeństwa: [SECURITY.md](SECURITY.md#zasady-bezpieczeństwa). Chcesz pomóc? [Zadania, które na kogoś czekają](https://github.com/SableWarden/sablewarden/issues?q=is%3Aissue%20state%3Aopen%20label%3A%22help%20wanted%22) i [zasady współpracy](CONTRIBUTING.md#współpraca).

## Zasady

Używaj tylko przed systemami, które należą do Ciebie lub które masz prawo chronić. SableWarden nigdy nie atakuje zwrotnie i nie dotyka komputera odwiedzającego.

Licencja Apache 2.0. Panel zawiera kroje pisma Hubot Sans i JetBrains Mono na licencji SIL Open Font License, zobacz `internal/panel/fonts`. Pozostałe źródła wymienia [NOTICE](NOTICE).
