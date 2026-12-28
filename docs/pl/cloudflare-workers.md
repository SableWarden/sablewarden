# SableWarden na Cloudflare Workers

[English version](../cloudflare-workers.md) | [Wszystkie poradniki](README.md)

Twoja aplikacja działa na Cloudflare Workers albo nie masz serwera z Linuksem? To mała wersja SableWardena, która działa w samym Cloudflare. Stoi przed aplikacją, pokazuje atakującym przynęty, rozpoznaje ich i może ich blokować. Na początek wystarczy darmowy plan.

> Ta wersja jest nowa. Sprawdziliśmy ją na naszych komputerach w tym samym silniku, którego używa Cloudflare, i porównaliśmy jej decyzje z głównym programem. Na prawdziwym koncie jeszcze nie działała. Zacznij z wyłączonym blokowaniem i oglądaj logi.

## Co potrafi

| | Na serwerze | Na Workers |
|---|---|---|
| Przynęty i podłożone hasła | tak | tak |
| Narzędzia ataku, SQL injection i inne ataki | tak | tak |
| Blokowanie udowodnionych atakujących | tak | tak |
| Alerty na Discord, Telegram lub webhook | tak | tak |
| Panel i raporty | tak | jeszcze nie, wykrycia są w logach |
| Zgadywanie haseł, szukanie ukrytych stron | tak | jeszcze nie |
| Zalewanie żądaniami | tak | użyj [reguły w Cloudflare](cloudflare.md) |

## Jak uruchomić

Potrzebujesz [Node.js](https://nodejs.org) 22.19 lub nowszego i domeny w Cloudflare.

1. Pobierz pliki:

```bash
git clone https://github.com/SableWarden/sablewarden
```

```bash
cd sablewarden/hosting/cloudflare-worker
```

```bash
npm ci
```

2. Otwórz `wrangler.jsonc` i usuń `//` przed `routes`. Wpisz tam swoją domenę.
3. **Twoja aplikacja też jest Workerem?** Usuń `//` przed `services` i wpisz nazwę swojego Workera. **Aplikacja jest na zwykłym serwerze?** Zostaw `services` bez zmian. Domena musi mieć w ustawieniach DNS stan Proxied (pomarańczowa chmurka).
4. Opublikuj:

```bash
npx wrangler deploy
```

Jeśli domena już prowadzi do Twojego Workera, Cloudflare może odrzucić tę samą trasę. Usuń najpierw trasę lub domenę z ustawień aplikacji. Jeśli aplikacja miała własną domenę (custom domain), daj ją SableWardenowi: `"routes": [{ "pattern": "example.com", "custom_domain": true }]`.

5. **Sprawdź.** Otwórz swoją stronę. Ma działać jak wcześniej. Potem otwórz `/.env` w swojej domenie. Powinien się pokazać plik ustawień z fałszywymi hasłami. Wykrycie zobaczysz w panelu Cloudflare, w logach Workera `sablewarden`.

## Zamknij boczne drzwi

Aplikacja, która jest Workerem, często ma drugi adres z końcówką `workers.dev`. Atakujący, który go użyje, ominie SableWardena. W konfiguracji swojej aplikacji wpisz to i opublikuj ją ponownie:

```json
"workers_dev": false,
"preview_urls": false
```

Jeśli aplikacja jest na serwerze, niech jego zapora przyjmuje tylko [adresy Cloudflare](cloudflare.md#trzy-rzeczy-o-których-łatwo-zapomnieć).

## Alerty

Ustaw jeden lub więcej. Każde polecenie zapyta o wartość, więc nie zostanie ona w pliku:

```bash
npx wrangler secret put DISCORD_WEBHOOK
```

```bash
npx wrangler secret put ALERT_WEBHOOK
```

Dla Telegrama ustaw dwie: `TELEGRAM_TOKEN` i `TELEGRAM_CHAT`.

## Ustawienia

Są w `wrangler.jsonc`, w części `vars`. Po zmianie opublikuj ponownie.

| Nazwa | Znaczenie |
|---|---|
| `BLOCKING` | `on` blokuje udowodnionych atakujących. `off` tylko zapisuje, co zostałoby zablokowane |
| `BLOCK_MINUTES` | Długość blokady, od 1 do 1440 minut |
| `IGNORE` | Adresy i zakresy, które nigdy nie są sprawdzane, oddzielone spacjami |
| `DECOYS` | Dodatkowe przynęty: `/dump.sql`, `/openapi.json`, `/docker-compose.yml` i [inne z listy](../../internal/decoy/catalog.go) |
| `DISABLED_DECOYS` | Przynęty do wyłączenia, gdy aplikacja naprawdę używa tej ścieżki |
| `PANEL_PATH` | Ścieżka fałszywego panelu. Gdy jest pusta, każda instalacja losuje własną |
| `ALERT_LEVEL` | `low`, `medium` lub `high` |
| `LANGUAGE` | Język alertów, `en` lub `pl` |

Przez kilka dni zostaw `BLOCKING` wyłączone. Szukaj w logach słowa `would_block`. Jeśli są tam tylko atakujący, włącz blokowanie.

**Ktoś został zablokowany przez pomyłkę?** Dopisz jego adres do `IGNORE` i opublikuj. Blokada skończy się od razu.

## Ile to kosztuje

Każde żądanie do Twojej strony to jedno dodatkowe żądanie do Workera. Darmowy plan ma ich 100 000 dziennie, [razem dla wszystkich Workerów na koncie](https://developers.cloudflare.com/workers/platform/limits/). Gdy aplikacja jest Workerem, Cloudflare [nie pobiera dodatkowej opłaty](https://developers.cloudflare.com/workers/platform/pricing/) za wywołanie jej przez `services`, ale nie pisze jasno, czy wlicza je do darmowego limitu dziennego.

Z pamięci (Durable Objects) korzystają tylko podejrzane żądania, a przy włączonym `BLOCKING` także jedno małe pytanie na minutę z każdego centrum danych, w którym są goście.

**Co się stanie, gdy darmowy limit się skończy?** Cloudflare pokaże wtedy błąd zamiast Twojej strony. Gdy aplikacja jest na serwerze, możesz w ustawieniach trasy wybrać, żeby goście szli prosto do niej (Fail open). Zanim będziesz mieć tak duży ruch, pomyśl o płatnym planie.

## Warto wiedzieć

* Zwykłe żądania nie są zmieniane. Gdy sam SableWarden zawiedzie, goście trafiają do aplikacji jak zwykle.
* Z formularza czytamy pierwsze 64 KB, gdy aplikacja już go dostała. Pojedynczy atak w formularzu dotrze więc do aplikacji, a blokada zacznie się od następnego żądania.
* Blokada działa od razu tam, gdzie przyszedł atak. Inne centra danych Cloudflare dowiadują się o niej w ciągu około dwóch minut albo przy następnym ataku.
* Obrazki i style nie są sprawdzane, żeby oszczędzać limit.
* Niewinnych ludzi chronią te same zasady co na serwerze: link ani wroga strona nie doprowadzą do blokady gościa, a wyszukiwarki, adresy prywatne i Cloudflare nigdy nie są blokowane. Żeby potwierdzić wyszukiwarkę, Worker przed blokadą pyta o adres DNS Cloudflare.
* Pamięć o gościu znika około godziny po ostatnim podejrzanym kroku albo razem z blokadą. Lista ostatnich blokad i alertów zostaje, dopóki nie zastąpią jej nowe.
